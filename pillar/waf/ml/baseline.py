"""Per-site unsupervised baseline model for the Pillar WAF.

This is the *per-environment* half of the WAF machine learning stack.  The
offline supervised classifier (trained on labelled attack corpora) knows what
attacks look like in general; this module learns what **normal** looks like on
one specific site, in real time, inside the protected environment.  It is the
equivalent of open-appsec's "Unsupervised Model": no labelled data, no
training run, no shipped model file -- just statistics accumulated from the
traffic the site actually receives.

Why both models are needed:

* The supervised model generalises across sites but cannot know that
  ``?q=SELECT+*+FROM+products`` is a legitimate catalogue search on *this*
  shop, nor that ``?page=../../etc/passwd`` is routine for *this* router.
* The unsupervised baseline knows the site's own vocabulary, parameter names,
  value lengths and character mix, so it flags the request that is unusual
  *for this site* even when no signature matches.

The two scores are meant to be combined downstream (the baseline is a
high-recall, low-precision signal on its own).

Statistics
----------
Everything is computed with Welford's online algorithm: a single pass, no
stored samples, numerically stable.  Per parameter we keep, for each of the
35 named features in :data:`~pillar.waf.ml.features.FEATURE_KEYS`:

* ``count``, ``mean`` and ``M2`` (so variance/stddev are recoverable),
* ``min`` and ``max``,
* plus a bounded counter of the most common exact values (so a value seen
  verbatim during training scores as perfectly normal), and
* the distribution of the raw character length.

Scoring
-------
For a value ``v`` of parameter ``p`` we compute, for every named feature
``f``, a one-sided z-score against the baseline of ``p``::

    z_f     = (x_f - mean_f) / max(stddev_f, floor_f)
    floor_f = max(MIN_STD_FLOOR, REL_STD_FLOOR * max(|mean_f|, 1))

Only *positive* deviations count: a value that is less extreme than the
baseline is never suspicious.  ``z_f`` is clipped at ``MAX_Z`` so a single
degenerate feature cannot produce an infinite score.  ``MIN_STD_FLOOR`` (0.25)
matters: features are ratios in ``[0, 1]`` or ``log1p`` counts, so a
zero-variance feature ("this parameter never contains a quote") would
otherwise turn one benign character into a double-digit sigma.

Flag features (``has_*``) are handled specially.  If the flag was **never**
observed as ``1`` for the parameter, a ``1`` is assigned the fixed deviation
``UNSEEN_FLAG_Z`` (8 sigma) *and* the extra weight ``UNSEEN_FLAG_WEIGHT``
(2.0), so one never-seen attack marker dominates the score.  If the flag has
been seen, the ordinary z-score is used -- its variance is the Bernoulli
variance ``p(1-p)``, so a flag that is present half the time is not alarming.

The per-feature deviations are sorted descending and combined with
diminishing returns over the top ``TOP_K`` features::

    combined = sum_i  w_i * z_i * DIMINISH[i]        i = 0 .. TOP_K-1
    score    = 1 - exp(-combined / Z_SCALE)

with ``DIMINISH = (1.0, 0.5, 0.25)`` and ``Z_SCALE = 3.0``.  The result is
bounded in ``[0, 1]``, monotone in every deviation, and saturates smoothly:
one 3-sigma feature gives ~0.63, one never-seen flag (``8 * 2 = 16``) gives
~0.995, and a payload that is extreme on many axes approaches 1.  Diminishing
returns stop a long-but-harmless value from saturating the score merely
because 20 correlated features moved a little.

One extra term covers raw length, which the log-scaled ``length`` feature
deliberately compresses: if the value is at least ``LENGTH_RATIO_REASON``
(2x) longer than the longest value ever observed for the parameter, the
excess is added to ``combined`` as ``log2(ratio)`` and reported as a reason.
That is what makes a 10 KB value against a 20-character baseline saturate
without making a merely-longer value alarming.

A value observed verbatim during training short-circuits to exactly ``0.0``.
A parameter that was never observed returns ``ready=False`` and ``0.0`` --
an unknown parameter name is not evidence of an attack.

Everything here is pure Python (stdlib only): a cPanel server must be able to
run it with the stock interpreter.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pillar.waf.ml.features import FEATURE_KEYS, MAX_VALUE_LEN, extract

__all__ = [
    "FORMAT_VERSION",
    "DEFAULT_MIN_SAMPLES",
    "MAX_EXACT_VALUES",
    "AnomalyScore",
    "BaselineError",
    "BaselineStore",
    "FeatureStats",
    "SiteBaseline",
    "sanitize_site_id",
]

#: On-disk schema version. Bump when the persisted layout changes.
FORMAT_VERSION = 1

#: Observations required before a baseline is considered trustworthy.
DEFAULT_MIN_SAMPLES = 50

#: Observations required for a *single parameter* before it is judged.
MIN_PARAM_SAMPLES = 5

#: Maximum number of distinct exact values remembered per parameter.
MAX_EXACT_VALUES = 200

#: Relative floor: 5% of the feature's typical magnitude (min 1.0).
REL_STD_FLOOR = 0.05

#: Universal floor for a feature's standard deviation.  Features are either
#: ratios in ``[0, 1]`` or ``log1p`` counts, so a quarter of a natural unit is
#: the smallest deviation worth calling a signal.  Without this, a
#: zero-variance feature (e.g. "this parameter never contains a quote") would
#: turn a single benign character into a double-digit sigma.
MIN_STD_FLOOR = 0.25

#: Upper clip for a single feature's z-score.
MAX_Z = 50.0

#: Fixed deviation assigned to a flag that was never seen as ``1``.
UNSEEN_FLAG_Z = 8.0

#: Extra weight applied to a never-seen flag.
UNSEEN_FLAG_WEIGHT = 2.0

#: Number of top features combined into the final score.
TOP_K = 3

#: Diminishing weights for the top features.
DIMINISH: tuple[float, ...] = (1.0, 0.5, 0.25)

#: Scale of the saturating exponential.
Z_SCALE = 3.0

#: Minimum z-score before a feature is mentioned in ``reasons``.
REASON_Z = 3.0

#: Maximum number of reasons returned per score.
MAX_REASONS = 6

#: Raw length must exceed the baseline max by this factor to be reported.
LENGTH_RATIO_REASON = 2.0

#: Characters allowed in a sanitized site id.
_UNSAFE_ID_CHARS = re.compile(r"[^A-Za-z0-9_-]+")

#: Windows device names that cannot be used as a file stem.
_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)

#: Maximum length of a sanitized site id.
_MAX_ID_LEN = 100


class BaselineError(Exception):
    """Raised when a baseline file is missing, corrupt or unsupported."""


def sanitize_site_id(site_id: str) -> str:
    """Turn an arbitrary site id into a safe single path component.

    Every character outside ``[A-Za-z0-9_-]`` is collapsed into a single
    underscore, so path separators, ``..`` segments and drive letters cannot
    survive.  The result is never empty and never a Windows device name.

    >>> sanitize_site_id("evil/../site")
    'evil_site'
    """
    cleaned = _UNSAFE_ID_CHARS.sub("_", site_id).strip("_")
    if not cleaned:
        cleaned = "site"
    cleaned = cleaned[:_MAX_ID_LEN]
    if cleaned.lower() in _RESERVED_STEMS:
        cleaned = f"site_{cleaned}"
    return cleaned


def _require_mapping(value: Any, what: str) -> dict[str, Any]:
    """Validate that ``value`` is a JSON object."""
    if not isinstance(value, dict):
        raise BaselineError(f"{what} must be a JSON object")
    return value


def _require_int(value: Any, what: str) -> int:
    """Validate that ``value`` is a JSON integer (``bool`` is rejected)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise BaselineError(f"{what} must be an integer")
    return value


def _require_float(value: Any, what: str) -> float:
    """Validate that ``value`` is a finite JSON number."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BaselineError(f"{what} must be a number")
    result = float(value)
    if not math.isfinite(result):
        raise BaselineError(f"{what} must be finite")
    return result


@dataclass
class _Welford:
    """Welford's online mean/variance accumulator plus running min/max."""

    count: int = 0
    mean: float = 0.0
    m2: float = 0.0
    minimum: float = math.inf
    maximum: float = -math.inf

    def update(self, value: float) -> None:
        """Fold one observation into the accumulator."""
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)
        if value < self.minimum:
            self.minimum = value
        if value > self.maximum:
            self.maximum = value

    @property
    def stddev(self) -> float:
        """Sample standard deviation (``0.0`` for fewer than two samples)."""
        if self.count < 2:
            return 0.0
        variance = self.m2 / (self.count - 1)
        return math.sqrt(variance) if variance > 0.0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible mapping."""
        return {
            "n": self.count,
            "mean": self.mean,
            "m2": self.m2,
            "min": None if self.count == 0 else self.minimum,
            "max": None if self.count == 0 else self.maximum,
        }

    @classmethod
    def from_dict(cls, data: Any, what: str) -> _Welford:
        """Rebuild an accumulator from :meth:`to_dict` output."""
        mapping = _require_mapping(data, what)
        count = _require_int(mapping.get("n"), f"{what}.n")
        if count < 0:
            raise BaselineError(f"{what}.n must be >= 0")
        mean = _require_float(mapping.get("mean", 0.0), f"{what}.mean")
        m2 = _require_float(mapping.get("m2", 0.0), f"{what}.m2")
        if m2 < 0.0:
            raise BaselineError(f"{what}.m2 must be >= 0")
        if count == 0:
            return cls()
        minimum = _require_float(mapping.get("min"), f"{what}.min")
        maximum = _require_float(mapping.get("max"), f"{what}.max")
        return cls(count=count, mean=mean, m2=m2, minimum=minimum, maximum=maximum)


@dataclass(frozen=True)
class FeatureStats:
    """Read-only summary statistics for one named feature of one parameter."""

    count: int
    mean: float
    stddev: float
    minimum: float
    maximum: float


@dataclass
class _ParamStats:
    """Accumulated statistics for a single request parameter."""

    count: int = 0
    features: dict[str, _Welford] = field(default_factory=dict)
    raw_length: _Welford = field(default_factory=_Welford)
    values: dict[str, int] = field(default_factory=dict)

    @classmethod
    def empty(cls) -> _ParamStats:
        """Create a parameter record with one accumulator per feature key."""
        return cls(features={key: _Welford() for key in FEATURE_KEYS})

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-compatible mapping."""
        return {
            "count": self.count,
            "features": {key: acc.to_dict() for key, acc in self.features.items()},
            "raw_length": self.raw_length.to_dict(),
            "values": dict(self.values),
        }

    @classmethod
    def from_dict(cls, data: Any, what: str) -> _ParamStats:
        """Rebuild a parameter record from :meth:`to_dict` output."""
        mapping = _require_mapping(data, what)
        count = _require_int(mapping.get("count"), f"{what}.count")
        if count < 0:
            raise BaselineError(f"{what}.count must be >= 0")

        raw_features = _require_mapping(mapping.get("features"), f"{what}.features")
        features: dict[str, _Welford] = {}
        for key in FEATURE_KEYS:
            if key not in raw_features:
                raise BaselineError(f"{what}.features is missing {key!r}")
            features[key] = _Welford.from_dict(
                raw_features[key], f"{what}.features.{key}"
            )

        raw_length = _Welford.from_dict(mapping.get("raw_length"), f"{what}.raw_length")

        raw_values = _require_mapping(mapping.get("values", {}), f"{what}.values")
        values: dict[str, int] = {}
        for value_key, value_count in raw_values.items():
            if not isinstance(value_key, str):
                raise BaselineError(f"{what}.values keys must be strings")
            values[value_key] = _require_int(value_count, f"{what}.values[{value_key!r}]")

        return cls(count=count, features=features, raw_length=raw_length, values=values)


@dataclass(frozen=True)
class AnomalyScore:
    """Result of scoring one parameter value against a site baseline.

    Attributes:
        score: Anomaly score in ``[0, 1]``; ``0`` is perfectly normal.
        param: The parameter name that was scored.
        reasons: Human-readable explanations, most significant first.
        ready: Whether the baseline held enough data to judge this value.
        z_scores: Per-feature z-scores that contributed to the score.
    """

    score: float
    param: str
    reasons: list[str] = field(default_factory=list)
    ready: bool = False
    z_scores: dict[str, float] = field(default_factory=dict)


class SiteBaseline:
    """Unsupervised behavioural baseline for one site (vhost).

    Feed it observed request parameters with :meth:`observe` (or
    :meth:`observe_request`), then ask :meth:`score` how unusual a new value
    is for that parameter on this site.

    Args:
        site_id: Identifier of the site; also persisted in the JSON file.
        min_samples: Total observations required before :attr:`is_ready`.
        remember_exact_values: Keep a bounded counter of values seen during
            training so repeats score exactly 0. Disable to keep raw request
            values off disk; scoring then always uses statistics.
    """

    def __init__(
        self,
        site_id: str,
        *,
        min_samples: int = DEFAULT_MIN_SAMPLES,
        remember_exact_values: bool = True,
    ) -> None:
        if min_samples < 1:
            raise ValueError("min_samples must be >= 1")
        self.site_id = site_id
        self.min_samples = min_samples
        self.remember_exact_values = remember_exact_values
        self._params: dict[str, _ParamStats] = {}
        self._observations = 0

    # -- observation -----------------------------------------------------

    def observe(self, param: str, value: str) -> None:
        """Record one observed request parameter value.

        Args:
            param: Parameter name, e.g. ``"q"`` or ``"redirect"``.
            value: Raw parameter value as received by the sensor.

        Raises:
            ValueError: If ``param`` is empty.
        """
        if not param:
            raise ValueError("param must be a non-empty string")

        stats = self._params.get(param)
        if stats is None:
            stats = _ParamStats.empty()
            self._params[param] = stats

        features = extract(value)
        for key in FEATURE_KEYS:
            stats.features[key].update(features[key])
        stats.raw_length.update(float(len(value)))
        stats.count += 1
        self._observations += 1
        if self.remember_exact_values:
            self._remember_value(stats, value)

    def observe_request(self, params: dict[str, str]) -> None:
        """Record every parameter of one request.

        Parameters are visited in sorted order so that the bounded exact-value
        cache evolves deterministically regardless of dict ordering.
        """
        for param in sorted(params):
            self.observe(param, params[param])

    @staticmethod
    def _remember_value(stats: _ParamStats, value: str) -> None:
        """Bump the exact-value counter, evicting the rarest entry when full."""
        key = value[:MAX_VALUE_LEN]
        if key in stats.values:
            stats.values[key] += 1
            return
        if len(stats.values) >= MAX_EXACT_VALUES:
            victim = min(stats.values, key=stats.values.__getitem__)
            del stats.values[victim]
        stats.values[key] = 1

    # -- scoring ---------------------------------------------------------

    @property
    def is_ready(self) -> bool:
        """Whether the baseline has seen enough traffic to be trusted."""
        return self._observations >= self.min_samples

    def score(self, param: str, value: str) -> AnomalyScore:
        """Score one value against this site's baseline for ``param``.

        Args:
            param: Parameter name.
            value: Raw parameter value to judge.

        Returns:
            An :class:`AnomalyScore`; ``ready`` is ``False`` when the
            baseline (or the parameter) has too little data, in which case the
            score must not be used to block traffic.
        """
        stats = self._params.get(param)
        if stats is None:
            return AnomalyScore(
                score=0.0,
                param=param,
                reasons=[f"parameter {param!r} has never been observed for this site"],
                ready=False,
            )

        ready = self.is_ready and stats.count >= MIN_PARAM_SAMPLES

        seen = stats.values.get(value[:MAX_VALUE_LEN], 0)
        if seen:
            return AnomalyScore(
                score=0.0,
                param=param,
                reasons=[f"exact value observed {seen} time(s) in baseline"],
                ready=ready,
            )

        features = extract(value)
        z_scores: dict[str, float] = {}
        weighted: list[tuple[float, str, float]] = []
        for key in FEATURE_KEYS:
            z = self._deviation(key, features[key], stats.features[key])
            if z <= 0.0:
                continue
            z_scores[key] = z
            weight = (
                UNSEEN_FLAG_WEIGHT
                if key.startswith("has_") and stats.features[key].maximum <= 0.0
                else 1.0
            )
            weighted.append((z * weight, key, z))

        weighted.sort(key=lambda item: (-item[0], item[1]))
        combined = 0.0
        for index, (weighted_z, _key, _z) in enumerate(weighted[:TOP_K]):
            combined += weighted_z * DIMINISH[index]

        reasons: list[str] = []
        for _weighted_z, key, z in weighted:
            if z < REASON_Z:
                continue
            reasons.append(self._reason(key, features[key], z, stats.features[key]))
            if len(reasons) >= MAX_REASONS:
                break

        length_reason, length_bonus = self._length_deviation(stats, len(value))
        if length_reason is not None:
            reasons.append(length_reason)
            combined += length_bonus

        raw_score = 1.0 - math.exp(-combined / Z_SCALE)
        return AnomalyScore(
            score=min(1.0, max(0.0, raw_score)),
            param=param,
            reasons=reasons,
            ready=ready,
            z_scores=z_scores,
        )

    @staticmethod
    def _deviation(key: str, value: float, acc: _Welford) -> float:
        """Return the one-sided z-score of ``value`` for one feature."""
        if acc.count == 0:
            return 0.0

        if key.startswith("has_"):
            if acc.maximum <= 0.0:
                return UNSEEN_FLAG_Z if value > 0.0 else 0.0
            probability = acc.mean
            variance = probability * (1.0 - probability)
            stddev = math.sqrt(variance) if variance > 0.0 else 0.0
            z = (value - probability) / max(stddev, MIN_STD_FLOOR)
        else:
            floor = max(MIN_STD_FLOOR, REL_STD_FLOOR * max(abs(acc.mean), 1.0))
            z = (value - acc.mean) / max(acc.stddev, floor)

        if z <= 0.0:
            return 0.0
        return min(z, MAX_Z)

    @staticmethod
    def _reason(key: str, value: float, z: float, acc: _Welford) -> str:
        """Build the human-readable explanation for one deviating feature."""
        if key.startswith("has_") and acc.maximum <= 0.0:
            return f"{key} never seen for this parameter"
        return f"{key} {value:.3g} is {z:.1f} sigma above baseline"

    @staticmethod
    def _length_deviation(stats: _ParamStats, length: int) -> tuple[str | None, float]:
        """Report (and mildly penalise) a raw length far beyond the baseline."""
        acc = stats.raw_length
        if acc.count == 0 or acc.maximum <= 0.0 or length <= acc.maximum:
            return None, 0.0
        ratio = length / acc.maximum
        if ratio < LENGTH_RATIO_REASON:
            return None, 0.0
        reason = f"length {length} is {ratio:.0f}x the baseline max ({acc.maximum:.0f})"
        return reason, math.log2(ratio)

    # -- introspection ---------------------------------------------------

    def feature_stats(self, param: str) -> dict[str, FeatureStats]:
        """Return per-feature statistics for ``param`` (empty if unknown)."""
        stats = self._params.get(param)
        if stats is None:
            return {}
        return {
            key: FeatureStats(
                count=acc.count,
                mean=acc.mean,
                stddev=acc.stddev,
                minimum=0.0 if acc.count == 0 else acc.minimum,
                maximum=0.0 if acc.count == 0 else acc.maximum,
            )
            for key, acc in stats.features.items()
        }

    def stats(self) -> dict[str, Any]:
        """Return a JSON-friendly summary for status display."""
        return {
            "site_id": self.site_id,
            "observations": self._observations,
            "params": len(self._params),
            "ready": self.is_ready,
            "min_samples": self.min_samples,
            "param_counts": {param: s.count for param, s in self._params.items()},
        }

    def reset(self) -> None:
        """Discard all learned statistics, keeping the configuration."""
        self._params.clear()
        self._observations = 0

    def forget_exact_values(self) -> None:
        """Drop every remembered exact value, keeping the statistics."""
        for stats in self._params.values():
            stats.values.clear()

    # -- persistence -----------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        """Serialize the whole baseline to a JSON-compatible mapping."""
        return {
            "format_version": FORMAT_VERSION,
            "site_id": self.site_id,
            "min_samples": self.min_samples,
            "observations": self._observations,
            "params": {param: s.to_dict() for param, s in self._params.items()},
        }

    @classmethod
    def from_dict(
        cls,
        data: Any,
        *,
        source: str = "<memory>",
        remember_exact_values: bool = True,
    ) -> SiteBaseline:
        """Rebuild a baseline from :meth:`to_dict` output.

        ``remember_exact_values=False`` also discards any exact values stored
        by an earlier run, so a privacy-conscious configuration does not keep
        reading old raw values from disk.

        Raises:
            BaselineError: If the payload is malformed or from another version.
        """
        mapping = _require_mapping(data, f"baseline {source}")
        version = _require_int(mapping.get("format_version"), f"{source}: format_version")
        if version != FORMAT_VERSION:
            raise BaselineError(
                f"{source}: unsupported format_version {version} "
                f"(expected {FORMAT_VERSION})"
            )

        site_id = mapping.get("site_id")
        if not isinstance(site_id, str) or not site_id:
            raise BaselineError(f"{source}: site_id must be a non-empty string")

        min_samples = _require_int(
            mapping.get("min_samples", DEFAULT_MIN_SAMPLES), f"{source}: min_samples"
        )
        if min_samples < 1:
            raise BaselineError(f"{source}: min_samples must be >= 1")

        observations = _require_int(mapping.get("observations", 0), f"{source}: observations")
        if observations < 0:
            raise BaselineError(f"{source}: observations must be >= 0")

        raw_params = _require_mapping(mapping.get("params", {}), f"{source}: params")
        baseline = cls(
            site_id,
            min_samples=min_samples,
            remember_exact_values=remember_exact_values,
        )
        for param, raw in raw_params.items():
            if not isinstance(param, str) or not param:
                raise BaselineError(f"{source}: parameter names must be non-empty strings")
            baseline._params[param] = _ParamStats.from_dict(
                raw, f"{source}: params[{param!r}]"
            )
        baseline._observations = observations
        if not remember_exact_values:
            baseline.forget_exact_values()
        return baseline

    def save(self, path: str | Path) -> None:
        """Write the baseline to ``path`` as JSON (atomically)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, sort_keys=True)
        temporary = target.with_name(f"{target.name}.tmp")
        temporary.write_text(payload, encoding="utf-8")
        temporary.replace(target)

    @classmethod
    def load(
        cls,
        path: str | Path,
        *,
        remember_exact_values: bool = True,
    ) -> SiteBaseline:
        """Read a baseline from ``path``.

        Raises:
            BaselineError: If the file is unreadable, not JSON, or malformed.
        """
        target = Path(path)
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            raise BaselineError(f"cannot read baseline file {target}: {exc}") from exc
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BaselineError(f"baseline file {target} is not valid JSON: {exc}") from exc
        return cls.from_dict(
            data,
            source=str(target),
            remember_exact_values=remember_exact_values,
        )


class BaselineStore:
    """A directory of :class:`SiteBaseline` objects keyed by site id.

    Each site persists to ``<directory>/<sanitized-site-id>.json``.

    Args:
        directory: Default directory used by :meth:`save_all`/:meth:`load_all`.
        min_samples: Passed to baselines created by :meth:`get`.
        remember_exact_values: Passed to every baseline; ``False`` keeps raw
            request values out of the JSON files.
    """

    def __init__(
        self,
        directory: str | Path,
        *,
        min_samples: int = DEFAULT_MIN_SAMPLES,
        remember_exact_values: bool = True,
    ) -> None:
        self.directory = Path(directory)
        self.min_samples = min_samples
        self.remember_exact_values = remember_exact_values
        self._sites: dict[str, SiteBaseline] = {}

    def get(self, site_id: str) -> SiteBaseline:
        """Return the baseline for ``site_id``, creating it if necessary."""
        baseline = self._sites.get(site_id)
        if baseline is None:
            baseline = SiteBaseline(
                site_id,
                min_samples=self.min_samples,
                remember_exact_values=self.remember_exact_values,
            )
            self._sites[site_id] = baseline
        return baseline

    def path_for(self, site_id: str) -> Path:
        """Return the on-disk path used for ``site_id``."""
        return self.directory / f"{sanitize_site_id(site_id)}.json"

    def site_ids(self) -> list[str]:
        """Return the tracked site ids in sorted order."""
        return sorted(self._sites)

    def save_all(self, directory: str | Path | None = None) -> list[Path]:
        """Persist every tracked baseline; return the written paths."""
        target_dir = Path(directory) if directory is not None else self.directory
        target_dir.mkdir(parents=True, exist_ok=True)
        written: list[Path] = []
        for site_id in sorted(self._sites):
            path = target_dir / f"{sanitize_site_id(site_id)}.json"
            self._sites[site_id].save(path)
            written.append(path)
        return written

    def load_all(self, directory: str | Path | None = None) -> int:
        """Load every ``*.json`` baseline in ``directory``; return the count.

        Raises:
            BaselineError: If any file is corrupt or unsupported.
        """
        source = Path(directory) if directory is not None else self.directory
        if not source.is_dir():
            return 0
        loaded = 0
        for path in sorted(source.glob("*.json")):
            baseline = SiteBaseline.load(
                path,
                remember_exact_values=self.remember_exact_values,
            )
            self._sites[baseline.site_id] = baseline
            loaded += 1
        return loaded

    def __contains__(self, site_id: object) -> bool:
        return site_id in self._sites

    def __len__(self) -> int:
        return len(self._sites)
