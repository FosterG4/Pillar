"""Combined WAF detection: deterministic rules + two machine-learning models.

This mirrors open-appsec's layered design:

1. **Rules** (``pillar.waf.rules``) — deterministic PCRE signatures. Authoritative:
   a high-severity rule hit blocks regardless of what the models say.
2. **Supervised model** (``pillar.waf.ml.supervised``) — trained offline on
   labelled traffic. Catches payload families no signature covers.
3. **Unsupervised baseline** (``pillar.waf.ml.baseline``) — learned per site from
   that site's own traffic. Catches "this parameter never looks like this here".

The detector never blocks on its own: it returns a :class:`Detection` with a
score, the contributing signals, and a recommended action. The caller (sensor,
CLI, REST API) applies policy. Every failure path is fail-open — a missing or
corrupt model must never take a site down.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from pillar.logging_setup import get_logger
from pillar.waf.ml.baseline import AnomalyScore, SiteBaseline
from pillar.waf.ml.supervised import SupervisedModel, load_or_seed
from pillar.waf.rules import RuleEngine, WafHit

log = get_logger(__name__)


class Action(StrEnum):
    """Recommended action for a detection."""

    ALLOW = "allow"
    LOG = "log"
    BLOCK = "block"


@dataclass(frozen=True)
class Signal:
    """One contributing detection signal."""

    kind: str  # "rule" | "supervised" | "baseline"
    name: str  # rule id, or the model name
    score: float  # 0..1
    detail: str


@dataclass
class Detection:
    """The combined verdict for one request."""

    score: float
    action: Action
    signals: list[Signal] = field(default_factory=list)
    rule_hits: list[WafHit] = field(default_factory=list)
    anomalies: list[AnomalyScore] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK

    def explain(self) -> str:
        """One-line human-readable summary."""
        if not self.signals:
            return f"allow (score {self.score:.2f}): no signal"
        parts = ", ".join(f"{s.kind}:{s.name}={s.score:.2f}" for s in self.signals)
        return f"{self.action.value} (score {self.score:.2f}): {parts}"


@dataclass
class DetectorConfig:
    """Thresholds and switches for :class:`Detector`.

    Defaults are deliberately conservative: ML alone never blocks until an
    operator raises the thresholds after reviewing monitor-mode data.
    """

    #: Supervised score at or above which we recommend blocking.
    supervised_block: float = 0.90
    #: Supervised score at or above which we log.
    supervised_log: float = 0.60
    #: Baseline anomaly score at or above which we recommend blocking.
    baseline_block: float = 0.95
    #: Baseline anomaly score at or above which we log.
    baseline_log: float = 0.75
    #: A high-severity rule hit always blocks.
    rules_block: bool = True
    #: Require both models to agree before an ML-only block.
    require_agreement: bool = False
    #: Skip ML entirely (rules only).
    ml_enabled: bool = True


class Detector:
    """Runs rules and both models over a request and combines the results."""

    def __init__(
        self,
        rule_engine: RuleEngine | None = None,
        supervised: SupervisedModel | None = None,
        baseline: SiteBaseline | None = None,
        config: DetectorConfig | None = None,
    ) -> None:
        self._rules = rule_engine
        self._supervised = supervised
        self._baseline = baseline
        self._config = config or DetectorConfig()

    # --- construction helpers ---

    @classmethod
    def from_paths(
        cls,
        rules_dir: Path | None = None,
        model_path: Path | None = None,
        baseline_path: Path | None = None,
        config: DetectorConfig | None = None,
    ) -> Detector:
        """Build a detector from on-disk artifacts, tolerating anything missing."""
        rule_engine: RuleEngine | None = None
        if rules_dir is not None and Path(rules_dir).is_dir():
            from pillar.waf.rules import RulePackSet

            try:
                rule_engine = RulePackSet.load_dir(Path(rules_dir)).engine()
            except Exception:
                log.exception("failed to load WAF rule packs from %s", rules_dir)

        supervised: SupervisedModel | None = None
        try:
            supervised = load_or_seed(model_path)
        except Exception:
            log.exception("failed to load supervised model; ML scoring disabled")

        baseline: SiteBaseline | None = None
        if baseline_path is not None and Path(baseline_path).is_file():
            try:
                baseline = SiteBaseline.load(Path(baseline_path))
            except Exception:
                log.exception("failed to load site baseline from %s", baseline_path)

        return cls(rule_engine, supervised, baseline, config)

    # --- inspection ---

    def inspect(
        self,
        params: dict[str, str],
        targets: list[str] | None = None,
        user_agent: str = "",
    ) -> Detection:
        """Evaluate a request and return the combined detection."""
        signals: list[Signal] = []
        rule_hits: list[WafHit] = []
        anomalies: list[AnomalyScore] = []

        # 1. Deterministic rules.
        if self._rules is not None:
            try:
                rule_hits = self._rules.inspect(params, targets)
                if user_agent:
                    rule_hits.extend(self._rules.inspect({"user_agent": user_agent}, ["UA"]))
            except Exception:
                log.exception("rule evaluation failed; continuing with ML only")
            for hit in rule_hits:
                signals.append(
                    Signal(
                        kind="rule",
                        name=hit.rule_id,
                        score=1.0 if hit.severity == "high" else 0.5,
                        detail=f"{hit.severity} on {hit.target}:{hit.param}",
                    )
                )

        # 2. Machine learning.
        if self._config.ml_enabled:
            signals.extend(self._score_supervised(params, user_agent))
            signals.extend(self._score_baseline(params))

        return self._decide(signals, rule_hits, anomalies)

    def _score_supervised(self, params: dict[str, str], user_agent: str) -> list[Signal]:
        if self._supervised is None or not self._supervised.is_trained:
            return []
        out: list[Signal] = []
        for name, value in params.items():
            try:
                score = self._supervised.score(value)
            except Exception:
                log.debug("supervised scoring failed for param %s", name)
                continue
            if score >= self._config.supervised_log:
                out.append(
                    Signal(
                        kind="supervised",
                        name="request",
                        score=score,
                        detail=f"param {name} scored {score:.3f}",
                    )
                )
        if user_agent:
            try:
                score = self._supervised.score(user_agent)
                if score >= self._config.supervised_log:
                    out.append(
                        Signal(
                            kind="supervised",
                            name="user_agent",
                            score=score,
                            detail=f"user agent scored {score:.3f}",
                        )
                    )
            except Exception:
                log.debug("supervised scoring failed for user agent")
        return out

    def _score_baseline(self, params: dict[str, str]) -> list[Signal]:
        if self._baseline is None or not self._baseline.is_ready:
            return []
        out: list[Signal] = []
        for name, value in params.items():
            try:
                anomaly = self._baseline.score(name, value)
            except Exception:
                log.debug("baseline scoring failed for param %s", name)
                continue
            if anomaly.ready and anomaly.score >= self._config.baseline_log:
                out.append(
                    Signal(
                        kind="baseline",
                        name=name,
                        score=anomaly.score,
                        detail="; ".join(anomaly.reasons[:3]) or "anomalous",
                    )
                )
        return out

    def _decide(
        self,
        signals: list[Signal],
        rule_hits: list[WafHit],
        anomalies: list[AnomalyScore],
    ) -> Detection:
        cfg = self._config
        score = max((s.score for s in signals), default=0.0)

        # A high-severity rule hit is authoritative.
        if cfg.rules_block and any(h.severity == "high" for h in rule_hits):
            return Detection(1.0, Action.BLOCK, signals, rule_hits, anomalies)

        # No signal at all: allow. Without this guard a log threshold of 0.0
        # would log every request, including ones no model scored.
        if not signals:
            return Detection(0.0, Action.ALLOW, signals, rule_hits, anomalies)

        sup = [s for s in signals if s.kind == "supervised"]
        base = [s for s in signals if s.kind == "baseline"]
        sup_max = max((s.score for s in sup), default=0.0)
        base_max = max((s.score for s in base), default=0.0)

        ml_block = sup_max >= cfg.supervised_block or base_max >= cfg.baseline_block
        if cfg.require_agreement and ml_block:
            ml_block = sup_max >= cfg.supervised_block and base_max >= cfg.baseline_block

        if ml_block:
            return Detection(score, Action.BLOCK, signals, rule_hits, anomalies)
        if sup_max >= cfg.supervised_log or base_max >= cfg.baseline_log:
            return Detection(score, Action.LOG, signals, rule_hits, anomalies)
        return Detection(score, Action.ALLOW, signals, rule_hits, anomalies)

    # --- learning ---

    def observe(self, params: dict[str, str]) -> None:
        """Feed a request the operator considers benign into the site baseline."""
        if self._baseline is None:
            return
        try:
            self._baseline.observe_request(params)
        except Exception:
            log.exception("baseline observation failed")
