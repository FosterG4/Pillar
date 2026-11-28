"""Shared FastAPI dependencies and the application state container.

Everything expensive (SQLite handles, the YARA engine, the ML detector) is
built once at startup and reached through ``app.state``. Creating a
``FindingsDB`` per request would open a new SQLite connection on every call,
which is both slow and a file-descriptor leak under load.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi import Request

from pillar.config import Settings
from pillar.findings_db import FindingsDB
from pillar.intel.cache import IntelCache
from pillar.logging_setup import get_logger
from pillar.remediation.quarantine import QuarantineVault
from pillar.scanner.pipeline import Scanner
from pillar.scanner.yara_engine import YaraEngine
from pillar.waf.ml.detector import Detector, DetectorConfig

log = get_logger(__name__)

#: Roots a ``POST /scan`` may touch. Overridable with ``PILLAR_API_SCAN_ROOTS``
#: (``:``-separated on POSIX, ``;`` on Windows).
_DEFAULT_ROOTS_POSIX = ("/home", "/var/www", "/tmp")


def _default_scan_roots() -> tuple[str, ...]:
    if os.name == "nt":  # pragma: no cover - Windows dev only
        return (str(Path.home()),)
    return _DEFAULT_ROOTS_POSIX


def _waf_rules_dir() -> Path:
    """Locate the WAF rule pack directory.

    The pack lives at ``<repo>/waf/rules`` (``builtin.json``), which is a
    sibling of the ``pillar`` package, not inside it. Resolve from this file so
    an installed layout and a source checkout both work.
    """
    here = Path(__file__).resolve()
    candidates = (
        here.parent.parent.parent / "waf" / "rules",  # <repo>/pillar/api/deps.py
        here.parent.parent / "waf" / "rules",  # <repo>/pillar/waf/rules
        Path("/opt/pillar/waf/rules"),  # installed layout
    )
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    log.warning("WAF rule pack directory not found; /waf/inspect will be ML-only")
    return candidates[0]


def scan_roots() -> tuple[Path, ...]:
    """Resolved allowlist of directories ``POST /scan`` may read."""
    raw = os.environ.get("PILLAR_API_SCAN_ROOTS", "")
    sep = ";" if os.name == "nt" else ":"
    parts = [p for p in raw.split(sep) if p.strip()] if raw else list(_default_scan_roots())
    roots: list[Path] = []
    for part in parts:
        try:
            roots.append(Path(part).expanduser().resolve())
        except OSError:  # pragma: no cover - unreadable root
            log.warning("ignoring unusable scan root %r", part)
    return tuple(roots)


class PathNotAllowed(Exception):
    """Raised when a requested scan path escapes the allowlist."""


def resolve_scan_path(raw: str, roots: tuple[Path, ...] | None = None) -> Path:
    """Resolve *raw* and confirm it lives inside an allowed root.

    Rejects relative paths, ``..`` traversal and symlinks that escape the root.
    This is the security boundary of ``POST /scan``: without it the API is an
    arbitrary-file-read primitive for anyone holding the token.
    """
    if not raw or "\x00" in raw:
        raise PathNotAllowed("empty or malformed path")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise PathNotAllowed("path must be absolute")

    allowed = roots if roots is not None else scan_roots()
    if not allowed:
        raise PathNotAllowed("no scan roots are configured")

    try:
        # resolve() follows symlinks, so a link pointing outside the root fails
        # the containment check below.
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathNotAllowed(f"cannot resolve path: {exc}") from exc

    for root in allowed:
        if resolved == root or resolved.is_relative_to(root):
            return resolved
    raise PathNotAllowed(f"path is outside the allowed scan roots: {resolved}")


@dataclass
class AppState:
    """Long-lived objects shared by every request."""

    settings: Settings
    started_at: float = field(default_factory=time.monotonic)
    cache: IntelCache | None = None
    db: FindingsDB | None = None
    vault: QuarantineVault | None = None
    scanner: Scanner | None = None
    detector: Detector | None = None
    learner: object | None = None  # BaselineLearner, typed loosely to avoid a cycle
    yara_available: bool = False
    ml_available: bool = False

    @property
    def uptime_seconds(self) -> float:
        return time.monotonic() - self.started_at

    def privileged_client(self) -> Any | None:
        """A client for the privileged remediation helper, or ``None``.

        This process runs as the unprivileged ``pillar`` user with ``/home``
        read-only, so anything that writes into a customer web root -- restore
        above all -- has to go through ``pillar-remediate.service``. Returns
        ``None`` when the helper socket is absent or not answering, which is
        only correct for an operator running the API with write access by hand.
        """
        socket_path = self.settings.state_dir / "remediate.sock"
        try:
            if not socket_path.exists():
                return None
            from pillar.remediation.privileged import PrivilegedClient

            client = PrivilegedClient(socket_path)
            client.ping()
        except Exception as exc:  # noqa: BLE001 - degrade, do not fail the API
            log.warning("remediation helper unavailable (%s); restore degrades", exc)
            return None
        return client


def build_state(settings: Settings) -> AppState:
    """Construct every long-lived object, tolerating partial failure."""
    state = AppState(settings=settings)
    settings.ensure_dirs()

    # The C extension reads a line-format rules file, while the shipped pack is
    # JSON. Generating it here rather than only in cpanel/install-integration.sh
    # means every install path produces it: RPM, DEB, install.sh, or a hand-built
    # venv. Without it the extension defines the shared WAF function names with
    # no rules, the sensor's function_exists guard then skips its own
    # implementation, and the WAF silently protects nothing. Verified on a real
    # cPanel host after an RPM install: pillar_waf_rules_count() returned 0.
    try:
        from pillar.waf.rules_pack import ensure_installed

        count = ensure_installed(settings.state_dir / "waf-rules" / "pillar.rules")
        if count:
            log.info("WAF rule file ready: %d rules", count)
        elif count is None:
            log.debug("no WAF rule pack available; the C extension will be unarmed")
    except Exception:  # noqa: BLE001 - never block start-up for this
        log.exception("could not prepare the WAF rule file")

    try:
        state.cache = IntelCache(settings.resolved_db_path)
        state.db = FindingsDB(settings.resolved_db_path)
        state.vault = QuarantineVault(settings.resolved_quarantine_dir, state.db)
    except Exception:
        log.exception("failed to open the findings/intel database")

    try:
        yara = YaraEngine(
            settings.resolved_yara_rules_dir,
            extended_rule_file_types=settings.rules_file_types,
        )
        state.yara_available = yara.available
        if state.cache is not None:
            state.scanner = Scanner(
                state.cache,
                yara,
                max_file_size_mb=settings.max_file_size_mb,
                heuristics_enabled=settings.heuristics_enabled,
            )
        else:
            log.warning("intel cache unavailable; /scan will be unavailable")
    except Exception:
        log.exception("failed to build the scanner; /scan will be unavailable")

    try:
        state.detector = Detector.from_paths(
            rules_dir=_waf_rules_dir(),
            model_path=settings.resolved_ml_model_path,
            config=DetectorConfig(
                supervised_block=settings.ml_supervised_block,
                supervised_log=settings.ml_supervised_log,
                baseline_block=settings.ml_baseline_block,
                baseline_log=settings.ml_baseline_log,
                require_agreement=settings.ml_require_agreement,
                ml_enabled=settings.ml_enabled,
            ),
        )
        state.ml_available = state.detector is not None
    except Exception:
        log.exception("failed to build the ML detector; /waf/inspect will degrade")

    if settings.ml_learn_enabled:
        try:
            from pillar.waf.ml.baseline import BaselineStore
            from pillar.waf.ml.learner import BaselineLearner

            store = BaselineStore(
                settings.resolved_ml_baseline_dir,
                remember_exact_values=settings.ml_baseline_exact_cache,
            )
            store.load_all()
            learner = BaselineLearner(
                store,
                sample_rate=settings.ml_learn_sample_rate,
                flush_interval=float(settings.ml_learn_flush_seconds),
            )
            learner.start()
            state.learner = learner
            log.info(
                "baseline learner started (sample_rate=%.2f, flush=%ds)",
                settings.ml_learn_sample_rate,
                settings.ml_learn_flush_seconds,
            )
        except Exception:
            log.exception("failed to start the baseline learner; learning disabled")

    return state


def get_state(request: Request) -> AppState:
    """FastAPI dependency returning the application state."""
    state: AppState = request.app.state.pillar
    return state
