"""Policy engine: decide remediation actions for findings and execute them.

The policy layer sits between the scanner and the remediation workers:

* :class:`PolicyEngine` maps a :class:`~pillar.scanner.pipeline.ScanResult` to a
  :class:`PolicyDecision` based on the effective mode (``detect-only`` or
  ``active``), optionally overridden per cPanel user via ``per_user``.
* :class:`RemediationExecutor` carries out a decision's actions.  It is
  deliberately loosely coupled: collaborators are plain objects exposing the
  right methods, wired by the parent (CLI/daemon).  This module never imports
  the cleaner, WordPress or process modules itself.

Collaborator protocols (duck-typed):

* ``vault`` -- :class:`pillar.remediation.quarantine.QuarantineVault`:
  ``quarantine(path, sha256, verdict, reasons, owner=None) -> QuarantineRecord``
* ``cleaner`` -- ``clean_file(path) -> object``
* ``wordpress`` -- ``update_core_plugins_themes(path) -> object`` (path is the
  finding path; the patcher derives the WordPress install root from it)
* ``process`` -- ``kill_process(pid: int) -> object``
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pillar.config import Mode
from pillar.logging_setup import get_logger
from pillar.remediation.quarantine import QuarantineVault
from pillar.scanner.pipeline import ScanResult, Verdict

log = get_logger(__name__)


class Action(StrEnum):
    """Remediation actions a policy decision can request."""

    LOG = "log"
    QUARANTINE = "quarantine"
    CLEAN = "clean"
    PATCH_WORDPRESS = "patch_wordpress"
    KILL_PROCESS = "kill_process"


@dataclass
class PolicyDecision:
    """Outcome of a policy evaluation for one finding."""

    verdict: str
    actions: list[Action]
    notify: bool
    reason: str


class PolicyEngine:
    """Decide the action list for a scan result under the effective mode."""

    def __init__(self, mode: Mode = "detect-only", per_user: dict[str, Mode] | None = None) -> None:
        self._mode: Mode = mode
        self._per_user: dict[str, Mode] = dict(per_user or {})

    def _mode_for(self, owner: str | None) -> tuple[Mode, bool]:
        """Return the effective mode for *owner* and whether it was overridden."""
        if owner is not None and owner in self._per_user:
            return self._per_user[owner], True
        return self._mode, False

    def decide(self, scan_result: ScanResult, owner: str | None = None) -> PolicyDecision:
        """Map a scan result to a policy decision for the given account owner."""
        mode, overridden = self._mode_for(owner)
        scope = f"per-user[{owner}]" if overridden else "server"
        verdict = scan_result.verdict

        if mode == "detect-only":
            notify = verdict is Verdict.MALICIOUS
            reason = f"detect-only mode ({scope}): log-only observation"
            if notify:
                reason += "; notify operator about malicious file"
            return PolicyDecision(verdict=verdict.value, actions=[Action.LOG], notify=notify, reason=reason)

        if verdict is Verdict.MALICIOUS:
            actions = [Action.QUARANTINE, Action.CLEAN, Action.PATCH_WORDPRESS, Action.KILL_PROCESS]
            reason = f"active mode ({scope}): malicious verdict triggers full remediation"
            return PolicyDecision(verdict=verdict.value, actions=actions, notify=True, reason=reason)
        if verdict is Verdict.SUSPICIOUS:
            reason = f"active mode ({scope}): suspicious verdict is logged and reported"
            return PolicyDecision(verdict=verdict.value, actions=[Action.LOG], notify=True, reason=reason)
        reason = f"active mode ({scope}): clean verdict is logged only"
        return PolicyDecision(verdict=verdict.value, actions=[Action.LOG], notify=False, reason=reason)

    def explain(self, decision: PolicyDecision) -> str:
        """Return a one-line human-readable summary for logs and UI."""
        actions = ", ".join(action.value for action in decision.actions)
        notify = "notify" if decision.notify else "silent"
        return f"[{decision.verdict}] actions=[{actions}] ({notify}): {decision.reason}"


class RemediationExecutor:
    """Execute a :class:`PolicyDecision` against a finding.

    Results are returned per action as ``{action: {"success": bool, "detail": str}}``.
    The executor never raises: any collaborator error is caught and recorded as a
    failed action.  With ``dry_run=True`` no mutating call is made; each result
    reports what *would* happen instead.  Persisting LOG findings to the
    findings DB is the caller's responsibility.
    """

    def __init__(
        self,
        vault: QuarantineVault,
        cleaner: Any | None = None,
        wordpress: Any | None = None,
        process: Any | None = None,
        dry_run: bool = True,
    ) -> None:
        self._vault = vault
        self._cleaner = cleaner
        self._wordpress = wordpress
        self._process = process
        self._dry_run = dry_run

    def execute(self, decision: PolicyDecision, finding: dict) -> dict[str, Any]:
        """Dispatch the decision's actions; never raises."""
        results: dict[str, Any] = {}
        for action in decision.actions:
            try:
                results[action.value] = self._dispatch(action, decision, finding)
            except Exception as exc:  # executor must never raise
                log.warning("remediation action %s failed on %s: %s", action.value, finding.get("path"), exc)
                results[action.value] = {"success": False, "detail": f"error: {exc}"}
        return results

    def _dispatch(self, action: Action, decision: PolicyDecision, finding: dict) -> dict[str, Any]:
        if action is Action.LOG:
            return {"success": True, "detail": "log-only: finding persistence is the caller's responsibility"}
        if action is Action.QUARANTINE:
            return self._quarantine(decision, finding)
        if action is Action.CLEAN:
            return self._clean(finding)
        if action is Action.PATCH_WORDPRESS:
            return self._patch_wordpress(finding)
        if action is Action.KILL_PROCESS:
            return self._kill_process(finding)
        return {"success": False, "detail": f"unknown action: {action}"}

    def _quarantine(self, decision: PolicyDecision, finding: dict) -> dict[str, Any]:
        path = Path(str(finding["path"]))
        if self._dry_run:
            return {"success": True, "detail": f"dry-run: would quarantine {path}"}
        record = self._vault.quarantine(
            path,
            finding.get("sha256") or "",
            decision.verdict,
            [str(reason) for reason in finding.get("reasons", [])],
            finding.get("owner"),
        )
        dest = getattr(record, "quarantine_path", "?")
        log.info("quarantined %s -> %s", path, dest)
        return {"success": True, "detail": f"quarantined {path} -> {dest}"}

    def _clean(self, finding: dict) -> dict[str, Any]:
        path = finding["path"]
        if self._cleaner is None:
            log.info("clean skipped for %s: no cleaner configured", path)
            return {"success": False, "detail": "skipped: no cleaner configured"}
        if self._dry_run:
            return {"success": True, "detail": f"dry-run: would clean {path}"}
        # clean_file() needs the injection spans, not just the path: it excises
        # specific byte ranges and leaves the rest of the file intact.
        from pillar.remediation.cleaner import detect_injections

        try:
            raw = Path(path).read_bytes()
        except OSError as exc:
            # Let the cleaner report the problem: it owns the file handling and
            # its error is more specific than ours.
            log.debug("cannot read %s before cleaning: %s", path, exc)
            injections: list[Any] = []
        else:
            injections = detect_injections(raw.decode("utf-8", errors="surrogateescape"))
            if not injections:
                return {"success": False, "detail": f"no injectable spans found in {path}"}

        result = self._cleaner.clean_file(Path(path), injections)
        removed = getattr(result, "removed", len(injections))
        return {"success": True, "detail": f"cleaned {path} ({removed} span(s) removed)"}

    def _patch_wordpress(self, finding: dict) -> dict[str, Any]:
        path = finding["path"]
        if self._wordpress is None:
            log.info("WordPress patch skipped for %s: no patcher configured", path)
            return {"success": False, "detail": "skipped: no WordPress patcher configured"}
        if self._dry_run:
            return {"success": True, "detail": f"dry-run: would patch WordPress core/plugins/themes for {path}"}
        self._wordpress.update_core_plugins_themes(path)
        return {"success": True, "detail": f"patched WordPress core/plugins/themes for {path}"}

    def _kill_process(self, finding: dict) -> dict[str, Any]:
        pid = finding.get("pid")
        if pid is None:
            return {"success": False, "detail": "skipped: finding carries no pid"}
        if self._process is None:
            log.info("process kill skipped for pid %s: no process manager configured", pid)
            return {"success": False, "detail": "skipped: no process manager configured"}
        if self._dry_run:
            return {"success": True, "detail": f"dry-run: would kill process {pid}"}
        self._process.kill_process(int(pid))
        return {"success": True, "detail": f"killed process {pid}"}
