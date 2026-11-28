"""Policy engine: decide remediation actions for findings and execute them.

The policy layer sits between the scanner and the remediation workers:

* :class:`PolicyEngine` maps a :class:`~pillar.scanner.pipeline.ScanResult` to a
  :class:`PolicyDecision` based on the effective mode (``detect-only`` or
  ``active``), optionally overridden per cPanel user via ``per_user``.
* :class:`RemediationExecutor` carries out a decision's actions.  It is
  deliberately loosely coupled: collaborators are plain objects exposing the
  right methods, wired by the parent (CLI/daemon).  This module never imports
  the WordPress or process modules itself; it imports only the injection
  cleaner it needs for in-place cleaning.

Action order for a malicious finding in active mode is the contract, because
the actions mutate the same file::

    LOG -> CLEAN -> QUARANTINE (fallback) -> PATCH_WORDPRESS -> KILL_PROCESS

``QUARANTINE`` runs *after* ``CLEAN`` on purpose.  Quarantining first moved the
file out of the web root, so the cleaner then read a path that no longer
existed, excised zero spans and still reported ``success=True`` -- the file was
silently deleted and the log claimed it had been cleaned.  The same trap
applies *inside* an action: cleaning happens in place, then the file is
re-scanned, and the quarantine fallback fires only when the file still exists
and is still malicious (or could not be cleaned at all).

Collaborator protocols (duck-typed):

* ``vault`` -- :class:`pillar.remediation.quarantine.QuarantineVault`:
  ``quarantine(path, sha256, verdict, reasons, owner=None) -> QuarantineRecord``
* ``cleaner`` -- :class:`pillar.remediation.cleaner.InjectionCleaner`:
  ``clean_file(path, injections) -> CleanResult``
* ``scanner`` -- :class:`pillar.scanner.pipeline.Scanner`:
  ``scan_file(path) -> ScanResult`` (used for the post-clean verification; when
  omitted the executor verifies with :func:`detect_injections` instead)
* ``wordpress`` -- ``update_core_plugins_themes(path) -> object`` (path is the
  finding path; the patcher derives the WordPress install root from it)
* ``process`` -- ``kill_process(pid: int) -> object``

An action result is ``{"success": bool, "detail": str}`` plus, for actions that
change the file, ``"verified"`` (post-clean re-scan clean) and
``"quarantined"`` where applicable.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pillar.config import ExtendedRuleAction, Mode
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
    """Decide the action list for a scan result under the effective mode.

    Tiered rules add one rule to the verdict policy: a match that came **only**
    from an ``extended``-tier rule is reported, never acted on automatically,
    unless the operator opts in with ``PILLAR_RULES_EXTENDED_ACTION=quarantine``.

    The reasoning is the same one behind the P0-4 policy: an automatic
    quarantine deletes a customer's file, so it may only be triggered by
    evidence whose quality the hub actually vouched for. ``extended`` means
    "known upstream source, not proven clean against the benign corpus", which
    is precisely the class of rule that produces false positives on hosting
    boxes. A confirmed hash or a ``core`` rule keeps today's behaviour.
    """

    def __init__(
        self,
        mode: Mode = "detect-only",
        per_user: dict[str, Mode] | None = None,
        extended_action: ExtendedRuleAction = "report",
    ) -> None:
        self._mode: Mode = mode
        self._per_user: dict[str, Mode] = dict(per_user or {})
        self._extended_action: ExtendedRuleAction = extended_action

    def _mode_for(self, owner: str | None) -> tuple[Mode, bool]:
        """Return the effective mode for *owner* and whether it was overridden."""
        if owner is not None and owner in self._per_user:
            return self._per_user[owner], True
        return self._mode, False

    def decide(self, scan_result: ScanResult, owner: str | None = None) -> PolicyDecision:
        """Map a scan result to a policy decision for the given account owner.

        The returned action order is execution order.  ``CLEAN`` precedes
        ``QUARANTINE`` because quarantine is the fallback for a file that could
        not be cleaned, not the first step.
        """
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
            downgrade = self._extended_report_only(scan_result)
            if downgrade is not None:
                return PolicyDecision(
                    verdict=verdict.value,
                    actions=[Action.LOG],
                    notify=True,
                    reason=downgrade,
                )
            actions = [
                Action.LOG,
                Action.CLEAN,
                Action.QUARANTINE,
                Action.PATCH_WORDPRESS,
                Action.KILL_PROCESS,
            ]
            reason = (
                f"active mode ({scope}): malicious verdict -> clean in place, "
                "re-scan, quarantine only if it is still malicious or not cleanable"
            )
            return PolicyDecision(verdict=verdict.value, actions=actions, notify=True, reason=reason)
        if verdict is Verdict.SUSPICIOUS:
            reason = f"active mode ({scope}): suspicious verdict is logged and reported"
            return PolicyDecision(verdict=verdict.value, actions=[Action.LOG], notify=True, reason=reason)
        reason = f"active mode ({scope}): clean verdict is logged only"
        return PolicyDecision(verdict=verdict.value, actions=[Action.LOG], notify=False, reason=reason)

    def _extended_report_only(self, scan_result: ScanResult) -> str | None:
        """Reason string when a match must stay report-only under the tier policy.

        Returns ``None`` when the finding may be remediated. A confirmed hash
        always may: it is exact evidence regardless of which rule also matched,
        so it is checked first and is never downgraded by rule provenance.

        Only an explicit ``core`` tier is allowed to act. Anything else --
        ``extended``, a tier a future hub invents, a missing value -- is
        reported instead. Failing safe here matters: the alternative is deleting
        a customer's file because a tier string was not recognised.
        """
        if self._extended_action == "quarantine":
            return None
        if scan_result.matched_hash_type:
            # An exact hash hit is its own evidence and outranks rule tier.
            return None
        if scan_result.rule_tier == "core":
            return None
        source = scan_result.rule_source or "an extended-tier source"
        return (
            f"extended-tier rule from {source} matched: reported only "
            "(set PILLAR_RULES_EXTENDED_ACTION=quarantine to remediate automatically)"
        )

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

    Actions in a decision are executed **in the order the decision lists them**,
    but the executor also enforces the file-mutating order it depends on:
    ``CLEAN`` always runs before ``QUARANTINE`` no matter how a caller ordered
    them, and ``QUARANTINE`` becomes a no-op when the preceding ``CLEAN``
    removed the problem (file verified clean / already gone).
    """

    #: Order enforcement: CLEAN must precede QUARANTINE (and LOG precedes both).
    _ORDER: tuple[Action, ...] = (
        Action.LOG,
        Action.CLEAN,
        Action.QUARANTINE,
        Action.PATCH_WORDPRESS,
        Action.KILL_PROCESS,
    )

    def __init__(
        self,
        vault: QuarantineVault,
        cleaner: Any | None = None,
        wordpress: Any | None = None,
        process: Any | None = None,
        dry_run: bool = True,
        scanner: Any | None = None,
    ) -> None:
        self._vault = vault
        self._cleaner = cleaner
        self._wordpress = wordpress
        self._process = process
        self._dry_run = dry_run
        self._scanner = scanner

    def execute(self, decision: PolicyDecision, finding: dict) -> dict[str, Any]:
        """Dispatch the decision's actions; never raises."""
        results: dict[str, Any] = {}
        for action in self._execution_order(decision.actions):
            try:
                results[action.value] = self._dispatch(action, decision, finding, results)
            except Exception as exc:  # executor must never raise
                log.warning("remediation action %s failed on %s: %s", action.value, finding.get("path"), exc)
                results[action.value] = {"success": False, "detail": f"error: {exc}"}
        return results

    @classmethod
    def _execution_order(cls, actions: list[Action]) -> list[Action]:
        """Return *actions* in execution order, dropping duplicates.

        The policy emits the canonical order already; this keeps a hand-built
        :class:`PolicyDecision` (a test, the API, a future caller) from
        reintroducing the quarantine-before-clean regression.
        """
        unique = list(dict.fromkeys(actions))
        return [action for action in cls._ORDER if action in unique] + [
            action for action in unique if action not in cls._ORDER
        ]

    def _dispatch(
        self,
        action: Action,
        decision: PolicyDecision,
        finding: dict,
        results: dict[str, Any],
    ) -> dict[str, Any]:
        if action is Action.LOG:
            return {"success": True, "detail": "log-only: finding persistence is the caller's responsibility"}
        if action is Action.CLEAN:
            return self._clean(finding)
        if action is Action.QUARANTINE:
            return self._quarantine(decision, finding, results)
        if action is Action.PATCH_WORDPRESS:
            return self._patch_wordpress(finding)
        if action is Action.KILL_PROCESS:
            return self._kill_process(finding)
        return {"success": False, "detail": f"unknown action: {action}"}

    # --- file-mutating actions ---

    def _clean(self, finding: dict) -> dict[str, Any]:
        """Excise injections in place, then verify by re-scanning the file."""
        path = Path(str(finding["path"]))
        if self._cleaner is None:
            log.info("clean skipped for %s: no cleaner configured", path)
            return {"success": False, "detail": "skipped: no cleaner configured"}
        if self._dry_run:
            return {"success": True, "detail": f"dry-run: would clean {path}"}
        if not path.is_file():
            # Quarantine already moved it (or it vanished): cleaning a path that
            # does not exist used to "succeed" with 0 spans removed.
            return {
                "success": False,
                "detail": f"skipped: {path} does not exist (nothing to clean in place)",
                "verified": False,
            }

        from pillar.remediation.cleaner import detect_injections

        try:
            raw = path.read_bytes()
        except OSError as exc:
            return {"success": False, "detail": f"cannot read {path}: {exc}", "verified": False}
        injections = detect_injections(raw.decode("utf-8", errors="surrogateescape"))
        if not injections:
            return {
                "success": False,
                "detail": f"not cleanable: no injectable spans found in {path}",
                "verified": False,
            }

        result = self._cleaner.clean_file(path, injections)
        removed = getattr(result, "removed_bytes", 0) or 0
        if not getattr(result, "success", False):
            error = getattr(result, "error", None) or "cleaner reported failure"
            log.warning("clean failed for %s: %s", path, error)
            return {
                "success": False,
                "detail": f"clean failed for {path}: {error}",
                "removed": removed,
                "verified": False,
            }
        if not path.is_file():
            return {
                "success": False,
                "detail": f"clean failed: {path} disappeared while cleaning",
                "removed": removed,
                "verified": False,
            }
        if removed <= 0:
            # A successful cleaner call that removed nothing is a no-op, not a
            # remediation.  Never report it as success.
            return {
                "success": False,
                "detail": f"clean was a no-op for {path} (0 byte(s) removed)",
                "removed": 0,
                "verified": False,
            }

        malicious, reasons = self._verify(path)
        if malicious:
            log.warning("clean insufficient for %s: still malicious after %d byte(s) removed", path, removed)
            return {
                "success": False,
                "detail": (
                    f"cleaned {path} ({removed} byte(s) removed) but it is still "
                    f"malicious: {'; '.join(reasons) or 'unchanged verdict'}"
                ),
                "removed": removed,
                "verified": False,
                "reasons": reasons,
            }
        return {
            "success": True,
            "detail": f"cleaned {path} ({removed} byte(s) removed); verified clean by re-scan",
            "removed": removed,
            "verified": True,
        }

    def _verify(self, path: Path) -> tuple[bool, list[str]]:
        """Re-scan *path*; return ``(still_malicious, reasons)``."""
        if self._scanner is not None:
            try:
                verdict = self._scanner.scan_file(path).verdict
            except Exception as exc:  # a verification failure is not a clean file
                log.warning("re-scan failed for %s: %s", path, exc)
                return True, [f"re-scan failed: {exc}"]
            malicious = verdict is Verdict.MALICIOUS
            return malicious, [] if not malicious else [f"verdict {verdict.value}"]
        # No scanner wired: verify with the same detection the cleaner used.
        from pillar.remediation.cleaner import detect_injections

        try:
            raw = path.read_bytes()
        except OSError as exc:
            return True, [f"cannot re-read {path}: {exc}"]
        remaining = detect_injections(raw.decode("utf-8", errors="surrogateescape"))
        if remaining:
            return True, [f"injections remain: {', '.join(sorted({i.rule_id for i in remaining}))}"]
        return False, []

    def _quarantine(
        self,
        decision: PolicyDecision,
        finding: dict,
        results: dict[str, Any],
    ) -> dict[str, Any]:
        """Quarantine the file -- the fallback for anything not cleaned in place."""
        path = Path(str(finding["path"]))
        clean_result = results.get(Action.CLEAN.value)
        if isinstance(clean_result, dict) and clean_result.get("verified"):
            return {
                "success": True,
                "detail": f"skipped: {path} was cleaned and verified in place (no quarantine needed)",
                "quarantined": False,
            }
        if self._dry_run:
            return {
                "success": True,
                "detail": f"dry-run: would quarantine {path}",
                "quarantined": False,
            }
        if not path.exists():
            reason = "clean reported success" if clean_result is None else "it no longer exists"
            return {
                "success": False,
                "detail": f"cannot quarantine {path}: {reason}",
                "quarantined": False,
            }
        record = self._vault.quarantine(
            path,
            finding.get("sha256") or "",
            decision.verdict,
            [str(reason) for reason in finding.get("reasons", [])],
            finding.get("owner"),
        )
        dest = getattr(record, "quarantine_path", "?")
        log.info("quarantined %s -> %s", path, dest)
        return {
            "success": True,
            "detail": f"quarantined {path} -> {dest}",
            "quarantined": True,
        }

    # --- non-file actions ---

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
