"""Tests for the policy engine and remediation executor."""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.remediation.policy import Action, PolicyDecision, PolicyEngine, RemediationExecutor
from pillar.scanner.pipeline import ScanResult, Verdict


def _scan(verdict: Verdict, path: str = "/home/user/public_html/evil.php") -> ScanResult:
    return ScanResult(path=path, verdict=verdict, reasons=["test reason"])


def _finding(path: str = "/home/user/public_html/evil.php") -> dict:
    return {"path": path, "sha256": "a" * 64, "reasons": ["test reason"], "owner": "user"}


class TestDetectOnlyMode:
    def test_detect_only_logs_even_for_malicious(self):
        engine = PolicyEngine(mode="detect-only")
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        assert decision.actions == [Action.LOG]
        assert decision.notify is True
        assert decision.verdict == "malicious"

    def test_detect_only_suspicious_logs_without_notify(self):
        engine = PolicyEngine(mode="detect-only")
        decision = engine.decide(_scan(Verdict.SUSPICIOUS))
        assert decision.actions == [Action.LOG]
        assert decision.notify is False

    def test_detect_only_clean_logs_without_notify(self):
        engine = PolicyEngine(mode="detect-only")
        decision = engine.decide(_scan(Verdict.CLEAN))
        assert decision.actions == [Action.LOG]
        assert decision.notify is False


class TestActiveModeMatrix:
    def test_malicious_triggers_full_remediation(self):
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        assert decision.actions == [
            Action.QUARANTINE,
            Action.CLEAN,
            Action.PATCH_WORDPRESS,
            Action.KILL_PROCESS,
        ]
        assert decision.notify is True

    def test_suspicious_logs_and_notifies(self):
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.SUSPICIOUS))
        assert decision.actions == [Action.LOG]
        assert decision.notify is True

    def test_clean_logs_without_notify(self):
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.CLEAN))
        assert decision.actions == [Action.LOG]
        assert decision.notify is False


class TestPerUserOverride:
    def test_per_user_detect_only_inside_active_server(self):
        engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner="careful")
        assert decision.actions == [Action.LOG]
        assert decision.notify is True

    def test_per_user_active_inside_detect_only_server(self):
        engine = PolicyEngine(mode="detect-only", per_user={"trusted": "active"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner="trusted")
        assert Action.QUARANTINE in decision.actions
        assert decision.notify is True

    def test_other_users_fall_back_to_server_mode(self):
        engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner="someoneelse")
        assert decision.actions[0] is Action.QUARANTINE

    def test_none_owner_uses_server_mode(self):
        engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner=None)
        assert decision.actions[0] is Action.QUARANTINE


class TestExplain:
    def test_explain_active_malicious(self):
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        line = engine.explain(decision)
        assert "[malicious]" in line
        assert "quarantine" in line
        assert "notify" in line

    def test_explain_detect_only_silent(self):
        engine = PolicyEngine(mode="detect-only")
        decision = engine.decide(_scan(Verdict.CLEAN))
        line = engine.explain(decision)
        assert "[clean]" in line
        assert "silent" in line
        assert "log" in line


class _RecordingVault:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def quarantine(self, path, sha256, verdict, reasons, owner=None):
        self.calls.append({"path": path, "sha256": sha256, "verdict": verdict, "reasons": reasons, "owner": owner})
        return f"record-for-{path}"


class _ExplodingVault:
    def quarantine(self, *args, **kwargs):
        raise AssertionError("vault.quarantine must not be called in dry-run")


class _ExplodingCleaner:
    def clean_file(self, path, injections):
        raise RuntimeError("cleaner exploded")


class _RecordingCleaner:
    def __init__(self) -> None:
        self.cleaned: list = []

    def clean_file(self, path, injections):
        self.cleaned.append(path)
        return "ok"


class TestExecutorDryRun:
    def test_dry_run_makes_no_vault_calls(self):
        vault = _ExplodingVault()
        executor = RemediationExecutor(vault, dry_run=True)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.QUARANTINE], notify=True, reason="test")
        results = executor.execute(decision, _finding())
        assert results["quarantine"]["success"] is True
        assert "dry-run" in results["quarantine"]["detail"]

    def test_dry_run_reports_planned_clean(self):
        cleaner = _ExplodingCleaner()
        executor = RemediationExecutor(_ExplodingVault(), cleaner=cleaner, dry_run=True)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="test")
        results = executor.execute(decision, _finding())
        assert results["clean"]["success"] is True
        assert "dry-run" in results["clean"]["detail"]


class TestExecutorDispatch:
    def test_quarantine_dispatched_on_active_mode(self):
        vault = _RecordingVault()
        engine = PolicyEngine(mode="active")
        executor = RemediationExecutor(vault, dry_run=False)  # type: ignore[arg-type]
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        results = executor.execute(decision, _finding())
        assert results["quarantine"]["success"] is True
        assert len(vault.calls) == 1
        call = vault.calls[0]
        assert Path(call["path"]) == Path("/home/user/public_html/evil.php")
        assert call["sha256"] == "a" * 64
        assert call["verdict"] == "malicious"
        assert call["owner"] == "user"

    def test_cleaner_exception_recorded_without_raising(self):
        vault = _RecordingVault()
        executor = RemediationExecutor(vault, cleaner=_ExplodingCleaner(), dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="test")
        results = executor.execute(decision, _finding())
        assert results["clean"]["success"] is False
        assert "cleaner exploded" in results["clean"]["detail"]

    def test_clean_skipped_when_cleaner_is_none(self):
        executor = RemediationExecutor(_RecordingVault(), cleaner=None, dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="test")
        results = executor.execute(decision, _finding())
        assert results["clean"]["success"] is False
        assert "no cleaner configured" in results["clean"]["detail"]

    def test_log_action_records_without_side_effects(self):
        executor = RemediationExecutor(_ExplodingVault(), dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="suspicious", actions=[Action.LOG], notify=True, reason="test")
        results = executor.execute(decision, _finding())
        assert results["log"]["success"] is True


def test_decision_is_dataclass():
    decision = PolicyDecision(verdict="clean", actions=[Action.LOG], notify=False, reason="r")
    assert decision.verdict == "clean"
    assert decision.actions == [Action.LOG]


def test_action_values():
    assert Action.LOG.value == "log"
    assert Action.QUARANTINE.value == "quarantine"
    assert Action.CLEAN.value == "clean"
    assert Action.PATCH_WORDPRESS.value == "patch_wordpress"
    assert Action.KILL_PROCESS.value == "kill_process"


def test_engine_defaults_to_detect_only():
    engine = PolicyEngine()
    decision = engine.decide(_scan(Verdict.MALICIOUS))
    assert decision.actions == [Action.LOG]


@pytest.mark.parametrize("mode", ["detect-only", "active"])
def test_all_verdicts_produce_a_decision(mode: str):
    engine = PolicyEngine(mode=mode)  # type: ignore[arg-type]
    for verdict in Verdict:
        decision = engine.decide(_scan(verdict))
        assert decision.actions
        assert isinstance(decision.reason, str) and decision.reason
