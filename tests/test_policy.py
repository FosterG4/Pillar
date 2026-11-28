"""Tests for the policy engine and remediation executor.

The ordering tests here are deliberately strict: the original bug was an
action *order* problem (quarantine before clean) that fakes hid, so every test
below that involves a file asserts against real filesystem state.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.findings_db import FindingsDB
from pillar.remediation.cleaner import InjectionCleaner
from pillar.remediation.policy import Action, PolicyDecision, PolicyEngine, RemediationExecutor
from pillar.remediation.quarantine import QuarantineVault
from pillar.scanner.pipeline import ScanResult, Verdict

#: An excisable injection: the heuristic rule matches exactly this prefix.
INJECTION = "eval(gzinflate("
PHP_TAIL = "\n<?php echo 'tail'; ?>\n"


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
    def test_malicious_cleans_before_it_quarantines(self):
        """P0-2: quarantine is the fallback, so CLEAN must come first."""
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        assert decision.actions == [
            Action.LOG,
            Action.CLEAN,
            Action.QUARANTINE,
            Action.PATCH_WORDPRESS,
            Action.KILL_PROCESS,
        ]
        assert decision.actions.index(Action.CLEAN) < decision.actions.index(Action.QUARANTINE)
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
        assert Action.CLEAN in decision.actions
        assert Action.QUARANTINE in decision.actions
        assert decision.notify is True

    def test_other_users_fall_back_to_server_mode(self):
        engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner="someoneelse")
        assert decision.actions[0] is Action.LOG
        assert decision.actions[1] is Action.CLEAN

    def test_none_owner_uses_server_mode(self):
        engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
        decision = engine.decide(_scan(Verdict.MALICIOUS), owner=None)
        assert decision.actions[1] is Action.CLEAN


class TestExplain:
    def test_explain_active_malicious(self):
        engine = PolicyEngine(mode="active")
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        line = engine.explain(decision)
        assert "[malicious]" in line
        assert "quarantine" in line
        assert "clean" in line
        assert "notify" in line

    def test_explain_detect_only_silent(self):
        engine = PolicyEngine(mode="detect-only")
        decision = engine.decide(_scan(Verdict.CLEAN))
        line = engine.explain(decision)
        assert "[clean]" in line
        assert "silent" in line
        assert "log" in line


# ---------------------------------------------------------------------------
# Executor: unit-level guards for the P0-2 ordering bug
# ---------------------------------------------------------------------------


class _FakeRecord:
    quarantine_path = "/vault/aa/record"


class _RecordingVault:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def quarantine(self, path, sha256, verdict, reasons, owner=None):
        self.calls.append({"path": str(path), "sha256": sha256, "verdict": verdict, "reasons": reasons, "owner": owner})
        return _FakeRecord()


class _ExplodingVault:
    def quarantine(self, *args, **kwargs):
        raise AssertionError("vault.quarantine must not be called")


class _ExplodingCleaner:
    def clean_file(self, path, injections):
        raise RuntimeError("cleaner exploded")


class _NoopCleaner:
    """Reports success while removing nothing -- the shape of the original bug."""

    def clean_file(self, path, injections):
        class _Result:
            success = True
            removed_bytes = 0
            error = None

        return _Result()


class _RealCleanerNop:
    """A cleaner that claims success but leaves the file untouched."""

    def clean_file(self, path, injections):
        from pillar.remediation.cleaner import CleanResult

        return CleanResult(Path(path), 0, None, True, None)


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


class TestExecutionOrder:
    def test_clean_runs_before_quarantine_even_if_decision_lists_it_last(self, tmp_path):
        """A hand-built decision must not resurrect the quarantine-first order."""
        target = tmp_path / "index.php"
        target.write_text("<?php echo 'ok'; ?>" + INJECTION + PHP_TAIL)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=InjectionCleaner(), dry_run=False)
        # Quarantine listed BEFORE clean: the executor must still clean first.
        decision = PolicyDecision(
            verdict="malicious",
            actions=[Action.QUARANTINE, Action.CLEAN],
            notify=True,
            reason="hand-built",
        )
        results = executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert results["clean"]["success"] is True
        assert results["clean"]["verified"] is True
        assert results["quarantine"]["quarantined"] is False
        assert target.is_file(), "the cleaned file must stay in the web root"
        assert INJECTION not in target.read_text()
        assert list((tmp_path / "vault").rglob("*")) == []

    def test_quarantine_skipped_when_clean_verified(self, tmp_path):
        target = tmp_path / "index.php"
        target.write_text("<?php echo 'ok'; ?>" + INJECTION + PHP_TAIL)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=InjectionCleaner(), dry_run=False)
        decision = PolicyDecision(
            verdict="malicious", actions=[Action.CLEAN, Action.QUARANTINE], notify=True, reason="t"
        )
        results = executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert results["quarantine"]["success"] is True
        assert results["quarantine"]["quarantined"] is False
        assert "cleaned and verified in place" in results["quarantine"]["detail"]
        assert target.is_file()

    def test_clean_first_when_quarantine_would_have_removed_the_file(self, tmp_path):
        """The exact lead reproduction: file must not be deleted by quarantine."""
        target = tmp_path / "public_html" / "index.php"
        target.parent.mkdir()
        target.write_text("<?php echo 'legit'; ?>" + INJECTION + PHP_TAIL)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=InjectionCleaner(), dry_run=False)
        decision = PolicyDecision(
            verdict="malicious", actions=[Action.CLEAN, Action.QUARANTINE], notify=True, reason="t"
        )
        executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert target.is_file(), "FILE WAS DELETED: quarantine ran before clean"
        assert target.read_text() == "<?php echo 'legit'; ?>" + PHP_TAIL


class TestCleanResultHonesty:
    def test_zero_bytes_removed_is_not_success(self, tmp_path):
        """A no-op clean must never be reported as success."""
        target = tmp_path / "index.php"
        target.write_text("<?php echo 'ok'; ?>" + INJECTION + PHP_TAIL)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=_RealCleanerNop(), dry_run=False)
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=True, reason="t")
        results = executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert results["clean"]["success"] is False
        assert "no-op" in results["clean"]["detail"]

    def test_zero_removed_with_missing_file_is_not_success(self, tmp_path):
        """The original bug: success reported for a file that no longer exists."""
        target = tmp_path / "gone.php"
        target.write_text("<?php echo 'ok'; ?>" + INJECTION + PHP_TAIL)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=_NoopCleaner(), dry_run=False)
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="t")
        results = executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert results["clean"]["success"] is False

    def test_clean_missing_file_is_refused(self, tmp_path):
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=InjectionCleaner(), dry_run=False)
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="t")
        results = executor.execute(decision, {"path": str(tmp_path / "nope.php"), "sha256": "", "reasons": []})
        assert results["clean"]["success"] is False
        assert "does not exist" in results["clean"]["detail"]

    def test_not_cleanable_file_fails_clean_then_quarantines_in_full_run(self, tmp_path):
        """Nothing injectable -> clean fails honestly -> quarantine is the fallback."""
        target = tmp_path / "public_html" / "shell.php"
        target.parent.mkdir()
        # A file the scanner can condemn (e.g. an intel hash match) but that has
        # no excisable heuristic span: the injection cleaner has nothing to cut.
        target.write_text("<?php\n$x = 'a';\necho $x;\n")
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"))
        executor = RemediationExecutor(vault, cleaner=InjectionCleaner(), dry_run=False)
        decision = PolicyDecision(
            verdict="malicious", actions=[Action.CLEAN, Action.QUARANTINE], notify=True, reason="t"
        )
        results = executor.execute(decision, {"path": str(target), "sha256": "", "reasons": []})
        assert results["clean"]["success"] is False
        assert "not cleanable" in results["clean"]["detail"]
        assert results["quarantine"]["success"] is True
        assert results["quarantine"]["quarantined"] is True
        assert not target.exists()


class TestExecutorDispatch:
    def test_quarantine_dispatched_on_active_mode(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(b"<?php shell_exec($_GET['c']); ?>")
        vault = _RecordingVault()
        engine = PolicyEngine(mode="active")
        executor = RemediationExecutor(vault, cleaner=None, dry_run=False)  # type: ignore[arg-type]
        decision = engine.decide(_scan(Verdict.MALICIOUS))
        results = executor.execute(decision, _finding(str(target)))
        assert results["quarantine"]["success"] is True
        assert results["quarantine"]["quarantined"] is True
        assert len(vault.calls) == 1
        call = vault.calls[0]
        assert Path(call["path"]) == target
        assert call["sha256"] == "a" * 64
        assert call["verdict"] == "malicious"
        assert call["owner"] == "user"

    def test_quarantine_refused_when_file_vanished(self, tmp_path):
        vault = _RecordingVault()
        executor = RemediationExecutor(vault, cleaner=None, dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.QUARANTINE], notify=True, reason="t")
        results = executor.execute(decision, _finding(str(tmp_path / "missing.php")))
        assert results["quarantine"]["success"] is False
        assert "cannot quarantine" in results["quarantine"]["detail"]
        assert vault.calls == []

    def test_cleaner_exception_recorded_without_raising(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_text("<?php echo 'ok'; ?>" + INJECTION + PHP_TAIL)
        vault = _RecordingVault()
        executor = RemediationExecutor(vault, cleaner=_ExplodingCleaner(), dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="test")
        results = executor.execute(decision, _finding(str(target)))
        assert results["clean"]["success"] is False
        assert "cleaner exploded" in results["clean"]["detail"]

    def test_clean_skipped_when_cleaner_is_none(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_text("<?php echo 'ok'; ?>")
        executor = RemediationExecutor(_RecordingVault(), cleaner=None, dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="malicious", actions=[Action.CLEAN], notify=False, reason="test")
        results = executor.execute(decision, _finding(str(target)))
        assert results["clean"]["success"] is False
        assert "no cleaner configured" in results["clean"]["detail"]

    def test_log_action_records_without_side_effects(self):
        executor = RemediationExecutor(_ExplodingVault(), dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(verdict="suspicious", actions=[Action.LOG], notify=True, reason="test")
        results = executor.execute(decision, _finding())
        assert results["log"]["success"] is True

    def test_duplicate_actions_execute_once(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(b"<?php shell_exec($_GET['c']); ?>")
        vault = _RecordingVault()
        executor = RemediationExecutor(vault, cleaner=None, dry_run=False)  # type: ignore[arg-type]
        decision = PolicyDecision(
            verdict="malicious",
            actions=[Action.QUARANTINE, Action.QUARANTINE, Action.LOG],
            notify=True,
            reason="t",
        )
        results = executor.execute(decision, _finding(str(target)))
        assert len(vault.calls) == 1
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
