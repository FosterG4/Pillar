"""End-to-end remediation tests: real Scanner -> PolicyEngine -> Executor -> vault.

No fakes here on purpose.  The P0-2 bug ("a clean index.php is deleted from the
web root and the log claims success") was invisible to unit tests full of
stub cleaners and stub vaults: every collaborator returned a happy value while
the file was already gone.  These tests build the real object graph against a
real temp directory and assert on the bytes on disk.

The chain exercised is exactly the one ``pillar scan --mode active`` builds::

    Scanner (real IntelCache) -> PolicyEngine -> RemediationExecutor
        -> InjectionCleaner (real) -> QuarantineVault (real) -> FindingsDB (real)

Files are synthetic (an ``eval(gzinflate(...))`` prefix the heuristics treat as
a high-severity injection), never real malware.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from pillar.findings_db import FindingsDB
from pillar.intel.cache import IntelCache
from pillar.remediation.cleaner import InjectionCleaner
from pillar.remediation.policy import Action, PolicyEngine, RemediationExecutor
from pillar.remediation.quarantine import QuarantineRecord, QuarantineVault
from pillar.scanner.pipeline import Scanner, ScanResult, Verdict

#: Two independent, excisable high-severity injection spans.
#:
#: The scanner's additive-evidence policy (P0-4) calls a file MALICIOUS from
#: heuristics only when at least two *distinct* high-severity injection rules
#: fire; a single hit is at most SUSPICIOUS.  Both spans below are matched by
#: the same rules the cleaner excises (PHP_EVAL_CHAIN, PHP_SHELL_EXEC), so this
#: fixture drives the real heuristic path to MALICIOUS and back to CLEAN --
#: without routing around the heuristics via an intel hash.
INJECTION = "eval(gzinflate("
INJECTION_TWO = "shell_exec($_GET['cmd'])"
LEGIT_HEAD = "<?php\necho 'hello from the real index';\n"
LEGIT_TAIL = "\n\ninclude 'footer.php';\n"

INJECTED_FILE = (
    LEGIT_HEAD
    + INJECTION
    + "base64_decode('AAAA')));\n"
    + "echo "
    + INJECTION_TWO
    + ";\n"
    + LEGIT_TAIL
)
CLEAN_FILE = LEGIT_HEAD + LEGIT_TAIL

#: A webshell the scanner condemns but the injection cleaner cannot excise:
#: an intel hash match (see ``_stack(known_bad=...)``) with no heuristic span.
UNCLEANABLE_FILE = "<?php\n$a = 1;\necho $a;\n"


class _Stack:
    """The real, fully wired remediation stack under a temp directory."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.web_root = root / "home" / "alice" / "public_html"
        self.web_root.mkdir(parents=True)
        self.db_path = root / "pillar.db"
        self.db = FindingsDB(self.db_path)
        self.cache = IntelCache(self.db_path)
        self.backup_dir = root / "backups"
        self.scanner = Scanner(self.cache)
        self.engine = PolicyEngine(mode="active")
        self.cleaner = InjectionCleaner(backup_dir=self.backup_dir)
        self.vault = QuarantineVault(self.vault_dir, self.db, allowed_roots=[root])
        self.executor = RemediationExecutor(
            vault=self.vault,
            cleaner=self.cleaner,
            dry_run=False,
        )

    @property
    def vault_dir(self) -> Path:
        return self.root / "quarantine"

    def write(self, name: str, content: str = INJECTED_FILE) -> Path:
        """Write a file into the fake web root the way cPanel would have it.

        Bytes are written explicitly: ``write_text`` would translate ``\\n`` to
        ``\\r\\n`` on Windows and the byte-for-byte assertions below would fail
        for a reason unrelated to the remediation logic.
        """
        path = self.web_root / name
        path.write_bytes(content.encode("utf-8"))
        return path

    def add_known_bad_hash(self, path: Path) -> str:
        """Register the file's sha256 in intel so the real Scanner flags it."""
        import hashlib

        from pillar.intel.cache import Indicator

        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        self.cache.upsert_many([Indicator(value=sha, itype="sha256", source="test")])
        return sha

    def scan_and_remediate(self, path: Path) -> tuple[ScanResult, dict]:
        """Full active-mode cycle: scan, decide, execute -- as the CLI does."""
        result = self.scanner.scan_file(path)
        owner = "alice"
        decision = self.engine.decide(result, owner=owner)
        outcome = self.executor.execute(
            decision,
            {"path": str(path), "sha256": "", "reasons": result.reasons, "owner": owner},
        )
        return result, outcome


@pytest.fixture()
def stack(tmp_path: Path) -> _Stack:
    return _Stack(tmp_path)


class TestInjectableFileIsCleanedInPlace:
    def test_injected_file_is_cleaned_and_survives(self, stack: _Stack):
        """The lead's reproduction, inverted: the file must still be in the web root."""
        target = stack.write("index.php")

        scan, outcome = stack.scan_and_remediate(target)

        # Two independent high-severity injection rules fired: that is the
        # additive-evidence threshold for MALICIOUS (P0-4).
        assert set(scan.heuristic_hits) == {"PHP_EVAL_CHAIN", "PHP_SHELL_EXEC"}, scan.heuristic_hits
        assert scan.verdict is Verdict.MALICIOUS, scan.reasons
        assert Action.CLEAN in [Action(a) for a in outcome]
        assert outcome["clean"]["success"] is True, outcome["clean"]
        assert outcome["clean"]["verified"] is True
        assert outcome["quarantine"]["quarantined"] is False

        # The bug: the file was moved to the vault by quarantine before cleaning.
        assert target.is_file(), "FILE STILL IN WEB ROOT: False -- quarantine ran before clean"
        content = target.read_text(encoding="utf-8")
        assert INJECTION not in content, "the first injection must be gone"
        assert INJECTION_TWO not in content, "the second injection must be gone"
        assert "eval(" not in content, "no part of the injected call may survive"
        assert "shell_exec(" not in content, "no part of the injected call may survive"
        assert "hello from the real index" in content, "the legitimate code must survive"
        assert "include 'footer.php';" in content, "the legitimate tail must survive"
        assert content.startswith(LEGIT_HEAD), content

    def test_qurantine_vault_stays_empty_when_clean_succeeds(self, stack: _Stack):
        target = stack.write("index.php")
        stack.scan_and_remediate(target)
        assert list(stack.vault_dir.rglob("*")) == []
        assert stack.db.list_quarantine_records(include_restored=True) == []

    def test_no_finding_claims_success_for_a_deleted_file(self, stack: _Stack):
        """A no-op must never be success=True: assert the result is truthful."""
        target = stack.write("index.php")
        _scan, outcome = stack.scan_and_remediate(target)
        for action, result in outcome.items():
            if result["success"] and action == "clean":
                assert "0 byte(s) removed" not in result["detail"]
                assert target.is_file()

    def test_backup_of_the_infected_bytes_is_kept(self, stack: _Stack):
        target = stack.write("index.php")
        stack.scan_and_remediate(target)
        # The backup dir also holds a .sha256 sidecar; only payloads count.
        backups = [p for p in stack.backup_dir.glob("index.php.orig-*") if not p.name.endswith(".sha256")]
        assert len(backups) == 1, backups
        backed_up = backups[0].read_text(encoding="utf-8")
        assert INJECTION in backed_up
        assert INJECTION_TWO in backed_up

    def test_cleaned_file_is_no_longer_malicious_on_a_fresh_scan(self, stack: _Stack):
        target = stack.write("index.php")
        stack.scan_and_remediate(target)
        # Not merely "not malicious": with both injections excised neither
        # heuristic signal may fire again.
        rescan = stack.scanner.scan_file(target)
        assert rescan.verdict is Verdict.CLEAN, rescan.reasons
        assert rescan.heuristic_hits == []

    def test_a_second_pass_finds_nothing_to_do(self, stack: _Stack):
        """Once clean, a second active-mode pass is log-only: no mutation at all."""
        target = stack.write("index.php")
        stack.scan_and_remediate(target)
        cleaned_bytes = target.read_bytes()

        scan, outcome = stack.scan_and_remediate(target)
        assert scan.verdict is Verdict.CLEAN
        assert list(outcome) == ["log"], outcome
        assert outcome["log"]["success"] is True
        assert target.read_bytes() == cleaned_bytes, "a clean file must not be touched again"
        assert list(stack.vault_dir.rglob("*")) == []


class TestUncleanableFileFallsBackToQuarantine:
    def test_file_with_no_excisable_span_is_quarantined(self, stack: _Stack):
        """Clean fails honestly; quarantine -- the fallback -- removes the file."""
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stack.add_known_bad_hash(target)

        scan, outcome = stack.scan_and_remediate(target)

        assert scan.verdict is Verdict.MALICIOUS
        assert outcome["clean"]["success"] is False
        assert "not cleanable" in outcome["clean"]["detail"]
        assert outcome["quarantine"]["success"] is True
        assert outcome["quarantine"]["quarantined"] is True
        assert not target.exists(), "an uncleanable malicious file must leave the web root"

        records = stack.db.list_quarantine_records()
        assert len(records) == 1
        record = records[0]
        assert record.original_path == str(target)
        assert Path(record.quarantine_path).read_bytes() == UNCLEANABLE_FILE.encode()

    def test_quarantine_records_are_listable_and_restorable(self, stack: _Stack):
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stack.add_known_bad_hash(target)
        stack.scan_and_remediate(target)

        record = stack.db.list_quarantine_records()[0]
        restored = stack.vault.restore(record.id)
        assert restored == target
        assert target.read_text(encoding="utf-8") == UNCLEANABLE_FILE

    def test_clean_is_never_reported_successful_for_a_vanished_file(self, stack: _Stack):
        """Reproduce the old path: quarantine first, then clean the missing path."""
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stack.add_known_bad_hash(target)
        scan = stack.scanner.scan_file(target)
        decision = stack.engine.decide(scan, owner="alice")

        # A caller that still hand-builds the old (buggy) order must be corrected
        # by the executor, and must not produce a success=True no-op.
        decision.actions = [
            Action.QUARANTINE,
            Action.CLEAN,
            Action.PATCH_WORDPRESS,
            Action.KILL_PROCESS,
        ]
        outcome = stack.executor.execute(
            decision, {"path": str(target), "sha256": "", "reasons": scan.reasons, "owner": "alice"}
        )
        if outcome["clean"]["success"]:
            assert "0 byte(s) removed" not in outcome["clean"]["detail"]
            assert "0 span(s) removed" not in outcome["clean"]["detail"]


class TestQuarantineRestoreRoundTrip:
    def test_restore_preserves_bytes_and_mtime(self, stack: _Stack):
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stamp_ns = 1_400_000_000_000_000_000
        os.utime(target, ns=(stamp_ns, stamp_ns))
        stack.add_known_bad_hash(target)

        stack.scan_and_remediate(target)
        # Read through the vault: the extended metadata (uid/gid/mtime/SELinux)
        # is carried in the record sidecar, not in the shared DB schema.
        record = stack.vault.list_records()[0]
        assert record.original_mtime_ns == stamp_ns

        restored = stack.vault.restore(record.id)
        assert restored == target
        assert target.read_bytes() == UNCLEANABLE_FILE.encode()
        assert target.stat().st_mtime_ns == stamp_ns

    @pytest.mark.skipif(sys.platform == "win32", reason="uid/gid do not exist on Windows")
    def test_restore_preserves_uid_and_gid(self, stack: _Stack):
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        before = target.stat()
        stack.add_known_bad_hash(target)
        stack.scan_and_remediate(target)
        record = stack.db.list_quarantine_records()[0]
        assert record.original_uid == before.st_uid
        assert record.original_gid == before.st_gid

        stack.vault.restore(record.id)
        after = target.stat()
        assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)

    def test_restore_preserves_mode(self, stack: _Stack):
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        if os.name != "nt":
            os.chmod(target, 0o640)
        before_mode = target.stat().st_mode
        stack.add_known_bad_hash(target)
        stack.scan_and_remediate(target)
        record = stack.db.list_quarantine_records()[0]

        stack.vault.restore(record.id)
        if os.name != "nt":
            assert stat.S_IMODE(target.stat().st_mode) == 0o640
        else:  # pragma: no cover - Windows has no POSIX mode bits
            assert target.stat().st_mode == before_mode

    def test_round_trip_through_a_fresh_vault_object(self, stack: _Stack):
        """The CLI/API restore runs in another process: reload from disk only."""
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stack.add_known_bad_hash(target)
        stack.scan_and_remediate(target)
        record = stack.db.list_quarantine_records()[0]

        other_db = FindingsDB(stack.db_path)
        other_vault = QuarantineVault(stack.vault_dir, other_db, allowed_roots=[stack.root])
        loaded = other_vault._load_record(record.id)
        assert loaded is not None and loaded.original_mtime_ns is not None
        restored = other_vault.restore(record.id)
        assert restored == target
        assert target.read_text(encoding="utf-8") == UNCLEANABLE_FILE


class TestRestoreRefusesUnsafeTargets:
    def _quarantined(self, stack: _Stack) -> tuple[Path, QuarantineRecord]:
        target = stack.write("shell.php", UNCLEANABLE_FILE)
        stack.add_known_bad_hash(target)
        stack.scan_and_remediate(target)
        return target, stack.db.list_quarantine_records()[0]

    def _tamper(self, stack: _Stack, record: QuarantineRecord, path: str) -> None:
        """Rewrite the DB row *and* the sidecar: only the roots check can catch it."""
        import sqlite3

        conn = sqlite3.connect(stack.db_path)
        conn.execute("UPDATE quarantine SET original_path = ? WHERE id = ?", (path, record.id))
        conn.commit()
        conn.close()
        sidecar = Path(f"{record.quarantine_path}.meta.json")
        data = json.loads(sidecar.read_text(encoding="utf-8"))
        data["original_path"] = path
        sidecar.write_text(json.dumps(data), encoding="utf-8")

    def test_restore_refuses_a_path_outside_the_allowed_roots(self, stack: _Stack):
        _target, record = self._quarantined(stack)
        outside = stack.root.parent / "outside-web-roots" / "evil.php"
        self._tamper(stack, record, str(outside))

        with pytest.raises(ValueError, match="outside the allowed roots"):
            stack.vault.restore(record.id)
        assert not outside.exists()
        assert Path(record.quarantine_path).is_file()

    def test_restore_refuses_a_db_edit_that_disagrees_with_the_sidecar(self, stack: _Stack):
        """A DB-only edit is caught even when the new path is inside the roots."""
        _target, record = self._quarantined(stack)
        elsewhere = stack.web_root / "other.php"
        import sqlite3

        conn = sqlite3.connect(stack.db_path)
        conn.execute("UPDATE quarantine SET original_path = ? WHERE id = ?", (str(elsewhere), record.id))
        conn.commit()
        conn.close()

        with pytest.raises(ValueError, match="does not match its metadata sidecar"):
            stack.vault.restore(record.id)
        assert not elsewhere.exists()

    def test_restore_refuses_a_symlinked_parent(self, stack: _Stack):
        _target, record = self._quarantined(stack)
        outside_dir = stack.root / "elsewhere"
        outside_dir.mkdir()
        link = stack.root / "webroot-link"
        try:
            os.symlink(outside_dir, link, target_is_directory=True)
        except (OSError, NotImplementedError):  # pragma: no cover - unprivileged Windows
            pytest.skip("symlinks are unavailable on this host")
        self._tamper(stack, record, str(link / "evil.php"))

        with pytest.raises(ValueError, match="symlink"):
            stack.vault.restore(record.id)
        assert not (outside_dir / "evil.php").exists()

    def test_refused_restore_leaves_the_record_restorable(self, stack: _Stack):
        _target, record = self._quarantined(stack)
        self._tamper(stack, record, str(stack.root.parent / "nope" / "evil.php"))
        with pytest.raises(ValueError):
            stack.vault.restore(record.id)
        # Fix the row (and sidecar); the payload must still be there and usable.
        self._tamper(stack, record, record.original_path)
        restored = stack.vault.restore(record.id)
        assert restored.is_file()


class TestFullActiveModeDecision:
    def test_active_mode_decision_order_is_clean_first(self, stack: _Stack):
        target = stack.write("index.php")
        scan = stack.scanner.scan_file(target)
        assert scan.verdict is Verdict.MALICIOUS, scan.reasons
        decision = stack.engine.decide(scan, owner="alice")
        assert decision.actions == [
            Action.LOG,
            Action.CLEAN,
            Action.QUARANTINE,
            Action.PATCH_WORDPRESS,
            Action.KILL_PROCESS,
        ]

    def test_a_single_high_signal_is_suspicious_and_never_touched(self, stack: _Stack):
        """P0-4 boundary, observed through the remediation layer.

        One high-severity injection rule is not enough to call a file malicious,
        so active mode must leave it entirely alone: no clean, no quarantine.
        This is the case the old fixture silently became, and it is the exact
        scenario where an over-eager policy would delete a customer file.
        """
        target = stack.write("index.php", LEGIT_HEAD + INJECTION + "base64_decode('AAAA')));" + LEGIT_TAIL)
        scan = stack.scanner.scan_file(target)
        assert scan.heuristic_hits == ["PHP_EVAL_CHAIN"]
        assert scan.verdict is Verdict.SUSPICIOUS, scan.reasons

        decision = stack.engine.decide(scan, owner="alice")
        assert decision.actions == [Action.LOG]

        _scan, outcome = stack.scan_and_remediate(target)
        assert list(outcome) == ["log"], outcome
        assert target.read_text(encoding="utf-8") == LEGIT_HEAD + INJECTION + "base64_decode('AAAA')));" + LEGIT_TAIL
        assert list(stack.vault_dir.rglob("*")) == []

    def test_detect_only_mode_never_touches_the_file(self, stack: _Stack):
        target = stack.write("index.php")
        engine = PolicyEngine(mode="detect-only")
        executor = RemediationExecutor(vault=stack.vault, cleaner=stack.cleaner, dry_run=True)
        scan = stack.scanner.scan_file(target)
        decision = engine.decide(scan, owner="alice")
        outcome = executor.execute(
            decision, {"path": str(target), "sha256": "", "reasons": scan.reasons, "owner": "alice"}
        )
        assert outcome["log"]["success"] is True
        assert target.read_text(encoding="utf-8") == INJECTED_FILE
        assert list(stack.vault_dir.rglob("*")) == []
