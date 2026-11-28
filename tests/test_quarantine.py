"""Tests for the quarantine vault: metadata capture/restore and restore safety.

P0-5: the vault used to persist only ``original_mode``.  It now keeps uid, gid,
mtime and the SELinux context (where the platform exposes them) and validates
``original_path`` against an allowed-roots list so a tampered DB row or a
crafted API call cannot write outside the customer web roots.

Ownership assertions are POSIX-only: Windows has no ``os.chown`` and no
per-file uid/gid, so those checks skip there instead of failing.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from pillar.findings_db import FindingsDB
from pillar.remediation.quarantine import (
    DEFAULT_ALLOWED_ROOTS,
    QuarantineError,
    QuarantineRecord,
    QuarantineVault,
)

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="uid/gid do not exist on Windows")


def _vault(tmp_path: Path, allowed_roots=None) -> tuple[QuarantineVault, FindingsDB]:
    db = FindingsDB(tmp_path / "findings.db")
    vault = QuarantineVault(tmp_path / "vault", db, allowed_roots=allowed_roots or [tmp_path])
    return vault, db


def _make_file(path: Path, content: bytes = b"<?php evil(); ?>\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


class TestQuarantineRoundTrip:
    def test_quarantine_moves_bytes_into_the_vault(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "site" / "evil.php")
        record = vault.quarantine(original, "0" * 64, "malicious", ["test reason"])

        assert not original.exists()
        payload = Path(record.quarantine_path)
        assert payload.is_file()
        assert payload.read_bytes() == b"<?php evil(); ?>\n"
        if os.name != "nt":
            assert stat.S_IMODE(payload.stat().st_mode) == 0o000

    def test_restore_puts_the_bytes_back(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "site" / "evil.php")
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        restored = vault.restore(record.id)
        assert restored == original
        assert original.read_bytes() == b"<?php evil(); ?>\n"
        assert not Path(record.quarantine_path).exists()

    def test_sidecar_is_written_next_to_the_payload(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        record = vault.quarantine(original, "0" * 64, "malicious", ["r"])
        meta = Path(f"{record.quarantine_path}.meta.json")
        assert meta.is_file()
        data = json.loads(meta.read_text(encoding="utf-8"))
        assert data["id"] == record.id
        assert data["original_path"] == str(original)
        assert data["original_mtime_ns"] is not None

    def test_sidecar_is_removed_after_restore(self, tmp_path):
        vault, _db = _vault(tmp_path)
        record = vault.quarantine(_make_file(tmp_path / "index.php"), "0" * 64, "malicious", [])
        meta = Path(f"{record.quarantine_path}.meta.json")
        vault.restore(record.id)
        assert not meta.exists()

    def test_list_excludes_restored(self, tmp_path):
        vault, _db = _vault(tmp_path)
        rec = vault.quarantine(_make_file(tmp_path / "a.php"), "0" * 64, "suspicious", [])
        assert len(vault.list_records()) == 1
        vault.restore(rec.id)
        assert vault.list_records() == []
        assert len(vault.list_records(include_restored=True)) == 1

    def test_restore_unknown_id(self, tmp_path):
        vault, _db = _vault(tmp_path)
        with pytest.raises(KeyError):
            vault.restore("nonexistent")

    def test_restore_twice_is_refused(self, tmp_path):
        vault, _db = _vault(tmp_path)
        rec = vault.quarantine(_make_file(tmp_path / "a.php"), "0" * 64, "malicious", [])
        vault.restore(rec.id)
        with pytest.raises(ValueError, match="already restored"):
            vault.restore(rec.id)

    def test_restore_missing_payload_raises(self, tmp_path):
        vault, _db = _vault(tmp_path)
        rec = vault.quarantine(_make_file(tmp_path / "a.php"), "0" * 64, "malicious", [])
        Path(rec.quarantine_path).unlink()
        with pytest.raises(FileNotFoundError):
            vault.restore(rec.id)


class TestOwnershipMetadata:
    def test_metadata_survives_a_database_reload(self, tmp_path):
        """uid/gid/mtime are persisted in the DB, not only in the sidecar.

        Regression: the quarantine table had no columns for these values, so a
        record loaded back from the database lost them and restore put the file
        back owned by whoever ran the restore. On cPanel that leaves the site
        unreadable by PHP-FPM. The in-memory record looked fine, which is why
        this needs to round-trip through the DB.
        """
        vault, db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        stamp_ns = 1_111_222_333_000_000_000
        os.utime(original, ns=(stamp_ns, stamp_ns))
        record = vault.quarantine(original, "0" * 64, "malicious", [])

        reloaded = db.load_quarantine_record(record.id)
        assert reloaded is not None
        assert reloaded.original_mtime_ns == stamp_ns
        if os.name != "nt":
            assert reloaded.original_uid == record.original_uid
            assert reloaded.original_gid == record.original_gid
        listed = db.list_quarantine_records()
        assert listed and listed[0].original_mtime_ns == stamp_ns

    def test_old_database_gains_the_metadata_columns(self, tmp_path):
        """A database created before the columns existed is migrated in place."""
        import sqlite3

        from pillar.findings_db import FindingsDB

        legacy = tmp_path / "legacy.db"
        conn = sqlite3.connect(legacy)
        conn.executescript(
            """
            CREATE TABLE quarantine (
                id TEXT PRIMARY KEY, original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL, sha256 TEXT NOT NULL,
                verdict TEXT NOT NULL, reasons TEXT NOT NULL, owner TEXT,
                quarantined_at INTEGER NOT NULL, restored_at INTEGER,
                original_mode INTEGER NOT NULL DEFAULT 420
            );
            """
        )
        conn.commit()
        conn.close()

        db = FindingsDB(legacy)
        try:
            columns = {
                row[1] for row in db._conn.execute("PRAGMA table_info(quarantine)")
            }
        finally:
            db.close()
        for required in (
            "original_uid",
            "original_gid",
            "original_mtime_ns",
            "selinux_context",
        ):
            assert required in columns, f"{required} missing after migration"

    def test_mode_is_captured_and_restored(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        os.chmod(original, 0o640)
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        if os.name == "nt":  # pragma: no cover - mode bits are not POSIX on Windows
            assert record.original_mode > 0
            return
        assert record.original_mode == 0o640
        vault.restore(record.id)
        assert stat.S_IMODE(original.stat().st_mode) == 0o640

    def test_mtime_is_captured_and_restored(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        stamp_ns = 1_234_567_890_000_000_000  # 2009-02-13T23:31:30Z
        os.utime(original, ns=(stamp_ns, stamp_ns))
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        assert record.original_mtime_ns == stamp_ns
        vault.restore(record.id)
        assert original.stat().st_mtime_ns == stamp_ns

    @POSIX_ONLY
    def test_uid_and_gid_are_captured_and_restored(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        before = original.stat()
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        assert record.original_uid == before.st_uid
        assert record.original_gid == before.st_gid
        vault.restore(record.id)
        after = original.stat()
        assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)

    @POSIX_ONLY
    def test_uid_gid_survive_a_database_round_trip(self, tmp_path):
        """Ownership must come back from persistence, not from object memory."""
        vault, db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        before = original.stat()
        record = vault.quarantine(original, "0" * 64, "malicious", [])

        # A fresh vault over the same DB (as the CLI/API process would build).
        other = QuarantineVault(tmp_path / "vault", db, allowed_roots=[tmp_path])
        loaded = other._load_record(record.id)
        assert loaded is not None
        assert loaded.original_uid == before.st_uid
        assert loaded.original_gid == before.st_gid
        other.restore(record.id)
        after = original.stat()
        assert (after.st_uid, after.st_gid) == (before.st_uid, before.st_gid)

    def test_selinux_context_is_optional_and_never_crashes(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "index.php")
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        # None on Windows / non-SELinux hosts; a string on SELinux hosts.
        assert record.selinux_context is None or isinstance(record.selinux_context, str)
        vault.restore(record.id)
        assert original.is_file()

    def test_record_defaults_keep_old_db_rows_loadable(self):
        """Rows written before P0-5 have none of the new columns."""
        record = QuarantineRecord(
            id="abc",
            original_path="/home/user/public_html/x.php",
            quarantine_path="/vault/ab/abc",
            sha256="0" * 64,
            verdict="malicious",
            reasons=[],
            owner=None,
            quarantined_at=1,
        )
        assert record.original_uid is None
        assert record.original_gid is None
        assert record.original_mtime_ns is None
        assert record.selinux_context is None
        assert record.original_mode == 0o644


class TestRestorePathValidation:
    def _tamper(self, tmp_path: Path, record_id: str, **columns: object) -> None:
        """Rewrite the DB row directly, as a compromised DB/API would."""
        import sqlite3

        conn = sqlite3.connect(tmp_path / "findings.db")
        for column, value in columns.items():
            conn.execute(f"UPDATE quarantine SET {column} = ? WHERE id = ?", (value, record_id))
        conn.commit()
        conn.close()

    def test_restore_refuses_a_path_outside_the_allowed_roots(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "webroot" / "index.php")
        record = vault.quarantine(original, "0" * 64, "malicious", [])
        outside = tmp_path.parent / "attacker-controlled" / "payload.php"

        self._tamper(tmp_path, record.id, original_path=str(outside))
        # Also rewrite the sidecar so only the roots check can catch it.
        meta = Path(f"{record.quarantine_path}.meta.json")
        data = json.loads(meta.read_text(encoding="utf-8"))
        data["original_path"] = str(outside)
        meta.write_text(json.dumps(data), encoding="utf-8")

        with pytest.raises(QuarantineError, match="outside the allowed roots"):
            vault.restore(record.id)
        assert not outside.exists()
        assert Path(record.quarantine_path).is_file(), "a refused restore must not consume the payload"

    def test_restore_refuses_a_symlinked_parent(self, tmp_path):
        vault, _db = _vault(tmp_path)
        original = _make_file(tmp_path / "webroot" / "index.php")
        record = vault.quarantine(original, "0" * 64, "malicious", [])

        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        link_dir = tmp_path / "linkdir"
        try:
            os.symlink(outside_dir, link_dir, target_is_directory=True)
        except (OSError, NotImplementedError):  # pragma: no cover - unprivileged Windows
            pytest.skip("symlinks are unavailable on this host")
        target = link_dir / "payload.php"

        self._tamper(tmp_path, record.id, original_path=str(target))
        with pytest.raises(QuarantineError, match="symlink"):
            vault.restore(record.id)
        assert not (outside_dir / "payload.php").exists()

    def test_restore_refuses_a_relative_path(self, tmp_path):
        vault, _db = _vault(tmp_path)
        record = vault.quarantine(_make_file(tmp_path / "index.php"), "0" * 64, "malicious", [])
        self._tamper(tmp_path, record.id, original_path="relative/payload.php")
        with pytest.raises(QuarantineError, match="not absolute"):
            vault.restore(record.id)

    def test_restore_refuses_a_dotdot_escape(self, tmp_path):
        vault, _db = _vault(tmp_path)
        record = vault.quarantine(_make_file(tmp_path / "index.php"), "0" * 64, "malicious", [])
        escape = str(tmp_path / ".." / "escaped.php")
        self._tamper(tmp_path, record.id, original_path=escape)
        with pytest.raises(QuarantineError, match=r"escapes with '\.\.'"):
            vault.restore(record.id)

    def test_restore_refuses_a_tampered_path_sidecar_mismatch(self, tmp_path):
        """A DB edit must not let the vault write somewhere unexpected."""
        vault, _db = _vault(tmp_path)
        record = vault.quarantine(_make_file(tmp_path / "webroot" / "index.php"), "0" * 64, "malicious", [])
        moved = tmp_path / "webroot" / "other.php"
        self._tamper(tmp_path, record.id, original_path=str(moved))
        with pytest.raises(QuarantineError, match="does not match its metadata sidecar"):
            vault.restore(record.id)
        assert not moved.exists()

    def test_restore_refuses_a_payload_outside_the_vault(self, tmp_path):
        vault, _db = _vault(tmp_path)
        record = vault.quarantine(_make_file(tmp_path / "index.php"), "0" * 64, "malicious", [])
        outside_payload = tmp_path / "elsewhere.bin"
        outside_payload.write_bytes(b"attacker bytes")
        self._tamper(tmp_path, record.id, quarantine_path=str(outside_payload))
        with pytest.raises(QuarantineError, match="outside the vault"):
            vault.restore(record.id)

    def test_default_allowed_roots_cover_cpanel_web_roots(self):
        assert "/home" in DEFAULT_ALLOWED_ROOTS
        assert any(root.startswith("/var/www") for root in DEFAULT_ALLOWED_ROOTS)

    def test_custom_allowed_roots_are_enforced(self, tmp_path):
        root = tmp_path / "home" / "user" / "public_html"
        root.mkdir(parents=True)
        vault = QuarantineVault(tmp_path / "vault", FindingsDB(tmp_path / "db.sqlite"), allowed_roots=[root])
        inside = _make_file(root / "index.php")
        record = vault.quarantine(inside, "0" * 64, "malicious", [])
        assert vault.restore(record.id) == inside

        other = _make_file(tmp_path / "other" / "index.php")
        record2 = vault.quarantine(other, "0" * 64, "malicious", [])
        with pytest.raises(QuarantineError, match="outside the allowed roots"):
            vault.restore(record2.id)

    def test_no_allowed_roots_refuses_everything(self, tmp_path):
        db = FindingsDB(tmp_path / "db.sqlite")
        vault = QuarantineVault(tmp_path / "vault", db, allowed_roots=[])
        record = vault.quarantine(_make_file(tmp_path / "index.php"), "0" * 64, "malicious", [])
        with pytest.raises(QuarantineError, match="no allowed roots"):
            vault.restore(record.id)
