"""Tests for config secrets handling and quarantine vault."""

from __future__ import annotations

import hashlib
from pathlib import Path

from pillar.config import Settings, redact
from pillar.findings_db import FindingsDB
from pillar.remediation.quarantine import QuarantineVault


class TestSecrets:
    def test_redact(self):
        assert redact("") == "<unset>"
        assert redact("ab") == "<redacted>"
        assert redact("abcdefghijklmnop").startswith("abcd")
        assert "abcdefghijklmnop" not in redact("abcdefghijklmnop")

    def test_settings_hide_secrets(self):
        s = Settings(malwarebazaar_auth_key="secret-value-123", _env_file=None)  # type: ignore[call-arg]
        assert "secret-value-123" not in str(s)
        assert "secret-value-123" not in repr(s)
        assert s.malwarebazaar_auth_key.get_secret_value() == "secret-value-123"


class TestQuarantineVault:
    def _vault(self, tmp_path: Path):
        db = FindingsDB(tmp_path / "findings.db")
        vault = QuarantineVault(tmp_path / "vault", db)
        return vault, db

    def test_quarantine_and_restore_roundtrip(self, tmp_path):
        vault, _db = self._vault(tmp_path)
        original = tmp_path / "site" / "evil.php"
        original.parent.mkdir(parents=True)
        content = b"<?php eval(gzinflate(base64_decode('AAAA'))); ?>"
        original.write_bytes(content)

        sha = hashlib.sha256(content).hexdigest()
        record = vault.quarantine(original, sha, "malicious", ["test reason"])

        assert not original.exists()
        qpath = Path(record.quarantine_path)
        assert qpath.is_file()
        assert qpath.read_bytes() == content

        restored = vault.restore(record.id)
        assert restored == original
        assert original.read_bytes() == content
        assert not qpath.exists()

    def test_list_excludes_restored(self, tmp_path):
        vault, _db = self._vault(tmp_path)
        f = tmp_path / "a.php"
        f.write_text("<?php echo 1; ?>")
        rec = vault.quarantine(f, "0" * 64, "suspicious", [])
        assert len(vault.list_records()) == 1
        vault.restore(rec.id)
        assert vault.list_records() == []
        assert len(vault.list_records(include_restored=True)) == 1

    def test_restore_unknown_id(self, tmp_path):
        vault, _db = self._vault(tmp_path)
        import pytest

        with pytest.raises(KeyError):
            vault.restore("nonexistent")
