"""Quarantine vault: safe storage of detected files with metadata and rollback."""

from __future__ import annotations

import json
import os
import shutil
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from pillar.logging_setup import get_logger

log = get_logger(__name__)


@dataclass
class QuarantineRecord:
    id: str
    original_path: str
    quarantine_path: str
    sha256: str
    verdict: str
    reasons: list[str]
    owner: str | None
    quarantined_at: int
    restored_at: int | None = None
    #: Permission bits the file had before quarantine, so restore() can put
    #: them back (the vault sets 000).
    original_mode: int = 0o644


class QuarantineVault:
    def __init__(self, vault_dir: Path, records_db) -> None:
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._db = records_db

    def quarantine(
        self,
        path: Path,
        sha256: str,
        verdict: str,
        reasons: list[str],
        owner: str | None = None,
    ) -> QuarantineRecord:
        """Move a detected file into the vault (chmod 000) and record metadata."""
        record_id = uuid.uuid4().hex[:16]
        dest_dir = self.vault_dir / record_id[:2]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / record_id
        # Remember the original mode so restore() can put it back. Without this
        # a restored file stays chmod 000 and the site breaks.
        try:
            original_mode = path.stat().st_mode & 0o777
        except OSError:
            original_mode = 0o644
        shutil.move(str(path), dest)
        try:
            os.chmod(dest, 0o000)
        except OSError:
            pass
        meta_path = dest.with_suffix(".meta.json")
        record = QuarantineRecord(
            id=record_id,
            original_path=str(path),
            quarantine_path=str(dest),
            sha256=sha256,
            verdict=verdict,
            reasons=reasons,
            owner=owner,
            quarantined_at=int(time.time()),
            original_mode=original_mode,
        )
        meta_path.write_text(json.dumps(asdict(record), indent=2), encoding="utf-8")
        self._save_record(record)
        log.info("quarantined %s -> %s (%s)", path, dest, verdict)
        return record

    def restore(self, record_id: str) -> Path:
        """Restore a quarantined file to its original location."""
        record = self._load_record(record_id)
        if record is None:
            raise KeyError(f"unknown quarantine record: {record_id}")
        if record.restored_at is not None:
            raise ValueError(f"record {record_id} already restored")
        dest = Path(record.original_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        src = Path(record.quarantine_path)
        if not src.is_file():
            raise FileNotFoundError(f"quarantined file missing: {src}")
        shutil.move(str(src), str(dest))
        # Restore the original permissions; the vault set them to 000.
        try:
            os.chmod(dest, record.original_mode or 0o644)
        except OSError:
            pass
        record.restored_at = int(time.time())
        self._save_record(record)
        meta_path = Path(record.quarantine_path).with_suffix(".meta.json")
        if meta_path.exists():
            meta_path.unlink()
        log.info("restored %s -> %s", record.quarantine_path, dest)
        return dest

    def list_records(self, include_restored: bool = False) -> list[QuarantineRecord]:
        return self._db.list_quarantine_records(include_restored)

    # --- persistence via findings DB ---

    def _save_record(self, record: QuarantineRecord) -> None:
        self._db.save_quarantine_record(record)

    def _load_record(self, record_id: str) -> QuarantineRecord | None:
        return self._db.load_quarantine_record(record_id)
