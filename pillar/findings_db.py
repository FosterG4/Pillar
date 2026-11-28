"""Findings database: scan results, quarantine records, WAF events."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

from pillar.remediation.quarantine import QuarantineRecord

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    path TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    sha256 TEXT,
    scan_type TEXT NOT NULL DEFAULT 'ondemand'
);
CREATE INDEX IF NOT EXISTS idx_findings_path ON findings (path);
CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    quarantine_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    owner TEXT,
    quarantined_at INTEGER NOT NULL,
    restored_at INTEGER,
    original_mode INTEGER NOT NULL DEFAULT 420,
    original_uid INTEGER,
    original_gid INTEGER,
    original_mtime_ns INTEGER,
    selinux_context TEXT
);
CREATE TABLE IF NOT EXISTS waf_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    client_ip TEXT,
    vhost TEXT,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT
);
"""


class FindingsDB:
    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path)
        # The findings database is shared by three units with different
        # credentials: pillar-remediate runs as root (Group=pillar), and
        # pillar-watch / pillar-api run as the unprivileged `pillar` user.
        # SQLite creates the file 0644 regardless of the process umask, so
        # whichever process opens it first decides whether the others can
        # write. If the root helper wins, the watcher crash-loops with
        # "attempt to write a readonly database" and /findings answers 503
        # while /health stays green. Make the mode explicit and group-writable
        # so it does not matter who created it.
        self._ensure_shared_permissions(db_path)
        self._conn.executescript(_SCHEMA)
        self._migrate()
        self._conn.commit()

    @staticmethod
    def _ensure_shared_permissions(db_path: Path) -> None:
        """Make the database group-readable and group-writable where possible.

        Best effort by design: on a single-user development install the file is
        owned by that user and this is a no-op. On a server it is what lets the
        privileged helper and the unprivileged services share one database.
        """
        chmod = getattr(os, "chmod", None)
        if chmod is None:  # pragma: no cover - Windows
            return
        try:
            chmod(db_path, 0o664)
        except OSError:
            # Not the owner: another unit created it. The postinst/installer is
            # responsible for the initial ownership; a failure here must never
            # stop the scanner from opening its own database.
            pass

    #: Columns added after the first release. ``CREATE TABLE IF NOT EXISTS``
    #: does not alter an existing table, so a database created by an earlier
    #: version would silently keep losing these values on restore.
    _ADDED_QUARANTINE_COLUMNS = (
        ("original_uid", "INTEGER"),
        ("original_gid", "INTEGER"),
        ("original_mtime_ns", "INTEGER"),
        ("selinux_context", "TEXT"),
    )

    #: Columns added for tiered rules (Phase 11). All nullable and additive: a
    #: live server already has a populated ``pillar.db``, and the migration must
    #: never rewrite or drop a row. Older rows keep ``NULL``, which reads back as
    #: "rule origin unknown" rather than inventing a source.
    _ADDED_FINDING_COLUMNS = (
        ("rule_source", "TEXT"),
        ("rule_tier", "TEXT"),
        ("rule_license", "TEXT"),
    )

    def _migrate(self) -> None:
        """Add columns introduced after a database was first created."""
        existing = {
            row[1] for row in self._conn.execute("PRAGMA table_info(quarantine)").fetchall()
        }
        for column, sql_type in self._ADDED_QUARANTINE_COLUMNS:
            if column in existing:
                continue
            self._conn.execute(f"ALTER TABLE quarantine ADD COLUMN {column} {sql_type}")

        finding_columns = {
            row[1] for row in self._conn.execute("PRAGMA table_info(findings)").fetchall()
        }
        for column, sql_type in self._ADDED_FINDING_COLUMNS:
            if column in finding_columns:
                continue
            # Nullable and no default: existing rows stay valid and untouched.
            self._conn.execute(f"ALTER TABLE findings ADD COLUMN {column} {sql_type}")

    def close(self) -> None:
        self._conn.close()

    # --- findings ---

    def save_finding(
        self,
        path: str,
        verdict: str,
        reasons: list[str],
        sha256: str | None,
        scan_type: str = "ondemand",
        *,
        rule_source: str | None = None,
        rule_tier: str | None = None,
        rule_license: str | None = None,
    ) -> int:
        cur = self._conn.execute(
            "INSERT INTO findings (ts, path, verdict, reasons, sha256, scan_type, "
            "rule_source, rule_tier, rule_license) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(time.time()),
                path,
                verdict,
                json.dumps(reasons),
                sha256,
                scan_type,
                rule_source,
                rule_tier,
                rule_license,
            ),
        )
        self._conn.commit()
        return cur.lastrowid or 0

    def recent_findings(self, limit: int = 100, verdict: str | None = None) -> list[dict]:
        sql = (
            "SELECT id, ts, path, verdict, reasons, sha256, scan_type, "
            "rule_source, rule_tier, rule_license FROM findings"
        )
        params: tuple = ()
        if verdict:
            sql += " WHERE verdict = ?"
            params = (verdict,)
        sql += " ORDER BY id DESC LIMIT ?"
        params += (limit,)
        rows = self._conn.execute(sql, params).fetchall()
        return [
            {
                "id": r[0], "ts": r[1], "path": r[2], "verdict": r[3],
                "reasons": json.loads(r[4]), "sha256": r[5], "scan_type": r[6],
                "rule_source": r[7], "rule_tier": r[8], "rule_license": r[9],
            }
            for r in rows
        ]

    # --- quarantine ---

    def save_quarantine_record(self, record: QuarantineRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO quarantine (id, original_path, quarantine_path, sha256, verdict,
                                    reasons, owner, quarantined_at, restored_at, original_mode,
                                    original_uid, original_gid, original_mtime_ns, selinux_context)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET restored_at = excluded.restored_at
            """,
            (
                record.id, record.original_path, record.quarantine_path, record.sha256,
                record.verdict, json.dumps(record.reasons), record.owner,
                record.quarantined_at, record.restored_at, record.original_mode,
                record.original_uid, record.original_gid,
                record.original_mtime_ns, record.selinux_context,
            ),
        )
        self._conn.commit()

    #: Columns read back for a quarantine record, in the order the dataclass wants them.
    #: Keeping this in one place stops save/load/list drifting apart (a restore
    #: that silently loses uid/gid leaves a site unreadable by PHP-FPM).
    _QR_COLUMNS = (
        "id, original_path, quarantine_path, sha256, verdict, reasons, owner, "
        "quarantined_at, restored_at, original_mode, "
        "original_uid, original_gid, original_mtime_ns, selinux_context"
    )

    @staticmethod
    def _row_to_quarantine_record(row: tuple) -> QuarantineRecord:
        return QuarantineRecord(
            id=row[0], original_path=row[1], quarantine_path=row[2], sha256=row[3],
            verdict=row[4], reasons=json.loads(row[5]), owner=row[6],
            quarantined_at=row[7], restored_at=row[8], original_mode=row[9],
            original_uid=row[10], original_gid=row[11],
            original_mtime_ns=row[12], selinux_context=row[13],
        )

    def load_quarantine_record(self, record_id: str) -> QuarantineRecord | None:
        row = self._conn.execute(
            f"SELECT {self._QR_COLUMNS} FROM quarantine WHERE id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            return None
        return self._row_to_quarantine_record(tuple(row))

    def list_quarantine_records(self, include_restored: bool = False) -> list[QuarantineRecord]:
        sql = f"SELECT {self._QR_COLUMNS} FROM quarantine"
        if not include_restored:
            sql += " WHERE restored_at IS NULL"
        rows = self._conn.execute(sql).fetchall()
        return [self._row_to_quarantine_record(tuple(r)) for r in rows]

    # --- WAF events ---

    def save_waf_event(self, rule_id: str, action: str, client_ip: str | None = None, vhost: str | None = None, detail: str | None = None) -> int:
        cur = self._conn.execute(
            "INSERT INTO waf_events (ts, client_ip, vhost, rule_id, action, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (int(time.time()), client_ip, vhost, rule_id, action, detail),
        )
        self._conn.commit()
        return cur.lastrowid or 0

    def recent_waf_events(self, limit: int = 100) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, ts, client_ip, vhost, rule_id, action, detail FROM waf_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "client_ip": r[2], "vhost": r[3], "rule_id": r[4], "action": r[5], "detail": r[6]}
            for r in rows
        ]
