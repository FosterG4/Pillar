"""Findings database: scan results, quarantine records, WAF events."""

from __future__ import annotations

import json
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
    original_mode INTEGER NOT NULL DEFAULT 420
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
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # --- findings ---

    def save_finding(self, path: str, verdict: str, reasons: list[str], sha256: str | None, scan_type: str = "ondemand") -> int:
        cur = self._conn.execute(
            "INSERT INTO findings (ts, path, verdict, reasons, sha256, scan_type) VALUES (?, ?, ?, ?, ?, ?)",
            (int(time.time()), path, verdict, json.dumps(reasons), sha256, scan_type),
        )
        self._conn.commit()
        return cur.lastrowid or 0

    def recent_findings(self, limit: int = 100, verdict: str | None = None) -> list[dict]:
        sql = "SELECT id, ts, path, verdict, reasons, sha256, scan_type FROM findings"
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
            }
            for r in rows
        ]

    # --- quarantine ---

    def save_quarantine_record(self, record: QuarantineRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO quarantine (id, original_path, quarantine_path, sha256, verdict, reasons, owner, quarantined_at, restored_at, original_mode)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET restored_at = excluded.restored_at
            """,
            (
                record.id, record.original_path, record.quarantine_path, record.sha256,
                record.verdict, json.dumps(record.reasons), record.owner,
                record.quarantined_at, record.restored_at, record.original_mode,
            ),
        )
        self._conn.commit()

    def load_quarantine_record(self, record_id: str) -> QuarantineRecord | None:
        row = self._conn.execute(
            "SELECT id, original_path, quarantine_path, sha256, verdict, reasons, owner, quarantined_at, restored_at, original_mode FROM quarantine WHERE id = ?",
            (record_id,),
        ).fetchone()
        if row is None:
            return None
        return QuarantineRecord(
            id=row[0], original_path=row[1], quarantine_path=row[2], sha256=row[3],
            verdict=row[4], reasons=json.loads(row[5]), owner=row[6],
            quarantined_at=row[7], restored_at=row[8], original_mode=row[9],
        )

    def list_quarantine_records(self, include_restored: bool = False) -> list[QuarantineRecord]:
        sql = "SELECT id, original_path, quarantine_path, sha256, verdict, reasons, owner, quarantined_at, restored_at, original_mode FROM quarantine"
        if not include_restored:
            sql += " WHERE restored_at IS NULL"
        rows = self._conn.execute(sql).fetchall()
        return [
            QuarantineRecord(
                id=r[0], original_path=r[1], quarantine_path=r[2], sha256=r[3],
                verdict=r[4], reasons=json.loads(r[5]), owner=r[6],
                quarantined_at=r[7], restored_at=r[8], original_mode=r[9],
            )
            for r in rows
        ]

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
