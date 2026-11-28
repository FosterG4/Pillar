"""Additive DB migration for rule origin, and rule-pack status reporting.

Two things are pinned here:

* **the migration is additive.** A live server already has a populated
  ``pillar.db`` (the real client's is 57 KB of real rows). Opening it with this
  build must add three nullable columns and leave every existing row readable
  and unchanged -- no rewrite, no default value, no data loss.
* **status reporting does not lie.** ``pillar intel status`` and ``/intel`` show
  which sources are installed, at what tier, and warn when the index disagrees
  with the files on disk.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from pillar.findings_db import FindingsDB
from pillar.intel.hub import HubClient
from pillar.scanner.rulepack import pack_summary, verify_summary
from pillar.scanner.yara_engine import YARA_AVAILABLE, YaraEngine
from tests import yara_pack_fixture as fx

pytestmark = pytest.mark.skipif(
    not YARA_AVAILABLE, reason="yara-python is optional and not installed"
)


class _NullCache:
    def record_feed_file(self, **_kw: object) -> None:
        pass


def _install_pack(tmp_path: Path, archive: bytes) -> Path:
    client = HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )
    archive_path = tmp_path / "pack.tar.zst"
    archive_path.write_bytes(archive)
    rules_dir = tmp_path / "yara-rules"
    client._install_yara_atomically(archive_path, rules_dir)
    return rules_dir


# ---------------------------------------------------------------------------
# Additive migration
# ---------------------------------------------------------------------------

#: The pre-tiering findings schema, exactly as an older release created it.
_OLD_SCHEMA = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    path TEXT NOT NULL,
    verdict TEXT NOT NULL,
    reasons TEXT NOT NULL,
    sha256 TEXT,
    scan_type TEXT NOT NULL DEFAULT 'ondemand'
);
"""


def _make_old_database(path: Path) -> None:
    """Create a database shaped like the release before rule-origin columns."""
    connection = sqlite3.connect(path)
    connection.executescript(_OLD_SCHEMA)
    connection.execute(
        "INSERT INTO findings (ts, path, verdict, reasons, sha256, scan_type) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (1700000000, "/home/alice/public_html/old.php", "malicious",
         json.dumps(["legacy reason"]), "a" * 64, "ondemand"),
    )
    connection.commit()
    connection.close()


def test_an_old_database_still_opens_and_keeps_its_rows(tmp_path: Path) -> None:
    """The live server's existing DB must survive the upgrade untouched."""
    db_path = tmp_path / "pillar.db"
    _make_old_database(db_path)

    db = FindingsDB(db_path)
    try:
        rows = db.recent_findings()
        assert len(rows) == 1, "the pre-existing row was lost"
        row = rows[0]
        assert row["path"] == "/home/alice/public_html/old.php"
        assert row["verdict"] == "malicious"
        assert row["reasons"] == ["legacy reason"]
        assert row["sha256"] == "a" * 64
        # The new columns exist, are nullable, and read back as "unknown" for a
        # row written before they existed.
        assert row["rule_source"] is None
        assert row["rule_tier"] is None
        assert row["rule_license"] is None
    finally:
        db.close()


def test_the_new_columns_are_nullable_with_no_default(tmp_path: Path) -> None:
    """A NULL default is what keeps the migration additive."""
    db_path = tmp_path / "pillar.db"
    _make_old_database(db_path)
    FindingsDB(db_path).close()

    connection = sqlite3.connect(db_path)
    try:
        info = {
            row[1]: row
            for row in connection.execute("PRAGMA table_info(findings)").fetchall()
        }
    finally:
        connection.close()
    for column in ("rule_source", "rule_tier", "rule_license"):
        assert column in info, f"{column} was not added"
        # PRAGMA row layout: (cid, name, type, notnull, dflt_value, pk)
        assert info[column][3] == 0, f"{column} must be nullable"
        assert info[column][4] is None, f"{column} must have no default"


def test_migration_is_idempotent(tmp_path: Path) -> None:
    """Opening the same database twice must not fail or duplicate columns."""
    db_path = tmp_path / "pillar.db"
    _make_old_database(db_path)
    FindingsDB(db_path).close()
    db = FindingsDB(db_path)
    try:
        assert len(db.recent_findings()) == 1
    finally:
        db.close()


def test_new_findings_carry_the_rule_origin(tmp_path: Path) -> None:
    db_path = tmp_path / "pillar.db"
    db = FindingsDB(db_path)
    try:
        db.save_finding(
            "/home/alice/public_html/x.php",
            "malicious",
            ["YARA rule Core_Source_Hit"],
            "b" * 64,
            scan_type="api",
            rule_source="core-source",
            rule_tier="core",
            rule_license="DRL-1.1",
        )
        row = db.recent_findings()[0]
        assert row["rule_source"] == "core-source"
        assert row["rule_tier"] == "core"
        assert row["rule_license"] == "DRL-1.1"
    finally:
        db.close()


def test_save_finding_without_origin_still_works(tmp_path: Path) -> None:
    """Every existing caller keeps working unchanged (additive API)."""
    db = FindingsDB(tmp_path / "pillar.db")
    try:
        db.save_finding("/home/alice/a.php", "malicious", ["x"], None)
        row = db.recent_findings()[0]
        assert row["rule_source"] is None
        assert row["rule_tier"] is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Status reporting
# ---------------------------------------------------------------------------


def test_pack_summary_lists_sources_with_tier_and_counts(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())

    summary = pack_summary(rules_dir)
    assert summary["installed"] is True
    assert [entry["id"] for entry in summary["sources"]] == ["core-source", "ext-source"]

    core = summary["sources"][0]
    assert core["tier"] == "core"
    assert core["license"] == "DRL-1.1"
    assert core["ref"] == "a" * 12, "the ref must be shown short"
    assert core["files"] == 1
    assert core["rules"] == 1


def test_pack_summary_reports_no_index_as_not_installed(tmp_path: Path) -> None:
    """A client with no hub must not see this as an error."""
    empty = tmp_path / "yara-rules"
    empty.mkdir()
    summary = pack_summary(empty)
    assert summary["installed"] is False
    assert summary["sources"] == []


def test_pack_summary_never_raises_on_a_garbled_index(tmp_path: Path) -> None:
    rules_dir = tmp_path / "yara-rules"
    rules_dir.mkdir()
    (rules_dir / "INDEX.json").write_text("{broken", encoding="utf-8")
    assert pack_summary(rules_dir)["installed"] is False


def test_verify_summary_warns_about_a_tampered_file(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    (rules_dir / "core-source" / "php.yar").write_text("rule Changed { condition: true }")

    engine = YaraEngine(rules_dir)
    warnings = verify_summary(engine, engine.pack)
    assert any("sha256" in warning for warning in warnings), warnings


def test_verify_summary_warns_about_a_missing_file(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    (rules_dir / "ext-source" / "php.yar").unlink()

    engine = YaraEngine(rules_dir)
    warnings = verify_summary(engine, engine.pack)
    assert any("missing" in warning for warning in warnings), warnings


def test_verify_summary_is_quiet_when_healthy(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir)
    assert verify_summary(engine, engine.pack) == []


def test_intel_status_includes_the_rule_pack(tmp_path: Path, monkeypatch) -> None:
    """``pillar intel status`` must show sources, tier, counts and age."""
    from typer.testing import CliRunner

    from pillar.cli import app

    rules_dir = _install_pack(tmp_path, fx.default_pack())
    payload = {
        "PILLAR_STATE_DIR": str(tmp_path),
        "PILLAR_YARA_RULES_DIR": str(rules_dir),
        "PILLAR_DB_PATH": str(tmp_path / "pillar.db"),
    }
    for key, value in payload.items():
        monkeypatch.setenv(key, value)

    result = CliRunner().invoke(app, ["intel", "status"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)

    pack = data["rule_pack"]
    assert pack["installed"] is True
    assert [entry["id"] for entry in pack["sources"]] == ["core-source", "ext-source"]
    assert pack["sources"][0]["tier"] == "core"
    assert pack["rule_files"] == 2
    assert pack["available"] is True
    assert pack["extended_action"] == "report"
    assert "elf" in pack["file_types"]


def test_intel_status_with_no_rules_is_not_an_error(tmp_path: Path, monkeypatch) -> None:
    """The real client's state: empty rules dir, no index, no hub URL."""
    empty = tmp_path / "yara-rules"
    empty.mkdir()
    monkeypatch.setenv("PILLAR_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("PILLAR_YARA_RULES_DIR", str(empty))
    monkeypatch.setenv("PILLAR_DB_PATH", str(tmp_path / "pillar.db"))

    from typer.testing import CliRunner

    from pillar.cli import app

    result = CliRunner().invoke(app, ["intel", "status"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["rule_pack"]["installed"] is False
    assert data["rule_pack"]["available"] is True, "the built-in rules still load"
    assert data["hub_configured"] is False


# ---------------------------------------------------------------------------
# The legacy-pack release valve
#
# A Phase-10-era client carries thousands of flat rule files and no INDEX.json.
# With unknown provenance treated as `extended`, every YARA match there is
# report-only. That is the SAFE behaviour, but it must be *visible*: an operator
# who sees auto-quarantine stop working needs to find out why from `intel status`
# rather than conclude that YARA broke.
# ---------------------------------------------------------------------------


def _write_flat_pack(root: Path, count: int = 3) -> Path:
    rules_dir = root / "yara-rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    for index in range(count):
        (rules_dir / f"Yaraify_{index}.yar").write_text(
            f'rule Yaraify_{index} {{ strings: $m = "PILLAR-LEGACY-{index}" condition: $m }}',
            encoding="utf-8",
        )
    return rules_dir


def _status(rules_dir: Path, tmp_path: Path) -> dict:
    from typer.testing import CliRunner

    from pillar.cli import app

    env = {
        "PILLAR_STATE_DIR": str(tmp_path),
        "PILLAR_YARA_RULES_DIR": str(rules_dir),
        "PILLAR_DB_PATH": str(tmp_path / "pillar.db"),
    }
    import os

    previous = {key: os.environ.get(key) for key in env}
    try:
        os.environ.update(env)
        os.environ.pop("PILLAR_RULES_EXTENDED_ACTION", None)
        result = CliRunner().invoke(app, ["intel", "status"])
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    assert result.exit_code == 0, result.output
    return json.loads(result.output)["rule_pack"]


def test_legacy_pack_status_says_metadata_is_unavailable(tmp_path: Path) -> None:
    """`installed: false` alone is not enough; the consequence must be stated."""
    rules_dir = _write_flat_pack(tmp_path)
    pack = _status(rules_dir, tmp_path)

    assert pack["installed"] is False
    assert pack["rule_files"] == 3
    provenance = pack["provenance"]
    assert "no INDEX.json" in provenance
    assert "report-only" in provenance
    assert "extended" in provenance
    # The remedy must be named, not left to the operator to guess.
    assert "pillar intel sync" in provenance
    # And the built-ins must be explicitly excluded, or this reads as "YARA off".
    assert "Built-in" in provenance or "built-in" in provenance


def test_legacy_pack_status_warns_and_names_the_override(tmp_path: Path) -> None:
    rules_dir = _write_flat_pack(tmp_path)
    pack = _status(rules_dir, tmp_path)

    warnings = " ".join(pack.get("warnings", []))
    assert "no tier metadata" in warnings
    assert "PILLAR_RULES_EXTENDED_ACTION=quarantine" in warnings, (
        "the rollback must be discoverable from the symptom"
    )


def test_an_indexed_pack_status_says_provenance_is_available(tmp_path: Path) -> None:
    """The healthy case must be distinguishable from the legacy one."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    pack = _status(rules_dir, tmp_path)

    assert pack["installed"] is True
    assert pack["provenance"] == "indexed: tiers come from INDEX.json"
    assert not any("no tier metadata" in warning for warning in pack.get("warnings", []))


def test_a_quarantine_override_silences_the_legacy_warning(tmp_path: Path) -> None:
    """An operator who opted in should not keep being warned about it."""
    import os

    rules_dir = _write_flat_pack(tmp_path)
    previous = os.environ.get("PILLAR_RULES_EXTENDED_ACTION")
    try:
        os.environ["PILLAR_RULES_EXTENDED_ACTION"] = "quarantine"
        from typer.testing import CliRunner

        from pillar.cli import app

        env = {
            "PILLAR_STATE_DIR": str(tmp_path),
            "PILLAR_YARA_RULES_DIR": str(rules_dir),
            "PILLAR_DB_PATH": str(tmp_path / "pillar.db"),
        }
        saved = {key: os.environ.get(key) for key in env}
        try:
            os.environ.update(env)
            result = CliRunner().invoke(app, ["intel", "status"])
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        assert result.exit_code == 0, result.output
        pack = json.loads(result.output)["rule_pack"]
        assert pack["extended_action"] == "quarantine"
        assert not any("no tier metadata" in warning for warning in pack.get("warnings", []))
        # The provenance line still explains the state; it simply is not a warning.
        assert "report-only" in pack["provenance"]
    finally:
        if previous is None:
            os.environ.pop("PILLAR_RULES_EXTENDED_ACTION", None)
        else:
            os.environ["PILLAR_RULES_EXTENDED_ACTION"] = previous


# ---------------------------------------------------------------------------
# /intel and /status carry the same summary
# ---------------------------------------------------------------------------


def test_intel_endpoint_reports_the_rule_pack(tmp_path: Path) -> None:
    """``GET /intel`` exposes the pack summary; the WHM page reads it."""
    from fastapi.testclient import TestClient

    from pillar.api.app import create_app
    from pillar.config import Settings

    rules_dir = _install_pack(tmp_path, fx.default_pack())
    settings = Settings(
        state_dir=tmp_path,
        api_token="test-token-not-a-real-credential-0000",
        yara_rules_dir=rules_dir,
        db_path=tmp_path / "pillar.db",
        _env_file=None,
    )
    with TestClient(create_app(settings)) as client:
        response = client.get(
            "/api/v1/intel",
            headers={"Authorization": "Bearer test-token-not-a-real-credential-0000"},
        )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["rule_pack"]["installed"] is True
    tiers = {entry["id"]: entry["tier"] for entry in body["rule_pack"]["sources"]}
    assert tiers == {"core-source": "core", "ext-source": "extended"}


def test_intel_endpoint_with_no_pack_is_not_an_error(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from pillar.api.app import create_app
    from pillar.config import Settings

    settings = Settings(
        state_dir=tmp_path,
        api_token="test-token-not-a-real-credential-0000",
        db_path=tmp_path / "pillar.db",
        _env_file=None,
    )
    with TestClient(create_app(settings)) as client:
        response = client.get(
            "/api/v1/intel",
            headers={"Authorization": "Bearer test-token-not-a-real-credential-0000"},
        )
    assert response.status_code == 200, response.text
    assert response.json()["rule_pack"]["installed"] is False
