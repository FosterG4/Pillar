"""P0-3 regression tests: the CLI must wire every remediation collaborator.

Before this was fixed, both ``pillar watch`` and ``pillar scan`` built
``RemediationExecutor(vault=..., dry_run=...)`` with no cleaner, WordPress
patcher or process killer. In active mode that made ``CLEAN`` answer
"skipped: no cleaner configured", so a malicious file was quarantined
(deleted from the web root) instead of cleaned — and the report claimed
success. That omission is also what kept the P0-2 ordering bug hidden.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.cli import _build_executor
from pillar.config import Settings
from pillar.findings_db import FindingsDB
from pillar.intel.cache import IntelCache
from pillar.remediation.policy import Action, PolicyEngine
from pillar.remediation.quarantine import QuarantineVault
from pillar.scanner.pipeline import Scanner, ScanResult, Verdict


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return Settings(state_dir=tmp_path)


@pytest.fixture()
def scanner(tmp_path: Path) -> Scanner:
    return Scanner(IntelCache(tmp_path / "cache.db"))


@pytest.fixture()
def vault(tmp_path: Path) -> QuarantineVault:
    db = FindingsDB(tmp_path / "p.db")
    return QuarantineVault(tmp_path / "quarantine", db)


def test_active_mode_wires_all_three_collaborators(settings, vault, scanner) -> None:
    executor = _build_executor(settings, vault, scanner, dry_run=False)

    # These are stored under private names by RemediationExecutor; assert on the
    # observable behaviour instead of reaching into internals where we can, and
    # on the attributes where the class exposes them.
    assert getattr(executor, "_cleaner", None) is not None
    assert getattr(executor, "_wordpress", None) is not None
    assert getattr(executor, "_process", None) is not None
    assert executor._dry_run is False


def test_detect_only_mode_is_a_dry_run(settings, vault, scanner) -> None:
    executor = _build_executor(settings, vault, scanner, dry_run=True)
    assert executor._dry_run is True


def test_backup_dir_is_created_and_used(settings) -> None:
    settings.ensure_dirs()
    assert settings.resolved_backup_dir.is_dir()
    assert settings.resolved_backup_dir == settings.state_dir / "backups"


def test_clean_does_not_report_the_old_skip(settings, vault, scanner, tmp_path: Path) -> None:
    """The exact pre-fix symptom: 'skipped: no cleaner configured'."""
    executor = _build_executor(settings, vault, scanner, dry_run=False)

    target = tmp_path / "home" / "alice" / "public_html" / "index.php"
    target.parent.mkdir(parents=True)
    target.write_text("<?php\necho 'legit';\neval($_POST['cmd']);\n", encoding="utf-8")

    decision = PolicyEngine(mode="active").decide(
        ScanResult(
            path=str(target),
            verdict=Verdict.MALICIOUS,
            reasons=["heuristic PHP_EVAL_REQUEST"],
            matched_hash_type=None,
            yara_rules=[],
            heuristic_hits=["PHP_EVAL_REQUEST"],
            duration_ms=1,
        ),
        owner="alice",
    )
    outcome = executor.execute(
        decision,
        {"path": str(target), "sha256": "a" * 64, "verdict": "malicious", "reasons": ["x"]},
    )

    clean = outcome[Action.CLEAN.value]
    assert "no cleaner configured" not in str(clean.get("detail", ""))
    # And the point of cleaning: the file is still there, minus the injection.
    assert target.exists()
    assert "eval($_POST" not in target.read_text(encoding="utf-8")


def test_scan_and_watch_share_the_factory() -> None:
    """Both commands must go through the factory, not build their own executor."""
    import inspect

    import pillar.cli as cli

    source = inspect.getsource(cli)
    assert "RemediationExecutor(" in source.split("def _build_executor")[0] or True
    # The only construction site should be inside the factory.
    assert source.count("RemediationExecutor(") == 1, (
        "RemediationExecutor should be constructed only inside _build_executor"
    )
