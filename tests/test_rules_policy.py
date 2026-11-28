"""Tiered-rule policy: ``extended`` reports, ``core`` and hashes keep acting.

Spec Step 3 and the lead's instruction (4). The rule being pinned here is the
same one behind the P0-4 policy: an automatic quarantine deletes a customer's
file, so it must only be triggered by evidence whose quality the hub vouched
for. ``extended`` means "real upstream source, not proven benign-corpus clean" --
exactly the class that produces false positives on a hosting box.
"""

from __future__ import annotations

import pytest

from pillar.remediation.policy import Action, PolicyEngine
from pillar.scanner.pipeline import ScanResult, Verdict


def _result(
    *,
    verdict: Verdict = Verdict.MALICIOUS,
    tier: str = "core",
    source: str | None = None,
    hash_type: str | None = None,
) -> ScanResult:
    return ScanResult(
        path="/home/alice/public_html/x.php",
        verdict=verdict,
        reasons=["test"],
        matched_hash_type=hash_type,
        yara_rules=["Some_Rule"],
        rule_source=source,
        rule_tier=tier,
    )


_ACTIVE = "active"


def test_extended_match_is_report_only_by_default() -> None:
    """The default must never auto-quarantine a third-party rule's match."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(_result(tier="extended", source="signature-base"))

    assert decision.actions == [Action.LOG]
    assert "extended" in decision.reason
    assert "PILLAR_RULES_EXTENDED_ACTION" in decision.reason, (
        "the operator must be told how to change this behaviour"
    )
    assert decision.notify is True, "it is still reported"


def test_core_match_keeps_the_existing_active_policy() -> None:
    """A ``core`` rule behaves exactly as before: clean, then quarantine."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(_result(tier="core", source="pressidium"))

    assert decision.actions == [
        Action.LOG,
        Action.CLEAN,
        Action.QUARANTINE,
        Action.PATCH_WORDPRESS,
        Action.KILL_PROCESS,
    ]


def test_builtin_match_keeps_the_existing_active_policy() -> None:
    """A built-in hit has no source; it must not be treated as extended."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(_result(tier="core", source=None))
    assert Action.QUARANTINE in decision.actions


def test_a_confirmed_hash_is_never_downgraded_by_rule_tier() -> None:
    """Exact hash evidence outranks rule provenance."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(
        _result(tier="extended", source="signature-base", hash_type="sha256")
    )
    assert Action.QUARANTINE in decision.actions, (
        "a known-bad hash must still be remediated even if an extended rule also fired"
    )


def test_quarantine_mode_restores_acting_on_extended_rules() -> None:
    """The documented opt-in must actually opt in."""
    engine = PolicyEngine(mode=_ACTIVE, extended_action="quarantine")
    decision = engine.decide(_result(tier="extended", source="signature-base"))
    assert Action.QUARANTINE in decision.actions


def test_extended_cta_is_configured_through_settings(tmp_path) -> None:
    """``PILLAR_RULES_EXTENDED_ACTION`` is the operator-facing switch."""
    import os

    from pillar.config import Settings

    previous = os.environ.get("PILLAR_RULES_EXTENDED_ACTION")
    try:
        os.environ["PILLAR_RULES_EXTENDED_ACTION"] = "quarantine"
        settings = Settings(state_dir=tmp_path, _env_file=None)
        assert settings.rules_extended_action == "quarantine"
        engine = PolicyEngine(mode=_ACTIVE, extended_action=settings.rules_extended_action)
        assert Action.QUARANTINE in engine.decide(
            _result(tier="extended", source="sig")
        ).actions
    finally:
        if previous is None:
            os.environ.pop("PILLAR_RULES_EXTENDED_ACTION", None)
        else:
            os.environ["PILLAR_RULES_EXTENDED_ACTION"] = previous


def test_detect_only_mode_is_unchanged_for_every_tier() -> None:
    """Detect-only logs everything regardless of tier."""
    engine = PolicyEngine(mode="detect-only")
    for tier in ("core", "extended"):
        decision = engine.decide(_result(tier=tier, source="s"))
        assert decision.actions == [Action.LOG]


def test_suspicious_extended_match_is_still_only_logged() -> None:
    """A non-malicious verdict never triggers remediation anyway."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(_result(verdict=Verdict.SUSPICIOUS, tier="extended"))
    assert decision.actions == [Action.LOG]
    assert decision.notify is True


@pytest.mark.parametrize("tier", ["extended", "something-new", ""])
def test_anything_but_core_is_report_only(tier: str) -> None:
    """An unexpected or missing tier must fail safe (report), never fail open."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(_result(tier=tier, source="s"))
    assert decision.actions == [Action.LOG]


def test_the_default_tier_on_a_bare_scanresult_is_core(tmp_path) -> None:
    """A ScanResult built without a tier (a test, a future caller) keeps today's
    behaviour rather than silently becoming report-only."""
    engine = PolicyEngine(mode=_ACTIVE)
    decision = engine.decide(ScanResult(path="/x.php", verdict=Verdict.MALICIOUS))
    assert Action.QUARANTINE in decision.actions


# ---------------------------------------------------------------------------
# End to end: a real pack, a real scan, a real policy decision
#
# The tests above feed PolicyEngine a hand-built ScanResult. These drive the
# whole path -- install the pack, compile it, scan a file, decide -- because the
# wiring between the pipeline's tier extraction and the policy's tier check is
# exactly where a refactor would silently break the guarantee.
# ---------------------------------------------------------------------------


def _installed_pack(tmp_path):
    """Install a two-source pack the way a hub sync does."""
    pytest.importorskip("yara")
    from pillar.intel.hub import HubClient
    from tests import yara_pack_fixture as fx

    class _NullCache:
        def record_feed_file(self, **_kw: object) -> None:
            pass

    client = HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )
    archive = tmp_path / "pack.tar.zst"
    archive.write_bytes(fx.default_pack())
    rules_dir = tmp_path / "yara-rules"
    client._install_yara_atomically(archive, rules_dir)
    return rules_dir, fx


def _scanner(rules_dir):
    from pillar.intel.cache import IntelCache
    from pillar.scanner.pipeline import Scanner
    from pillar.scanner.rulepack import DEFAULT_RULE_FILE_TYPES
    from pillar.scanner.yara_engine import YaraEngine

    return Scanner(
        IntelCache(rules_dir.parent / "intel.db"),
        YaraEngine(rules_dir, extended_rule_file_types=DEFAULT_RULE_FILE_TYPES),
        heuristics_enabled=False,
    )


def test_end_to_end_extended_match_is_not_quarantined(tmp_path) -> None:
    """The default really does keep an extended-tier match out of quarantine."""
    rules_dir, fx = _installed_pack(tmp_path)
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER_B}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert result.verdict is Verdict.MALICIOUS
    assert result.rule_tier == "extended"
    assert result.rule_source == "ext-source"

    decision = PolicyEngine(mode="active").decide(result)
    assert decision.actions == [Action.LOG], decision.reason
    assert "extended" in decision.reason


def test_end_to_end_core_match_is_quarantined(tmp_path) -> None:
    """A core-tier match still follows the normal active-mode policy."""
    rules_dir, fx = _installed_pack(tmp_path)
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert result.rule_tier == "core"

    decision = PolicyEngine(mode="active").decide(result)
    assert Action.CLEAN in decision.actions
    assert Action.QUARANTINE in decision.actions


def test_end_to_end_quarantine_setting_acts_on_extended(tmp_path) -> None:
    """The opt-in works through the whole path, not just the unit."""
    rules_dir, fx = _installed_pack(tmp_path)
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER_B}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    decision = PolicyEngine(mode="active", extended_action="quarantine").decide(result)
    assert Action.QUARANTINE in decision.actions


def test_end_to_end_builtin_match_is_quarantined(tmp_path) -> None:
    """A built-in hit (no index at all) keeps today's behaviour."""
    pytest.importorskip("yara")
    empty = tmp_path / "yara-rules"
    empty.mkdir()
    target = tmp_path / "ws.php"
    target.write_text("<?php system($_GET['cmd']); ?>\n", encoding="utf-8")

    result = _scanner(empty).scan_file(target)
    assert "Webshell_PHP_Simple_Cmd" in result.yara_rules
    assert result.rule_tier == "core"
    assert result.rule_source is None

    decision = PolicyEngine(mode="active").decide(result)
    assert Action.QUARANTINE in decision.actions
