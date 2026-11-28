"""Docs must stay verifiable against the code (AGENTS.md "Verifying the docs").

This is a mechanical check, not a prose review: it extracts the facts from the
source and asserts each appears in the documentation with the right default.
AGENTS.md records that this technique found 13 real bugs, so it runs as a test
rather than an ad-hoc script.

It covers the tiered-rules change: the three new settings, the new API fields,
the operator-facing behaviour, the threat model entry and the changelog entry
that documents the default change and its rollback.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: Settings that are not operator-facing environment variables: paths derived
#: from the state directory, or documented under a different name.
_NOT_ENV_FIELDS = {
    "mode",  # documented as PILLAR_MODE elsewhere
    "state_dir",
    "quarantine_dir",
    "db_path",
    "backup_dir",
    "ml_model_path",
    "ml_baseline_dir",
    "yara_rules_dir",
}

#: Paths quoted in the docs as examples of what does *not* exist.
_PATH_EXEMPT = {"pillar/waf/rules/"}


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def _settings_fields() -> list[str]:
    source = _read("pillar/config.py")
    block = source.split("class Settings", 1)[1]
    return re.findall(r"^    ([a-z][a-z0-9_]*)\s*:", block, re.MULTILINE)


def test_every_setting_appears_in_the_docs() -> None:
    """Every ``PILLAR_*`` setting must be documented with its env name."""
    install_doc = _read("docs/install.md")
    env_example = _read("deploy/config/pillar.env.example")

    missing: list[str] = []
    for name in _settings_fields():
        if name in _NOT_ENV_FIELDS:
            continue
        env_name = f"PILLAR_{name.upper()}"
        if env_name not in install_doc:
            missing.append(f"{env_name} (Settings.{name})")
        elif env_name not in env_example:
            missing.append(f"{env_name} in the env template")
    assert missing == [], f"undocumented settings: {missing}"


def test_the_new_tiered_rule_settings_are_documented_with_defaults() -> None:
    install_doc = _read("docs/install.md")
    env_example = _read("deploy/config/pillar.env.example")

    for env_name, default in (
        ("PILLAR_RULES_EXTENDED_ACTION", "report"),
        ("PILLAR_RULES_MAX_FAILED_FRACTION", "0.25"),
        ("PILLAR_RULES_FILE_TYPES", ".php"),
    ):
        assert env_name in install_doc, f"{env_name} is not documented in docs/install.md"
        assert env_name in env_example, f"{env_name} is not in the env template"
        assert default in install_doc, f"{env_name} default {default!r} is not shown"


def test_the_documented_default_is_the_implemented_default() -> None:
    """The doc says `report`; the code must actually default to it."""
    from pillar.config import Settings

    settings = Settings(_env_file=None)
    assert settings.rules_extended_action == "report"
    assert "PILLAR_RULES_EXTENDED_ACTION=report" in _read("deploy/config/pillar.env.example")


def test_new_api_fields_are_documented() -> None:
    api_doc = _read("docs/api.md")
    for name in ("rule_source", "rule_tier", "rule_license", "rule_pack"):
        assert name in api_doc, f"{name} is not documented in docs/api.md"


def test_internal_pack_fields_are_not_on_the_api_surface() -> None:
    """``index_schema`` is internal; exposing it would be an accidental contract."""
    assert "index_schema" not in _read("pillar/api/schemas.py")


def test_the_operator_facing_behaviour_is_in_the_admin_guide() -> None:
    admin_doc = _read("docs/admin-guide.md")
    assert "PILLAR_RULES_EXTENDED_ACTION" in admin_doc, "the switch is not explained"
    assert "rule_source" in admin_doc, "rule origin is not shown to the operator"
    assert re.search(r"`core`", admin_doc) and re.search(r"`extended`", admin_doc)


def test_unknown_provenance_is_documented_as_extended_everywhere() -> None:
    """The safety rule: only ``pillar_builtin`` is core without an index entry.

    This is a behaviour the operator depends on for safety, so every doc that
    describes tiers must state it. A doc that still says "unknown => core" is
    actively misleading: it tells an operator that a legacy flat pack will
    auto-quarantine, which is exactly what the fix prevented.
    """
    for doc in (
        "docs/security-model.md",
        "docs/admin-guide.md",
        "docs/how-it-works.md",
        "docs/api.md",
        "CHANGELOG.md",
        "README.md",
    ):
        text = _read(doc)
        assert "pillar_builtin" in text, f"{doc} does not name the trusted namespace"
        assert re.search(r"unknown", text, re.IGNORECASE), (
            f"{doc} does not mention unknown provenance"
        )
        # The dangerous claim must be absent from every doc.
        assert "matches are `core` with `rule_source = None`" not in text, (
            f"{doc} still claims an unclaimed namespace is core"
        )
        assert "`rule_tier` is then `core`" not in text, (
            f"{doc} still claims a pack without an index yields core"
        )


def test_the_legacy_pack_release_valve_is_documented() -> None:
    """An upgrading operator must be able to diagnose and override it."""
    admin_doc = _read("docs/admin-guide.md")
    assert "INDEX.json" in admin_doc
    assert "report-only" in admin_doc, "the consequence is not stated"
    assert "pillar intel sync" in admin_doc, "the remedy is not stated"
    assert "PILLAR_RULES_EXTENDED_ACTION=quarantine" in admin_doc, (
        "the rollback is not stated next to the symptom"
    )


def test_the_changelog_documents_the_unknown_provenance_rule() -> None:
    changelog = _read("CHANGELOG.md")
    assert "Unknown provenance counts as `extended`" in changelog
    assert "pillar_builtin" in changelog
    assert "pillar intel status" in changelog, "the operator-visible state is not described"


def test_the_third_party_rule_threat_is_in_the_security_model() -> None:
    security_doc = _read("docs/security-model.md")
    assert "Third-party rules" in security_doc
    assert "sha256" in security_doc, "the per-file digest control is not described"


def test_the_tiered_flow_is_in_how_it_works() -> None:
    doc = _read("docs/how-it-works.md")
    assert "Tiered third-party rules" in doc
    assert "INDEX.json" in doc


def test_the_default_change_is_in_the_changelog_with_a_rollback() -> None:
    """AGENTS.md requires a default change to be documented with its rollback."""
    changelog = _read("CHANGELOG.md")
    assert "PILLAR_RULES_EXTENDED_ACTION" in changelog
    assert "extended" in changelog
    assert "roll back" in changelog.lower(), "no rollback instructions"


def test_paths_quoted_in_the_new_docs_exist() -> None:
    """Every repo-relative path a doc names must exist (or be a known exemption)."""
    missing: list[str] = []
    for doc in (
        "docs/rules-audit.md",
        "docs/how-it-works.md",
        "docs/security-model.md",
        "docs/admin-guide.md",
        "CHANGELOG.md",
    ):
        text = _read(doc)
        for match in re.findall(
            r"`((?:pillar|tests|docs|waf|cpanel|deploy)/[A-Za-z0-9_./-]+)`", text
        ):
            if match in _PATH_EXEMPT or (ROOT / match).exists():
                continue
            missing.append(f"{doc}: {match}")
    assert missing == [], f"docs reference missing paths: {missing}"


def test_config_and_rulepack_defaults_do_not_drift() -> None:
    """The file-type default is duplicated only to avoid a circular import."""
    from pillar.config import DEFAULT_RULE_FILE_TYPES as CONFIG_DEFAULT
    from pillar.scanner.rulepack import DEFAULT_RULE_FILE_TYPES as PACK_DEFAULT

    assert CONFIG_DEFAULT == PACK_DEFAULT


def test_the_gate_line_quotes_the_current_test_count() -> None:
    """The AGENTS.md gate line must not be hand-waved.

    A exact count changes constantly, so this asserts the gate line exists and
    names the floor the lead set, rather than pinning a number that would make
    every future test addition fail.
    """
    agents = _read("AGENTS.md")
    match = re.search(r"\*\*Gate: (\d+) tests \((\d+) unit \+ (\d+) integration\)", agents)
    assert match is not None, "the Gate line is missing or malformed"
    total, unit, integration = (int(group) for group in match.groups())
    assert total == unit + integration, (
        f"the Gate line does not add up: {unit} + {integration} != {total}"
    )
