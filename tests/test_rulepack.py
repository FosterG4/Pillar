"""Tiered rule loading: index parsing, per-source namespaces, tier mapping.

Covers spec Step 2 and H0-CONTRACT.md §2 HC-2/HC-3/HC-5 plus §3 (tier mapping).
The defects these tests guard against, all verified in ``docs/rules-audit.md``:

* a non-recursive ``glob("*.yar")`` could not see ``<source_id>/`` subfolders at
  all, so a per-source pack was invisible;
* namespacing by ``p.stem`` made two sources' ``php.yar`` collide silently;
* ``sources=`` cannot compile a file that uses YARA ``include`` -- ``filepaths=``
  can, because it has a base directory;
* a pack that failed wholesale could take the built-in rules down with it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pillar.intel.hub import HubClient
from pillar.scanner.pipeline import Scanner, Verdict
from pillar.scanner.rulepack import (
    DEFAULT_RULE_FILE_TYPES,
    RulePack,
    parse_file_types,
)
from pillar.scanner.yara_engine import YARA_AVAILABLE, YaraEngine
from tests import yara_pack_fixture as fx

pytestmark = pytest.mark.skipif(
    not YARA_AVAILABLE, reason="yara-python is optional and not installed"
)

PILLAR_TEST = pytest.mark.skipif(not YARA_AVAILABLE, reason="needs yara-python")


class _NullCache:
    def record_feed_file(self, **_kw: object) -> None:
        pass


def _install_pack(tmp_path: Path, archive: bytes) -> Path:
    """Extract a pack exactly the way a hub sync does."""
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
# Per-source namespace: the #1 defect (subfolders were invisible / collided)
# ---------------------------------------------------------------------------


def test_per_source_subfolders_are_loaded(tmp_path: Path) -> None:
    """Both sources load even though they share the basename ``php.yar``."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir)

    assert engine.available
    matches_a = engine.scan_data(fx.TEST_MARKER.encode())
    matches_b = engine.scan_data(fx.TEST_MARKER_B.encode())

    assert [m.rule for m in matches_a] == ["Core_Source_Hit"]
    assert [m.rule for m in matches_b] == ["Ext_Source_Hit"]
    # The namespace is source-qualified (HC-5), not a bare stem.
    assert matches_a[0].namespace == "core-source/php.yar"
    assert matches_b[0].namespace == "ext-source/php.yar"


def test_the_old_flat_layout_still_loads(tmp_path: Path) -> None:
    """A server with a pre-tiering flat pack must not lose its rules."""
    rules_dir = tmp_path / "yara-rules"
    rules_dir.mkdir()
    (rules_dir / "legacy.yar").write_text(fx.marker_rule("Legacy_Hit", fx.TEST_MARKER))
    engine = YaraEngine(rules_dir)

    assert any(m.rule == "Legacy_Hit" for m in engine.scan_data(fx.TEST_MARKER.encode()))


def test_a_flat_pack_with_many_files_is_still_non_recursive_cheap(tmp_path: Path) -> None:
    """Loading a directory of many top-level rules works (old YARAify shape)."""
    rules_dir = tmp_path / "yara-rules"
    rules_dir.mkdir()
    for index in range(50):
        (rules_dir / f"rule_{index}.yar").write_text(
            f"rule Many_{index} {{ condition: false }}"
        )
    engine = YaraEngine(rules_dir)
    assert engine.available
    assert engine.rule_file_count == 50


# ---------------------------------------------------------------------------
# Tier mapping from INDEX.json (HC §3): never from a rule name or side file
# ---------------------------------------------------------------------------


def test_tiers_come_from_the_index(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir)
    pack = engine.pack
    assert pack is not None

    core = pack.origin_for_namespace("core-source/php")
    assert core.source == "core-source"
    assert core.tier == "core"
    assert core.license == "DRL-1.1"
    assert core.attribution == "Core Test Source"

    extended = pack.origin_for_namespace("ext-source/php")
    assert extended.source == "ext-source"
    assert extended.tier == "extended"
    assert extended.license == "GPL-3.0"


@pytest.mark.parametrize(
    "namespace",
    ["unknown-source/x", "", "noseparator", "source-with-no-declared-tier/x"],
)
def test_unknown_namespace_is_extended_with_no_source(tmp_path: Path, namespace: str) -> None:
    """A rule the index does not claim is **unknown provenance, not trusted**.

    Only Pillar's own namespace is ``core``. Everything else the index cannot
    account for must be treated as ``extended`` so it is reported rather than
    auto-quarantined -- otherwise a legacy flat pack with no ``INDEX.json``
    (every namespace is a bare file stem) would make 2,000 broad upstream rules
    eligible for automatic quarantine on a customer's web root.
    """
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir)
    origin = engine.origin_for_namespace(namespace)
    assert origin.source is None
    assert origin.tier == "extended"


@pytest.mark.parametrize("namespace", ["pillar_builtin"])
def test_the_builtin_namespace_is_core(tmp_path: Path, namespace: str) -> None:
    """Pillar's own rules are the only ``source is None`` origin that is core."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir)
    origin = engine.origin_for_namespace(namespace)
    assert origin.source is None
    assert origin.tier == "core"


def test_a_legacy_flat_pack_is_not_trusted_as_core(tmp_path: Path) -> None:
    """No ``INDEX.json`` at all -- the shape a Phase-10-era client still has.

    Every file's namespace is its bare stem, so nothing matches a declared
    source. Those rules must not resolve to ``core``: they are exactly the broad
    YARAify rules the hub's QA gate exists to keep out.
    """
    rules_dir = tmp_path / "legacy"
    rules_dir.mkdir()
    (rules_dir / "AgentTesla_Loader.yar").write_text(
        'rule Legacy_Pack_Rule { strings: $a = "PILLAR-TEST-MARKER" condition: $a }',
        encoding="utf-8",
    )
    engine = YaraEngine(rules_dir)
    assert engine.available
    assert not (rules_dir / "INDEX.json").exists()

    matches = engine.scan_data(b"PILLAR-TEST-MARKER")
    assert matches, "the legacy rule should still match"
    for match in matches:
        origin = engine.origin_for_namespace(match.namespace)
        assert origin.tier == "extended", (
            f"legacy rule {match.rule!r} resolved to {origin.tier}; a pack with no "
            "index must never be trusted as core"
        )


def test_tier_is_never_derived_from_the_rule_name(tmp_path: Path) -> None:
    """A rule literally named ``Core_...`` in an extended source stays extended."""
    archive = fx.build_tarball(
        [
            fx.SourceSpec(
                id="tricky",
                tier="extended",
                files={"x.yar": fx.marker_rule("Core_Looking_Name", fx.TEST_MARKER)},
            )
        ]
    )
    rules_dir = _install_pack(tmp_path, archive)
    engine = YaraEngine(rules_dir)
    match = engine.scan_data(fx.TEST_MARKER.encode())[0]
    origin = engine.origin_for_namespace(match.namespace)
    assert origin.tier == "extended", "the tier must come from the index, not the name"


def test_a_garbled_index_falls_back_to_the_directory(tmp_path: Path) -> None:
    """A corrupt INDEX.json must not disable YARA (it degrades to no tiers)."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    (rules_dir / "INDEX.json").write_text("{not json", encoding="utf-8")

    engine = YaraEngine(rules_dir)
    assert engine.available, "a garbled index must not disable YARA"
    # Rules still load from the tree, just without tier attribution.
    assert any(
        m.rule == "Core_Source_Hit" for m in engine.scan_data(fx.TEST_MARKER.encode())
    )
    assert engine.pack is None


def test_index_with_a_future_schema_is_read_best_effort(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    payload = json.loads((rules_dir / "INDEX.json").read_text(encoding="utf-8"))
    payload["index_schema"] = 99
    (rules_dir / "INDEX.json").write_text(json.dumps(payload), encoding="utf-8")

    pack = RulePack.load(rules_dir)
    assert pack is not None
    assert pack.index_schema == 99
    assert len(pack.sources) == 2


def test_index_absent_means_no_tier_information(tmp_path: Path) -> None:
    """A snapshot with no index is normal (pre-tiering, or no hub configured)."""
    rules_dir = _install_pack(tmp_path, fx.build_tarball(
        [fx.SourceSpec(id="s", tier="core", files={"a.yar": fx.marker_rule("A", fx.TEST_MARKER)})],
        include_index=False,
    ))
    assert RulePack.load(rules_dir) is None
    engine = YaraEngine(rules_dir)
    assert engine.available
    assert engine.pack is None


# ---------------------------------------------------------------------------
# sha256 verification (spec Step 2)
# ---------------------------------------------------------------------------


def test_a_tampered_rule_file_is_skipped(tmp_path: Path) -> None:
    """A file whose digest does not match the index must never be compiled."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    target = rules_dir / "core-source" / "php.yar"
    target.write_text(fx.marker_rule("Tampered_Hit", fx.TEST_MARKER), encoding="utf-8")

    engine = YaraEngine(rules_dir)
    assert engine.skipped_count >= 1
    assert not any(
        m.rule == "Tampered_Hit" for m in engine.scan_data(fx.TEST_MARKER.encode())
    ), "a tampered rule was compiled"
    # The other source still loads: one bad file does not disarm the pack.
    assert any(m.rule == "Ext_Source_Hit" for m in engine.scan_data(fx.TEST_MARKER_B.encode()))


def test_a_missing_indexed_file_is_counted_not_fatal(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    (rules_dir / "ext-source" / "php.yar").unlink()

    engine = YaraEngine(rules_dir)
    assert engine.available
    assert engine.skipped_count >= 1
    assert any(m.rule == "Core_Source_Hit" for m in engine.scan_data(fx.TEST_MARKER.encode()))


# ---------------------------------------------------------------------------
# Built-ins never die (the hard requirement)
# ---------------------------------------------------------------------------


def test_builtins_survive_a_completely_broken_pack(tmp_path: Path) -> None:
    """Every external file failing must still leave the 3 built-in rules."""
    rules_dir = tmp_path / "yara-rules"
    (rules_dir / "broken-source").mkdir(parents=True)
    (rules_dir / "broken-source" / "bad.yar").write_text("rule Broken { this is not yara")

    engine = YaraEngine(rules_dir)
    assert engine.available, "built-ins were lost with the pack"
    assert engine.rule_count >= 3
    assert any(
        m.rule == "Webshell_PHP_Simple_Cmd"
        for m in engine.scan_data(b"<?php system($_GET['cmd']); ?>")
    )


def test_builtins_survive_a_pack_with_a_duplicate_rule_name(tmp_path: Path) -> None:
    """Cross-file duplicate rule names used to discard half the set."""
    rules_dir = tmp_path / "yara-rules"
    (rules_dir / "s1").mkdir(parents=True)
    (rules_dir / "s2").mkdir(parents=True)
    duplicate = 'rule Same_Name { strings: $m = "DUP-MARKER" condition: $m }'
    (rules_dir / "s1" / "a.yar").write_text(duplicate)
    (rules_dir / "s2" / "b.yar").write_text(duplicate)

    engine = YaraEngine(rules_dir)
    assert engine.available
    assert engine.rule_count >= 3
    assert any(
        m.rule == "Webshell_PHP_Simple_Cmd"
        for m in engine.scan_data(b"<?php system($_GET['cmd']); ?>")
    ), "the built-in rules were discarded by a duplicate name in the pack"


def test_one_broken_file_in_a_pack_keeps_the_others(tmp_path: Path) -> None:
    rules_dir = tmp_path / "yara-rules"
    (rules_dir / "src").mkdir(parents=True)
    (rules_dir / "src" / "good.yar").write_text(fx.marker_rule("Good_One", fx.TEST_MARKER))
    (rules_dir / "src" / "bad.yar").write_text("rule Bad { this is not valid")

    engine = YaraEngine(rules_dir)
    assert any(m.rule == "Good_One" for m in engine.scan_data(fx.TEST_MARKER.encode()))
    assert engine.skipped_count >= 1


# ---------------------------------------------------------------------------
# include support (D4) and external variables
# ---------------------------------------------------------------------------


def test_a_rule_using_include_compiles(tmp_path: Path) -> None:
    """D4: ``include`` only resolves through ``filepaths=``, not ``sources=``."""
    rules_dir = tmp_path / "yara-rules"
    (rules_dir / "inc").mkdir(parents=True)
    (rules_dir / "inc" / "dep.yar").write_text(
        'rule Included_Dep { strings: $m = "INCLUDED-DEP" condition: $m }'
    )
    (rules_dir / "inc" / "main.yar").write_text(
        'include "dep.yar"\n'
        'rule Include_Main { strings: $m = "INCLUDE-MAIN" condition: $m }'
    )
    engine = YaraEngine(rules_dir)
    assert any(m.rule == "Include_Main" for m in engine.scan_data(b"INCLUDE-MAIN"))


def test_external_variables_are_defined(tmp_path: Path) -> None:
    """A rule referencing an external variable must compile, not be skipped."""
    rules_dir = tmp_path / "yara-rules"
    (rules_dir / "ext").mkdir(parents=True)
    (rules_dir / "ext" / "vars.yar").write_text(
        "rule Uses_Externals { condition: extension == \"\" and filename == \"\" }"
    )
    engine = YaraEngine(rules_dir)
    assert engine.skipped_count == 0
    assert any(m.rule == "Uses_Externals" for m in engine.scan_data(b"anything"))


# ---------------------------------------------------------------------------
# Empty / absent directory: the real client's production state
# ---------------------------------------------------------------------------


def test_empty_rules_directory_yields_the_builtins(tmp_path: Path) -> None:
    """``/var/lib/pillar/yara-rules/`` is empty on the real test box today."""
    empty = tmp_path / "yara-rules"
    empty.mkdir()
    engine = YaraEngine(empty)
    assert engine.available
    assert engine.rule_count == 3
    assert engine.rule_file_count == 0


def test_absent_rules_directory_yields_the_builtins(tmp_path: Path) -> None:
    engine = YaraEngine(tmp_path / "does-not-exist")
    assert engine.available
    assert engine.rule_count == 3


def test_no_rules_directory_configured(tmp_path: Path) -> None:
    engine = YaraEngine(None)
    assert engine.available
    assert engine.rule_count == 3


# ---------------------------------------------------------------------------
# File-type gating (spec Step 2, lead instruction (d)/(7))
# ---------------------------------------------------------------------------


def test_png_is_not_scanned_by_external_rules(tmp_path: Path) -> None:
    """A ``.png`` must not be run through the third-party pack."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir, extended_rule_file_types=DEFAULT_RULE_FILE_TYPES)

    image = tmp_path / "payload.png"
    image.write_bytes(fx.TEST_MARKER.encode())  # marker bytes, wrong file type

    assert engine.scan_allowed(image) is False
    assert engine.scan_file_for_type(image, allow_external=False) == []
    # The rule would match if the type were allowed; that is the point.
    assert engine.scan_file_for_type(image, allow_external=True)


@pytest.mark.parametrize(
    "name",
    ["shell.php", "x.phtml", "a.inc", "b.js", "c.html", "d.htaccess", "e.sh", "f.pl", "g.py"],
)
def test_web_file_types_are_scanned(tmp_path: Path, name: str) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir, extended_rule_file_types=DEFAULT_RULE_FILE_TYPES)
    assert engine.scan_allowed(tmp_path / name) is True


def test_elf_is_detected_by_magic_not_suffix(tmp_path: Path) -> None:
    """A binary with no useful suffix is still scanned when ``elf`` is allowed."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    engine = YaraEngine(rules_dir, extended_rule_file_types=DEFAULT_RULE_FILE_TYPES)

    binary = tmp_path / "dropped_file"
    binary.write_bytes(b"\x7fELF" + b"\x00" * 16 + fx.TEST_MARKER.encode())
    assert engine.scan_allowed(binary) is True

    not_elf = tmp_path / "plain_file"
    not_elf.write_bytes(b"just text " + fx.TEST_MARKER.encode())
    assert engine.scan_allowed(not_elf) is False


def test_empty_file_type_set_disables_gating(tmp_path: Path) -> None:
    engine = YaraEngine(tmp_path, extended_rule_file_types="")
    assert engine.scan_allowed(tmp_path / "anything.png") is True


def test_the_default_file_type_list_is_configurable_and_parsed() -> None:
    parsed = parse_file_types(DEFAULT_RULE_FILE_TYPES)
    assert ".php" in parsed
    assert ".htaccess" in parsed
    assert "elf" in parsed
    # Both spellings normalise to the same thing.
    assert parse_file_types("php, .JS , elf") == frozenset({".php", ".js", "elf"})


def test_the_config_default_matches_the_rulepack_default() -> None:
    """The literal is duplicated only because config -> scanner would be circular.

    This asserts they never drift apart, which is the entire risk of duplicating it.
    """
    from pillar.config import DEFAULT_RULE_FILE_TYPES as CONFIG_DEFAULT

    assert CONFIG_DEFAULT == DEFAULT_RULE_FILE_TYPES
    assert parse_file_types(CONFIG_DEFAULT) == parse_file_types(DEFAULT_RULE_FILE_TYPES)


def test_settings_expose_the_documented_defaults(tmp_path) -> None:
    """The operator-facing defaults must be the cautious ones."""
    from pillar.config import Settings

    settings = Settings(state_dir=tmp_path, _env_file=None)
    assert settings.rules_extended_action == "report"
    assert settings.rules_file_types == DEFAULT_RULE_FILE_TYPES
    assert 0.0 <= settings.rules_max_failed_fraction <= 1.0


def test_file_types_are_configurable_by_env(tmp_path, monkeypatch) -> None:
    """A site that needs a different list can set it without a code change."""
    from pillar.config import Settings

    monkeypatch.setenv("PILLAR_RULES_FILE_TYPES", ".php,.twig")
    settings = Settings(state_dir=tmp_path, _env_file=None)
    assert parse_file_types(settings.rules_file_types) == frozenset({".php", ".twig"})

    # And the engine honours it: a .twig file becomes scannable.
    engine = YaraEngine(tmp_path, extended_rule_file_types=settings.rules_file_types)
    assert engine.scan_allowed(tmp_path / "template.twig") is True
    assert engine.scan_allowed(tmp_path / "shell.php") is True
    assert engine.scan_allowed(tmp_path / "image.png") is False


# ---------------------------------------------------------------------------
# End to end through the Scanner: rule origin reaches the finding
# ---------------------------------------------------------------------------


def _scanner(rules_dir: Path, file_types: str = DEFAULT_RULE_FILE_TYPES) -> Scanner:
    from pillar.intel.cache import IntelCache

    return Scanner(
        IntelCache(Path(rules_dir).parent / "intel.db"),
        YaraEngine(rules_dir, extended_rule_file_types=file_types),
        heuristics_enabled=False,
    )


def test_core_match_carries_its_origin(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert result.verdict is Verdict.MALICIOUS
    assert "Core_Source_Hit" in result.yara_rules
    assert result.rule_source == "core-source"
    assert result.rule_tier == "core"
    assert result.rule_license == "DRL-1.1"
    assert result.rule_attribution == "Core Test Source"


def test_extended_match_carries_its_origin(tmp_path: Path) -> None:
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER_B}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert result.rule_source == "ext-source"
    assert result.rule_tier == "extended"
    assert result.rule_license == "GPL-3.0"


def test_core_wins_when_both_tiers_match(tmp_path: Path) -> None:
    """A core hit must not be downgraded because an extended rule also fired.

    The provenance fields must come from the **same match that decided the
    tier**. Reporting ``tier=core`` next to ``source=ext-src`` (an extended
    source) is worse than no attribution: an operator reads ``rule_source`` to
    judge whether to trust the finding, and a mismatched pair says the opposite
    of the truth. Both sources match the same marker here, so whichever order
    YARA reports them in, the pair has to agree.
    """
    archive = fx.build_tarball(
        [
            fx.SourceSpec(
                id="core-src",
                tier="core",
                files={"a.yar": fx.marker_rule("Core_Both", fx.TEST_MARKER)},
            ),
            fx.SourceSpec(
                id="ext-src",
                tier="extended",
                files={"b.yar": fx.marker_rule("Ext_Both", fx.TEST_MARKER)},
            ),
        ]
    )
    rules_dir = _install_pack(tmp_path, archive)
    target = tmp_path / "both.php"
    target.write_text(f"<?php // {fx.TEST_MARKER}\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert result.rule_tier == "core"
    assert {"Core_Both", "Ext_Both"} <= set(result.yara_rules)
    # The provenance describes the core match, not whichever was seen first.
    assert result.rule_source == "core-src", (
        "a core-tier verdict must be attributed to the core source; "
        f"got {result.rule_source!r} with tier {result.rule_tier!r}"
    )
    # The licence must be the core source's, matching the source above.
    assert result.rule_license == "TEST-1.0"


def test_builtin_match_has_no_source(tmp_path: Path) -> None:
    """A built-in hit is core with ``rule_source = None`` (HC §3)."""
    rules_dir = tmp_path / "yara-rules"
    rules_dir.mkdir()
    target = tmp_path / "ws.php"
    target.write_text("<?php system($_GET['cmd']); ?>\n", encoding="utf-8")

    result = _scanner(rules_dir).scan_file(target)
    assert "Webshell_PHP_Simple_Cmd" in result.yara_rules
    assert result.rule_source is None
    assert result.rule_tier == "core"


def test_report_line_names_the_source_and_licence(tmp_path: Path) -> None:
    """The operator-facing reason must carry provenance, not just a rule name."""
    rules_dir = _install_pack(tmp_path, fx.default_pack())
    target = tmp_path / "shell.php"
    target.write_text(f"<?php // {fx.TEST_MARKER}\n", encoding="utf-8")

    reasons = " ".join(_scanner(rules_dir).scan_file(target).reasons)
    assert "core-source" in reasons
    assert "tier core" in reasons
    assert "DRL-1.1" in reasons


# ---------------------------------------------------------------------------
# Runtime cost
# ---------------------------------------------------------------------------


def test_loading_an_empty_directory_is_cheap(tmp_path: Path) -> None:
    """The empty case must not attempt to read or compile any file.

    The real client has an empty rules directory, and the engine is built at
    process start-up in three places, so this is on the hot path.
    """
    empty = tmp_path / "yara-rules"
    empty.mkdir()
    # rglob over an empty directory must find nothing; proving no file is opened
    # is done by asserting the counters, and by timing headroom below.
    import time

    started = time.monotonic()
    engine = YaraEngine(empty)
    elapsed = time.monotonic() - started

    assert engine.rule_count == 3
    assert engine.rule_file_count == 0
    assert engine.skipped_count == 0
    assert elapsed < 2.0, f"empty-directory load took {elapsed:.2f}s"
