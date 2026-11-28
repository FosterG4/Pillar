"""Cross-repo test against the hub's real generated pack.

AGENT-1 produces ``tests/fixtures/sample-yara-rules.tar.zst`` following
``H0-CONTRACT.md`` §2 HC-2/HC-3. This test consumes it when present and is
skipped otherwise, so the client's suite is never blocked on the other
repository -- but the moment the real artifact is copied in, the client's
loader is exercised against the actual bytes the hub publishes, not against a
synthetic equivalent.

The synthetic fixture in ``tests/yara_pack_fixture.py`` covers the same shape;
this one exists to catch a hub-side drift that the synthetic builder would not
reproduce.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from pillar.intel.hub import HubClient
from pillar.scanner.rulepack import RulePack
from pillar.scanner.yara_engine import YARA_AVAILABLE, YaraEngine

#: Where the handoff artifact lives once the lead copies it in.
HUB_FIXTURE = Path(__file__).parent / "fixtures" / "sample-yara-rules.tar.zst"


class _NullCache:
    def record_feed_file(self, **_kw: object) -> None:
        pass

pytestmark = [
    pytest.mark.skipif(
        not YARA_AVAILABLE, reason="yara-python is optional and not installed"
    ),
    pytest.mark.skipif(
        not HUB_FIXTURE.is_file(),
        reason=(
            "hub fixture not present; AGENT-1 produces "
            "tests/fixtures/sample-yara-rules.tar.zst"
        ),
    ),
]


@pytest.fixture()
def installed(tmp_path: Path) -> Path:
    """Install the hub's real pack the way a sync does."""
    client = HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )
    archive = tmp_path / "sample-yara-rules.tar.zst"
    shutil.copyfile(HUB_FIXTURE, archive)
    rules_dir = tmp_path / "yara-rules"
    client._install_yara_atomically(archive, rules_dir)
    return rules_dir


def test_the_real_pack_extracts_per_source(installed: Path) -> None:
    """No rule file may sit at the top level of a real per-source pack."""
    files = [p for p in installed.rglob("*") if p.is_file()]
    assert files, "the hub pack installed no files"
    top_level_rules = [
        p.name for p in files if p.parent == installed and p.suffix in {".yar", ".yara"}
    ]
    assert top_level_rules == [], (
        f"the extractor flattened rule files into the top level: {top_level_rules}"
    )


def test_the_real_pack_carries_index_and_notice(installed: Path) -> None:
    """D1: the metadata files must survive extraction."""
    assert (installed / "INDEX.json").is_file()
    assert (installed / "NOTICE.txt").is_file()


def test_the_real_index_is_hc3_shaped(installed: Path) -> None:
    """The client's reader must accept the hub's actual index."""
    payload = json.loads((installed / "INDEX.json").read_text(encoding="utf-8"))
    assert payload["index_schema"] == 1
    assert payload["generated_at"].endswith("Z")
    assert payload["sources"], "the index lists no sources"
    ids = [source["id"] for source in payload["sources"]]
    assert ids == sorted(ids), "HC-3 requires sources sorted by id"
    for source in payload["sources"]:
        assert source["tier"] in {"core", "extended"}, source
        paths = [entry["path"] for entry in source["files"]]
        assert paths == sorted(paths), "HC-3 requires files sorted by path"
        for entry in source["files"]:
            assert entry["path"].startswith(f"{source['id']}/"), entry
            assert len(entry["sha256"]) == 64, entry


def test_the_real_pack_compiles_and_keeps_the_builtins(installed: Path) -> None:
    """Every file the client loaded must have passed sha256 verification."""
    pack = RulePack.load(installed)
    assert pack is not None

    engine = YaraEngine(installed)
    assert engine.available
    assert engine.rule_count >= 3, "the built-in rules were lost"
    assert engine.rule_file_count > 0, "no rule file from the real pack compiled"
    # A file that fails verification is counted as skipped, not silently dropped.
    assert engine.skipped_count == 0, (
        f"{engine.skipped_count} rule file(s) failed verification or compilation"
    )


def test_every_installed_rule_file_matches_the_index(installed: Path) -> None:
    """sha256 in the index must describe the bytes actually on disk."""
    pack = RulePack.load(installed)
    assert pack is not None
    for entry in pack.files:
        path = installed / entry.path
        assert path.is_file(), f"indexed file missing: {entry.path}"
        assert pack.verify(path, entry.sha256), f"sha256 mismatch: {entry.path}"


def test_source_origins_resolve_for_every_indexed_file(installed: Path) -> None:
    """Every namespace in the index maps back to a source with a tier."""
    pack = RulePack.load(installed)
    assert pack is not None
    for entry in pack.files:
        origin = pack.origin_for_namespace(entry.namespace)
        assert origin.source == entry.source_id, entry.path
        assert origin.tier in {"core", "extended"}, entry.path


# ---------------------------------------------------------------------------
# The proofs this specific artifact enables
#
# The fixture ships two sources that BOTH contain a file called ``php.yar``.
# That is the D3 collision case, deliberately: before the flatten fix, the
# second source's file silently replaced the first, so one of these rules would
# never have run at all.
# ---------------------------------------------------------------------------

#: Markers the fixture's synthetic rules match. Each rule matches exactly one.
FIXTURE_MARKERS = {
    "PILLAR-TEST-MARKER-eval",
    "PILLAR-TEST-MARKER-php-a",
    "PILLAR-TEST-MARKER-php-b",
    "PILLAR-TEST-MARKER-webshell",
}


def _engine(installed: Path, tmp_path: Path) -> YaraEngine:
    """A scanner wired like production, with the file-type gate on."""
    from pillar.scanner.rulepack import DEFAULT_RULE_FILE_TYPES

    return YaraEngine(installed, extended_rule_file_types=DEFAULT_RULE_FILE_TYPES)


def test_d1_the_metadata_files_reach_the_disk(installed: Path) -> None:
    """D1, asserted on content: not merely "extraction raised no error"."""
    index_path = installed / "INDEX.json"
    notice_path = installed / "NOTICE.txt"
    assert index_path.is_file()
    assert notice_path.is_file()

    # The bytes must be the artifact's, parseable and complete.
    payload = json.loads(index_path.read_text(encoding="utf-8"))
    assert payload["index_schema"] == 1
    declared = sum(len(source["files"]) for source in payload["sources"])
    assert declared > 0

    notice = notice_path.read_text(encoding="utf-8")
    for source in payload["sources"]:
        assert source["id"] in notice, f"NOTICE.txt omits source {source['id']}"
        assert source["license"] in notice, f"NOTICE.txt omits the licence of {source['id']}"
        assert source["ref"] in notice, f"NOTICE.txt omits the ref of {source['id']}"


def test_d3_both_php_yar_files_survive_extraction(installed: Path) -> None:
    """D3: the collision that used to silently overwrite. Both files must exist."""
    pressidium_php = installed / "pressidium" / "php.yar"
    signature_php = installed / "signature-base" / "php.yar"

    assert pressidium_php.is_file(), "pressidium/php.yar was lost (flatten collision)"
    assert signature_php.is_file(), "signature-base/php.yar was lost (flatten collision)"
    assert pressidium_php.read_bytes() != signature_php.read_bytes(), (
        "the two php.yar files are identical: one overwrote the other"
    )
    # And no flattened copy leaked to the top level.
    assert not (installed / "php.yar").exists(), "a flattened php.yar is present"


def test_d3_each_php_yar_resolves_to_its_own_source_and_licence(
    installed: Path, tmp_path: Path
) -> None:
    """The two colliding files must stay distinguishable end to end."""
    engine = _engine(installed, tmp_path)

    from_a = engine.scan_data(b"PILLAR-TEST-MARKER-php-a")
    from_b = engine.scan_data(b"PILLAR-TEST-MARKER-php-b")
    assert from_a, "signature-base/php.yar did not match its own marker"
    assert from_b, "pressidium/php.yar did not match its own marker"

    namespace_a = from_a[0].namespace
    namespace_b = from_b[0].namespace
    assert namespace_a != namespace_b, (
        f"both sources compiled under the same namespace {namespace_a!r}"
    )
    assert namespace_a.startswith("signature-base/")
    assert namespace_b.startswith("pressidium/")

    origin_a = engine.origin_for_namespace(namespace_a)
    origin_b = engine.origin_for_namespace(namespace_b)

    assert origin_a.source == "signature-base"
    assert origin_b.source == "pressidium"
    assert origin_a.license == "DRL-1.1"
    assert origin_b.license == "GPL-3.0"
    assert origin_a.license != origin_b.license


def test_the_tier_comes_from_the_index_not_the_filename(installed: Path) -> None:
    """Tiers must be whatever the artifact declares, and split across sources.

    The fixture declares ``signature-base`` as ``core`` and ``pressidium`` as
    ``extended``. If tier resolution ever fell back to a filename or a default,
    these two would agree.
    """
    pack = RulePack.load(installed)
    assert pack is not None

    declared = {source.id: source.tier for source in pack.sources}
    engine = _engine(installed, tmp_path=installed)

    for source_id, tier in declared.items():
        # Every file of that source resolves to the declared tier.
        for entry in pack.files:
            if entry.source_id != source_id:
                continue
            assert engine.origin_for_namespace(entry.namespace).tier == tier

    assert set(declared.values()) == {"core", "extended"}, (
        f"the fixture no longer exercises both tiers: {declared}"
    )
    # A rule whose name suggests nothing about its tier still resolves by index.
    pha = engine.origin_for_namespace("signature-base/php.yar")
    php_b = engine.origin_for_namespace("pressidium/php.yar")
    assert pha.tier == declared["signature-base"]
    assert php_b.tier == declared["pressidium"]
    assert pha.tier != php_b.tier or declared["signature-base"] == declared["pressidium"]


def test_each_fixture_rule_matches_only_its_own_marker(installed: Path) -> None:
    """No rule may match another rule's marker, and no cross-fire."""
    engine = _engine(installed, tmp_path=installed)

    matched_by_marker: dict[str, set[str]] = {}
    for marker in sorted(FIXTURE_MARKERS):
        matched_by_marker[marker] = {m.rule for m in engine.scan_data(marker.encode())}

    # Every marker matches exactly one rule, and it is the expected one.
    for marker, rules in matched_by_marker.items():
        assert len(rules) == 1, f"{marker} matched {sorted(rules)}"
    # The four rules are distinct.
    all_rules = [next(iter(rules)) for rules in matched_by_marker.values()]
    assert len(set(all_rules)) == len(FIXTURE_MARKERS)


def test_the_fixture_rules_do_not_match_a_bare_prefix_or_the_benign_corpus(
    installed: Path,
) -> None:
    """The fixture markers must not cross-fire on unrelated content.

    The synthetic client fixture uses the marker ``PILLAR-TEST-MARKER``, which is
    a *prefix* of every marker in this artifact. If the hub rules were written as
    a prefix match they would fire on the other fixture, so this is a real
    isolation check rather than a formality.
    """
    engine = _engine(installed, tmp_path=installed)

    for payload in (
        b"PILLAR-TEST-MARKER",  # bare prefix, no suffix
        b"PILLAR-EXTENDED-MARKER",  # the other synthetic fixture's marker
        b"<?php echo 'hello world'; ?>",
        b"",
    ):
        matches = engine.scan_data(payload)
        assert matches == [], f"the hub pack matched unrelated content {payload!r}: {matches}"


def test_the_benign_corpus_does_not_trip_the_hub_pack(installed: Path) -> None:
    """A real corpus of legitimate web files must produce no hub-pack match.

    This is the client-side sanity check that a published pack is not going to
    produce false positives on a hosting server.
    """
    corpus = Path(__file__).parent / "corpus" / "benign"
    if not corpus.is_dir():  # pragma: no cover - corpus is shipped with the repo
        pytest.skip("benign corpus not present")

    engine = _engine(installed, tmp_path=installed)
    offenders: dict[str, list[str]] = {}
    scanned = 0
    for path in sorted(corpus.rglob("*")):
        if not path.is_file():
            continue
        scanned += 1
        hits = engine.scan_file(path)
        if hits:
            offenders[path.name] = [match.rule for match in hits]

    assert scanned > 0, "the benign corpus is empty"
    assert offenders == {}, f"the hub pack produced false positives: {offenders}"


def test_every_fixture_marker_is_a_webshell_verdict_with_correct_provenance(
    installed: Path,
) -> None:
    """End to end through the Scanner: verdict, source, tier and licence."""
    from pillar.intel.cache import IntelCache
    from pillar.scanner.pipeline import Scanner, Verdict

    scanner = Scanner(
        IntelCache(installed.parent / "intel.db"),
        _engine(installed, installed),
        heuristics_enabled=False,
    )

    expectations = {
        "PILLAR-TEST-MARKER-php-a": ("signature-base", "DRL-1.1"),
        "PILLAR-TEST-MARKER-php-b": ("pressidium", "GPL-3.0"),
        "PILLAR-TEST-MARKER-webshell": ("signature-base", "DRL-1.1"),
        "PILLAR-TEST-MARKER-eval": ("pressidium", "GPL-3.0"),
    }
    pack = RulePack.load(installed)
    assert pack is not None
    tiers = {source.id: source.tier for source in pack.sources}

    for marker, (expected_source, expected_license) in expectations.items():
        target = installed.parent / "scan-target.php"
        target.write_text(f"<?php // {marker}\n", encoding="utf-8")
        result = scanner.scan_file(target)

        assert result.verdict is Verdict.MALICIOUS, (marker, result.reasons)
        assert result.rule_source == expected_source, marker
        assert result.rule_license == expected_license, marker
        assert result.rule_tier == tiers[expected_source], marker
        assert any("tier" in reason for reason in result.reasons), (
            f"the finding does not name the tier: {result.reasons}"
        )


def test_an_undeclared_file_is_not_compiled_when_an_index_exists(tmp_path: Path) -> None:
    """With an index present, only the files it declares are compiled at all.

    Stricter than the tier fallback, and worth pinning: a file smuggled onto disk
    next to a valid pack is never compiled, so it cannot match, so its tier never
    matters. This is the first line of defence; the ``extended`` fallback below is
    the second, for a namespace that reaches tier resolution another way.
    """
    client = HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )
    archive = tmp_path / "sample-yara-rules.tar.zst"
    shutil.copyfile(HUB_FIXTURE, archive)
    rules_dir = tmp_path / "yara-rules"
    client._install_yara_atomically(archive, rules_dir)

    pack = RulePack.load(rules_dir)
    assert pack is not None
    declared = len(pack.files)

    # A rule present on disk but absent from INDEX.json.
    (rules_dir / "signature-base" / "undeclared.yar").write_text(
        'rule Undeclared_Hit { strings: $m = "PILLAR-UNDECLARED-MARKER" condition: $m }',
        encoding="utf-8",
    )

    engine = _engine(rules_dir, tmp_path)
    assert engine.rule_file_count == declared, (
        "the loader compiled a file the index does not declare"
    )
    assert engine.scan_data(b"PILLAR-UNDECLARED-MARKER") == [], (
        "an undeclared rule was compiled and could match"
    )
    # The declared rules are unaffected.
    assert engine.scan_data(b"PILLAR-TEST-MARKER-php-a"), (
        "declared rules stopped working because of an undeclared file"
    )


def test_an_unclaimed_namespace_is_extended_not_core(installed: Path) -> None:
    """The second line of defence: a namespace no source claims is untrusted.

    Even with a valid index installed, tier resolution never returns ``core`` for
    a namespace whose **source id** the index does not know. Only
    ``pillar_builtin`` is trusted without an entry. Deliberate, stricter reading
    of H0 §3, and the safe direction: a stale or partial index must never promote
    an unlisted rule to ``core``.

    Note the tier is **per source** (HC-3), so a path under a known source id
    inherits that source's tier — that is correct, not a gap, and it is safe in
    combination with the test above: a file the index does not declare is never
    compiled, so it can never reach tier resolution in the first place.
    """
    engine = _engine(installed, installed.parent)
    pack = engine.pack
    assert pack is not None, "the fixture must install an index for this test"

    for unclaimed in (
        "ghost-source/evil.yar",
        "not-a-source/evil.yar",
        "unknown.yar",
        "",
    ):
        origin = pack.origin_for_namespace(unclaimed)
        assert origin.source is None, unclaimed
        assert origin.tier == "extended", (
            f"{unclaimed!r} resolved to {origin.tier}; an unclaimed namespace must be extended"
        )

    # A known source id does inherit that source's declared tier (per-source, HC-3).
    known = pack.origin_for_namespace("signature-base/anything.yar")
    assert known.source == "signature-base"
    assert known.tier == "core", "a declared core source stays core"

    # The one exception, and only for Pillar's own namespace.
    builtin = pack.origin_for_namespace("pillar_builtin")
    assert builtin.source is None
    assert builtin.tier == "core", "Pillar's own rules must stay trusted"
    assert engine.origin_for_namespace("pillar_builtin").tier == "core"
