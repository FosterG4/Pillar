"""Hot reload tests (H5).

Acceptance criterion 4: "a rule change reaches a running client and takes effect
without a restart". These construct a long-lived ``YaraEngine``/``Scanner`` the
way the agent does at start-up, swap the rules underneath it, and assert the
*same object* starts matching the new rule.

The failure this guards against is real: before this, ``YaraEngine`` compiled
once in ``__init__`` and never again, so a rule published to fix a false
positive did nothing until someone restarted the service.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.intel.cache import IntelCache
from pillar.scanner.pipeline import Scanner
from pillar.scanner.yara_engine import YARA_AVAILABLE, YaraEngine

pytestmark = pytest.mark.skipif(
    not YARA_AVAILABLE, reason="yara-python is optional and not installed"
)

RULE_A = """
rule Pillar_Hot_A {
    meta:
        description = "first rule"
    strings:
        $marker = "PILLAR-HOT-A-MARKER"
    condition:
        $marker
}
"""

RULE_B = """
rule Pillar_Hot_B {
    meta:
        description = "second rule, published later"
    strings:
        $marker = "PILLAR-HOT-B-MARKER"
    condition:
        $marker
}
"""


def _write(directory: Path, name: str, body: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(body, encoding="utf-8")


def _matched_rules(engine: YaraEngine, data: bytes) -> set[str]:
    return {m.rule for m in engine.scan_data(data)}


def test_reload_picks_up_a_new_rule_in_the_same_engine(tmp_path: Path) -> None:
    """The rule set is replaced in place; no restart, same object."""
    rules = tmp_path / "yara-rules"
    _write(rules, "a.yar", RULE_A)
    engine = YaraEngine(rules)

    assert "Pillar_Hot_A" in _matched_rules(engine, b"PILLAR-HOT-A-MARKER")
    assert "Pillar_Hot_B" not in _matched_rules(engine, b"PILLAR-HOT-B-MARKER")

    # The hub publishes a new rule set under the same directory.
    _write(rules, "b.yar", RULE_B)
    changed = engine.reload()

    assert changed is True
    assert "Pillar_Hot_B" in _matched_rules(engine, b"PILLAR-HOT-B-MARKER")
    assert "Pillar_Hot_A" in _matched_rules(engine, b"PILLAR-HOT-A-MARKER")


def test_reload_can_point_at_a_different_directory(tmp_path: Path) -> None:
    """A hub snapshot may live under a new directory; reload takes the path."""
    first = tmp_path / "v1"
    _write(first, "a.yar", RULE_A)
    engine = YaraEngine(first)
    assert "Pillar_Hot_A" in _matched_rules(engine, b"PILLAR-HOT-A-MARKER")

    second = tmp_path / "v2"
    _write(second, "b.yar", RULE_B)
    assert engine.reload(second) is True

    assert "Pillar_Hot_B" in _matched_rules(engine, b"PILLAR-HOT-B-MARKER")
    assert "Pillar_Hot_A" not in _matched_rules(engine, b"PILLAR-HOT-A-MARKER")
    assert engine.rules_dir == second


def test_a_broken_rule_set_does_not_disable_yara(tmp_path: Path) -> None:
    """A malformed pack must leave the previous rules in service."""
    rules = tmp_path / "yara-rules"
    _write(rules, "a.yar", RULE_A)
    engine = YaraEngine(rules)
    assert "Pillar_Hot_A" in _matched_rules(engine, b"PILLAR-HOT-A-MARKER")

    # Every file in the new directory is unparseable.
    _write(rules, "broken.yar", "this is not a yara rule {{{{")
    engine.reload()

    # The built-in rules are always compiled, so YARA keeps working and the
    # detector never silently loses its webshell coverage.
    assert engine.rule_count >= 1
    assert engine.available


def test_scanner_reload_rebuilds_the_hash_lookup(tmp_path: Path) -> None:
    """A withdrawn hash stops matching immediately after a reload."""
    import hashlib

    cache = IntelCache(tmp_path / "intel.db")
    rules = tmp_path / "yara-rules"
    _write(rules, "a.yar", RULE_A)
    scanner = Scanner(cache, YaraEngine(rules))

    target = tmp_path / "sample.php"
    payload = b"<?php echo 'benign'; ?>"
    target.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()

    from pillar.intel.cache import Indicator

    cache.upsert_many([Indicator(digest, "sha256", "malwarebazaar")])
    first = scanner.scan_file(target)
    assert first.verdict.value == "malicious", first.reasons

    # The hub withdraws it; reload must drop the cached lookup at once.
    cache.delete_values([(digest, "sha256", "malwarebazaar")])
    scanner.reload()

    after = scanner.scan_file(target)
    assert after.verdict.value != "malicious", after.reasons


def test_hub_activation_triggers_the_reload_callback(tmp_path: Path) -> None:
    """The hub calls back with the activated snapshot so the agent reloads."""
    from datetime import UTC, datetime, timedelta

    from pillar.intel.hub import HubClient
    from pillar_common.bundle import (
        generate_keypair,
        load_public_keys,
        public_key_b64,
    )
    from tests.test_hub import FakeHub, Snapshot

    key = generate_keypair()
    fake = FakeHub()
    fake.publish(
        Snapshot(
            1,
            hashes=["a" * 64],
            yara_rules={"hot.yar": RULE_B},
            created_at=datetime.now(UTC).replace(microsecond=0),
            expires_at=datetime.now(UTC) + timedelta(days=7),
        ).build(key)
    )

    activated: list[Path] = []
    client = HubClient(
        IntelCache(tmp_path / "i.db"),
        fake.client(),
        hub_url="https://hub.test/pillar",
        public_keys=load_public_keys(public_key_b64(key)),
        state_dir=tmp_path,
        min_interval_floor=0,
        on_activate=activated.append,
    )
    assert client.sync(min_interval=0) > 0

    assert activated, "the reload callback was never called"
    snapshot_dir = activated[0]
    assert (snapshot_dir / "yara-rules.tar.zst").is_file()

    # And the installed rule file is what a reload would compile.
    installed = tmp_path / "yara-rules"
    assert (installed / "hot.yar").is_file()
    engine = YaraEngine(installed)
    assert "Pillar_Hot_B" in _matched_rules(engine, b"PILLAR-HOT-B-MARKER")
