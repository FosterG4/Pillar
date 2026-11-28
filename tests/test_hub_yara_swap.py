"""The YARA rules directory must equal the snapshot, not accumulate.

``YaraEngine`` compiles every ``*.yar`` file in the rules directory. The hub
client used to extract into that directory in place and never delete anything,
which had two consequences, both reproduced against a real published snapshot:

1. a rule the hub **withdrew** (a false positive, a denylisted upstream rule)
   kept running on every client until an operator deleted it by hand;
2. a server upgraded from the old standalone feed still had thousands of
   YARAify files, including exactly the broad rules the hub's QA gate and
   ``yara-rule-denylist.json`` exist to keep out. The false-positive protection
   was defeated by leftover state on the client.

The fix is a staged extract plus an atomic directory swap. These tests pin it.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from pillar.intel.hub import HubClient

pytest.importorskip("zstandard")


def _yara_archive(rules: dict[str, str]) -> bytes:
    """Build a zstd-compressed tar of rule files, as the hub publishes."""
    import zstandard

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, body in rules.items():
            payload = body.encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    return zstandard.ZstdCompressor().compress(buf.getvalue())


@pytest.fixture()
def client(tmp_path: Path) -> HubClient:
    """A HubClient with no HTTP and no cache use, for extraction tests only."""

    class _NullCache:
        def record_feed_file(self, **_kw: object) -> None:
            pass

    return HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )


def test_a_rule_removed_by_the_hub_disappears(client: HubClient, tmp_path: Path) -> None:
    """B1: a withdrawn rule must be deleted, not left running."""
    rules_dir = tmp_path / "yara-rules"
    archive = tmp_path / "pack.tar.zst"

    # v1 publishes two rules.
    archive.write_bytes(_yara_archive({"A.yar": "rule A { condition: true }",
                                       "B.yar": "rule B { condition: true }"}))
    client._install_yara_atomically(archive, rules_dir)
    assert sorted(p.name for p in rules_dir.glob("*.yar")) == ["A.yar", "B.yar"]

    # v2 withdraws B. It must be gone afterwards.
    archive.write_bytes(_yara_archive({"A.yar": "rule A { condition: true }"}))
    client._install_yara_atomically(archive, rules_dir)
    assert sorted(p.name for p in rules_dir.glob("*.yar")) == ["A.yar"]


def test_a_leftover_from_the_standalone_era_disappears(
    client: HubClient, tmp_path: Path
) -> None:
    """B1: a server upgraded from standalone must not keep old rules.

    This is the serious one: a broad rule the hub denylisted for matching benign
    pages was still compiled on every upgraded server.
    """
    rules_dir = tmp_path / "yara-rules"
    rules_dir.mkdir(parents=True)
    leftover = rules_dir / "RANSOMWARE.yar"  # a rule the hub denylists
    leftover.write_text("rule Ransom { condition: true }")
    assert leftover.is_file()

    archive = tmp_path / "pack.tar.zst"
    archive.write_bytes(_yara_archive({"HUB.yar": "rule Hub { condition: true }"}))
    client._install_yara_atomically(archive, rules_dir)

    assert not leftover.exists(), "a legacy rule survived the install"
    assert sorted(p.name for p in rules_dir.glob("*.yar")) == ["HUB.yar"]


def test_a_failed_extraction_keeps_the_previous_directory(
    client: HubClient, tmp_path: Path
) -> None:
    """A corrupt pack must not disarm a working client."""
    rules_dir = tmp_path / "yara-rules"
    good = tmp_path / "good.tar.zst"
    good.write_bytes(_yara_archive({"KEEP.yar": "rule Keep { condition: true }"}))
    client._install_yara_atomically(good, rules_dir)
    assert (rules_dir / "KEEP.yar").is_file()

    corrupt = tmp_path / "corrupt.tar.zst"
    corrupt.write_bytes(b"\x28\xb5\x2f\xfd not a real zstd frame")
    with pytest.raises(Exception):  # noqa: B017 - any failure is fine here
        client._install_yara_atomically(corrupt, rules_dir)

    # The working rules must be untouched, and no staging dir may be left.
    assert (rules_dir / "KEEP.yar").is_file()
    assert not list(tmp_path.glob("yara-rules.staging-*"))


def test_the_directory_is_never_mixed_during_an_install(
    client: HubClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader must see either the old set or the new one, never a blend.

    The swap is two renames, so the window is tiny -- but the point of the
    design is that extraction (the slow part) happens in a staging directory.
    Assert that the extraction target is never the live directory.
    """
    rules_dir = tmp_path / "yara-rules"
    first = tmp_path / "first.tar.zst"
    first.write_bytes(_yara_archive({"OLD.yar": "rule Old { condition: true }"}))
    client._install_yara_atomically(first, rules_dir)

    seen_targets: list[Path] = []
    original = HubClient._extract_yara

    def spy(self, archive, destination):  # noqa: ANN001, ANN202
        seen_targets.append(Path(destination))
        return original(self, archive, destination)

    monkeypatch.setattr(HubClient, "_extract_yara", spy)
    second = tmp_path / "second.tar.zst"
    second.write_bytes(_yara_archive({"NEW.yar": "rule New { condition: true }"}))
    client._install_yara_atomically(second, rules_dir)

    assert seen_targets, "extraction did not run"
    for target in seen_targets:
        assert target != rules_dir, "extraction wrote straight into the live directory"
        assert "staging" in target.name
    assert sorted(p.name for p in rules_dir.glob("*.yar")) == ["NEW.yar"]


def test_no_staging_or_previous_directories_are_left_behind(
    client: HubClient, tmp_path: Path
) -> None:
    archive = tmp_path / "pack.tar.zst"
    archive.write_bytes(_yara_archive({"A.yar": "rule A { condition: true }"}))
    client._install_yara_atomically(archive, tmp_path / "yara-rules")
    leftovers = [
        p.name
        for p in tmp_path.iterdir()
        if ".staging-" in p.name or p.name.endswith(".previous")
    ]
    assert leftovers == [], f"temporary directories left behind: {leftovers}"
