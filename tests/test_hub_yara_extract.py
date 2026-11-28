"""Pinned behaviour for the tiered YARA pack extraction (HC-2/HC-3).

Two pre-existing defects are covered here, both of which silently broke the
tiered-rules contract:

* **D1** -- ``_extract_yara()`` only accepted ``.yar``/``.yara`` members, so
  ``INDEX.json`` and ``NOTICE.txt`` (where the tier, licence and attribution
  live) never reached the client at all.
* **D2** -- every path component was discarded with ``os.path.basename()``, so
  two sources shipping the same basename overwrote each other. That flatten was
  also, by accident, the *only* thing stopping a member named
  ``../../etc/passwd.yar`` from being written outside the rules directory.

The security tests below therefore matter as much as the functional ones: the
fix preserves the relative path, so the explicit validation is now what keeps a
hostile pack inside its directory.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest
import zstandard

from pillar.intel.hub import HubClient, _safe_member_path
from tests import yara_pack_fixture as fx

pytest.importorskip("zstandard")


class _NullCache:
    def record_feed_file(self, **_kw: object) -> None:
        pass


@pytest.fixture()
def client(tmp_path: Path) -> HubClient:
    return HubClient(
        _NullCache(),  # type: ignore[arg-type]
        None,  # type: ignore[arg-type]
        hub_url="https://hub.test/x",
        public_keys=[],
        channel="stable",
        state_dir=tmp_path,
    )


def _zst_tar(members: list[tuple[str, bytes]], symlinks: list[tuple[str, str]] | None = None) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, payload in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        for name, target in symlinks or []:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tar.addfile(info)
    return zstandard.ZstdCompressor(level=1).compress(buffer.getvalue())


def _install(client: HubClient, tmp_path: Path, archive_bytes: bytes) -> tuple[int, Path]:
    archive = tmp_path / "pack.tar.zst"
    archive.write_bytes(archive_bytes)
    rules_dir = tmp_path / "yara-rules"
    written = client._install_yara_atomically(archive, rules_dir)
    return written, rules_dir


# ---------------------------------------------------------------------------
# Functional: the metadata reaches the client, per-source paths are preserved
# ---------------------------------------------------------------------------


def test_index_and_notice_are_installed(client: HubClient, tmp_path: Path) -> None:
    """D1: the tier/licence metadata must reach the client (HC-3)."""
    _, rules_dir = _install(client, tmp_path, fx.default_pack())

    assert (rules_dir / "INDEX.json").is_file(), "INDEX.json was dropped by the extractor"
    assert (rules_dir / "NOTICE.txt").is_file(), "NOTICE.txt was dropped by the extractor"

    import json

    payload = json.loads((rules_dir / "INDEX.json").read_text(encoding="utf-8"))
    assert payload["index_schema"] == 1
    assert [source["id"] for source in payload["sources"]] == ["core-source", "ext-source"]
    assert payload["sources"][0]["tier"] == "core"
    assert payload["sources"][1]["tier"] == "extended"


def test_two_sources_with_the_same_basename_do_not_overwrite(
    client: HubClient, tmp_path: Path
) -> None:
    """D2: the exact collision the flatten caused. Both files must survive."""
    _, rules_dir = _install(client, tmp_path, fx.default_pack())

    core_file = rules_dir / "core-source" / "php.yar"
    ext_file = rules_dir / "ext-source" / "php.yar"
    assert core_file.is_file(), "the first source's php.yar was overwritten"
    assert ext_file.is_file(), "the second source's php.yar is missing"
    assert fx.TEST_MARKER in core_file.read_text(encoding="utf-8")
    assert fx.TEST_MARKER_B in ext_file.read_text(encoding="utf-8")
    assert core_file.read_bytes() != ext_file.read_bytes()


def test_nested_source_paths_are_preserved(client: HubClient, tmp_path: Path) -> None:
    """A source file deeper than one directory keeps its relative path."""
    archive = fx.build_tarball(
        [
            fx.SourceSpec(
                id="sig",
                tier="core",
                files={"yara/deep/webshell.yar": fx.marker_rule("Deep_Hit", fx.TEST_MARKER)},
            )
        ]
    )
    _, rules_dir = _install(client, tmp_path, archive)

    assert (rules_dir / "sig" / "yara" / "deep" / "webshell.yar").is_file()


# ---------------------------------------------------------------------------
# Security: a hostile member must never be written outside the rules directory
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile_name",
    [
        "../../etc/passwd.yar",
        "/abs/absolute.yar",
        "a/../../b.yar",
        "yara-rules/../evil.yar",
        "yara-rules/a/../../b.yar",
        "..\\..\\windows\\evil.yar",
        "C:/windows/evil.yar",
        "yara-rules/./hidden-trick.yar",
    ],
)
def test_hostile_member_names_are_rejected(
    client: HubClient, tmp_path: Path, hostile_name: str
) -> None:
    """Every traversal shape is refused, and nothing lands outside the directory."""
    good = fx.marker_rule("Good_Hit", fx.TEST_MARKER)
    archive = _zst_tar(
        [
            ("yara-rules/good/good.yar", good.encode()),
            (hostile_name, b'rule Evil { condition: true }'),
        ]
    )
    _, rules_dir = _install(client, tmp_path, archive)

    # The legitimate file is still installed...
    assert (rules_dir / "good" / "good.yar").is_file()
    # ...and nothing escaped. The temp dir contains only the archive and rules.
    outside = {
        path.name
        for path in tmp_path.iterdir()
        if path.name not in {"pack.tar.zst", "yara-rules"}
    }
    assert outside == set(), f"files were written outside the rules directory: {outside}"
    # No traversal-named file anywhere below the rules directory either.
    written = {path.name for path in rules_dir.rglob("*") if path.is_file()}
    assert "evil.yar" not in written
    assert "passwd.yar" not in written
    assert "absolute.yar" not in written
    assert "b.yar" not in written


def test_symlink_member_is_not_written(client: HubClient, tmp_path: Path) -> None:
    """A symlink member is filtered before extraction (m.isfile() is False)."""
    archive = _zst_tar(
        [("yara-rules/good/good.yar", fx.marker_rule("Good_Hit", fx.TEST_MARKER).encode())],
        symlinks=[("yara-rules/evil/link.yar", "/etc/passwd")],
    )
    _, rules_dir = _install(client, tmp_path, archive)

    assert (rules_dir / "good" / "good.yar").is_file()
    link = rules_dir / "evil" / "link.yar"
    assert not link.exists(), "a symlink member was written"
    assert not link.is_symlink()


def test_a_rejected_member_does_not_disturb_the_live_directory(
    client: HubClient, tmp_path: Path
) -> None:
    """A pack mixing good and hostile members still installs only the good files."""
    first = fx.build_tarball(
        [
            fx.SourceSpec(
                id="src",
                tier="core",
                files={"a.yar": fx.marker_rule("First_Hit", fx.TEST_MARKER)},
            )
        ]
    )
    _, rules_dir = _install(client, tmp_path, first)
    assert (rules_dir / "src" / "a.yar").is_file()

    second = _zst_tar(
        [
            ("yara-rules/src/b.yar", fx.marker_rule("Second_Hit", fx.TEST_MARKER_B).encode()),
            ("yara-rules/src/../../escape.yar", b"rule Escaped { condition: true }"),
        ]
    )
    _install(client, tmp_path, second)

    # The directory was replaced wholesale (that is the contract) and nothing
    # escaped. The surviving file is the new pack's, not a blend.
    assert (rules_dir / "src" / "b.yar").is_file()
    assert not (rules_dir / "src" / "a.yar").exists()
    assert not (tmp_path / "escape.yar").exists()


def test_unexpected_member_types_are_ignored(client: HubClient, tmp_path: Path) -> None:
    """Only rule files and the two metadata files are written."""
    archive = _zst_tar(
        [
            ("yara-rules/good/good.yar", fx.marker_rule("Good_Hit", fx.TEST_MARKER).encode()),
            ("yara-rules/INDEX.json", b"{}"),
            ("yara-rules/NOTICE.txt", b"notice"),
            ("yara-rules/payload.php", b"<?php echo 1; ?>"),
            ("yara-rules/script.sh", b"#!/bin/sh\necho hi\n"),
            ("yara-rules/nested/INDEX.json", b"{}"),
        ]
    )
    _, rules_dir = _install(client, tmp_path, archive)

    assert (rules_dir / "good" / "good.yar").is_file()
    assert (rules_dir / "INDEX.json").is_file()
    assert (rules_dir / "NOTICE.txt").is_file()
    assert not (rules_dir / "payload.php").exists(), "a non-rule member was written"
    assert not (rules_dir / "script.sh").exists(), "a non-rule member was written"
    assert not (rules_dir / "nested" / "INDEX.json").exists(), (
        "a metadata name inside a source directory must not be treated as the pack index"
    )


def test_repeated_install_is_idempotent(client: HubClient, tmp_path: Path) -> None:
    """Installing the same pack twice leaves the same directory."""
    archive_bytes = fx.default_pack()
    _, rules_dir = _install(client, tmp_path, archive_bytes)
    first = sorted(p.relative_to(rules_dir).as_posix() for p in rules_dir.rglob("*") if p.is_file())
    _, rules_dir = _install(client, tmp_path, archive_bytes)
    second = sorted(p.relative_to(rules_dir).as_posix() for p in rules_dir.rglob("*") if p.is_file())
    assert first == second


# ---------------------------------------------------------------------------
# Unit level: the path normaliser on its own
# ---------------------------------------------------------------------------


def test_safe_member_path_strips_the_pack_prefix() -> None:
    result = _safe_member_path("yara-rules/signature-base/yara/gen_webshells.yar")
    assert result is not None
    assert result.as_posix() == "signature-base/yara/gen_webshells.yar"


def test_safe_member_path_keeps_a_flat_legacy_name() -> None:
    """An old flat pack has no source directory; it must still resolve."""
    result = _safe_member_path("yara-rules/legacy_rule.yar")
    assert result is not None
    assert result.as_posix() == "legacy_rule.yar"


@pytest.mark.parametrize(
    "name",
    [
        "",
        "/abs.yar",
        "../up.yar",
        "yara-rules/../up.yar",
        "yara-rules/a/../../up.yar",
        "yara-rules/./x.yar",
        "C:/drive.yar",
        "c:drive.yar",
        "yara-rules/back\\slash.yar",
        "yara-rules/",
    ],
)
def test_safe_member_path_rejects_hostile_names(name: str) -> None:
    assert _safe_member_path(name) is None


@pytest.mark.parametrize(
    "name",
    [
        # A drive letter only becomes the first component after the pack prefix
        # is stripped, so it must be re-checked at that point.
        "yara-rules/C:/Windows/evil.yar",
        "yara-rules/c:evil.yar",
        # Windows reserved device names: legal POSIX, hostile on Windows.
        "yara-rules/src/CON.yar",
        "yara-rules/src/nul.yar",
        "yara-rules/src/COM1.yar",
        "yara-rules/src/lpt9.yar",
        # A trailing dot/space is silently stripped by Windows, so "a." and "a"
        # would collide.
        "yara-rules/src/trailing.yar.",
        "yara-rules/src/trailing.yar ",
    ],
)
def test_safe_member_path_rejects_windows_hostile_components(name: str) -> None:
    """Dev-environment tidiness (the client is Linux) -- but cheap to refuse."""
    assert _safe_member_path(name) is None


def test_a_drive_letter_after_the_prefix_never_escapes(client: HubClient, tmp_path: Path) -> None:
    """Even if a name were allowed through, containment is the real guarantee."""
    archive = _zst_tar(
        [
            ("yara-rules/good/good.yar", fx.marker_rule("Good_Hit", fx.TEST_MARKER).encode()),
            ("yara-rules/C:/Windows/evil.yar", b"rule Evil { condition: true }"),
        ]
    )
    _, rules_dir = _install(client, tmp_path, archive)

    assert (rules_dir / "good" / "good.yar").is_file()
    # Refused outright, so no C: component is ever joined to the destination.
    written = {p.as_posix() for p in rules_dir.rglob("*") if p.is_file()}
    assert not any("evil" in path for path in written), written
    outside = {
        path.name for path in tmp_path.iterdir() if path.name not in {"pack.tar.zst", "yara-rules"}
    }
    assert outside == set()


def test_safe_member_path_collapses_duplicate_slashes() -> None:
    """``//`` collapses rather than producing an empty component (HC-2)."""
    result = _safe_member_path("yara-rules//a.yar")
    assert result is not None
    assert result.as_posix() == "a.yar"
