"""Build synthetic hub snapshots shaped like a real ``yara-rules.tar.zst``.

The real artifact is produced by the hub repo (``H0-CONTRACT.md`` §2 HC-2/HC-3);
this module builds a small equivalent so the client's tests never depend on the
other repository being present, and never on the network.

The layout is deliberately the authenticated one:

    yara-rules/INDEX.json
    yara-rules/NOTICE.txt
    yara-rules/<source_id>/<original relative path>.yar

Rule content is always synthetic (``PILLAR-TEST-MARKER`` and friends). No real
malware and no real-looking credentials ever appear here.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from dataclasses import dataclass, field
from typing import Any

import zstandard

#: Marker used by every synthetic rule; chosen so it cannot collide with
#: anything a real upstream rule would match.
TEST_MARKER = "PILLAR-TEST-MARKER"

#: A second, distinct marker so a test can prove two sources stay separate.
#: Deliberately not a superstring of :data:`TEST_MARKER`: a rule matching one
#: must not fire on the other, or a two-source test cannot tell them apart.
TEST_MARKER_B = "PILLAR-EXTENDED-MARKER"


def marker_rule(rule_name: str, marker: str) -> str:
    """A minimal valid YARA rule matching a synthetic marker string."""
    return (
        f"rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        f'        description = "synthetic test rule matching {marker}"\n'
        "    strings:\n"
        f'        $m = "{marker}" ascii\n'
        "    condition:\n"
        "        $m\n"
        "}\n"
    )


@dataclass
class SourceSpec:
    """One source to place in the generated pack."""

    id: str
    tier: str = "extended"
    ref: str = "0" * 40
    license: str = "TEST-1.0"
    attribution: str = ""
    #: ``{relative path under the source dir: rule body}``.
    files: dict[str, str] = field(default_factory=dict)


def count_rules(body: str) -> int:
    """Count YARA rule declarations in *body*.

    Counting the text ``"rule "`` over-counts, because a ``description`` string
    can contain it too; a rule declaration starts a line with ``rule``.
    """
    return sum(1 for line in body.splitlines() if line.startswith("rule "))


def build_index(sources: list[SourceSpec]) -> dict[str, Any]:
    """Build the ``INDEX.json`` payload (HC-3), sorted by id then path."""
    payload_sources: list[dict[str, Any]] = []
    for source in sorted(sources, key=lambda item: item.id):
        files: list[dict[str, Any]] = []
        for relative in sorted(source.files):
            body = source.files[relative]
            files.append(
                {
                    "path": f"{source.id}/{relative}",
                    "sha256": hashlib.sha256(body.encode()).hexdigest(),
                    "rule_count": count_rules(body),
                }
            )
        payload_sources.append(
            {
                "id": source.id,
                "ref": source.ref,
                "license": source.license,
                "attribution": source.attribution or source.id,
                "tier": source.tier,
                "files": files,
            }
        )
    return {
        "index_schema": 1,
        "generated_at": "2026-11-29T00:00:00Z",
        "sources": payload_sources,
    }


def build_notice(sources: list[SourceSpec]) -> str:
    """Build the plain-text ``NOTICE.txt`` (HC-3)."""
    lines = ["Pillar YARA rule pack — attribution notice", ""]
    for source in sorted(sources, key=lambda item: item.id):
        lines.extend(
            [
                f"id: {source.id}",
                f"repo: {source.id}",
                f"ref: {source.ref}",
                f"license: {source.license}",
                f"attribution: {source.attribution or source.id}",
                "",
            ]
        )
    return "\n".join(lines)


def build_tarball(
    sources: list[SourceSpec],
    *,
    include_index: bool = True,
    include_notice: bool = True,
    extra_members: dict[str, bytes] | None = None,
    symlinks: dict[str, str] | None = None,
) -> bytes:
    """Return a zstd-compressed tar of the pack, deterministic and HC-2 shaped.

    Args:
        sources: Sources to include.
        include_index: Whether to write ``INDEX.json`` (tests exercise its absence).
        include_notice: Whether to write ``NOTICE.txt``.
        extra_members: Additional raw members, used by hostile-input tests.
        symlinks: ``{name: target}`` symlink members, used by hostile-input tests.
    """
    members: list[tuple[str, bytes]] = []
    if include_index:
        members.append(
            ("yara-rules/INDEX.json", json.dumps(build_index(sources), indent=2).encode())
        )
    if include_notice:
        members.append(("yara-rules/NOTICE.txt", build_notice(sources).encode()))
    for source in sources:
        for relative, body in sorted(source.files.items()):
            members.append((f"yara-rules/{source.id}/{relative}", body.encode()))
    for name, payload in sorted((extra_members or {}).items()):
        members.append((name, payload))

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, payload in members:
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(payload))
        for name, target in sorted((symlinks or {}).items()):
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info)
    return zstandard.ZstdCompressor(level=1).compress(buffer.getvalue())


def default_pack() -> bytes:
    """A small two-source pack used by most tests.

    ``core-source`` carries a ``core``-tier rule; ``ext-source`` carries an
    ``extended``-tier one. Both files are named ``php.yar`` on purpose: that is
    the basename collision the flatten bug used to lose.
    """
    return build_tarball(
        [
            SourceSpec(
                id="core-source",
                tier="core",
                ref="a" * 40,
                license="DRL-1.1",
                attribution="Core Test Source",
                files={"php.yar": marker_rule("Core_Source_Hit", TEST_MARKER)},
            ),
            SourceSpec(
                id="ext-source",
                tier="extended",
                ref="b" * 40,
                license="GPL-3.0",
                attribution="Extended Test Source",
                files={"php.yar": marker_rule("Ext_Source_Hit", TEST_MARKER_B)},
            ),
        ]
    )
