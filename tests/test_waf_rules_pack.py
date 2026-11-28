"""Tests for the JSON -> C-extension rule file conversion.

The bug this guards against is the worst kind for a WAF: an extension that is
loaded, healthy and matching nothing. The C extension and the PHP sensor define
the *same* function names so the sensor can prefer the fast path, so an
extension with an empty rule file shadows the sensor's own implementation and
the site is unprotected while every check passes.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pillar.waf.rules_pack import (
    PACK_RELPATH,
    RulePackError,
    convert_pack,
    ensure_installed,
    find_pack,
    pack_to_lines,
    write_rules_file,
)

REPO = Path(__file__).resolve().parent.parent


def test_the_shipped_pack_converts() -> None:
    """The real waf/rules/builtin.json must convert without error."""
    pack = REPO / PACK_RELPATH
    assert pack.is_file(), f"missing rule pack: {pack}"
    text = convert_pack(pack)
    lines = [ln for ln in text.splitlines() if ln]
    assert len(lines) >= 15, f"expected the full pack, got {len(lines)} rules"
    for line in lines:
        fields = line.split("|", 3)
        assert len(fields) == 4, f"malformed rule line: {line}"
        rule_id, severity, sources, pattern = fields
        assert rule_id.startswith("PILLAR-"), rule_id
        assert severity in {"low", "medium", "high"}, severity
        assert sources, f"rule {rule_id} has no sources"
        assert pattern, f"rule {rule_id} has no pattern"


def test_alternation_survives_conversion() -> None:
    """A regex alternation contains '|', which is also the field separator.

    The C parser splits on the first three pipes and takes the remainder as the
    pattern, so an alternation must pass through verbatim. An earlier converter
    rewrote '|' to \\x7c, which turned alternation into a literal and made the
    time-based SQLi rule match nothing.
    """
    pack = {"rules": [{"id": "PILLAR-T", "severity": "high", "pattern": "a|b"}]}
    lines = pack_to_lines(pack)
    assert lines == ["PILLAR-T|high|args|a|b"]
    # Splitting the way the C side does must recover the whole pattern.
    assert lines[0].split("|", 3)[3] == "a|b"


def test_sources_come_from_targets_or_sources() -> None:
    pack = {
        "rules": [
            {"id": "PILLAR-A", "severity": "high", "targets": ["GET", "POST"], "pattern": "x"},
            {"id": "PILLAR-B", "severity": "low", "sources": ["COOKIE"], "pattern": "y"},
            {"id": "PILLAR-C", "severity": "medium", "pattern": "z"},
        ]
    }
    lines = pack_to_lines(pack)
    assert lines[0].endswith("GET+POST|x")
    assert lines[1].endswith("COOKIE|y")
    assert lines[2].endswith("args|z")


def test_a_newline_in_a_pattern_is_refused() -> None:
    """A newline would split one rule into two malformed lines."""
    pack = {"rules": [{"id": "PILLAR-N", "severity": "high", "pattern": "a\nb"}]}
    with pytest.raises(RulePackError):
        pack_to_lines(pack)


def test_an_empty_pack_is_refused() -> None:
    with pytest.raises(RulePackError):
        pack_to_lines({"rules": []})
    with pytest.raises(RulePackError):
        pack_to_lines({})


def test_rules_without_an_id_or_pattern_are_skipped() -> None:
    pack = {
        "rules": [
            {"id": "", "pattern": "a"},
            {"id": "PILLAR-OK", "pattern": "b"},
            {"severity": "high", "pattern": "c"},
        ]
    }
    assert len(pack_to_lines(pack)) == 1


def test_write_is_atomic(tmp_path: Path) -> None:
    """A reader must never see a half-written rule file."""
    source = tmp_path / "pack.json"
    source.write_text(
        json.dumps({"rules": [{"id": "PILLAR-A", "severity": "high", "pattern": "x"}]}),
        encoding="utf-8",
    )
    target = tmp_path / "out" / "pillar.rules"
    assert write_rules_file(source, target) == 1
    assert target.read_text(encoding="utf-8").startswith("PILLAR-A|high|")
    assert not list(target.parent.glob("*.tmp")), "temp file left behind"


def test_ensure_installed_creates_the_file(tmp_path: Path) -> None:
    target = tmp_path / "waf-rules" / "pillar.rules"
    count = ensure_installed(target, start=REPO)
    assert count is not None and count >= 15
    assert target.is_file()


def test_ensure_installed_is_idempotent(tmp_path: Path) -> None:
    target = tmp_path / "waf-rules" / "pillar.rules"
    first = ensure_installed(target, start=REPO)
    mtime = target.stat().st_mtime_ns
    second = ensure_installed(target, start=REPO)
    assert first == second
    assert target.stat().st_mtime_ns == mtime, "must not rewrite an up-to-date file"


def test_find_pack_locates_a_checkout() -> None:
    assert find_pack(REPO / "pillar") is not None


def test_find_pack_covers_every_install_layout() -> None:
    """Every layout the packaging produces must be searched.

    This is a prose check on purpose: the failure it guards against is a
    missing search path, which cannot be reproduced in a test that only sees
    the source tree. The DEB puts the pack at /usr/share/pillar/src/waf/rules
    and the RPM at /usr/lib/pillar/waf/rules, while the *module* is imported
    from the venv's site-packages -- so neither layout is reachable by walking
    up from ``__file__``. An install that misses this ships a WAF that is
    loaded and matches nothing.
    """
    import inspect

    source = inspect.getsource(find_pack)
    for layout in (
        "/usr/lib/pillar",  # RPM %{_prefix}/lib/pillar
        "/usr/share/pillar/src",  # DEB usr/share/pillar/src
        "/opt/pillar",  # install.sh prefix
    ):
        assert layout in source, f"find_pack must search {layout}"


def test_ensure_installed_returns_none_without_a_pack(tmp_path: Path) -> None:
    """A host with no rule pack must not crash; the extension is simply unarmed."""
    empty = tmp_path / "empty"
    empty.mkdir()
    # No pack under `empty`, and the machine paths do not exist in the test env.
    result = ensure_installed(tmp_path / "out.rules", start=empty)
    assert result is None or result > 0  # tolerate a pack in /usr/lib/pillar
