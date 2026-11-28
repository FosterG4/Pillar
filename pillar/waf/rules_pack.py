"""Convert the JSON rule pack into the C extension's line format.

The C extension reads a simple line format (``id|severity|sources|pattern``) and
the shipped rule pack is JSON. That conversion used to live only inside
``cpanel/install-integration.sh``, which meant a **package install never produced
the rules file at all**.

That failure is not cosmetic. The extension and the PHP sensor deliberately
define the *same* function names so the sensor can prefer the faster C path. An
extension loaded with an empty ``pillar_waf.rules_path`` still defines those
functions, matches nothing, and the sensor's ``if (!function_exists(...))`` guard
skips its own implementation — so the WAF protects nothing while every health
check looks fine. It was verified on a real cPanel host: after an RPM install,
``php -r 'echo pillar_waf_rules_count();'`` printed ``0``.

Having the conversion here means every install path (package, script, or a
hand-built venv) can produce the file from the same code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

#: Where the installed rule pack is expected to live, relative to a repo root.
PACK_RELPATH = Path("waf") / "rules" / "builtin.json"


class RulePackError(RuntimeError):
    """The JSON rule pack could not be read or was not in the expected shape."""


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def pack_to_lines(pack: Any) -> list[str]:
    """Render a parsed JSON pack as C-extension rule lines.

    ``sources`` becomes the extension's pipe-free field; the C parser splits on
    the first three ``|`` with ``memchr`` and takes the remainder as the pattern,
    so a pattern may itself contain ``|`` (regex alternation).
    """
    if not isinstance(pack, dict):
        raise RulePackError("rule pack must be a JSON object")
    rules = pack.get("rules")
    if not isinstance(rules, list) or not rules:
        raise RulePackError("rule pack has no 'rules' array")

    lines: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_id = _as_text(rule.get("id")).strip()
        pattern = _as_text(rule.get("pattern"))
        if not rule_id or not pattern:
            continue
        # A newline in a pattern would split one rule into two, and the second
        # half would be parsed as a rule line with a nonsense id.
        if "\n" in pattern or "\r" in pattern:
            raise RulePackError(f"rule {rule_id!r} has a newline in its pattern")

        severity = _as_text(rule.get("severity")) or "medium"
        raw_sources = rule.get("sources", rule.get("targets"))
        if isinstance(raw_sources, list):
            sources = "+".join(_as_text(s) for s in raw_sources if _as_text(s))
        else:
            sources = _as_text(raw_sources)
        if not sources:
            sources = "args"

        lines.append(f"{rule_id}|{severity}|{sources}|{pattern}")
    if not lines:
        raise RulePackError("rule pack produced no usable rules")
    return lines


def convert_pack(source: Path) -> str:
    """Read a JSON rule pack and return the line-format text."""
    try:
        raw = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulePackError(f"cannot read {source}: {exc}") from None
    try:
        pack = json.loads(raw)
    except ValueError as exc:
        raise RulePackError(f"{source} is not valid JSON: {exc}") from None
    return "\n".join(pack_to_lines(pack)) + "\n"


def write_rules_file(source: Path, target: Path) -> int:
    """Convert ``source`` and write it to ``target``. Returns the rule count.

    Written atomically: a reader must never load a half-written rule file, which
    would drop rules silently for the life of the process.
    """
    text = convert_pack(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(target)
    return text.count("\n")


def find_pack(start: Path | None = None) -> Path | None:
    """Locate ``waf/rules/builtin.json``.

    Search order: the given directory and its parents (a source checkout), the
    directory above the installed ``pillar`` package (a venv install whose
    source tree sits beside it, which is how ``install.sh`` and the packages
    lay it out), then the known install prefixes.
    """
    candidates: list[Path] = []
    if start is not None:
        here = start.resolve()
        candidates.extend([here, *here.parents])
    # A package install puts the tree at /usr/lib/pillar (RPM) or
    # /usr/share/pillar/src (DEB), and only the *package* is copied into the
    # venv -- so the pack is a sibling of the venv's site-packages, not of the
    # importable module. Both layouts are listed explicitly.
    candidates.extend(
        [
            Path(__file__).resolve().parent.parent.parent,
            Path("/usr/lib/pillar"),
            Path("/usr/share/pillar/src"),
            Path("/usr/share/pillar"),
            Path("/opt/pillar/lib/pillar"),
            Path("/opt/pillar"),
        ]
    )
    for base in candidates:
        candidate = base / PACK_RELPATH
        if candidate.is_file():
            return candidate
    return None


def ensure_installed(target: Path, *, start: Path | None = None) -> int | None:
    """Make sure ``target`` exists and is current. Returns the rule count.

    Returns ``None`` when no rule pack can be found, which is not an error: the
    agent must run on a host where the WAF extension is not installed at all.
    """
    pack = find_pack(start)
    if pack is None:
        return None
    try:
        if target.is_file() and target.stat().st_mtime >= pack.stat().st_mtime:
            return target.read_text(encoding="utf-8").count("\n")
    except OSError:
        pass
    try:
        return write_rules_file(pack, target)
    except RulePackError:
        return None
