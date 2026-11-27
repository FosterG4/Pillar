"""Verify docs/ against the code. Scratch tool — do not commit.

Checks:
  1. every PILLAR_* setting in pillar/config.py appears in docs/install.md
     with the correct default
  2. every CLI command in pillar/cli.py appears in docs/admin-guide.md
  3. every route in pillar/api/app.py appears in docs/api.md
  4. every repo path mentioned in the docs exists
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOCS = ROOT / "docs"

failures: list[str] = []


def read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def split_row(line: str) -> list[str]:
    """Split a markdown table row on unescaped pipes."""
    body = line.strip()
    if body.startswith("|"):
        body = body[1:]
    if body.endswith("|"):
        body = body[:-1]
    cells, cur, i = [], "", 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body) and body[i + 1] == "|":
            cur += "|"
            i += 2
            continue
        if ch == "|":
            cells.append(cur.strip())
            cur = ""
            i += 1
            continue
        cur += ch
        i += 1
    cells.append(cur.strip())
    return cells


def norm_default(value: str) -> str:
    v = value.strip().strip("`").strip("*").strip()
    v = v.strip('"').strip("'")
    low = v.lower()
    if low in ("true", "false"):
        return low
    return v


# ---------------------------------------------------------------- 1. env vars
def check_env_vars() -> None:
    src = read(ROOT / "pillar" / "config.py")
    doc = read(DOCS / "install.md")

    field_re = re.compile(
        r"^    ([a-z][a-z0-9_]*):\s*([^=\n]+?)\s*=\s*(.+)$", re.MULTILINE
    )
    found: dict[str, str] = {}
    for m in field_re.finditer(src):
        name, rhs = m.group(1), m.group(3).strip()
        if name.startswith("model_config"):
            continue
        fm = re.match(r"Field\(\s*default\s*=\s*([^,)]+)", rhs)
        if fm:
            default = fm.group(1).strip()
        elif rhs.startswith("SecretStr("):
            default = "empty"
        elif rhs.startswith("Path.home()"):
            default = "~/.pillar"
        elif rhs == "None":
            default = "unset"
        else:
            default = rhs
        found[name] = default

    print(f"[env] {len(found)} settings found in pillar/config.py")

    # A var may appear in more than one table (the Settings table and the
    # sensor env table). Collect every 4-column row and pass if any matches.
    rows: dict[str, list[list[str]]] = {}
    for line in doc.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = split_row(line)
        if not cells:
            continue
        m = re.fullmatch(r"`(PILLAR_[A-Z0-9_]+)`", cells[0])
        if m and len(cells) >= 4:
            rows.setdefault(m.group(1), []).append(cells)

    for name, default in sorted(found.items()):
        env = f"PILLAR_{name.upper()}"
        if env not in doc:
            failures.append(f"env var missing from install.md: {env}")
            continue
        candidates = rows.get(env)
        if not candidates:
            failures.append(f"env var not in a 4-column table row in install.md: {env}")
            continue
        code_default = norm_default(default)
        matched = False
        seen: list[str] = []
        for cells in candidates:
            doc_default = norm_default(cells[2])
            seen.append(doc_default)
            ok = doc_default == code_default
            if not ok and code_default == "empty":
                ok = "empty" in doc_default.lower()
            if not ok and code_default == "unset":
                ok = "unset" in doc_default.lower()
            if not ok and code_default == "~/.pillar":
                ok = "~/.pillar" in doc_default
            if ok:
                matched = True
                break
        if not matched:
            failures.append(
                f"default mismatch for {env}: code={code_default!r} doc={seen!r}"
            )
    print(f"[env] checked {len(found)} vars against install.md")


# ---------------------------------------------------------------- 2. CLI
def check_cli() -> None:
    src = read(ROOT / "pillar" / "cli.py")
    doc = read(DOCS / "admin-guide.md")

    groups = {
        "app": "",
        "intel_app": "intel ",
        "quarantine_app": "quarantine ",
        "remediate_app": "remediate ",
        "waf_app": "waf ",
        "ml_app": "waf ml ",
    }
    cmds: list[str] = []
    for m in re.finditer(
        r"^@(app|intel_app|quarantine_app|remediate_app|waf_app|ml_app)\.command\((.*?)\)",
        src,
        re.MULTILINE,
    ):
        var, arg = m.group(1), m.group(2).strip()
        name = arg.strip("\"'") if arg else None
        if name is None:
            tail = src[m.end():]
            dm = re.search(r"^def ([a-z_]+)\(", tail, re.MULTILINE)
            name = dm.group(1) if dm else "?"
        cmds.append(groups[var] + name)

    print(f"[cli] {len(cmds)} commands found in pillar/cli.py")
    for cmd in cmds:
        full = f"pillar {cmd}".strip()
        if full not in doc:
            failures.append(f"CLI command missing from admin-guide.md: {full}")
    print(f"[cli] checked {len(cmds)} commands against admin-guide.md")


# ---------------------------------------------------------------- 3. routes
def check_routes() -> None:
    src = read(ROOT / "pillar" / "api" / "app.py")
    doc = read(DOCS / "api.md")

    routes: list[tuple[str, str]] = []
    for m in re.finditer(
        r'@app\.(get|post|put|delete|patch)\(\s*\n?\s*"([^"]+)"', src
    ):
        pair = (m.group(1).upper(), m.group(2))
        if pair not in routes:
            routes.append(pair)

    print(f"[api] {len(routes)} routes found in pillar/api/app.py")
    for method, path in routes:
        if f"`{method} {path}`" not in doc:
            failures.append(f"route missing from api.md: {method} {path}")
    print(f"[api] checked {len(routes)} routes against api.md")


# ---------------------------------------------------------------- 4. paths
PATH_RE = re.compile(r"`((?:\.\./)?[A-Za-z0-9_][A-Za-z0-9_./-]*/[A-Za-z0-9_.-]+)`")
REPO_PREFIXES = (
    "pillar/",
    "waf/",
    "cpanel/",
    "deploy/",
    "docs/",
    "tests/",
    "scripts/",
    "../pillar/",
    "../waf/",
    "../cpanel/",
    "../deploy/",
    "../docs/",
    "../tests/",
)


def check_paths() -> None:
    checked = 0
    for doc in sorted(DOCS.glob("*.md")):
        text = read(doc)
        for m in PATH_RE.finditer(text):
            p = m.group(1)
            if not any(p.startswith(pre) for pre in REPO_PREFIXES):
                continue
            if any(ch in p for ch in "<>*{}"):
                continue
            target = (ROOT / p).resolve()
            checked += 1
            if not target.exists():
                failures.append(f"{doc.name}: repo path does not exist: {p}")
    print(f"[paths] checked {checked} repo-relative paths")


def main() -> int:
    check_env_vars()
    check_cli()
    check_routes()
    check_paths()
    print()
    if failures:
        print(f"FAIL — {len(failures)} mismatch(es):")
        for f in failures:
            print("  -", f)
        return 1
    print("PASS — env vars, CLI commands, routes and repo paths all matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
