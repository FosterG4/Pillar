"""Tests for the WAF extension/sensor interaction (regressions found in the field).

These do not require the compiled extension. They pin the two behaviours that
made a real cPanel deployment *look* protected while blocking nothing:

1. The C extension and the PHP sensor deliberately define the SAME function
   names, so the sensor's ``if (!function_exists(...))`` guard skips its own
   implementation when the extension is loaded. That only works if the
   extension has rules -- with an empty ``pillar_waf.rules_path`` it defines the
   functions and matches nothing, and the WAF protects nothing while reporting
   healthy.

2. The extension gated on the ``pillar_waf.mode`` INI value, while the operator
   sets ``PILLAR_WAF_MODE`` in the environment (which is what the sensor reads
   and what the docs say). With the extension loaded its answer wins, so
   ``PILLAR_WAF_MODE=block`` silently did nothing: attacks were logged as
   ``action: monitor`` and served with HTTP 200.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SENSOR = REPO / "waf" / "php-sensor" / "pillar-sensor.php"
EXT_C = REPO / "waf" / "ext" / "pillar_waf.c"
RULES_JSON = REPO / "waf" / "rules" / "builtin.json"
INTEGRATION = REPO / "cpanel" / "install-integration.sh"


# ---------------------------------------------------------------------------
# The rule pack the extension is fed
# ---------------------------------------------------------------------------


def _pack() -> dict:
    return json.loads(RULES_JSON.read_text(encoding="utf-8"))


def test_rule_pack_is_valid_json_with_rules() -> None:
    pack = _pack()
    assert isinstance(pack.get("rules"), list)
    assert len(pack["rules"]) >= 10


def test_every_rule_has_the_fields_the_installer_uses() -> None:
    for rule in _pack()["rules"]:
        assert rule["id"], rule
        assert rule["severity"] in {"low", "medium", "high"}, rule
        assert rule["pattern"], rule
        assert isinstance(rule.get("targets"), list), rule


def test_xss_event_handlers_are_high_severity() -> None:
    """onerror=/onload= must block: only `high` hits block.

    The rule declared action=block with severity=medium, and the gate only
    blocks high -- so ``<img onerror=alert(1)>`` was served with HTTP 200.
    """
    rules = {r["id"]: r for r in _pack()["rules"]}
    assert "PILLAR-XSS-EVENT" in rules
    event_rule = rules["PILLAR-XSS-EVENT"]
    assert event_rule["severity"] == "high", (
        "PILLAR-XSS-EVENT must be high severity or inline event handlers are "
        "logged but never blocked"
    )
    assert re.search(event_rule["pattern"], "<img onerror=alert(1)>", re.IGNORECASE)


# ---------------------------------------------------------------------------
# The installer must generate the rules file the extension reads
# ---------------------------------------------------------------------------


def test_installer_generates_the_extension_rules_file() -> None:
    script = INTEGRATION.read_text(encoding="utf-8")
    assert "WAF_RULES_TXT" in script
    assert "pillar_waf.rules_path" in script, (
        "without rules_path the extension defines the WAF functions and matches "
        "nothing, and the sensor's PHP implementation is skipped"
    )
    assert "builtin.json" in script


def test_installer_does_not_hardcode_the_extension_mode() -> None:
    """Pinning pillar_waf.mode in the generated ini overrides PILLAR_WAF_MODE."""
    script = INTEGRATION.read_text(encoding="utf-8")
    assert "pillar_waf.mode =" not in script, (
        "the ini must not pin pillar_waf.mode: it overrides PILLAR_WAF_MODE and "
        "leaves a server that logs attacks but never blocks them"
    )


# ---------------------------------------------------------------------------
# The extension's semantics must match the sensor's
# ---------------------------------------------------------------------------


def test_extension_compiles_patterns_case_insensitively() -> None:
    """Every rule in the pack is written for /i matching.

    PCRE2_CASELESS was missing, so ``UNION SELECT`` bypassed a rule written to
    catch ``union select`` while the same extension blocked XSS.
    """
    source = EXT_C.read_text(encoding="utf-8")
    assert "PCRE2_CASELESS" in source, (
        "the extension must compile rules case-insensitively; the sensor wraps "
        "each pattern as /(pattern)/i and SQL keywords are often upper-case"
    )


def test_extension_honours_the_environment_mode() -> None:
    """PILLAR_WAF_MODE must win over pillar_waf.mode, where it is set."""
    source = EXT_C.read_text(encoding="utf-8")
    match = re.search(
        r"static bool pillar_mode_is_block\(void\)\s*\{(.*?)\n\}", source, re.S
    )
    assert match, "pillar_mode_is_block() not found"
    body = match.group(1)
    assert "PILLAR_WAF_MODE" in body, (
        "the extension must read PILLAR_WAF_MODE: it is the operator-facing "
        "switch and what the PHP sensor uses"
    )
    assert "getenv" in body


def test_the_sensor_and_extension_share_the_mode_variable_name() -> None:
    """Both halves must read the same variable, or they disagree."""
    sensor = SENSOR.read_text(encoding="utf-8")
    ext = EXT_C.read_text(encoding="utf-8")
    assert "PILLAR_WAF_MODE" in sensor
    assert "PILLAR_WAF_MODE" in ext


def test_patterns_are_not_rewritten_before_reaching_the_extension() -> None:
    """The C parser takes everything after the third '|' as the pattern.

    An earlier converter escaped '|' to \\x7c, silently turning regex
    alternation into a literal so the time-based SQLi rule never matched.
    """
    source = EXT_C.read_text(encoding="utf-8")
    assert "memchr(line, '|'" in source, "the parser splits on the first 3 pipes"
    script = INTEGRATION.read_text(encoding="utf-8")
    # Only code matters, not the comment that records why this was wrong before.
    code_lines = [
        line for line in script.splitlines() if not line.lstrip().startswith("#")
    ]
    code = "\n".join(code_lines)
    assert "\\x7c" not in code, "patterns must be passed through verbatim"
    assert "pattern.replace(" not in code, "the pattern must not be rewritten"
