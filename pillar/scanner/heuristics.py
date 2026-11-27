"""Behavior heuristics: content-based detection without signatures.

Flags common malware patterns in PHP, JavaScript/HTML, .htaccess and cron files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pillar.logging_setup import get_logger

log = get_logger(__name__)


@dataclass
class HeuristicHit:
    rule_id: str
    description: str
    severity: str  # low | medium | high


@dataclass
class HeuristicReport:
    hits: list[HeuristicHit] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        order = {"low": 0, "medium": 1, "high": 2}
        return max((h.severity for h in self.hits), key=lambda s: order[s], default="low")


_PHP_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "PHP_EVAL_CHAIN",
        "eval() over nested decode/gzip chains (classic webshell obfuscation)",
        "high",
        re.compile(r"eval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13|rawurldecode)\s*\("),
    ),
    (
        "PHP_ASSERT_EVAL",
        "assert() used as eval() substitute",
        "high",
        re.compile(r"\bassert\s*\(\s*(base64_decode|gzinflate|\$_(GET|POST|REQUEST|COOKIE))"),
    ),
    (
        "PHP_PREG_E",
        "preg_replace with /e modifier (code execution)",
        "high",
        re.compile(r"preg_replace\s*\(\s*['\"][^'\"]*/e['\"]"),
    ),
    (
        "PHP_VAR_FUNC",
        "variable function invocation with request input",
        "medium",
        re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\("),
    ),
    (
        "PHP_LONG_HEX",
        "very long hex string (likely packed payload)",
        "medium",
        re.compile(r"['\"][0-9a-fA-F]{512,}['\"]"),
    ),
    (
        "PHP_REMOTE_INCL",
        "remote file inclusion pattern",
        "high",
        re.compile(r"(include|require)(_once)?\s*\(\s*['\"](https?|php|data|ftp)://"),
    ),
    (
        "PHP_SHELL_EXEC",
        "shell execution combined with request input",
        "high",
        re.compile(r"(shell_exec|system|passthru|exec|popen)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)"),
    ),
    (
        "PHP_GZWRITE_SELF",
        "self-writing gz-encoded payload (dropper behavior)",
        "medium",
        re.compile(r"file_put_contents\s*\([^)]*base64_decode"),
    ),
]

_JS_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "JS_HIDDEN_IFRAME",
        "hidden iframe injection",
        "high",
        re.compile(r"<iframe[^>]+(width|height)\s*=\s*['\"]0['\"][^>]*>", re.IGNORECASE),
    ),
    (
        "JS_EVAL_UNPACK",
        "eval(unpack/unescape) obfuscation",
        "medium",
        re.compile(r"eval\s*\(\s*(unescape|atob|String\.fromCharCode|decodeURIComponent)\s*\("),
    ),
    (
        "JS_META_REFRESH",
        "meta refresh redirect injection",
        "medium",
        re.compile(r"<meta[^>]+http-equiv\s*=\s*['\"]refresh['\"]", re.IGNORECASE),
    ),
]

_HTACCESS_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "HTACCESS_REWRITE_EXT",
        "RewriteRule redirecting to external host",
        "high",
        re.compile(r"RewriteRule\s+\S+\s+https?://(?!%{HTTP_HOST})"),
    ),
    (
        "HTACCESS_PREPEND",
        "auto_prepend_file hijack",
        "high",
        re.compile(r"php_value\s+auto_prepend_file"),
    ),
]

_CRON_RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "CRON_WEBDIR_EXEC",
        "cron executing from web-writable path",
        "high",
        re.compile(r"(public_html|www|html|tmp)/\S+\s*(;|$)"),
    ),
]

_RULESETS: dict[str, list[tuple[str, str, str, re.Pattern[str]]]] = {
    ".php": _PHP_RULES,
    ".phtml": _PHP_RULES,
    ".inc": _PHP_RULES,
    ".js": _JS_RULES,
    ".html": _JS_RULES,
    ".htm": _JS_RULES,
    ".htaccess": _HTACCESS_RULES,
    ".sh": _CRON_RULES,
}

_MAX_SCAN_BYTES = 2 * 1024 * 1024


def scan_content(path: str, content: str) -> HeuristicReport:
    report = HeuristicReport()
    suffix = path.lower()
    rules = None
    for ext, rs in _RULESETS.items():
        if suffix.endswith(ext):
            rules = rs
            break
    if rules is None:
        return report
    for rule_id, desc, severity, pattern in rules:
        if pattern.search(content):
            report.hits.append(HeuristicHit(rule_id=rule_id, description=desc, severity=severity))
    return report


def scan_file(path: str, max_bytes: int = _MAX_SCAN_BYTES) -> HeuristicReport:
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
    except OSError as exc:
        log.debug("heuristics: cannot read %s: %s", path, exc)
        return HeuristicReport()
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:
        return HeuristicReport()
    return scan_content(path, text)
