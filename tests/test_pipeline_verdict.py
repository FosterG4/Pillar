"""Tests for the P0-4 verdict aggregation policy.

The rule under test: a signature (threat-intel hash or YARA) is strong evidence
and may yield ``malicious`` on its own; heuristics are *not*.  Heuristics need
two independent high-severity injection rules before a file is called
malicious, a single one is ``suspicious``, and ``.htaccess`` findings never
become malicious from heuristics alone.

That distinction is safety-critical, not cosmetic: in ``active`` mode
``malicious`` triggers auto-quarantine, so the old ``single high hit ->
malicious`` mapping meant one benign Google Tag Manager iframe deleted a
customer file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.intel.cache import Indicator, IntelCache
from pillar.scanner import pipeline as pipeline_module
from pillar.scanner.heuristics import KIND_CONFIG, HeuristicHit, HeuristicReport
from pillar.scanner.pipeline import (
    WEB_EXTENSIONS,
    Scanner,
    ScanResult,
    Verdict,
    _aggregate_heuristics,
)

# A real Google Tag Manager snippet: hidden zero-size iframe, no src (GTM
# injects it client side), shipped by millions of legitimate sites.
GTM_SNIPPET = """<!DOCTYPE html>
<html>
<head>
<!-- Google Tag Manager -->
<script>(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':
new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],
j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src=
'https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);
})(window,document,'script','dataLayer','GTM-XXXXXX');</script>
</head>
<body>
<!-- Google Tag Manager (noscript) -->
<noscript>
<iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XXXXXX"
height="0" width="0" style="display:none;visibility:hidden"></iframe>
</noscript>
</body>
</html>
"""

# Two genuinely independent high-severity constructs in one file.
TWO_SIGNALS_PHP = (
    "<?php\n"
    "eval(gzinflate(base64_decode('AAAA')));\n"        # PHP_EVAL_CHAIN
    "echo shell_exec($_GET['cmd']);\n"                  # PHP_SHELL_EXEC
    "?>"
)

# A hidden iframe pointing at an unknown host: a single JS_HIDDEN_IFRAME hit.
HIDDEN_IFRAME_HTML = (
    "<html><body>"
    "<iframe src='http://203.0.113.7/track' width='0' height='0'></iframe>"
    "</body></html>"
)

HIDDEN_IFRAME_HTML_2 = (
    "<html><body>"
    "<iframe src='http://198.51.100.9/pixel' width='0' height='0'></iframe>"
    "<iframe src='http://192.0.2.44/pixel' width='0' height='0'></iframe>"
    "</body></html>"
)

HTACCESS_PREPEND = "php_value auto_prepend_file /home/alice/public_html/x.php\n"
HTACCESS_TWO_SIGNALS = (
    "php_value auto_prepend_file /home/alice/public_html/x.php\n"
    "AddType application/x-httpd-php .png\n"
    "RewriteRule .* http://45.33.12.9/\n"
)

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _scanner(tmp_path: Path, hashes: list[str] | None = None) -> Scanner:
    cache = IntelCache(tmp_path / "intel.db")
    if hashes:
        cache.upsert_many([Indicator(h, "sha256", "malwarebazaar") for h in hashes])
    return Scanner(cache)


def _hit(rule_id: str, severity: str, kind: str = "injection") -> HeuristicHit:
    return HeuristicHit(rule_id=rule_id, description="test", severity=severity, kind=kind)


def _report(*hits: HeuristicHit) -> HeuristicReport:
    return HeuristicReport(hits=list(hits))


def _sorted_sha256(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


# --- the four policy guarantees, at the aggregation level ------------------


class TestAggregationPolicy:
    def test_single_high_hit_is_at_most_suspicious(self) -> None:
        verdict, notes = _aggregate_heuristics([_hit("JS_HIDDEN_IFRAME", "high")], path="a.html")
        assert verdict == Verdict.SUSPICIOUS
        assert any("single high-severity" in note for note in notes)

    def test_two_independent_high_hits_are_malicious(self) -> None:
        verdict, notes = _aggregate_heuristics(
            [_hit("PHP_EVAL_CHAIN", "high"), _hit("PHP_SHELL_EXEC", "high")], path="a.php"
        )
        assert verdict == Verdict.MALICIOUS
        assert any("2 independent" in note for note in notes)

    def test_duplicate_rule_ids_are_one_signal(self) -> None:
        """Independence means distinct rule ids, not distinct hits."""
        verdict, _ = _aggregate_heuristics(
            [_hit("PHP_EVAL_CHAIN", "high"), _hit("PHP_EVAL_CHAIN", "high")], path="a.php"
        )
        assert verdict == Verdict.SUSPICIOUS

    def test_config_and_behaviour_hits_never_count_as_signals(self) -> None:
        verdict, notes = _aggregate_heuristics(
            [
                _hit("HTACCESS_REWRITE_MIGRATION", "high", KIND_CONFIG),
                _hit("INI_AUTO_APPEND", "high", KIND_CONFIG),
                _hit("CRON_WEBDIR_EXEC", "high", "behavior"),
            ],
            path="a.conf",
        )
        assert verdict == Verdict.SUSPICIOUS
        assert any("capped at suspicious" in note for note in notes)

    def test_htaccess_never_malicious_from_heuristics_alone(self) -> None:
        """Even several high .htaccess signals stay suspicious: the site lives there."""
        verdict, notes = _aggregate_heuristics(
            [
                _hit("HTACCESS_PREPEND", "high"),
                _hit("HTACCESS_PHP_HANDLER", "high"),
                _hit("HTACCESS_REWRITE_EXT", "high"),
            ],
            path="/home/alice/public_html/.htaccess",
        )
        assert verdict == Verdict.SUSPICIOUS
        assert any("never escalated to malicious" in note for note in notes)

    def test_medium_hits_are_suspicious_only(self) -> None:
        verdict, _ = _aggregate_heuristics(
            [_hit("PHP_VAR_FUNC", "medium"), _hit("PHP_LONG_HEX", "medium")], path="a.php"
        )
        assert verdict == Verdict.SUSPICIOUS

    def test_low_hits_alone_are_suspicious_but_not_malicious(self) -> None:
        """Any heuristic hit keeps the old "at least suspicious" behaviour."""
        verdict, _ = _aggregate_heuristics([_hit("SOMETHING", "low")], path="a.php")
        assert verdict == Verdict.SUSPICIOUS

    def test_no_hits_is_clean(self) -> None:
        assert _aggregate_heuristics([], path="a.php")[0] == Verdict.CLEAN


# --- end to end through Scanner.scan_file ---------------------------------


class TestScannerVerdicts:
    def test_gtm_iframe_is_never_malicious(self, tmp_path: Path) -> None:
        """The exact false positive from the review: a GTM page must not quarantine."""
        page = tmp_path / "index.html"
        page.write_text(GTM_SNIPPET)
        result = _scanner(tmp_path).scan_file(page)
        assert result.verdict in (Verdict.CLEAN, Verdict.SUSPICIOUS)
        assert result.verdict != Verdict.MALICIOUS, result.reasons

    def test_single_high_heuristic_hit_is_at_most_suspicious(self, tmp_path: Path) -> None:
        page = tmp_path / "index.html"
        page.write_text(HIDDEN_IFRAME_HTML)
        result = _scanner(tmp_path).scan_file(page)
        # The rule may or may not fire after B's recalibration; either way this
        # must never reach malicious, because there is only one signal at most.
        assert result.verdict != Verdict.MALICIOUS, result.reasons

    def test_two_independent_high_hits_are_malicious(self, tmp_path: Path) -> None:
        page = tmp_path / "shell.php"
        page.write_text(TWO_SIGNALS_PHP)
        result = _scanner(tmp_path).scan_file(page)
        assert result.verdict == Verdict.MALICIOUS, result.reasons
        assert {"PHP_EVAL_CHAIN", "PHP_SHELL_EXEC"} <= set(result.heuristic_hits)

    def test_known_bad_hash_is_malicious_without_heuristics(self, tmp_path: Path) -> None:
        """Strong evidence needs no heuristics: a one-byte file is enough."""
        target = tmp_path / "blob.dat"
        target.write_bytes(b"x")
        scanner = Scanner(
            IntelCache(tmp_path / "intel.db"), heuristics_enabled=False
        )
        cache = IntelCache(tmp_path / "intel.db")
        cache.upsert_many([Indicator(_sorted_sha256(target), "sha256", "malwarebazaar")])
        result = scanner.scan_file(target)
        assert result.verdict == Verdict.MALICIOUS
        assert result.matched_hash_type == "sha256"
        assert result.heuristic_hits == []
        assert result.yara_rules == []

    def test_htaccess_heuristic_hit_alone_is_not_malicious(self, tmp_path: Path) -> None:
        htaccess = tmp_path / ".htaccess"
        htaccess.write_text(HTACCESS_PREPEND)
        result = _scanner(tmp_path).scan_file(htaccess)
        assert result.verdict in (Verdict.CLEAN, Verdict.SUSPICIOUS)
        assert result.verdict != Verdict.MALICIOUS, result.reasons

    def test_htaccess_with_many_high_signals_stays_suspicious(self, tmp_path: Path) -> None:
        htaccess = tmp_path / ".htaccess"
        htaccess.write_text(HTACCESS_TWO_SIGNALS)
        result = _scanner(tmp_path).scan_file(htaccess)
        assert result.verdict != Verdict.MALICIOUS, result.reasons

    def test_yara_match_is_malicious_on_its_own(self, tmp_path: Path) -> None:
        """Signature evidence stays authoritative; skip when yara-python is absent."""
        from pillar.scanner.yara_engine import YaraEngine

        engine = YaraEngine()
        if not engine.available:
            pytest.skip("yara-python not installed")
        target = tmp_path / "x.php"
        # YARA-only match: webshell tags, but no heuristic rule fires on this
        # exact shape once PHP_SHELL_EXEC requires request input on the line.
        target.write_text("<?php system($_GET['cmd']); ?>")
        scanner = Scanner(IntelCache(tmp_path / "intel.db"), YaraEngine(), heuristics_enabled=False)
        result = scanner.scan_file(target)
        assert result.verdict == Verdict.MALICIOUS, result.reasons
        assert result.yara_rules
        assert result.heuristic_hits == []

    def test_scanresult_fields_are_stable(self, tmp_path: Path) -> None:
        """The API and DB consume these names: they must not change.

        The rule-origin fields were added for tiered rules. They are additive:
        the original field names keep their meaning, so an existing consumer
        (the API model, the findings table, the cPanel plugins) is unaffected.
        """
        target = tmp_path / "x.php"
        target.write_text("<?php echo 1; ?>")
        result = _scanner(tmp_path).scan_file(target)

        assert isinstance(result, ScanResult)
        names = set(ScanResult.__dataclass_fields__)
        assert names == {
            "path",
            "verdict",
            "reasons",
            "matched_hash_type",
            "yara_rules",
            "heuristic_hits",
            "duration_ms",
            # Added with tiered rules; see docs/how-it-works.md.
            "rule_source",
            "rule_tier",
            "rule_license",
            "rule_attribution",
        }
        assert isinstance(result.path, str)
        assert isinstance(result.verdict, Verdict)
        assert isinstance(result.reasons, list)
        assert result.matched_hash_type is None
        assert isinstance(result.yara_rules, list)
        assert isinstance(result.heuristic_hits, list)
        assert isinstance(result.duration_ms, int)
        # A file with no rule-pack match carries the built-in defaults.
        assert result.rule_source is None
        assert result.rule_tier == "core"
        assert result.rule_license is None

    def test_extension_set_keeps_its_documented_members(self) -> None:
        """P1-1 extensions are pipeline-owned; .htaccess/.user.ini match by name."""
        for suffix in (".php", ".phtml", ".inc", ".js", ".html", ".htaccess", ".sh"):
            assert suffix in WEB_EXTENSIONS
        for suffix in (".php3", ".php4", ".php5", ".php7", ".php8", ".pht", ".phar"):
            assert suffix in WEB_EXTENSIONS
        for suffix in (".ico", ".user.ini", ".ini", ".shtml", ".svg"):
            assert suffix in WEB_EXTENSIONS

    def test_symlink_file_is_not_read(self, tmp_path: Path) -> None:
        """A direct scan of a symlink refuses it under the default policy."""
        if __import__("os").name == "nt":
            pytest.skip("creating symlinks needs privileges on Windows")
        target = tmp_path / "real.php"
        target.write_text("<?php echo 1; ?>")
        link = tmp_path / "alias.php"
        link.symlink_to(target)
        result = _scanner(tmp_path).scan_file(link)
        assert result.verdict == Verdict.CLEAN
        assert any("symlink" in reason for reason in result.reasons)

    def test_walk_does_not_cross_a_junction_on_windows(self, tmp_path: Path) -> None:
        """A junction is not a symlink to Python but escapes the root just the same.

        Junction creation needs no privilege on Windows, so unlike the real
        symlink tests this one runs everywhere.
        """
        import os
        import subprocess

        from pillar.scanner.pipeline import _walk

        if os.name != "nt":
            pytest.skip("junctions are a Windows concept")
        root = tmp_path / "site"
        root.mkdir()
        (root / "index.php").write_text("<?php echo 1; ?>")
        target_dir = tmp_path / "other_account"
        target_dir.mkdir()
        (target_dir / "secret.php").write_text("<?php /* not ours */ ?>")
        junction = root / "linkdir"
        created = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(target_dir)],
            capture_output=True,
            text=True,
        )
        if created.returncode != 0:  # pragma: no cover - depends on host policy
            pytest.skip(f"cannot create a junction here: {created.stderr}")
        try:
            names = sorted(p.name for p in _walk(root))
        finally:
            if junction.exists():
                os.rmdir(junction)

        assert names == ["index.php"]


# --- defensive coding against heuristics.py changes ----------------------


class TestHeuristicsFieldCompatibility:
    """B's heuristics.py adds ``kind``; the pipeline must work with or without."""

    def test_hit_without_kind_defaults_to_injection(self) -> None:
        class OldStyleHit:
            rule_id = "PHP_EVAL_CHAIN"
            description = "old-style hit"
            severity = "high"

        verdict, _ = _aggregate_heuristics(
            [OldStyleHit(), OldStyleHit()],  # type: ignore[list-item]
            path="a.php",
        )
        # Both are the same rule id, so this is one signal: suspicious.
        assert verdict == Verdict.SUSPICIOUS

    def test_two_distinct_kindless_hits_still_reach_malicious(self) -> None:
        class OldStyleHit:
            def __init__(self, rule_id: str) -> None:
                self.rule_id = rule_id
                self.description = "old-style hit"
                self.severity = "high"

        verdict, _ = _aggregate_heuristics(
            [OldStyleHit("PHP_EVAL_CHAIN"), OldStyleHit("PHP_SHELL_EXEC")],  # type: ignore[list-item]
            path="a.php",
        )
        assert verdict == Verdict.MALICIOUS

    def test_threshold_constant_is_two(self) -> None:
        assert pipeline_module.MIN_INDEPENDENT_HIGH_SIGNALS == 2


# --- the watcher follows the same symlink policy --------------------------


class TestWatcherSymlinkPolicy:
    """Watching must not enumerate through a link either.

    Covered here rather than in ``tests/test_watcher.py`` because this module
    owns the walker contract and the watcher inherits it; the event handler is
    exercised directly so no observer thread is needed.
    """

    def _watcher(self, root: Path):
        from pillar.scanner.watcher import Watcher

        received: list[Path] = []
        watcher = Watcher([root], received.append, debounce_seconds=0.3)
        return watcher, received

    def test_default_patterns_include_name_matched_config_files(self) -> None:
        from pillar.scanner.watcher import DEFAULT_PATTERNS

        assert ".htaccess" in DEFAULT_PATTERNS
        assert ".user.ini" in DEFAULT_PATTERNS
        assert ".php5" in DEFAULT_PATTERNS
        assert ".phar" in DEFAULT_PATTERNS

    def test_regular_web_file_is_recorded(self, tmp_path: Path) -> None:
        from watchdog.events import FileCreatedEvent

        target = tmp_path / "index.php"
        target.write_text("<?php echo 1; ?>")
        watcher, _ = self._watcher(tmp_path)

        watcher._record(FileCreatedEvent(str(target)))

        assert target in watcher._pending

    def test_symlinked_file_is_not_recorded(self, tmp_path: Path) -> None:
        import os

        if os.name == "nt":
            pytest.skip("creating symlinks needs privileges on Windows")
        from watchdog.events import FileCreatedEvent

        outside = tmp_path.parent / "elsewhere.php"
        outside.write_text("<?php /* another account */ ?>")
        root = tmp_path / "site"
        root.mkdir()
        link = root / "alias.php"
        link.symlink_to(outside)
        watcher, _ = self._watcher(root)

        watcher._record(FileCreatedEvent(str(link)))

        assert watcher._pending == {}
