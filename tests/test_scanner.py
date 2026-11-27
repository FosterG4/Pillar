"""Tests for the scan pipeline: hash lookup, YARA, heuristics."""

from __future__ import annotations

from pathlib import Path

from pillar.intel.cache import Indicator, IntelCache
from pillar.scanner.hashes import BloomFilter, HashLookup
from pillar.scanner.heuristics import scan_content
from pillar.scanner.pipeline import Scanner, Verdict
from pillar.scanner.yara_engine import YaraEngine

EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class TestBloomFilter:
    def test_no_false_negatives(self):
        bf = BloomFilter(expected_items=1000)
        items = [f"{i:064x}" for i in range(1000)]
        for item in items:
            bf.add(item)
        assert all(bf.might_contain(i) for i in items)

    def test_low_false_positive_rate(self):
        bf = BloomFilter(expected_items=1000, fp_rate=0.001)
        for i in range(1000):
            bf.add(f"{i:064x}")
        fp = sum(1 for i in range(1000, 2000) if bf.might_contain(f"{i:064x}"))
        assert fp < 30  # ~1% expected, allow slack


class TestHashLookup:
    def test_match(self):
        lookup = HashLookup(sha256={"a" * 64})
        assert lookup.check({"sha256": "a" * 64}) == "sha256"
        assert lookup.check({"sha256": "b" * 64}) is None

    def test_case_insensitive(self):
        lookup = HashLookup(sha256={"A" * 64})
        assert lookup.check({"sha256": "a" * 64}) == "sha256"


class TestHeuristics:
    def test_php_eval_chain(self):
        report = scan_content(
            "shell.php",
            "<?php eval(gzinflate(base64_decode('AAAA'))); ?>",
        )
        assert any(h.rule_id == "PHP_EVAL_CHAIN" for h in report.hits)
        assert report.max_severity == "high"

    def test_clean_php(self):
        report = scan_content("index.php", "<?php echo 'hello world'; ?>")
        assert report.hits == []

    def test_hidden_iframe(self):
        report = scan_content(
            "page.html", "<iframe src='http://evil' width='0' height='0'></iframe>"
        )
        assert any(h.rule_id == "JS_HIDDEN_IFRAME" for h in report.hits)

    def test_htaccess_hijack(self):
        report = scan_content(".htaccess", "php_value auto_prepend_file /tmp/x.php")
        assert any(h.rule_id == "HTACCESS_PREPEND" for h in report.hits)

    def test_cron_webdir(self):
        report = scan_content("cron.sh", "* * * * * /home/u/public_html/x/run.sh")
        assert any(h.rule_id == "CRON_WEBDIR_EXEC" for h in report.hits)

    def test_unknown_extension_ignored(self):
        report = scan_content("image.png", "eval(gzinflate(base64_decode('x')))")
        assert report.hits == []


class TestScanner:
    def _scanner(self, tmp_path: Path, hashes: list[str]) -> Scanner:
        cache = IntelCache(tmp_path / "intel.db")
        cache.upsert_many([Indicator(h, "sha256", "malwarebazaar") for h in hashes])
        return Scanner(cache, YaraEngine(), heuristics_enabled=True)

    def test_clean_file(self, tmp_path):
        f = tmp_path / "ok.php"
        f.write_text("<?php echo 'hi'; ?>")
        scanner = self._scanner(tmp_path, [])
        result = scanner.scan_file(f)
        assert result.verdict == Verdict.CLEAN

    def test_heuristic_malicious(self, tmp_path):
        f = tmp_path / "evil.php"
        f.write_text("<?php eval(gzinflate(base64_decode('AAAA'))); $_REQUEST['c'](); ?>")
        scanner = self._scanner(tmp_path, [])
        result = scanner.scan_file(f)
        assert result.verdict == Verdict.MALICIOUS
        assert any("PHP_EVAL_CHAIN" in r for r in result.reasons)

    def test_yara_builtin_rules_on_data(self):
        """YARA matches webshell content in memory (avoids on-disk AV interference)."""
        engine = YaraEngine()
        if not engine.available:
            return  # yara-python optional
        matches = engine.scan_data(b"<?php system($_GET['cmd']); ?>")
        assert any(m.rule == "Webshell_PHP_Simple_Cmd" for m in matches)

    def test_yara_no_match_clean(self):
        engine = YaraEngine()
        if not engine.available:
            return
        assert engine.scan_data(b"<?php echo 'hello'; ?>") == []

    def test_yara_external_rules_keep_builtins(self, tmp_path):
        """Loading a rule pack must not drop the built-in webshell rules."""
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "extra.yar").write_text(
            'rule Extra_Marker { strings: $a = "EXTERNALMARKER" ascii '
            "condition: $a }",
            encoding="utf-8",
        )
        engine = YaraEngine(rules_dir)
        if not engine.available:
            return
        # external rule fires
        assert any(m.rule == "Extra_Marker" for m in engine.scan_data(b"EXTERNALMARKER"))
        # built-in rule still fires
        assert any(
            m.rule == "Webshell_PHP_Simple_Cmd"
            for m in engine.scan_data(b"<?php system($_GET['cmd']); ?>")
        )

    def test_yara_skips_invalid_rule_file(self, tmp_path):
        """One malformed rule file must not disable the whole pack."""
        rules_dir = tmp_path / "rules"
        rules_dir.mkdir()
        (rules_dir / "good.yar").write_text(
            'rule Good_Marker { strings: $a = "GOODMARKER" ascii condition: $a }',
            encoding="utf-8",
        )
        (rules_dir / "broken.yar").write_text(
            "rule Broken { this is not valid yara", encoding="utf-8"
        )
        engine = YaraEngine(rules_dir)
        if not engine.available:
            return
        assert engine.skipped_count >= 1
        assert any(m.rule == "Good_Marker" for m in engine.scan_data(b"GOODMARKER"))

    def test_scan_tree_skips_vendor(self, tmp_path):
        (tmp_path / "site").mkdir()
        (tmp_path / "site" / "index.php").write_text("<?php echo 1; ?>")
        (tmp_path / "site" / "vendor").mkdir()
        (tmp_path / "site" / "vendor" / "evil.php").write_text(
            "<?php eval(gzinflate(base64_decode('AAAA'))); ?>"
        )
        scanner = self._scanner(tmp_path, [])
        results = scanner.scan_tree(tmp_path / "site")
        paths = {Path(r.path).name for r in results}
        assert "index.php" in paths
        assert "evil.php" not in paths
