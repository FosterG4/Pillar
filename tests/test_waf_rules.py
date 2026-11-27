"""Tests for WAF rule pack loading, validation and evaluation."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path

import pytest

from pillar.waf import RuleEngine, RulePack, RulePackError, RulePackSet, WafHit
from pillar.waf.rules import MAX_EVIDENCE_LEN

BUILTIN_PACK = Path(__file__).resolve().parents[1] / "waf" / "rules" / "builtin.json"


def _write_pack(tmp_path: Path, rules: list[dict], name: str = "test-pack") -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(
        json.dumps({"name": name, "version": "1.0.0", "rules": rules}),
        encoding="utf-8",
    )
    return path


def _rule(rule_id: str = "TEST-RULE", pattern: str = "evil", **overrides: object) -> dict:
    entry: dict = {
        "id": rule_id,
        "severity": "high",
        "action": "block",
        "targets": ["GET"],
        "pattern": pattern,
        "flags": "i",
        "description": "test rule",
        "tags": ["test"],
    }
    entry.update(overrides)
    return entry


class TestBuiltinPack:
    def test_builtin_pack_loads(self):
        pack = RulePack.load(BUILTIN_PACK)
        assert pack.name == "pillar-builtin"
        assert pack.version == "1.0.0"

    def test_builtin_pack_has_at_least_20_rules(self):
        pack = RulePack.load(BUILTIN_PACK)
        assert len(pack.rules) >= 20

    def test_builtin_pack_patterns_compile(self):
        pack = RulePack.load(BUILTIN_PACK)
        for rule in pack.rules:
            assert isinstance(rule.pattern, re.Pattern)
            assert rule.pattern.pattern
            # exercise the compiled pattern without requiring a match
            rule.pattern.search("pillar waf probe string")

    def test_builtin_pack_no_validation_warnings(self):
        pack = RulePack.load(BUILTIN_PACK)
        assert pack.validate() == []

    def test_builtin_pack_rule_categories(self):
        pack = RulePack.load(BUILTIN_PACK)
        ids = {r.id for r in pack.rules}
        assert len([i for i in ids if "-SQLI-" in i]) >= 6
        assert len([i for i in ids if "-XSS-" in i]) >= 5
        assert len([i for i in ids if "-TRAVERSAL-" in i]) >= 2
        assert len([i for i in ids if "-PHP-" in i]) >= 4
        assert len([i for i in ids if "-ADMIN-" in i]) >= 2
        assert len([i for i in ids if "-REDIRECT-" in i]) >= 1
        assert len([i for i in ids if "-SPAM-" in i]) >= 1


class TestSampleDetection:
    """Sample attack strings must hit the expected builtin rule ids."""

    @pytest.mark.parametrize(
        ("sample", "expected_id"),
        [
            ("1 UNION SELECT user,pass FROM users", "PILLAR-SQLI-UNION"),
            ("1 union all select null,null", "PILLAR-SQLI-UNION"),
            ("'; SELECT SLEEP(10)--", "PILLAR-SQLI-TIME"),
            ("1 AND BENCHMARK(5000000,MD5('x'))", "PILLAR-SQLI-TIME"),
            ("' UNION SELECT table_name FROM information_schema.tables--", "PILLAR-SQLI-SCHEMA"),
            ("load_file('/etc/passwd')", "PILLAR-SQLI-LOADFILE"),
            ("1 INTO OUTFILE '/var/www/shell.php'", "PILLAR-SQLI-OUTFILE"),
            ("admin'--' OR '1'='1", "PILLAR-SQLI-TAUTOLOGY"),
            ("?id=1 OR 1=1", "PILLAR-SQLI-TAUTOLOGY"),
            ("<script>alert(1)</script>", "PILLAR-XSS-SCRIPT"),
            ('<a href="javascript:alert(1)">x</a>', "PILLAR-XSS-JSURI"),
            ("<img src=x onerror=alert(1)>", "PILLAR-XSS-EVENT"),
            ("<body onload=steal()>", "PILLAR-XSS-EVENT"),
            ("document.cookie", "PILLAR-XSS-COOKIE"),
            ("eval(atob('dmFyIHg='))", "PILLAR-XSS-EVAL"),
            ("../../etc/passwd", "PILLAR-TRAVERSAL-DOTDOT"),
            ("..\\..\\windows\\win.ini", "PILLAR-TRAVERSAL-DOTDOT"),
            ("%2e%2e%2fetc%2fpasswd", "PILLAR-TRAVERSAL-ENCODED"),
            ("<?php system($_GET['c']); ?>", "PILLAR-PHP-TAG"),
            ("<?= shell_exec('id') ?>", "PILLAR-PHP-TAG"),
            ("base64_decode($_POST['p'])", "PILLAR-PHP-BASE64"),
            ("system('cat /etc/passwd')", "PILLAR-PHP-SHELL"),
            ("passthru('whoami');", "PILLAR-PHP-SHELL"),
            ("preg_replace('/x/e', 'evil()', $input)", "PILLAR-PHP-PREGE"),
        ],
    )
    def test_sample_hits_expected_rule(self, sample: str, expected_id: str):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"q": sample})
        hit_ids = [h.rule_id for h in hits]
        assert expected_id in hit_ids, f"{sample!r} -> {hit_ids}"

    def test_wp_login_probe_user_agent(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.evaluate_request({}, {}, {}, "wp-login.php brute bot/1.0")
        assert "PILLAR-ADMIN-WPPROBE" in [h.rule_id for h in hits]

    def test_admin_role_insertion_param(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"role": "administrator"})
        assert "PILLAR-ADMIN-USERINSERT" in [h.rule_id for h in hits]

    def test_meta_refresh_redirect_injection(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect(
            {"comment": '<meta http-equiv="refresh" content="0;url=http://evil">'}
        )
        assert "PILLAR-REDIRECT-META" in [h.rule_id for h in hits]

    def test_seo_spam_link_injection(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"bio": '<a href="http://spam.io">cheap viagra online</a>'})
        assert "PILLAR-SPAM-LINKS" in [h.rule_id for h in hits]


class TestCleanTraffic:
    @pytest.mark.parametrize(
        "sample",
        [
            "best pizza recipe with garlic",
            "how to learn python programming",
            "user profile page 42",
        ],
    )
    def test_clean_query_produces_no_hits(self, sample: str):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        assert engine.inspect({"q": sample}) == []

    def test_clean_user_agent_produces_no_hits(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.evaluate_request(
            {"q": "search term"},
            {},
            {"session": "abc123"},
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
        )
        assert hits == []

    def test_clean_cookie_produces_no_hits(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        assert engine.inspect({"wp_settings": 'a:1:{s:4:"time";i:1;}'}, ["COOKIE"]) == []


class TestEvidenceSanitization:
    def test_evidence_capped_at_32_chars(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"q": "<script>" + "A" * 500 + "</script>"})
        assert hits, "expected at least one hit"
        for hit in hits:
            assert len(hit.evidence) <= MAX_EVIDENCE_LEN

    def test_evidence_strips_control_characters(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"q": "<script>\x00\x01\x07alert(1)</script>"})
        assert hits
        for hit in hits:
            assert not any(ord(c) < 32 and c != "\t" for c in hit.evidence)

    def test_hit_param_is_name_only_no_value_leak(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        secret_value = "SUPER-SECRET-PAYLOAD-VALUE-1234567890"
        hits = engine.inspect({"q": f"<script>{secret_value}</script>"})
        assert hits
        for hit in hits:
            assert hit.param == "q"
            assert secret_value not in hit.param
            assert secret_value not in hit.evidence

    def test_hit_is_frozen_dataclass(self):
        pack = RulePack.load(BUILTIN_PACK)
        engine = RuleEngine(pack)
        hits = engine.inspect({"q": "<script>x</script>"})
        assert isinstance(hits[0], WafHit)
        with pytest.raises(dataclasses.FrozenInstanceError):
            hits[0].rule_id = "changed"  # type: ignore[misc]


class TestPackValidation:
    def test_duplicate_ids_warned(self, tmp_path: Path):
        path = _write_pack(
            tmp_path,
            [_rule("DUP-1"), _rule("DUP-1"), _rule("OK-1", description="")],
        )
        pack = RulePack.load(path)
        warnings = pack.validate()
        assert any("duplicate rule id: DUP-1" in w for w in warnings)
        assert any("OK-1 has no description" in w for w in warnings)

    def test_rule_pack_error_on_bad_pattern(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("BAD-1", pattern="([unclosed")])
        with pytest.raises(RulePackError, match="BAD-1"):
            RulePack.load(path)

    def test_rule_pack_error_on_invalid_json(self, tmp_path: Path):
        path = tmp_path / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(RulePackError, match="invalid JSON"):
            RulePack.load(path)

    def test_rule_pack_error_on_bad_severity(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("S-1", severity="catastrophic")])
        with pytest.raises(RulePackError, match="S-1"):
            RulePack.load(path)

    def test_rule_pack_error_on_bad_target(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("T-1", targets=["HEAD"])])
        with pytest.raises(RulePackError, match="T-1"):
            RulePack.load(path)


class TestRulePackSet:
    def test_load_dir_loads_builtin(self, tmp_path: Path):
        (tmp_path / "builtin.json").write_text(
            BUILTIN_PACK.read_text(encoding="utf-8"), encoding="utf-8"
        )
        pack_set = RulePackSet.load_dir(tmp_path)
        assert len(pack_set.all_rules()) >= 20
        assert pack_set.packs[0].name == "pillar-builtin"

    def test_duplicate_id_dedupe_keeps_first(self, tmp_path: Path):
        _write_pack(tmp_path, [_rule("SHARED-1", pattern="first")], name="pack-a")
        _write_pack(tmp_path, [_rule("SHARED-1", pattern="second")], name="pack-b")
        pack_set = RulePackSet.load_dir(tmp_path)
        rules = [r for r in pack_set.all_rules() if r.id == "SHARED-1"]
        assert len(rules) == 1
        assert rules[0].pattern.pattern == "first"
        assert pack_set.dropped_rule_ids() == {"pack-b": ["SHARED-1"]}

    def test_load_dir_skips_invalid_pack(self, tmp_path: Path):
        _write_pack(tmp_path, [_rule("GOOD-1")], name="good")
        (tmp_path / "bad.json").write_text("{oops", encoding="utf-8")
        pack_set = RulePackSet.load_dir(tmp_path)
        assert [r.id for r in pack_set.all_rules()] == ["GOOD-1"]

    def test_inspect_delegates_to_merged_engine(self, tmp_path: Path):
        _write_pack(tmp_path, [_rule("MERGE-1", pattern="attackstring")], name="m")
        pack_set = RulePackSet.load_dir(tmp_path)
        hits = pack_set.inspect({"q": "attackstring"})
        assert [h.rule_id for h in hits] == ["MERGE-1"]


class TestTargetFiltering:
    def test_post_only_rule_does_not_fire_on_get(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("POST-ONLY", targets=["POST"])])
        engine = RuleEngine(RulePack.load(path))
        assert engine.inspect({"q": "evil"}, ["GET"]) == []

    def test_post_only_rule_fires_on_post(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("POST-ONLY", targets=["POST"])])
        engine = RuleEngine(RulePack.load(path))
        hits = engine.inspect({"q": "evil"}, ["POST"])
        assert [h.rule_id for h in hits] == ["POST-ONLY"]
        assert hits[0].target == "POST"

    def test_evaluate_request_routes_targets(self, tmp_path: Path):
        path = _write_pack(
            tmp_path,
            [_rule("GET-ONLY", targets=["GET"]), _rule("UA-ONLY", targets=["UA"])],
        )
        engine = RuleEngine(RulePack.load(path))
        hits = engine.evaluate_request(
            get={"q": "evil"},
            post={"q": "evil"},
            cookie={"q": "evil"},
            user_agent="evil",
        )
        by_rule = {h.rule_id: h.target for h in hits}
        assert by_rule == {"GET-ONLY": "GET", "UA-ONLY": "UA"}

    def test_inspect_without_targets_applies_all_rules(self, tmp_path: Path):
        path = _write_pack(tmp_path, [_rule("POST-ONLY", targets=["POST"])])
        engine = RuleEngine(RulePack.load(path))
        hits = engine.inspect({"q": "evil"})
        assert [h.rule_id for h in hits] == ["POST-ONLY"]
