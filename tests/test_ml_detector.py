"""Tests for the combined detector: rules + supervised + baseline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pillar.waf.ml.baseline import SiteBaseline
from pillar.waf.ml.detector import Action, Detector, DetectorConfig
from pillar.waf.ml.supervised import SupervisedModel, build_seed_model
from pillar.waf.rules import RuleEngine, RulePack


@pytest.fixture()
def rule_engine(tmp_path: Path) -> RuleEngine:
    pack = {
        "name": "test",
        "version": "1",
        "rules": [
            {
                "id": "T-SQLI",
                "severity": "high",
                "action": "block",
                "targets": ["GET"],
                "pattern": r"(?i)union\s+select",
                "description": "union select",
                "tags": ["sqli"],
            },
            {
                "id": "T-LOW",
                "severity": "low",
                "action": "log",
                "targets": ["GET"],
                "pattern": r"(?i)marker",
                "description": "low marker",
                "tags": ["test"],
            },
        ],
    }
    path = tmp_path / "pack.json"
    path.write_text(json.dumps(pack), encoding="utf-8")
    return RuleEngine(RulePack.load(path))


@pytest.fixture()
def trained_baseline() -> SiteBaseline:
    baseline = SiteBaseline("test-site", min_samples=20)
    for i in range(60):
        baseline.observe("q", f"search term {i}")
    return baseline


class TestRuleAuthority:
    def test_high_severity_rule_blocks(self, rule_engine):
        det = Detector(rule_engine=rule_engine, config=DetectorConfig(ml_enabled=False))
        result = det.inspect({"q": "1 union select password"})
        assert result.action is Action.BLOCK
        assert result.blocked
        assert any(s.kind == "rule" and s.name == "T-SQLI" for s in result.signals)

    def test_low_severity_rule_does_not_block(self, rule_engine):
        det = Detector(rule_engine=rule_engine, config=DetectorConfig(ml_enabled=False))
        result = det.inspect({"q": "just a marker here"})
        assert result.action is not Action.BLOCK

    def test_clean_request_allows(self, rule_engine):
        det = Detector(rule_engine=rule_engine, config=DetectorConfig(ml_enabled=False))
        result = det.inspect({"q": "hello world"})
        assert result.action is Action.ALLOW
        assert result.signals == []

    def test_rules_block_can_be_disabled(self, rule_engine):
        det = Detector(
            rule_engine=rule_engine,
            config=DetectorConfig(ml_enabled=False, rules_block=False),
        )
        result = det.inspect({"q": "1 union select password"})
        assert result.action is not Action.BLOCK


class TestSupervisedIntegration:
    def test_seed_model_flags_sqli(self, rule_engine):
        det = Detector(
            rule_engine=rule_engine,
            supervised=build_seed_model(),
            config=DetectorConfig(supervised_block=0.9, supervised_log=0.5),
        )
        result = det.inspect({"q": "1' UNION SELECT username, password FROM users-- -"})
        assert result.action is Action.BLOCK
        assert any(s.kind == "supervised" for s in result.signals)

    def test_seed_model_allows_benign(self, rule_engine):
        det = Detector(
            rule_engine=rule_engine,
            supervised=build_seed_model(),
            config=DetectorConfig(supervised_block=0.9, supervised_log=0.6),
        )
        result = det.inspect({"q": "customer@example.com"})
        assert result.action is Action.ALLOW

    def test_untrained_model_never_blocks(self, rule_engine):
        det = Detector(
            rule_engine=rule_engine,
            supervised=SupervisedModel(),
            config=DetectorConfig(supervised_block=0.1, supervised_log=0.0),
        )
        result = det.inspect({"q": "anything at all"})
        assert result.action is Action.ALLOW


class TestBaselineIntegration:
    def test_anomaly_against_baseline(self, rule_engine, trained_baseline):
        det = Detector(
            rule_engine=rule_engine,
            baseline=trained_baseline,
            config=DetectorConfig(
                ml_enabled=True,
                supervised_block=2.0,  # disable supervised blocking
                baseline_block=0.9,
                baseline_log=0.5,
            ),
        )
        result = det.inspect({"q": "1' UNION SELECT password FROM users--"})
        assert result.action is Action.BLOCK
        assert any(s.kind == "baseline" for s in result.signals)

    def test_repeat_value_is_normal(self, rule_engine, trained_baseline):
        det = Detector(
            rule_engine=rule_engine,
            baseline=trained_baseline,
            config=DetectorConfig(supervised_block=2.0, baseline_log=0.5),
        )
        result = det.inspect({"q": "search term 7"})
        assert result.action is Action.ALLOW

    def test_unready_baseline_is_ignored(self, rule_engine):
        fresh = SiteBaseline("test-site", min_samples=1000)
        fresh.observe("q", "one")
        det = Detector(
            rule_engine=rule_engine,
            baseline=fresh,
            config=DetectorConfig(
                rules_block=False,  # isolate the baseline
                supervised_block=2.0,
                baseline_log=0.1,
            ),
        )
        result = det.inspect({"q": "1' UNION SELECT password FROM users--"})
        assert result.action is Action.ALLOW
        assert not any(s.kind == "baseline" for s in result.signals)


class TestAgreementMode:
    def test_require_agreement_blocks_only_when_both_fire(self, rule_engine, trained_baseline):
        det = Detector(
            rule_engine=rule_engine,
            supervised=build_seed_model(),
            baseline=trained_baseline,
            config=DetectorConfig(
                require_agreement=True,
                supervised_block=0.9,
                baseline_block=0.9,
                supervised_log=0.5,
                baseline_log=0.5,
            ),
        )
        # both models should fire on a clear SQLi payload
        result = det.inspect({"q": "1' UNION SELECT username, password FROM users-- -"})
        assert result.action is Action.BLOCK


class TestFailOpen:
    def test_no_models_no_rules_allows(self):
        det = Detector()
        result = det.inspect({"q": "1' UNION SELECT password FROM users--"})
        assert result.action is Action.ALLOW

    def test_from_paths_with_missing_everything(self, tmp_path):
        det = Detector.from_paths(
            rules_dir=tmp_path / "nope",
            model_path=tmp_path / "nope.json",
            baseline_path=tmp_path / "nope-baseline.json",
        )
        result = det.inspect({"q": "hello"})
        assert result.action is Action.ALLOW

    def test_corrupt_model_file_falls_back_to_seed(self, tmp_path):
        bad = tmp_path / "model.json"
        bad.write_text("{not json", encoding="utf-8")
        det = Detector.from_paths(model_path=bad)
        # seed model is used, so a clear payload still scores
        result = det.inspect({"q": "1' UNION SELECT username, password FROM users-- -"})
        assert result.score > 0.5


class TestExplain:
    def test_explain_mentions_signals(self, rule_engine):
        det = Detector(rule_engine=rule_engine, config=DetectorConfig(ml_enabled=False))
        text = det.inspect({"q": "1 union select x"}).explain()
        assert "block" in text
        assert "T-SQLI" in text

    def test_explain_clean(self, rule_engine):
        det = Detector(rule_engine=rule_engine, config=DetectorConfig(ml_enabled=False))
        assert "no signal" in det.inspect({"q": "ok"}).explain()


class TestObserve:
    def test_observe_feeds_baseline(self, rule_engine):
        baseline = SiteBaseline("test-site", min_samples=5)
        det = Detector(rule_engine=rule_engine, baseline=baseline)
        for i in range(10):
            det.observe({"q": f"term {i}"})
        assert baseline.is_ready

    def test_observe_without_baseline_is_noop(self, rule_engine):
        det = Detector(rule_engine=rule_engine)
        det.observe({"q": "x"})  # must not raise
