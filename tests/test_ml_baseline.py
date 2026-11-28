"""Tests for the per-site unsupervised WAF baseline model."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from pillar.waf.ml.baseline import (
    FORMAT_VERSION,
    MAX_EXACT_VALUES,
    AnomalyScore,
    BaselineError,
    BaselineStore,
    SiteBaseline,
    _Welford,
    sanitize_site_id,
)
from pillar.waf.ml.features import extract

BENIGN_WORDS = (
    "shoes",
    "red",
    "running",
    "size",
    "nike",
    "cheap",
    "sale",
    "blue",
    "jacket",
    "winter",
    "coat",
    "large",
    "small",
    "medium",
    "cotton",
    "shirt",
    "summer",
    "dress",
    "hat",
    "green",
)

SQLI = "1' UNION SELECT password FROM users--"


def _benign_values(count: int = 100) -> list[str]:
    """Deterministic stream of plain-word search queries."""
    values: list[str] = []
    for i in range(count):
        first = BENIGN_WORDS[i % len(BENIGN_WORDS)]
        second = BENIGN_WORDS[(i * 7 + 3) % len(BENIGN_WORDS)]
        values.append(f"{first} {second}")
    return values


def _trained(param: str = "q", count: int = 100, **kwargs: object) -> SiteBaseline:
    """Return a baseline trained on ``count`` benign values for ``param``."""
    baseline = SiteBaseline("shop.example.com", **kwargs)  # type: ignore[arg-type]
    for value in _benign_values(count):
        baseline.observe(param, value)
    return baseline


# -- readiness -----------------------------------------------------------


def test_not_ready_before_min_samples() -> None:
    baseline = SiteBaseline("site", min_samples=10)
    for value in _benign_values(9):
        baseline.observe("q", value)
    assert baseline.is_ready is False
    assert baseline.score("q", "red shoes").ready is False

    baseline.observe("q", "red shoes")
    assert baseline.is_ready is True
    assert baseline.score("q", "blue hat").ready is True


def test_default_min_samples_is_fifty() -> None:
    baseline = SiteBaseline("site")
    assert baseline.min_samples == 50
    for value in _benign_values(49):
        baseline.observe("q", value)
    assert baseline.is_ready is False
    baseline.observe("q", "extra")
    assert baseline.is_ready is True


def test_unknown_parameter_is_not_ready_and_not_alarming() -> None:
    baseline = _trained()
    result = baseline.score("never_seen_param", SQLI)
    assert isinstance(result, AnomalyScore)
    assert result.ready is False
    assert result.score == 0.0
    assert result.reasons
    assert "never_seen_param" in result.reasons[0]


# -- scoring -------------------------------------------------------------


def test_exact_repeat_scores_zero() -> None:
    baseline = _trained()
    common = _benign_values(100)[0]
    result = baseline.score("q", common)
    assert result.ready is True
    assert result.score == 0.0
    assert "exact value" in result.reasons[0]


def test_sqli_payload_scores_high_with_reasons() -> None:
    baseline = _trained()
    result = baseline.score("q", SQLI)
    assert result.ready is True
    assert result.score > 0.8
    assert result.reasons
    assert any("has_sql_kw" in reason for reason in result.reasons)
    assert result.z_scores["has_sql_kw"] > 0.0


def test_benign_novel_value_scores_low() -> None:
    baseline = _trained()
    result = baseline.score("q", "purple scarf")
    assert result.score < 0.5
    assert result.score < baseline.score("q", SQLI).score


def test_score_is_bounded_and_deterministic() -> None:
    baseline = _trained()
    first = baseline.score("q", SQLI)
    second = baseline.score("q", SQLI)
    assert first == second
    assert 0.0 <= first.score <= 1.0
    assert first.z_scores == second.z_scores


def test_empty_and_huge_values_do_not_crash() -> None:
    baseline = _trained()
    empty = baseline.score("q", "")
    assert 0.0 <= empty.score <= 1.0

    huge = baseline.score("q", "a" * 10_000)
    assert 0.0 <= huge.score <= 1.0
    assert huge.score > 0.5
    assert any("length" in reason for reason in huge.reasons)


def test_observe_accepts_empty_and_huge_values() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    baseline.observe("q", "")
    baseline.observe("q", "b" * 10_000)
    assert baseline.stats()["observations"] == 2
    assert 0.0 <= baseline.score("q", "c").score <= 1.0


def test_observe_request_records_every_parameter() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    baseline.observe_request({"q": "red shoes", "page": "2"})
    counts = baseline.stats()["param_counts"]
    assert counts == {"page": 1, "q": 1}


def test_observe_rejects_empty_param() -> None:
    baseline = SiteBaseline("site")
    with pytest.raises(ValueError, match="param"):
        baseline.observe("", "value")


# -- statistics ----------------------------------------------------------


def test_welford_matches_hand_computed_values() -> None:
    samples = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]
    acc = _Welford()
    for sample in samples:
        acc.update(sample)

    assert acc.count == 8
    assert acc.mean == pytest.approx(5.0)
    # Sample variance = 32 / 7, so sample stddev = sqrt(32 / 7).
    assert acc.stddev == pytest.approx(math.sqrt(32.0 / 7.0))
    assert acc.minimum == 2.0
    assert acc.maximum == 9.0


def test_feature_stats_match_hand_computed_length_distribution() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    for value in ("a", "ab", "abc"):
        baseline.observe("q", value)

    stats = baseline.feature_stats("q")["length"]
    expected = [math.log1p(1), math.log1p(2), math.log1p(3)]
    mean = sum(expected) / 3
    variance = sum((x - mean) ** 2 for x in expected) / 2

    assert stats.count == 3
    assert stats.mean == pytest.approx(mean)
    assert stats.stddev == pytest.approx(math.sqrt(variance))
    assert stats.minimum == pytest.approx(expected[0])
    assert stats.maximum == pytest.approx(expected[-1])


def test_zero_variance_feature_does_not_divide_by_zero() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    for value in _benign_values(60):
        baseline.observe("q", value)

    # has_null is 0.0 for every benign value: zero variance, never seen as 1.
    assert baseline.feature_stats("q")["has_null"].stddev == 0.0
    result = baseline.score("q", "red\x00shoes")
    assert math.isfinite(result.score)
    assert 0.0 <= result.score <= 1.0
    assert result.z_scores["has_null"] > 0.0


def test_constant_feature_staying_constant_scores_zero() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    for value in _benign_values(60):
        baseline.observe("q", value)
    result = baseline.score("q", "purple scarf")
    assert "has_null" not in result.z_scores


def test_exact_value_cache_is_bounded() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    for i in range(MAX_EXACT_VALUES + 50):
        baseline.observe("q", f"value-{i}")
    assert len(baseline._params["q"].values) <= MAX_EXACT_VALUES


def test_exact_value_cache_can_be_disabled() -> None:
    baseline = SiteBaseline("site", min_samples=1, remember_exact_values=False)
    for value in _benign_values(30):
        baseline.observe("q", value)

    assert baseline._params["q"].values == {}
    result = baseline.score("q", _benign_values(30)[0])
    assert not any(r.startswith("exact value observed") for r in result.reasons)


def test_disabled_store_drops_saved_values_on_load(tmp_path: Path) -> None:
    writer = BaselineStore(tmp_path)
    trained = writer.get("site")
    for value in _benign_values(30):
        trained.observe("q", value)
    assert trained._params["q"].values
    writer.save_all()

    reader = BaselineStore(tmp_path, remember_exact_values=False)
    assert reader.load_all() == 1

    loaded = reader.get("site")
    assert loaded._params["q"].values == {}
    assert loaded.stats()["observations"] == 30


# -- persistence ---------------------------------------------------------


def test_save_load_round_trip_preserves_scores(tmp_path: Path) -> None:
    baseline = _trained()
    probes = [SQLI, "purple scarf", "", "a" * 5000, _benign_values(100)[3]]
    before = [baseline.score("q", probe) for probe in probes]

    path = tmp_path / "site.json"
    baseline.save(path)
    restored = SiteBaseline.load(path)

    assert restored.site_id == baseline.site_id
    assert restored.min_samples == baseline.min_samples
    assert restored.stats() == baseline.stats()

    after = [restored.score("q", probe) for probe in probes]
    for old, new in zip(before, after, strict=True):
        assert new.score == pytest.approx(old.score, abs=1e-9)
        assert new.ready == old.ready
        assert new.reasons == old.reasons
        assert new.z_scores.keys() == old.z_scores.keys()
        for key, value in old.z_scores.items():
            assert new.z_scores[key] == pytest.approx(value, abs=1e-9)


def test_saved_file_has_format_version(tmp_path: Path) -> None:
    path = tmp_path / "site.json"
    _trained().save(path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["format_version"] == FORMAT_VERSION
    assert payload["site_id"] == "shop.example.com"


def test_corrupt_file_raises_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(BaselineError, match="not valid JSON"):
        SiteBaseline.load(path)


def test_unsupported_format_version_raises(tmp_path: Path) -> None:
    path = tmp_path / "future.json"
    path.write_text(
        json.dumps({"format_version": 999, "site_id": "s", "params": {}}),
        encoding="utf-8",
    )
    with pytest.raises(BaselineError, match="format_version"):
        SiteBaseline.load(path)


def test_missing_file_raises_clear_error(tmp_path: Path) -> None:
    with pytest.raises(BaselineError, match="cannot read"):
        SiteBaseline.load(tmp_path / "absent.json")


def test_malformed_param_record_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps(
            {
                "format_version": FORMAT_VERSION,
                "site_id": "s",
                "params": {"q": {"count": 1, "features": {}, "raw_length": {}}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BaselineError, match="missing"):
        SiteBaseline.load(path)


# -- store ---------------------------------------------------------------


def test_store_round_trip_with_three_sites(tmp_path: Path) -> None:
    store = BaselineStore(tmp_path / "baselines")
    for site in ("a.example.com", "b.example.com", "c.example.com"):
        baseline = store.get(site)
        for value in _benign_values(60):
            baseline.observe("q", value)

    written = store.save_all()
    assert len(written) == 3
    assert all(path.parent == tmp_path / "baselines" for path in written)

    restored = BaselineStore(tmp_path / "baselines")
    assert restored.load_all() == 3
    assert restored.site_ids() == ["a.example.com", "b.example.com", "c.example.com"]
    for site in restored.site_ids():
        assert restored.get(site).stats()["observations"] == 60
        assert restored.get(site).score("q", SQLI).score > 0.8


def test_store_get_is_stable_and_creates_once() -> None:
    store = BaselineStore("unused")
    first = store.get("site")
    assert store.get("site") is first
    assert len(store) == 1
    assert "site" in store


def test_store_load_all_on_missing_directory_returns_zero(tmp_path: Path) -> None:
    store = BaselineStore(tmp_path / "nope")
    assert store.load_all() == 0


def test_site_id_sanitization_blocks_traversal(tmp_path: Path) -> None:
    assert sanitize_site_id("evil/../site") == "evil_site"
    assert sanitize_site_id("../../etc/passwd") == "etc_passwd"
    assert sanitize_site_id("") == "site"
    assert sanitize_site_id("con") == "site_con"
    assert "/" not in sanitize_site_id("a/b\\c")

    store = BaselineStore(tmp_path / "baselines")
    store.get("evil/../site").observe("q", "x")
    written = store.save_all()
    assert len(written) == 1
    assert written[0].parent == tmp_path / "baselines"
    assert written[0].name == "evil_site.json"


# -- lifecycle -----------------------------------------------------------


def test_reset_clears_state() -> None:
    baseline = _trained()
    assert baseline.is_ready is True
    baseline.reset()
    assert baseline.is_ready is False
    assert baseline.stats()["observations"] == 0
    assert baseline.stats()["params"] == 0
    assert baseline.feature_stats("q") == {}
    assert baseline.score("q", SQLI).ready is False


def test_stats_reports_expected_fields() -> None:
    baseline = _trained(count=60)
    summary = baseline.stats()
    assert summary["site_id"] == "shop.example.com"
    assert summary["observations"] == 60
    assert summary["params"] == 1
    assert summary["ready"] is True
    assert summary["min_samples"] == 50
    assert summary["param_counts"] == {"q": 60}


def test_extract_is_used_for_features() -> None:
    baseline = SiteBaseline("site", min_samples=1)
    baseline.observe("q", "abc")
    stats = baseline.feature_stats("q")
    assert stats["length"].mean == pytest.approx(extract("abc")["length"])
    assert stats["entropy"].mean == pytest.approx(extract("abc")["entropy"])
