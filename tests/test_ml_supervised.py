"""Tests for the offline-trained supervised WAF model."""

from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from pillar.waf.ml.supervised import (
    BENIGN_CORPUS,
    DEFAULT_THRESHOLD,
    FORMAT_VERSION,
    MALICIOUS_CORPUS,
    ModelFormatError,
    SupervisedModel,
    build_seed_model,
    evaluate,
    load_or_seed,
)

TINY_SAMPLES: list[tuple[str, int]] = [
    ("hello world", 0),
    ("user@example.com", 0),
    ("product-123", 0),
    ("page=2", 0),
    ("' OR 1=1 --", 1),
    ("<script>alert(1)</script>", 1),
    ("../../etc/passwd", 1),
    ("${jndi:ldap://x/a}", 1),
]


def _corpus() -> list[tuple[str, int]]:
    samples: list[tuple[str, int]] = [(v, 0) for v in BENIGN_CORPUS]
    samples.extend((v, 1) for v in MALICIOUS_CORPUS)
    return samples


def _mean(values: list[float]) -> float:
    return sum(values) / len(values)


def _log_loss(model: SupervisedModel, samples: list[tuple[str, int]]) -> float:
    total = 0.0
    for value, label in samples:
        p = min(max(model.score(value), 1e-12), 1.0 - 1e-12)
        total += -math.log(p) if label else -math.log(1.0 - p)
    return total


# ----------------------------------------------------------------------
# Training
# ----------------------------------------------------------------------
def test_train_separates_corpus() -> None:
    model = SupervisedModel()
    model.train(TINY_SAMPLES, epochs=50, lr=0.5)
    assert model.is_trained
    benign = [model.score(v) for v, label in TINY_SAMPLES if label == 0]
    malicious = [model.score(v) for v, label in TINY_SAMPLES if label == 1]
    assert _mean(malicious) > _mean(benign) + 0.3


def test_training_reduces_loss() -> None:
    model = SupervisedModel()
    model.train(TINY_SAMPLES, epochs=1, lr=0.5)
    early = _log_loss(model, TINY_SAMPLES)
    model.train(TINY_SAMPLES, epochs=60, lr=0.5)
    late = _log_loss(model, TINY_SAMPLES)
    assert late < early


def test_train_rejects_bad_input() -> None:
    model = SupervisedModel()
    with pytest.raises(ValueError):
        model.train([])
    with pytest.raises(ValueError):
        model.train([("x", 2)])
    with pytest.raises(ValueError):
        model.train(TINY_SAMPLES, epochs=0)
    with pytest.raises(ValueError):
        model.train(TINY_SAMPLES, lr=0.0)


def test_training_is_deterministic() -> None:
    first = SupervisedModel()
    first.train(TINY_SAMPLES, epochs=20, lr=0.3, seed=7)
    second = SupervisedModel()
    second.train(TINY_SAMPLES, epochs=20, lr=0.3, seed=7)
    for value, _ in TINY_SAMPLES:
        assert first.score(value) == second.score(value)


def test_metadata_records_training() -> None:
    model = SupervisedModel()
    model.train(TINY_SAMPLES, epochs=3, lr=0.2, l2=1e-3, seed=5)
    meta = model.metadata
    assert meta["samples"] == len(TINY_SAMPLES)
    assert meta["positives"] == 4
    assert meta["negatives"] == 4
    assert meta["epochs"] == 3
    assert meta["lr"] == 0.2
    assert meta["l2"] == 1e-3
    assert meta["seed"] == 5
    assert meta["hash_dim"] == model.hash_dim
    assert isinstance(meta["trained_at"], str)


# ----------------------------------------------------------------------
# Inference
# ----------------------------------------------------------------------
def test_score_is_probability_and_ordered() -> None:
    model = build_seed_model()
    for value in ("", "hello", "' OR 1=1 --", "<script>alert(1)</script>"):
        score = model.score(value)
        assert 0.0 <= score <= 1.0
    assert model.score("' OR 1=1 --") > model.score("hello world")


def test_predict_respects_threshold() -> None:
    model = build_seed_model()
    value = "' OR 1=1 --"
    score = model.score(value)
    assert model.predict(value, threshold=0.0) is True
    assert model.predict(value, threshold=1.0) is False
    assert model.predict(value, threshold=score) is True
    assert model.predict(value, threshold=min(score + 1e-6, 1.0)) is False


def test_default_threshold_used() -> None:
    model = SupervisedModel()
    assert model.threshold == DEFAULT_THRESHOLD
    assert model.predict("anything") is False


def test_empty_and_long_values_do_not_crash() -> None:
    model = build_seed_model()
    assert model.score("") == 0.0
    assert model.score("   ") == 0.0
    long_value = "a" * 10_000
    score = model.score(long_value)
    assert 0.0 <= score <= 1.0
    assert isinstance(model.predict(long_value), bool)


# ----------------------------------------------------------------------
# Persistence
# ----------------------------------------------------------------------
def test_save_load_round_trip(tmp_path: Path) -> None:
    model = build_seed_model()
    path = tmp_path / "model.json"
    model.save(path)
    assert path.exists()

    loaded = SupervisedModel.load(path)
    assert loaded.is_trained
    for value in ("hello", "' OR 1=1 --", "<script>alert(1)</script>", ""):
        assert abs(loaded.score(value) - model.score(value)) <= 1e-9
    assert loaded.metadata["samples"] == model.metadata["samples"]
    assert loaded.metadata["trained_at"] == model.metadata["trained_at"]


def test_save_creates_parent_dirs(tmp_path: Path) -> None:
    model = build_seed_model()
    path = tmp_path / "nested" / "deeper" / "model.json"
    model.save(path)
    assert path.exists()


def test_load_corrupt_file_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ModelFormatError):
        SupervisedModel.load(path)


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ModelFormatError):
        SupervisedModel.load(tmp_path / "absent.json")


def test_load_unknown_format_version_raises(tmp_path: Path) -> None:
    path = tmp_path / "future.json"
    path.write_text(
        json.dumps({"format_version": FORMAT_VERSION + 99, "weights": []}),
        encoding="utf-8",
    )
    with pytest.raises(ModelFormatError, match="format_version"):
        SupervisedModel.load(path)


def test_load_rejects_malformed_weights(tmp_path: Path) -> None:
    path = tmp_path / "malformed.json"
    path.write_text(
        json.dumps(
            {
                "format_version": FORMAT_VERSION,
                "hash_dim": 16,
                "bias": 0.0,
                "weights": [[1, 2, 3]],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ModelFormatError):
        SupervisedModel.load(path)


def test_load_rejects_out_of_range_index(tmp_path: Path) -> None:
    path = tmp_path / "range.json"
    path.write_text(
        json.dumps(
            {
                "format_version": FORMAT_VERSION,
                "hash_dim": 16,
                "bias": 0.0,
                "weights": [[99, 1.0]],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ModelFormatError):
        SupervisedModel.load(path)


# ----------------------------------------------------------------------
# load_or_seed
# ----------------------------------------------------------------------
def test_load_or_seed_builds_when_missing(tmp_path: Path) -> None:
    path = tmp_path / "absent.json"
    model = load_or_seed(path)
    assert model.is_trained
    assert model.score("' OR 1=1 --") > model.score("hello world")
    assert not path.exists()


def test_load_or_seed_persists_when_asked(tmp_path: Path) -> None:
    path = tmp_path / "seed.json"
    load_or_seed(path, persist=True)
    assert path.exists()
    assert SupervisedModel.load(path).is_trained


def test_load_or_seed_loads_from_disk(tmp_path: Path) -> None:
    path = tmp_path / "custom.json"
    custom = SupervisedModel()
    custom.train([("aaa", 0), ("bbb", 1)], epochs=5, lr=0.5)
    custom.save(path)

    model = load_or_seed(path)
    assert model.metadata["samples"] == 2
    assert abs(model.score("bbb") - custom.score("bbb")) <= 1e-9


def test_load_or_seed_falls_back_on_corrupt_file(tmp_path: Path) -> None:
    path = tmp_path / "corrupt.json"
    path.write_text("garbage", encoding="utf-8")
    model = load_or_seed(path)
    assert model.is_trained
    assert model.metadata["samples"] == len(BENIGN_CORPUS) + len(MALICIOUS_CORPUS)


def test_load_or_seed_none_path() -> None:
    model = load_or_seed(None)
    assert model.is_trained


# ----------------------------------------------------------------------
# evaluate
# ----------------------------------------------------------------------
def test_evaluate_hand_computed() -> None:
    model = SupervisedModel()
    model.train([("bad", 1), ("good", 0)], epochs=100, lr=1.0)
    # Force a known decision boundary by using explicit thresholds.
    samples = [("bad", 1), ("bad", 1), ("bad", 0), ("good", 0), ("good", 1), ("good", 0)]
    metrics = evaluate(model, samples, threshold=0.5)
    tp, fp, tn, fn = metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]
    assert tp + fp + tn + fn == len(samples)
    assert metrics["accuracy"] == (tp + tn) / len(samples)
    if tp + fp:
        assert metrics["precision"] == tp / (tp + fp)
    if tp + fn:
        assert metrics["recall"] == tp / (tp + fn)


def test_evaluate_exact_metrics() -> None:
    class _Fixed(SupervisedModel):
        def score(self, value: str) -> float:
            return 0.9 if value.startswith("m") else 0.1

    model = _Fixed()
    samples = [("m1", 1), ("m2", 1), ("m3", 0), ("b1", 0), ("b2", 1), ("b3", 0)]
    metrics = evaluate(model, samples)
    assert (metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"]) == (2, 1, 2, 1)
    assert metrics["accuracy"] == pytest.approx(4 / 6)
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(2 / 3)
    assert metrics["f1"] == pytest.approx(2 / 3)


def test_evaluate_zero_division_cases() -> None:
    model = SupervisedModel()
    empty = evaluate(model, [])
    assert empty["accuracy"] == 0.0
    assert empty["precision"] == 0.0
    assert empty["recall"] == 0.0
    assert empty["f1"] == 0.0

    all_benign = evaluate(model, [("x", 0), ("y", 0)])
    assert all_benign["precision"] == 0.0
    assert all_benign["recall"] == 0.0
    assert all_benign["f1"] == 0.0
    assert all_benign["accuracy"] == 1.0


# ----------------------------------------------------------------------
# Seed model quality
# ----------------------------------------------------------------------
def test_seed_model_separates_corpora() -> None:
    model = build_seed_model()
    benign = [model.score(v) for v in BENIGN_CORPUS]
    malicious = [model.score(v) for v in MALICIOUS_CORPUS]
    assert _mean(malicious) > _mean(benign) + 0.3


def test_seed_model_meets_detection_targets() -> None:
    model = build_seed_model()
    metrics = evaluate(model, _corpus())
    assert metrics["recall"] >= 0.9
    assert metrics["fp"] / len(BENIGN_CORPUS) <= 0.1
    assert metrics["accuracy"] >= 0.9


def test_seed_model_generalizes_to_unseen_payloads() -> None:
    model = build_seed_model()
    unseen_benign = ["alice.smith@corp.io", "product-slug-here", "2023-01-01", "page=3"]
    unseen_malicious = ["' OR 2=2--", "<svg onload=alert(1)>", "../../../boot.ini"]
    for value in unseen_benign:
        assert model.score(value) < 0.5
    for value in unseen_malicious:
        assert model.score(value) >= 0.5
