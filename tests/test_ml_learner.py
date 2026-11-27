"""Tests for continuous baseline learning from live traffic."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from pillar.waf.ml.baseline import BaselineStore
from pillar.waf.ml.learner import BaselineLearner


@pytest.fixture()
def store(tmp_path: Path) -> BaselineStore:
    return BaselineStore(tmp_path / "baselines", min_samples=5)


@pytest.fixture()
def learner(store: BaselineStore) -> BaselineLearner:
    return BaselineLearner(store, sample_rate=1.0, flush_interval=60.0)


class TestSampling:
    def test_observes_when_allowed(self, learner: BaselineLearner) -> None:
        assert learner.maybe_observe("shop.example.com", {"q": "blue shoes"}, allowed=True)
        assert learner.stats.observed == 1

    def test_never_learns_from_a_blocked_request(self, learner: BaselineLearner) -> None:
        """A blocked request is exactly what the baseline must keep flagging."""
        assert not learner.maybe_observe("shop.example.com", {"q": "1' UNION SELECT"}, allowed=False)
        assert learner.stats.observed == 0
        assert learner.stats.seen == 0

    def test_zero_sample_rate_observes_nothing(self, store: BaselineStore) -> None:
        learner = BaselineLearner(store, sample_rate=0.0)
        for _ in range(20):
            assert not learner.maybe_observe("s", {"q": "x"}, allowed=True)
        assert learner.stats.observed == 0
        assert learner.stats.seen == 20

    def test_sample_rate_is_roughly_honoured(self, store: BaselineStore) -> None:
        learner = BaselineLearner(store, sample_rate=0.25, rng=random.Random(0))
        for _ in range(400):
            learner.maybe_observe("s", {"q": "x"}, allowed=True)
        # 25% of 400 = 100; allow generous slack for the RNG.
        assert 60 <= learner.stats.sampled <= 140

    def test_empty_site_or_params_is_ignored(self, learner: BaselineLearner) -> None:
        assert not learner.maybe_observe("", {"q": "x"}, allowed=True)
        assert not learner.maybe_observe("s", {}, allowed=True)

    def test_param_cap_is_enforced(self, store: BaselineStore) -> None:
        learner = BaselineLearner(store, sample_rate=1.0, max_params=3)
        params = {f"p{i}": "v" for i in range(10)}
        learner.maybe_observe("s", params, allowed=True)
        assert learner.stats.observed == 3

    def test_non_string_values_are_skipped(self, learner: BaselineLearner) -> None:
        learner.maybe_observe("s", {"q": "ok", "n": 5}, allowed=True)  # type: ignore[dict-item]
        assert learner.stats.observed == 1


class TestFlush:
    def test_flush_writes_the_baseline(
        self, learner: BaselineLearner, store: BaselineStore
    ) -> None:
        learner.maybe_observe("shop.example.com", {"q": "blue shoes"}, allowed=True)
        written = learner.flush()
        assert written == ["shop.example.com"]
        # The filename is the sanitized site id, so ask the store rather than
        # assuming the raw id survives as a filename.
        assert store.path_for("shop.example.com").is_file()

    def test_flush_with_nothing_dirty_is_a_noop(self, learner: BaselineLearner) -> None:
        assert learner.flush() == []

    def test_flush_clears_dirty_state(self, learner: BaselineLearner) -> None:
        learner.maybe_observe("s", {"q": "x"}, allowed=True)
        assert learner.flush() == ["s"]
        assert learner.flush() == []

    def test_flushed_baseline_reloads(self, learner: BaselineLearner, tmp_path: Path) -> None:
        for i in range(10):
            learner.maybe_observe("shop.example.com", {"q": f"term {i}"}, allowed=True)
        learner.flush()

        reloaded = BaselineStore(tmp_path / "baselines", min_samples=5)
        reloaded.load_all()
        baseline = reloaded.get("shop.example.com")
        assert baseline.is_ready
        assert baseline.stats()["observations"] == 10

    def test_flush_updates_stats(self, learner: BaselineLearner) -> None:
        learner.maybe_observe("s", {"q": "x"}, allowed=True)
        learner.flush()
        assert learner.stats.flushes == 1
        assert learner.stats.last_flush > 0

    def test_multiple_sites_flush_together(self, learner: BaselineLearner) -> None:
        learner.maybe_observe("a.example.com", {"q": "x"}, allowed=True)
        learner.maybe_observe("b.example.com", {"q": "y"}, allowed=True)
        assert sorted(learner.flush()) == ["a.example.com", "b.example.com"]


class TestCorpus:
    def test_observe_corpus_is_unconditional(self, learner: BaselineLearner) -> None:
        n = learner.observe_corpus("s", {"q": "a", "page": "2"})
        assert n == 2
        assert learner.stats.observed == 2

    def test_corpus_marks_site_dirty(self, learner: BaselineLearner) -> None:
        learner.observe_corpus("s", {"q": "a"})
        assert learner.flush() == ["s"]


class TestLifecycle:
    def test_context_manager_flushes_on_exit(
        self, store: BaselineStore
    ) -> None:
        with BaselineLearner(store, sample_rate=1.0, flush_interval=3600) as learner:
            learner.maybe_observe("s", {"q": "x"}, allowed=True)
        assert store.path_for("s").is_file()

    def test_start_twice_raises(self, learner: BaselineLearner) -> None:
        learner.start()
        try:
            with pytest.raises(RuntimeError):
                learner.start()
        finally:
            learner.stop()

    def test_stop_is_idempotent(self, learner: BaselineLearner) -> None:
        learner.start()
        learner.stop()
        learner.stop()  # must not raise


class TestValidation:
    def test_sample_rate_out_of_range(self, store: BaselineStore) -> None:
        with pytest.raises(ValueError):
            BaselineLearner(store, sample_rate=1.5)
        with pytest.raises(ValueError):
            BaselineLearner(store, sample_rate=-0.1)

    def test_flush_interval_must_be_positive(self, store: BaselineStore) -> None:
        with pytest.raises(ValueError):
            BaselineLearner(store, flush_interval=0)


class TestFailOpen:
    def test_store_error_does_not_raise(self, tmp_path: Path) -> None:
        class BrokenStore(BaselineStore):
            def get(self, site_id: str):  # type: ignore[override]
                raise RuntimeError("boom")

        learner = BaselineLearner(BrokenStore(tmp_path / "b"), sample_rate=1.0)
        assert learner.maybe_observe("s", {"q": "x"}, allowed=True) is False

    def test_stats_snapshot_is_a_copy(self, learner: BaselineLearner) -> None:
        learner.maybe_observe("s", {"q": "x"}, allowed=True)
        snap = learner.stats
        snap.sites.add("injected")
        assert "injected" not in learner.stats.sites
