"""Tests for intel cache and feed clients (offline, mocked HTTP)."""

from __future__ import annotations

import pytest

from pillar.intel.cache import Indicator, IntelCache


@pytest.fixture()
def cache(tmp_path):
    c = IntelCache(tmp_path / "test.db")
    yield c
    c.close()


class TestIntelCache:
    def test_upsert_and_lookup(self, cache):
        n = cache.upsert_many([Indicator("a" * 64, "sha256", "malwarebazaar")])
        assert n == 1
        hit = cache.lookup_hash("a" * 64)
        assert hit is not None
        assert hit.source == "malwarebazaar"

    def test_lookup_miss(self, cache):
        assert cache.lookup_hash("b" * 64) is None

    def test_hash_values_by_type(self, cache):
        cache.upsert_many(
            [
                Indicator("a" * 64, "sha256", "malwarebazaar"),
                Indicator("c" * 40, "sha1", "otx"),
                Indicator("d" * 32, "md5", "otx"),
            ]
        )
        assert cache.hash_values("sha256") == {"a" * 64}
        assert cache.hash_values("sha1") == {"c" * 40}
        assert len(cache.hash_values("md5")) == 1

    def test_counts_by_source(self, cache):
        cache.upsert_many(
            [
                Indicator("a" * 64, "sha256", "malwarebazaar"),
                Indicator("b" * 64, "sha256", "malwarebazaar"),
                Indicator("c" * 64, "sha256", "otx"),
            ]
        )
        assert cache.counts_by_source() == {"malwarebazaar": 2, "otx": 1}

    def test_sync_state_roundtrip(self, cache):
        cache.mark_synced("mb_recent", 123)
        state = cache.sync_state()
        assert "mb_recent" in state
        assert state["mb_recent"][1] == 123

    # --- removals -----------------------------------------------------
    #
    # The cache was append-only, so a takedown or a false-positive retraction
    # could never reach a client. These cover the delete API the hub client uses.

    def test_delete_values_removes_only_the_named_rows(self, cache):
        cache.upsert_many(
            [
                Indicator("a" * 64, "sha256", "malwarebazaar"),
                Indicator("b" * 64, "sha256", "malwarebazaar"),
                Indicator("a" * 64, "sha256", "urlhaus"),
            ]
        )
        removed = cache.delete_values([("a" * 64, "sha256", "malwarebazaar")])

        assert removed == 1
        assert cache.counts_by_source() == {"malwarebazaar": 1, "urlhaus": 1}
        # The same hash from another feed must survive: a takedown from one
        # source is not a takedown from all of them.
        assert cache.lookup_hash("a" * 64) is not None

    def test_delete_source_clears_one_feed(self, cache):
        cache.upsert_many(
            [
                Indicator("a" * 64, "sha256", "malwarebazaar"),
                Indicator("b" * 64, "sha256", "otx"),
            ]
        )
        assert cache.delete_source("malwarebazaar") == 1
        assert cache.counts_by_source() == {"otx": 1}

    def test_values_for_source_and_delete_values_for_source(self, cache):
        cache.upsert_many(
            [
                Indicator("a" * 64, "sha256", "malwarebazaar"),
                Indicator("b" * 40, "sha1", "malwarebazaar"),
                Indicator("c" * 64, "sha256", "otx"),
            ]
        )
        assert cache.values_for_source("malwarebazaar") == {
            ("a" * 64, "sha256"),
            ("b" * 40, "sha1"),
        }

        removed = cache.delete_values_for_source("malwarebazaar", [("a" * 64, "sha256")])
        assert removed == 1
        assert cache.values_for_source("malwarebazaar") == {("b" * 40, "sha1")}
        assert cache.lookup_hash("c" * 64) is not None

    def test_delete_older_than_removes_unrefreshed_rows(self, cache):
        import time as _time

        cache.upsert_many([Indicator("a" * 64, "sha256", "malwarebazaar")])
        # Everything written so far is older than "now + 1".
        removed = cache.delete_older_than("malwarebazaar", int(_time.time()) + 1)
        assert removed == 1
        assert cache.counts_by_source() == {}
