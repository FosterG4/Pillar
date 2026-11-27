"""Tests for intel cache and feed clients (offline, mocked HTTP)."""

from __future__ import annotations

import httpx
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


class TestMalwareBazaarClient:
    def _client(self, cache, transport):
        from pillar.intel.malwarebazaar import MalwareBazaarClient

        http = httpx.Client(transport=httpx.MockTransport(transport))
        return MalwareBazaarClient("test-key", cache, http)

    def test_sync_recent_parses_csv(self, cache):
        csv_body = (
            "# comment header\n"
            "sha256,sha1,md5\n"
            f"{'a' * 64},{'b' * 40},{'c' * 32}\n"
        )

        def handler(request):
            assert "test-key" in str(request.url)
            return httpx.Response(200, text=csv_body)

        client = self._client(cache, handler)
        written = client.sync_recent(min_interval=0)
        assert written == 3
        assert cache.lookup_hash("a" * 64) is not None

    def test_respects_min_interval(self, cache):
        csv_body = "sha256,sha1,md5\n" + f"{'a' * 64},,\n"

        def handler(request):
            return httpx.Response(200, text=csv_body)

        client = self._client(cache, handler)
        assert client.sync_recent(min_interval=0) == 1
        # second call within interval is a no-op
        assert client.sync_recent(min_interval=3600) == 0

    def test_requires_auth_key(self, cache):
        from pillar.intel.malwarebazaar import MalwareBazaarClient

        with pytest.raises(ValueError):
            MalwareBazaarClient("", cache)


class TestOtxClient:
    def _client(self, cache, transport):
        from pillar.intel.otx import OtxClient

        http = httpx.Client(transport=httpx.MockTransport(transport))
        return OtxClient("test-key", cache, http)

    def test_sync_pulses(self, cache):
        pulses = {
            "results": [
                {"id": "p1", "name": "test pulse", "indicator_count": 1}
            ]
        }
        indicators = {
            "results": [
                {"type": "FileHash-SHA256", "indicator": "A" * 64},
                {"type": "IPv4", "indicator": "1.2.3.4"},
                {"type": "UnknownType", "indicator": "x"},
            ],
            "next": None,
        }

        def handler(request):
            url = str(request.url)
            assert request.headers["x-otx-api-key"] == "test-key"
            if "/pulses/subscribed" in url:
                return httpx.Response(200, json=pulses)
            return httpx.Response(200, json=indicators)

        client = self._client(cache, handler)
        written = client.sync_subscribed_pulses(min_interval=0, pages=1)
        assert written == 2
        assert cache.lookup_hash("a" * 64) is not None
        assert cache.lookup_hash("1.2.3.4") is not None

    def test_requires_api_key(self, cache):
        from pillar.intel.otx import OtxClient

        with pytest.raises(ValueError):
            OtxClient("", cache)
