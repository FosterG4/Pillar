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

    def test_http_error_does_not_leak_the_auth_key(self, cache):
        """A 403 must not put the key in the log via the exception message."""
        from pillar.intel.fetch import FeedFetchError
        from pillar.intel.malwarebazaar import MalwareBazaarClient

        secret = "test-token-not-a-real-credential-0000"

        def handler(request):
            return httpx.Response(403, text="forbidden")

        http = httpx.Client(transport=httpx.MockTransport(handler))
        client = MalwareBazaarClient(secret, cache, http)
        with pytest.raises(FeedFetchError) as caught:
            client.sync_recent(min_interval=0)

        message = str(caught.value)
        assert secret not in message
        assert "<redacted>" in message
        assert caught.value.__suppress_context__ is True

    def test_parses_the_headerless_export(self, cache):
        """The real export has no header row and a space inside each quote."""
        body = (
            '"2026-11-27 19:45:02", "' + "a" * 64 + '", "' + "b" * 32 + '", "None", "reporter"\n'
            '"2026-11-27 19:40:17", "' + "c" * 64 + '", "' + "d" * 32 + '", "None", "reporter"\n'
        )

        def handler(request):
            return httpx.Response(200, text=body)

        client = self._client(cache, handler)
        assert client.sync_recent(min_interval=0) == 4
        assert cache.lookup_hash("a" * 64) is not None
        assert cache.lookup_hash("b" * 32) is not None
        assert cache.lookup_hash("c" * 64) is not None
        assert cache.lookup_hash("d" * 32) is not None

    def test_skips_malformed_rows(self, cache):
        body = (
            '"d", "not-a-hash", "also-bad", "None", "r"\n'
            '"d", "' + "a" * 64 + '", "' + "b" * 32 + '", "None", "r"\n'
        )

        def handler(request):
            return httpx.Response(200, text=body)

        client = self._client(cache, handler)
        assert client.sync_recent(min_interval=0) == 2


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


class TestSchedulerIntervals:
    def test_jobs_use_configured_intervals(self, cache, monkeypatch):
        from pillar.config import Settings
        from pillar.intel.scheduler import IntelScheduler

        monkeypatch.setenv("PILLAR_MALWAREBAZAAR_AUTH_KEY", "test-auth-key")
        monkeypatch.setenv("PILLAR_OTX_API_KEY", "test-otx-key")
        monkeypatch.setenv("PILLAR_YARAIFY_ENABLED", "false")
        monkeypatch.setenv("PILLAR_URLHAUS_ENABLED", "false")
        monkeypatch.setenv("PILLAR_MB_RECENT_INTERVAL_MINUTES", "25")
        monkeypatch.setenv("PILLAR_MB_FULL_INTERVAL_HOURS", "2")
        monkeypatch.setenv("PILLAR_OTX_INTERVAL_MINUTES", "90")

        settings = Settings(_env_file=None)  # type: ignore[call-arg]
        scheduler = IntelScheduler(settings, cache)

        captured: dict[str, int] = {}

        class FakeClient:
            def sync_recent(self, min_interval: int = 0) -> int:
                captured["mb_recent"] = min_interval
                return 0

            def sync_full(self, min_interval: int = 0) -> int:
                captured["mb_full"] = min_interval
                return 0

            def sync_subscribed_pulses(self, min_interval: int = 0) -> int:
                captured["otx"] = min_interval
                return 0

        fake = FakeClient()
        scheduler.mb = fake  # type: ignore[assignment]
        scheduler.otx = fake  # type: ignore[assignment]

        for _name, job in scheduler._jobs():
            job()

        assert captured == {
            "mb_recent": 25 * 60,
            "mb_full": 2 * 3600,
            "otx": 90 * 60,
        }
