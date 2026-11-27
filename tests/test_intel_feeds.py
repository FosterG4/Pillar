"""Tests for the additional abuse.ch feeds (YARAify, URLhaus, MB batches).

All HTTP is mocked; no network access and no real credentials.
"""

from __future__ import annotations

import io
import zipfile

import httpx
import pytest

from pillar.intel.cache import IntelCache


@pytest.fixture()
def cache(tmp_path):
    c = IntelCache(tmp_path / "test.db")
    yield c
    c.close()


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


class TestYaraifyClient:
    def _client(self, cache, tmp_path, transport):
        from pillar.intel.yaraify import YaraifyClient

        http = httpx.Client(transport=httpx.MockTransport(transport))
        return YaraifyClient(cache, tmp_path / "rules", http)

    def test_extracts_yar_files(self, cache, tmp_path):
        payload = _zip_bytes(
            {
                "rules/win_danabot.yar": b'rule win_danabot { condition: true }',
                "rules/linux_elf.yara": b'rule linux_elf { condition: true }',
                "rules/README.txt": b"not a rule",
            }
        )

        def handler(request):
            assert "yaraify-rules.zip" in str(request.url)
            return httpx.Response(200, content=payload)

        client = self._client(cache, tmp_path, handler)
        written = client.sync_rules(min_interval=0)

        assert written == 2
        rules_dir = tmp_path / "rules"
        assert (rules_dir / "win_danabot.yar").is_file()
        assert (rules_dir / "linux_elf.yara").is_file()
        assert not (rules_dir / "README.txt").exists()

        record = cache.feed_file("yaraify_rules")
        assert record is not None
        assert record["items"] == 2
        assert record["size"] == len(payload)

    def test_respects_min_interval(self, cache, tmp_path):
        payload = _zip_bytes({"a.yar": b"rule a { condition: true }"})

        def handler(request):
            return httpx.Response(200, content=payload)

        client = self._client(cache, tmp_path, handler)
        assert client.sync_rules(min_interval=0) == 1
        assert client.sync_rules(min_interval=3600) == 0

    def test_bad_zip_is_not_fatal(self, cache, tmp_path):
        def handler(request):
            return httpx.Response(200, content=b"this is not a zip")

        client = self._client(cache, tmp_path, handler)
        assert client.sync_rules(min_interval=0) == 0

    def test_skips_directories(self, cache, tmp_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("rules/", b"")
            zf.writestr("rules/one.yar", b"rule one { condition: true }")

        def handler(request):
            return httpx.Response(200, content=buf.getvalue())

        client = self._client(cache, tmp_path, handler)
        assert client.sync_rules(min_interval=0) == 1


class TestUrlhausClient:
    def _client(self, cache, tmp_path, transport):
        from pillar.intel.urlhaus import UrlhausClient

        http = httpx.Client(transport=httpx.MockTransport(transport))
        return UrlhausClient("test-key", cache, tmp_path / "feeds", http)

    def test_sync_clamav_counts_signatures(self, cache, tmp_path):
        body = (
            b"# URLhaus ClamAV signature database\n"
            b"Malware.URL:1:0:*:616263\n"
            b"Malware.URL:2:0:*:646566\n"
            b"\n"
        )

        def handler(request):
            assert "test-key" in str(request.url)
            assert "clamav" in str(request.url)
            return httpx.Response(200, content=body)

        client = self._client(cache, tmp_path, handler)
        assert client.sync_clamav(min_interval=0) == 2

        target = tmp_path / "feeds" / "urlhaus.ndb"
        assert target.is_file()
        assert target.read_bytes() == body
        assert cache.feed_file("urlhaus_clamav")["items"] == 2

    def test_sync_urls(self, cache, tmp_path):
        body = b"# comment\nhttp://evil.example/a\nhttp://evil.example/b\n"

        def handler(request):
            assert "text" in str(request.url)
            return httpx.Response(200, content=body)

        client = self._client(cache, tmp_path, handler)
        assert client.sync_urls(min_interval=0) == 2
        assert (tmp_path / "feeds" / "urls.txt").is_file()

    def test_requires_auth_key(self, cache, tmp_path):
        from pillar.intel.urlhaus import UrlhausClient

        with pytest.raises(ValueError):
            UrlhausClient("", cache, tmp_path / "feeds")

    def test_respects_min_interval(self, cache, tmp_path):
        def handler(request):
            return httpx.Response(200, content=b"sig1\n")

        client = self._client(cache, tmp_path, handler)
        assert client.sync_clamav(min_interval=0) == 1
        assert client.sync_clamav(min_interval=3600) == 0


class TestMalwareBazaarBatchClient:
    def _client(self, cache, transport):
        from pillar.intel.mb_batches import MalwareBazaarBatchClient

        http = httpx.Client(transport=httpx.MockTransport(transport))
        return MalwareBazaarBatchClient(cache, http)

    def test_list_batches_sorted(self, cache):
        index = (
            '<a href="2026-11-27-15.zip">x</a>'
            '<a href="2026-11-27-13.zip">x</a>'
            '<a href="2026-11-27-14.zip">x</a>'
        )

        def handler(request):
            return httpx.Response(200, text=index)

        client = self._client(cache, handler)
        assert client.list_batches("hourly") == [
            "2026-11-27-13.zip",
            "2026-11-27-14.zip",
            "2026-11-27-15.zip",
        ]

    def test_hashes_members_by_name(self, cache):
        sha = "a" * 64
        payload = _zip_bytes({f"{sha}.zip": b"encrypted-bytes"})
        index = '<a href="2026-11-27-15.zip">x</a>'

        def handler(request):
            if str(request.url).endswith("/hourly/"):
                return httpx.Response(200, text=index)
            return httpx.Response(200, content=payload)

        client = self._client(cache, handler)
        written = client.sync_hourly(min_interval=0)

        assert written == 1
        assert cache.lookup_hash(sha) is not None

    def test_hashes_members_without_digest_name(self, cache):
        payload = _zip_bytes({"sample.bin": b"hello"})
        index = '<a href="2026-11-27-15.zip">x</a>'

        def handler(request):
            if str(request.url).endswith("/hourly/"):
                return httpx.Response(200, text=index)
            return httpx.Response(200, content=payload)

        client = self._client(cache, handler)
        assert client.sync_hourly(min_interval=0) == 1
        # sha256("hello")
        expected = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        assert cache.lookup_hash(expected) is not None

    def test_empty_index_is_not_fatal(self, cache):
        def handler(request):
            return httpx.Response(200, text="<html>no batches</html>")

        client = self._client(cache, handler)
        assert client.sync_hourly(min_interval=0) == 0

    def test_bad_zip_is_not_fatal(self, cache):
        index = '<a href="2026-11-27-15.zip">x</a>'

        def handler(request):
            if str(request.url).endswith("/hourly/"):
                return httpx.Response(200, text=index)
            return httpx.Response(200, content=b"not a zip")

        client = self._client(cache, handler)
        assert client.sync_hourly(min_interval=0) == 0


class TestFeedFileTracking:
    def test_record_and_read(self, cache):
        cache.record_feed_file("demo", "/tmp/x", "d" * 64, 1234, 7)
        rec = cache.feed_file("demo")
        assert rec is not None
        assert rec["path"] == "/tmp/x"
        assert rec["sha256"] == "d" * 64
        assert rec["size"] == 1234
        assert rec["items"] == 7
        # also mirrored into sync_state
        assert cache.sync_state()["demo"][1] == 7

    def test_missing_feed_returns_none(self, cache):
        assert cache.feed_file("nope") is None

    def test_upsert_replaces(self, cache):
        cache.record_feed_file("demo", "/tmp/a", "a" * 64, 1, 1)
        cache.record_feed_file("demo", "/tmp/b", "b" * 64, 2, 2)
        rec = cache.feed_file("demo")
        assert rec["path"] == "/tmp/b"
        assert rec["items"] == 2


class TestSchedulerFeedSelection:
    def _scheduler(self, cache, tmp_path, **overrides):
        from pillar.config import Settings
        from pillar.intel.scheduler import IntelScheduler

        settings = Settings(
            malwarebazaar_auth_key=overrides.pop("mb_key", ""),
            otx_api_key=overrides.pop("otx_key", ""),
            state_dir=tmp_path / "state",
            _env_file=None,  # type: ignore[call-arg]
            **overrides,
        )
        return IntelScheduler(settings, cache)

    def test_missing_keys_do_not_crash(self, cache, tmp_path):
        """A missing credential disables only the feeds that need it."""
        sched = self._scheduler(cache, tmp_path)
        names = [name for name, _ in sched._jobs()]
        assert "yaraify_rules" in names
        assert "mb_recent" not in names
        assert "otx" not in names
        assert "urlhaus_clamav" not in names

    def test_keys_enable_keyed_feeds(self, cache, tmp_path):
        sched = self._scheduler(cache, tmp_path, mb_key="k", otx_key="o")
        names = [name for name, _ in sched._jobs()]
        assert {"mb_recent", "mb_full", "otx", "urlhaus_clamav", "urlhaus_urls"} <= set(names)

    def test_disabled_feeds_are_absent(self, cache, tmp_path):
        sched = self._scheduler(cache, tmp_path, yaraify_enabled=False, urlhaus_enabled=False)
        names = [name for name, _ in sched._jobs()]
        assert "yaraify_rules" not in names
        assert "urlhaus_clamav" not in names

    def test_batch_kind_selects_job(self, cache, tmp_path):
        hourly = self._scheduler(cache, tmp_path, mb_batches_enabled=True)
        assert "mb_batch_hourly" in [n for n, _ in hourly._jobs()]

        daily = self._scheduler(
            cache, tmp_path, mb_batches_enabled=True, mb_batches_kind="daily"
        )
        assert "mb_batch_daily" in [n for n, _ in daily._jobs()]
