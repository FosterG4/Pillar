"""Intel sync scheduler: runs feed syncs on their configured cadences."""

from __future__ import annotations

import threading
from functools import partial

import httpx

from pillar.config import Settings
from pillar.intel.cache import IntelCache
from pillar.intel.malwarebazaar import MalwareBazaarClient
from pillar.intel.mb_batches import MalwareBazaarBatchClient
from pillar.intel.otx import OtxClient
from pillar.intel.urlhaus import UrlhausClient
from pillar.intel.yaraify import YaraifyClient
from pillar.logging_setup import get_logger

log = get_logger(__name__)


class IntelScheduler:
    def __init__(self, settings: Settings, cache: IntelCache) -> None:
        self.settings = settings
        self.cache = cache
        http = httpx.Client(timeout=180, follow_redirects=True)
        auth_key = settings.malwarebazaar_auth_key.get_secret_value()
        otx_key = settings.otx_api_key.get_secret_value()

        # A missing credential disables only the feeds that need it; the
        # keyless feeds (YARAify) must still sync.
        self.mb: MalwareBazaarClient | None = None
        if auth_key:
            self.mb = MalwareBazaarClient(auth_key, cache, http)
        else:
            log.warning("MalwareBazaar auth key not set; hash feeds disabled")

        self.otx: OtxClient | None = None
        if otx_key:
            self.otx = OtxClient(otx_key, cache, http)
        else:
            log.warning("OTX API key not set; pulse sync disabled")

        self.yaraify: YaraifyClient | None = None
        if settings.yaraify_enabled:
            self.yaraify = YaraifyClient(cache, settings.resolved_yara_rules_dir, http)

        self.urlhaus: UrlhausClient | None = None
        if settings.urlhaus_enabled and auth_key:
            self.urlhaus = UrlhausClient(auth_key, cache, settings.resolved_feeds_dir, http)

        self.mb_batches: MalwareBazaarBatchClient | None = None
        if settings.mb_batches_enabled:
            self.mb_batches = MalwareBazaarBatchClient(cache, http)

        self._stop = threading.Event()

    def _jobs(self) -> list[tuple[str, object]]:
        """Build the (name, callable) list for the enabled feeds."""
        jobs: list[tuple[str, object]] = []
        if self.mb is not None:
            jobs.append(
                (
                    "mb_recent",
                    partial(
                        self.mb.sync_recent,
                        min_interval=self.settings.mb_recent_interval_minutes * 60,
                    ),
                )
            )
            jobs.append(
                (
                    "mb_full",
                    partial(
                        self.mb.sync_full,
                        min_interval=self.settings.mb_full_interval_hours * 3600,
                    ),
                )
            )
        if self.otx is not None:
            jobs.append(
                (
                    "otx",
                    partial(
                        self.otx.sync_subscribed_pulses,
                        min_interval=self.settings.otx_interval_minutes * 60,
                    ),
                )
            )
        if self.yaraify is not None:
            jobs.append(
                (
                    "yaraify_rules",
                    partial(
                        self.yaraify.sync_rules,
                        min_interval=self.settings.yaraify_interval_minutes * 60,
                    ),
                )
            )
        if self.urlhaus is not None:
            jobs.append(
                (
                    "urlhaus_urls",
                    partial(
                        self.urlhaus.sync_urls,
                        min_interval=self.settings.urlhaus_interval_minutes * 60,
                    ),
                )
            )
        if self.mb_batches is not None:
            if self.settings.mb_batches_kind == "daily":
                jobs.append(("mb_batch_daily", self.mb_batches.sync_daily))
            else:
                jobs.append(("mb_batch_hourly", self.mb_batches.sync_hourly))
        return jobs

    def sync_once(self) -> dict[str, int]:
        """Run one pass of all feed syncs (each respects its own min interval)."""
        results: dict[str, int] = {}
        for name, fn in self._jobs():
            try:
                results[name] = fn()  # type: ignore[operator]
            except Exception:
                log.exception("feed sync failed: %s (continuing with stale cache)", name)
                results[name] = -1
        return results

    def run_forever(self) -> None:
        log.info("intel scheduler started")
        while not self._stop.is_set():
            self.sync_once()
            self._stop.wait(timeout=60)

    def stop(self) -> None:
        self._stop.set()
