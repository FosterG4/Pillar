"""Intel sync scheduler: runs feed syncs on their configured cadences."""

from __future__ import annotations

import threading
from functools import partial

import httpx

from pillar.config import Settings
from pillar.intel.cache import IntelCache
from pillar.intel.hub import HubClient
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

        self.hub: HubClient | None = None
        self.mb: MalwareBazaarClient | None = None
        self.otx: OtxClient | None = None
        self.yaraify: YaraifyClient | None = None
        self.urlhaus: UrlhausClient | None = None
        self.mb_batches: MalwareBazaarBatchClient | None = None

        # Hub mode replaces the standalone feeds entirely: the hub already runs
        # them and publishes the result, so polling abuse.ch from every client
        # as well would double the rate-limit exposure and let the two views
        # disagree. Missing settings disable it rather than half-enabling it.
        if settings.intel_source == "hub":
            self.hub = self._build_hub(settings, cache, http)
            if self.hub is None:
                log.warning(
                    "PILLAR_INTEL_SOURCE=hub but the hub is not usable "
                    "(need PILLAR_HUB_URL and PILLAR_HUB_PUBKEYS); no intel will sync"
                )
            self._stop = threading.Event()
            return

        # A missing credential disables only the feeds that need it; the
        # keyless feeds (YARAify) must still sync.
        if auth_key:
            self.mb = MalwareBazaarClient(auth_key, cache, http)
        else:
            log.warning("MalwareBazaar auth key not set; hash feeds disabled")

        if otx_key:
            self.otx = OtxClient(otx_key, cache, http)
        else:
            log.warning("OTX API key not set; pulse sync disabled")

        if settings.yaraify_enabled:
            self.yaraify = YaraifyClient(cache, settings.resolved_yara_rules_dir, http)

        if settings.urlhaus_enabled and auth_key:
            self.urlhaus = UrlhausClient(auth_key, cache, settings.resolved_feeds_dir, http)

        if settings.mb_batches_enabled:
            self.mb_batches = MalwareBazaarBatchClient(cache, http)

        self._stop = threading.Event()

    @staticmethod
    def _build_hub(settings: Settings, cache: IntelCache, http: httpx.Client) -> HubClient | None:
        """Construct the hub client, or ``None`` when it cannot be trusted."""
        if not settings.hub_enabled:
            return None
        try:
            from pillar_common.bundle import load_public_keys
        except ImportError:
            log.error(
                "hub mode needs the 'hub' extra (pip install 'pillar-security[hub]'); "
                "no intel will sync"
            )
            return None
        try:
            keys = load_public_keys(settings.hub_pubkeys.get_secret_value())
        except Exception as exc:  # noqa: BLE001 - a bad key is a config error
            log.error("PILLAR_HUB_PUBKEYS is malformed (%s); no intel will sync", exc)
            return None
        if not keys:
            log.error("PILLAR_HUB_PUBKEYS listed no usable key; no intel will sync")
            return None
        return HubClient(
            cache,
            http,
            hub_url=settings.hub_url,
            public_keys=keys,
            channel=settings.hub_channel,
            state_dir=settings.state_dir,
            token=settings.hub_token.get_secret_value(),
            max_stale_hours=settings.hub_max_stale_hours,
        )

    def _jobs(self) -> list[tuple[str, object]]:
        """Build the (name, callable) list for the enabled feeds."""
        jobs: list[tuple[str, object]] = []
        # Hub mode is exclusive: the hub already ran these feed clients.
        if self.hub is not None:
            jobs.append(
                (
                    "hub",
                    partial(
                        self.hub.sync,
                        min_interval=self.settings.hub_interval_minutes * 60,
                    ),
                )
            )
            return jobs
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
