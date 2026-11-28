"""Intel sync scheduler: pulls signed snapshots from the Pillar Hub.

There is exactly one threat-intel source. The hub owns collecting from
abuse.ch/OTX/YARAify, curating the data, the QA gate and signing; a Pillar
server only verifies and installs what the hub publishes. See
``docs/ECOSYSTEM.md`` for the split and ``docs/hub.md`` for the client
procedure.

Two properties this module must preserve, because the rest of the product
depends on them:

* **Fail-open.** ``sync_once`` catches every exception per job and records
  ``-1``. A hub that is down, slow, or serving a rejected snapshot must never
  stop scanning, the WAF or quarantine — the last good snapshot keeps working.
* **Fail-closed on unverified data.** ``require_hub()`` raises before any HTTP
  happens when the URL or the pinned key is missing. A client with nothing to
  verify against must not fetch at all.
"""

from __future__ import annotations

import threading
from functools import partial
from typing import Any

import httpx

from pillar.config import Settings
from pillar.intel.cache import IntelCache
from pillar.intel.hub import HubClient
from pillar.logging_setup import get_logger

log = get_logger(__name__)

#: The only feed name that will ever appear in ``sync_state`` now. Artifacts
#: recorded per snapshot use the ``hub_*`` names from
#: ``HubClient._apply_waf_and_ml``.
HUB_FEED = "hub"


class IntelScheduler:
    """Sync threat intel from the Pillar hub. That is the only source."""

    def __init__(self, settings: Settings, cache: IntelCache) -> None:
        self.settings = settings
        self.cache = cache
        self._stop = threading.Event()

        # Raises HubConfigError naming the missing setting. This is deliberate:
        # the intel unit must fail loudly rather than quietly doing nothing.
        # Every *other* entry point (scan, watch, the API, hooks) builds
        # Settings without ever constructing a scheduler, so detection never
        # depends on the hub being configured.
        url, pubkeys = settings.require_hub()
        http = httpx.Client(timeout=180, follow_redirects=True)
        self.hub = self._build_hub(settings, cache, http, url, pubkeys)

    @staticmethod
    def _build_hub(
        settings: Settings,
        cache: IntelCache,
        http: httpx.Client,
        url: str,
        pubkeys: str,
    ) -> HubClient:
        """Construct the hub client, or raise if the pinned keys are unusable.

        A malformed key is an error, not a warning that continues: continuing
        would mean syncing against a key set that verifies nothing, which is
        indistinguishable from trusting whatever the network returns.
        """
        from pillar.config import HubConfigError
        from pillar_common.bundle import load_public_keys

        try:
            keys = load_public_keys(pubkeys)
        except Exception as exc:  # noqa: BLE001 - a bad key is a config error
            raise HubConfigError(
                f"PILLAR_HUB_PUBKEYS is malformed: {exc}. Pin the hub's base64 "
                "ed25519 public key (comma-separate several to rotate keys)"
            ) from None
        if not keys:
            raise HubConfigError(
                "PILLAR_HUB_PUBKEYS listed no usable key; refusing to sync "
                "unverified data"
            )
        return HubClient(
            cache,
            http,
            hub_url=url,
            public_keys=keys,
            channel=settings.hub_channel,
            state_dir=settings.state_dir,
            token=settings.hub_token.get_secret_value(),
            max_stale_hours=settings.hub_max_stale_hours,
        )

    def _jobs(self) -> list[tuple[str, Any]]:
        """The single hub job. The hub cadence is the only cadence."""
        return [
            (
                HUB_FEED,
                partial(
                    self.hub.sync,
                    min_interval=self.settings.hub_interval_minutes * 60,
                ),
            )
        ]

    def sync_once(self) -> dict[str, int]:
        """Run one sync pass.

        Never raises. A failed sync keeps the previous snapshot and records
        ``-1`` — an unreachable hub must not stop a server protecting itself.
        """
        results: dict[str, int] = {}
        for name, fn in self._jobs():
            try:
                results[name] = fn()  # type: ignore[operator]
            except Exception:
                log.exception(
                    "intel sync failed: %s (continuing with the last good snapshot)", name
                )
                results[name] = -1
        return results

    def run_forever(self) -> None:
        log.info("intel scheduler started (source: Pillar Hub, %s)", self.settings.hub_url)
        while not self._stop.is_set():
            self.sync_once()
            self._stop.wait(timeout=60)

    def stop(self) -> None:
        self._stop.set()
