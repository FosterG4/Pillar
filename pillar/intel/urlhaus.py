"""URLhaus feed client.

URLhaus (abuse.ch) publishes malware-distribution URLs. Two artifacts are
useful to a hosting WAF:

* **ClamAV signature database** — regenerated every minute, contains only
  *active* malware distribution sites (or ones added in the last 48 h), so the
  false-positive rate is very low. Feed it to ``clamav`` or use it as a
  domain blocklist.
* **Plain-text URL list** — one malware URL per line, usable as an IOC list
  against proxy/access logs.

Both are Auth-Key protected and use the same key-in-path scheme as the
MalwareBazaar exports.

Fair-use notes (https://abuse.ch/terms-of-use/#principles):
- free for not-for-profit use within Query/Export volume limits
- commercial use may require a Spamhaus subscription
- never use downloaded data to train AI models without written consent
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import httpx

from pillar.intel.cache import IntelCache
from pillar.logging_setup import get_logger

log = get_logger(__name__)

EXPORT_BASE = "https://urlhaus-api.abuse.ch/v2/files/exports"

# URLhaus regenerates these every minute; 5 minutes is a polite cadence.
MIN_INTERVAL = 5 * 60

# Datasets: name -> (path segment, filename)
DATASETS: dict[str, tuple[str, str]] = {
    "clamav": ("clamav", "urlhaus.ndb"),
    "urls": ("text", "urls.txt"),
}


class UrlhausClient:
    def __init__(
        self,
        auth_key: str,
        cache: IntelCache,
        out_dir: Path,
        http: httpx.Client | None = None,
    ) -> None:
        if not auth_key:
            raise ValueError("URLhaus auth key is required (PILLAR_MALWAREBAZAAR_AUTH_KEY)")
        self._auth_key = auth_key
        self._cache = cache
        self._out_dir = out_dir
        self._http = http or httpx.Client(timeout=180, follow_redirects=True)

    def _export_url(self, dataset: str) -> str:
        segment, filename = DATASETS[dataset]
        return f"{EXPORT_BASE}/{self._auth_key}/{segment}/{filename}"

    def sync_clamav(self, min_interval: int = MIN_INTERVAL) -> int:
        """Download the ClamAV signature DB. Returns the number of signatures."""
        return self._sync("urlhaus_clamav", "clamav", min_interval)

    def sync_urls(self, min_interval: int = MIN_INTERVAL) -> int:
        """Download the plain-text URL list. Returns the number of URLs."""
        return self._sync("urlhaus_urls", "urls", min_interval)

    def _sync(self, feed: str, dataset: str, min_interval: int) -> int:
        state = self._cache.sync_state().get(feed)
        if state and time.time() - state[0] < min_interval:
            log.debug("%s: skipped, fetched %.0fs ago", feed, time.time() - state[0])
            return 0

        url = self._export_url(dataset)
        log.info("URLhaus: fetching %s", dataset)
        resp = self._http.get(url)
        resp.raise_for_status()
        payload = resp.content

        self._out_dir.mkdir(parents=True, exist_ok=True)
        target = self._out_dir / DATASETS[dataset][1]
        target.write_bytes(payload)

        items = self._count_items(payload)
        self._cache.record_feed_file(
            feed=feed,
            path=str(target),
            sha256=hashlib.sha256(payload).hexdigest(),
            size=len(payload),
            items=items,
        )
        log.info("URLhaus %s: %d items -> %s", dataset, items, target)
        return items

    @staticmethod
    def _count_items(payload: bytes) -> int:
        """Count non-comment, non-blank lines (signatures or URLs)."""
        count = 0
        for raw in payload.splitlines():
            line = raw.strip()
            if not line or line.startswith(b"#"):
                continue
            count += 1
        return count
