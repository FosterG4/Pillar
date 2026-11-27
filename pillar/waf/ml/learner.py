"""Continuous baseline learning from live traffic.

The unsupervised model is only useful once it has seen enough of a site's normal
traffic. Rather than asking an operator to assemble a corpus by hand, the agent
can learn from the requests it already inspects.

Design constraints:

* **Never learn from an attack.** Only requests the detector allowed are
  observed. A blocked or logged request is exactly the traffic the baseline must
  keep treating as anomalous.
* **Sampling, not every request.** Observing every request would make the
  baseline chase its own tail and add disk I/O to the request path. A configurable
  fraction is sampled (default 10%).
* **Batched writes.** Observations accumulate in memory and are flushed on a
  timer, so a busy site does not rewrite its baseline file per request.
* **Bounded.** A per-site observation cap stops a single noisy site from growing
  without limit, and the flush interval bounds how much is lost on a crash.
* **Fail-open.** Any error is logged and swallowed; learning must never affect a
  request.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field

from pillar.logging_setup import get_logger
from pillar.waf.ml.baseline import BaselineStore, SiteBaseline

log = get_logger(__name__)


@dataclass
class LearnerStats:
    """Counters for status display."""

    seen: int = 0
    sampled: int = 0
    observed: int = 0
    flushes: int = 0
    last_flush: float = 0.0
    sites: set[str] = field(default_factory=set)

    def as_dict(self) -> dict[str, object]:
        return {
            "seen": self.seen,
            "sampled": self.sampled,
            "observed": self.observed,
            "flushes": self.flushes,
            "last_flush": self.last_flush,
            "sites": sorted(self.sites),
        }


class BaselineLearner:
    """Samples allowed requests and folds them into per-site baselines."""

    def __init__(
        self,
        store: BaselineStore,
        sample_rate: float = 0.1,
        flush_interval: float = 60.0,
        max_params: int = 32,
        rng: random.Random | None = None,
    ) -> None:
        if not 0.0 <= sample_rate <= 1.0:
            raise ValueError("sample_rate must be between 0 and 1")
        if flush_interval <= 0:
            raise ValueError("flush_interval must be positive")
        self._store = store
        self._sample_rate = sample_rate
        self._flush_interval = flush_interval
        self._max_params = max_params
        self._rng = rng or random.Random()
        self._lock = threading.Lock()
        self._dirty: set[str] = set()
        self._stats = LearnerStats()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # --- properties ---

    @property
    def sample_rate(self) -> float:
        return self._sample_rate

    @property
    def stats(self) -> LearnerStats:
        with self._lock:
            return LearnerStats(
                seen=self._stats.seen,
                sampled=self._stats.sampled,
                observed=self._stats.observed,
                flushes=self._stats.flushes,
                last_flush=self._stats.last_flush,
                sites=set(self._stats.sites),
            )

    # --- learning ---

    def maybe_observe(
        self,
        site: str,
        params: dict[str, str],
        allowed: bool,
    ) -> bool:
        """Observe *params* for *site* if the request was allowed and sampled.

        Returns True when the request was actually folded into the baseline.
        """
        if not allowed or not site or not params:
            return False
        try:
            with self._lock:
                self._stats.seen += 1
                if self._sample_rate < 1.0 and self._rng.random() >= self._sample_rate:
                    return False
                self._stats.sampled += 1

            baseline = self._store.get(site)
            observed = 0
            for name, value in list(params.items())[: self._max_params]:
                if not isinstance(value, str):
                    continue
                baseline.observe(name, value)
                observed += 1

            with self._lock:
                self._stats.observed += observed
                self._stats.sites.add(site)
                self._dirty.add(site)
            return observed > 0
        except Exception:
            log.exception("baseline learning failed for site %s", site)
            return False

    def observe_corpus(self, site: str, params: dict[str, str]) -> int:
        """Unconditionally observe a known-benign request (used by the CLI)."""
        baseline = self._store.get(site)
        observed = 0
        for name, value in params.items():
            baseline.observe(name, value)
            observed += 1
        with self._lock:
            self._stats.observed += observed
            self._stats.sites.add(site)
            self._dirty.add(site)
        return observed

    # --- persistence ---

    def flush(self) -> list[str]:
        """Persist every dirty baseline. Returns the site ids written."""
        with self._lock:
            dirty = sorted(self._dirty)
            self._dirty.clear()
        if not dirty:
            return []

        written: list[str] = []
        for site in dirty:
            try:
                baseline: SiteBaseline = self._store.get(site)
                path = self._store.path_for(site)
                path.parent.mkdir(parents=True, exist_ok=True)
                baseline.save(path)
                written.append(site)
            except Exception:
                log.exception("failed to persist baseline for site %s", site)
                # Put it back so the next flush retries.
                with self._lock:
                    self._dirty.add(site)

        with self._lock:
            self._stats.flushes += 1
            self._stats.last_flush = time.time()
        if written:
            log.info("baseline learner flushed %d site(s)", len(written))
        return written

    # --- background flushing ---

    def start(self) -> None:
        """Start the periodic flush thread."""
        if self._thread is not None:
            raise RuntimeError("learner is already started")
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._flush_loop, name="pillar-baseline-flush", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop the flush thread and persist anything pending."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        self.flush()

    def _flush_loop(self) -> None:
        while not self._stop.wait(self._flush_interval):
            try:
                self.flush()
            except Exception:
                log.exception("baseline flush loop error")

    def __enter__(self) -> BaselineLearner:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()
