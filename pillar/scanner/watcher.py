"""Real-time file watcher: watchdog observer with debounced event emission.

The watcher never scans anything itself; it only invokes the ``on_event``
callback with the :class:`pathlib.Path` of files that changed and match the
configured patterns. Event bursts (editors often fire many writes per save)
are coalesced per file: the callback fires once, ``debounce_seconds`` after
the last event seen for that file.

Path rules mirror the scan pipeline (:mod:`pillar.scanner.pipeline`): the same
``SKIP_DIRS`` are pruned and the default pattern set is the pipeline's
``WEB_EXTENSIONS`` (which already contains ``.htaccess``).
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType

from watchdog.events import (
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileSystemEvent,
    FileSystemEventHandler,
)
from watchdog.observers import Observer
from watchdog.observers.api import BaseObserver

from pillar.logging_setup import get_logger
from pillar.scanner.pipeline import SKIP_DIRS, WEB_EXTENSIONS

log = get_logger(__name__)

EventCallback = Callable[[Path], None]

#: Default watched patterns: the pipeline's web extensions (which already
#: include ``.htaccess``) plus an explicit ``.htaccess`` entry for clarity.
DEFAULT_PATTERNS: list[str] = sorted(WEB_EXTENSIONS | {".htaccess"})

_EVENT_FILTER: list[type[FileSystemEvent]] = [
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
]

#: Observer wait granularity. The default (1.0s) makes ``stop()`` block for up
#: to a second on Windows while the native reader thread unwinds; a shorter
#: interval only tightens stop-flag polling and does not affect event delivery.
OBSERVER_TIMEOUT = 0.1


class _DebouncingHandler(FileSystemEventHandler):
    """Feeds matching file events into the owning watcher's pending map."""

    def __init__(self, watcher: Watcher) -> None:
        super().__init__()
        self._watcher = watcher

    def on_created(self, event: FileSystemEvent) -> None:
        self._watcher._record(event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._watcher._record(event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._watcher._record(event)


class Watcher:
    """Watch paths for web-file changes and emit debounced callbacks.

    Behaviour:
    - Events are coalesced per file: ``on_event`` fires once per path,
      ``debounce_seconds`` after the last event seen for that path.
    - Directories named in ``SKIP_DIRS`` (and everything below them) are
      pruned, mirroring the scan pipeline.
    - Only files matching ``patterns`` (default: ``DEFAULT_PATTERNS``, the
      pipeline web extensions plus ``.htaccess``) are emitted.
    - Files larger than ``max_size_mb`` are ignored; deletions and files that
      vanish before emission are never reported.
    - ``on_event`` runs on a background thread; exceptions it raises are
      logged and swallowed so the watcher keeps running.
    - ``stop()`` joins both threads cleanly; pending unemitted events are
      discarded. Instances are restartable and support ``with`` blocks.
    """

    def __init__(
        self,
        paths: list[Path],
        on_event: EventCallback,
        patterns: list[str] | None = None,
        debounce_seconds: float = 2.0,
        max_size_mb: float = 20,
    ) -> None:
        if not paths:
            raise ValueError("paths must not be empty")
        if debounce_seconds <= 0:
            raise ValueError("debounce_seconds must be positive")
        roots: list[Path] = []
        for p in paths:
            resolved = Path(p).resolve()
            if resolved not in roots:
                roots.append(resolved)
        self._roots = roots
        self._on_event = on_event
        chosen = patterns if patterns is not None else DEFAULT_PATTERNS
        self._patterns = {p.lower() for p in chosen}
        self._debounce = debounce_seconds
        self._max_bytes = max_size_mb * 1024 * 1024
        self._flush_interval = max(0.05, min(0.2, debounce_seconds / 4))
        self._handler = _DebouncingHandler(self)
        self._pending: dict[Path, float] = {}
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._observer: BaseObserver | None = None
        self._flusher: threading.Thread | None = None

    # --- lifecycle ---

    def start(self) -> None:
        """Start the platform observer and the debounce flusher thread."""
        if self._observer is not None:
            raise RuntimeError("watcher is already started")
        self._stop_event = threading.Event()
        observer = Observer(timeout=OBSERVER_TIMEOUT)
        for root in self._roots:
            observer.schedule(self._handler, str(root), recursive=True, event_filter=_EVENT_FILTER)
        observer.start()
        self._observer = observer
        self._flusher = threading.Thread(target=self._flush_loop, name="pillar-watcher", daemon=True)
        self._flusher.start()
        log.info("watcher started: %d path(s), debounce=%.2fs", len(self._roots), self._debounce)

    def stop(self) -> None:
        """Stop the observer and flusher; pending unemitted events are discarded."""
        if self._observer is None:
            return
        self._stop_event.set()
        if self._flusher is not None:
            self._flusher.join(timeout=5.0)
        self._observer.unschedule_all()
        self._observer.stop()
        self._observer.join(timeout=5.0)
        if self._observer.is_alive():
            log.warning("watcher: observer thread did not exit within timeout")
        with self._lock:
            dropped = len(self._pending)
            self._pending.clear()
        if dropped:
            log.debug("watcher: discarded %d pending event(s) on stop", dropped)
        self._observer = None
        self._flusher = None
        log.info("watcher stopped")

    @property
    def running(self) -> bool:
        """Whether the watcher is currently started."""
        return self._observer is not None

    def __enter__(self) -> Watcher:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()

    # --- internals ---

    def _record(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        raw = event.dest_path if isinstance(event, FileMovedEvent) else event.src_path
        if isinstance(raw, bytes):
            raw = os.fsdecode(raw)
        path = Path(raw)
        if path.name.lower() not in self._patterns and path.suffix.lower() not in self._patterns:
            return
        rel = self._relative_to_root(path)
        if rel is None or set(rel.parts[:-1]) & SKIP_DIRS:
            return
        with self._lock:
            self._pending[path] = time.monotonic()

    def _relative_to_root(self, path: Path) -> Path | None:
        """Return ``path`` relative to its watched root, or None if unwatched.

        Falls back to a case-insensitive prefix match because Windows event
        paths may differ in case from the resolved roots.
        """
        for root in self._roots:
            try:
                return path.relative_to(root)
            except ValueError:
                continue
        norm = os.path.normcase(str(path))
        for root in self._roots:
            norm_root = os.path.normcase(str(root))
            if norm == norm_root:
                return Path()
            prefix = norm_root + os.sep
            if norm.startswith(prefix):
                return Path(str(path)[len(str(root)) + 1 :])
        return None

    def _flush_loop(self) -> None:
        while not self._stop_event.wait(self._flush_interval):
            self._flush_due()

    def _flush_due(self) -> None:
        now = time.monotonic()
        with self._lock:
            due = [p for p, last in self._pending.items() if now - last >= self._debounce]
            for p in due:
                self._pending.pop(p, None)
        for path in due:
            self._emit(path)

    def _emit(self, path: Path) -> None:
        try:
            size = path.stat().st_size
        except OSError:
            log.debug("watcher: %s vanished before emission", path)
            return
        if size > self._max_bytes:
            log.debug("watcher: %s exceeds size limit (%d bytes), skipped", path, size)
            return
        try:
            self._on_event(path)
        except Exception:
            log.exception("watcher: on_event callback failed for %s", path)
