"""Real-time file watcher: watchdog observer with debounced event emission.

The watcher never scans anything itself; it only invokes the ``on_event``
callback with the :class:`pathlib.Path` of files that changed and match the
configured patterns. Event bursts (editors often fire many writes per save)
are coalesced per file: the callback fires once, ``debounce_seconds`` after
the last event seen for that file.

Path rules mirror the scan pipeline (:mod:`pillar.scanner.pipeline`): the same
``SKIP_DIRS`` are pruned, the default pattern set is the pipeline's
``WEB_EXTENSIONS`` plus its ``CONFIG_FILENAMES`` (``.htaccess``, ``.user.ini``),
and symbolic links are never followed -- the observer is scheduled with
``follow_symlink=False`` and an event for a symlink is dropped before it can
reach the scanner, because on shared hosting a link can point into another
account's home directory.
"""

from __future__ import annotations

import os
import stat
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
from pillar.scanner.pipeline import CONFIG_FILENAMES, SKIP_DIRS, WEB_EXTENSIONS

log = get_logger(__name__)

EventCallback = Callable[[Path], None]

#: Default watched patterns: the pipeline's web extensions plus the files that
#: are matched by name rather than by suffix (``.htaccess``, ``.user.ini``).
DEFAULT_PATTERNS: list[str] = sorted(WEB_EXTENSIONS | CONFIG_FILENAMES)

_EVENT_FILTER: list[type[FileSystemEvent]] = [
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
]

#: Windows flags symlinks and junctions alike as reparse points; a junction is
#: not a symlink to Python but escapes the watch root just as well.
REPARSE_POINT_ATTRIBUTE: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)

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
    - Symbolic links are never followed and events for them are dropped, so a
      link into another account cannot cause that account's files to be scanned
      through this watcher.
    - Only files matching ``patterns`` (default: ``DEFAULT_PATTERNS``, the
      pipeline web extensions plus ``.htaccess``/``.user.ini``) are emitted.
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
            # follow_symlink=False keeps the observer's own recursive
            # enumeration from walking into a linked directory (watchdog
            # defaults to False, but the scanner depends on it, so pin it).
            observer.schedule(
                self._handler,
                str(root),
                recursive=True,
                event_filter=_EVENT_FILTER,
                follow_symlink=False,
            )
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
        if self._is_link(path):
            # A symlinked file is never reported: the scanner would refuse it
            # anyway, and reporting it would let a link into another account
            # pull that account's paths into the finding stream.
            log.debug("watcher: ignoring symlink %s", path)
            return
        with self._lock:
            self._pending[path] = time.monotonic()

    @staticmethod
    def _is_link(path: Path) -> bool:
        """True when *path* is a symlink (or a Windows junction)."""
        try:
            if path.is_symlink():
                return True
            return bool(
                getattr(path.stat(follow_symlinks=False), "st_file_attributes", 0)
                & REPARSE_POINT_ATTRIBUTE
            )
        except OSError:
            # Cannot tell: treat as a link so nothing outside the root is
            # scanned through it.
            return True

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
