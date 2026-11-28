"""Tests for the real-time file watcher (watchdog observer, debounce, filters)."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from pillar.scanner.watcher import Watcher

DEBOUNCE = 0.3
WAIT = 3.0  # generous upper bound for watchdog event delivery on CI


def _wait_until(predicate: Callable[[], bool], timeout: float = WAIT) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class _Collector:
    """Thread-safe event collector standing in for the scan callback."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.paths: list[Path] = []

    def __call__(self, path: Path) -> None:
        with self.lock:
            self.paths.append(path)

    def received(self, path: Path) -> bool:
        with self.lock:
            return path in self.paths

    def count(self, path: Path) -> int:
        with self.lock:
            return self.paths.count(path)

    def snapshot(self) -> list[Path]:
        with self.lock:
            return list(self.paths)


@pytest.fixture()
def collector() -> _Collector:
    return _Collector()


class TestWatcher:
    def test_modified_file_fires_callback_with_correct_path(self, tmp_path: Path, collector: _Collector) -> None:
        target = tmp_path / "index.php"
        target.write_text("v1")
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)  # let the observer arm before writing
            target.write_text("v2")
            assert _wait_until(lambda: collector.received(target))

    def test_created_file_fires_callback(self, tmp_path: Path, collector: _Collector) -> None:
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            created = tmp_path / "new.php"
            created.write_text("<?php echo 1;")
            assert _wait_until(lambda: collector.received(created))

    def test_debounce_coalesces_burst_into_single_callback(
        self, tmp_path: Path, collector: _Collector
    ) -> None:
        target = tmp_path / "burst.php"
        target.write_text("seed")
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.2)
            for i in range(10):
                target.write_text(f"v{i}")
                time.sleep(0.02)
            assert _wait_until(lambda: collector.received(target))
            time.sleep(DEBOUNCE + 0.3)  # allow any stragglers to surface
            assert collector.count(target) == 1

    def test_non_matching_extension_ignored(self, tmp_path: Path, collector: _Collector) -> None:
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            (tmp_path / "notes.txt").write_text("hello")
            (tmp_path / "img.png").write_bytes(b"\x89PNG")
            time.sleep(DEBOUNCE + 0.5)
            assert collector.snapshot() == []

    def test_htaccess_matched_by_name(self, tmp_path: Path, collector: _Collector) -> None:
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            ht = tmp_path / ".htaccess"
            ht.write_text("RewriteEngine On")
            assert _wait_until(lambda: collector.received(ht))

    def test_dependency_dirs_are_not_pruned(self, tmp_path: Path, collector: _Collector) -> None:
        """A PHP file under node_modules/ or vendor/ is live and must be seen.

        Attackers hide webshells in dependency folders because scanners used to
        skip them. The watcher shares SKIP_DIRS with the walker, so this covers
        the realtime path too.
        """
        for dep in ("node_modules", "vendor"):
            d = tmp_path / dep
            d.mkdir()
            with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
                time.sleep(0.1)
                target = d / "evil.php"
                target.write_text("<?php echo 1;")
                assert _wait_until(lambda t=target: collector.received(t)), (
                    f"{dep}/ was pruned; a webshell there would be invisible"
                )

    def test_vcs_and_cache_dirs_are_pruned(self, tmp_path: Path, collector: _Collector) -> None:
        """Directories no web request can execute are still pruned."""
        skip = tmp_path / ".git"
        skip.mkdir()
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            (skip / "evil.php").write_text("<?php echo 1;")
            time.sleep(DEBOUNCE + 0.5)
            assert collector.snapshot() == []

    def test_oversize_file_skipped(self, tmp_path: Path, collector: _Collector) -> None:
        with Watcher(
            [tmp_path], collector.__call__, debounce_seconds=DEBOUNCE, max_size_mb=0.001
        ) as w:
            time.sleep(0.1)
            big = tmp_path / "big.php"
            big.write_bytes(b"A" * (int(w._max_bytes) + 1))
            time.sleep(DEBOUNCE + 0.5)
            assert collector.snapshot() == []

    def test_deleted_file_not_emitted(self, tmp_path: Path, collector: _Collector) -> None:
        target = tmp_path / "gone.php"
        target.write_text("x")
        with Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            target.unlink()
            time.sleep(DEBOUNCE + 0.5)
            assert collector.snapshot() == []

    def test_stop_is_clean_and_idempotent(self, tmp_path: Path, collector: _Collector) -> None:
        w = Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE)
        w.start()
        assert w.running
        w.stop()
        assert not w.running
        w.stop()  # idempotent
        assert not w.running

    def test_start_twice_raises(self, tmp_path: Path, collector: _Collector) -> None:
        w = Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE)
        w.start()
        try:
            with pytest.raises(RuntimeError):
                w.start()
        finally:
            w.stop()

    def test_empty_paths_rejected(self, collector: _Collector) -> None:
        with pytest.raises(ValueError):
            Watcher([], collector.__call__)

    def test_callback_exception_does_not_kill_watcher(
        self, tmp_path: Path, collector: _Collector
    ) -> None:
        calls = {"n": 0}

        def flaky(path: Path) -> None:
            calls["n"] += 1
            raise RuntimeError("boom")

        with Watcher([tmp_path], flaky, debounce_seconds=DEBOUNCE):
            time.sleep(0.1)
            f = tmp_path / "x.php"
            f.write_text("1")
            assert _wait_until(lambda: calls["n"] >= 1)
            f.write_text("2")
            assert _wait_until(lambda: calls["n"] >= 2)

    def test_context_manager_stops_cleanly(self, tmp_path: Path, collector: _Collector) -> None:
        w = Watcher([tmp_path], collector.__call__, debounce_seconds=DEBOUNCE)
        with w:
            assert w.running
        assert not w.running
