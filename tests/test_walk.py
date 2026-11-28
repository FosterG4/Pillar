"""Tests for the symlink-safe iterative walker (P1-2).

Two layers of coverage, deliberately:

* **Real filesystem** tests create actual symlinks and prove the walker skips
  them (a self-referential loop terminates and yields each real file once, a
  link out of the root is never followed, a link to a file inside the root is
  dropped under the documented default policy).  Creating symlinks needs
  privileges on Windows, so those tests skip there.
* **Injected entry iterators** exercise the *loop-termination and cycle logic*
  itself with a fake ``os.DirEntry`` sequence, so the logic that stops an
  infinite walk against a hostile filesystem is tested on Windows too -- the
  platform where the real-symlink tests cannot run.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from pillar.scanner.pipeline import _walk

IS_WINDOWS = os.name == "nt"

# ``stat.FILE_ATTRIBUTE_REPARSE_POINT`` is a plain constant that exists on every
# platform, but ``os.stat_result`` only accepts an ``st_file_attributes`` field
# when the interpreter was built for Windows. Gating on the constant alone made
# these tests pass on Windows and fail on Linux with Python 3.13+:
#   TypeError: os.stat_result() got duplicate or unexpected field name(s)
# The capability the fake entry needs is the struct field, so test for that.
HAS_REPARSE_POINT_ATTRIBUTE = hasattr(os.stat_result, "st_file_attributes")


@dataclass
class _FakeEntry:
    """Minimal ``os.DirEntry`` stand-in for the injected-iterator tests."""

    name: str
    mode: int
    identity: tuple[int, int] | None = None
    reparse: bool = False

    def is_symlink(self) -> bool:
        return stat.S_ISLNK(self.mode)

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        if follow_symlinks and self.is_symlink():
            return False
        return stat.S_ISDIR(self.mode)

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        # st_dev/st_ino drive cycle detection; st_file_attributes drives the
        # Windows junction check.  Everything else is unused by the walker.
        device, inode = self.identity or (7, abs(hash(self.name)) % 10_000)
        base = (
            self.mode,
            inode,
            device,
            1,
            0,
            0,
            0,
            0.0,
            0.0,
            0.0,
        )
        if not HAS_REPARSE_POINT_ATTRIBUTE:
            return os.stat_result(base)
        # ``os.stat_result`` takes platform-specific extras via a dict.
        return os.stat_result(base, {"st_file_attributes": 0x400 if self.reparse else 0})


class _FakeTree:
    """An addressable fake filesystem: path -> entries, for injected iteration.

    ``loops`` maps a directory path to the *same* directory identity as another
    path, which is exactly what a bind mount (or a hardlinked directory) looks
    like to the walker: two paths, one ``(st_dev, st_ino)``.
    """

    def __init__(self) -> None:
        self._entries: dict[str, list[_FakeEntry]] = {}
        self._dir_identity: dict[str, tuple[int, int]] = {}
        self.listed: list[str] = []

    def add_dir(self, path: str, identity: tuple[int, int] | None = None) -> None:
        key = os.path.normpath(path)
        self._entries.setdefault(key, [])
        self._dir_identity[key] = identity or (7, len(self._dir_identity) + 1)

    def add_file(self, directory: str, name: str, identity: tuple[int, int] | None = None) -> None:
        key = os.path.normpath(directory)
        self._entries.setdefault(key, [])
        self._entries[key].append(
            _FakeEntry(name=name, mode=stat.S_IFREG | 0o644, identity=identity)
        )

    def add_dir_child(self, directory: str, name: str, identity: tuple[int, int]) -> None:
        key = os.path.normpath(directory)
        self._entries.setdefault(key, [])
        self._entries[key].append(
            _FakeEntry(name=name, mode=stat.S_IFDIR | 0o755, identity=identity)
        )

    def add_symlink(self, directory: str, name: str, target_is_dir: bool = True) -> None:
        key = os.path.normpath(directory)
        self._entries.setdefault(key, [])
        mode = (stat.S_IFDIR if target_is_dir else stat.S_IFREG) | 0o777
        self._entries[key].append(_FakeEntry(name=name, mode=mode))
        # ``os.path.islink`` semantics: the entry itself is a link.
        self._entries[key][-1].mode = stat.S_IFLNK | 0o777
        del mode

    def add_junction(self, directory: str, name: str) -> None:
        key = os.path.normpath(directory)
        self._entries.setdefault(key, [])
        self._entries[key].append(
            _FakeEntry(name=name, mode=stat.S_IFDIR | 0o755, reparse=True)
        )

    def entries(self, path: str) -> Iterable[_FakeEntry]:
        key = os.path.normpath(path)
        self.listed.append(key)
        return self._entries.get(key, [])

    def names(self) -> Iterator[str]:
        return iter(self._entries)


def _walk_fake(tree: _FakeTree, root: Path, **kwargs: object) -> list[Path]:
    """Walk a fake tree rooted at a *real* directory (the walker stats the root)."""
    root.mkdir(parents=True, exist_ok=True)
    return list(_walk(root, entry_iterator=tree.entries, **kwargs))  # type: ignore[arg-type]


# --- real filesystem: symlinks -------------------------------------------


def _make_symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    link.symlink_to(target, target_is_directory=directory)


skip_on_windows = pytest.mark.skipif(
    IS_WINDOWS, reason="creating symlinks needs privileges on Windows"
)


class TestWalkRealSymlinks:
    @skip_on_windows
    def test_self_referential_loop_terminates_and_yields_each_file_once(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path / "site"
        (root / "sub").mkdir(parents=True)
        (root / "index.php").write_text("<?php echo 1; ?>")
        (root / "sub" / "page.php").write_text("<?php echo 2; ?>")
        # A loop back to the root and one to the parent directory.
        _make_symlink(root / "sub" / "loop", root, directory=True)
        _make_symlink(root / "up", tmp_path, directory=True)

        yielded = list(_walk(root))

        assert sorted(p.name for p in yielded) == ["index.php", "page.php"]
        assert len(yielded) == len(set(yielded))

    @skip_on_windows
    def test_symlink_outside_root_is_never_followed(self, tmp_path: Path) -> None:
        root = tmp_path / "site"
        root.mkdir()
        (root / "index.php").write_text("<?php echo 1; ?>")
        outside = tmp_path / "other_account"
        outside.mkdir()
        (outside / "secret.php").write_text("<?php /* another account */ ?>")
        _make_symlink(root / "other", outside, directory=True)

        yielded = [p.name for p in _walk(root)]

        assert yielded == ["index.php"]

    @skip_on_windows
    def test_symlink_to_file_inside_root_is_skipped_by_default(self, tmp_path: Path) -> None:
        root = tmp_path / "site"
        root.mkdir()
        real = root / "index.php"
        real.write_text("<?php echo 1; ?>")
        _make_symlink(root / "alias.php", real)

        assert [p.name for p in _walk(root)] == ["index.php"]

    @skip_on_windows
    def test_follow_symlinks_opt_in_reads_inside_links_only(self, tmp_path: Path) -> None:
        """The documented opt-in: in-root links yes, escaping links still no.

        The walker dedupes by file identity, so a link to a file it already
        yielded is not reported a second time (two paths, one inode: scanning
        both would double-scan the same bytes). What the opt-in must guarantee
        is that the *target* is reachable through the link and that an escaping
        link is never followed, so assert on content coverage rather than on
        the alias name.
        """
        root = tmp_path / "site"
        root.mkdir()
        inside = root / "inside.php"
        inside.write_text("<?php echo 1; ?>")
        _make_symlink(root / "alias.php", inside)
        outside = tmp_path / "outside.php"
        outside.write_text("<?php /* not ours */ ?>")
        _make_symlink(root / "escape.php", outside)

        walked = list(_walk(root, follow_symlinks=True))
        names = sorted(p.name for p in walked)

        # The escaping link is never followed, whatever the mode.
        assert "escape.php" not in names
        assert all(p.resolve() != outside.resolve() for p in walked)
        # The in-root target is covered exactly once (identity dedupe), whether
        # it is reached by its real name or through the link.
        in_root_hits = [p for p in walked if p.resolve() == inside.resolve()]
        assert len(in_root_hits) == 1, f"in-root file covered {len(in_root_hits)}x: {names}"

    @skip_on_windows
    def test_follow_symlinks_still_refuses_to_escape_the_root(self, tmp_path: Path) -> None:
        """An in-root link is followed; one pointing outside the root never is.

        This is the documented policy: on shared hosting a link to another
        account's tree is a cross-account read, so it is dropped even with
        ``follow_symlinks=True``. Only links that resolve back inside the scan
        root are accepted.
        """
        root = tmp_path / "site"
        root.mkdir()
        # A sibling directory *inside* the scan root, reached only via a link.
        real_dir = root / "plugins" / "vendor"
        real_dir.mkdir(parents=True)
        (real_dir / "lib.php").write_text("<?php echo 'vendor'; ?>")
        _make_symlink(root / "linked-plugins", real_dir, directory=True)

        # An escaping link to a directory outside the root.
        outside_dir = tmp_path / "otheraccount"
        outside_dir.mkdir()
        (outside_dir / "secret.php").write_text("<?php /* another account */ ?>")
        _make_symlink(root / "escape", outside_dir, directory=True)

        names = [p.name for p in _walk(root, follow_symlinks=True)]

        assert "lib.php" in names, names          # reachable through the tree
        assert "secret.php" not in names, names   # never crossed the boundary


    @skip_on_windows
    def test_scan_tree_does_not_scan_through_a_symlink_loop(self, tmp_path: Path) -> None:
        """End to end: the exploit the review reproduced now yields one result."""
        from pillar.intel.cache import IntelCache
        from pillar.scanner.pipeline import Scanner

        root = tmp_path / "site"
        root.mkdir()
        (root / "index.php").write_text("<?php echo 1; ?>")
        _make_symlink(root / "loop", root, directory=True)

        scanner = Scanner(IntelCache(tmp_path / "intel.db"))
        results = scanner.scan_tree(root)

        assert len(results) == 1
        assert Path(results[0].path).name == "index.php"

    def test_scan_tree_prunes_only_unexecutable_skip_dirs(self, tmp_path: Path) -> None:
        """VCS metadata and caches are pruned; dependency folders are scanned.

        ``vendor``/``node_modules`` are reachable by the web server, so a PHP
        file there is live malware and must be scanned. This test previously
        asserted that ``vendor`` was pruned, which is the hiding place the
        review flagged.
        """
        from pillar.intel.cache import IntelCache
        from pillar.scanner.pipeline import Scanner

        root = tmp_path / "site"
        (root / "vendor").mkdir(parents=True)
        (root / ".git").mkdir()
        (root / "index.php").write_text("<?php echo 1; ?>")
        (root / "vendor" / "library.php").write_text("<?php echo 2; ?>")
        (root / ".git" / "hooks.php").write_text("<?php echo 3; ?>")

        scanner = Scanner(IntelCache(tmp_path / "intel.db"))
        names = {Path(r.path).name for r in scanner.scan_tree(root)}

        assert "index.php" in names
        assert "library.php" in names, "vendor/ must be scanned"
        assert "hooks.php" not in names, ".git/ must stay pruned"


class TestScanTreeExtensions:
    """P1-1 extension coverage: PHP bypass extensions must be walked."""

    def test_scan_tree_covers_php_bypass_extensions(self, tmp_path: Path) -> None:
        """.php5/.phar/.ico and .user.ini are walked and scanned, not skipped."""
        from pillar.intel.cache import IntelCache
        from pillar.scanner.pipeline import Scanner

        root = tmp_path / "site"
        root.mkdir()
        for name in ("a.php5", "b.phar", "c.ico", "d.user.ini", "e.shtml"):
            (root / name).write_text("<?php echo 1; ?>")

        scanner = Scanner(IntelCache(tmp_path / "intel.db"))
        names = sorted(Path(r.path).name for r in scanner.scan_tree(root))

        assert names == ["a.php5", "b.phar", "c.ico", "d.user.ini", "e.shtml"]


# --- injected iterator: cycle logic, platform independent ------------------


class TestWalkCycleLogic:
    """The loop-termination logic, tested without needing real symlinks."""

    def test_fake_symlink_loop_terminates(self, tmp_path: Path) -> None:
        tree = _FakeTree()
        root = str(tmp_path / "site")
        tree.add_dir(root)
        tree.add_file(root, "index.php")
        tree.add_dir_child(root, "sub", identity=(7, 2))
        tree.add_dir(os.path.join(root, "sub"), identity=(7, 2))
        # ``sub/loop`` is a symlink back to the root: the old walker followed it
        # and produced 42 entries from a one-file tree.
        tree.add_symlink(os.path.join(root, "sub"), "loop")
        tree.add_symlink(root, "up")
        tree.add_file(os.path.join(root, "sub"), "page.php")

        yielded = _walk_fake(tree, Path(root))

        assert sorted(p.name for p in yielded) == ["index.php", "page.php"]
        # Each directory listed exactly once: no repeated visits through links.
        assert tree.listed.count(os.path.normpath(root)) == 1

    def test_same_identity_reached_twice_is_visited_once(self, tmp_path: Path) -> None:
        """Two names, one (st_dev, st_ino): a bind mount / hardlinked dir."""
        tree = _FakeTree()
        root = str(tmp_path / "site")
        tree.add_dir(root)
        tree.add_file(root, "index.php")
        tree.add_dir_child(root, "mnt", identity=(7, 99))
        tree.add_dir(os.path.join(root, "mnt"), identity=(7, 99))
        tree.add_file(os.path.join(root, "mnt"), "once.php")
        # A second directory whose identity is the same as ``mnt``.
        tree.add_dir_child(root, "mnt2", identity=(7, 99))
        tree.add_dir(os.path.join(root, "mnt2"), identity=(7, 99))
        tree.add_file(os.path.join(root, "mnt2"), "twice.php")

        yielded = _walk_fake(tree, Path(root))

        assert sorted(p.name for p in yielded) == ["index.php", "once.php"]
        assert tree.listed.count(os.path.normpath(root)) == 1

    def test_junction_is_not_descended_into(self, tmp_path: Path) -> None:
        """Windows junctions are reparse points, not symlinks: both are links."""
        tree = _FakeTree()
        root = str(tmp_path / "site")
        tree.add_dir(root)
        tree.add_file(root, "index.php")
        tree.add_junction(root, "junction")

        yielded = _walk_fake(tree, Path(root))

        assert [p.name for p in yielded] == ["index.php"]

    def test_deep_tree_does_not_recurse(self, tmp_path: Path) -> None:
        """A 3000-deep tree must not hit the recursion limit (iterative walk)."""
        tree = _FakeTree()
        root = str(tmp_path / "site")
        tree.add_dir(root)
        current = root
        for depth in range(3000):
            child = os.path.join(current, f"d{depth}")
            tree.add_dir_child(current, f"d{depth}", identity=(7, depth + 2))
            tree.add_dir(child, identity=(7, depth + 2))
            current = child
        tree.add_file(current, "deep.php")

        yielded = _walk_fake(tree, Path(root))

        assert [p.name for p in yielded] == ["deep.php"]

    def test_missing_root_yields_nothing(self, tmp_path: Path) -> None:
        assert list(_walk(tmp_path / "does-not-exist")) == []

    def test_unreadable_directory_is_skipped(self, tmp_path: Path) -> None:
        root = tmp_path / "site"
        root.mkdir()
        (root / "index.php").write_text("<?php echo 1; ?>")
        blocked = root / "blocked"
        blocked.mkdir()

        def entries(path: str) -> Iterable[_FakeEntry]:
            if os.path.normpath(path) == os.path.normpath(str(blocked)):
                raise PermissionError("denied")
            return [_FakeEntry(name="index.php", mode=stat.S_IFREG | 0o644)]

        yielded = list(_walk(root, entry_iterator=entries))

        assert [p.name for p in yielded] == ["index.php"]

    def test_symlink_target_is_never_read(self, tmp_path: Path) -> None:
        """The injected link is not yielded even when follow_symlinks is on."""
        tree = _FakeTree()
        root = str(tmp_path / "site")
        tree.add_dir(root)
        tree.add_symlink(root, "escape.php", target_is_dir=False)

        assert _walk_fake(tree, Path(root), follow_symlinks=True) == []


class TestNoFollowDirectoryOpen:
    """The ``O_NOFOLLOW`` / ``O_DIRECTORY`` TOCTOU guard.

    Windows has neither flag, so this path would otherwise be dead code in CI on
    the very platform the suite runs on.  A shimmed ``os`` exercises it anyway:
    the assertion that matters is that a directory swapped for a symlink between
    listing and descending is *refused* (``ELOOP``), not followed.
    """

    def _install_shim(self, monkeypatch: pytest.MonkeyPatch, open_error: OSError | None):
        """Point ``_list_dir`` at a fake ``os`` that records its flags."""
        import errno
        import types

        from pillar.scanner import pipeline as pipeline_module

        opened: list[tuple[str, int]] = []

        def fake_open(path: str, flags: int) -> int:
            opened.append((path, flags))
            if open_error is not None:
                raise open_error
            return 99  # any int works: the shim owns every descriptor call

        def fake_listdir(fd: int) -> list[str]:
            return ["index.php", "sub"]

        def fake_stat(name: str, *, dir_fd: int | None = None, follow_symlinks: bool = True):
            del dir_fd, follow_symlinks
            mode = stat.S_IFDIR | 0o755 if name == "sub" else stat.S_IFREG | 0o644
            return os.stat_result((mode, abs(hash(name)) % 5000 + 1, 42, 1, 0, 0, 0, 0.0, 0.0, 0.0))

        shim = types.SimpleNamespace(
            O_RDONLY=0,
            open=fake_open,
            listdir=fake_listdir,
            stat=fake_stat,
            close=lambda fd: None,
            fsdecode=lambda value: value,
            errno=errno,
        )
        monkeypatch.setattr(pipeline_module, "os", shim)
        monkeypatch.setattr(pipeline_module, "_NOFOLLOW_SUPPORTED", True)
        monkeypatch.setattr(pipeline_module, "_O_NOFOLLOW", 0x20000)
        monkeypatch.setattr(pipeline_module, "_O_DIRECTORY", 0x10000)
        return opened

    def test_o_nofollow_is_set_for_child_directories(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pillar.scanner.pipeline import _list_dir

        opened = self._install_shim(monkeypatch, open_error=None)
        _list_dir(str(tmp_path), root=False)

        _path, flags = opened[0]
        assert flags & 0x20000, "O_NOFOLLOW must be set when descending into a directory"
        assert flags & 0x10000, "O_DIRECTORY must be set"

    def test_root_open_is_allowed_through_a_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The operator-chosen root may itself be a link, so it omits O_NOFOLLOW."""
        from pillar.scanner.pipeline import _list_dir

        opened = self._install_shim(monkeypatch, open_error=None)
        _list_dir(str(tmp_path), root=True)

        _path, flags = opened[0]
        assert not flags & 0x20000, "the scan root itself may be reached through a link"
        assert flags & 0x10000

    def test_swapped_directory_is_refused_not_followed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A directory replaced by a symlink after listing yields nothing."""
        import errno

        from pillar.scanner.pipeline import _list_dir

        self._install_shim(
            monkeypatch, open_error=OSError(errno.ELOOP, "Too many levels of symbolic links")
        )

        assert _list_dir(str(tmp_path / "swapped"), root=False) == []

    def test_entry_stats_are_lstat_so_a_link_cannot_disguise_itself(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Entries are classified from the descriptor, never by following."""
        from pillar.scanner.pipeline import _list_dir

        opened = self._install_shim(monkeypatch, open_error=None)
        entries = _list_dir(str(tmp_path), root=False)

        assert len(opened) == 1
        by_name = {entry.name: entry for entry in entries}
        assert by_name["sub"].is_dir()
        assert by_name["index.php"].is_dir() is False
        assert by_name["sub"].is_symlink() is False
