"""Quarantine vault: safe storage of detected files with metadata and rollback.

The vault moves a file out of the customer's web root (the last resort of the
remediation policy) and keeps everything ``restore()`` needs to put it back:

* the original bytes,
* permission bits, uid/gid, mtime and, where the platform exposes them, the
  SELinux context (POSIX xattr ``security.selinux``).

Ownership metadata is stored twice: in the findings DB (the primary record)
and in a ``<payload>.meta.json`` sidecar next to the quarantined bytes.  The
sidecar matters because a restored record is read back in a *different*
process (``pillar quarantine restore`` or the REST API) and the DB schema is
the shared, lowest-common-denominator store; the sidecar carries the extra
metadata and also lets ``restore()`` detect a tampered DB row: if the sidecar
and the DB disagree about ``original_path``, the restore is refused.

Platform notes: uid/gid and xattrs do not exist on Windows.  Every attempt to
read or reapply them is best-effort and silently skipped there, so restores
never fail for a reason the platform cannot express.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import tempfile
import time
import uuid
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from pillar.logging_setup import get_logger

log = get_logger(__name__)

#: SELinux context xattr; absent on non-SELinux systems and on Windows.
_SELINUX_XATTR = "security.selinux"

#: Suffix of the per-payload metadata sidecar inside the vault.
_META_SUFFIX = ".meta.json"

#: Parents ``restore()`` may write into when the caller passes no
#: ``allowed_roots``: the cPanel/Apache/nginx web-root parents plus the OS temp
#: directory (on-demand scans and tests operate there).  A deployment that
#: knows its web roots should pass an explicit list -- an allow-list is the
#: only thing that stops a tampered record from writing *anywhere*.
DEFAULT_ALLOWED_ROOTS: tuple[str, ...] = (
    "/home",
    "/var/www",
    "/srv/www",
    "/usr/local/apache/htdocs",
)


class QuarantineError(ValueError):
    """A restore was refused: tampered record, bad path, or unsafe target."""


@dataclass
class QuarantineRecord:
    """Metadata for one quarantined file.

    ``original_*`` fields capture what ``restore()`` must put back.  They are
    ``None`` when the platform does not expose the value (e.g. uid/gid on
    Windows, the SELinux context without SELinux or without privileges).
    """

    id: str
    original_path: str
    quarantine_path: str
    sha256: str
    verdict: str
    reasons: list[str]
    owner: str | None
    quarantined_at: int
    restored_at: int | None = None
    #: Permission bits the file had before quarantine, so restore() can put
    #: them back (the vault sets 000).
    original_mode: int = 0o644
    #: Owning uid/gid, restored with ``os.chown`` on POSIX only.
    original_uid: int | None = None
    original_gid: int | None = None
    #: Modification time in nanoseconds, restored with ``os.utime``.
    original_mtime_ns: int | None = None
    #: SELinux context (``security.selinux`` xattr) when the platform has one.
    selinux_context: str | None = None
    #: Mutable by ``restore()`` to record that the metadata came from a sidecar
    #: rather than the DB row (diagnostics only).
    metadata_source: str = "database"


def _read_selinux_context(path: Path) -> str | None:
    """Return the SELinux context of *path*, or ``None`` when unavailable."""
    getxattr = getattr(os, "getxattr", None)
    if getxattr is None:
        return None
    try:
        raw = getxattr(path, _SELINUX_XATTR)
    except OSError:
        return None
    if isinstance(raw, bytes):
        text = raw.rstrip(b"\x00").decode("utf-8", errors="replace")
        return text or None
    if isinstance(raw, str):
        return raw or None
    return None


def _capture_metadata(
    path: Path,
) -> tuple[int, int | None, int | None, int | None, str | None]:
    """Best-effort snapshot of what ``restore()`` should put back."""
    try:
        info = path.stat()
    except OSError as exc:
        log.debug("quarantine: cannot stat %s: %s", path, exc)
        return 0o644, None, None, None, None
    uid = getattr(info, "st_uid", None)
    gid = getattr(info, "st_gid", None)
    mtime_ns = getattr(info, "st_mtime_ns", None)
    return (
        stat.S_IMODE(info.st_mode),
        int(uid) if uid is not None else None,
        int(gid) if gid is not None else None,
        int(mtime_ns) if mtime_ns is not None else None,
        _read_selinux_context(path),
    )


def _meta_path(quarantine_path: Path) -> Path:
    """Path of the metadata sidecar for a quarantined payload."""
    return quarantine_path.with_suffix(_META_SUFFIX)


class QuarantineVault:
    """Filesystem vault for quarantined files, with a SQLite-backed index.

    Args:
        vault_dir: Directory holding the quarantined payloads.
        records_db: Findings DB exposing ``save/load/list_quarantine_record``.
        allowed_roots: Parents a restore may write into.  ``None`` uses
            :data:`DEFAULT_ALLOWED_ROOTS` plus the OS temp directory; pass an
            explicit list in production so a tampered record cannot restore a
            file outside the customer web roots.
    """

    def __init__(
        self,
        vault_dir: Path,
        records_db: Any,
        allowed_roots: Iterable[str | Path] | None = None,
    ) -> None:
        self.vault_dir = vault_dir
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self._db = records_db
        if allowed_roots is None:
            self._allowed_roots: list[Path] = [Path(p) for p in DEFAULT_ALLOWED_ROOTS]
            with contextlib.suppress(OSError):
                self._allowed_roots.append(Path(tempfile.gettempdir()))
        else:
            self._allowed_roots = [Path(root) for root in allowed_roots]

    # --- capture ---

    def quarantine(
        self,
        path: Path,
        sha256: str,
        verdict: str,
        reasons: list[str],
        owner: str | None = None,
    ) -> QuarantineRecord:
        """Move a detected file into the vault (chmod 000) and record metadata."""
        record_id = uuid.uuid4().hex[:16]
        dest_dir = self.vault_dir / record_id[:2]
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / record_id
        # Snapshot ownership before moving: shutil.move preserves it on a
        # rename, but a cross-device move and the chmod below must not lose it.
        mode, uid, gid, mtime_ns, selinux = _capture_metadata(path)
        shutil.move(str(path), dest)
        if os.name != "nt":
            # 000 so the payload cannot be executed in place.  POSIX-only: on
            # Windows the mode bits carry no exec semantics and chmod 000 just
            # marks the file read-only, which makes a later restore/cleanup
            # fail with EACCES.
            try:
                os.chmod(dest, 0o000)
            except OSError:
                pass
        payload = str(dest)
        record = QuarantineRecord(
            id=record_id,
            original_path=str(path),
            quarantine_path=payload,
            sha256=sha256,
            verdict=verdict,
            reasons=reasons,
            owner=owner,
            quarantined_at=int(time.time()),
            original_mode=mode,
            original_uid=uid,
            original_gid=gid,
            original_mtime_ns=mtime_ns,
            selinux_context=selinux,
            metadata_source="sidecar",
        )
        _meta_path(dest).write_text(json.dumps(asdict(record), indent=2), encoding="utf-8")
        self._save_record(record)
        log.info("quarantined %s -> %s (%s)", path, dest, verdict)
        return record

    # --- restore ---

    def restore(self, record_id: str) -> Path:
        """Restore a quarantined file to its original location.

        Raises:
            KeyError: No such record.
            ValueError: The record was already restored.
            QuarantineError: The record is unusable or unsafe -- its
                ``original_path`` is relative, escapes through symlinks, or
                falls outside the allowed roots (tampered DB/API input).
            FileNotFoundError: The quarantined payload is missing.
        """
        record = self._load_record(record_id)
        if record is None:
            raise KeyError(f"unknown quarantine record: {record_id}")
        if record.restored_at is not None:
            raise ValueError(f"record {record_id} already restored")
        dest = self._validated_target(record)
        src = self._validated_payload(record)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dest))
        self._apply_metadata(dest, record)
        record.restored_at = int(time.time())
        self._save_record(record)
        with contextlib.suppress(OSError):
            _meta_path(Path(record.quarantine_path)).unlink(missing_ok=True)
        log.info("restored %s -> %s", record.quarantine_path, dest)
        return dest

    def list_records(self, include_restored: bool = False) -> list[QuarantineRecord]:
        """Records from the DB, with ownership metadata merged from the sidecar.

        The DB keeps the shared columns only (its schema is consumed by the API
        and pre-dates the extra metadata), so the sidecar is authoritative for
        uid/gid/mtime/SELinux context.  Merging here keeps every public read
        path consistent with what ``restore()`` will actually reapply.
        """
        records = self._db.list_quarantine_records(include_restored)
        for record in records:
            self._merge_sidecar(record)
        return records

    # --- restore validation ---

    def _allowed_roots_resolved(self) -> list[Path]:
        roots: list[Path] = []
        for root in self._allowed_roots:
            try:
                resolved = root.resolve()
            except OSError:
                resolved = root.absolute()
            if resolved not in roots:
                roots.append(resolved)
        return roots

    def _validated_target(self, record: QuarantineRecord) -> Path:
        """Return the restore destination or raise :class:`QuarantineError`."""
        raw = (record.original_path or "").strip()
        if not raw:
            raise QuarantineError(f"refusing to restore {record.id}: record has no original path")
        if not os.path.isabs(raw):
            raise QuarantineError(
                f"refusing to restore {record.id}: original path is not absolute ({raw!r})"
            )
        dest = Path(raw)
        if ".." in dest.parts:
            raise QuarantineError(
                f"refusing to restore {record.id}: original path escapes with '..' ({raw!r})"
            )
        self._reject_sidecar_mismatch(record)

        roots = self._allowed_roots_resolved()
        if not roots:
            raise QuarantineError(
                f"refusing to restore {record.id}: no allowed roots configured for restore"
            )
        # The unresolved path must live under an allowed root...
        matching = [root for root in roots if dest.is_relative_to(root)]
        if not matching:
            # ...or resolve to a place under one (roots themselves may be
            # symlinked on some systems; that is the operator's choice).
            try:
                resolved_parent = dest.parent.resolve(strict=False)
            except OSError:
                resolved_parent = dest.parent
            resolved_dest = resolved_parent / dest.name
            matching = [root for root in roots if resolved_dest.is_relative_to(root)]
            if not matching:
                raise QuarantineError(
                    f"refusing to restore {record.id}: {raw} is outside the allowed roots "
                    f"({', '.join(str(root) for root in roots)})"
                )
        root = max(matching, key=lambda candidate: len(candidate.parts))
        self._reject_symlink_parents(dest, root)
        try:
            resolved = dest.parent.resolve(strict=False) / dest.name
        except OSError as exc:
            raise QuarantineError(
                f"refusing to restore {record.id}: cannot resolve {raw}: {exc}"
            ) from exc
        if not resolved.is_relative_to(root):
            raise QuarantineError(
                f"refusing to restore {record.id}: {raw} resolves outside {root}"
            )
        return dest

    @staticmethod
    def _reject_sidecar_mismatch(record: QuarantineRecord) -> None:
        """Refuse when the DB row and the sidecar disagree about the path."""
        meta = QuarantineVault._read_sidecar(Path(record.quarantine_path))
        sidecar_path = meta.get("original_path")
        if isinstance(sidecar_path, str) and sidecar_path != record.original_path:
            raise QuarantineError(
                f"refusing to restore {record.id}: record original_path "
                f"({record.original_path!r}) does not match its metadata sidecar "
                f"({sidecar_path!r}); the record looks tampered with"
            )

    @staticmethod
    def _reject_symlink_parents(dest: Path, root: Path) -> None:
        """Refuse when *dest* or any of its parents below *root* is a symlink.

        Without this a record could point at ``<allowed root>/linkdir/payload``
        where ``linkdir`` is a symlink out of the web root, and the restore
        would write through it.
        """
        if dest.is_symlink():
            raise QuarantineError(
                f"refusing to restore to {dest}: the destination is a symlink"
            )
        current = dest.parent
        while current != current.parent and current.is_relative_to(root):
            if current.is_symlink():
                raise QuarantineError(
                    f"refusing to restore to {dest}: parent {current} is a symlink"
                )
            current = current.parent

    def _validated_payload(self, record: QuarantineRecord) -> Path:
        """Return the vault payload path, refusing anything outside the vault."""
        src = Path(record.quarantine_path)
        try:
            resolved_src = src.resolve(strict=True)
        except OSError as exc:
            raise FileNotFoundError(f"quarantined file missing: {src}") from exc
        vault_root = self.vault_dir.resolve()
        if not resolved_src.is_relative_to(vault_root):
            raise QuarantineError(
                f"refusing to restore {record.id}: payload {src} is outside the vault {vault_root}"
            )
        if not resolved_src.is_file():
            raise FileNotFoundError(f"quarantined file missing: {src}")
        return src

    def _apply_metadata(self, dest: Path, record: QuarantineRecord) -> None:
        """Reapply mode, ownership, SELinux context and mtime; best effort."""
        chown = getattr(os, "chown", None)
        if chown is not None and record.original_uid is not None and record.original_gid is not None:
            # chown can clear setuid/setgid, so it must run before chmod.
            with contextlib.suppress(OSError, NotImplementedError, OverflowError):
                chown(dest, record.original_uid, record.original_gid)
        try:
            os.chmod(dest, record.original_mode or 0o644)
        except OSError:
            pass
        if record.selinux_context:
            setxattr = getattr(os, "setxattr", None)
            if setxattr is not None:
                with contextlib.suppress(OSError, NotImplementedError):
                    setxattr(dest, _SELINUX_XATTR, record.selinux_context.encode("utf-8"))
        if record.original_mtime_ns is not None:
            try:
                atime_ns = dest.stat().st_atime_ns
            except OSError:
                atime_ns = record.original_mtime_ns
            with contextlib.suppress(OSError, NotImplementedError, OverflowError):
                os.utime(dest, ns=(atime_ns, record.original_mtime_ns))

    # --- persistence via findings DB (+ sidecar) ---

    def _save_record(self, record: QuarantineRecord) -> None:
        self._db.save_quarantine_record(record)

    def _load_record(self, record_id: str) -> QuarantineRecord | None:
        record = self._db.load_quarantine_record(record_id)
        if record is None:
            return None
        self._merge_sidecar(record)
        return record

    def _merge_sidecar(self, record: QuarantineRecord) -> None:
        """Fill metadata gaps on *record* from its sidecar, if there is one."""
        meta = self._read_sidecar(Path(record.quarantine_path))
        if not meta:
            return
        merged = False
        if record.original_uid is None and isinstance(meta.get("original_uid"), int):
            record.original_uid = int(meta["original_uid"])
            merged = True
        if record.original_gid is None and isinstance(meta.get("original_gid"), int):
            record.original_gid = int(meta["original_gid"])
            merged = True
        if record.original_mtime_ns is None and isinstance(meta.get("original_mtime_ns"), int):
            record.original_mtime_ns = int(meta["original_mtime_ns"])
            merged = True
        if record.selinux_context is None and isinstance(meta.get("selinux_context"), str):
            record.selinux_context = str(meta["selinux_context"])
            merged = True
        if not record.original_mode and isinstance(meta.get("original_mode"), int):
            record.original_mode = int(meta["original_mode"])
            merged = True
        if merged:
            record.metadata_source = "sidecar"

    @staticmethod
    def _read_sidecar(quarantine_path: Path) -> dict[str, Any]:
        """Read a record's sidecar; an absent or broken sidecar yields ``{}``."""
        try:
            text = _meta_path(quarantine_path).read_text(encoding="utf-8")
        except OSError:
            return {}
        try:
            data = json.loads(text)
        except ValueError:
            log.warning("quarantine metadata is not valid JSON: %s", _meta_path(quarantine_path))
            return {}
        return data if isinstance(data, dict) else {}
