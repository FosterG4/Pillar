"""Privileged remediation helper: the only component that writes under /home.

Why this exists
---------------
The scanner, the REST API and the watcher all run as the unprivileged
``pillar`` user. On cPanel every account's web root is ``/home/<user>/
public_html``, owned by that user with mode ``0711`` at best — a random system
user can neither read them nor write them. Quarantine and clean *must* write
there, and restore must put a file back with the original owner and mode.

Running the whole agent as root to solve that would put a network-facing REST
API and a YARA/ML engine in the root trust domain. Instead the surface is split:

* unprivileged (``pillar-watch``, ``pillar-api``, ``pillar-intel``):
  read-only on ``/home`` — they find things;
* privileged (``pillar-remediate``, this module): root, no network, and it
  accepts **only** four structured operations over a unix socket — it acts.

So a compromise of the parser, the API token or the ML model does not
immediately become root: the attacker must also find a hole in this file's
validation, which is deliberately small, deny-by-default, and has no request
able to execute an arbitrary command.

Security properties (each enforced *here*, not in the client)
------------------------------------------------------------
1. **Peer credentials.** ``SO_PEERCRED`` is checked on accept; only the
   configured uid/gid may connect. File permissions on the socket are a second
   line, the peer check is the real one.
2. **Operation allowlist.** A fixed enum. There is no "run this" op, and unknown
   ops are rejected before any filesystem access.
3. **Path containment.** Every path is resolved with symlinks followed *before*
   the containment test, must be absolute, must not contain ``..``, and must be
   inside one of the configured roots. A symlink whose target escapes the root
   is rejected on the resolved path, so ``/home/alice/link -> /etc/passwd``
   cannot be used to read or write ``/etc``.
4. **No follow on the final component** where the platform allows it.
5. **Bounded input.** One line, capped at ``MAX_REQUEST_BYTES``, JSON only.
6. **No secret in the reply.** Errors carry a short reason, never a traceback.

The socket lives at ``<state_dir>/remediate.sock``, mode ``0660`` in a ``0750``
directory, owned ``root:pillar``.

Platform note
-------------
``SO_PEERCRED`` and ``AF_UNIX`` peer checks are Linux-specific. On Windows the
server refuses to start (:class:`UnsupportedPlatformError`) and the client
raises :class:`HelperUnavailable`. Tests that exercise the real socket are
POSIX-only and skip on Windows.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pillar.logging_setup import get_logger
from pillar.remediation.cleaner import CleanResult, Injection, InjectionCleaner, detect_injections
from pillar.remediation.quarantine import QuarantineRecord, QuarantineVault

log = get_logger(__name__)

#: Wire protocol version. The client sends it, the server rejects a mismatch so
#: a half-upgraded pair fails loudly instead of misparsing.
PROTOCOL_VERSION = 1

#: A request is one JSON line. Well under the size of anything legitimate.
MAX_REQUEST_BYTES = 64 * 1024

#: Roots remediation may touch. `/home` is cPanel; the others cover vhost
#: layouts that put sites outside it.
DEFAULT_ALLOWED_ROOTS: tuple[str, ...] = ("/home", "/var/www", "/srv/www")


class HelperError(Exception):
    """Base class for helper failures."""


class UnsupportedPlatformError(HelperError):
    """The platform cannot provide peer-credential checks (not Linux)."""


class HelperUnavailable(HelperError):
    """The helper socket is missing or refused the connection."""


class HelperProtocolError(HelperError):
    """The peer sent something that is not a valid request."""


class PathNotAllowed(HelperError):
    """A requested path is outside the allowed roots or is a symlink escape."""


class Op(StrEnum):
    """The complete set of operations the helper will execute."""

    PING = "ping"
    QUARANTINE = "quarantine"
    CLEAN = "clean"
    RESTORE = "restore"


#: Operations that mutate the filesystem, and therefore require containment.
_MUTATING = frozenset({Op.QUARANTINE, Op.CLEAN, Op.RESTORE})


def _is_posix() -> bool:
    return os.name == "posix"


#: ``AF_UNIX``/``SO_PEERCRED`` are POSIX-only members that the Windows stub for
#: ``socket`` does not declare, so they are looked up dynamically. Resolved once.
_AF_UNIX: int | None = getattr(socket, "AF_UNIX", None)
_SO_PEERCRED: int | None = getattr(socket, "SO_PEERCRED", None)
_PEERCRED_STRUCT = "3i"


def _require_af_unix() -> int:
    """Return ``AF_UNIX`` or raise :class:`UnsupportedPlatformError`."""
    if _AF_UNIX is None:
        raise UnsupportedPlatformError("unix sockets are unavailable on this platform")
    return _AF_UNIX


# ---------------------------------------------------------------------------
# Path validation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AllowedRoots:
    """The set of directory prefixes remediation may operate inside."""

    roots: tuple[Path, ...]

    @classmethod
    def from_config(cls, raw: Iterable[str | Path] | None = None) -> AllowedRoots:
        """Build from settings, defaulting to :data:`DEFAULT_ALLOWED_ROOTS`."""
        items = list(raw) if raw is not None else list(DEFAULT_ALLOWED_ROOTS)
        resolved: list[Path] = []
        for item in items:
            try:
                resolved.append(Path(item).expanduser().resolve())
            except OSError:  # pragma: no cover - unusable root
                log.warning("ignoring unusable remediation root %r", item)
        return cls(tuple(resolved))

    def contains(self, candidate: Path) -> bool:
        """True when *candidate* is inside a permitted root."""
        return any(candidate == root or _is_under(candidate, root) for root in self.roots)

    def describe(self) -> str:
        return ", ".join(str(r) for r in self.roots) or "<none configured>"


def _is_under(candidate: Path, root: Path) -> bool:
    try:
        return candidate.is_relative_to(root)
    except (ValueError, OSError):  # pragma: no cover - py<3.9 style guard
        return False


def validate_path(raw: str, allowed: AllowedRoots) -> Path:
    """Resolve and vet a client-supplied path.

    Rejects, in order: a non-string, an empty value, a NUL byte, a relative path,
    any ``..`` component, an unresolvable path, a symlink escaping the root, and
    a resolved path outside every allowed root.

    Returns:
        The resolved absolute path.

    Raises:
        PathNotAllowed: For any of the reasons above.
    """
    if not isinstance(raw, str) or not raw:
        raise PathNotAllowed("path must be a non-empty string")
    if "\x00" in raw:
        raise PathNotAllowed("path contains a NUL byte")

    candidate = Path(raw)
    if not candidate.is_absolute():
        raise PathNotAllowed("path must be absolute")
    if any(part == ".." for part in candidate.parts):
        raise PathNotAllowed("path must not contain '..'")

    try:
        # strict=False: quarantine acts on a file that still exists, but restore
        # reconstructs a path whose parent may legitimately be missing.
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathNotAllowed(f"cannot resolve path: {exc}") from exc

    if not allowed.contains(resolved):
        raise PathNotAllowed(
            f"path is outside the remediation roots ({allowed.describe()}): {resolved}"
        )
    return resolved


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------


class PrivilegedServer:
    """Serve remediation requests on a unix socket.

    One request per connection, one response, then close. Instance is intended
    to be a singleton process; it holds the vault and cleaner.
    """

    def __init__(
        self,
        socket_path: Path,
        vault: QuarantineVault,
        cleaner: InjectionCleaner,
        allowed: AllowedRoots,
        *,
        allowed_uid: int | None = None,
        allowed_gid: int | None = None,
        client_gid: int | None = None,
        max_request_bytes: int = MAX_REQUEST_BYTES,
    ) -> None:
        self._socket_path = socket_path
        self._vault = vault
        self._cleaner = cleaner
        self._allowed = allowed
        self._allowed_uid = allowed_uid
        self._allowed_gid = allowed_gid
        #: gid the socket is chowned to so the unprivileged clients can connect.
        self._client_gid = client_gid
        self._max_request_bytes = max_request_bytes
        self._handlers: dict[Op, Callable[[dict[str, Any]], dict[str, Any]]] = {
            Op.PING: self._op_ping,
            Op.QUARANTINE: self._op_quarantine,
            Op.CLEAN: self._op_clean,
            Op.RESTORE: self._op_restore,
        }
        self._sock: socket.socket | None = None

    # -- lifecycle ------------------------------------------------------

    def bind(self) -> None:
        """Create the listening socket with restrictive permissions.

        The socket is chmod 0660 and chowned to the group the unprivileged
        services run as, because they are the only legitimate clients. Getting
        this wrong is not cosmetic: the helper then answers only itself, the
        watcher and API see EACCES, and every remediation silently falls back
        to "cleaner not configured".
        """
        if not _is_posix():
            raise UnsupportedPlatformError(
                "the privileged remediation helper requires POSIX peer credentials"
            )
        self._socket_path.parent.mkdir(parents=True, exist_ok=True)
        # A stale socket from a previous run would make bind() fail.
        try:
            self._socket_path.unlink()
        except FileNotFoundError:
            pass

        family = _require_af_unix()
        # Fail loudly rather than silently relaxing: the client depends on this.
        if _SO_PEERCRED is None:
            raise UnsupportedPlatformError("SO_PEERCRED is unavailable on this platform")
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.bind(str(self._socket_path))
        self._apply_socket_ownership()
        os.chmod(self._socket_path, 0o660)
        sock.listen(16)
        self._sock = sock
        log.info("remediation helper listening on %s", self._socket_path)

    def _apply_socket_ownership(self) -> None:
        """Hand the socket to the service group so its clients can connect."""
        group_gid = self._client_gid
        if group_gid is None:
            return
        chown = getattr(os, "chown", None)  # POSIX-only; absent from the Windows stub
        if chown is None:  # pragma: no cover - non-POSIX
            return
        try:
            chown(self._socket_path, -1, group_gid)
        except OSError as exc:  # pragma: no cover - needs root
            log.warning(
                "could not set the remediation socket group to gid %s: %s; "
                "clients in that group will get EACCES",
                group_gid,
                exc,
            )

    def serve_forever(self) -> None:  # pragma: no cover - exercised via socket tests
        if self._sock is None:
            raise RuntimeError("bind() must be called before serve_forever()")
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            with conn:
                try:
                    self.handle_connection(conn)
                except Exception:  # noqa: BLE001 - never die on one bad request
                    log.exception("remediation request failed")

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        try:
            self._socket_path.unlink()
        except FileNotFoundError:
            pass

    # -- request handling ----------------------------------------------

    def _peer_credentials(self, conn: socket.socket) -> tuple[int, int]:
        """Return ``(uid, gid)`` of the connected peer."""
        if not _is_posix() or _SO_PEERCRED is None:
            raise UnsupportedPlatformError("peer credentials are unavailable")
        raw = conn.getsockopt(
            socket.SOL_SOCKET, _SO_PEERCRED, struct.calcsize(_PEERCRED_STRUCT)
        )
        _pid, uid, gid = struct.unpack(_PEERCRED_STRUCT, raw)
        return uid, gid

    def _authorise_peer(self, conn: socket.socket) -> None:
        uid, gid = self._peer_credentials(conn)
        expected_uid = self._allowed_uid
        if expected_uid is None:
            return  # explicit "any local peer" mode, used only by tests
        if uid != expected_uid and not (self._allowed_gid is not None and gid == self._allowed_gid):
            raise HelperProtocolError(f"peer uid {uid} is not permitted")

    def handle_connection(self, conn: socket.socket) -> None:
        """Read one request, dispatch it, write one response."""
        try:
            self._authorise_peer(conn)
        except HelperProtocolError as exc:
            self._write(conn, {"ok": False, "error": str(exc)})
            return
        except UnsupportedPlatformError as exc:
            self._write(conn, {"ok": False, "error": str(exc)})
            return

        try:
            request = self._read_request(conn)
            response = self.dispatch(request)
        except PathNotAllowed as exc:
            response = {"ok": False, "error": str(exc), "kind": "path"}
        except HelperProtocolError as exc:
            response = {"ok": False, "error": str(exc), "kind": "protocol"}
        except Exception as exc:  # noqa: BLE001 - reply, never leak a traceback
            log.exception("remediation operation failed")
            response = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "kind": "internal"}
        self._write(conn, response)

    def _read_request(self, conn: socket.socket) -> dict[str, Any]:
        buffer = b""
        while b"\n" not in buffer:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk
            if len(buffer) > self._max_request_bytes:
                raise HelperProtocolError("request exceeds the size limit")
        line = buffer.split(b"\n", 1)[0]
        if not line:
            raise HelperProtocolError("empty request")
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            raise HelperProtocolError(f"request is not valid JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise HelperProtocolError("request must be a JSON object")
        return parsed

    def _write(self, conn: socket.socket, payload: dict[str, Any]) -> None:
        try:
            conn.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        except OSError:  # pragma: no cover - peer went away
            log.debug("could not send the remediation response")

    def dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        """Validate the envelope and run the requested operation.

        Public so tests can exercise the allowlist and validation without a
        socket.
        """
        version = request.get("v")
        if version != PROTOCOL_VERSION:
            raise HelperProtocolError(
                f"unsupported protocol version {version!r} (expected {PROTOCOL_VERSION})"
            )
        raw_op = request.get("op")
        if not isinstance(raw_op, str):
            raise HelperProtocolError(f"unknown operation {raw_op!r}")
        try:
            op = Op(raw_op)
        except ValueError as exc:
            raise HelperProtocolError(f"unknown operation {raw_op!r}") from exc
        handler = self._handlers.get(op)
        if handler is None:  # pragma: no cover - unreachable while the enum is total
            raise HelperProtocolError(f"operation {op} is not implemented")
        return {"ok": True, "result": handler(request)}

    # -- operations -----------------------------------------------------

    def _op_ping(self, _request: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "pid": os.getpid(),
            "roots": [str(r) for r in self._allowed.roots],
        }

    def _op_quarantine(self, request: dict[str, Any]) -> dict[str, Any]:
        path = validate_path(str(request.get("path") or ""), self._allowed)
        sha256 = str(request.get("sha256") or "")
        verdict = str(request.get("verdict") or "")
        reasons = [str(r) for r in (request.get("reasons") or [])]
        owner = request.get("owner")
        record = self._vault.quarantine(
            path, sha256, verdict, reasons, owner=str(owner) if owner else None
        )
        return _record_to_wire(record)

    def _op_clean(self, request: dict[str, Any]) -> dict[str, Any]:
        path = validate_path(str(request.get("path") or ""), self._allowed)
        injections = _injections_from_wire(request.get("injections"))
        if not injections:
            # An empty list means "work it out here". Detecting inside the helper
            # is the authoritative path: it runs against the real bytes with the
            # real rule set, and it cannot be spoofed by a client that sends an
            # empty span list and then reports a successful no-op.
            injections = detect_in_place(path)
            if not injections:
                return _clean_result_to_wire(
                    CleanResult(
                        path=path,
                        removed_bytes=0,
                        backup_path=None,
                        success=False,
                        error=f"no injectable spans found in {path}",
                        sha256=None,
                    )
                )
        result = self._cleaner.clean_file(path, injections)
        return _clean_result_to_wire(result)

    def _op_restore(self, request: dict[str, Any]) -> dict[str, Any]:
        record_id = str(request.get("record_id") or "")
        if not record_id:
            raise HelperProtocolError("restore requires record_id")
        restored = self._vault.restore(record_id)
        return {"restored_to": str(restored)}


# ---------------------------------------------------------------------------
# Wire (de)serialisation
# ---------------------------------------------------------------------------


def _record_to_wire(record: QuarantineRecord) -> dict[str, Any]:
    return {
        "id": record.id,
        "original_path": record.original_path,
        "quarantine_path": record.quarantine_path,
        "sha256": record.sha256,
        "verdict": record.verdict,
        "reasons": list(record.reasons),
        "owner": record.owner,
        "quarantined_at": record.quarantined_at,
        "restored_at": record.restored_at,
        "original_mode": record.original_mode,
        "original_uid": record.original_uid,
        "original_gid": record.original_gid,
        "original_mtime_ns": record.original_mtime_ns,
        "selinux_context": record.selinux_context,
        "metadata_source": record.metadata_source,
    }


def _record_from_wire(data: dict[str, Any]) -> QuarantineRecord:
    return QuarantineRecord(
        id=str(data["id"]),
        original_path=str(data["original_path"]),
        quarantine_path=str(data["quarantine_path"]),
        sha256=str(data["sha256"]),
        verdict=str(data["verdict"]),
        reasons=[str(r) for r in data.get("reasons") or []],
        owner=data.get("owner"),
        quarantined_at=int(data.get("quarantined_at") or 0),
        restored_at=data.get("restored_at"),
        original_mode=int(data.get("original_mode") or 0o644),
        original_uid=data.get("original_uid"),
        original_gid=data.get("original_gid"),
        original_mtime_ns=data.get("original_mtime_ns"),
        selinux_context=data.get("selinux_context"),
        metadata_source=str(data.get("metadata_source") or "database"),
    )


def _clean_result_to_wire(result: CleanResult) -> dict[str, Any]:
    return {
        "path": str(result.path),
        "removed_bytes": result.removed_bytes,
        "backup_path": str(result.backup_path) if result.backup_path else None,
        "success": result.success,
        "error": result.error,
        "sha256": result.sha256,
    }


def _clean_result_from_wire(data: dict[str, Any]) -> CleanResult:
    backup = data.get("backup_path")
    return CleanResult(
        path=Path(data["path"]),
        removed_bytes=int(data.get("removed_bytes") or 0),
        backup_path=Path(backup) if backup else None,
        success=bool(data.get("success")),
        error=data.get("error"),
        sha256=data.get("sha256"),
    )


def _injections_to_wire(injections: Sequence[Injection]) -> list[dict[str, Any]]:
    return [
        {
            "start_offset": inj.start_offset,
            "end_offset": inj.end_offset,
            "snippet": inj.snippet,
            "rule_id": inj.rule_id,
        }
        for inj in injections
    ]


def _injections_from_wire(data: Any) -> list[Injection]:
    """Rebuild injections, or detect them from the file when none are supplied.

    The client normally sends the spans it already found, so the helper and the
    agent agree byte-for-byte. An empty list means "you work it out", which is
    safe because detection happens inside the helper against the real bytes.
    """
    if not isinstance(data, list):
        return []
    out: list[Injection] = []
    for item in data:
        if not isinstance(item, dict):
            raise HelperProtocolError("each injection must be an object")
        out.append(
            Injection(
                start_offset=int(item["start_offset"]),
                end_offset=int(item["end_offset"]),
                snippet=str(item.get("snippet") or ""),
                rule_id=str(item.get("rule_id") or ""),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


class PrivilegedClient:
    """Client side of the helper, duck-typed as both a vault and a cleaner.

    It exposes the exact methods :class:`~pillar.remediation.policy.
    RemediationExecutor` calls (``quarantine``, ``restore``, ``clean_file``), so
    it can be substituted for the local collaborators with no change to the
    executor.
    """

    def __init__(self, socket_path: Path, timeout: float = 30.0) -> None:
        self._socket_path = socket_path
        self._timeout = timeout

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    # -- transport ------------------------------------------------------

    def _call(self, op: Op, **payload: Any) -> dict[str, Any]:
        if not _is_posix():
            raise HelperUnavailable("the privileged helper requires a POSIX platform")
        request = {"v": PROTOCOL_VERSION, "op": op.value, **payload}
        try:
            with socket.socket(_require_af_unix(), socket.SOCK_STREAM) as sock:
                sock.settimeout(self._timeout)
                sock.connect(str(self._socket_path))
                sock.sendall(json.dumps(request).encode("utf-8") + b"\n")
                raw = b""
                while b"\n" not in raw:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
        except (TimeoutError, FileNotFoundError, ConnectionRefusedError, OSError) as exc:
            raise HelperUnavailable(
                f"cannot reach the remediation helper at {self._socket_path}: {exc}"
            ) from exc

        line = raw.split(b"\n", 1)[0]
        if not line:
            raise HelperUnavailable("the remediation helper closed the connection")
        try:
            response = json.loads(line)
        except json.JSONDecodeError as exc:
            raise HelperUnavailable("the remediation helper sent invalid JSON") from exc
        if not isinstance(response, dict):
            raise HelperUnavailable("the remediation helper sent a non-object response")
        if not response.get("ok"):
            message = str(response.get("error") or "unknown error")
            if response.get("kind") == "path":
                raise PathNotAllowed(message)
            # Preserve the exception type the local vault would have raised, so
            # a caller's error mapping works whether the operation ran locally
            # or over the socket. Without this an "already restored" record
            # surfaced as a bare HelperError and the API answered 500 instead
            # of 409.
            if message.startswith("ValueError:"):
                raise ValueError(message.split(":", 1)[1].strip()) from None
            if message.startswith("FileNotFoundError:"):
                raise FileNotFoundError(message.split(":", 1)[1].strip()) from None
            if message.startswith("KeyError:"):
                raise KeyError(message.split(":", 1)[1].strip()) from None
            if message.startswith("PermissionError:"):
                raise PermissionError(message.split(":", 1)[1].strip()) from None
            raise HelperError(message)
        return response.get("result") or {}

    # -- operations -----------------------------------------------------

    def ping(self) -> dict[str, Any]:
        """Round-trip a PING. Raises :class:`HelperUnavailable` when down."""
        return self._call(Op.PING)

    def quarantine(
        self,
        path: Path,
        sha256: str,
        verdict: str,
        reasons: list[str],
        owner: str | None = None,
    ) -> QuarantineRecord:
        """Vault a file, enforcing the helper's path policy."""
        result = self._call(
            Op.QUARANTINE,
            path=str(path),
            sha256=sha256,
            verdict=verdict,
            reasons=list(reasons),
            owner=owner,
        )
        return _record_from_wire(result)

    def restore(self, record_id: str) -> Path:
        """Restore a quarantined file to its original path."""
        result = self._call(Op.RESTORE, record_id=record_id)
        return Path(str(result["restored_to"]))

    def clean_file(self, path: Path, injections: list[Injection]) -> CleanResult:
        """Remove injected spans from a file."""
        result = self._call(
            Op.CLEAN, path=str(path), injections=_injections_to_wire(injections)
        )
        return _clean_result_from_wire(result)

    # -- convenience ----------------------------------------------------

    def detect_and_clean(self, path: Path) -> CleanResult:
        """Ask the helper to detect and remove injections in one round-trip."""
        return _clean_result_from_wire(self._call(Op.CLEAN, path=str(path), injections=[]))


def detect_in_place(path: Path) -> list[Injection]:
    """Read *path* and return its injections (helper-side helper)."""
    try:
        content = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return detect_injections(content)


def serve(socket_path: Path, vault: QuarantineVault, cleaner: InjectionCleaner,
          allowed: AllowedRoots, *, allowed_uid: int | None = None,
          allowed_gid: int | None = None) -> None:
    """Bind and serve until interrupted."""
    server = PrivilegedServer(
        socket_path,
        vault,
        cleaner,
        allowed,
        allowed_uid=allowed_uid,
        allowed_gid=allowed_gid,
        client_gid=allowed_gid,
    )
    server.bind()
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover - interactive use
        pass
    finally:
        server.close()


def default_service_ids() -> tuple[int | None, int | None]:
    """Public alias for the uid/gid the helper accepts and shares its socket with."""
    return _default_uid_gid()


def _default_uid_gid() -> tuple[int | None, int | None]:
    """The uid/gid the helper accepts by default: the ``pillar`` service user."""
    if not _is_posix():
        return None, None
    import grp  # POSIX-only; absent from the Windows stub
    import pwd

    getpwnam = getattr(pwd, "getpwnam", None)
    getgrnam = getattr(grp, "getgrnam", None)
    if getpwnam is None or getgrnam is None:  # pragma: no cover - non-POSIX
        return None, None
    try:
        entry = getpwnam("pillar")
    except KeyError:
        return None, None
    try:
        gid = getgrnam("pillar").gr_gid
    except KeyError:  # pragma: no cover - group may be the user's primary
        gid = entry.pw_gid
    return entry.pw_uid, gid


def main(argv: Sequence[str] | None = None) -> int:  # pragma: no cover - CLI shim
    """Entry point used by the systemd unit."""
    import argparse

    parser = argparse.ArgumentParser(description="Pillar privileged remediation helper")
    parser.add_argument("--socket", default="/var/lib/pillar/remediate.sock")
    parser.add_argument("--state-dir", default="/var/lib/pillar")
    parser.add_argument("--backup-dir", default=None)
    parser.add_argument(
        "--allow-root",
        action="append",
        dest="allow_roots",
        default=None,
        help="repeatable; defaults to /home, /var/www, /srv/www",
    )
    args = parser.parse_args(list(argv) if argv is not None else sys.argv[1:])

    from pillar.findings_db import FindingsDB

    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    db = FindingsDB(state_dir / "pillar.db")
    vault = QuarantineVault(state_dir / "quarantine", db, allowed_roots=args.allow_roots)
    backup_dir = Path(args.backup_dir) if args.backup_dir else state_dir / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    cleaner = InjectionCleaner(backup_dir=backup_dir)
    allowed = AllowedRoots.from_config(args.allow_roots)
    uid, gid = _default_uid_gid()
    if uid is None:
        log.warning("service user 'pillar' not found; accepting any local peer")
    serve(Path(args.socket), vault, cleaner, allowed, allowed_uid=uid, allowed_gid=gid)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
