"""Tests for the privileged remediation helper (P0-1).

The helper is the only component allowed to write under /home, so its policy is
tested directly: what it accepts, what it refuses, and that a refusal never
falls through to a filesystem operation.

Socket tests are POSIX-only (AF_UNIX + SO_PEERCRED); they skip on Windows where
the whole mechanism is deliberately unsupported. The protocol/validation tests
run everywhere because `dispatch()` is exercised without a socket.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path

import pytest

from pillar.remediation.privileged import (
    PROTOCOL_VERSION,
    AllowedRoots,
    HelperError,
    HelperProtocolError,
    Op,
    PathNotAllowed,
    PrivilegedServer,
    UnsupportedPlatformError,
    validate_path,
)

POSIX_ONLY = pytest.mark.skipif(os.name != "posix", reason="AF_UNIX/SO_PEERCRED are POSIX-only")


# ---------------------------------------------------------------------------
# Path policy — the security boundary, runs everywhere
# ---------------------------------------------------------------------------


@pytest.fixture()
def allowed_root(tmp_path: Path) -> Path:
    root = tmp_path / "home" / "alice" / "public_html"
    root.mkdir(parents=True)
    return root


@pytest.fixture()
def allowed(allowed_root: Path) -> AllowedRoots:
    """Allow only alice's account root, so siblings are genuinely outside."""
    return AllowedRoots((allowed_root.parent.resolve(),))


def test_inside_root_is_accepted(allowed: AllowedRoots, allowed_root: Path) -> None:
    resolved = validate_path(str(allowed_root / "index.php"), allowed)
    assert resolved == (allowed_root / "index.php").resolve()


def test_relative_path_is_rejected(allowed: AllowedRoots) -> None:
    with pytest.raises(PathNotAllowed):
        validate_path("public_html/index.php", allowed)


def test_dotdot_is_rejected(allowed: AllowedRoots, allowed_root: Path) -> None:
    with pytest.raises(PathNotAllowed):
        validate_path(f"{allowed_root}/../../../../etc/passwd", allowed)


def test_outside_root_is_rejected(allowed: AllowedRoots) -> None:
    with pytest.raises(PathNotAllowed):
        validate_path("/etc/passwd", allowed)


def test_empty_and_nul_are_rejected(allowed: AllowedRoots) -> None:
    for bad in ("", "\x00/etc/passwd", "/home/alice/public_html/a\x00b"):
        with pytest.raises(PathNotAllowed):
            validate_path(bad, allowed)


def test_prefix_sibling_is_not_inside(allowed: AllowedRoots, tmp_path: Path) -> None:
    """'/home/alice2' must not satisfy a check for '/home/alice'."""
    sibling = tmp_path / "home" / "alice2" / "public_html"
    sibling.mkdir(parents=True)
    with pytest.raises(PathNotAllowed):
        validate_path(str(sibling / "x.php"), allowed)


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
def test_symlink_escape_is_rejected(allowed: AllowedRoots, allowed_root: Path) -> None:
    """A link inside the root pointing outside it must be judged by its target."""
    link = allowed_root / "escape.php"
    link.symlink_to("/etc/passwd")
    with pytest.raises(PathNotAllowed):
        validate_path(str(link), allowed)


# ---------------------------------------------------------------------------
# Protocol envelope
# ---------------------------------------------------------------------------


class _StubVault:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def quarantine(self, path, sha256, verdict, reasons, owner=None):  # noqa: ANN001
        self.calls.append(f"quarantine:{path}")
        raise AssertionError("must not reach the vault")

    def restore(self, record_id):  # noqa: ANN001
        self.calls.append(f"restore:{record_id}")
        raise AssertionError("must not reach the vault")


class _StubCleaner:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def clean_file(self, path, injections):  # noqa: ANN001
        self.calls.append(f"clean:{path}")
        raise AssertionError("must not reach the cleaner")


def _server(tmp_path: Path, allowed: AllowedRoots) -> tuple[PrivilegedServer, _StubVault, _StubCleaner]:
    vault = _StubVault()
    cleaner = _StubCleaner()
    server = PrivilegedServer(
        tmp_path / "remediate.sock", vault, cleaner, allowed, allowed_uid=None
    )
    return server, vault, cleaner


def test_unknown_operation_is_rejected_before_any_filesystem_access(
    tmp_path: Path, allowed: AllowedRoots
) -> None:
    server, vault, cleaner = _server(tmp_path, allowed)
    with pytest.raises(HelperProtocolError):
        server.dispatch({"v": PROTOCOL_VERSION, "op": "exec", "cmd": "rm -rf /"})
    assert vault.calls == [] and cleaner.calls == []


def test_wrong_protocol_version_is_rejected(tmp_path: Path, allowed: AllowedRoots) -> None:
    server, _vault, _cleaner = _server(tmp_path, allowed)
    with pytest.raises(HelperProtocolError):
        server.dispatch({"v": 999, "op": "ping"})


def test_missing_version_is_rejected(tmp_path: Path, allowed: AllowedRoots) -> None:
    server, _vault, _cleaner = _server(tmp_path, allowed)
    with pytest.raises(HelperProtocolError):
        server.dispatch({"op": "ping"})


def test_ping_works(tmp_path: Path, allowed: AllowedRoots) -> None:
    server, _vault, _cleaner = _server(tmp_path, allowed)
    result = server.dispatch({"v": PROTOCOL_VERSION, "op": "ping"})
    assert result["ok"] is True
    assert result["result"]["protocol"] == PROTOCOL_VERSION


def test_quarantine_outside_roots_never_reaches_the_vault(
    tmp_path: Path, allowed: AllowedRoots
) -> None:
    server, vault, _cleaner = _server(tmp_path, allowed)
    with pytest.raises(PathNotAllowed):
        server.dispatch(
            {"v": PROTOCOL_VERSION, "op": "quarantine", "path": "/etc/passwd",
             "sha256": "a" * 64, "verdict": "malicious"}
        )
    assert vault.calls == []


def test_clean_outside_roots_never_reaches_the_cleaner(
    tmp_path: Path, allowed: AllowedRoots
) -> None:
    server, _vault, cleaner = _server(tmp_path, allowed)
    with pytest.raises(PathNotAllowed):
        server.dispatch(
            {"v": PROTOCOL_VERSION, "op": "clean", "path": "/etc/shadow", "injections": []}
        )
    assert cleaner.calls == []


def test_restore_requires_a_record_id(tmp_path: Path, allowed: AllowedRoots) -> None:
    server, _vault, _cleaner = _server(tmp_path, allowed)
    with pytest.raises(HelperProtocolError):
        server.dispatch({"v": PROTOCOL_VERSION, "op": "restore"})


class _RealCleaner:
    """Enough of InjectionCleaner to observe what the helper passes it."""

    def __init__(self) -> None:
        self.seen: list[list[object]] = []

    def clean_file(self, path, injections):  # noqa: ANN001, ANN202
        from pillar.remediation.cleaner import CleanResult

        self.seen.append(list(injections))
        return CleanResult(
            path=Path(path),
            removed_bytes=sum(1 for _ in injections),
            backup_path=None,
            success=True,
            error=None,
            sha256=None,
        )


def test_clean_detects_when_the_client_sends_no_spans(
    tmp_path: Path, allowed_root: Path
) -> None:
    """An empty injection list must DETECT, not silently no-op.

    Regression: the helper passed the client's empty list to clean_file(), which
    removed nothing and returned success. A malicious file was left untouched
    while the caller was told the clean succeeded.
    """
    target = allowed_root / "index.php"
    target.write_text('<?php\necho "hi";\neval($_POST["cmd"]);\n', encoding="utf-8")

    cleaner = _RealCleaner()
    server = PrivilegedServer(
        tmp_path / "remediate.sock",
        _StubVault(),
        cleaner,  # type: ignore[arg-type]
        AllowedRoots((allowed_root.parent.resolve(),)),
        allowed_uid=None,
    )
    result = server.dispatch({"v": PROTOCOL_VERSION, "op": "clean", "path": str(target), "injections": []})
    assert result["ok"] is True

    # The cleaner must have received the DETECTED span, not an empty list.
    assert cleaner.seen, "clean_file was never called"
    assert cleaner.seen[0], "clean_file got no injections: it would remove nothing"
    assert result["result"]["removed_bytes"] > 0


def test_clean_reports_failure_when_nothing_is_removable(
    tmp_path: Path, allowed_root: Path
) -> None:
    """A file with no spans must report success=False, never a silent no-op."""
    target = allowed_root / "clean.php"
    target.write_text("<?php\necho 'nothing wrong here';\n", encoding="utf-8")

    cleaner = _RealCleaner()
    server = PrivilegedServer(
        tmp_path / "remediate.sock",
        _StubVault(),
        cleaner,  # type: ignore[arg-type]
        AllowedRoots((allowed_root.parent.resolve(),)),
        allowed_uid=None,
    )
    result = server.dispatch(
        {"v": PROTOCOL_VERSION, "op": "clean", "path": str(target), "injections": []}
    )
    payload = result["result"]
    assert payload["success"] is False
    assert payload["removed_bytes"] == 0


def test_op_enum_is_total() -> None:
    """Every Op member must have a handler; no op can fall through."""
    assert {op.value for op in Op} == {"ping", "quarantine", "clean", "restore"}


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def test_client_raises_helper_unavailable_when_socket_is_missing(tmp_path: Path) -> None:
    from pillar.remediation.privileged import HelperUnavailable, PrivilegedClient

    client = PrivilegedClient(tmp_path / "nope.sock", timeout=1.0)
    if os.name != "posix":
        with pytest.raises(HelperUnavailable):
            client.ping()
    else:
        with pytest.raises(HelperUnavailable):
            client.ping()


def test_unsupported_platform_raises_on_bind(tmp_path: Path, allowed: AllowedRoots) -> None:
    """On Windows bind() must refuse rather than silently run unprivileged."""
    server, _vault, _cleaner = _server(tmp_path, allowed)
    if os.name == "posix":
        pytest.skip("POSIX can bind; this asserts the Windows refusal")
    with pytest.raises(UnsupportedPlatformError):
        server.bind()


# ---------------------------------------------------------------------------
# Real socket round-trip (POSIX only)
# ---------------------------------------------------------------------------


@POSIX_ONLY
def test_socket_round_trip_and_peer_check(tmp_path: Path, allowed: AllowedRoots) -> None:
    import threading

    from pillar.remediation.privileged import PrivilegedClient

    vault = _StubVault()
    cleaner = _StubCleaner()
    server = PrivilegedServer(
        tmp_path / "remediate.sock", vault, cleaner, allowed, allowed_uid=os.getuid()
    )
    server.bind()
    thread = threading.Thread(target=_serve_one, args=(server,), daemon=True)
    thread.start()
    try:
        client = PrivilegedClient(tmp_path / "remediate.sock", timeout=5.0)
        assert client.ping()["protocol"] == PROTOCOL_VERSION
    finally:
        server.close()
        thread.join(timeout=5)


def _serve_one(server: PrivilegedServer) -> None:
    conn, _ = server._sock.accept()  # type: ignore[union-attr]
    with conn:
        server.handle_connection(conn)


@POSIX_ONLY
def test_peer_check_rejects_a_foreign_uid(tmp_path: Path, allowed: AllowedRoots) -> None:
    """A connection from a uid the helper does not expect must be refused."""
    import threading

    from pillar.remediation.privileged import PrivilegedClient

    vault = _StubVault()
    cleaner = _StubCleaner()
    # Deliberately wrong uid: we are not uid 0 in this test process.
    server = PrivilegedServer(
        tmp_path / "remediate.sock", vault, cleaner, allowed, allowed_uid=((os.getuid() + 1) % 65534 or 1)
    )
    server.bind()
    thread = threading.Thread(target=_serve_one, args=(server,), daemon=True)
    thread.start()
    try:
        client = PrivilegedClient(tmp_path / "remediate.sock", timeout=5.0)
        with pytest.raises(HelperError):
            client.ping()
    finally:
        server.close()
        thread.join(timeout=5)


@POSIX_ONLY
def test_oversized_request_is_rejected(tmp_path: Path, allowed: AllowedRoots) -> None:
    """The reader must stop before buffering an unbounded line."""
    import threading

    vault = _StubVault()
    cleaner = _StubCleaner()
    server = PrivilegedServer(
        tmp_path / "remediate.sock",
        vault,
        cleaner,
        allowed,
        allowed_uid=os.getuid(),
        max_request_bytes=512,
    )
    server.bind()
    result: dict[str, object] = {}

    def serve() -> None:
        conn, _ = server._sock.accept()  # type: ignore[union-attr]
        with conn:
            try:
                server.handle_connection(conn)
            finally:
                result["done"] = True

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5.0)
            sock.connect(str(tmp_path / "remediate.sock"))
            sock.sendall(b'{"v":1,"op":"ping","pad":"' + b"x" * 4096 + b'"}\n')
            raw = b""
            while b"\n" not in raw:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
        payload = json.loads(raw.split(b"\n", 1)[0])
        assert payload["ok"] is False
        assert "size limit" in payload["error"]
    finally:
        server.close()
        thread.join(timeout=5)
