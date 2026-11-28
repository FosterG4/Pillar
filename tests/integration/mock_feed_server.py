"""Canned abuse.ch-style feed server for the Pillar integration tests.

Serves the artifacts the Pillar intel clients download, from the files in
``fixtures/mock_feeds/``:

=================================  ==========================================
Path                               Artifact
=================================  ==========================================
``/malwarebazaar/recent.csv``      MalwareBazaar recent hash export
``/malwarebazaar/full.csv``        MalwareBazaar full hash export
``/yaraify/yaraify-rules.zip``     YARAify rule bundle (a real ZIP)
``/urlhaus/clamav.ndb``            URLhaus ClamAV signature database
``/urlhaus/urls.txt``              URLhaus plain-text URL list
=================================  ==========================================

The real clients put the abuse.ch Auth-Key in the path
(``/v2/files/exports/<key>/recent.csv``), so routing matches on the trailing
filename and ignores everything before it. That keeps one server usable both
standalone and as the target of the agent's hard-coded abuse.ch URLs.

Standalone use::

    python mock_feed_server.py --port 9000
    curl http://127.0.0.1:9000/malwarebazaar/recent.csv

In-process use::

    server = serve(port=0)
    start_in_thread(server)
    httpx.get(f"http://127.0.0.1:{server.server_address[1]}/health")
    server.shutdown()

Nothing here is real malware: the only "malicious" content is the EICAR test
string and synthetic webshell text.
"""

from __future__ import annotations

import argparse
import io
import json
import socketserver
import ssl
import sys
import threading
import time
import zipfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mock_feeds"

#: SHA-256 of the 68-byte EICAR test file. The recent/full exports carry it so
#: a sync makes the scanner detect the fixture by hash.
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

#: Trailing filename -> (fixture file, content type). ``__zip__`` is built at
#: startup from ``pillar_mock.yar``.
ROUTES: dict[str, tuple[str, str]] = {
    "recent.csv": ("malwarebazaar_recent.csv", "text/csv; charset=utf-8"),
    "full.csv": ("malwarebazaar_full.csv", "text/csv; charset=utf-8"),
    "yaraify-rules.zip": ("__zip__", "application/zip"),
    "urlhaus.ndb": ("urlhaus_clamav.ndb", "text/plain; charset=utf-8"),
    "clamav.ndb": ("urlhaus_clamav.ndb", "text/plain; charset=utf-8"),
    "urls.txt": ("urlhaus_urls.txt", "text/plain; charset=utf-8"),
}


def build_zip() -> bytes:
    """Build the YARAify rule bundle: a real ZIP holding one valid ``.yar``."""
    rule = (FIXTURES / "pillar_mock.yar").read_bytes()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("pillar_mock.yar", rule)
    return buffer.getvalue()


class FeedHandler(BaseHTTPRequestHandler):
    """Serves the canned feeds and a couple of introspection endpoints."""

    server_version = "PillarMockFeeds/1.0"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_HEAD(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle(head_only=True)

    def _handle(self, head_only: bool = False) -> None:
        path = urlsplit(self.path).path
        self.server.record(path)  # type: ignore[attr-defined]

        if path in ("/health", "/__health"):
            self._send_json({"status": "ok", "routes": sorted(ROUTES)}, head_only)
            return
        if path in ("/", "/__routes"):
            self._send_json(
                {"routes": sorted(ROUTES), "eicar_sha256": EICAR_SHA256}, head_only
            )
            return
        if path == "/__requests":
            self._send_json({"requests": self.server.requests}, head_only)  # type: ignore[attr-defined]
            return

        # Both MalwareBazaar and URLhaus export a file called recent.csv, and the
        # real clients use the same path shape (/v2/files/exports/<key>/...).
        # The only distinguishing signal is the Host header, which the compose
        # network aliases to the real abuse.ch hostnames.
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        route = None
        if host.startswith("urlhaus") and Path(path).name == "recent.csv":
            route = ("urlhaus_recent.csv", "text/csv; charset=utf-8")
        if route is None:
            route = ROUTES.get(Path(path).name)
        if route is None:
            self._send(
                HTTPStatus.NOT_FOUND,
                b"not found\n",
                "text/plain; charset=utf-8",
                head_only,
            )
            return

        fixture, content_type = route
        if fixture == "__zip__":
            payload = self.server.zip_bytes  # type: ignore[attr-defined]
        else:
            payload = (FIXTURES / fixture).read_bytes()
        self._send(HTTPStatus.OK, payload, content_type, head_only)

    def _send_json(self, data: object, head_only: bool = False) -> None:
        payload = json.dumps(data, indent=2).encode("utf-8") + b"\n"
        self._send(HTTPStatus.OK, payload, "application/json", head_only)

    def _send(
        self,
        status: HTTPStatus,
        payload: bytes,
        content_type: str,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not head_only:
            self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - API
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"[mock-feeds] {self.address_string()} {format % args}\n")


class MockFeedServer(ThreadingHTTPServer):
    """Threaded HTTP(S) server holding the canned payloads."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler] = FeedHandler,
        tls: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(address, handler)
        self.requests: list[str] = []
        self.zip_bytes = build_zip()
        self.quiet = False
        if tls is not None:
            self.socket = tls.wrap_socket(self.socket, server_side=True)

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind's getfqdn() call: it can block on DNS in
        # a container and the value is never used.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port

    def record(self, path: str) -> None:
        self.requests.append(path)

    @property
    def scheme(self) -> str:
        return "https" if isinstance(self.socket, ssl.SSLSocket) else "http"

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"{self.scheme}://{host}:{port}"


def serve(
    host: str = "127.0.0.1",
    port: int = 9000,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    quiet: bool = False,
) -> MockFeedServer:
    """Create (but do not start) a feed server."""
    tls: ssl.SSLContext | None = None
    if tls_cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(tls_cert, tls_key)
    server = MockFeedServer((host, port), tls=tls)
    server.quiet = quiet
    return server


def start_in_thread(server: MockFeedServer) -> threading.Thread:
    """Run ``server.serve_forever`` on a daemon thread."""
    thread = threading.Thread(target=server.serve_forever, name="mock-feeds", daemon=True)
    thread.start()
    return thread


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Serve canned abuse.ch-style feeds for the Pillar integration tests."
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9000, help="plain HTTP port (0 disables)")
    parser.add_argument("--tls-port", type=int, default=0, help="HTTPS port (0 disables)")
    parser.add_argument("--tls-cert", help="PEM certificate for --tls-port")
    parser.add_argument("--tls-key", help="PEM private key for --tls-port")
    parser.add_argument("--quiet", action="store_true", help="do not log requests")
    args = parser.parse_args(argv)

    servers: list[MockFeedServer] = []
    if args.port:
        servers.append(serve(args.host, args.port, quiet=args.quiet))
    if args.tls_port:
        if not (args.tls_cert and args.tls_key):
            parser.error("--tls-port requires --tls-cert and --tls-key")
        servers.append(
            serve(
                args.host,
                args.tls_port,
                tls_cert=args.tls_cert,
                tls_key=args.tls_key,
                quiet=args.quiet,
            )
        )
    if not servers:
        parser.error("nothing to serve: pass --port and/or --tls-port")

    for server in servers:
        print(f"pillar mock feeds on {server.base_url}", file=sys.stderr, flush=True)
        start_in_thread(server)

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
