"""Versioned-prefix reverse proxy and WAF event sink for the integration stack.

Two gaps in the current agent make the PHP sensor's non-rule paths untestable
end to end:

* the sensor calls the agent under ``/api/v1/...`` (``/api/v1/waf/inspect``),
  while the FastAPI app serves the unversioned paths (``/waf/inspect``);
* the sensor reports blocks to ``POST /waf/event``, which the agent does not
  implement yet.

This shim runs next to the agent and closes both gaps without touching the
product code:

* ``/api/v1/<rest>`` is proxied to ``<upstream>/<rest>``.
* ``POST /waf/event`` and ``POST /api/v1/waf/event`` are written into the
  agent's own ``waf_events`` table, so ``GET /waf/events`` on the agent returns
  them. They are also appended to a JSONL file for debugging.
* ``GET /__shim/health`` is the container healthcheck.
* Everything else is proxied verbatim.

It is a test harness, not part of the product.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

#: Paths the sensor posts WAF events to.
EVENT_PATHS = ("/waf/event", "/api/v1/waf/event")

#: Prefix the sensor and the cPanel plugins use.
VERSION_PREFIX = "/api/v1"

#: Headers forwarded to the upstream agent.
FORWARDED_HEADERS = ("Authorization", "Content-Type", "Accept")

#: Same DDL as ``pillar.findings_db``; created only if the agent has not yet.
_WAF_EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS waf_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    client_ip TEXT,
    vhost TEXT,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT
);
"""


def _action_for(rule_id: str, severity: str) -> str:
    """Infer the action from what the sensor reported.

    The sensor's event payloads carry no ``action`` field, and its ``severity``
    reflects the *recommendation* (``high`` when the agent said block), not
    whether the request was actually blocked. The only unambiguous signal is
    ``PILLAR_BLOCK``, which the sensor emits from its block path and nowhere
    else. So:

    * ``PILLAR_BLOCK`` -> ``block``;
    * every other report -> ``monitor`` (the hit was logged).

    A blocked request therefore leaves both a ``PILLAR_<RULE>`` monitor row and
    a ``PILLAR_BLOCK`` block row, which is exactly what the sensor emits.
    """
    del severity  # the sensor reports the recommendation, not the action taken
    return "block" if rule_id == "PILLAR_BLOCK" else "monitor"


class ShimHandler(BaseHTTPRequestHandler):
    """Records WAF events and proxies everything else to the agent."""

    server_version = "PillarAgentShim/1.0"
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def do_DELETE(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        self._handle()

    def _handle(self) -> None:
        path = urlsplit(self.path).path

        if path == "/__shim/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return
        if path == "/__shim/events":
            if self.command == "DELETE":
                self.server.clear_events()  # type: ignore[attr-defined]
                self._send_json(HTTPStatus.OK, {"cleared": True})
            else:
                events = self.server.read_events()  # type: ignore[attr-defined]
                self._send_json(HTTPStatus.OK, {"count": len(events), "events": events})
            return
        if path in EVENT_PATHS and self.command == "POST":
            self._record_event()
            return

        if path == VERSION_PREFIX or path.startswith(VERSION_PREFIX + "/"):
            self._proxy(path[len(VERSION_PREFIX) :] or "/")
            return
        self._proxy(path)

    def _record_event(self) -> None:
        body = self._read_body()
        try:
            payload = json.loads(body) if body else {}
        except json.JSONDecodeError:
            payload = {"raw": body.decode("utf-8", errors="replace")}
        if not isinstance(payload, dict):
            payload = {"raw": payload}
        self.server.append_event(payload)  # type: ignore[attr-defined]
        self._send_json(HTTPStatus.OK, {"ok": True})

    def _proxy(self, target_path: str) -> None:
        body = self._read_body()
        url = self.server.upstream + target_path  # type: ignore[attr-defined]
        request = urllib.request.Request(url, data=body or None, method=self.command)
        for header in FORWARDED_HEADERS:
            value = self.headers.get(header)
            if value:
                request.add_header(header, value)

        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read()
                status = response.status
                content_type = response.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as exc:
            payload = exc.read()
            status = exc.code
            content_type = (
                exc.headers.get("Content-Type", "application/json")
                if exc.headers
                else "application/json"
            )
        except (urllib.error.URLError, OSError) as exc:
            payload = json.dumps({"detail": f"shim upstream error: {exc}"}).encode("utf-8")
            status = HTTPStatus.BAD_GATEWAY
            content_type = "application/json"

        self._send(status, payload, content_type)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return b""
        return self.rfile.read(length) if length > 0 else b""

    def _send_json(self, status: int, data: object) -> None:
        payload = json.dumps(data).encode("utf-8") + b"\n"
        self._send(status, payload, "application/json")

    def _send(self, status: int, payload: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - API
        if getattr(self.server, "quiet", False):
            return
        sys.stderr.write(f"[agent-shim] {self.address_string()} {format % args}\n")


class ShimServer(ThreadingHTTPServer):
    """Threaded proxy that persists WAF events into the agent's database."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        upstream: str,
        db_path: Path,
        events_path: Path,
        handler: type[BaseHTTPRequestHandler] = ShimHandler,
    ) -> None:
        super().__init__(address, handler)
        self.upstream = upstream.rstrip("/")
        self.db_path = db_path
        self.events_path = events_path
        self.quiet = False
        self._lock = threading.Lock()
        self.events_path.parent.mkdir(parents=True, exist_ok=True)

    # --- event persistence ---

    def append_event(self, event: dict) -> None:
        with self._lock:
            with self.events_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event) + "\n")
            self._insert_event(event)

    def _insert_event(self, event: dict) -> None:
        rule_id = str(event.get("rule") or event.get("rule_id") or "PILLAR_UNKNOWN")
        severity = str(event.get("severity") or "")
        action = str(event.get("action") or "") or _action_for(rule_id, severity)
        detail_parts = [
            part
            for part in (severity, str(event.get("detail") or ""), str(event.get("uri") or ""))
            if part
        ]
        try:
            connection = sqlite3.connect(self.db_path, timeout=10)
        except sqlite3.Error as exc:
            sys.stderr.write(f"[agent-shim] cannot open {self.db_path}: {exc}\n")
            return
        try:
            connection.executescript(_WAF_EVENTS_DDL)
            connection.execute(
                "INSERT INTO waf_events (ts, client_ip, vhost, rule_id, action, detail)"
                " VALUES (strftime('%s','now'), ?, ?, ?, ?, ?)",
                (
                    event.get("ip") or None,
                    event.get("vhost") or None,
                    rule_id,
                    action,
                    " ".join(detail_parts) or None,
                ),
            )
            connection.commit()
        except sqlite3.Error as exc:
            sys.stderr.write(f"[agent-shim] cannot record event: {exc}\n")
        finally:
            connection.close()

    def read_events(self) -> list[dict]:
        with self._lock:
            if not self.events_path.is_file():
                return []
            events: list[dict] = []
            for line in self.events_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            return events

    def clear_events(self) -> None:
        with self._lock:
            self.events_path.write_text("", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Proxy the Pillar agent under /api/v1 and record WAF events."
    )
    parser.add_argument("--listen", default="0.0.0.0:8411", help="host:port to bind")
    parser.add_argument("--upstream", default="http://127.0.0.1:8410", help="agent base URL")
    parser.add_argument(
        "--db",
        default="/var/lib/pillar/pillar.db",
        help="agent findings database that receives waf_events rows",
    )
    parser.add_argument(
        "--events",
        default="/var/log/pillar/agent-waf-events.jsonl",
        help="JSONL file mirroring the recorded events",
    )
    parser.add_argument("--quiet", action="store_true", help="do not log requests")
    args = parser.parse_args(argv)

    host, _, port_text = args.listen.rpartition(":")
    if not host:
        host = "0.0.0.0"
    server = ShimServer((host, int(port_text)), args.upstream, Path(args.db), Path(args.events))
    server.quiet = args.quiet
    print(
        f"pillar agent shim on http://{host}:{port_text} -> {server.upstream}",
        file=sys.stderr,
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
