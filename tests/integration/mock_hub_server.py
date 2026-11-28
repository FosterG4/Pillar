"""Mock Pillar Hub for the integration tests.

Serves a **real, correctly signed snapshot** over HTTP, in exactly the layout the
published web root has, so the integration stack exercises the same code path
production does: fetch the channel pointer, verify the signature, check the part
hashes, stage, swap, import.

It replaced a mock abuse.ch feed server. Feeding the client raw upstream files is
no longer possible — there is no standalone feed mode — and the old mock could
never have caught the bugs that mattered, because it never produced a manifest or
a signature.

Layout served::

    /channels/stable.json                              {"latest": N, "manifest": ...}
    /snapshots/v000001-<ts>/manifest.json              signed, canonical JSON
    /snapshots/v000001-<ts>/manifest.sig               raw 64-byte ed25519
    /snapshots/v000001-<ts>/hashes.sha256.bin.zst      sorted 32-byte digests
    /snapshots/v000001-<ts>/iocs.jsonl.zst             compact IOC records
    /snapshots/v000001-<ts>/yara-rules.tar.zst         flat tar of .yar files
    /snapshots/v000001-<ts>/waf-rules.json             same schema as builtin.json
    /snapshots/v000001-<ts>/waf-rules.txt              C-extension line format
    /snapshots/v000001-<ts>/ml-supervised.json         seed model

The snapshot carries the EICAR SHA-256 so a sync makes the scanner detect the
fixture by hash, which is what the quarantine and WAF upload-check tests need.

The signing key is generated at start-up. The test stack pins the matching public
key through ``PILLAR_HUB_PUBKEYS``, so the client genuinely verifies rather than
trusting the network.

Nothing here is real malware: the only "malicious" content is the EICAR test
string and synthetic webshell text.

Standalone use::

    python mock_hub_server.py --port 9000
    curl http://127.0.0.1:9000/channels/stable.json

In-process use::

    hub = build_hub()
    server = serve(hub, port=0)
    start_in_thread(server)
    hub.public_key_b64   # pin this in the client
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import tarfile
import threading
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import zstandard

from pillar_common.bundle import (
    MANIFEST_FILE,
    SIGNATURE_FILE,
    PartInfo,
    build_manifest,
    dumps_manifest,
    public_key_b64,
    sign_manifest,
    snapshot_dir_name,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mock_feeds"

#: SHA-256 of the 68-byte EICAR test file. Carried in the snapshot so a sync
#: makes the scanner detect the fixture by hash.
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

#: Extra synthetic sha256 values the snapshot carries, so a test can prove the
#: packed hash list imports more than the one hash another test asserts on.
#: These are hex digests of fixed strings, not real malware.
MOCK_EXTRA_HASHES = (
    "3d504e1a13b4ef79caae55f3f352df1b1e18f5e231b85ef89785a16c6a540168",
    "739b6840c212ba5b41d9118c9b42d82967694daa10d8937654341ee8548afa20",
    "9f4ef81ea9f8a19600419fdf74bffb74b242ca70d7a449481ad78fad90e624be",
)

#: A second hash the WAF upload-check tests use as "known malware".
UPLOAD_SHA256 = hashlib.sha256(b"pillar-integration-upload-fixture").hexdigest()

#: An IOC the client should import and attribute to its original source.
MOCK_IOC_DOMAIN = "pillar-integration-c2.example.invalid"


def _zst(payload: bytes) -> bytes:
    return zstandard.ZstdCompressor().compress(payload)


def _yara_tar() -> bytes:
    """A flat tar of the mock YARA rule."""
    rule = (FIXTURES / "pillar_mock.yar").read_bytes()
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo(name="pillar_mock.yar")
        info.size = len(rule)
        tar.addfile(info, io.BytesIO(rule))
    return buffer.getvalue()


def _waf_rules() -> dict[str, Any]:
    """The shipped rule pack, so the client installs a realistic pack.

    Resolved relative to this file for the in-repo case and from the absolute
    copy the container image bakes in, so both layouts work.
    """
    candidates = [
        Path(__file__).resolve().parent.parent.parent / "waf" / "rules" / "builtin.json",
        Path("/app/waf/rules/builtin.json"),
    ]
    for builtin in candidates:
        try:
            return json.loads(builtin.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
    return {"version": 1, "rules": []}


def _waf_rules_txt(pack: dict[str, Any]) -> bytes:
    """Render the C extension's line format from the JSON pack."""
    lines = []
    for rule in pack.get("rules", []):
        targets = "+".join(rule.get("targets") or ["args"])
        lines.append(
            f"{rule['id']}|{rule.get('severity', 'medium')}|{targets}|{rule['pattern']}"
        )
    return ("\n".join(lines) + "\n").encode()


def _iocs() -> bytes:
    """Compact IOC records, the shape a real hub publishes."""
    records = [
        {"v": MOCK_IOC_DOMAIN, "t": "domain", "s": "urlhaus", "r": "mock"},
    ]
    return b"".join(json.dumps(r).encode() + b"\n" for r in records)


class MockHub:
    """A built, signed snapshot served from memory.

    The signing key is **deterministic** (derived from a fixed seed) so the
    public key is a known constant the compose file can pin in
    ``PILLAR_HUB_PUBKEYS``. A freshly generated key per start would force a
    volume handshake between containers for no benefit — and the point of the
    integration test is that the client really verifies a signature, which a
    fixed test key demonstrates just as well as a random one. It is a test key
    with no value anywhere else.
    """

    #: 32-byte seed for the test signing key. NOT a secret: it signs fixtures
    #: only, and the matching private key is derived in-process for the mock.
    _SEED = bytes(range(32))

    def __init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.private_key = Ed25519PrivateKey.from_private_bytes(self._SEED)
        self.public_key_b64 = public_key_b64(self.private_key)
        self.etag = '"mock-hub-v1"'
        self.files: dict[str, bytes] = {}
        self.snapshot_name = ""
        self.version = 1
        self._build()

    def _build(self) -> None:
        # Freshly created so the snapshot reads as current: a fixed past
        # created_at makes every snapshot "stale", and a test asserting on
        # staleness would then be asserting on the fixture's age rather than on
        # the client's logic.
        created_at = datetime.now(UTC).replace(microsecond=0)
        expires_at = created_at + timedelta(days=3650)
        self.snapshot_name = snapshot_dir_name(self.version, created_at)

        hashes = (
            [bytes.fromhex(EICAR_SHA256), bytes.fromhex(UPLOAD_SHA256)]
            + [bytes.fromhex(h) for h in MOCK_EXTRA_HASHES]
        )
        # The contract requires sorted, deduplicated digests.
        hash_blob = b"".join(sorted(set(hashes)))

        waf_json = _waf_rules()
        part_blobs: dict[str, bytes] = {
            "hashes.sha256": _zst(hash_blob),
            "iocs": _zst(_iocs()),
            "yara-rules": _zst(_yara_tar()),
            "waf-rules": json.dumps(waf_json).encode(),
            "waf-rules-c": _waf_rules_txt(waf_json),
            "ml-supervised": json.dumps({"version": 1, "samples": 0}).encode(),
        }
        filenames = {
            "hashes.sha256": "hashes.sha256.bin.zst",
            "iocs": "iocs.jsonl.zst",
            "yara-rules": "yara-rules.tar.zst",
            "waf-rules": "waf-rules.json",
            "waf-rules-c": "waf-rules.txt",
            "ml-supervised": "ml-supervised.json",
        }
        parts = {
            key: PartInfo(
                file=filenames[key],
                sha256=hashlib.sha256(blob).hexdigest(),
                size=len(blob),
                items=1,
            )
            for key, blob in part_blobs.items()
        }

        manifest = build_manifest(
            version=self.version,
            created_at=created_at,
            expires_at=expires_at,
            channel="stable",
            min_client_version="0.1.0",
            previous=None,
            parts=parts,
            sources={"mock": created_at.strftime("%Y-%m-%dT%H:%M:%SZ")},
            qa={"benign_corpus_files": 42, "benign_malicious_verdicts": 0},
        )
        manifest_bytes = dumps_manifest(manifest)
        signature = sign_manifest(manifest, self.private_key)

        prefix = f"snapshots/{self.snapshot_name}"
        self.files = {f"{prefix}/{MANIFEST_FILE}": manifest_bytes}
        self.files[f"{prefix}/{SIGNATURE_FILE}"] = signature
        for key, blob in part_blobs.items():
            self.files[f"{prefix}/{filenames[key]}"] = blob
        self.manifest_version = manifest.version

    @property
    def channel_pointer(self) -> bytes:
        return json.dumps(
            {
                "latest": self.manifest_version,
                "manifest": f"snapshots/{self.snapshot_name}/{MANIFEST_FILE}",
            }
        ).encode()

    def body_for(self, path: str) -> bytes | None:
        """Return the bytes for a request path, or None for a 404."""
        clean = path.strip("/")
        if clean == "channels/stable.json":
            return self.channel_pointer
        return self.files.get(clean)


class HubHandler(BaseHTTPRequestHandler):
    hub: MockHub

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        path = urlsplit(self.path).path
        if path.rstrip("/").endswith("/health"):
            self._send(HTTPStatus.OK, b"ok", "text/plain")
            return
        body = self.hub.body_for(path)
        if body is None:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
            return
        if path.endswith("channels/stable.json"):
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", self.hub.etag)
            self.end_headers()
            self.wfile.write(body)
            return
        self._send(HTTPStatus.OK, body, "application/octet-stream")

    def _send(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:  # noqa: D102 - silence the test log
        return


def serve(hub: MockHub, port: int = 9000, *, host: str = "0.0.0.0") -> ThreadingHTTPServer:  # noqa: S104
    handler = type("BoundHandler", (HubHandler,), {"hub": hub})
    server = ThreadingHTTPServer((host, port), handler)
    threading.current_thread().name = "mock-hub"
    return server


def start_in_thread(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve a mock Pillar Hub snapshot.")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--host", default="0.0.0.0")  # noqa: S104
    args = parser.parse_args()

    hub = MockHub()
    server = serve(hub, port=args.port, host=args.host)
    print(f"serving mock hub on http://{args.host}:{args.port}", flush=True)
    print(f"snapshot {hub.snapshot_name} (version {hub.manifest_version})", flush=True)
    print(f"PILLAR_HUB_PUBKEYS={hub.public_key_b64}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
