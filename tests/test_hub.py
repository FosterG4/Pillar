"""Tests for the Pillar Hub client (H4).

These build real signed snapshots with the vendored ``pillar_common.bundle``
library and serve them from a mock transport, so the signature path is
exercised for real rather than mocked out. That matters: the whole point of a
hub is that a client refuses a bundle it cannot verify.

Acceptance criteria covered here (see PILLAR-HUB-AGENTS.md §10):
  1. a client with no abuse.ch keys detects a seeded hash after one sync;
  2. a tampered / replayed / expired / wrongly-signed bundle is rejected and
     the previous snapshot stays active;
  3. an unreachable hub degrades to "stale" without breaking anything;
  4. a rule change reaches a running client without a restart;
  6. standalone mode is unchanged;
  7. no secret appears in a log line.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from pillar.config import Settings
from pillar.intel.cache import IntelCache
from pillar.intel.hub import HubClient
from pillar.intel.scheduler import IntelScheduler
from pillar_common.bundle import (
    MANIFEST_FILE,
    SIGNATURE_FILE,
    build_manifest,
    dumps_manifest,
    generate_keypair,
    public_key_b64,
    sign_manifest,
)

pytest.importorskip("zstandard")
import zstandard  # noqa: E402

SHA_SEED = hashlib.sha256(b"pillar-hub-test-malware").hexdigest()
SHA_OTHER = hashlib.sha256(b"another-sample").hexdigest()


# ---------------------------------------------------------------------------
# Snapshot builder
# ---------------------------------------------------------------------------


class Snapshot:
    """A signed snapshot laid out as the hub publishes it."""

    def __init__(
        self,
        version: int,
        *,
        hashes: list[str],
        yara_rules: dict[str, str] | None = None,
        waf_rules: dict | None = None,
        created_at: datetime | None = None,
        expires_at: datetime | None = None,
        channel: str = "stable",
        sources: dict[str, str] | None = None,
    ) -> None:
        self.version = version
        self.created_at = created_at or datetime.now(UTC).replace(microsecond=0)
        self.expires_at = expires_at or (self.created_at + timedelta(days=7))
        self.channel = channel
        self.hashes = hashes
        self.yara_rules = yara_rules or {}
        self.waf_rules = waf_rules or {"version": 1, "rules": []}
        self.sources = sources or {"malwarebazaar": self.created_at.isoformat()}
        stamp = self.created_at.strftime("%Y%m%dT%H%M%SZ")
        self.name = f"v{version:06d}-{stamp}"
        self.files: dict[str, bytes] = {}
        self.manifest_bytes = b""
        self.signature = b""

    # -- part encoders -------------------------------------------------

    @staticmethod
    def _zst(data: bytes) -> bytes:
        return zstandard.ZstdCompressor(level=1).compress(data)

    @staticmethod
    def _sha_bin(values: list[str]) -> bytes:
        return b"".join(bytes.fromhex(v) for v in sorted(set(values)))

    def _yara_tar(self) -> bytes:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            for name, body in self.yara_rules.items():
                blob = body.encode()
                info = tarfile.TarInfo(name)
                info.size = len(blob)
                tar.addfile(info, io.BytesIO(blob))
        return self._zst(raw.getvalue())

    def build(self, key) -> Snapshot:  # noqa: ANN001
        parts: dict[str, bytes] = {
            "hashes.sha256": self._zst(self._sha_bin(self.hashes)),
            "iocs": self._zst(b""),
            "yara-rules": self._yara_tar(),
            "waf-rules": json.dumps(self.waf_rules).encode(),
            "waf-rules-c": b"",
            "ml-supervised": json.dumps({"version": 1, "samples": 0}).encode(),
        }
        files = {
            "hashes.sha256": "hashes.sha256.bin.zst",
            "iocs": "iocs.jsonl.zst",
            "yara-rules": "yara-rules.tar.zst",
            "waf-rules": "waf-rules.json",
            "waf-rules-c": "waf-rules.txt",
            "ml-supervised": "ml-supervised.json",
        }
        from pillar_common.bundle import PartInfo

        part_info = {
            key_name: PartInfo(
                file=files[key_name],
                sha256=hashlib.sha256(blob).hexdigest(),
                size=len(blob),
                items=len(self.hashes) if key_name == "hashes.sha256" else 0,
            )
            for key_name, blob in parts.items()
        }
        manifest = build_manifest(
            version=self.version,
            created_at=self.created_at,
            expires_at=self.expires_at,
            channel=self.channel,
            min_client_version="0.1.0",
            previous=None,
            parts=part_info,
            sources=self.sources,
            qa={
                "benign_corpus_files": 42,
                "benign_malicious_verdicts": 0,
                "builder_version": "0.1.0",
                "rule_count": len(self.yara_rules),
                "skipped_count": 0,
            },
        )
        self.manifest_bytes = dumps_manifest(manifest)
        self.signature = sign_manifest(manifest, key)
        self.files = {files[k]: v for k, v in parts.items()}
        self.files[MANIFEST_FILE] = self.manifest_bytes
        self.files[SIGNATURE_FILE] = self.signature
        return self


class FakeHub:
    """Serves snapshots the way the real published web root does."""

    def __init__(self, base_path: str = "pillar") -> None:
        self.snapshots: dict[str, Snapshot] = {}
        self.pointer: dict | None = None
        self.requests: list[str] = []
        self.offline = False
        self.base_path = base_path

    def _strip_base(self, path: str) -> str:
        """Remove the hub_url's path prefix, as the real web root does."""
        prefix = self.base_path.strip("/")
        if prefix and path.startswith(prefix + "/"):
            return path[len(prefix) + 1 :]
        return path

    def publish(self, snapshot: Snapshot, *, tamper: str | None = None) -> None:
        """Add a snapshot and point the channel at it.

        Args:
            snapshot: The signed snapshot to serve.
            tamper: Optional mutation applied to served bytes: ``"hash"``,
                ``"signature"``, ``"size"`` or ``"manifest"``.
        """
        files = dict(snapshot.files)
        if tamper == "hash":
            name = "hashes.sha256.bin.zst"
            files[name] = files[name][:-3] + b"\x00\x00\x00"
        elif tamper == "signature":
            files[SIGNATURE_FILE] = bytes(64)
        elif tamper == "size":
            name = "hashes.sha256.bin.zst"
            files[name] = files[name] + b"extra"
        elif tamper == "manifest":
            raw = json.loads(snapshot.manifest_bytes)
            raw["version"] = raw["version"] + 1000
            files[MANIFEST_FILE] = json.dumps(raw).encode()
        self.snapshots[snapshot.name] = type("S", (), {"files": files})()
        self.pointer = {
            "version": snapshot.version,
            "snapshot": snapshot.name,
            "channel": snapshot.channel,
        }

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.offline:
            raise httpx.ConnectError("hub is down", request=request)
        path = self._strip_base(request.url.path.lstrip("/"))
        self.requests.append(path)
        if path.startswith("channels/"):
            etag = f'"v{(self.pointer or {}).get("version", 0)}"'
            if request.headers.get("If-None-Match") == etag and self.pointer:
                return httpx.Response(304, headers={"ETag": etag})
            if not self.pointer:
                return httpx.Response(404)
            return httpx.Response(200, json=self.pointer, headers={"ETag": etag})
        # Path shape: snapshots/<name>/<file>
        prefix = "snapshots/"
        if not path.startswith(prefix):
            return httpx.Response(404)
        remainder = path[len(prefix) :]
        name, _, filename = remainder.partition("/")
        snap = self.snapshots.get(name)
        if snap is None:
            return httpx.Response(404)
        body = snap.files.get(filename)
        if body is None:
            return httpx.Response(404)
        return httpx.Response(200, content=body)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handler))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def key():
    return generate_keypair()


@pytest.fixture()
def pubkey(key) -> list:  # noqa: ANN001
    from pillar_common.bundle import load_public_keys

    return load_public_keys(public_key_b64(key))


@pytest.fixture()
def cache(tmp_path: Path):
    c = IntelCache(tmp_path / "intel.db")
    yield c
    c.close()


@pytest.fixture()
def hub(tmp_path: Path, cache, pubkey) -> tuple[HubClient, FakeHub, Path]:
    fake = FakeHub()
    client = HubClient(
        cache,
        fake.client(),
        hub_url="https://hub.test/pillar",
        public_keys=pubkey,
        state_dir=tmp_path,
        # The poll floor exists so the scheduler cannot hammer the hub; tests
        # deliberately sync twice in a row, so it is disabled here.
        min_interval_floor=0,
    )
    return client, fake, tmp_path


# ---------------------------------------------------------------------------
# 1. A client with no upstream keys detects a seeded hash
# ---------------------------------------------------------------------------


def test_sync_imports_hashes_from_a_signed_snapshot(hub, key, cache) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.publish(Snapshot(1, hashes=[SHA_SEED, SHA_OTHER]).build(key))

    written = client.sync(min_interval=0)

    assert written > 0
    found = cache.lookup_hash(SHA_SEED)
    assert found is not None
    assert client.installed_version == 1
    assert client.active_snapshot is not None


def test_detection_works_with_no_abuse_ch_keys(tmp_path: Path, key, pubkey) -> None:
    """Acceptance criterion 1: hub mode needs no upstream credentials."""
    settings = Settings(
        state_dir=tmp_path,
        intel_source="hub",
        hub_url="https://hub.test/pillar",
        hub_pubkeys=public_key_b64(key),
        _env_file=None,
    )
    assert settings.malwarebazaar_auth_key.get_secret_value() == ""
    assert settings.otx_api_key.get_secret_value() == ""
    scheduler = IntelScheduler(settings, IntelCache(tmp_path / "i.db"))
    assert [name for name, _ in scheduler._jobs()] == ["hub"]


# ---------------------------------------------------------------------------
# 2. Rejection: tampered, replayed, expired, wrongly signed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("tamper", ["hash", "signature", "size", "manifest"])
def test_tampered_bundle_is_rejected(hub, key, tamper, cache) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))
    assert client.sync(min_interval=0) > 0
    active_before = client.active_snapshot
    version_before = client.installed_version

    # A second, newer snapshot, corrupted in transit.
    fake.publish(Snapshot(2, hashes=[SHA_OTHER]).build(key), tamper=tamper)
    result = client.sync(min_interval=0)

    assert result == -1, f"{tamper} bundle should be rejected"
    assert client.installed_version == version_before
    assert client.active_snapshot == active_before
    # The first snapshot's indicator must still be there.
    assert cache.lookup_hash(SHA_SEED) is not None


def test_wrongly_signed_bundle_is_rejected(hub, pubkey) -> None:  # noqa: ANN001
    """A valid manifest signed by an unpinned key must not be accepted."""
    client, fake, _ = hub
    attacker = generate_keypair()
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(attacker))

    assert client.sync(min_interval=0) == -1
    assert client.installed_version == 0


def test_expired_bundle_is_rejected(hub, key) -> None:  # noqa: ANN001
    client, fake, _ = hub
    created = datetime.now(UTC) - timedelta(days=30)
    snapshot = Snapshot(
        1,
        hashes=[SHA_SEED],
        created_at=created,
        expires_at=created + timedelta(days=1),
    ).build(key)
    fake.publish(snapshot)

    assert client.sync(min_interval=0) == -1
    assert client.installed_version == 0


def test_rollback_to_an_older_version_is_rejected(hub, key) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.publish(Snapshot(5, hashes=[SHA_SEED]).build(key))
    assert client.sync(min_interval=0) > 0

    fake.publish(Snapshot(4, hashes=[SHA_OTHER]).build(key))
    assert client.sync(min_interval=0) == -1
    assert client.installed_version == 5


def test_client_newer_than_min_client_version_is_required(hub, key) -> None:  # noqa: ANN001
    """A snapshot demanding a newer client than this one must be refused."""
    client, fake, _ = hub
    snapshot = Snapshot(1, hashes=[SHA_SEED]).build(key)
    # Rewrite the manifest with an impossible min_client_version and re-sign.
    raw = json.loads(snapshot.manifest_bytes)
    raw["min_client_version"] = "99.0.0"
    from pillar_common.bundle import load_manifest
    from pillar_common.bundle import sign_manifest as resign

    manifest = load_manifest(json.dumps(raw).encode())
    snapshot.manifest_bytes = dumps_manifest(manifest)
    snapshot.signature = resign(manifest, key)
    snapshot.files[MANIFEST_FILE] = snapshot.manifest_bytes
    snapshot.files[SIGNATURE_FILE] = snapshot.signature
    fake.publish(snapshot)

    assert client.sync(min_interval=0) == -1
    assert client.installed_version == 0


# ---------------------------------------------------------------------------
# 3. Hub unreachable: stale, not broken
# ---------------------------------------------------------------------------


def test_unreachable_hub_returns_minus_one_and_keeps_working(hub, key, cache) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))
    assert client.sync(min_interval=0) > 0

    fake.offline = True
    assert client.sync(min_interval=0) == -1

    # Everything keeps working off the last good snapshot.
    assert client.installed_version == 1
    assert cache.lookup_hash(SHA_SEED) is not None
    health = client.health()
    assert health["installed"] is True


def test_health_reports_staleness(hub, key) -> None:  # noqa: ANN001
    client, fake, _ = hub
    created = datetime.now(UTC) - timedelta(hours=100)
    fake.publish(
        Snapshot(
            1,
            hashes=[SHA_SEED],
            created_at=created,
            expires_at=created + timedelta(days=30),
        ).build(key)
    )
    client.sync(min_interval=0)

    health = client.health()
    assert health["installed"] is True
    assert health["stale"] is True, health
    assert health["age_hours"] and health["age_hours"] > 72


def test_unchanged_channel_is_not_downloaded_twice(hub, key) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))
    client.sync(min_interval=0)
    before = len(fake.requests)

    # Second poll: the channel pointer 304s, no parts are fetched.
    client.sync(min_interval=0)
    after = fake.requests[before:]
    assert all("snapshots/" not in p for p in after), after


# ---------------------------------------------------------------------------
# 4. Removals propagate (the cache used to be append-only)
# ---------------------------------------------------------------------------


def test_a_withdrawn_hash_is_removed_from_the_cache(hub, key, cache) -> None:  # noqa: ANN001
    """A takedown must reach the client, or a false positive lives forever."""
    client, fake, _ = hub
    fake.publish(Snapshot(1, hashes=[SHA_SEED, SHA_OTHER]).build(key))
    client.sync(min_interval=0)
    assert cache.lookup_hash(SHA_OTHER) is not None

    # Newer snapshot no longer lists SHA_OTHER.
    fake.publish(Snapshot(2, hashes=[SHA_SEED]).build(key))
    client.sync(min_interval=0)

    assert cache.lookup_hash(SHA_SEED) is not None
    assert cache.lookup_hash(SHA_OTHER) is None, "withdrawn hash still in the cache"
    assert cache.counts_by_source().get("malwarebazaar", 0) == 1


# ---------------------------------------------------------------------------
# 5. WAF rules and the YARA pack land where the agent looks
# ---------------------------------------------------------------------------


def test_waf_rules_and_model_are_installed(hub, key, tmp_path) -> None:  # noqa: ANN001
    client, fake, _ = hub
    waf = {
        "version": 1,
        "rules": [
            {
                "id": "PILLAR-TEST-1",
                "description": "test rule",
                "pattern": "evil",
                "targets": ["params"],
                "severity": "high",
                "action": "block",
            }
        ],
    }
    fake.publish(
        Snapshot(
            1,
            hashes=[SHA_SEED],
            waf_rules=waf,
            yara_rules={"pillar_rule.yar": "rule Pillar_Test { condition: true }"},
        ).build(key)
    )
    assert client.sync(min_interval=0) > 0

    installed = tmp_path / "waf-rules" / "builtin.json"
    assert installed.is_file()
    assert json.loads(installed.read_text())["rules"][0]["id"] == "PILLAR-TEST-1"
    yara = tmp_path / "yara-rules" / "pillar_rule.yar"
    assert yara.is_file()
    assert "Pillar_Test" in yara.read_text()
    assert (tmp_path / "ml" / "supervised.json").is_file()


def test_hostile_yara_archive_member_is_not_written(hub, key, tmp_path) -> None:  # noqa: ANN001
    """A traversal name in the pack must not escape the rules directory."""
    client, fake, _ = hub
    escape = "../../../../tmp/pillar-escaped.yar"
    fake.publish(
        Snapshot(
            1,
            hashes=[SHA_SEED],
            yara_rules={"ok.yar": "rule A { condition: true }", escape: "rule B { condition: false }"},
        ).build(key)
    )
    client.sync(min_interval=0)

    assert (tmp_path / "yara-rules" / "ok.yar").is_file()
    assert not Path("/tmp/pillar-escaped.yar").exists()


# ---------------------------------------------------------------------------
# 6. Standalone mode unchanged
# ---------------------------------------------------------------------------


def test_standalone_mode_builds_no_hub_client(tmp_path: Path) -> None:
    settings = Settings(state_dir=tmp_path, _env_file=None)
    assert settings.intel_source == "standalone"
    scheduler = IntelScheduler(settings, IntelCache(tmp_path / "i.db"))
    assert scheduler.hub is None
    assert "hub" not in [name for name, _ in scheduler._jobs()]


def test_hub_mode_without_keys_is_disabled_not_half_enabled(tmp_path: Path) -> None:
    """A hub with no pinned key must not silently trust the network."""
    settings = Settings(
        state_dir=tmp_path, intel_source="hub", hub_url="https://hub.test/x", _env_file=None
    )
    assert settings.hub_enabled is False
    scheduler = IntelScheduler(settings, IntelCache(tmp_path / "i.db"))
    assert scheduler.hub is None


# ---------------------------------------------------------------------------
# 7. No secret in the logs
# ---------------------------------------------------------------------------


def test_the_hub_token_never_appears_in_a_log_line(caplog, hub, key) -> None:  # noqa: ANN001
    secret = "test-token-not-a-real-credential-0000"
    client, fake, _ = hub
    client._token = secret
    fake.publish(Snapshot(1, hashes=[SHA_SEED]).build(key))
    with caplog.at_level("DEBUG"):
        client.sync(min_interval=0)
        fake.offline = True
        client.sync(min_interval=0)

    combined = "\n".join(record.getMessage() for record in caplog.records)
    assert secret not in combined


def test_sync_never_raises(hub, key) -> None:  # noqa: ANN001
    """The job is called by a scheduler that must survive any failure."""
    client, fake, _ = hub

    class Exploding:
        def get(self, *_a, **_k):
            raise RuntimeError("boom")

    client._http = Exploding()  # type: ignore[assignment]
    assert client.sync(min_interval=0) == -1


def test_snapshot_name_traversal_is_refused(hub, key) -> None:  # noqa: ANN001
    client, fake, _ = hub
    fake.pointer = {"version": 1, "snapshot": "../../etc", "channel": "stable"}
    assert client.sync(min_interval=0) == -1
