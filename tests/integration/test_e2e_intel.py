"""End-to-end threat-intel tests against the mock Pillar Hub.

The ``feeds`` container is now a mock **hub**: it serves a real, correctly signed
snapshot on plain HTTP. The agent verifies the ed25519 signature against the key
pinned in ``PILLAR_HUB_PUBKEYS``, checks every part's SHA-256, stages and swaps.
No test reaches the internet, and there are no feed credentials anywhere — a
Pillar server holds none.

The snapshot carries the EICAR SHA-256, so a sync turns the EICAR fixture from
"clean" into "malicious by hash" — the assertion that proves the whole intel path
(verified download -> cache -> scanner lookup) is wired end to end.
"""

from __future__ import annotations

import json

import pytest
from conftest import YARA_RULES_DIR, _compose, _wait_for_http
from mock_hub_server import EICAR_SHA256, MOCK_EXTRA_HASHES

EICAR_REL = "carol/public_html/eicar.txt"
EICAR_ABS = f"/home/{EICAR_REL}"

#: The 68-byte EICAR test file. Its sha256 is EICAR_SHA256, which is what the
#: snapshot carries; the scanner must match on content, wherever the file lives.
EICAR_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

#: Hashes the mock snapshot carries besides EICAR. The single source of truth is
#: the hub fixture, so the two cannot drift.
MOCK_HASHES = MOCK_EXTRA_HASHES


@pytest.fixture()
def synced_intel(stack):
    """Run one full sync against the mock hub.

    The agent's scanner caches its hash lookup for 300 s, so the API process
    would keep serving the pre-sync view. Restarting the agent after the sync
    is what a real deployment does when it wants the new intel live
    immediately; it also makes the API assertions deterministic.

    No cleanup: other test modules (quarantine, WAF upload checking) need intel
    to be present, and a fixture that wipes shared cache state leaves them
    failing depending on test order. Only ``empty_intel`` removes it, and it
    puts it back through this same sync.
    """
    yield _ensure_synced(stack)


def _ensure_synced(stack) -> str:
    """Sync from the hub and restart the agent so the lookup is rebuilt."""
    proc = stack.pillar("intel", "sync", check=False)
    output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    assert proc.returncode == 0, output
    _restart_agent(stack)
    return output


def _sync_results(output: str) -> dict[str, int]:
    """Extract the JSON object ``pillar intel sync`` prints before its summary."""
    start = output.index("{")
    end = output.index("}", start) + 1
    return json.loads(output[start:end])


def _intel_status(stack) -> dict:  # noqa: ANN001
    proc = stack.pillar("intel", "status", check=False)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return json.loads(proc.stdout.decode("utf-8", "replace"))


def _clear_intel(stack) -> None:
    """Forget the imported intel, including which snapshot is installed.

    Deleting only the database rows is not enough: the hub client decides
    whether to re-import by comparing the channel's version against the version
    of the **active snapshot on disk**. Left in place, the next sync sees
    "already at version 1" and does nothing, so every later test that needs
    intel fails depending on test order. Removing the snapshot state and the
    cached ETag makes the next sync a real install.
    """
    stack.python(
        "import sqlite3;"
        "c = sqlite3.connect('/var/lib/pillar/pillar.db');"
        "c.execute('DELETE FROM indicators');"
        "c.execute('DELETE FROM sync_state');"
        "c.execute('DELETE FROM feed_files');"
        "c.commit();"
        "c.close()"
    )
    stack.exec_in(
        "agent",
        "sh",
        "-c",
        # Snapshot directories, the active pointer and the cached ETag: all of
        # it has to go for the hub client to consider itself unconfigured.
        "rm -rf /var/lib/pillar/hub/snapshots /var/lib/pillar/hub/*.etag "
        "/var/lib/pillar/hub/staging; "
        "rm -f /var/lib/pillar/hub/active 2>/dev/null; true",
        check=False,
    )


def _restart_agent(stack) -> None:
    """Restart the agent so its 300 s hash-lookup cache is rebuilt."""
    _compose("restart", "agent", timeout=180)
    _wait_for_http(f"{stack.agent_url}/health", timeout=120, label="agent /health after restart")


@pytest.fixture()
def empty_intel(stack):
    """No indicators at all, so a hash lookup cannot match.

    Clears the cache, proves the file is clean, then re-syncs on teardown so a
    later module sees intel again — wiping shared state and leaving it wiped is
    what made the quarantine and WAF suites fail on test order.
    """
    _clear_intel(stack)
    _restart_agent(stack)
    yield
    _ensure_synced(stack)


class TestHubSync:
    def test_every_sync_job_reports_a_positive_item_count(self, stack, synced_intel):
        """There is exactly one sync job now, and it imported something."""
        results = _sync_results(synced_intel)
        assert set(results) == {"hub"}, results
        assert results["hub"] > 0, results

    def test_the_eicar_hash_is_in_the_cache(self, stack, synced_intel):
        status = _intel_status(stack)
        assert status["counts"], status

        proc = stack.python(
            "import sqlite3;"
            "c = sqlite3.connect('/var/lib/pillar/pillar.db');"
            "print(c.execute('SELECT COUNT(*) FROM indicators WHERE value = ?',"
            f" ('{EICAR_SHA256}',)).fetchone()[0])"
        )
        assert proc.stdout.decode().strip() == "1", "the EICAR hash must be cached"

    def test_the_other_mock_hashes_are_cached(self, stack, synced_intel):
        proc = stack.python(
            "import sqlite3;"
            "c = sqlite3.connect('/var/lib/pillar/pillar.db');"
            "print(','.join(sorted(r[0] for r in c.execute("
            "'SELECT value FROM indicators WHERE itype = \"sha256\"').fetchall())))"
        )
        cached = set(proc.stdout.decode().strip().split(","))
        for value in MOCK_HASHES:
            assert value in cached, f"{value} missing from {sorted(cached)}"

    def test_the_yara_pack_is_installed(self, stack, synced_intel):
        """The snapshot's rule pack is live, and it replaced the directory."""
        proc = stack.exec_in("agent", "sh", "-c", f"ls -1 {YARA_RULES_DIR}")
        rules = [line for line in proc.stdout.decode().splitlines() if line.endswith(".yar")]
        assert rules == ["pillar_mock.yar"], rules

        body = stack.exec_in("agent", "cat", f"{YARA_RULES_DIR}/pillar_mock.yar").stdout.decode()
        assert "rule Pillar_Mock_Feed_Marker" in body

    def test_every_installed_artifact_is_recorded(self, stack, synced_intel):
        """``GET /intel`` and the WHM page build their table from these rows."""
        status = _intel_status(stack)
        feeds = status["feed_files"]
        for name in ("hub_waf_rules", "hub_waf_rules_c", "hub_ml_model", "hub_yara_rules"):
            assert name in feeds, f"{name} was installed but not recorded: {sorted(feeds)}"
            assert feeds[name]["sha256"], f"{name} records no checksum"
            assert feeds[name]["size"] > 0, f"{name} records no size"

    def test_the_sync_state_records_the_hub(self, stack, synced_intel):
        status = _intel_status(stack)
        assert "hub" in status["sync_state"], status["sync_state"]
        last_sync, items = status["sync_state"]["hub"]
        assert last_sync > 0
        assert items > 0

    def test_the_intel_endpoint_reflects_the_sync(self, stack, synced_intel):
        with stack.agent() as client:
            body = client.get("/intel").json()
        assert body["counts"], body
        assert body["sync_state"], body
        # The four snapshot artifacts, not the per-feed names that no longer exist.
        assert {item["feed"] for item in body["feed_files"]} >= {"hub_waf_rules"}

    def test_the_hub_health_reports_a_fresh_snapshot(self, stack, synced_intel):
        """Staleness must be visible to an operator, not just computed."""
        status = _intel_status(stack)
        health = status["hub_health"]
        assert health["installed"] is True, health
        assert health["version"] >= 1, health
        assert health["stale"] is False, health
        assert health["age_hours"] is not None and health["age_hours"] < 24, health


class TestDetectionByHash:
    def test_eicar_is_clean_before_the_sync(self, stack, empty_intel):
        """Without intel the EICAR file matches no hash and no rule."""
        response = stack.scan(EICAR_ABS)
        assert response["results"][0]["verdict"] == "clean", response["results"][0]

    def test_eicar_is_detected_by_hash_after_the_sync(self, stack, synced_intel):
        response = stack.scan(EICAR_ABS)
        row = response["results"][0]
        assert row["verdict"] == "malicious", row
        assert any("known-bad hash" in reason for reason in row["reasons"]), row["reasons"]
        assert any("sha256" in reason for reason in row["reasons"]), row["reasons"]

    def test_the_cli_reports_the_hash_match(self, stack, synced_intel):
        proc = stack.pillar("scan", EICAR_ABS, check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output
        assert "[MALICIOUS" in output, output
        assert "known-bad hash (sha256) in threat intel" in output, output

    def test_a_file_with_a_cached_hash_is_detected_anywhere(self, stack, synced_intel):
        """The hash lookup is content-based, not path-based."""
        stack.home.write_bytes("alice/public_html/renamed.txt", EICAR_BYTES)
        try:
            response = stack.scan("/home/alice/public_html/renamed.txt")
            assert response["results"][0]["verdict"] == "malicious"
        finally:
            stack.home.remove("alice/public_html/renamed.txt")

    def test_the_finding_is_persisted_with_the_hash(self, stack, synced_intel):
        stack.clear_findings(EICAR_ABS)
        stack.scan(EICAR_ABS)
        findings = [row for row in stack.findings(limit=1000) if row["path"] == EICAR_ABS]
        assert findings, "the hash detection must be persisted"
        assert findings[0]["verdict"] == "malicious"
        assert findings[0]["sha256"] == EICAR_SHA256
        stack.clear_findings(EICAR_ABS)


class TestHubServerContract:
    """The mock hub must serve what the frozen contract says a hub publishes.

    These are the checks the old mock *feed* server could never have made: it
    produced no manifest and no signature, so a contract or verification bug
    could never have been caught by it even in principle.
    """

    def test_the_channel_pointer_has_the_contract_shape(self, stack):
        import httpx

        with httpx.Client(base_url=stack.feeds_url, timeout=10.0) as client:
            pointer = client.get("/channels/stable.json")
        assert pointer.status_code == 200
        body = pointer.json()
        assert set(body) == {"latest", "manifest"}, body
        assert body["manifest"].startswith("snapshots/")
        assert body["manifest"].endswith("/manifest.json")
        assert isinstance(body["latest"], int) and body["latest"] >= 1

    def test_the_manifest_verifies_against_the_key_the_agent_pins(self, stack):
        """Proves the served bytes really match the pinned key."""
        import httpx

        from pillar_common.bundle import load_public_keys, verify_manifest

        with httpx.Client(base_url=stack.feeds_url, timeout=10.0) as client:
            manifest_path = client.get("/channels/stable.json").json()["manifest"]
            base = manifest_path.rsplit("/", 1)[0]
            raw = client.get(f"/{manifest_path}").content
            sig = client.get(f"/{base}/manifest.sig").content

        proc = stack.exec_in(
            "agent", "python", "-c",
            "import os; print(os.environ['PILLAR_HUB_PUBKEYS'])",
        )
        pinned = proc.stdout.decode().strip()
        assert pinned, "the agent must have a pinned hub public key"

        manifest = verify_manifest(raw, sig, load_public_keys(pinned))
        assert manifest.version >= 1
        assert "hashes.sha256" in manifest.parts

    def test_every_required_part_is_present_and_hashed(self, stack):
        import httpx

        with httpx.Client(base_url=stack.feeds_url, timeout=10.0) as client:
            manifest_path = client.get("/channels/stable.json").json()["manifest"]
            manifest = client.get(f"/{manifest_path}").json()

        required = {
            "hashes.sha256",
            "iocs",
            "yara-rules",
            "waf-rules",
            "waf-rules-c",
            "ml-supervised",
        }
        assert required <= set(manifest["parts"]), sorted(manifest["parts"])
        for key, part in manifest["parts"].items():
            assert set(part) == {"file", "sha256", "size", "items"}, (key, part)
            assert len(part["sha256"]) == 64, (key, part)

    def test_the_waf_rules_part_uses_the_shipped_schema(self, stack):
        """The hub's WAF rules use the same schema as waf/rules/builtin.json."""
        import httpx

        with httpx.Client(base_url=stack.feeds_url, timeout=10.0) as client:
            manifest_path = client.get("/channels/stable.json").json()["manifest"]
            base = manifest_path.rsplit("/", 1)[0]
            pack = client.get(f"/{base}/waf-rules.json").json()

        assert pack["rules"], pack
        assert all("id" in rule and "pattern" in rule for rule in pack["rules"])
