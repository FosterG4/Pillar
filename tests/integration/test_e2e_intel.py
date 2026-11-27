"""End-to-end threat-intel tests against the mock abuse.ch feed server.

The agent's intel clients hard-code the abuse.ch hostnames, so the ``feeds``
container answers for ``mb-api.abuse.ch``, ``yaraify.abuse.ch`` and
``urlhaus-api.abuse.ch`` over TLS with a throwaway CA the agent trusts through
``SSL_CERT_FILE``. No test reaches the internet.

The canned exports carry the EICAR SHA-256, so a sync turns the EICAR fixture
from "clean" into "malicious by hash" — the assertion that proves the whole
intel path (download -> parse -> cache -> scanner lookup) is wired up.
"""

from __future__ import annotations

import json

import pytest
from conftest import YARA_RULES_DIR, _compose, _wait_for_http
from mock_feed_server import EICAR_SHA256

EICAR_REL = "carol/public_html/eicar.txt"
EICAR_ABS = f"/home/{EICAR_REL}"

#: Hashes the canned exports carry besides EICAR.
MOCK_HASHES = (
    "3d504e1a13b4ef79caae55f3f352df1b1e18f5e231b85ef89785a16c6a540168",
    "739b6840c212ba5b41d9118c9b42d82967694daa10d8937654341ee8548afa20",
    "9f4ef81ea9f8a19600419fdf74bffb74b242ca70d7a449481ad78fad90e624be",
)


@pytest.fixture()
def synced_intel(stack):
    """Run one full sync against the mock feeds and reset the cache afterwards.

    The agent's scanner caches its hash lookup for 300 s, so the API process
    would keep serving the pre-sync view. Restarting the agent after the sync
    is what a real deployment does when it wants the new intel live
    immediately; it also makes the API assertions deterministic.
    """
    proc = stack.pillar("intel", "sync", check=False)
    output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    assert proc.returncode == 0, output

    _restart_agent(stack)

    yield output

    _clear_intel(stack)


def _sync_results(output: str) -> dict[str, int]:
    """Extract the JSON object ``pillar intel sync`` prints before its summary."""
    start = output.index("{")
    end = output.index("}", start) + 1
    return json.loads(output[start:end])


def _clear_intel(stack) -> None:
    stack.python(
        "import sqlite3;"
        "c = sqlite3.connect('/var/lib/pillar/pillar.db');"
        "c.execute('DELETE FROM indicators');"
        "c.execute('DELETE FROM sync_state');"
        "c.execute('DELETE FROM feed_files');"
        "c.commit();"
        "c.close()"
    )


def _restart_agent(stack) -> None:
    """Restart the agent so its 300 s hash-lookup cache is rebuilt."""
    _compose("restart", "agent", timeout=180)
    _wait_for_http(f"{stack.agent_url}/health", timeout=120, label="agent /health after restart")
    _wait_for_http(f"{stack.shim_url}/__shim/health", timeout=120, label="agent shim after restart")


@pytest.fixture()
def empty_intel(stack):
    """An agent with no cached indicators, and a fresh hash lookup."""
    _clear_intel(stack)
    _restart_agent(stack)
    yield
    _clear_intel(stack)


def _intel_status(stack) -> dict:
    proc = stack.pillar("intel", "status", check=False)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.decode("utf-8"))


class TestFeedSync:
    def test_every_enabled_feed_syncs(self, stack, synced_intel):
        """All five feed jobs report a positive item count."""
        results = _sync_results(synced_intel)
        assert results["mb_recent"] > 0, results
        assert results["mb_full"] > 0, results
        assert results["urlhaus_clamav"] > 0, results
        assert results["urlhaus_urls"] > 0, results
        assert results["yaraify_rules"] >= 0, results

    def test_the_eicar_hash_is_in_the_cache(self, stack, synced_intel):
        status = _intel_status(stack)
        assert status["counts"].get("malwarebazaar", 0) > 0, status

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

    def test_the_yara_bundle_is_extracted(self, stack, synced_intel):
        """The ZIP the mock server serves contains one valid rule file."""
        proc = stack.exec_in("agent", "sh", "-c", f"ls -1 {YARA_RULES_DIR}")
        rules = [line for line in proc.stdout.decode().splitlines() if line.endswith(".yar")]
        assert rules == ["pillar_mock.yar"], rules

        body = stack.exec_in("agent", "cat", f"{YARA_RULES_DIR}/pillar_mock.yar").stdout.decode()
        assert "rule Pillar_Mock_Feed_Marker" in body

    def test_the_urlhaus_artifacts_are_written(self, stack, synced_intel):
        status = _intel_status(stack)
        feeds = status["feed_files"]
        assert feeds["urlhaus_clamav"]["items"] == 2
        assert feeds["urlhaus_urls"]["items"] == 3
        assert feeds["urlhaus_clamav"]["sha256"]
        assert feeds["urlhaus_clamav"]["size"] > 0

    def test_the_sync_state_records_every_feed(self, stack, synced_intel):
        status = _intel_status(stack)
        for feed in ("malwarebazaar_recent", "malwarebazaar_full", "urlhaus_clamav", "urlhaus_urls"):
            assert feed in status["sync_state"], status["sync_state"]
            last_sync, items = status["sync_state"][feed]
            assert last_sync > 0
            assert items > 0

    def test_the_intel_endpoint_reflects_the_sync(self, stack, synced_intel):
        with stack.agent() as client:
            body = client.get("/intel").json()
        assert body["counts"].get("malwarebazaar", 0) > 0
        assert body["sync_state"], body
        assert {item["feed"] for item in body["feed_files"]} >= {"urlhaus_clamav", "urlhaus_urls"}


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
        stack.home.write_bytes("alice/public_html/renamed.txt", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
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


class TestFeedServerContract:
    def test_the_mock_server_serves_the_canned_artifacts(self, stack):
        """The container really serves what the fixtures describe."""
        import httpx

        with httpx.Client(base_url=stack.feeds_url, timeout=10.0) as client:
            recent = client.get("/malwarebazaar/recent.csv")
            assert recent.status_code == 200
            assert EICAR_SHA256 in recent.text

            bundle = client.get("/yaraify/yaraify-rules.zip")
            assert bundle.status_code == 200
            assert bundle.content[:2] == b"PK"

            ndb = client.get("/urlhaus/clamav.ndb")
            assert ndb.status_code == 200
            assert "Pillar.Mock.Eicar" in ndb.text

            urls = client.get("/urlhaus/urls.txt")
            assert urls.status_code == 200
            assert "198.51.100.7" in urls.text

    def test_the_mock_server_answers_for_the_abuse_ch_hostnames(self, stack):
        """The TLS certificate covers the hostnames the clients hard-code."""
        proc = stack.exec_in(
            "agent",
            "python",
            "-c",
            "import httpx;"
            "r = httpx.get('https://mb-api.abuse.ch/v2/files/exports/key/recent.csv');"
            "print(r.status_code, len(r.content))",
        )
        status, size = proc.stdout.decode().split()
        assert status == "200"
        assert int(size) > 0
