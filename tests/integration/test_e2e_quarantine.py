"""End-to-end quarantine tests: quarantine -> vault -> restore round-trip.

The agent and the PHP container share the ``/home`` volume, so a file the agent
quarantines really does disappear from the web root the PHP server serves. The
tests assert all three legs:

1. the file is gone from the web root;
2. it is present in the vault, with the original bytes and a metadata record;
3. restoring it puts the exact original bytes back.
"""

from __future__ import annotations

import json

import pytest
from conftest import QUARANTINE_DIR
from mock_feed_server import EICAR_SHA256

#: A webshell that the cleaner CAN repair in place. Kept so the suite can prove
#: the difference: a cleanable file is cleaned, not quarantined.
WEBSHELL = """<?php
// Synthetic webshell written by the Pillar integration test.
if (isset($_GET['cmd'])) {
    echo shell_exec($_GET['cmd']);
}
"""

#: The 68-byte EICAR test file. It is malicious by *hash* only — no PHP span to
#: excise — so the policy engine cannot clean it and quarantine is the correct
#: outcome. This is the fixture the quarantine round-trip uses: with a cleanable
#: sample the file is now repaired in place (P0-2), and asserting "quarantined"
#: would be testing the old buggy order.
EICAR_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# The PHP server's docroot is /home/alice/public_html (PILLAR_DOCROOT in
# docker-compose.yml), so the "is it served?" assertions must use that account.
SHELL_REL = "alice/public_html/test-shell.php"
SHELL_ABS = f"/home/{SHELL_REL}"

#: An uncleanable malicious file, in the same web root as the shell above.
UNREPAIRABLE_REL = "alice/public_html/eicar-upload.txt"
UNREPAIRABLE_ABS = f"/home/{UNREPAIRABLE_REL}"


@pytest.fixture()
def eicar_intel(stack):
    """Sync the canned feeds so the agent's cache knows the EICAR hash.

    Quarantine reads the intel cache through the scanner's hash lookup, so
    without this the EICAR fixture scans as clean and nothing is quarantined.
    """
    proc = stack.pillar("intel", "sync", check=False)
    output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    assert proc.returncode == 0, output
    return EICAR_SHA256


@pytest.fixture()
def unreparable(stack, eicar_intel):
    """Write a malicious file the cleaner cannot repair, so quarantine applies."""
    stack.home.write_bytes(UNREPAIRABLE_REL, EICAR_BYTES)
    yield UNREPAIRABLE_ABS
    stack.home.remove(UNREPAIRABLE_REL)


@pytest.fixture()
def webshell(stack):
    """A cleanable webshell: the cleaner repairs it, quarantine must NOT fire."""
    stack.home.write_text(SHELL_REL, WEBSHELL)
    yield SHELL_ABS
    stack.home.remove(SHELL_REL)


@pytest.fixture()
def clean_quarantine(stack):
    """Remove quarantine records and vault contents created by earlier tests."""
    stack.python(
        "import sqlite3, shutil;"
        f"c = sqlite3.connect('/var/lib/pillar/pillar.db');"
        "c.execute('DELETE FROM quarantine');"
        "c.commit();"
        "c.close();"
        f"shutil.rmtree({QUARANTINE_DIR!r}, ignore_errors=True)"
    )
    yield
    stack.python(
        "import sqlite3, shutil;"
        f"c = sqlite3.connect('/var/lib/pillar/pillar.db');"
        "c.execute('DELETE FROM quarantine');"
        "c.commit();"
        "c.close();"
        f"shutil.rmtree({QUARANTINE_DIR!r}, ignore_errors=True)"
    )


def _vault_files(stack) -> list[str]:
    """Every non-metadata file in the vault, as absolute paths."""
    proc = stack.exec_in("agent", "sh", "-c", f"find {QUARANTINE_DIR} -type f ! -name '*.meta.json'")
    return [line for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]


class TestQuarantineRoundTrip:
    def test_quarantine_moves_the_file_out_of_the_web_root(
        self, stack, unreparable, clean_quarantine
    ):
        original_sha = stack.home.sha256(UNREPAIRABLE_REL)
        assert stack.home.exists(UNREPAIRABLE_REL)

        proc = stack.pillar("scan", unreparable, "--mode", "active", check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output
        assert "quarantined" in output.lower(), output

        assert not stack.home.exists(UNREPAIRABLE_REL), "the file must be gone from the web root"

        vault = _vault_files(stack)
        assert len(vault) == 1, vault
        assert stack.exec_in("agent", "sha256sum", vault[0]).stdout.decode().split()[0] == original_sha

    def test_the_vault_record_carries_the_metadata(self, stack, unreparable, clean_quarantine):
        stack.pillar("scan", unreparable, "--mode", "active", check=False)

        records = stack.quarantine_records()
        assert len(records) == 1, records
        record = records[0]
        assert record["original_path"] == unreparable
        assert record["verdict"] == "malicious"
        assert record["reasons"]
        assert record["restored_at"] is None
        assert record["quarantined_at"] > 0
        assert record["sha256"] == stack.exec_in(
            "agent", "sha256sum", record["quarantine_path"]
        ).stdout.decode().split()[0]

        meta = json.loads(stack.exec_in("agent", "cat", f"{record['quarantine_path']}.meta.json").stdout)
        assert meta["id"] == record["id"]
        assert meta["original_path"] == unreparable

    def test_the_quarantined_file_is_not_readable(self, stack, unreparable, clean_quarantine):
        """The vault chmods the payload 000 so it cannot be executed in place."""
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record = stack.quarantine_records()[0]
        mode = stack.exec_in("agent", "stat", "-c", "%a", record["quarantine_path"]).stdout.decode().strip()
        assert mode == "0", f"expected mode 000, got {mode}"

    def test_restore_puts_the_exact_bytes_back(self, stack, unreparable, clean_quarantine):
        original_sha = stack.home.sha256(UNREPAIRABLE_REL)
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record = stack.quarantine_records()[0]

        proc = stack.pillar("quarantine", "restore", record["id"], check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output
        assert "Restored to" in output, output

        assert stack.home.exists(UNREPAIRABLE_REL), "restore must put the file back"
        assert stack.home.sha256(UNREPAIRABLE_REL) == original_sha
        assert stack.home.read_text(UNREPAIRABLE_REL) == EICAR_BYTES.decode("utf-8")

    def test_restore_marks_the_record_and_clears_the_vault(
        self, stack, unreparable, clean_quarantine
    ):
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record = stack.quarantine_records()[0]
        stack.pillar("quarantine", "restore", record["id"], check=False)

        assert stack.quarantine_records() == [], "a restored record must leave the active list"
        restored = stack.quarantine_records(include_restored=True)
        assert len(restored) == 1
        assert restored[0]["restored_at"] is not None
        assert _vault_files(stack) == [], "the vault payload must be gone after restore"

    def test_restoring_twice_is_refused(self, stack, unreparable, clean_quarantine):
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record = stack.quarantine_records()[0]
        stack.pillar("quarantine", "restore", record["id"], check=False)

        proc = stack.pillar("quarantine", "restore", record["id"], check=False)
        assert proc.returncode != 0
        assert b"already restored" in proc.stderr + proc.stdout

    def test_restoring_an_unknown_id_is_refused(self, stack, clean_quarantine):
        proc = stack.pillar("quarantine", "restore", "deadbeefdeadbeef", check=False)
        assert proc.returncode != 0
        assert b"unknown quarantine record" in proc.stderr + proc.stdout


class TestQuarantineOverTheApi:
    def test_the_api_lists_and_restores(self, stack, unreparable, clean_quarantine):
        original_sha = stack.home.sha256(UNREPAIRABLE_REL)
        stack.pillar("scan", unreparable, "--mode", "active", check=False)

        with stack.agent() as client:
            listing = client.get("/quarantine").json()
            assert listing["count"] == 1
            record_id = listing["records"][0]["id"]

            response = client.post(f"/quarantine/{record_id}/restore")
            assert response.status_code == 200
            assert response.json()["restored_to"] == unreparable

        assert stack.home.sha256(UNREPAIRABLE_REL) == original_sha

    def test_restoring_an_unknown_id_is_404(self, agent):
        assert agent.post("/quarantine/nope/restore").status_code == 404

    def test_restoring_twice_is_409(self, stack, unreparable, clean_quarantine):
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record_id = stack.quarantine_records()[0]["id"]

        with stack.agent() as client:
            assert client.post(f"/quarantine/{record_id}/restore").status_code == 200
            assert client.post(f"/quarantine/{record_id}/restore").status_code == 409


class TestQuarantineIsVisibleToTheWebServer:
    def test_the_php_server_cannot_serve_a_quarantined_file(
        self, stack, unreparable, clean_quarantine
    ):
        """The shared volume means the web root really loses the file."""
        assert stack.home.exists(UNREPAIRABLE_REL)
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        assert not stack.home.exists(UNREPAIRABLE_REL)

        with stack.php() as client:
            response = client.get("/eicar-upload.txt")
        # The router answers 200 with served=null for a path that is not a file.
        assert response.status_code == 200
        assert response.json()["served"] is None

    def test_the_php_server_serves_the_file_again_after_restore(
        self, stack, unreparable, clean_quarantine
    ):
        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        record_id = stack.quarantine_records()[0]["id"]
        stack.pillar("quarantine", "restore", record_id, check=False)

        with stack.php() as client:
            response = client.get("/eicar-upload.txt")
        assert response.status_code == 200
        assert response.json()["served"] == "eicar-upload.txt"


class TestQuarantineIntegrity:
    def test_the_recorded_hash_matches_the_original_bytes(self, stack, unreparable, clean_quarantine):
        expected = EICAR_SHA256
        assert stack.home.sha256(UNREPAIRABLE_REL) == expected

        stack.pillar("scan", unreparable, "--mode", "active", check=False)
        assert stack.quarantine_records()[0]["sha256"] == expected

    def test_a_clean_file_is_never_quarantined(self, stack, clean_quarantine):
        proc = stack.pillar("scan", "/home/alice/public_html/index.php", "--mode", "active", check=False)
        assert proc.returncode == 0
        assert stack.quarantine_records() == []
        assert stack.home.exists("alice/public_html/index.php")


class TestCleanBeforeQuarantine:
    """P0-2 regression: repair in place, quarantine only as a fallback.

    Before this was fixed, the policy engine quarantined first and then tried to
    clean a path that no longer existed, so a repairable file was deleted from
    the web root while the log claimed a successful clean.
    """

    def test_a_repairable_webshell_is_cleaned_not_quarantined(
        self, stack, webshell, clean_quarantine
    ):
        proc = stack.pillar("scan", webshell, "--mode", "active", check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output

        # The file must still exist: it was repaired, not removed.
        assert stack.home.exists(SHELL_REL), (
            "a repairable file was removed instead of cleaned:\n" + output
        )
        # ...and the injected call must be gone.
        cleaned = stack.home.read_text(SHELL_REL)
        assert "shell_exec($_GET['cmd'])" not in cleaned, cleaned
        # No vault record: quarantine is the fallback, not the first step.
        assert stack.quarantine_records() == [], output
