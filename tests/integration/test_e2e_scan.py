"""End-to-end scan tests: the CLI and the REST API over the fake cPanel tree.

The fixture tree under ``fixtures/cpanel_tree`` is seeded into the shared
``/home`` volume by the agent container, so both the CLI (inside the agent) and
``POST /scan`` (over HTTP) see the same files:

======================  ====================================================
File                    Expected verdict
======================  ====================================================
``alice/public_html/index.php``        clean
``alice/public_html/wp-config.php``    clean (credentials are not malware)
``alice/public_html/assets/app.js``    clean
``bob/public_html/shell.php``          malicious (YARA rule + heuristic agree)
``bob/public_html/index.php``          clean (one bad file does not taint a site)
``carol/public_html/eicar.txt``        clean until the intel sync, then malicious
``dave/public_html/.htaccess``         suspicious (single heuristic signal)
======================  ====================================================

Why ``.htaccess`` is *suspicious*, not malicious: a heuristic hit alone is a
signal, not a verdict. Policy requires at least two independent high-severity
signals (or a hash/YARA match) for MALICIOUS, and a ``.htaccess`` finding is
capped at SUSPICIOUS even then. That is deliberate — a single ``auto_prepend``
line is how a hijack looks, but it is also how a legitimate migration or
security header looks, and MALICIOUS means auto-quarantine in active mode.
``shell.php`` stays malicious because YARA *and* a heuristic both fire.
"""

from __future__ import annotations

import pytest
from conftest import (
    DOCROOT,
    parse_cli_scan,
    reasons_by_path,
    verdicts_by_path,
)

ALICE_INDEX = "/home/alice/public_html/index.php"
ALICE_WPCONFIG = "/home/alice/public_html/wp-config.php"
ALICE_JS = "/home/alice/public_html/assets/app.js"
BOB_SHELL = "/home/bob/public_html/shell.php"
BOB_INDEX = "/home/bob/public_html/index.php"
DAVE_HTACCESS = "/home/dave/public_html/.htaccess"

CLEAN_FILES = (ALICE_INDEX, ALICE_WPCONFIG, ALICE_JS, BOB_INDEX)
MALICIOUS_FILES = (BOB_SHELL,)
#: Rendered non-clean but NOT malicious, so the policy never quarantines it.
SUSPICIOUS_FILES = (DAVE_HTACCESS,)
REPORTED_FILES = MALICIOUS_FILES + SUSPICIOUS_FILES


@pytest.fixture()
def clean_findings(stack):
    """Start from an empty findings table for the fixture tree."""
    stack.clear_findings("/home/")
    yield
    stack.clear_findings("/home/")


class TestCliScan:
    def test_cli_scan_reports_expected_verdicts(self, stack, clean_findings):
        """``pillar scan /home`` flags the webshell and the hijacked .htaccess."""
        proc = stack.pillar("scan", "/home", check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output

        verdicts, counts = parse_cli_scan(output)

        # The CLI only prints non-clean results, so both the malicious file and
        # the suspicious one must be listed, and the clean ones must not be.
        for path in MALICIOUS_FILES:
            assert verdicts.get(path) == "malicious", f"{path} not reported malicious:\n{output}"
        for path in SUSPICIOUS_FILES:
            assert verdicts.get(path) == "suspicious", f"{path} not suspicious:\n{output}"
        for path in CLEAN_FILES:
            assert path not in verdicts, f"{path} was reported as {verdicts[path]}:\n{output}"

        assert counts["malicious"] == len(MALICIOUS_FILES), output
        assert counts["suspicious"] == len(SUSPICIOUS_FILES), output
        assert counts["clean"] >= len(CLEAN_FILES), output
        assert counts["clean"] + counts["suspicious"] + counts["malicious"] >= 8, output

    def test_cli_scan_explains_why_the_webshell_is_malicious(self, stack, clean_findings):
        """The verdict carries evidence: a YARA rule and a heuristic."""
        proc = stack.pillar("scan", BOB_SHELL, check=False)
        output = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
        assert proc.returncode == 0, output
        assert "[MALICIOUS" in output, output
        assert "YARA rule Webshell_PHP_Simple_Cmd" in output, output
        assert "PHP_SHELL_EXEC" in output, output

    def test_cli_scan_persists_findings(self, stack, clean_findings):
        """Every non-clean result is written to the findings database."""
        stack.pillar("scan", "/home", check=False)

        findings = stack.findings(limit=1000)
        by_path = {row["path"]: row for row in findings}

        for path in REPORTED_FILES:
            assert path in by_path, f"{path} was not persisted; got {sorted(by_path)}"
            assert by_path[path]["reasons"], "a persisted finding must carry reasons"
            assert by_path[path]["sha256"], "a persisted finding must carry the file hash"
            assert len(by_path[path]["sha256"]) == 64

        for path in MALICIOUS_FILES:
            assert by_path[path]["verdict"] == "malicious"
        for path in SUSPICIOUS_FILES:
            assert by_path[path]["verdict"] == "suspicious"

        for path in CLEAN_FILES:
            assert path not in by_path, f"clean file {path} was persisted as a finding"

    def test_cli_scan_detect_only_does_not_touch_the_file(self, stack, clean_findings):
        """The default mode is detect-only: the webshell stays on disk."""
        before = stack.home.sha256("bob/public_html/shell.php")
        stack.pillar("scan", BOB_SHELL, check=False)
        assert stack.home.exists("bob/public_html/shell.php")
        assert stack.home.sha256("bob/public_html/shell.php") == before


class TestApiScan:
    def test_api_scan_matches_the_cli_verdicts(self, stack, clean_findings):
        """``POST /scan`` returns the same per-file verdicts as the CLI."""
        response = stack.scan("/home")
        verdicts = verdicts_by_path(response)

        for path in MALICIOUS_FILES:
            assert verdicts.get(path) == "malicious", f"{path}: {verdicts.get(path)}"
        for path in SUSPICIOUS_FILES:
            assert verdicts.get(path) == "suspicious", f"{path}: {verdicts.get(path)}"
        for path in CLEAN_FILES:
            assert verdicts.get(path) == "clean", f"{path}: {verdicts.get(path)}"

        assert response["scanned"] == len(response["results"])
        assert sum(response["counts"].values()) == response["scanned"]

    def test_api_scan_reports_yara_and_heuristic_evidence(self, stack, clean_findings):
        """The API exposes the rule ids behind a malicious verdict."""
        response = stack.scan(BOB_SHELL)
        assert response["scanned"] == 1
        row = response["results"][0]
        assert row["verdict"] == "malicious"
        assert "Webshell_PHP_Simple_Cmd" in row["yara_rules"]
        assert "PHP_SHELL_EXEC" in row["heuristic_hits"]
        assert reasons_by_path(response)[BOB_SHELL]

    def test_api_scan_of_a_single_clean_file(self, stack, clean_findings):
        """A clean file yields a clean verdict and no reasons."""
        response = stack.scan(ALICE_WPCONFIG)
        assert response["counts"] == {"clean": 1, "suspicious": 0, "malicious": 0}
        assert response["results"][0]["reasons"] == []

    def test_api_scan_does_not_quarantine_in_detect_only_mode(self, stack, clean_findings):
        """``mode=detect-only`` never moves a file, even for a malicious verdict."""
        before = stack.home.sha256("bob/public_html/shell.php")
        response = stack.scan(BOB_SHELL, mode="detect-only")
        assert response["results"][0]["verdict"] == "malicious"
        assert stack.home.exists("bob/public_html/shell.php")
        assert stack.home.sha256("bob/public_html/shell.php") == before

    def test_api_scan_of_the_web_root_the_php_container_serves(self, stack, clean_findings):
        """The docroot the PHP container serves is scannable through the API."""
        response = stack.scan(DOCROOT)
        verdicts = verdicts_by_path(response)
        assert verdicts[ALICE_INDEX] == "clean"
        assert verdicts[ALICE_WPCONFIG] == "clean"
