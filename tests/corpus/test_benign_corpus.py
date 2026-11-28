"""The benign corpus: 40+ real-world snippets that must never be MALICIOUS.

This is the test the repo was missing.  A ``high`` heuristic hit makes the scan
pipeline return ``Verdict.MALICIOUS``, and in active mode MALICIOUS means the
remediation stack quarantines the file.  On a live cPanel server every one of
these files exists: WordPress core, a theme, a plugin, the Google Tag Manager
snippet, a domain-migration ``.htaccess``, a nightly backup script.  Flagging
any of them is an outage, not a detection.

The corpus lives in ``tests/corpus/benign/`` as data files rather than inline
strings so they stay readable and reviewable as the real-world snippets they
are.  Every file is synthetic and benign -- no malware, no real credentials
(see AGENTS.md).

What is asserted:

1. **No MALICIOUS-driving hit** for any file in the corpus.  This is the
   contract that matters: ``report.malicious`` must be ``False``, i.e. no
   active ``high`` severity hit.
2. The cleaner's ``detect_injections`` finds nothing to excise in them either
   (it reuses the high-severity rules, so a corpus file that trips one would be
   silently rewritten by ``pillar clean``).
3. A few specific regressions from P0-4 are pinned by name, so a future rule
   edit that re-introduces them fails with a message that says which real-world
   input broke.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pillar.remediation.cleaner import detect_injections
from pillar.scanner.heuristics import (
    KIND_CONFIG,
    KIND_INJECTION,
    HeuristicHit,
    scan_content,
    scan_file,
)

CORPUS_DIR = Path(__file__).parent / "benign"

#: Data files in the corpus.  Kept as an explicit count so deleting samples to
#: make a new rule pass is a test failure rather than a silent shrink.
MIN_CORPUS_SIZE = 30


def _corpus_files() -> list[Path]:
    if not CORPUS_DIR.is_dir():
        return []
    return sorted(p for p in CORPUS_DIR.iterdir() if p.is_file())


CORPUS_FILES = _corpus_files()
CORPUS_IDS = [p.name for p in CORPUS_FILES]


class TestCorpusIsWellFormed:
    def test_corpus_directory_exists(self):
        assert CORPUS_DIR.is_dir(), f"missing benign corpus directory: {CORPUS_DIR}"

    def test_corpus_has_enough_samples(self):
        assert len(CORPUS_FILES) >= MIN_CORPUS_SIZE, (
            f"the benign corpus has {len(CORPUS_FILES)} files; the P0-4 test needs "
            f"at least {MIN_CORPUS_SIZE} realistic samples"
        )

    def test_corpus_covers_every_required_category(self):
        """The corpus must cover the categories the P0-4 report names."""
        names = {p.name.lower() for p in CORPUS_FILES}
        required = {
            "wordpress core/config": "wordpress-",
            "theme": "theme",
            "plugin": "plugin-",
            "analytics/GTM": "analytics-",
            "htaccess migration": "htaccess-",
            "backup/maintenance shell": "shell-",
            "CDN includes": "assets-",
            "PHP config": "php-config-",
            "cron": "cron-",
        }
        missing = [
            label
            for label, prefix in required.items()
            if not any(prefix in name for name in names)
        ]
        assert missing == [], f"corpus is missing categories: {missing}"

    @pytest.mark.parametrize("path", CORPUS_FILES, ids=CORPUS_IDS)
    def test_corpus_files_are_not_empty(self, path: Path):
        assert path.read_text(encoding="utf-8", errors="replace").strip(), (
            f"{path.name} is empty; an empty sample proves nothing"
        )


class TestNoMALICIOUSInBenignCorpus:
    """The gate: no benign file may produce a MALICIOUS-driving hit."""

    @pytest.mark.parametrize("path", CORPUS_FILES, ids=CORPUS_IDS)
    def test_no_high_severity_hit(self, path: Path):
        content = path.read_text(encoding="utf-8", errors="replace")
        report = scan_content(str(path), content)
        high = [(h.rule_id, h.severity) for h in report.hits if h.severity == "high"]
        assert high == [], (
            f"{path.name} drives MALICIOUS (auto-quarantine in active mode) via {high}; "
            f"all hits were {[(h.rule_id, h.severity) for h in report.hits]}"
        )

    @pytest.mark.parametrize("path", CORPUS_FILES, ids=CORPUS_IDS)
    def test_report_is_not_malicious(self, path: Path):
        content = path.read_text(encoding="utf-8", errors="replace")
        report = scan_content(str(path), content)
        assert report.malicious is False, f"{path.name}: {report.high_hits}"
        assert report.max_severity != "high", f"{path.name} max_severity=high"

    @pytest.mark.parametrize("path", CORPUS_FILES, ids=CORPUS_IDS)
    def test_scan_file_agrees_with_scan_content(self, path: Path):
        """The on-disk path (what the pipeline uses) must reach the same verdict."""
        report = scan_file(str(path))
        assert report.malicious is False, f"{path.name}: {report.high_hits}"

    @pytest.mark.parametrize("path", CORPUS_FILES, ids=CORPUS_IDS)
    def test_cleaner_would_not_rewrite_a_benign_file(self, path: Path):
        """``pillar clean`` must not excise anything from a legitimate file.

        ``detect_injections`` reuses the high-severity rules verbatim, so this
        is the same contract as above viewed from the remediation side: a
        benign file must never be silently rewritten.
        """
        content = path.read_text(encoding="utf-8", errors="replace")
        injections = detect_injections(content)
        assert injections == [], (
            f"{path.name} would be rewritten by the cleaner: "
            f"{[(i.rule_id, i.snippet) for i in injections]}"
        )


class TestKnownFalsePositivesStayFixed:
    """The three P0-4 reproductions, pinned individually."""

    def test_google_tag_manager_noscript_iframe_in_html(self):
        """A GTM ``<noscript>`` iframe is height=0/width=0 by design."""
        snippet = (
            '<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-ABC123"'
            ' height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>'
        )
        for name in ("page.html", "page.htm", "gtm.js"):
            report = scan_content(name, snippet)
            assert report.hits == [], f"{name}: {[(h.rule_id, h.severity) for h in report.hits]}"

    def test_google_tag_manager_noscript_iframe_in_php_template(self):
        """The same snippet inside a PHP footer is equally legitimate."""
        snippet = (
            "<?php if ( ! defined( 'ABSPATH' ) ) { exit; } ?>\n"
            '<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-ABC123"'
            ' height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>'
        )
        report = scan_content("footer.php", snippet)
        assert report.malicious is False, report.high_hits

    def test_htaccess_domain_migration_is_config_not_malicious(self):
        rule = "RewriteRule ^old/(.*)$ https://newsite.example/$1 [R=301,L]"
        report = scan_content(".htaccess", rule)
        assert report.malicious is False, report.high_hits
        assert report.max_severity == "medium"
        migration = [h for h in report.hits if h.rule_id == "HTACCESS_REWRITE_MIGRATION"]
        assert len(migration) == 1
        assert migration[0].kind == KIND_CONFIG, (
            "a host-name rewrite must be exposed as a configuration rewrite so the "
            "policy layer alerts instead of silently excising the line"
        )

    def test_backup_shell_script_is_not_cron_webdir_exec(self):
        """``rm -rf /var/tmp/work/old;`` in a backup script is maintenance."""
        script = (
            "#!/bin/bash\n"
            "set -euo pipefail\n"
            "rm -rf /var/tmp/work/old;\n"
            'tar czf /var/tmp/work/backup.tgz /home/alice/public_html\n'
        )
        report = scan_content("/home/alice/bin/nightly-backup.sh", script)
        assert report.hits == [], f"{[(h.rule_id, h.severity) for h in report.hits]}"
        assert report.max_severity == "low"

    def test_cron_rule_still_fires_on_actual_crontab_content(self):
        """Restricting the rule must not disarm it: a real crontab still matches."""
        report = scan_content("/var/spool/cron/alice", "* * * * * /home/alice/public_html/x/run.sh")
        rule_ids = [h.rule_id for h in report.hits]
        assert "CRON_WEBDIR_EXEC" in rule_ids
        # ... and it is no longer a MALICIOUS-driving single hit.
        assert report.malicious is False


class TestHitShape:
    def test_kind_has_a_default_so_old_constructors_keep_working(self):
        hit = HeuristicHit(rule_id="X", description="d", severity="high")
        assert hit.kind == KIND_INJECTION
        assert hit.kind in {KIND_INJECTION, KIND_CONFIG}

    def test_kinds_are_limited_to_the_documented_set(self):
        content = "RewriteRule ^a$ https://example.com/$1 [R=301]\n"
        report = scan_content(".htaccess", content)
        from pillar.scanner.heuristics import KINDS

        for hit in report.hits:
            assert hit.kind in KINDS, f"{hit.rule_id} has undocumented kind {hit.kind!r}"

    def test_report_helpers(self):
        report = scan_content(
            "shell.php",
            "<?php eval(base64_decode($_POST['a'])); system($_GET['b']); ?>",
        )
        assert report.malicious is True
        assert len(report.high_hits) == len(report.hits)
        assert report.kinds == {KIND_INJECTION}
