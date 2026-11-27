"""Tests for pillar.remediation.cleaner (injection excision).

Note on span granularity: the scanner's PHP_EVAL_CHAIN rule matches the
``eval(<decoder>(`` prefix of an obfuscated chain, so ``detect_injections``
returns exactly that match span — excision removes precisely what the
heuristic matched, never more.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from pillar.remediation.cleaner import CleanResult, Injection, InjectionCleaner, detect_injections

EVAL_MATCH = "eval(gzinflate("  # exact PHP_EVAL_CHAIN match span
PHP_CLEAN = b"<?php echo 'clean'; ?>\n"
PHP_TAIL = b"\n<?php echo 'tail'; ?>\n"
PHP_INJECTED = PHP_CLEAN + EVAL_MATCH.encode() + PHP_TAIL


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="surrogateescape")


class TestDetectInjections:
    def test_finds_eval_chain_span(self):
        raw = b"<?php " + EVAL_MATCH.encode() + b"base64_decode('AAAA')); ?>"
        hits = detect_injections(_decode(raw))
        assert len(hits) == 1
        hit = hits[0]
        assert hit.rule_id == "PHP_EVAL_CHAIN"
        assert hit.snippet == EVAL_MATCH
        assert raw[hit.start_offset : hit.end_offset] == EVAL_MATCH.encode()

    def test_offsets_are_byte_offsets(self):
        # A multi-byte character before the injection must not shift the span.
        content = "é" + EVAL_MATCH
        raw = content.encode("utf-8", errors="surrogateescape")
        hits = detect_injections(content)
        assert len(hits) == 1
        assert hits[0].start_offset == 2
        assert raw[hits[0].start_offset : hits[0].end_offset] == EVAL_MATCH.encode()

    def test_multiple_rules_sorted_and_non_overlapping(self):
        content = "system($_GET['c']); eval(gzinflate("
        hits = detect_injections(content)
        assert [h.rule_id for h in hits] == ["PHP_SHELL_EXEC", "PHP_EVAL_CHAIN"]
        assert [h.start_offset for h in hits] == sorted(h.start_offset for h in hits)
        for first, second in zip(hits, hits[1:], strict=False):
            assert first.end_offset <= second.start_offset

    def test_adjacent_matches_both_kept(self):
        content = EVAL_MATCH + EVAL_MATCH
        hits = detect_injections(content)
        assert [(h.start_offset, h.end_offset) for h in hits] == [(0, 15), (15, 30)]

    def test_low_and_medium_severity_ignored(self):
        content = "$_GET['x'](); <meta http-equiv='refresh' content='1'>"
        assert detect_injections(content) == []

    def test_clean_content_has_no_hits(self):
        assert detect_injections(PHP_CLEAN.decode()) == []


class TestCleanFile:
    def test_removes_exactly_the_span(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        cleaner = InjectionCleaner()
        hits = detect_injections(_decode(PHP_INJECTED))
        result = cleaner.clean_file(target, hits)
        assert result.success and result.error is None
        assert result.removed_bytes == len(EVAL_MATCH)
        assert result.sha256 == _sha256(PHP_INJECTED)
        assert target.read_bytes() == PHP_CLEAN + PHP_TAIL

    def test_before_and_after_preserved_byte_identical(self, tmp_path):
        raw = b"\xc3\xa9caf\xc3\xa9\n" + EVAL_MATCH.encode() + b"\ntrailing \xff bytes"
        target = tmp_path / "mixed.php"
        target.write_bytes(raw)
        result = InjectionCleaner().clean_file(target, detect_injections(_decode(raw)))
        assert result.success
        cleaned = target.read_bytes()
        assert cleaned == b"\xc3\xa9caf\xc3\xa9\n" + b"\ntrailing \xff bytes"
        assert result.removed_bytes == len(EVAL_MATCH)

    def test_backup_created_when_backup_dir_given(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        backup_dir = tmp_path / "backups"
        cleaner = InjectionCleaner(backup_dir=backup_dir)
        result = cleaner.clean_file(target, detect_injections(_decode(PHP_INJECTED)))
        assert result.success
        assert result.backup_path is not None
        assert result.backup_path.parent == backup_dir
        assert result.backup_path.name.startswith("evil.php.orig-")
        assert result.backup_path.read_bytes() == PHP_INJECTED
        sidecar = Path(f"{result.backup_path}.sha256")
        assert sidecar.read_text().strip() == _sha256(PHP_INJECTED)

    def test_no_backup_without_backup_dir(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        cleaner = InjectionCleaner()
        result = cleaner.clean_file(target, detect_injections(_decode(PHP_INJECTED)))
        assert result.success and result.backup_path is None

    def test_empty_injections_is_noop_success(self, tmp_path):
        target = tmp_path / "ok.php"
        target.write_bytes(PHP_CLEAN)
        before_stat = target.stat()
        result = InjectionCleaner(backup_dir=tmp_path / "backups").clean_file(target, [])
        assert result.success and result.error is None
        assert result.removed_bytes == 0
        assert result.backup_path is None
        assert target.read_bytes() == PHP_CLEAN
        assert target.stat().st_mtime_ns == before_stat.st_mtime_ns
        assert not (tmp_path / "backups").exists()

    def test_atomic_write_leaves_no_tmp_files(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        result = InjectionCleaner().clean_file(target, detect_injections(_decode(PHP_INJECTED)))
        assert result.success
        leftovers = [p for p in tmp_path.iterdir() if ".pillar-tmp" in p.name]
        assert leftovers == []

    def test_out_of_range_span_fails_without_touching_file(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        bad = Injection(start_offset=10, end_offset=10**9, snippet="x", rule_id="X")
        result = InjectionCleaner().clean_file(target, [bad])
        assert not result.success
        assert "out of range" in (result.error or "")
        assert target.read_bytes() == PHP_INJECTED

    def test_overlapping_spans_excised_once(self, tmp_path):
        # Overlapping spans are merged: the earliest sorted span wins and the
        # span nested inside it is dropped, so the bytes are removed only once.
        raw = b"<?php " + EVAL_MATCH.encode() + b"base64_decode('x')); ?>"
        target = tmp_path / "evil.php"
        target.write_bytes(raw)
        hits = [
            Injection(10, 16, EVAL_MATCH, "PHP_EVAL_CHAIN"),
            Injection(6, 6 + len(EVAL_MATCH), EVAL_MATCH, "PHP_EVAL_CHAIN"),
        ]
        result = InjectionCleaner().clean_file(target, hits)
        assert result.success
        assert result.removed_bytes == len(EVAL_MATCH)
        assert target.read_bytes() == b"<?php base64_decode('x')); ?>"

    def test_adjacent_spans_both_excised(self, tmp_path):
        match = EVAL_MATCH.encode()
        raw = b"A" + match + b"B" + match + b"C"
        target = tmp_path / "evil.php"
        target.write_bytes(raw)
        hits = [
            Injection(1, 1 + len(match), EVAL_MATCH, "PHP_EVAL_CHAIN"),
            Injection(2 + len(match), 2 + 2 * len(match), EVAL_MATCH, "PHP_EVAL_CHAIN"),
        ]
        result = InjectionCleaner().clean_file(target, hits)
        assert result.success
        assert result.removed_bytes == 2 * len(match)
        assert target.read_bytes() == b"ABC"

    def test_multiple_spans_excised_tail_first(self, tmp_path):
        match = EVAL_MATCH.encode()
        raw = b"HEAD" + match + b"MID" + match + b"TAIL"
        target = tmp_path / "evil.php"
        target.write_bytes(raw)
        hits = [
            Injection(4, 4 + len(match), EVAL_MATCH, "PHP_EVAL_CHAIN"),
            Injection(4 + len(match) + 3, 4 + 2 * len(match) + 3, EVAL_MATCH, "PHP_EVAL_CHAIN"),
        ]
        result = InjectionCleaner().clean_file(target, hits)
        assert result.success
        assert target.read_bytes() == b"HEADMIDTAIL"

    def test_missing_file_fails_cleanly(self, tmp_path):
        result = InjectionCleaner().clean_file(tmp_path / "nope.php", [])
        assert not result.success
        assert "cannot read" in (result.error or "")


class TestRollback:
    def test_rollback_restores_original_bytes(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        cleaner = InjectionCleaner(backup_dir=tmp_path / "backups")
        result = cleaner.clean_file(target, detect_injections(_decode(PHP_INJECTED)))
        assert result.success and result.backup_path is not None
        assert target.read_bytes() == PHP_CLEAN + PHP_TAIL
        cleaner.rollback(result.backup_path, target)
        assert target.read_bytes() == PHP_INJECTED

    def test_rollback_detects_tampered_backup(self, tmp_path):
        target = tmp_path / "evil.php"
        target.write_bytes(PHP_INJECTED)
        cleaner = InjectionCleaner(backup_dir=tmp_path / "backups")
        result = cleaner.clean_file(target, detect_injections(_decode(PHP_INJECTED)))
        assert result.backup_path is not None
        result.backup_path.write_bytes(b"tampered")
        with pytest.raises(ValueError):
            cleaner.rollback(result.backup_path, target)
        assert target.read_bytes() == PHP_CLEAN + PHP_TAIL

    def test_rollback_missing_backup_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            InjectionCleaner().rollback(tmp_path / "missing.orig-1", tmp_path / "t.php")


class TestCRLF:
    def test_crlf_file_stays_crlf(self, tmp_path):
        raw = b"<?php\r\n" + EVAL_MATCH.encode() + b"\r\n?>\r\n"
        target = tmp_path / "evil.php"
        target.write_bytes(raw)
        result = InjectionCleaner().clean_file(target, detect_injections(_decode(raw)))
        assert result.success
        assert target.read_bytes() == b"<?php\r\n\r\n?>\r\n"

    def test_lf_file_stays_lf(self, tmp_path):
        raw = b"<?php\n" + EVAL_MATCH.encode() + b"\n?>\n"
        target = tmp_path / "evil.php"
        target.write_bytes(raw)
        result = InjectionCleaner().clean_file(target, detect_injections(_decode(raw)))
        assert result.success
        assert target.read_bytes() == b"<?php\n\n?>\n"


class TestHtaccess:
    def test_htaccess_rewrite_rule_excised(self, tmp_path):
        raw = b"RewriteEngine On\nRewriteRule ^x$ https://\nDirectoryIndex index.php\n"
        target = tmp_path / ".htaccess"
        target.write_bytes(raw)
        hits = detect_injections(raw.decode())
        assert [h.rule_id for h in hits] == ["HTACCESS_REWRITE_EXT"]
        result = InjectionCleaner().clean_file(target, hits)
        assert result.success
        assert target.read_bytes() == b"RewriteEngine On\n\nDirectoryIndex index.php\n"


class TestCleanResult:
    def test_result_dataclass_fields(self):
        result = CleanResult(Path("a.php"), 5, None, True, None)
        assert result.path == Path("a.php")
        assert result.removed_bytes == 5
        assert result.sha256 is None
