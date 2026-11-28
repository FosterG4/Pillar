"""Injection cleaner: excise detected malware injections from text files.

Detection and excision look at different representations of the same file, so
all offsets are normalised to **bytes**:

* Detection runs on text decoded from the raw file bytes with
  ``errors="surrogateescape"``.  Files are never opened in text mode, so no
  universal-newline translation takes place and ``CRLF`` pairs survive
  detection untouched.
* ``surrogateescape`` decoding is byte-exact on the way back
  (``raw.decode("utf-8", "surrogateescape").encode("utf-8", "surrogateescape") == raw``),
  so a character span in the decoded text maps to a byte span by encoding the
  prefix (and the match itself) with the same error handler.  Every offset
  stored on :class:`Injection` is a byte offset into the original file.
* Excision deletes those byte spans from the raw bytes (tail-first, so the
  remaining spans stay valid), verifies the result contains no NUL bytes and
  writes it back atomically (temp file in the target directory plus
  ``os.replace``).  Line endings inside and around an injected block are
  therefore preserved byte-for-byte.

Callers passing pre-computed :class:`Injection` offsets must derive them from
the same decoding (``raw.decode("utf-8", "surrogateescape")``); offsets taken
from ``errors="replace"`` text or text-mode reads will not line up with the
file bytes whenever the file is not pure ASCII.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from pillar.logging_setup import get_logger
from pillar.scanner.heuristics import _HTACCESS_RULES, _JS_RULES, _PHP_RULES

log = get_logger(__name__)

# High-severity rules reused verbatim from the scanner heuristics (no
# duplicated patterns): PHP, JavaScript/HTML and .htaccess rulesets.
_HIGH_SEVERITY_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (rule_id, pattern)
    for rule_id, _description, severity, pattern in (*_PHP_RULES, *_JS_RULES, *_HTACCESS_RULES)
    if severity == "high"
)


@dataclass(frozen=True)
class Injection:
    """A byte span of an injected block inside a file.

    Attributes:
        start_offset: Inclusive start byte offset into the original file.
        end_offset: Exclusive end byte offset into the original file.
        snippet: Matched text decoded for display (undecodable bytes become the
            Unicode replacement character).
        rule_id: Heuristic rule that produced the match.
    """

    start_offset: int
    end_offset: int
    snippet: str
    rule_id: str


@dataclass(frozen=True)
class CleanResult:
    """Outcome of a single :meth:`InjectionCleaner.clean_file` call.

    Attributes:
        path: File the cleaning was attempted on.
        removed_bytes: Number of bytes actually removed (0 unless successful).
        backup_path: Backup of the original content, if one was taken.
        success: Whether the file was cleaned (or no-op) without error.
        error: Human-readable failure reason, ``None`` on success.
        sha256: SHA-256 hex digest of the original content, when it could be
            read; also persisted as a ``.sha256`` sidecar next to the backup.
    """

    path: Path
    removed_bytes: int
    backup_path: Path | None
    success: bool
    error: str | None
    sha256: str | None = None


def _display_text(raw_slice: bytes) -> str:
    """Decode a byte slice for display, replacing undecodable bytes."""
    return raw_slice.decode("utf-8", errors="replace")


def _to_byte_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Map a character span in *text* to exact byte offsets (surrogateescape)."""
    byte_start = len(text[:start].encode("utf-8", errors="surrogateescape"))
    byte_end = byte_start + len(text[start:end].encode("utf-8", errors="surrogateescape"))
    return byte_start, byte_end


def _merge_spans(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Sort *spans* and drop empty or overlapping ones (earliest span wins)."""
    merged: list[tuple[int, int, str]] = []
    for start, end, rule_id in sorted(spans, key=lambda span: (span[0], span[1])):
        if end <= start:
            continue
        if merged and start < merged[-1][1]:
            log.debug(
                "dropping injection span %d-%d (%s): overlaps an earlier span", start, end, rule_id
            )
            continue
        merged.append((start, end, rule_id))
    return merged


def _php_binary() -> str | None:
    """A PHP CLI for syntax checking, or ``None`` when there is none.

    Checked once; an operator can override with ``PILLAR_PHP_BINARY`` (cPanel's
    EasyApache builds are not on ``PATH`` but ``php`` usually is).
    """
    global _PHP_BINARY_CACHE
    if _PHP_BINARY_CACHE is not _UNSET:
        return _PHP_BINARY_CACHE  # type: ignore[return-value]
    candidate = os.environ.get("PILLAR_PHP_BINARY") or shutil.which("php")
    _PHP_BINARY_CACHE = candidate
    return candidate


_UNSET = object()
_PHP_BINARY_CACHE: object = _UNSET

#: Suffixes PHP will parse. A cleaned file with another suffix cannot be
#: syntax-checked and is written without the lint gate.
_PHP_SUFFIXES = frozenset(
    {".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".pht", ".inc"}
)


def _php_lint_failure(path: Path, content: bytes) -> str | None:
    """Return a lint error when *content* would not parse as PHP, else ``None``.

    Args:
        path: Destination path; only its suffix is used.
        content: The bytes that would be written.

    Returns:
        A short error string when PHP rejects the content, otherwise ``None``.
        Also ``None`` when no PHP binary is available: the check is best-effort
        and must never block a clean on a host without PHP.
    """
    if path.suffix.lower() not in _PHP_SUFFIXES:
        return None
    php = _php_binary()
    if php is None:
        return None
    try:
        proc = subprocess.run(
            [php, "-l", "-d", "display_errors=stdout"],
            input=content,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - env dependent
        log.debug("clean: php -l unavailable (%s); skipping the syntax gate", exc)
        return None
    if proc.returncode == 0:
        return None
    message = (proc.stdout or proc.stderr or b"").decode("utf-8", "replace").strip()
    # php -l's output includes a path; keep only the diagnostic.
    first = message.splitlines()[-1] if message else "php -l rejected the content"
    return first[:200]


def detect_injections(content: str) -> list[Injection]:
    """Locate high-severity heuristic matches in *content*.

    *content* must be the byte-preserving decoding of the target file, i.e.
    ``raw_bytes.decode("utf-8", errors="surrogateescape")`` (plain ASCII or
    strict UTF-8 text works identically).  The returned injections carry byte
    offsets into the original file and are non-overlapping and sorted.
    """
    char_spans: list[tuple[int, int, str]] = []
    for rule_id, pattern in _HIGH_SEVERITY_RULES:
        pos = 0
        while (match := pattern.search(content, pos)) is not None:
            char_spans.append((match.start(), match.end(), rule_id))
            pos = match.end() if match.end() > match.start() else match.end() + 1
    injections: list[Injection] = []
    for start, end, rule_id in _merge_spans(char_spans):
        byte_start, byte_end = _to_byte_span(content, start, end)
        snippet = _display_text(content[start:end].encode("utf-8", errors="surrogateescape"))
        injections.append(Injection(byte_start, byte_end, snippet, rule_id))
    return injections


class InjectionCleaner:
    """Excise malware injections from text files, with backup and rollback.

    Args:
        backup_dir: Directory receiving ``<filename>.orig-<timestamp>`` copies
            of every file before it is modified.  ``None`` disables backups.
            The directory is created lazily on first use.
    """

    def __init__(self, backup_dir: Path | None = None) -> None:
        self.backup_dir = backup_dir

    def clean_file(self, path: Path, injections: list[Injection]) -> CleanResult:
        """Remove the *injections* byte spans from *path*.

        The original is copied to the backup directory before the first
        modification, the cleaned bytes are verified to contain no NUL bytes
        and are written back atomically.  An empty *injections* list is a
        successful no-op that touches neither the file nor the backup dir.

        For PHP files the result is additionally syntax-checked with
        ``php -l`` when a PHP binary is available. A heuristic match spans only
        the *signal* (``eval($_POST``), so excising it can leave a syntactically
        broken file; writing that back would take a working site down, which is
        worse than leaving the malware in place for an operator to handle. On a
        lint failure the original is restored and the clean reports failure, so
        the caller falls back to quarantine.
        """
        try:
            raw = path.read_bytes()
        except OSError as exc:
            log.warning("clean: cannot read %s: %s", path, exc)
            return CleanResult(path, 0, None, False, f"cannot read {path}: {exc}")
        try:
            spans = self._validated_spans(injections, len(raw))
        except ValueError as exc:
            log.warning("clean: bad injection spans for %s: %s", path, exc)
            return CleanResult(path, 0, None, False, str(exc))
        if not spans:
            return CleanResult(path, 0, None, True, None, hashlib.sha256(raw).hexdigest())
        cleaned, removed = self._excise(raw, spans)
        if b"\x00" in cleaned:
            log.warning("clean: refusing %s: result contains NUL bytes", path)
            return CleanResult(
                path, 0, None, False, "cleaned content contains NUL bytes; refusing to write"
            )
        # Refuse to write a PHP file this excision made unparseable. Checked
        # before touching the file so a failed clean is a no-op, not a restore.
        lint_error = _php_lint_failure(path, cleaned)
        if lint_error is not None:
            log.warning(
                "clean: refusing %s: cleaned content is not valid PHP (%s)", path, lint_error
            )
            return CleanResult(
                path,
                0,
                None,
                False,
                f"cleaned content is not valid PHP ({lint_error}); leaving the file intact "
                "so it can be quarantined instead",
                hashlib.sha256(raw).hexdigest(),
            )
        sha256 = hashlib.sha256(raw).hexdigest()
        backup_path: Path | None = None
        try:
            backup_path = self._take_backup(path, raw, sha256)
            self._atomic_write(path, cleaned, mode=stat.S_IMODE(path.stat().st_mode))
        except OSError as exc:
            log.warning("clean: cannot write %s: %s", path, exc)
            return CleanResult(path, 0, backup_path, False, f"cannot write {path}: {exc}", sha256)
        rules = sorted({rule_id for _start, _end, rule_id in spans})
        log.info("cleaned %s: removed %d byte(s), rules=%s", path, removed, rules)
        return CleanResult(path, removed, backup_path, True, None, sha256)

    def rollback(self, backup_path: Path, target: Path) -> None:
        """Restore *target* from *backup_path*, atomically.

        Raises:
            FileNotFoundError: The backup file does not exist.
            ValueError: A sha256 sidecar exists and the backup bytes no longer
                match it (tampered or corrupted backup).
        """
        data = backup_path.read_bytes()
        sidecar = backup_path.parent / f"{backup_path.name}.sha256"
        if sidecar.is_file():
            expected = sidecar.read_text(encoding="utf-8").strip()
            if expected and hashlib.sha256(data).hexdigest() != expected:
                raise ValueError(f"backup integrity check failed: {backup_path}")
        self._atomic_write(target, data)
        log.info("rolled back %s from %s", target, backup_path)

    # --- internals ---

    @staticmethod
    def _validated_spans(injections: list[Injection], size: int) -> list[tuple[int, int, str]]:
        """Normalise *injections* to sorted, non-overlapping, in-range spans."""
        spans: list[tuple[int, int, str]] = []
        for injection in injections:
            if not 0 <= injection.start_offset <= injection.end_offset <= size:
                raise ValueError(
                    f"injection span {injection.start_offset}-{injection.end_offset}"
                    f" out of range for a {size}-byte file"
                )
            spans.append((injection.start_offset, injection.end_offset, injection.rule_id))
        return _merge_spans(spans)

    @staticmethod
    def _excise(raw: bytes, spans: list[tuple[int, int, str]]) -> tuple[bytes, int]:
        """Delete *spans* from *raw* tail-first; return cleaned bytes and count."""
        data = bytearray(raw)
        removed = 0
        for start, end, _rule_id in reversed(spans):
            del data[start:end]
            removed += end - start
        return bytes(data), removed

    def _take_backup(self, path: Path, raw: bytes, sha256: str) -> Path | None:
        """Copy *raw* to ``<backup_dir>/<name>.orig-<ts>`` plus a sha256 sidecar."""
        if self.backup_dir is None:
            return None
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = f"{time.strftime('%Y%m%dT%H%M%S')}-{time.time_ns() % 1_000_000_000:09d}"
        backup_path = self.backup_dir / f"{path.name}.orig-{stamp}"
        self._atomic_write(backup_path, raw)
        sidecar = self.backup_dir / f"{backup_path.name}.sha256"
        sidecar.write_text(f"{sha256}\n", encoding="utf-8")
        log.info("backed up %s -> %s", path, backup_path)
        return backup_path

    @staticmethod
    def _atomic_write(target: Path, data: bytes, mode: int | None = None) -> None:
        """Write *data* to *target* via a temp file in the same directory."""
        tmp = target.parent / f".{target.name}.pillar-tmp-{os.getpid()}-{time.time_ns()}"
        try:
            with open(tmp, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if mode is not None:
                with contextlib.suppress(OSError):
                    os.chmod(tmp, mode)
            os.replace(tmp, target)
        except OSError:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise
