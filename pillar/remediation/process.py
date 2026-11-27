"""Cron and process remediation for hosted cPanel servers.

Detects suspicious crontab entries and running processes and can remove them.
Every mutating operation is dry-run by default: construct
``ProcessRemediator(dry_run=False)`` to allow real changes.
"""

from __future__ import annotations

import re
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from pillar.logging_setup import get_logger

log = get_logger(__name__)

_BACKUP_TAG = "pillar-bak"
_TERMINATE_GRACE_SECONDS = 3
_DELETED_EXE_MARKER = " (deleted)"

# Cron commands touching web-writable locations (public_html, www, /tmp, /dev/shm).
_WEB_WRITABLE_RE = re.compile(r"public_html|(?<!/)/tmp(?![\w.-])|/dev/shm|(?<!/)/www\b")
# curl/wget output piped straight into a shell interpreter.
_DOWNLOAD_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:\S+/)?(?:ba|z|da|k)?sh\b"
)
# Directories no legitimate service executable should live in.
_SUSPICIOUS_EXE_DIRS = ("/tmp", "/dev/shm", "/var/tmp")


@dataclass
class CronFinding:
    """A suspicious line found in a crontab file."""

    cron_file: Path
    line: str
    line_number: int
    reason: str


@dataclass
class ProcessFinding:
    """A suspicious running process."""

    pid: int
    user: str
    command: str
    exe_path: str | None
    reason: str


def _classify_cron_command(line: str) -> str | None:
    """Return a reason string when a crontab line looks malicious, else None."""
    if _DOWNLOAD_EXEC_RE.search(line):
        return "download-and-execute pattern (curl/wget piped to shell)"
    match = _WEB_WRITABLE_RE.search(line)
    if match:
        return f"references web-writable path ({match.group(0)})"
    return None


def _classify_exe_path(exe: str) -> str | None:
    """Return a reason string when an executable path looks suspicious."""
    if exe.endswith(_DELETED_EXE_MARKER):
        return "executable marked deleted"
    exe_path = PurePosixPath(exe)
    for base in _SUSPICIOUS_EXE_DIRS:
        if exe_path.is_relative_to(PurePosixPath(base)):
            return f"executable under {base}"
    return None


class ProcessRemediator:
    """Finds and removes malicious cron entries and processes.

    Mutating operations (``remove_cron_line``, ``kill_process``) only report
    what they would do while ``dry_run`` is true, which is the default.
    """

    def __init__(self, dry_run: bool = True) -> None:
        self.dry_run = dry_run

    # --- cron ---

    def find_suspicious_cron_entries(self, cron_dirs: list[Path]) -> list[CronFinding]:
        """Scan crontab files under ``cron_dirs`` for suspicious entries.

        Comments, blank lines and environment assignments are ignored; each
        distinct line is reported at most once per file.
        """
        findings: list[CronFinding] = []
        for cron_file in self._iter_cron_files(cron_dirs):
            findings.extend(self._scan_cron_file(cron_file))
        return findings

    def remove_cron_line(self, cron_file: Path, line: str) -> bool:
        """Remove every exact match of ``line`` from ``cron_file``.

        The original file is backed up as ``<file>.pillar-bak-<epoch>`` before
        rewriting. In dry-run mode nothing is modified: the action is logged
        and ``False`` returned. ``False`` is also returned when the file is
        unreadable or the line is not present.
        """
        try:
            content = cron_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            log.warning("cannot read cron file %s: %s", cron_file, exc)
            return False

        lines = content.splitlines(keepends=True)
        target = line.rstrip("\r\n")
        drop = {i for i, raw in enumerate(lines) if raw.rstrip("\r\n") == target}
        if not drop:
            log.warning("cron line not found in %s: %r", cron_file, target)
            return False

        backup = cron_file.with_name(f"{cron_file.name}.{_BACKUP_TAG}-{int(time.time())}")
        if self.dry_run:
            log.info(
                "[dry-run] would remove %d line(s) from %s (backup: %s)",
                len(drop),
                cron_file,
                backup,
            )
            return False

        try:
            shutil.copy2(cron_file, backup)
            cron_file.write_text(
                "".join(raw for i, raw in enumerate(lines) if i not in drop),
                encoding="utf-8",
            )
        except OSError as exc:
            log.warning("failed to rewrite cron file %s: %s", cron_file, exc)
            return False
        log.info("removed %d cron line(s) from %s (backup: %s)", len(drop), cron_file, backup)
        return True

    # --- processes ---

    def find_suspicious_processes(self) -> list[ProcessFinding]:
        """Scan running processes for executables in suspicious locations.

        Flags processes whose executable lives under /tmp, /dev/shm or
        /var/tmp, or whose executable is marked deleted. Returns an empty
        list on Windows or when psutil is unavailable; process inspection is
        a Linux-only capability on cPanel servers.
        """
        if sys.platform == "win32":
            log.debug("process scan skipped: unsupported platform (Windows)")
            return []
        try:
            import psutil
        except ImportError:
            log.debug("process scan skipped: psutil is not installed")
            return []

        findings: list[ProcessFinding] = []
        for proc in psutil.process_iter(["pid", "username", "exe", "cmdline"]):
            try:
                finding = self._classify_process(proc.info)
            except psutil.Error:
                continue
            if finding is None:
                continue
            findings.append(finding)
            log.info(
                "suspicious process: pid=%s user=%s exe=%s (%s)",
                finding.pid,
                finding.user,
                finding.exe_path,
                finding.reason,
            )
        return findings

    def kill_process(self, pid: int) -> bool:
        """Terminate ``pid``, escalating to SIGKILL after a short grace period.

        Returns ``True`` only when the process was actually terminated. In
        dry-run mode, on Windows, or without psutil, nothing is signalled,
        the decision is logged and ``False`` returned.
        """
        if self.dry_run:
            log.info("[dry-run] would terminate process pid=%d", pid)
            return False
        if sys.platform == "win32":
            log.warning(
                "process termination unsupported on this platform; skipping pid=%d", pid
            )
            return False
        try:
            import psutil
        except ImportError:
            log.warning("psutil is not installed; cannot terminate pid=%d", pid)
            return False

        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=_TERMINATE_GRACE_SECONDS)
            except psutil.TimeoutExpired:
                log.warning("pid=%d survived SIGTERM; sending SIGKILL", pid)
                proc.kill()
                try:
                    proc.wait(timeout=_TERMINATE_GRACE_SECONDS)
                except psutil.TimeoutExpired:
                    log.warning("pid=%d still terminating after SIGKILL", pid)
        except psutil.NoSuchProcess:
            log.warning("cannot terminate pid=%d: no such process", pid)
            return False
        except psutil.AccessDenied:
            log.warning("cannot terminate pid=%d: access denied", pid)
            return False
        except psutil.Error as exc:
            log.warning("cannot terminate pid=%d: %s", pid, exc)
            return False
        log.info("terminated process pid=%d", pid)
        return True

    # --- helpers ---

    @staticmethod
    def _iter_cron_files(cron_dirs: list[Path]) -> list[Path]:
        files: list[Path] = []
        for cron_dir in cron_dirs:
            if not cron_dir.is_dir():
                log.debug("cron directory missing, skipping: %s", cron_dir)
                continue
            files.extend(entry for entry in sorted(cron_dir.iterdir()) if entry.is_file())
        return files

    @staticmethod
    def _scan_cron_file(cron_file: Path) -> list[CronFinding]:
        try:
            content = cron_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            log.warning("cannot read cron file %s: %s", cron_file, exc)
            return []
        findings: list[CronFinding] = []
        seen: set[str] = set()
        for number, raw in enumerate(content.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#") or "=" in line.split(None, 1)[0]:
                continue
            reason = _classify_cron_command(line)
            if reason is None or line in seen:
                continue
            seen.add(line)
            findings.append(
                CronFinding(cron_file=cron_file, line=line, line_number=number, reason=reason)
            )
            log.info("suspicious cron entry %s:%d (%s): %s", cron_file, number, reason, line)
        return findings

    @staticmethod
    def _classify_process(info: dict[str, Any]) -> ProcessFinding | None:
        exe = info.get("exe")
        if not exe:
            return None
        exe_path = str(exe)
        reason = _classify_exe_path(exe_path)
        if reason is None:
            return None
        cmdline = info.get("cmdline") or []
        command = " ".join(str(part) for part in cmdline) if cmdline else exe_path
        return ProcessFinding(
            pid=int(info["pid"]),
            user=str(info.get("username") or "unknown"),
            command=command,
            exe_path=exe_path,
            reason=reason,
        )
