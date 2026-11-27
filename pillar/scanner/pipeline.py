"""Scan pipeline: path filter → hash lookup → YARA → heuristics → verdict."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from pillar.intel.cache import IntelCache
from pillar.logging_setup import get_logger
from pillar.scanner.hashes import HashLookup
from pillar.scanner.heuristics import HeuristicReport
from pillar.scanner.heuristics import scan_file as heuristic_scan_file
from pillar.scanner.yara_engine import YaraEngine

log = get_logger(__name__)

WEB_EXTENSIONS = {
    ".php", ".phtml", ".inc", ".js", ".html", ".htm", ".css", ".htaccess",
    ".pl", ".py", ".cgi", ".sh",
}
SKIP_DIRS = {".git", ".svn", "node_modules", "vendor", "__pycache__", ".pillar"}


class Verdict(StrEnum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


@dataclass
class ScanResult:
    path: str
    verdict: Verdict
    reasons: list[str] = field(default_factory=list)
    matched_hash_type: str | None = None
    yara_rules: list[str] = field(default_factory=list)
    heuristic_hits: list[str] = field(default_factory=list)
    duration_ms: int = 0


class Scanner:
    def __init__(
        self,
        cache: IntelCache,
        yara_engine: YaraEngine | None = None,
        max_file_size_mb: int = 20,
        heuristics_enabled: bool = True,
    ) -> None:
        self._cache = cache
        self._yara = yara_engine or YaraEngine()
        self._max_bytes = max_file_size_mb * 1024 * 1024
        self._heuristics_enabled = heuristics_enabled
        self._lookup: HashLookup | None = None
        self._lookup_built_at: float = 0.0

    def _refresh_lookup(self, ttl: float = 300.0) -> None:
        now = time.time()
        if self._lookup is not None and now - self._lookup_built_at < ttl:
            return
        sha256 = self._cache.hash_values("sha256")
        sha1 = self._cache.hash_values("sha1")
        md5 = self._cache.hash_values("md5")
        self._lookup = HashLookup(sha256=sha256, sha1=sha1, md5=md5)
        self._lookup_built_at = now
        log.info("hash lookup rebuilt: %d indicators", len(self._lookup))

    def scan_file(self, path: Path) -> ScanResult:
        start = time.monotonic()
        result = ScanResult(path=str(path), verdict=Verdict.CLEAN)
        try:
            size = path.stat().st_size
        except OSError as exc:
            result.reasons.append(f"stat failed: {exc}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result
        if size > self._max_bytes:
            result.reasons.append(f"skipped: size {size} > limit {self._max_bytes}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result

        self._refresh_lookup()
        assert self._lookup is not None

        # 1. hash lookup
        try:
            hashes = HashLookup.file_hashes(path)
        except OSError as exc:
            result.reasons.append(f"read failed: {exc}")
            result.duration_ms = int((time.monotonic() - start) * 1000)
            return result
        matched = self._lookup.check(hashes)
        if matched:
            result.matched_hash_type = matched
            result.reasons.append(f"known-bad hash ({matched}) in threat intel")
            result.verdict = Verdict.MALICIOUS

        # 2. YARA
        if self._yara.available:
            for m in self._yara.scan_file(path):
                result.yara_rules.append(m.rule)
                result.reasons.append(f"YARA rule {m.rule}")
                if result.verdict != Verdict.MALICIOUS:
                    result.verdict = Verdict.SUSPICIOUS

        # 3. heuristics
        if self._heuristics_enabled:
            report: HeuristicReport = heuristic_scan_file(str(path), max_bytes=self._max_bytes)
            for hit in report.hits:
                result.heuristic_hits.append(hit.rule_id)
                result.reasons.append(f"heuristic {hit.rule_id}: {hit.description}")
                if hit.severity == "high":
                    result.verdict = Verdict.MALICIOUS
                elif result.verdict == Verdict.CLEAN:
                    result.verdict = Verdict.SUSPICIOUS

        result.duration_ms = int((time.monotonic() - start) * 1000)
        return result

    def scan_tree(self, root: Path) -> list[ScanResult]:
        results: list[ScanResult] = []
        root = root.resolve()
        for dirpath, _dirnames, name in _walk(root):
            p = Path(dirpath) / name
            if p.suffix.lower() in WEB_EXTENSIONS or name == ".htaccess":
                results.append(self.scan_file(p))
        return results


def _walk(root: Path):
    """Iterative walk that prunes skip dirs (avoids recursion limits on deep trees)."""
    stack = [str(root)]
    while stack:
        current = stack.pop()
        try:
            entries = list(Path(current).iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_dir():
                if entry.name not in SKIP_DIRS:
                    stack.append(str(entry))
            else:
                yield str(current), "", entry.name
