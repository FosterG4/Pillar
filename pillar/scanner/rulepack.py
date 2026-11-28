"""Tiered YARA rule-pack metadata: read, verify and interpret ``INDEX.json``.

A hub snapshot ships its rules in per-source subdirectories plus an
``INDEX.json`` (``docs/ECOSYSTEM.md`` §4, ``H0-CONTRACT.md`` §2 HC-2/HC-3)::

    <rules_dir>/
      INDEX.json
      NOTICE.txt
      <source_id>/<original relative path>.yar

This module is the client's only reader of that index. It answers three
questions and nothing else:

* **which files** are in the pack, and what their expected sha256 is, so the
  loader can refuse a file that does not match the index (a tampered or
  half-copied file must never be compiled);
* **which source** a namespace belongs to, so a match can be attributed;
* **which tier** that source has (``core`` / ``extended``), so the policy layer
  can decide whether an automatic quarantine is justified.

Deliberate design constraints
-----------------------------
**Never raise.** The rules directory is production state on a live server: an
old snapshot with no index, a truncated ``INDEX.json`` from a crashed sync, or
an index written by a future schema must all degrade to "no tier information"
instead of taking YARA down. Every failure path returns ``None`` and logs.

**The index travels with the rules.** It is read from the *same directory* the
rules were extracted into (HC §3). A stale index from a previous snapshot can
therefore never describe files that are no longer installed.

**No guessing.** A namespace that does not start with a known source id is a
built-in rule: tier ``core``, ``rule_source = None``. The tier is never derived
from a rule name, a side file or the manifest (HC §3).

``Tier`` here is the *trust* level of the rule that produced a match, not the
severity of the finding. ``extended`` is the cautious default for anything
unclear, because an unknown-provenance rule must never trigger an automatic
deletion on its own.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256 as _sha256
from pathlib import Path
from typing import Any

from pillar.logging_setup import get_logger

log = get_logger(__name__)

#: Re-exported default file-type list. Imported lazily from ``pillar.config`` at
#: module import time would be circular (config -> scanner package -> here), so
#: the literal is duplicated there and asserted equal by tests.
_CONFIG_DEFAULT_RULE_FILE_TYPES = (
    ".php,.php3,.php4,.php5,.php7,.php8,.phtml,.pht,.phar,.inc,"
    ".js,.html,.htm,.xhtml,.shtml,.htaccess,.user.ini,"
    ".sh,.bash,.pl,.py,.cgi,elf"
)

#: Metadata members the hub adds to the pack alongside the rule files.
INDEX_FILENAME = "INDEX.json"
NOTICE_FILENAME = "NOTICE.txt"

#: Rule file suffixes the loader accepts.
RULE_SUFFIXES: tuple[str, ...] = (".yar", ".yara")

TIER_CORE = "core"
TIER_EXTENDED = "extended"
VALID_TIERS: frozenset[str] = frozenset({TIER_CORE, TIER_EXTENDED})

#: Tier used when a source's declared tier is missing or unintelligible. The
#: cautious choice: an unclear-provenance rule is reported, never auto-quarantined.
DEFAULT_TIER = TIER_EXTENDED

#: The index schema this client understands. A newer schema is read on a
#: best-effort basis (unknown fields ignored) rather than rejected, but the
#: mismatch is logged so it shows up in support.
SUPPORTED_INDEX_SCHEMA = 1

#: File types external-pack rules run on, by default. Deliberately the web
#: subset a cPanel host actually executes, plus ``elf`` (a dropped binary is
#: worth matching and is sniffed by magic, not by suffix). Scanning every
#: image/archive with the whole third-party pack is the cost this avoids.
#:
#: The value lives in :mod:`pillar.config` (which cannot import this module
#: without a cycle) and is re-exported here so callers have one obvious name.
DEFAULT_RULE_FILE_TYPES: str = _CONFIG_DEFAULT_RULE_FILE_TYPES

#: Pseudo-extension that means "detect by magic bytes instead of suffix".
ELF_TOKEN = "elf"


def parse_file_types(raw: str | None) -> frozenset[str]:
    """Parse a comma/whitespace separated list of extensions into a set.

    Entries are lower-cased and a leading dot is added when missing, so both
    ``php`` and ``.php`` work. ``elf`` is kept as the literal token
    :data:`ELF_TOKEN`. An empty/blank value means "no restriction" and returns
    an empty set, which callers treat as "allow every file type".
    """
    if not raw:
        return frozenset()
    tokens: set[str] = set()
    for chunk in raw.replace(";", ",").replace("\n", ",").split(","):
        for piece in chunk.split():
            token = piece.strip().lower()
            if not token:
                continue
            if token == ELF_TOKEN:
                tokens.add(ELF_TOKEN)
                continue
            if not token.startswith("."):
                token = f".{token}"
            tokens.add(token)
    return frozenset(tokens)


def _looks_like_elf(path: Path) -> bool:
    """True when *path* starts with the ELF magic (``\\x7fELF``)."""
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def file_type_allowed(path: Path, allowed: frozenset[str]) -> bool:
    """Whether external-pack rules should run on *path*.

    An empty *allowed* set disables gating entirely (every type is scanned),
    which is what a caller that did not configure the setting expects. For a
    non-empty set the name or suffix must be listed, or the file must actually
    be an ELF when the ``elf`` token is present.

    The ELF check reads magic bytes rather than trusting a suffix, because a
    dropped binary is exactly the file an attacker gives a misleading name.
    """
    if not allowed:
        return True
    name = path.name.lower()
    if name in allowed:  # dotted names such as .htaccess / .user.ini
        return True
    suffix = path.suffix.lower()
    if suffix and suffix in allowed:
        return True
    if ELF_TOKEN in allowed:
        return _looks_like_elf(path)
    return False


def file_sha256(path: Path) -> str:
    """Return the hex sha256 of *path*."""
    digest = _sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class RuleFileEntry:
    """One rule file as declared by the hub's index."""

    #: Path relative to the ``yara-rules/`` prefix, i.e. ``"<source_id>/..."``.
    path: str
    sha256: str = ""
    rule_count: int = 0

    @property
    def source_id(self) -> str:
        return self.path.split("/", 1)[0] if "/" in self.path else ""

    @property
    def basename(self) -> str:
        return self.path.rsplit("/", 1)[-1]

    @property
    def namespace(self) -> str:
        """The canonical namespace: ``"<source_id>/<basename>"`` (HC-5).

        This is the key the file is compiled under. It carries the source id, so
        ``YaraMatch.namespace`` is the transport for ``rule_source``, and two
        sources shipping ``php.yar`` no longer collide (the bug the old
        ``p.stem`` namespacing caused).
        """
        return f"{self.source_id}/{self.basename}"

    @property
    def fallback_namespace(self) -> str:
        """The full relative path, used only when the canonical key collides.

        Two files of the *same* source can share a basename in different
        subdirectories. HC-5's key cannot tell them apart, so the loader uses
        this instead of silently dropping one. The source prefix is unchanged,
        so tier attribution still resolves.
        """
        return self.path


@dataclass(frozen=True)
class RuleSource:
    """One upstream rule source, as declared by the hub's index."""

    id: str
    ref: str = ""
    license: str = ""
    attribution: str = ""
    tier: str = DEFAULT_TIER
    files: tuple[RuleFileEntry, ...] = field(default_factory=tuple)

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def rule_count(self) -> int:
        return sum(entry.rule_count for entry in self.files)

    @property
    def short_ref(self) -> str:
        """First 12 characters of the commit sha, for operator display."""
        return self.ref[:12]


@dataclass(frozen=True)
class RuleOrigin:
    """Where one match came from: the transport for ``rule_source`` etc.

    ``source`` is ``None`` for a rule the index does not claim. **A missing
    source does not mean trusted.** Two different things produce ``source=None``
    and they must not share a tier:

    * Pillar's own rules, compiled under :data:`BUILTIN_NAMESPACE` -- trusted,
      ``core``, they are the package's own code;
    * a third-party file whose source is absent from ``INDEX.json`` -- unknown
      provenance. A legacy flat pack (the 2,017 YARAify files a Phase-10-era
      client still carries) has **no index at all**, so every one of its rules
      would otherwise be classified ``core`` and become eligible for automatic
      quarantine. Those are exactly the broad upstream rules the hub's QA gate
      and denylist exist to keep out, so trusting them as ``core`` is the
      mass-quarantine failure mode this whole phase is meant to prevent.
    """

    source: str | None
    tier: str
    license: str | None = None
    attribution: str | None = None


#: Namespace key Pillar's own rules are compiled under.
BUILTIN_NAMESPACE = "pillar_builtin"

#: The origin assigned to Pillar's own rules: trusted, and the only
#: ``source=None`` origin that is ``core``.
BUILTIN_ORIGIN = RuleOrigin(source=None, tier=TIER_CORE, license=None, attribution=None)

#: The origin assigned to a rule whose source ``INDEX.json`` does not declare.
#: Deliberately ``extended``: unknown provenance never auto-quarantines.
UNKNOWN_ORIGIN = RuleOrigin(source=None, tier=TIER_EXTENDED, license=None, attribution=None)


class RulePack:
    """The parsed, validated contents of one ``INDEX.json``."""

    def __init__(
        self,
        sources: list[RuleSource],
        *,
        generated_at: str = "",
        index_schema: int = SUPPORTED_INDEX_SCHEMA,
        path: Path | None = None,
    ) -> None:
        self._sources = tuple(sources)
        self.generated_at = generated_at
        self.index_schema = index_schema
        self.path = path

    # --- construction -------------------------------------------------

    @classmethod
    def load(cls, rules_dir: Path | None) -> RulePack | None:
        """Read ``<rules_dir>/INDEX.json``; ``None`` when absent or unusable.

        Never raises: this runs inside the scan engine's start-up path, where an
        exception would take YARA (or the API) down over a metadata problem.
        """
        if rules_dir is None:
            return None
        index_path = Path(rules_dir) / INDEX_FILENAME
        if not index_path.is_file():
            return None
        try:
            raw = index_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            log.warning("rulepack: cannot read %s: %s", index_path, exc)
            return None
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            log.warning("rulepack: %s is not valid JSON (%s); ignoring it", index_path, exc)
            return None
        if not isinstance(payload, dict):
            log.warning("rulepack: %s is not a JSON object; ignoring it", index_path)
            return None

        schema = payload.get("index_schema")
        try:
            schema_int = int(schema) if schema is not None else SUPPORTED_INDEX_SCHEMA
        except (TypeError, ValueError):
            schema_int = SUPPORTED_INDEX_SCHEMA
        if schema_int != SUPPORTED_INDEX_SCHEMA:
            log.info(
                "rulepack: %s declares index_schema %s (this client understands %d); "
                "reading it best-effort",
                index_path,
                schema,
                SUPPORTED_INDEX_SCHEMA,
            )

        sources_raw = payload.get("sources")
        if not isinstance(sources_raw, list):
            log.warning("rulepack: %s has no sources list; ignoring it", index_path)
            return None

        sources: list[RuleSource] = []
        for entry in sources_raw:
            source = cls._parse_source(entry)
            if source is not None:
                sources.append(source)

        generated_at = payload.get("generated_at")
        return cls(
            sources,
            generated_at=generated_at if isinstance(generated_at, str) else "",
            index_schema=schema_int,
            path=index_path,
        )

    @staticmethod
    def _parse_source(entry: Any) -> RuleSource | None:
        """Parse one ``sources[]`` object, or ``None`` when it is unusable."""
        if not isinstance(entry, dict):
            return None
        source_id = entry.get("id")
        if not isinstance(source_id, str) or not source_id.strip():
            log.warning("rulepack: dropping an index source with no id")
            return None
        source_id = source_id.strip()

        tier = entry.get("tier")
        tier = tier.strip().lower() if isinstance(tier, str) else ""
        if tier not in VALID_TIERS:
            log.warning(
                "rulepack: source %s declares tier %r; treating it as %s",
                source_id,
                entry.get("tier"),
                DEFAULT_TIER,
            )
            tier = DEFAULT_TIER

        files: list[RuleFileEntry] = []
        raw_files = entry.get("files")
        if isinstance(raw_files, list):
            for raw_file in raw_files:
                if not isinstance(raw_file, dict):
                    continue
                path = raw_file.get("path")
                if not isinstance(path, str) or not path.strip():
                    continue
                path = path.strip().lstrip("/")
                if not path.endswith(RULE_SUFFIXES):
                    # The index should only list rule files; a metadata name
                    # here is a hub bug, not something to compile.
                    log.warning(
                        "rulepack: source %s lists non-rule file %r; skipping it",
                        source_id,
                        path,
                    )
                    continue
                digest = raw_file.get("sha256")
                rule_count = raw_file.get("rule_count")
                files.append(
                    RuleFileEntry(
                        path=path,
                        sha256=digest.strip().lower() if isinstance(digest, str) else "",
                        rule_count=rule_count if isinstance(rule_count, int) else 0,
                    )
                )
        elif raw_files is not None:
            log.warning("rulepack: source %s has a non-list files field", source_id)

        return RuleSource(
            id=source_id,
            ref=_as_str(entry.get("ref")),
            license=_as_str(entry.get("license")),
            attribution=_as_str(entry.get("attribution")),
            tier=tier,
            files=tuple(files),
        )

    # --- queries ------------------------------------------------------

    @property
    def sources(self) -> tuple[RuleSource, ...]:
        return self._sources

    def source(self, source_id: str) -> RuleSource | None:
        for entry in self._sources:
            if entry.id == source_id:
                return entry
        return None

    @property
    def source_ids(self) -> frozenset[str]:
        return frozenset(entry.id for entry in self._sources)

    @property
    def files(self) -> tuple[RuleFileEntry, ...]:
        return tuple(entry for source in self._sources for entry in source.files)

    @property
    def file_count(self) -> int:
        return sum(source.file_count for source in self._sources)

    @property
    def rule_count(self) -> int:
        return sum(source.rule_count for source in self._sources)

    def origin_for_namespace(self, namespace: str) -> RuleOrigin:
        """Map a compiled namespace to its source, tier and licence.

        Accepts the canonical ``"<source_id>/<basename>"`` (HC-5) and, for
        robustness only, a dotted ``"<source_id>.<basename>"`` form.

        Three outcomes, and the middle one is a safety decision rather than a
        lookup detail:

        * the built-in namespace -> :data:`BUILTIN_ORIGIN`, tier ``core``;
        * a namespace whose source the index declares -> that source's tier;
        * **anything else** -> :data:`UNKNOWN_ORIGIN`, tier ``extended``.

        The last case covers a legacy flat pack with no ``INDEX.json`` (every
        file's namespace is its bare stem) and a file from a source the index
        dropped. Treating those as ``core`` would let unknown upstream rules
        trigger automatic quarantine; ``extended`` reports them instead, which
        is the same treatment the policy already gives a known-extended rule.
        """
        if not namespace:
            return UNKNOWN_ORIGIN
        if namespace == BUILTIN_NAMESPACE:
            return BUILTIN_ORIGIN
        source = self._source_for_namespace(namespace)
        if source is None:
            return UNKNOWN_ORIGIN
        return RuleOrigin(
            source=source.id,
            tier=source.tier,
            license=source.license or None,
            attribution=source.attribution or None,
        )

    def _source_for_namespace(self, namespace: str) -> RuleSource | None:
        for separator in ("/", "."):
            head, _, _tail = namespace.partition(separator)
            if head and head == namespace:
                continue  # no separator present
            if not head:
                continue
            candidate = self.source(head)
            if candidate is not None:
                return candidate
        # A source id containing the separator cannot happen (ids are
        # [a-z0-9-]+), but a namespace with no known id is simply unknown.
        return None

    def verify(self, path: Path, expected_sha256: str) -> bool:
        """Whether *path*'s content matches *expected_sha256*.

        An empty expectation means the index did not state a digest; the file is
        accepted and the gap is logged once by the caller.
        """
        if not expected_sha256:
            return True
        try:
            actual = file_sha256(path)
        except OSError as exc:
            log.warning("rulepack: cannot hash %s: %s", path, exc)
            return False
        if actual != expected_sha256:
            log.warning(
                "rulepack: sha256 mismatch for %s (index %s…, file %s…); skipping it",
                path,
                expected_sha256[:12],
                actual[:12],
            )
            return False
        return True

    def duplicate_namespaces(self) -> dict[str, list[str]]:
        """Namespaces claimed by more than one installed file.

        Two files of the same source can share a basename in different
        subdirectories, which collapses to one HC-5 namespace. The loader then
        compiles the later files under their full relative path instead of
        dropping them, so nothing is lost; this is reported so a pack that
        relies on it is visible.
        """
        seen: dict[str, list[str]] = {}
        for entry in self.files:
            seen.setdefault(entry.namespace, []).append(entry.path)
        return {key: value for key, value in seen.items() if len(value) > 1}

    def summary(self) -> list[dict[str, Any]]:
        """Per-source summary for ``pillar intel status``, ``/intel``, ``/status``."""
        return [
            {
                "id": source.id,
                "ref": source.short_ref,
                "tier": source.tier,
                "license": source.license,
                "attribution": source.attribution,
                "files": source.file_count,
                "rules": source.rule_count,
            }
            for source in sorted(self._sources, key=lambda item: item.id)
        ]

    def as_dict(self) -> dict[str, Any]:
        """The whole index as a JSON-safe dict, for status endpoints."""
        return {
            "index_schema": self.index_schema,
            "generated_at": self.generated_at,
            "sources": self.summary(),
        }


def _as_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def describe_origin(origin: RuleOrigin) -> str:
    """One-line human description of a rule's origin, for logs and reasons."""
    if origin.source is None:
        return f"Pillar built-in rule (tier {origin.tier})"
    parts = [f"source {origin.source}", f"tier {origin.tier}"]
    if origin.license:
        parts.append(f"license {origin.license}")
    return ", ".join(parts)


def pack_summary(rules_dir: Path | None) -> dict[str, Any]:
    """Summarise the installed pack for ``pillar intel status``, ``/intel`` and ``/status``.

    Reads the index and probes the compiled engine's counters when one is
    supplied; never raises, so a status page cannot 500 because the rules
    directory is unreadable. An absent index is a normal state (a client with no
    hub, or a snapshot from before tiering), reported as ``installed: False``
    rather than as an error.
    """
    pack = RulePack.load(rules_dir)
    if pack is None:
        return {"installed": False, "generated_at": "", "sources": []}
    return {
        "installed": True,
        "generated_at": pack.generated_at,
        "sources": pack.summary(),
    }


def verify_summary(engine: Any, pack: RulePack | None) -> list[str]:
    """Health warnings for the installed pack.

    Two conditions an operator cannot otherwise see:

    * the index lists files that are not on disk, or whose digest does not match
      -- a tampered or half-installed pack;
    * too many rule files failed to compile.

    Returns human-readable warnings, empty when healthy. Deliberately advisory:
    it never changes what the engine loads, because a warning is not a reason to
    disarm a server.
    """
    warnings: list[str] = []
    if pack is None:
        return warnings
    root = getattr(engine, "rules_dir", None)
    missing: list[str] = []
    mismatched: list[str] = []
    if root is not None:
        for entry in pack.files:
            path = Path(root) / entry.path
            if not path.is_file():
                missing.append(entry.path)
                continue
            if entry.sha256 and not pack.verify(path, entry.sha256):
                mismatched.append(entry.path)
    if missing:
        warnings.append(
            f"{len(missing)} indexed rule file(s) are missing from disk "
            f"(first: {missing[0]})"
        )
    if mismatched:
        warnings.append(
            f"{len(mismatched)} rule file(s) do not match the index sha256 "
            f"(first: {mismatched[0]})"
        )
    total = len(pack.files)
    skipped = int(getattr(engine, "skipped_count", 0) or 0)
    if total and skipped / total > 0.25:
        warnings.append(
            f"{skipped} of {total} rule file(s) were skipped (verify or compile failure)"
        )
    return warnings
