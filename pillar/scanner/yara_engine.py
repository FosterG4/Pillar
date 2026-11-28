"""Optional YARA engine. Falls back gracefully when yara-python is absent.

Three things this module gets right, each because it was wrong before:

**Built-in rules are never hostage to an external pack.** They are compiled as
their own unit and kept even when every external file fails, so a broken
third-party pack can never remove the PHP/webshell coverage that matters most
on a hosting server. The old code compiled both in one call and relied on a
bisection to survive a bad file; a cross-file duplicate rule name could still
discard a whole half of the set, built-ins included.

**The external pack is loaded per source, not from a flat glob.** A hub
snapshot installs ``<rules_dir>/<source_id>/<file>.yar`` (``H0-CONTRACT.md`` HC-2),
which a non-recursive ``glob("*.yar")`` cannot see at all. Loading is driven by
``INDEX.json`` when present -- that is also where the per-file sha256 and the
source/tier/licence mapping come from, and a file whose digest does not match is
skipped rather than compiled.

**A rule's namespace is ``<source_id>/<basename>``** (HC-5), which is the only
signal that survives into a match and therefore the transport for
``rule_source``. Compilation uses ``yara.compile(filepaths=...)`` because
``sources=`` cannot resolve a YARA ``include``: it has no base directory.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pillar.logging_setup import get_logger
from pillar.scanner.rulepack import (
    BUILTIN_NAMESPACE,
    BUILTIN_ORIGIN,
    INDEX_FILENAME,
    NOTICE_FILENAME,
    RULE_SUFFIXES,
    UNKNOWN_ORIGIN,
    RuleOrigin,
    RulePack,
    file_type_allowed,
    parse_file_types,
)

log = get_logger(__name__)

try:
    import yara  # type: ignore[import-untyped]

    YARA_AVAILABLE = True
except ImportError:
    yara = None  # type: ignore[assignment]
    YARA_AVAILABLE = False


#: External variables defined for every compile. Rules shipped by upstream
#: projects sometimes test these; without a definition they fail to compile and
#: are silently skipped. They are a safety net, not a contract: nothing in this
#: repo depends on a rule reading them. All default to the empty string, which is
#: what a rule sees when the value is unknown.
EXTERNAL_VARIABLES: dict[str, str] = {
    "filepath": "",
    "filename": "",
    "extension": "",
    "filetype": "",
    "owner": "",
}

#: Namespace key used for Pillar's own rules. Imported from
#: :mod:`pillar.scanner.rulepack` (rather than redefined here) so the engine and
#: the tier resolver cannot disagree about which namespace means "trusted".
#: ``BUILTIN_NAMESPACE`` is re-exported for callers that imported it from here.

#: Number of rules in :data:`BUILTIN_RULES`; used for reporting when the set is
#: compiled as a single unit.
BUILTIN_RULE_COUNT = 3


@dataclass
class YaraMatch:
    rule: str
    namespace: str
    tags: list[str] = field(default_factory=list)


# Minimal built-in ruleset used when no external rules directory is configured.
BUILTIN_RULES = r'''
rule Webshell_PHP_Obfuscated_Eval
{
    meta:
        description = "PHP webshell using nested decode chains"
        severity = "high"
    strings:
        $a = /eval\s*\(\s*(gzinflate|gzuncompress|base64_decode|str_rot13)\s*\(/ ascii
        $b = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ ascii
    condition:
        $a and $b
}

rule Webshell_PHP_Simple_Cmd
{
    meta:
        description = "PHP command execution webshell"
        severity = "high"
    strings:
        $a = /\b(shell_exec|system|passthru|exec|popen)\s*\(/ ascii
        $b = /\$_(GET|POST|REQUEST|COOKIE)\s*\[/ ascii
    condition:
        $a and $b
}

rule PHP_Obfuscated_Payload
{
    meta:
        description = "Long packed payload with decode primitives"
        severity = "medium"
    strings:
        $a = /['\"][0-9a-fA-F]{512,}['\"]/ ascii
        $b = /(base64_decode|gzinflate|str_rot13|chr\s*\(\s*\d+\s*\)\s*\.)/ ascii
    condition:
        $a and $b
}
'''


class YaraEngine:
    """Compile and match YARA rules, with or without a hub-installed pack.

    Args:
        rules_dir: Directory the hub installs rules into. ``None`` or a missing
            directory both mean "built-in rules only", which is the production
            state of a client with no hub configured.
        extended_rule_file_types: Comma-separated extensions (or the token
            ``elf``) that external-pack rules may run on. Empty means every file
            type is scanned by every rule.
    """

    def __init__(
        self,
        rules_dir: Path | None = None,
        *,
        extended_rule_file_types: str = "",
    ) -> None:
        self._rules_dir = rules_dir
        self._rules: _RuleUnit | None = None
        self._builtin_unit: _RuleUnit | None = None
        self._rule_count = 0
        self._skipped = 0
        self._pack: RulePack | None = None
        self._rule_files: tuple[str, ...] = ()
        self._file_types = parse_file_types(extended_rule_file_types)
        if not YARA_AVAILABLE:
            log.info("yara-python not installed; YARA scanning disabled")
            return
        try:
            self._load(rules_dir)
        except Exception:
            log.exception("failed to compile YARA rules; YARA scanning disabled")
            self._rules = None
            self._rule_count = 0

    # --- compilation --------------------------------------------------

    def _load(self, rules_dir: Path | None) -> None:
        """Compile the built-ins, then whatever external pack is installed."""
        self._builtin_unit = _compile_builtin()
        external, pack, namespaces = self._compile_external(rules_dir)
        self._pack = pack
        self._rule_files = namespaces
        self._rules = _merge(self._builtin_unit, external)
        if self._rules is None:
            # Nothing at all compiled: leave YARA unavailable rather than
            # reporting an empty rule set as healthy.
            self._rule_count = 0
            return
        builtin_count = BUILTIN_RULE_COUNT if self._builtin_unit is not None else 0
        self._rule_count = builtin_count + len(namespaces)

    def reload(self, rules_dir: Path | None = None) -> bool:
        """Recompile the rule set in place, optionally from a new directory.

        A hub installs new rules under the state directory while the agent is
        running; without this the process keeps matching yesterday's rules until
        someone restarts it, and a rule published to fix a false positive has no
        effect until then. The compile is all-or-nothing: if the new directory
        yields nothing usable, the previous rule set is kept rather than
        disabling YARA on a live server.

        Args:
            rules_dir: Directory to load instead. ``None`` reloads the current.

        Returns:
            ``True`` when the rule set changed, ``False`` when YARA is
            unavailable or the reload failed and the old rules were retained.
        """
        if not YARA_AVAILABLE:
            return False
        target = rules_dir if rules_dir is not None else self._rules_dir
        previous = self._snapshot()

        self._rules = None
        self._builtin_unit = None
        self._rule_count = 0
        self._skipped = 0
        self._pack = None
        self._rule_files = ()
        self._rules_dir = target
        try:
            self._load(target)
        except Exception:
            log.exception("YARA reload failed; keeping the previous rule set")
            self._restore(previous)
            return False

        if self._rules is None and previous[0] is not None:
            self._restore(previous)
            return False

        log.info(
            "YARA: reloaded %d rule file(s) from %s (%d skipped)",
            len(self._rule_files),
            target,
            self._skipped,
        )
        return True

    def _snapshot(self) -> tuple[Any, ...]:
        return (
            self._rules,
            self._builtin_unit,
            self._rule_count,
            self._skipped,
            self._rules_dir,
            self._pack,
            self._rule_files,
        )

    def _restore(self, snapshot: tuple[Any, ...]) -> None:
        (
            self._rules,
            self._builtin_unit,
            self._rule_count,
            self._skipped,
            self._rules_dir,
            self._pack,
            self._rule_files,
        ) = snapshot

    def _compile_external(
        self, rules_dir: Path | None
    ) -> tuple[_RuleUnit | None, RulePack | None, tuple[str, ...]]:
        """Compile the installed external pack.

        Returns ``(unit, pack, compiled_namespaces)``. ``unit`` is ``None`` when
        there is no pack or nothing in it compiled.
        """
        if rules_dir is None:
            return None, None, ()
        root = Path(rules_dir)
        if not root.is_dir():
            return None, None, ()

        pack = RulePack.load(root)
        if pack is not None:
            for namespace, paths in pack.duplicate_namespaces().items():
                log.warning(
                    "rulepack: %d files claim namespace %s (%s); only the first is compiled",
                    len(paths),
                    namespace,
                    ", ".join(paths),
                )

        candidates = _collect_rule_files(root, pack, self)
        if not candidates:
            return None, pack, ()

        # filepaths= (not sources=) because a rule using YARA `include` needs its
        # base directory, which compiling from strings does not provide.
        good = self._largest_compilable(candidates)
        if not good:
            return None, pack, ()
        try:
            unit = _FileRuleUnit(
                yara.compile(
                    filepaths={name: str(path) for name, path in good.items()},
                    externals=EXTERNAL_VARIABLES,
                ),
                frozenset(good),
            )
        except Exception:
            # The bisection only ever reports subsets that compiled on their
            # own; failing here means the recompile source set is unusable.
            log.exception("YARA: the external rule pack could not be recompiled")
            return None, pack, ()
        return unit, pack, tuple(sorted(good))

    def _largest_compilable(self, candidates: dict[str, Path]) -> dict[str, Path]:
        """Return the largest subset of *candidates* that compiles as one unit.

        A single malformed rule in a 2000-file pack must not disable YARA, so on
        failure we bisect to isolate the offenders. The happy path is a single
        compile call.

        Only the **external pack** goes through this: the built-in rules are
        compiled separately, so a conflict inside the pack can never discard
        them.
        """
        if not candidates:
            return {}
        try:
            _compile_paths(candidates)
            return candidates
        except Exception:
            pass

        if len(candidates) == 1:
            name = next(iter(candidates))
            self._skipped += 1
            log.debug("YARA: skipping rule %s (does not compile)", name)
            return {}

        names = list(candidates)
        mid = len(names) // 2
        left = self._largest_compilable({n: candidates[n] for n in names[:mid]})
        right = self._largest_compilable({n: candidates[n] for n in names[mid:]})
        merged = {**left, **right}

        if len(merged) < len(candidates):
            # Each half compiles alone; confirm they still compile together
            # (duplicate rule names across files are the usual culprit).
            try:
                _compile_paths(merged)
            except Exception:
                log.debug("YARA: cross-file conflict, keeping the first half only")
                return left
        return merged

    # --- properties ---------------------------------------------------

    @property
    def rules_dir(self) -> Path | None:
        return self._rules_dir

    @property
    def available(self) -> bool:
        return self._rules is not None

    @property
    def rule_count(self) -> int:
        """Built-in rules plus external rule files that compiled."""
        return self._rule_count

    @property
    def skipped_count(self) -> int:
        """Number of rule files that could not be read, verified or compiled."""
        return self._skipped

    @property
    def pack(self) -> RulePack | None:
        """The index behind the installed pack, when one was found."""
        return self._pack

    @property
    def rule_file_count(self) -> int:
        """Number of external rule files compiled."""
        return len(self._rule_files)

    @property
    def file_types(self) -> frozenset[str]:
        """File types external-pack rules run on (empty = all)."""
        return self._file_types

    def origin_for_namespace(self, namespace: str) -> RuleOrigin:
        """Resolve a match's namespace to its source, tier and licence.

        With no ``INDEX.json`` there is no provenance for any third-party file,
        so only Pillar's own namespace is trusted: a legacy flat pack resolves to
        :data:`UNKNOWN_ORIGIN` (tier ``extended``, report-only) rather than to
        ``core``. That is the difference between reporting a broad upstream rule
        and quarantining a customer's file on its word.
        """
        if namespace == BUILTIN_NAMESPACE:
            return BUILTIN_ORIGIN
        if self._pack is None:
            return UNKNOWN_ORIGIN
        return self._pack.origin_for_namespace(namespace)

    def scan_allowed(self, path: Path) -> bool:
        """Whether the external pack may be run on *path* at all.

        Built-in rules always run; this only gates the third-party pack, whose
        rules are numerous and written for web files. A ``.png`` does not need a
        few hundred PHP/WordPress rules run over it.
        """
        return file_type_allowed(path, self._file_types)

    # --- matching -----------------------------------------------------

    def scan_data(self, data: bytes, timeout: int = 30) -> list[YaraMatch]:
        """Scan an in-memory buffer (used by tests and WAF upload inspection)."""
        if self._rules is None:
            return []
        try:
            matches = self._rules.match(data=data, timeout=timeout)
        except Exception as exc:
            log.debug("yara data scan error: %s", exc)
            return []
        return [
            YaraMatch(rule=m.rule, namespace=m.namespace, tags=list(m.tags)) for m in matches
        ]

    def scan_file(self, path: Path, timeout: int = 30) -> list[YaraMatch]:
        if self._rules is None:
            return []
        try:
            matches = self._rules.match(str(path), timeout=timeout)
        except Exception as exc:
            log.debug("yara scan error on %s: %s", path, exc)
            return []
        return [
            YaraMatch(rule=m.rule, namespace=m.namespace, tags=list(m.tags)) for m in matches
        ]

    def scan_file_for_type(
        self, path: Path, *, allow_external: bool, timeout: int = 30
    ) -> list[YaraMatch]:
        """Match *path*, optionally restricting the external pack.

        With ``allow_external=False`` only Pillar's own rules run, so a file
        type the pack is not meant to inspect still gets the built-in webshell
        coverage instead of being skipped entirely.
        """
        if allow_external:
            return self.scan_file(path, timeout=timeout)
        if self._builtin_unit is None:
            return []
        try:
            matches = self._builtin_unit.match(str(path), timeout=timeout)
        except Exception as exc:
            log.debug("yara built-in scan error on %s: %s", path, exc)
            return []
        return [
            YaraMatch(rule=m.rule, namespace=m.namespace, tags=list(m.tags)) for m in matches
        ]


# ---------------------------------------------------------------------------
# Rule units
# ---------------------------------------------------------------------------


class _RuleUnit:
    """A compiled ``yara.Rules`` object, optionally filtered by namespace."""

    def __init__(self, rules: Any, namespaces: frozenset[str] | None = None) -> None:
        self._rules = rules
        self._namespaces = namespaces

    def match(self, *args: Any, **kwargs: Any) -> list[Any]:
        matches = self._rules.match(*args, **kwargs)
        if self._namespaces is None:
            return list(matches)
        # Defensive: a namespace outside the compiled set must never be reported,
        # because the set is what `rule_source` attribution is derived from.
        return [m for m in matches if m.namespace in self._namespaces]


class _FileRuleUnit(_RuleUnit):
    """Rules compiled from files: their namespaces are known up front."""


def _merge(builtin: _RuleUnit | None, external: _RuleUnit | None) -> _RuleUnit | None:
    """Combine the built-in unit and the external pack into one matcher."""
    if builtin is None and external is None:
        return None
    if external is None:
        return builtin
    if builtin is None:
        return external
    return _RuleUnit(_CombinedRules(builtin, external))


class _CombinedRules:
    """Two compiled rule sets exposed as one matcher.

    ``yara.Rules`` cannot be merged, and compiling the built-ins together with
    the external pack is what used to let a duplicate rule name in the pack
    discard a whole half of the set. Matching both and concatenating keeps the
    built-ins independent, which is the property worth paying for.
    """

    def __init__(self, builtin: _RuleUnit, external: _RuleUnit) -> None:
        self._units = (builtin, external)

    def match(self, *args: Any, **kwargs: Any) -> list[Any]:
        matches: list[Any] = []
        for unit in self._units:
            try:
                matches.extend(unit.match(*args, **kwargs))
            except Exception:  # noqa: BLE001 - one unit failing must not hide the other
                log.exception("YARA: a rule unit failed to match")
        return matches


# ---------------------------------------------------------------------------
# Compilation helpers
# ---------------------------------------------------------------------------


def _compile_builtin() -> _RuleUnit | None:
    """Compile Pillar's own rules as a standalone unit.

    Logged loudly on failure even though it cannot be recovered from at runtime:
    the built-in webshell rules are the baseline protection on a hosting server,
    so losing them must never be silent.

    The namespace is set to :data:`BUILTIN_NAMESPACE` **explicitly**. A bare
    ``yara.compile(source=...)`` puts every match in the namespace ``"default"``,
    which would then be indistinguishable from an unknown third-party rule: the
    tier resolver would treat Pillar's own trusted rules as ``extended`` and stop
    auto-quarantining a confirmed webshell. The name is the only signal the
    resolver has, so it has to be set here.
    """
    try:
        # ``sources={...}`` with an explicit key, not ``source=...``: the latter
        # lands every match in the namespace "default".
        return _RuleUnit(
            yara.compile(
                sources={BUILTIN_NAMESPACE: BUILTIN_RULES},
                externals=EXTERNAL_VARIABLES,
            )
        )
    except Exception:
        log.exception("YARA: the built-in rule set failed to compile")
        return None


def _compile_paths(candidates: dict[str, Path]) -> Any:
    """Compile ``{namespace: path}`` with the external variables defined."""
    return yara.compile(
        filepaths={name: str(path) for name, path in candidates.items()},
        externals=EXTERNAL_VARIABLES,
    )


def _collect_rule_files(
    root: Path, pack: RulePack | None, engine: YaraEngine
) -> dict[str, Path]:
    """Return ``{namespace: path}`` for the files to compile.

    With an index, only the files it lists are compiled, each verified against
    its sha256, so a tampered or half-written file is never compiled. Without
    an index, every rule file under the directory is loaded recursively: an
    older snapshot (or the flat pack the removed feed mode left behind) must
    still work instead of silently losing every rule.
    """
    if pack is not None:
        selected: dict[str, Path] = {}
        for entry in pack.files:
            path = root / entry.path
            if not path.is_file():
                log.warning(
                    "rulepack: indexed file %s is missing from disk; skipping it", entry.path
                )
                engine._skipped += 1
                continue
            if not pack.verify(path, entry.sha256):
                engine._skipped += 1
                continue
            namespace = entry.namespace
            if namespace in selected:
                # Same source, same basename, different subdirectory: HC-5's
                # canonical key cannot distinguish them. Use the full relative
                # path rather than dropping a rule the hub shipped.
                namespace = entry.fallback_namespace
                if namespace in selected:
                    engine._skipped += 1
                    continue
                log.debug(
                    "rulepack: namespace %s collides; compiling %s as %s",
                    entry.namespace,
                    entry.path,
                    namespace,
                )
            selected[namespace] = path
        return selected

    selected = {}
    for path in _iter_rule_files(root):
        relative = path.relative_to(root)
        namespace = relative.as_posix()
        for suffix in RULE_SUFFIXES:
            if namespace.endswith(suffix):
                namespace = namespace[: -len(suffix)]
                break
        if not namespace:
            continue
        if namespace in selected:
            engine._skipped += 1
            log.warning(
                "rulepack: two rule files share the namespace %s; only %s is compiled",
                namespace,
                selected[namespace].name,
            )
            continue
        selected[namespace] = path
    return selected


def _iter_rule_files(root: Path):  # noqa: ANN201 - iterator of Path
    """Yield rule files below *root*, sorted, skipping metadata members."""
    try:
        candidates = sorted(root.rglob("*"))
    except OSError:
        return
    for path in candidates:
        if not path.is_file():
            continue
        name = path.name
        if name in (INDEX_FILENAME, NOTICE_FILENAME) or name.startswith("."):
            continue
        if name.endswith(RULE_SUFFIXES):
            yield path
