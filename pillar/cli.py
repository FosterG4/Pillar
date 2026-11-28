"""Pillar CLI."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

import typer

from pillar import __version__
from pillar.config import HubConfigError, Mode, Settings, load_settings
from pillar.findings_db import FindingsDB
from pillar.intel.cache import IntelCache
from pillar.intel.scheduler import IntelScheduler
from pillar.logging_setup import get_logger, setup_logging
from pillar.remediation.cleaner import InjectionCleaner
from pillar.remediation.policy import PolicyEngine, RemediationExecutor
from pillar.remediation.process import ProcessRemediator
from pillar.remediation.quarantine import QuarantineVault
from pillar.remediation.wordpress import WordPressRemediator
from pillar.scanner.pipeline import Scanner, Verdict
from pillar.scanner.watcher import Watcher

app = typer.Typer(help="Pillar — antimalware & WAF for cPanel servers", no_args_is_help=True)
intel_app = typer.Typer(help="Threat intel feed management")
quarantine_app = typer.Typer(help="Quarantine management")
remediate_app = typer.Typer(help="Server remediation (cron, processes, WordPress)")
waf_app = typer.Typer(help="WAF inspection and machine-learning models")
ml_app = typer.Typer(help="Machine-learning detection models")
app.add_typer(intel_app, name="intel")
app.add_typer(quarantine_app, name="quarantine")
app.add_typer(remediate_app, name="remediate")
app.add_typer(waf_app, name="waf")
waf_app.add_typer(ml_app, name="ml")

log = get_logger(__name__)

#: How often the long-running watcher re-checks its YARA rule directory, so a
#: hub-published rule change takes effect without a restart.
RULES_RELOAD_SECONDS = 60.0


def _ctx():
    settings = load_settings()
    setup_logging(settings)
    settings.ensure_dirs()
    cache = IntelCache(settings.resolved_db_path)
    db = FindingsDB(settings.resolved_db_path)
    vault = QuarantineVault(settings.resolved_quarantine_dir, db)
    return settings, cache, db, vault


@app.command("remediate-serve")
def remediate_serve(
    socket_path: Path | None = typer.Option(  # noqa: B008
        None, "--socket", help="Unix socket to listen on (default <state_dir>/remediate.sock)"
    ),
    allow_root: list[str] = typer.Option(  # noqa: B008
        [], "--allow-root", help="Repeatable; roots remediation may write inside"
    ),
) -> None:
    """Run the privileged remediation helper (systemd: pillar-remediate.service).

    This is the only Pillar process that writes under /home. It runs as root
    with no network access, accepts four structured operations over a unix
    socket, and validates every path against an allowlist. The unprivileged
    watcher and API talk to it instead of touching customer files themselves.
    """
    from pillar.remediation.privileged import (
        AllowedRoots,
        UnsupportedPlatformError,
        default_service_ids,
        serve,
    )

    settings = load_settings()
    setup_logging(settings)
    settings.ensure_dirs()
    db = FindingsDB(settings.resolved_db_path)
    roots = list(allow_root) or None
    vault = QuarantineVault(settings.resolved_quarantine_dir, db, allowed_roots=roots)
    cleaner = InjectionCleaner(backup_dir=settings.resolved_backup_dir)
    allowed = AllowedRoots.from_config(roots)
    target = socket_path or (settings.state_dir / "remediate.sock")
    # The socket is chowned to the service group and the peer check only admits
    # that uid/gid; without this the unprivileged client gets EACCES and every
    # remediation silently falls back to "cleaner not configured".
    svc_uid, svc_gid = default_service_ids()
    if svc_gid is None:
        typer.secho(
            "warning: the 'pillar' group does not exist; the socket cannot be shared "
            "with the unprivileged services",
            fg=typer.colors.YELLOW,
        )
    typer.echo(
        f"pillar remediation helper on {target} (roots: {allowed.describe()}, "
        f"client uid={svc_uid} gid={svc_gid})"
    )
    try:
        serve(target, vault, cleaner, allowed, allowed_uid=svc_uid, allowed_gid=svc_gid)
    except UnsupportedPlatformError as exc:
        typer.secho(str(exc), fg=typer.colors.RED)
        raise typer.Exit(code=1) from exc


def _build_executor(
    settings: Settings,
    vault: QuarantineVault,
    scanner: Scanner,
    *,
    dry_run: bool,
) -> RemediationExecutor:
    """Wire every remediation collaborator and return an executor.

    Leaving ``cleaner``/``wordpress``/``process`` unset is not a harmless
    omission: the policy engine then answers "skipped: no ... configured" for
    ``CLEAN``, ``PATCH_WORDPRESS`` and ``KILL_PROCESS`` in *active* mode too, so
    a malicious file is quarantined instead of cleaned while the report still
    looks successful. The scanner is passed as well so a clean is verified by
    the full hash/YARA/heuristic stack rather than by the injection detector
    alone.

    Privilege model: when ``pillar-remediate.service`` is running
    (``<state_dir>/remediate.sock`` exists) the vault and cleaner are replaced
    by a client that forwards to it. That is what lets this process — running
    as the unprivileged ``pillar`` user with ``/home`` read-only — still
    quarantine and clean, because the helper is the process that actually
    holds the write access. Without the helper the local objects are used,
    which works only for an operator running as root by hand.
    """
    from pillar.remediation.privileged import PrivilegedClient

    socket_path = settings.state_dir / "remediate.sock"
    if socket_path.exists():
        client = PrivilegedClient(socket_path)
        try:
            client.ping()
        except Exception:  # noqa: BLE001 - fall back to the in-process objects
            log.warning(
                "remediation helper socket exists but is not answering; "
                "using the in-process vault (needs write access to the web roots)"
            )
        else:
            log.debug("delegating remediation to the privileged helper at %s", socket_path)
            return RemediationExecutor(
                vault=client,  # type: ignore[arg-type]
                cleaner=client,  # type: ignore[arg-type]
                wordpress=WordPressRemediator(dry_run=dry_run),
                process=ProcessRemediator(dry_run=dry_run),
                scanner=scanner,
                dry_run=dry_run,
            )

    return RemediationExecutor(
        vault=vault,
        cleaner=InjectionCleaner(backup_dir=settings.resolved_backup_dir),
        wordpress=WordPressRemediator(dry_run=dry_run),
        process=ProcessRemediator(dry_run=dry_run),
        scanner=scanner,
        dry_run=dry_run,
    )


@app.command()
def version() -> None:
    """Show version."""
    typer.echo(f"pillar {__version__}")


@app.command()
def token(
    action: str = typer.Argument("create", help="create | show"),
) -> None:
    """Create or display the API bearer token.

    `create` prints a fresh token and the line to add to /etc/pillar/pillar.env.
    It does not write the file: an operator should place the secret deliberately.
    """
    import secrets

    if action == "create":
        value = secrets.token_urlsafe(32)
        typer.echo("Add this line to /etc/pillar/pillar.env (mode 0600):")
        typer.echo("")
        typer.secho(f"PILLAR_API_TOKEN={value}", fg=typer.colors.GREEN)
        typer.echo("")
        typer.echo("Then restart the API: systemctl restart pillar-api")
        return

    if action == "show":
        settings = load_settings()
        configured = settings.api_token.get_secret_value()
        if not configured:
            typer.secho("No API token configured.", fg=typer.colors.YELLOW)
            raise typer.Exit(code=1)
        # Never print the token itself; show only that it exists and its length.
        typer.echo(f"API token is configured ({len(configured)} characters).")
        return

    typer.secho(f"Unknown action: {action} (expected create or show)", fg=typer.colors.RED)
    raise typer.Exit(code=2)


def _watch_roots(settings: Settings, explicit: list[Path] | None) -> list[Path]:
    """Roots for ``pillar watch``: CLI/config roots plus the watch registry.

    ``--path`` wins over ``PILLAR_WATCH_PATHS``; either is combined with the
    roots of every non-suspended account recorded by the cPanel hooks. A
    missing or unreadable registry must never stop the watcher, so it is
    skipped with a logged error.
    """
    candidates: list[Path] = list(explicit or settings.resolved_watch_paths)
    try:
        # Imported lazily: pillar.api pulls in the optional FastAPI dependency.
        from pillar.api.watch_registry import WatchRegistry

        registry = WatchRegistry(settings.state_dir / "watch" / "accounts.json")
        registry.load()
        candidates.extend(Path(root) for root in registry.active_roots())
    except Exception:
        log.exception("watch registry unavailable; continuing without it")

    roots: list[Path] = []
    for root in candidates:
        if root.is_dir() and root not in roots:
            roots.append(root)
    return roots


@app.command()
def watch(
    path: list[Path] = typer.Option(  # noqa: B008
        None,
        "--path",
        "-p",
        help=(
            "Directory to watch (repeatable). Overrides PILLAR_WATCH_PATHS; "
            "the watch registry is always included."
        ),
    ),
    debounce: float | None = typer.Option(  # noqa: B008
        None,
        "--debounce",
        min=0.1,
        max=60.0,
        help="Coalesce window per file, seconds (default: PILLAR_WATCH_DEBOUNCE_SECONDS)",
    ),
    mode: Mode | None = typer.Option(  # noqa: B008
        None, "--mode", help="Override policy mode for this run (detect-only|active)"
    ),
) -> None:
    """Watch web roots and scan files as they change (real-time protection).

    Runs until SIGINT/SIGTERM. The watcher fires callbacks on a background
    thread while the SQLite handles are thread-bound, so paths are marshalled
    through a queue and every scan happens on the main thread.
    """
    import queue
    import signal
    import threading

    settings, cache, db, vault = _ctx()
    effective_mode = mode or settings.mode
    effective_debounce = debounce if debounce is not None else settings.watch_debounce_seconds

    roots = _watch_roots(settings, path)
    if not roots:
        default_root = Path("/home")
        if default_root.is_dir():
            roots = [default_root]
        else:
            typer.secho(
                "No watchable directory. Pass --path <dir> (repeatable).",
                fg=typer.colors.RED,
            )
            raise typer.Exit(code=2)

    scanner = Scanner.from_settings(settings, cache)
    engine = PolicyEngine(
        mode=effective_mode, extended_action=settings.rules_extended_action
    )
    executor = _build_executor(
        settings, vault, scanner, dry_run=effective_mode == "detect-only"
    )

    def handle(target: Path) -> None:
        try:
            result = scanner.scan_file(target)
        except OSError as exc:
            log.debug("scan skipped %s: %s", target, exc)
            return
        if result.verdict == Verdict.CLEAN:
            return
        owner = _owner_of(target)
        try:
            sha = _file_sha256(target)
        except OSError:
            sha = ""
        typer.secho(
            f"[{result.verdict.value.upper():10s}] {target}",
            fg=typer.colors.RED if result.verdict == Verdict.MALICIOUS else typer.colors.YELLOW,
        )
        for reason in result.reasons:
            typer.echo(f"    - {reason}")
        db.save_finding(
            str(target),
            result.verdict.value,
            result.reasons,
            sha,
            scan_type="realtime",
            rule_source=result.rule_source,
            rule_tier=result.rule_tier,
            rule_license=result.rule_license,
        )
        decision = engine.decide(result, owner=owner)
        typer.echo(f"    policy: {engine.explain(decision)}")
        outcome = executor.execute(
            decision,
            {
                "path": str(target),
                "sha256": sha,
                "reasons": result.reasons,
                "owner": owner,
                "rule_source": result.rule_source,
                "rule_tier": result.rule_tier,
                "rule_license": result.rule_license,
            },
        )
        for action, res in outcome.items():
            mark = "ok" if res["success"] else "--"
            typer.echo(f"    action {action}: [{mark}] {res['detail']}")

    pending: queue.Queue[Path] = queue.Queue()
    stop = threading.Event()

    def _on_signal(signum: int, _frame: object) -> None:
        log.info("signal %d received, stopping", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    watcher = Watcher(roots, pending.put, debounce_seconds=effective_debounce)
    watcher.start()
    typer.echo(
        f"Watching {', '.join(str(r) for r in roots)} "
        f"(debounce={effective_debounce:.1f}s, mode={effective_mode}). Ctrl-C to stop."
    )

    # Hot reload: a hub installs new rules under the state directory while this
    # process runs. Without a periodic check the watcher would keep matching the
    # rules it compiled at start-up until someone restarted the service, so a
    # published rule fix would have no effect. Reload is cheap when nothing
    # changed (a directory scan), so a short interval is acceptable.
    rules_dir = settings.resolved_yara_rules_dir
    next_reload = time.monotonic() + RULES_RELOAD_SECONDS

    try:
        while not stop.is_set():
            if time.monotonic() >= next_reload:
                next_reload = time.monotonic() + RULES_RELOAD_SECONDS
                try:
                    if scanner.reload(rules_dir):
                        log.info("reloaded rules from %s", rules_dir)
                except Exception:  # noqa: BLE001 - never stop watching over a reload
                    log.exception("rule reload failed; keeping the current rules")
            try:
                target = pending.get(timeout=0.5)
            except queue.Empty:
                continue
            handle(target)
    finally:
        watcher.stop()
        typer.echo("Watcher stopped.")


def _owner_of(path: Path) -> str | None:
    """cPanel account owning *path*: the first component under /home."""
    parts = path.parts
    if len(parts) > 2 and parts[1] == "home":
        return parts[2]
    return None


@app.command()
def scan(
    path: Path = typer.Argument(  # noqa: B008 - typer requires call in default
        ..., exists=True, readable=True, help="File or directory to scan"
    ),
    mode: Mode | None = typer.Option(  # noqa: B008
        None, "--mode", help="Override policy mode for this run (detect-only|active)"
    ),
    owner: str | None = typer.Option(None, "--owner", help="cPanel user owning the scanned paths"),  # noqa: B008
    quarantine: bool = typer.Option(  # noqa: B008
        False,
        "--quarantine",
        help="Quarantine malicious files even in detect-only mode",
    ),
) -> None:
    """Scan a file or directory tree and apply the configured policy."""
    settings, cache, db, vault = _ctx()
    engine = PolicyEngine(
        mode=mode or settings.mode, extended_action=settings.rules_extended_action
    )
    scanner = Scanner.from_settings(settings, cache)
    # --quarantine forces the vault action on, overriding detect-only's dry run.
    executor = _build_executor(
        settings,
        vault,
        scanner,
        dry_run=(mode or settings.mode) == "detect-only" and not quarantine,
    )
    if path.is_file():
        results = [scanner.scan_file(path)]
    else:
        results = list(scanner.scan_tree(path))
        with typer.progressbar(length=len(results), label="Scanning") as bar:
            for _r in results:
                bar.update(1)
    counts = {"clean": 0, "suspicious": 0, "malicious": 0}
    for r in results:
        counts[r.verdict.value] += 1
        if r.verdict == Verdict.CLEAN:
            continue
        typer.secho(
            f"[{r.verdict.value.upper():10s}] {r.path}",
            fg=typer.colors.RED if r.verdict == Verdict.MALICIOUS else typer.colors.YELLOW,
        )
        for reason in r.reasons:
            typer.echo(f"    - {reason}")
        sha = _file_sha256(Path(r.path))
        db.save_finding(
            r.path,
            r.verdict.value,
            r.reasons,
            sha,
            rule_source=r.rule_source,
            rule_tier=r.rule_tier,
            rule_license=r.rule_license,
        )
        decision = engine.decide(r, owner=owner)
        typer.echo(f"    policy: {engine.explain(decision)}")
        outcome = executor.execute(
            decision,
            {
                "path": r.path,
                "sha256": sha,
                "reasons": r.reasons,
                "owner": owner,
                "rule_source": r.rule_source,
                "rule_tier": r.rule_tier,
                "rule_license": r.rule_license,
            },
        )
        for action, res in outcome.items():
            mark = "ok" if res["success"] else "--"
            typer.echo(f"    action {action}: [{mark}] {res['detail']}")
    typer.echo(
        f"\nScanned: {len(results)} files | clean: {counts['clean']} | "
        f"suspicious: {counts['suspicious']} | malicious: {counts['malicious']}"
    )


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


@remediate_app.command("cron")
def remediate_cron(
    cron_dir: Path = typer.Option(  # noqa: B008
        Path("/var/spool/cron"), "--dir", help="Directory containing crontab files"
    ),
    apply: bool = typer.Option(False, "--apply", help="Actually remove suspicious lines (default: report only)"),  # noqa: B008
) -> None:
    """Find (and optionally remove) suspicious cron entries."""
    _settings, _cache, _db, _vault = _ctx()
    rem = ProcessRemediator(dry_run=not apply)
    findings = rem.find_suspicious_cron_entries([cron_dir])
    if not findings:
        typer.secho("No suspicious cron entries found.", fg=typer.colors.GREEN)
        return
    for f in findings:
        typer.secho(f"[CRON] {f.cron_file}:{f.line_number}: {f.line.strip()}", fg=typer.colors.YELLOW)
        typer.echo(f"    reason: {f.reason}")
        if apply:
            removed = rem.remove_cron_line(f.cron_file, f.line)
            typer.echo(f"    removed: {removed}")


@remediate_app.command("processes")
def remediate_processes(
    kill: bool = typer.Option(False, "--kill", help="Kill suspicious processes (default: report only)"),  # noqa: B008
) -> None:
    """Find (and optionally kill) suspicious processes."""
    _settings, _cache, _db, _vault = _ctx()
    rem = ProcessRemediator(dry_run=not kill)
    findings = rem.find_suspicious_processes()
    if not findings:
        typer.secho("No suspicious processes found.", fg=typer.colors.GREEN)
        return
    for f in findings:
        typer.secho(f"[PID {f.pid}] {f.user}: {f.command[:100]}", fg=typer.colors.RED)
        typer.echo(f"    exe: {f.exe_path} | reason: {f.reason}")
        if kill:
            typer.echo(f"    killed: {rem.kill_process(f.pid)}")


@remediate_app.command("wordpress")
def remediate_wordpress(
    path: Path = typer.Argument(  # noqa: B008
        ..., exists=True, help="WordPress installation directory"
    ),
    apply: bool = typer.Option(False, "--apply", help="Apply updates (default: report only)"),  # noqa: B008
) -> None:
    """Audit (and optionally harden) a WordPress installation."""
    _settings, _cache, _db, _vault = _ctx()
    wp = WordPressRemediator(dry_run=not apply)
    if not wp.is_available():
        typer.secho("wp-cli not available on PATH.", fg=typer.colors.RED)
        raise typer.Exit(1)
    verify = wp.core_verify(path)
    typer.echo(f"core integrity: {verify.get('integrity')}")
    if verify.get("modified_files"):
        for mf in verify["modified_files"][:20]:
            typer.secho(f"  modified: {mf}", fg=typer.colors.YELLOW)
    for kind, items in (
        ("plugin", wp.list_vulnerable_plugins(path)),
        ("theme", wp.list_vulnerable_themes(path)),
    ):
        if items:
            typer.secho(f"outdated {kind}s:", fg=typer.colors.YELLOW)
            for item in items:
                typer.echo(f"  {item.get('name')} {item.get('version')} -> {item.get('update_version')}")
    admins = wp.find_suspicious_admins(path)
    for a in admins:
        typer.secho(f"suspicious admin: {a.get('user_login')} (ID {a.get('ID')}) — {', '.join(a.get('reasons', []))}", fg=typer.colors.RED)
    if apply:
        results = wp.update_core_plugins_themes(path)
        for cmd, ok in results.items():
            typer.echo(f"update {cmd}: {'✓' if ok else '✗'}")


@intel_app.command("sync")
def intel_sync(
    only: str = typer.Option(  # noqa: B008
        "",
        "--only",
        help="Comma-separated job names to run (default: all). There is one "
        "source, so the only job is 'hub'.",
    ),
) -> None:
    """Sync threat intel from the Pillar hub.

    Exits non-zero when the hub is not configured, so the systemd intel unit
    shows as failed instead of quietly syncing nothing. A sync that runs but
    finds the hub unreachable still exits 0 with ``-1`` for the job: that is
    fail-open, and the previous snapshot keeps working.
    """
    settings, cache, _db, _vault = _ctx()
    try:
        scheduler = IntelScheduler(settings, cache)
    except HubConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        typer.echo(
            "Pillar has no standalone feed mode. Set PILLAR_HUB_URL and "
            "PILLAR_HUB_PUBKEYS in /etc/pillar/pillar.env.",
            err=True,
        )
        raise typer.Exit(code=2) from None
    results = scheduler.sync_once()
    if only:
        wanted = {n.strip() for n in only.split(",") if n.strip()}
        results = {k: v for k, v in results.items() if k in wanted}
    typer.echo(json.dumps(results, indent=2))
    typer.echo(f"cache: {cache.counts_by_source()}")


@intel_app.command("status")
def intel_status() -> None:
    """Show hub sync state, snapshot age/staleness, artifacts and cache counts."""
    settings, cache, _db, _vault = _ctx()
    # The artifacts a hub snapshot installs. Enumerated from
    # HubClient._apply_waf_and_ml; there are no per-feed names any more.
    feeds = {
        name: cache.feed_file(name)
        for name in ("hub_waf_rules", "hub_waf_rules_c", "hub_ml_model", "hub_yara_rules")
    }
    # Snapshot age and staleness. Without this "stale" existed only inside the
    # code: health() computed it, but no operator-facing surface reported it, so
    # a server that had silently stopped syncing looked healthy.
    hub_health: dict[str, Any] = {}
    if settings.hub_configured:
        try:
            from pillar.intel.hub import HubClient
            from pillar_common.bundle import load_public_keys

            client = HubClient(
                cache,
                None,  # type: ignore[arg-type]
                hub_url=settings.hub_url,
                public_keys=load_public_keys(settings.hub_pubkeys.get_secret_value()),
                channel=settings.hub_channel,
                state_dir=settings.state_dir,
                max_stale_hours=settings.hub_max_stale_hours,
            )
            hub_health = client.health()
        except Exception as exc:  # noqa: BLE001 - status must never fail hard
            hub_health = {"error": str(exc)}
    # Tiered rule pack: which sources are installed, at what tier, how big, and
    # whether the index agrees with the files on disk. This is the operator's
    # only view of rule provenance -- /findings shows it per finding, but not
    # what the pack as a whole contains.
    rules_dir = settings.resolved_yara_rules_dir
    rule_pack: dict[str, Any] = {
        "installed": False,
        "generated_at": "",
        "sources": [],
        "warnings": [],
    }
    try:
        from pillar.scanner.rulepack import pack_summary, verify_summary
        from pillar.scanner.yara_engine import YaraEngine

        rule_pack.update(pack_summary(rules_dir))
        engine = YaraEngine(rules_dir, extended_rule_file_types=settings.rules_file_types)
        rule_pack["rule_files"] = engine.rule_file_count
        rule_pack["skipped"] = engine.skipped_count
        rule_pack["compiled_rules"] = engine.rule_count
        rule_pack["available"] = engine.available
        rule_pack["warnings"] = verify_summary(engine, engine.pack)
        rule_pack["file_types"] = sorted(engine.file_types)
        rule_pack["extended_action"] = settings.rules_extended_action
        # Spell out the consequence of a missing index instead of leaving the
        # operator to infer it from `installed: false`. A Phase-10-era client
        # carries ~2,017 flat rules with no INDEX.json; those rules still match
        # and still produce findings, but they are report-only because there is
        # no provenance to justify an automatic quarantine. Without this line the
        # change looks like "YARA stopped working".
        external_rules = engine.rule_file_count
        if engine.pack is None:
            rule_pack["provenance"] = (
                "unavailable: no INDEX.json next to the installed rules, so every "
                f"external rule ({external_rules} file(s)) is report-only "
                "(tier extended). Built-in Pillar rules are unaffected. "
                "Remedy: 'pillar intel sync' with a snapshot that carries INDEX.json."
            )
            if external_rules and settings.rules_extended_action != "quarantine":
                rule_pack.setdefault("warnings", []).append(
                    f"{external_rules} external rule file(s) have no tier metadata; "
                    "matches are reported, not auto-quarantined "
                    "(PILLAR_RULES_EXTENDED_ACTION=quarantine to override)"
                )
        else:
            rule_pack["provenance"] = "indexed: tiers come from INDEX.json"
    except Exception as exc:  # noqa: BLE001 - status must never fail hard
        rule_pack["error"] = str(exc)
    typer.echo(
        json.dumps(
            {
                "hub_configured": settings.hub_configured,
                "hub_url": settings.hub_url,
                "hub_channel": settings.hub_channel,
                "hub_max_stale_hours": settings.hub_max_stale_hours,
                "hub_health": hub_health,
                "counts": cache.counts_by_source(),
                "sync_state": cache.sync_state(),
                "feed_files": feeds,
                "yara_rules_dir": str(rules_dir),
                "rule_pack": rule_pack,
            },
            indent=2,
            default=str,
        )
    )


@waf_app.command("inspect")
def waf_inspect(
    param: str = typer.Option("q", "--param", help="Parameter name to report in the verdict"),  # noqa: B008
    value: str = typer.Option(..., "--value", help="Request value to inspect"),  # noqa: B008
    site: str = typer.Option("", "--site", help="Site id for the per-site baseline"),  # noqa: B008
    rules_dir: Path | None = typer.Option(None, "--rules-dir", help="WAF rule pack directory"),  # noqa: B008
) -> None:
    """Inspect one value through rules + both ML models and print the verdict."""
    from pillar.waf.ml.baseline import SiteBaseline
    from pillar.waf.ml.detector import Detector, DetectorConfig

    settings, _cache, _db, _vault = _ctx()
    config = DetectorConfig(
        supervised_block=settings.ml_supervised_block,
        supervised_log=settings.ml_supervised_log,
        baseline_block=settings.ml_baseline_block,
        baseline_log=settings.ml_baseline_log,
        require_agreement=settings.ml_require_agreement,
        ml_enabled=settings.ml_enabled,
    )

    baseline = None
    if site:
        path = settings.resolved_ml_baseline_dir / f"{site}.json"
        if path.is_file():
            baseline = SiteBaseline.load(path)

    detector = Detector.from_paths(
        rules_dir=rules_dir or Path(__file__).parent / "waf" / "rules",
        model_path=settings.resolved_ml_model_path,
        config=config,
    )
    detector._baseline = baseline  # noqa: SLF001 - CLI wiring

    result = detector.inspect({param: value})
    typer.echo(result.explain())
    for signal in result.signals:
        typer.echo(f"  {signal.kind:10s} {signal.name:24s} {signal.score:.3f}  {signal.detail}")
    if result.blocked:
        typer.secho("verdict: BLOCK", fg=typer.colors.RED)
    elif result.action.value == "log":
        typer.secho("verdict: LOG", fg=typer.colors.YELLOW)
    else:
        typer.secho("verdict: ALLOW", fg=typer.colors.GREEN)


@ml_app.command("status")
def ml_status() -> None:
    """Show the supervised model and per-site baseline status."""
    from pillar.waf.ml.baseline import BaselineStore
    from pillar.waf.ml.supervised import load_or_seed

    settings, _cache, _db, _vault = _ctx()
    model = load_or_seed(settings.resolved_ml_model_path)
    store = BaselineStore(
        settings.resolved_ml_baseline_dir,
        remember_exact_values=settings.ml_baseline_exact_cache,
    )
    store.load_all()

    typer.echo(
        json.dumps(
            {
                "enabled": settings.ml_enabled,
                "thresholds": {
                    "supervised_block": settings.ml_supervised_block,
                    "supervised_log": settings.ml_supervised_log,
                    "baseline_block": settings.ml_baseline_block,
                    "baseline_log": settings.ml_baseline_log,
                    "require_agreement": settings.ml_require_agreement,
                },
                "supervised": model.metadata,
                "model_path": str(settings.resolved_ml_model_path),
                "baselines": {
                    "dir": str(settings.resolved_ml_baseline_dir),
                    "sites": store.site_ids(),
                },
            },
            indent=2,
            default=str,
        )
    )


@ml_app.command("train")
def ml_train(
    corpus: Path = typer.Argument(..., exists=True, readable=True, help="JSONL corpus"),  # noqa: B008
    output: Path | None = typer.Option(None, "--output", help="Where to write the model"),  # noqa: B008
    epochs: int = typer.Option(20, "--epochs", min=1, max=500),  # noqa: B008
    lr: float = typer.Option(0.1, "--lr", min=0.0001, max=10.0),  # noqa: B008
    l2: float = typer.Option(1e-4, "--l2", min=0.0),  # noqa: B008
    seed: int = typer.Option(0, "--seed"),  # noqa: B008
) -> None:
    """Train the supervised model from a JSONL corpus of {"value":..., "label":0|1}."""
    from pillar.waf.ml.supervised import SupervisedModel

    settings, _cache, _db, _vault = _ctx()
    samples: list[tuple[str, int]] = []
    for lineno, line in enumerate(corpus.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            row = json.loads(line)
            samples.append((str(row["value"]), int(row["label"])))
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            typer.secho(f"line {lineno}: skipped ({exc})", fg=typer.colors.YELLOW)

    if not samples:
        typer.secho("no usable samples in corpus", fg=typer.colors.RED)
        raise typer.Exit(code=1)

    model = SupervisedModel()
    model.train(samples, epochs=epochs, lr=lr, l2=l2, seed=seed)
    metrics = model.evaluate(samples)

    target = output or settings.resolved_ml_model_path
    target.parent.mkdir(parents=True, exist_ok=True)
    model.save(target)

    typer.echo(json.dumps({"samples": len(samples), "metrics": metrics}, indent=2))
    typer.secho(f"model written to {target}", fg=typer.colors.GREEN)


@ml_app.command("baseline")
def ml_baseline(
    site: str = typer.Argument(..., help="Site id (vhost) to build a baseline for"),  # noqa: B008
    corpus: Path = typer.Argument(..., exists=True, readable=True, help="JSONL of benign requests"),  # noqa: B008
    min_samples: int = typer.Option(50, "--min-samples", min=1),  # noqa: B008
) -> None:
    """Build a per-site baseline from a JSONL corpus of benign {"param":..., "value":...}."""
    from pillar.waf.ml.baseline import SiteBaseline

    settings, _cache, _db, _vault = _ctx()
    baseline = SiteBaseline(
        site,
        min_samples=min_samples,
        remember_exact_values=settings.ml_baseline_exact_cache,
    )
    observed = 0
    for lineno, line in enumerate(corpus.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            row = json.loads(line)
            baseline.observe(str(row["param"]), str(row["value"]))
            observed += 1
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            typer.secho(f"line {lineno}: skipped ({exc})", fg=typer.colors.YELLOW)

    target = settings.resolved_ml_baseline_dir / f"{site}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    baseline.save(target)

    typer.echo(json.dumps({"site": site, "observed": observed, "stats": baseline.stats()}, indent=2, default=str))
    typer.secho(f"baseline written to {target}", fg=typer.colors.GREEN)


@quarantine_app.command("list")
def quarantine_list() -> None:
    """List quarantined files."""
    _settings, _cache, _db, vault = _ctx()
    records = vault.list_records()
    if not records:
        typer.echo("No quarantined files.")
        return
    for r in records:
        typer.secho(f"[{r.id}] {r.original_path} ({r.verdict}, {r.sha256[:12]}…)", fg=typer.colors.YELLOW)


@quarantine_app.command("restore")
def quarantine_restore(record_id: str) -> None:
    """Restore a quarantined file to its original location."""
    _settings, _cache, _db, vault = _ctx()
    dest = vault.restore(record_id)
    typer.secho(f"Restored to {dest}", fg=typer.colors.GREEN)


if __name__ == "__main__":
    app()
