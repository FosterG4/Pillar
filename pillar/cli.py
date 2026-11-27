"""Pillar CLI."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import typer

from pillar import __version__
from pillar.config import Mode, load_settings
from pillar.findings_db import FindingsDB
from pillar.intel.cache import IntelCache
from pillar.intel.scheduler import IntelScheduler
from pillar.logging_setup import get_logger, setup_logging
from pillar.remediation.policy import PolicyEngine, RemediationExecutor
from pillar.remediation.process import ProcessRemediator
from pillar.remediation.quarantine import QuarantineVault
from pillar.remediation.wordpress import WordPressRemediator
from pillar.scanner.pipeline import Scanner, Verdict
from pillar.scanner.yara_engine import YaraEngine

app = typer.Typer(help="Pillar — antimalware & WAF for cPanel servers", no_args_is_help=True)
intel_app = typer.Typer(help="Threat intel feed management")
quarantine_app = typer.Typer(help="Quarantine management")
remediate_app = typer.Typer(help="Server remediation (cron, processes, WordPress)")
app.add_typer(intel_app, name="intel")
app.add_typer(quarantine_app, name="quarantine")
app.add_typer(remediate_app, name="remediate")

log = get_logger(__name__)


def _ctx():
    settings = load_settings()
    setup_logging(settings)
    settings.ensure_dirs()
    cache = IntelCache(settings.resolved_db_path)
    db = FindingsDB(settings.resolved_db_path)
    vault = QuarantineVault(settings.resolved_quarantine_dir, db)
    return settings, cache, db, vault


@app.command()
def version() -> None:
    """Show version."""
    typer.echo(f"pillar {__version__}")


@app.command()
def scan(
    path: Path = typer.Argument(  # noqa: B008 - typer requires call in default
        ..., exists=True, readable=True, help="File or directory to scan"
    ),
    mode: Mode | None = typer.Option(  # noqa: B008
        None, "--mode", help="Override policy mode for this run (detect-only|active)"
    ),
    owner: str | None = typer.Option(None, "--owner", help="cPanel user owning the scanned paths"),
) -> None:
    """Scan a file or directory tree and apply the configured policy."""
    settings, cache, db, vault = _ctx()
    engine = PolicyEngine(mode=mode or settings.mode)
    executor = RemediationExecutor(vault=vault, dry_run=(mode or settings.mode) == "detect-only")
    scanner = Scanner(
        cache,
        YaraEngine(settings.resolved_yara_rules_dir),
        max_file_size_mb=settings.max_file_size_mb,
        heuristics_enabled=settings.heuristics_enabled,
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
        db.save_finding(r.path, r.verdict.value, r.reasons, sha)
        decision = engine.decide(r, owner=owner)
        typer.echo(f"    policy: {engine.explain(decision)}")
        outcome = executor.execute(decision, {"path": r.path, "sha256": sha, "reasons": r.reasons, "owner": owner})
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
    apply: bool = typer.Option(False, "--apply", help="Actually remove suspicious lines (default: report only)"),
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
    kill: bool = typer.Option(False, "--kill", help="Kill suspicious processes (default: report only)"),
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
    apply: bool = typer.Option(False, "--apply", help="Apply updates (default: report only)"),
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
    only: str = typer.Option(
        "",
        "--only",
        help="Comma-separated feed names to sync (default: all enabled). "
        "e.g. yaraify_rules,urlhaus_clamav,mb_batch_hourly",
    ),
) -> None:
    """Run one sync pass across all configured feeds."""
    settings, cache, _db, _vault = _ctx()
    scheduler = IntelScheduler(settings, cache)
    results = scheduler.sync_once()
    if only:
        wanted = {n.strip() for n in only.split(",") if n.strip()}
        results = {k: v for k, v in results.items() if k in wanted}
    typer.echo(json.dumps(results, indent=2))
    typer.echo(f"cache: {cache.counts_by_source()}")


@intel_app.command("status")
def intel_status() -> None:
    """Show feed sync state, downloaded artifacts and cache counts."""
    settings, cache, _db, _vault = _ctx()
    feeds = {
        name: cache.feed_file(name)
        for name in ("yaraify_rules", "urlhaus_clamav", "urlhaus_urls")
    }
    typer.echo(
        json.dumps(
            {
                "counts": cache.counts_by_source(),
                "sync_state": cache.sync_state(),
                "feed_files": feeds,
                "yara_rules_dir": str(settings.resolved_yara_rules_dir),
            },
            indent=2,
            default=str,
        )
    )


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
