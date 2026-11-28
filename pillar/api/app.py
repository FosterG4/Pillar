"""FastAPI application for the Pillar agent.

Serves the cPanel/WHM plugins and the PHP sensor. Every endpoint except
``/health`` requires a bearer token; the app refuses to serve at all when no
token is configured.

Design rules:

* **Fail-open on the request path.** ``/waf/inspect`` and
  ``/waf/upload-check`` are called by the PHP sensor on the request path. If
  the detector or the intel cache is unavailable they return a benign answer
  (``action=allow`` / ``verdict=unknown``) with ``degraded=true`` and HTTP 200
  — never a 500.
* **Fail-closed on the control plane.** ``/scan``, ``/quarantine/*`` and the
  policy endpoints require auth and reject paths outside the allowlist.
* **No internal leakage.** Unhandled exceptions become a generic 500; the
  traceback goes to the log only.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse

from pillar import __version__
from pillar.api import deps
from pillar.api.auth import require_token
from pillar.api.deps import AppState, PathNotAllowed, resolve_scan_path
from pillar.api.schemas import (
    BaselineInfoModel,
    FindingModel,
    FindingsResponse,
    HealthResponse,
    IntelFeedFileModel,
    IntelResponse,
    IntelSyncStateModel,
    MlStatusResponse,
    MlThresholdsModel,
    QuarantineRecordModel,
    QuarantineResponse,
    RestoreResponse,
    RulePackModel,
    RuleSourceModel,
    ScanRequest,
    ScanResponse,
    ScanResultModel,
    StatusResponse,
    WafEventAck,
    WafEventModel,
    WafEventRequest,
    WafEventsResponse,
    WafInspectRequest,
    WafInspectResponse,
    WafObserveRequest,
    WafObserveResponse,
    WafSignalModel,
    WafUploadCheckRequest,
    WafUploadCheckResponse,
    WafUploadVerdictModel,
    WatchAccountModel,
    WatchListResponse,
    WatchRegisterRequest,
    WatchResponse,
    WatchUserRequest,
)
from pillar.api.watch_registry import WatchRegistry, WatchRegistryError
from pillar.config import Settings, load_settings
from pillar.logging_setup import get_logger, setup_logging
from pillar.scanner.rulepack import RulePack

log = get_logger(__name__)

DESCRIPTION = """
Pillar agent API — antimalware and WAF control plane for cPanel servers.

* **Scan** files and directories for malware (hash, YARA, heuristics).
* **Findings** and **quarantine** management with restore.
* **Threat intel** feed status.
* **WAF** inspection backed by deterministic rules plus two machine-learning
  models (an offline-trained supervised classifier and a per-site behavioural
  baseline).

All endpoints except `/health` require `Authorization: Bearer <token>`.
"""


def _state(request: Request) -> AppState:
    return deps.get_state(request)


def _sha256_file(path: Path) -> str:
    """Stream a file through SHA-256."""
    import hashlib

    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            hasher.update(chunk)
    return hasher.hexdigest()


def _require_db(state: AppState) -> None:
    if state.db is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="findings database is unavailable",
        )


def _require_scanner(state: AppState) -> None:
    if state.scanner is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="scanner is unavailable",
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the FastAPI application. Tests pass their own ``Settings``."""
    resolved = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        setup_logging(resolved)
        if not resolved.api_token.get_secret_value():
            # Refuse to run an unauthenticated security control plane.
            raise RuntimeError(
                "PILLAR_API_TOKEN is not set; refusing to start the API. "
                "Generate one with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""
            )
        app.state.pillar = deps.build_state(resolved)
        log.info("pillar API started on %s:%s", resolved.api_host, resolved.api_port)
        try:
            yield
        finally:
            state: AppState = app.state.pillar
            learner = state.learner
            if learner is not None:
                try:
                    learner.stop()  # type: ignore[attr-defined]
                except Exception:
                    log.exception("failed to stop the baseline learner")
            if state.cache is not None:
                state.cache.close()
            if state.db is not None:
                state.db.close()
            log.info("pillar API stopped")

    app = FastAPI(
        title="Pillar Agent API",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
    )

    # The PHP sensor and the cPanel plugins default to an `/api/v1` base URL,
    # while the agent serves at the root. Rewrite the prefix away so both base
    # URLs work without duplicating every route.
    @app.middleware("http")
    async def _strip_api_prefix(request: Request, call_next: Any) -> Any:
        path = request.scope.get("path", "")
        if path == "/api/v1" or path.startswith("/api/v1/"):
            request.scope["path"] = path[len("/api/v1") :] or "/"
            raw = request.scope.get("raw_path")
            if isinstance(raw, bytes) and raw.startswith(b"/api/v1"):
                request.scope["raw_path"] = raw[len(b"/api/v1") :] or b"/"
        return await call_next(request)

    # --- error handling -------------------------------------------------

    @app.exception_handler(PathNotAllowed)
    async def _path_not_allowed(_request: Request, exc: PathNotAllowed) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(Exception)
    async def _unhandled(_request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled API error: %s", exc)
        return JSONResponse(status_code=500, content={"detail": "internal error"})

    # --- health (no auth) -----------------------------------------------

    @app.get("/health", response_model=HealthResponse, tags=["health"])
    async def health(request: Request) -> HealthResponse:
        """Liveness probe. Served without authentication."""
        state = _state(request)
        return HealthResponse(
            version=__version__,
            uptime_seconds=round(state.uptime_seconds, 3),
            components={
                "yara": state.yara_available,
                "ml": state.ml_available,
                "intel": state.cache is not None,
            },
        )

    # --- status ---------------------------------------------------------

    @app.get(
        "/status",
        response_model=StatusResponse,
        tags=["status"],
        dependencies=[Depends(require_token)],
    )
    async def get_status(request: Request) -> StatusResponse:
        """Aggregate findings, intel and ML status."""
        state = _state(request)
        findings = {"clean": 0, "suspicious": 0, "malicious": 0}
        if state.db is not None:
            recent = state.db.recent_findings(limit=10_000)
            for row in recent:
                key = str(row["verdict"])
                findings[key] = findings.get(key, 0) + 1

        return StatusResponse(
            version=__version__,
            uptime_seconds=round(state.uptime_seconds, 3),
            mode=state.settings.mode,
            components={
                "yara": state.yara_available,
                "ml": state.ml_available,
                "intel": state.cache is not None,
            },
            findings=findings,
            intel=_intel_payload(state),
            ml=_ml_status(state),
        )

    # --- scan -----------------------------------------------------------

    @app.post(
        "/scan",
        response_model=ScanResponse,
        tags=["scan"],
        dependencies=[Depends(require_token)],
    )
    async def post_scan(request: Request, body: ScanRequest) -> ScanResponse:
        """Scan a file or directory. The path must resolve inside an allowed root."""
        state = _state(request)
        _require_scanner(state)
        assert state.scanner is not None  # for type checkers

        target = resolve_scan_path(body.path)
        if not target.exists():
            raise HTTPException(status_code=404, detail=f"path does not exist: {target}")

        started = time.monotonic()
        if target.is_file():
            results = [state.scanner.scan_file(target)]
        else:
            results = list(state.scanner.scan_tree(target))

        counts = {"clean": 0, "suspicious": 0, "malicious": 0}
        models: list[ScanResultModel] = []
        for result in results:
            counts[result.verdict.value] = counts.get(result.verdict.value, 0) + 1
            sha: str | None = None
            if result.verdict.value != "clean":
                # Persist non-clean results so /findings and the cPanel plugins
                # can show them. A clean scan is not a finding.
                try:
                    sha = _sha256_file(target if target.is_file() else Path(result.path))
                except OSError:
                    sha = None
                if state.db is not None:
                    try:
                        state.db.save_finding(
                            str(result.path),
                            result.verdict.value,
                            list(result.reasons),
                            sha,
                            scan_type="api",
                            rule_source=result.rule_source,
                            rule_tier=result.rule_tier,
                            rule_license=result.rule_license,
                        )
                    except Exception:
                        log.exception("failed to persist a finding for %s", result.path)
            models.append(
                ScanResultModel(
                    path=str(result.path),
                    verdict=result.verdict.value,
                    reasons=list(result.reasons),
                    yara_rules=list(result.yara_rules),
                    heuristic_hits=list(getattr(result, "heuristic_hits", []) or []),
                    duration_ms=int((time.monotonic() - started) * 1000),
                    sha256=sha,
                    rule_source=result.rule_source,
                    rule_tier=result.rule_tier,
                    rule_license=result.rule_license,
                )
            )

        return ScanResponse(
            path=str(target),
            mode=body.mode,
            scanned=len(results),
            counts=counts,
            results=models,
        )

    # --- findings -------------------------------------------------------

    @app.get(
        "/findings",
        response_model=FindingsResponse,
        tags=["findings"],
        dependencies=[Depends(require_token)],
    )
    async def get_findings(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
        verdict: str | None = Query(default=None),
    ) -> FindingsResponse:
        """Recent scan findings, newest first."""
        state = _state(request)
        _require_db(state)
        assert state.db is not None
        rows = state.db.recent_findings(limit=limit, verdict=verdict)
        return FindingsResponse(
            count=len(rows),
            findings=[FindingModel(**row) for row in rows],
        )

    # --- quarantine -----------------------------------------------------

    @app.get(
        "/quarantine",
        response_model=QuarantineResponse,
        tags=["quarantine"],
        dependencies=[Depends(require_token)],
    )
    async def get_quarantine(
        request: Request,
        include_restored: bool = Query(default=False),
    ) -> QuarantineResponse:
        """Quarantined files, optionally including already-restored records."""
        state = _state(request)
        _require_db(state)
        assert state.db is not None
        records = state.db.list_quarantine_records(include_restored=include_restored)
        return QuarantineResponse(
            count=len(records),
            records=[
                QuarantineRecordModel(
                    id=r.id,
                    original_path=r.original_path,
                    quarantine_path=r.quarantine_path,
                    sha256=r.sha256,
                    verdict=r.verdict,
                    reasons=list(r.reasons),
                    owner=r.owner,
                    quarantined_at=r.quarantined_at,
                    restored_at=r.restored_at,
                )
                for r in records
            ],
        )

    @app.post(
        "/quarantine/{record_id}/restore",
        response_model=RestoreResponse,
        tags=["quarantine"],
        dependencies=[Depends(require_token)],
    )
    async def post_restore(request: Request, record_id: str) -> RestoreResponse:
        """Restore a quarantined file to its original location.

        The API is unprivileged and runs with ``/home`` read-only, so it cannot
        write a file back into a customer web root itself. Restoring has to go
        through ``pillar-remediate.service`` over its unix socket, exactly like
        the CLI does. Calling ``state.vault.restore()`` here instead fails with
        ``OSError: [Errno 30] Read-only file system`` -- the 500 the WHM page
        showed, which made the Restore button useless.
        """
        state = _state(request)
        if state.vault is None:
            raise HTTPException(status_code=503, detail="quarantine vault is unavailable")

        restorer = state.privileged_client()
        try:
            if restorer is not None:
                restored = restorer.restore(record_id)
            else:
                # Only reachable for an operator running the API by hand with
                # write access (no helper socket): the local vault can work.
                restored = state.vault.restore(record_id)
        except KeyError:
            raise HTTPException(
                status_code=404, detail=f"unknown quarantine record: {record_id}"
            ) from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "the privileged remediation helper is required to restore files; "
                    f"it is unavailable or refused the request ({exc})"
                ),
            ) from exc
        return RestoreResponse(record_id=record_id, restored_to=str(restored))

    # --- intel ----------------------------------------------------------

    @app.get(
        "/intel",
        response_model=IntelResponse,
        tags=["intel"],
        dependencies=[Depends(require_token)],
    )
    async def get_intel(request: Request) -> IntelResponse:
        """Threat intel feed state and downloaded artifacts."""
        state = _state(request)
        if state.cache is None:
            raise HTTPException(status_code=503, detail="intel cache is unavailable")
        return _intel_payload(state)

    # --- WAF ------------------------------------------------------------

    @app.get(
        "/waf/events",
        response_model=WafEventsResponse,
        tags=["waf"],
        dependencies=[Depends(require_token)],
    )
    async def get_waf_events(
        request: Request,
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> WafEventsResponse:
        """Recent WAF events."""
        state = _state(request)
        _require_db(state)
        assert state.db is not None
        rows = state.db.recent_waf_events(limit=limit)
        return WafEventsResponse(
            count=len(rows),
            events=[WafEventModel(**row) for row in rows],
        )

    @app.post(
        "/waf/event",
        response_model=WafEventAck,
        tags=["waf"],
        dependencies=[Depends(require_token)],
    )
    async def post_waf_event(request: Request, body: WafEventRequest) -> WafEventAck:
        """Record one WAF event. Called by the PHP sensor, fire-and-forget.

        Never fails the caller: a database error returns ``recorded: false``
        with HTTP 200, because the sensor must not care.
        """
        state = _state(request)
        if state.db is None:
            return WafEventAck(recorded=False)
        try:
            row_id = state.db.save_waf_event(
                rule_id=body.rule or "UNKNOWN",
                action=body.severity or "log",
                client_ip=body.ip or None,
                vhost=None,
                detail=(body.detail or body.uri) or None,
            )
        except Exception:
            log.exception("failed to record a WAF event")
            return WafEventAck(recorded=False)
        return WafEventAck(recorded=True, id=row_id)

    @app.post(
        "/waf/inspect",
        response_model=WafInspectResponse,
        tags=["waf"],
        dependencies=[Depends(require_token)],
    )
    async def post_waf_inspect(request: Request, body: WafInspectRequest) -> WafInspectResponse:
        """Score a request with rules plus both ML models.

        Called by the PHP sensor on the request path, so this endpoint never
        fails: an unavailable detector yields ``allow`` with ``degraded=true``.
        """
        state = _state(request)
        if state.detector is None:
            return WafInspectResponse(
                action="allow",
                score=0.0,
                blocked=False,
                signals=[],
                explain="allow (score 0.00): detector unavailable",
                degraded=True,
            )
        try:
            detection = state.detector.inspect(
                dict(body.params), user_agent=body.user_agent
            )
        except Exception:
            log.exception("detector failed; allowing the request")
            return WafInspectResponse(
                action="allow",
                score=0.0,
                blocked=False,
                signals=[],
                explain="allow (score 0.00): detector error",
                degraded=True,
            )

        signals = [
            WafSignalModel(kind=s.kind, name=s.name, score=round(s.score, 4), detail=s.detail)
            for s in sorted(detection.signals, key=lambda s: s.score, reverse=True)
        ]

        # Learn from allowed traffic only: a blocked or logged request is
        # exactly what the baseline must keep treating as anomalous.
        learner = state.learner
        if learner is not None and body.site and detection.action.value == "allow":
            try:
                learner.maybe_observe(body.site, dict(body.params), allowed=True)  # type: ignore[attr-defined]
            except Exception:
                log.exception("baseline learning failed; continuing")

        return WafInspectResponse(
            action=detection.action.value,
            score=round(detection.score, 4),
            blocked=detection.blocked,
            signals=signals,
            explain=detection.explain(),
            degraded=False,
        )

    @app.post(
        "/waf/observe",
        response_model=WafObserveResponse,
        tags=["waf"],
        dependencies=[Depends(require_token)],
    )
    async def post_waf_observe(request: Request, body: WafObserveRequest) -> WafObserveResponse:
        """Feed a request the operator considers benign into the site baseline."""
        from pillar.waf.ml.baseline import BaselineStore

        state = _state(request)
        store = BaselineStore(
            state.settings.resolved_ml_baseline_dir,
            remember_exact_values=state.settings.ml_baseline_exact_cache,
        )
        # Load first: a fresh store would start from zero observations and
        # save_all() would overwrite the existing baseline with a single sample.
        store.load_all()
        baseline = store.get(body.site)
        for name, value in body.params.items():
            baseline.observe(name, value)
        store.save_all()

        stats = baseline.stats()
        return WafObserveResponse(
            site=body.site,
            observed=len(body.params),
            ready=baseline.is_ready,
            observations=int(stats.get("observations", 0)),
        )

    @app.post(
        "/waf/upload-check",
        response_model=WafUploadCheckResponse,
        tags=["waf"],
        dependencies=[Depends(require_token)],
    )
    async def post_waf_upload_check(
        request: Request, body: WafUploadCheckRequest
    ) -> WafUploadCheckResponse:
        """Check uploaded-file SHA-256 hashes against the threat-intel cache.

        Called by the PHP sensor while handling an upload with a hard 500 ms
        timeout, so this endpoint never fails: an unavailable cache or a failed
        lookup yields ``unknown`` verdicts with ``degraded=true``.
        """
        state = _state(request)
        cache = state.cache
        degraded = cache is None
        verdicts: list[WafUploadVerdictModel] = []
        for raw in body.hashes:
            value = raw.lower()
            source: str | None = None
            if cache is not None:
                try:
                    indicator = cache.lookup_hash(value)
                except Exception:
                    log.exception("intel lookup failed; treating the upload hash as unknown")
                    degraded = True
                else:
                    if indicator is not None:
                        source = indicator.source
            if source is None:
                verdicts.append(WafUploadVerdictModel(hash=value, verdict="unknown", source=None))
            else:
                verdicts.append(
                    WafUploadVerdictModel(hash=value, verdict="malicious", source=source)
                )

        return WafUploadCheckResponse(
            count=len(verdicts),
            verdicts=verdicts,
            degraded=degraded,
        )

    # --- ML -------------------------------------------------------------

    @app.get(
        "/ml/status",
        response_model=MlStatusResponse,
        tags=["ml"],
        dependencies=[Depends(require_token)],
    )
    async def get_ml_status(request: Request) -> MlStatusResponse:
        """Supervised model metadata, thresholds and baseline sites."""
        return _ml_status(_state(request))

    # --- watch registry (cPanel Standardized Hooks) ----------------------

    @app.get(
        "/watch",
        response_model=WatchListResponse,
        tags=["watch"],
        dependencies=[Depends(require_token)],
    )
    async def get_watch(request: Request) -> WatchListResponse:
        """Accounts the real-time watcher covers."""
        registry = _registry(_state(request))
        accounts = registry.accounts()
        return WatchListResponse(
            count=len(accounts),
            accounts=[
                WatchAccountModel(
                    user=a.user,
                    roots=list(a.roots),
                    suspended=a.suspended,
                    registered_at=a.registered_at,
                )
                for a in accounts
            ],
        )

    @app.post(
        "/watch/register",
        response_model=WatchResponse,
        tags=["watch"],
        dependencies=[Depends(require_token)],
    )
    async def post_watch_register(
        request: Request, body: WatchRegisterRequest
    ) -> WatchResponse:
        """Register an account's web roots. Called by the postwwwacct hook."""
        registry = _registry(_state(request))
        try:
            account = registry.register(body.user, body.roots)
        except WatchRegistryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return WatchResponse(
            user=account.user,
            roots=list(account.roots),
            suspended=account.suspended,
            accounts=len(registry),
        )

    @app.post(
        "/watch/unregister",
        response_model=WatchResponse,
        tags=["watch"],
        dependencies=[Depends(require_token)],
    )
    async def post_watch_unregister(
        request: Request, body: WatchUserRequest
    ) -> WatchResponse:
        """Drop an account. Called by the prekillacct hook."""
        registry = _registry(_state(request))
        registry.unregister(body.user)
        return WatchResponse(user=body.user, accounts=len(registry))

    @app.post(
        "/watch/suspend",
        response_model=WatchResponse,
        tags=["watch"],
        dependencies=[Depends(require_token)],
    )
    async def post_watch_suspend(request: Request, body: WatchUserRequest) -> WatchResponse:
        """Stop watching a suspended account's roots."""
        registry = _registry(_state(request))
        account = registry.set_suspended(body.user, True)
        return WatchResponse(
            user=account.user,
            roots=list(account.roots),
            suspended=True,
            accounts=len(registry),
        )

    @app.post(
        "/watch/unsuspend",
        response_model=WatchResponse,
        tags=["watch"],
        dependencies=[Depends(require_token)],
    )
    async def post_watch_unsuspend(request: Request, body: WatchUserRequest) -> WatchResponse:
        """Resume watching an unsuspended account's roots."""
        registry = _registry(_state(request))
        account = registry.set_suspended(body.user, False)
        return WatchResponse(
            user=account.user,
            roots=list(account.roots),
            suspended=False,
            accounts=len(registry),
        )

    return app


def _registry(state: AppState) -> WatchRegistry:
    """Return the watch registry, loading it on first use."""
    registry = WatchRegistry(state.settings.state_dir / "watch" / "accounts.json")
    registry.load()
    return registry


def _intel_payload(state: AppState) -> IntelResponse:
    """Build the intel payload, tolerating a missing cache."""
    rule_pack = _rule_pack_model(state)
    if state.cache is None:
        return IntelResponse(counts={}, sync_state=[], feed_files=[], rule_pack=rule_pack)

    sync_state = [
        IntelSyncStateModel(feed=feed, last_sync=last_sync, items=items)
        for feed, (last_sync, items) in state.cache.sync_state().items()
    ]
    feed_files: list[IntelFeedFileModel] = []
    # The artifacts a hub snapshot installs. Enumerated from
    # HubClient._apply_waf_and_ml -- there are no per-feed names any more, and
    # leaving the dead ones here (yaraify_rules, urlhaus_urls) meant this list
    # was always empty in hub mode.
    for name in ("hub_waf_rules", "hub_waf_rules_c", "hub_ml_model", "hub_yara_rules"):
        record = state.cache.feed_file(name)
        if record is not None:
            feed_files.append(
                IntelFeedFileModel(
                    feed=str(record["feed"]),
                    path=str(record["path"]),
                    sha256=str(record["sha256"]),
                    size=int(str(record["size"])),
                    items=int(str(record["items"])),
                    fetched_at=int(str(record["fetched_at"])),
                )
            )
    return IntelResponse(
        counts=state.cache.counts_by_source(),
        sync_state=sync_state,
        feed_files=feed_files,
        rule_pack=rule_pack,
    )


def _rule_pack_model(state: AppState) -> RulePackModel:
    """Summary of the installed tiered YARA pack, tolerant of a missing directory.

    The tier/licence attribution lives in the snapshot's ``INDEX.json``, which is
    installed next to the rules. Building this from the engine when it exists
    keeps the counts the operator sees identical to what is actually compiled.
    """
    try:
        pack = RulePack.load(state.settings.resolved_yara_rules_dir)
        if pack is None:
            return RulePackModel(installed=False)
        engine = getattr(state.scanner, "_yara", None) if state.scanner is not None else None
        return RulePackModel(
            installed=True,
            generated_at=pack.generated_at,
            rule_files=int(getattr(engine, "rule_file_count", 0) or 0),
            skipped=int(getattr(engine, "skipped_count", 0) or 0),
            sources=[RuleSourceModel(**entry) for entry in pack.summary()],
        )
    except Exception:  # noqa: BLE001 - a status page must never 500 on this
        log.exception("could not summarise the installed rule pack")
        return RulePackModel(installed=False)


def _ml_status(state: AppState) -> MlStatusResponse:
    """Build the ML status payload, tolerating a missing model or directory."""
    from pillar.waf.ml.baseline import BaselineStore
    from pillar.waf.ml.supervised import load_or_seed

    settings = state.settings
    try:
        model = load_or_seed(settings.resolved_ml_model_path)
        supervised = model.metadata
    except Exception:
        log.exception("failed to load the supervised model for status")
        supervised = {}

    sites: list[str] = []
    try:
        store = BaselineStore(
            settings.resolved_ml_baseline_dir,
            remember_exact_values=settings.ml_baseline_exact_cache,
        )
        store.load_all()
        sites = store.site_ids()
    except Exception:
        log.exception("failed to load baselines for status")

    return MlStatusResponse(
        enabled=settings.ml_enabled,
        thresholds=MlThresholdsModel(
            supervised_block=settings.ml_supervised_block,
            supervised_log=settings.ml_supervised_log,
            baseline_block=settings.ml_baseline_block,
            baseline_log=settings.ml_baseline_log,
            require_agreement=settings.ml_require_agreement,
        ),
        supervised=supervised,
        model_path=str(settings.resolved_ml_model_path),
        baselines=BaselineInfoModel(dir=str(settings.resolved_ml_baseline_dir), sites=sites),
    )


#: Module-level app for ``uvicorn pillar.api.app:app``. The token check happens
#: in the lifespan handler, so importing this module never raises.
app = create_app()
