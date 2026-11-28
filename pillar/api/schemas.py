"""Pydantic v2 request and response models for the Pillar REST API.

Request bodies set ``extra="forbid"`` so a typo in a plugin call fails loudly
with 422 instead of being silently ignored. Response models are the contract
the cPanel/WHM plugins and the PHP sensor parse, so their field names and
shapes are deliberately stable.
"""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Policy mode accepted by ``POST /scan``.
ScanMode = Literal["detect-only", "active"]

#: Verdicts the scanner can produce.
VerdictName = Literal["clean", "suspicious", "malicious"]

#: Actions the WAF detector can recommend.
WafAction = Literal["allow", "log", "block"]

#: Verdicts ``POST /waf/upload-check`` can return for an uploaded file hash.
UploadVerdict = Literal["malicious", "unknown"]


# ---------------------------------------------------------------------------
# Health and status
# ---------------------------------------------------------------------------


class HealthResponse(BaseModel):
    """Liveness probe result. Served without authentication."""

    status: Literal["ok"] = Field(default="ok", description="Always ``ok`` when the process is up.")
    version: str = Field(description="Pillar agent version.", examples=["0.1.0"])
    uptime_seconds: float = Field(description="Seconds since the API started.", examples=[42.5])
    components: dict[str, bool] = Field(
        description="Availability of the optional components (``yara``, ``ml``, ``intel``).",
        examples=[{"yara": True, "ml": True, "intel": True}],
    )


class IntelSyncStateModel(BaseModel):
    """Last successful sync of one threat-intel feed."""

    feed: str = Field(description="Feed name.", examples=["malwarebazaar_recent"])
    last_sync: int = Field(description="Unix timestamp of the last sync.", examples=[1717000000])
    items: int = Field(description="Indicators written by that sync.", examples=[512])


class IntelFeedFileModel(BaseModel):
    """A downloaded feed artifact (YARA pack, ClamAV DB, URL list)."""

    feed: str = Field(description="Feed name.", examples=["yaraify_rules"])
    path: str = Field(description="Where the artifact was written.")
    sha256: str = Field(description="SHA-256 of the downloaded payload.")
    size: int = Field(description="Payload size in bytes.")
    items: int = Field(description="Rules, signatures or lines in the artifact.")
    fetched_at: int = Field(description="Unix timestamp of the download.")


class RuleSourceModel(BaseModel):
    """One upstream source in the installed YARA rule pack."""

    id: str = Field(description="Source id, also the namespace prefix.", examples=["signature-base"])
    ref: str = Field(default="", description="Short commit sha the rules were pinned to.", examples=["1ac3a0b7f2d1"])
    tier: str = Field(description="Trust tier: ``core`` or ``extended``.", examples=["core"])
    license: str = Field(default="", description="SPDX licence of the source.", examples=["DRL-1.1"])
    attribution: str = Field(default="", description="Attribution text for the source.")
    files: int = Field(default=0, description="Rule files installed from this source.")
    rules: int = Field(default=0, description="YARA rules declared by this source.")


class RulePackModel(BaseModel):
    """The installed YARA rule pack, as described by its ``INDEX.json``."""

    installed: bool = Field(
        default=False,
        description="Whether an INDEX.json was found next to the installed rules.",
    )
    generated_at: str = Field(default="", description="When the hub generated the index.")
    rule_files: int = Field(default=0, description="Rule files the engine compiled.")
    skipped: int = Field(default=0, description="Rule files skipped (verify/compile failure).")
    sources: list[RuleSourceModel] = Field(
        default_factory=list, description="Per-source summary, sorted by id."
    )


class IntelResponse(BaseModel):
    """Threat-intel cache state."""

    counts: dict[str, int] = Field(
        description="Indicator count per source.",
        examples=[{"malwarebazaar": 1200, "otx": 340}],
    )
    sync_state: list[IntelSyncStateModel] = Field(description="Per-feed sync state.")
    feed_files: list[IntelFeedFileModel] = Field(description="Downloaded feed artifacts.")
    rule_pack: RulePackModel = Field(
        default_factory=RulePackModel,
        description="Summary of the installed tiered YARA rule pack.",
    )


class MlThresholdsModel(BaseModel):
    """Detection thresholds currently in force."""

    supervised_block: float = Field(description="Supervised score at or above which to block.")
    supervised_log: float = Field(description="Supervised score at or above which to log.")
    baseline_block: float = Field(description="Baseline anomaly score at or above which to block.")
    baseline_log: float = Field(description="Baseline anomaly score at or above which to log.")
    require_agreement: bool = Field(description="Both models must agree before an ML-only block.")


class BaselineInfoModel(BaseModel):
    """Per-site behavioural baselines known to the agent."""

    dir: str = Field(description="Directory holding the baseline JSON files.")
    sites: list[str] = Field(description="Site ids with a loaded baseline.", examples=[["shop.example.com"]])


class MlStatusResponse(BaseModel):
    """Supervised model metadata, baseline sites and thresholds."""

    enabled: bool = Field(description="Whether ML scoring is enabled.")
    thresholds: MlThresholdsModel = Field(description="Active detection thresholds.")
    supervised: dict[str, Any] = Field(description="Supervised model training metadata.")
    model_path: str = Field(description="Path of the supervised model file.")
    baselines: BaselineInfoModel = Field(description="Per-site baseline inventory.")


class StatusResponse(BaseModel):
    """Full agent status."""

    version: str = Field(description="Pillar agent version.")
    uptime_seconds: float = Field(description="Seconds since the API started.")
    mode: ScanMode = Field(description="Configured remediation policy mode.")
    components: dict[str, bool] = Field(description="Component availability.")
    findings: dict[str, int] = Field(
        description="Persisted finding counts per verdict.",
        examples=[{"clean": 10, "suspicious": 2, "malicious": 1}],
    )
    intel: IntelResponse = Field(description="Threat-intel cache state.")
    ml: MlStatusResponse = Field(description="Machine-learning status.")


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


class ScanRequest(BaseModel):
    """Body of ``POST /scan``."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(
        min_length=1,
        description="Absolute path to a file or directory. Must resolve inside an allowed scan root.",
        examples=["/home/alice/public_html"],
    )
    mode: ScanMode = Field(
        default="detect-only",
        description=(
            "Requested policy mode. ``active`` only takes effect when the agent itself runs in "
            "``active`` mode; otherwise the scan stays detect-only."
        ),
        examples=["detect-only"],
    )


class ScanResultModel(BaseModel):
    """One scanned file."""

    path: str = Field(description="Scanned file path.")
    verdict: VerdictName = Field(description="Scanner verdict.")
    reasons: list[str] = Field(default_factory=list, description="Human-readable reasons.")
    yara_rules: list[str] = Field(default_factory=list, description="Matched YARA rules.")
    heuristic_hits: list[str] = Field(default_factory=list, description="Matched heuristic rule ids.")
    duration_ms: int = Field(default=0, description="Scan duration in milliseconds.")
    sha256: str | None = Field(default=None, description="SHA-256 of the file (non-clean results only).")
    #: Origin of the matching YARA rule(s), so a caller can judge how much to
    #: trust the finding. ``None`` means a Pillar built-in rule.
    rule_source: str | None = Field(
        default=None,
        description="Upstream source id of the matching YARA rule (null for a Pillar built-in).",
        examples=["signature-base"],
    )
    rule_tier: str | None = Field(
        default=None,
        description="Trust tier of the matching rule: ``core`` or ``extended``.",
        examples=["core"],
    )
    rule_license: str | None = Field(
        default=None,
        description="SPDX licence of the rule source, when the hub declared one.",
        examples=["DRL-1.1"],
    )
    quarantined: str | None = Field(
        default=None,
        description="Quarantine record id when the file was moved to the vault.",
    )


class ScanResponse(BaseModel):
    """Result of ``POST /scan``."""

    path: str = Field(description="Resolved path that was scanned.")
    mode: ScanMode = Field(description="Effective policy mode used for this scan.")
    scanned: int = Field(description="Number of files scanned.")
    counts: dict[str, int] = Field(description="Result count per verdict.")
    results: list[ScanResultModel] = Field(description="Per-file results.")


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class FindingModel(BaseModel):
    """A persisted finding."""

    id: int = Field(description="Row id.")
    ts: int = Field(description="Unix timestamp of the finding.")
    path: str = Field(description="Path the finding refers to.")
    verdict: str = Field(description="Verdict recorded for the finding.")
    reasons: list[str] = Field(description="Reasons recorded with the finding.")
    sha256: str | None = Field(default=None, description="SHA-256 of the file, when known.")
    scan_type: str = Field(description="How the scan was triggered.", examples=["ondemand"])
    #: Rule origin, so an operator can see whether a finding came from a
    #: hub-proven rule or a third-party one. ``None`` for pre-upgrade rows and
    #: for Pillar's own rules.
    rule_source: str | None = Field(
        default=None, description="Upstream source id of the matching rule."
    )
    rule_tier: str | None = Field(
        default=None, description="Trust tier of the matching rule (``core``/``extended``)."
    )
    rule_license: str | None = Field(
        default=None, description="SPDX licence of the rule source."
    )


class FindingsResponse(BaseModel):
    """Result of ``GET /findings``."""

    count: int = Field(description="Number of findings returned.")
    findings: list[FindingModel] = Field(description="Findings, newest first.")


# ---------------------------------------------------------------------------
# Quarantine
# ---------------------------------------------------------------------------


class QuarantineRecordModel(BaseModel):
    """A quarantined file."""

    id: str = Field(description="Quarantine record id.")
    original_path: str = Field(description="Where the file was before quarantine.")
    quarantine_path: str = Field(description="Where the file is stored now.")
    sha256: str = Field(description="SHA-256 of the quarantined file.")
    verdict: str = Field(description="Verdict that triggered quarantine.")
    reasons: list[str] = Field(description="Reasons recorded with the record.")
    owner: str | None = Field(default=None, description="cPanel account that owned the file.")
    quarantined_at: int = Field(description="Unix timestamp of quarantine.")
    restored_at: int | None = Field(default=None, description="Unix timestamp of restore, if restored.")


class QuarantineResponse(BaseModel):
    """Result of ``GET /quarantine``."""

    count: int = Field(description="Number of records returned.")
    records: list[QuarantineRecordModel] = Field(description="Quarantine records.")


class RestoreResponse(BaseModel):
    """Result of ``POST /quarantine/{record_id}/restore``."""

    record_id: str = Field(description="Restored record id.")
    restored_to: str = Field(description="Path the file was restored to.")


# ---------------------------------------------------------------------------
# WAF
# ---------------------------------------------------------------------------


class WafEventModel(BaseModel):
    """A recorded WAF event."""

    id: int = Field(description="Row id.")
    ts: int = Field(description="Unix timestamp of the event.")
    client_ip: str | None = Field(default=None, description="Client address, when known.")
    vhost: str | None = Field(default=None, description="Virtual host, when known.")
    rule_id: str = Field(description="Rule or signal that produced the event.")
    action: str = Field(description="Action taken.", examples=["block"])
    detail: str | None = Field(default=None, description="Free-form detail.")


class WafEventsResponse(BaseModel):
    """Result of ``GET /waf/events``."""

    count: int = Field(description="Number of events returned.")
    events: list[WafEventModel] = Field(description="Events, newest first.")


class WafEventRequest(BaseModel):
    """Body of ``POST /waf/event`` — the PHP sensor's fire-and-forget report."""

    model_config = ConfigDict(extra="forbid")

    ip: str = Field(default="", max_length=64, description="Client address.")
    rule: str = Field(default="", max_length=128, description="Rule or signal id.")
    severity: str = Field(default="", max_length=16, description="low | medium | high.")
    uri: str = Field(default="", max_length=2048, description="Request URI.")
    detail: str = Field(default="", max_length=512, description="Free-form detail.")


class WafEventAck(BaseModel):
    """Result of ``POST /waf/event``."""

    recorded: bool = Field(description="Whether the event was persisted.")
    id: int = Field(default=0, description="Row id of the recorded event.")


class WafInspectRequest(BaseModel):
    """Body of ``POST /waf/inspect``."""

    model_config = ConfigDict(extra="forbid")

    params: dict[str, str] = Field(
        default_factory=dict,
        description="Request parameters to score (GET and POST values, flattened to strings).",
        examples=[{"q": "1' UNION SELECT username, password FROM users-- -"}],
    )
    site: str = Field(
        default="",
        max_length=253,
        description="Site id used to select the per-site behavioural baseline.",
        examples=["shop.example.com"],
    )
    user_agent: str = Field(
        default="",
        max_length=1024,
        description="User-Agent header value, scored alongside the parameters.",
    )


class WafSignalModel(BaseModel):
    """One contributing detection signal."""

    kind: str = Field(description="Signal family: ``rule``, ``supervised`` or ``baseline``.")
    name: str = Field(description="Rule id or model name.")
    score: float = Field(description="Signal score in ``[0, 1]``.")
    detail: str = Field(description="Short human-readable explanation.")


class WafInspectResponse(BaseModel):
    """Stable, small verdict shape parsed by the PHP sensor."""

    action: WafAction = Field(description="Recommended action.")
    score: float = Field(description="Combined score in ``[0, 1]``.")
    blocked: bool = Field(description="True when ``action`` is ``block``.")
    signals: list[WafSignalModel] = Field(description="Contributing signals, strongest first.")
    explain: str = Field(description="One-line human-readable summary.")
    degraded: bool = Field(
        default=False,
        description="True when the detector was unavailable and the request was allowed.",
    )


class WafObserveRequest(BaseModel):
    """Body of ``POST /waf/observe``."""

    model_config = ConfigDict(extra="forbid")

    params: dict[str, str] = Field(
        default_factory=dict,
        description="Parameters of a request the operator considers benign.",
        examples=[{"q": "blue running shoes"}],
    )
    site: str = Field(
        min_length=1,
        max_length=253,
        description="Site id whose baseline learns from this request.",
        examples=["shop.example.com"],
    )


class WafObserveResponse(BaseModel):
    """Result of ``POST /waf/observe``."""

    site: str = Field(description="Site id that was updated.")
    observed: int = Field(description="Number of parameters fed into the baseline.")
    ready: bool = Field(description="Whether the baseline now holds enough samples to score.")
    observations: int = Field(description="Total observations recorded for the site.")


#: Upload hashes are SHA-256 digests in hex. The PHP sensor computes them
#: itself, so anything else is a caller bug and must fail loudly with 422.
_SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")


class WafUploadCheckRequest(BaseModel):
    """Body of ``POST /waf/upload-check`` — the PHP sensor's upload hash batch."""

    model_config = ConfigDict(extra="forbid")

    hashes: list[str] = Field(
        min_length=1,
        max_length=100,
        description="SHA-256 hashes of the uploaded temporary files, hex encoded.",
        examples=[["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]],
    )

    @field_validator("hashes")
    @classmethod
    def _require_sha256_hex(cls, value: list[str]) -> list[str]:
        # The offending value is deliberately not echoed: a rejected body can be
        # arbitrarily large and its content is of no use to the caller.
        for item in value:
            if _SHA256_HEX.fullmatch(item) is None:
                raise ValueError("every hash must be a 64-character hexadecimal sha256 digest")
        return value


class WafUploadVerdictModel(BaseModel):
    """Intel verdict for one uploaded file hash."""

    hash: str = Field(
        description="The input hash, lowercased.",
        examples=["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
    )
    verdict: UploadVerdict = Field(
        description="``malicious`` when the intel cache knows the hash, else ``unknown``."
    )
    source: str | None = Field(
        default=None,
        description="Intel source that reported the hash, or ``null`` for ``unknown``.",
        examples=["malwarebazaar"],
    )


class WafUploadCheckResponse(BaseModel):
    """Result of ``POST /waf/upload-check``, parsed by the PHP sensor."""

    count: int = Field(description="Number of verdicts; one per input hash.")
    verdicts: list[WafUploadVerdictModel] = Field(
        description="One verdict per input hash, in input order.",
    )
    degraded: bool = Field(
        default=False,
        description="True when the intel cache was unavailable or a lookup failed.",
    )


# ---------------------------------------------------------------------------
# Watch registration (cPanel Standardized Hooks)
# ---------------------------------------------------------------------------


class WatchRegisterRequest(BaseModel):
    """Body of ``POST /watch/register``."""

    model_config = ConfigDict(extra="forbid")

    user: str = Field(
        min_length=1,
        max_length=64,
        description="cPanel account name.",
        examples=["alice"],
    )
    roots: list[str] = Field(
        default_factory=list,
        description="Web roots to watch for this account.",
        examples=[["/home/alice/public_html"]],
    )


class WatchUserRequest(BaseModel):
    """Body of ``POST /watch/unregister``, ``/watch/suspend``, ``/watch/unsuspend``."""

    model_config = ConfigDict(extra="forbid")

    user: str = Field(
        min_length=1,
        max_length=64,
        description="cPanel account name.",
        examples=["alice"],
    )


class WatchAccountModel(BaseModel):
    """One registered account."""

    user: str = Field(description="cPanel account name.")
    roots: list[str] = Field(description="Web roots registered for this account.")
    suspended: bool = Field(default=False, description="Whether the account is suspended.")
    registered_at: int = Field(description="Unix timestamp of registration.")


class WatchResponse(BaseModel):
    """Result of a watch registration change."""

    user: str = Field(description="Account the change applies to.")
    roots: list[str] = Field(default_factory=list, description="Roots now registered.")
    suspended: bool = Field(default=False, description="Whether the account is suspended.")
    accounts: int = Field(description="Total registered accounts after the change.")


class WatchListResponse(BaseModel):
    """Result of ``GET /watch``."""

    count: int = Field(description="Number of registered accounts.")
    accounts: list[WatchAccountModel] = Field(description="Registered accounts.")
