# Pillar REST API reference

The agent exposes a FastAPI control plane on `127.0.0.1:8410` (loopback only).
It is the backend for the WHM plugin, the cPanel user plugin and the PHP
sensor.

Source: `pillar/api/app.py`, `pillar/api/auth.py`, `pillar/api/deps.py`,
`pillar/api/schemas.py`.

Related: [install.md](install.md), [admin-guide.md](admin-guide.md),
[security-model.md](security-model.md), [troubleshooting.md](troubleshooting.md).

---

## Base URL and the `/api/v1` prefix

The app is created with no `root_path` and no router prefix, so every route is
served at the root:

```text
http://127.0.0.1:8410/health
http://127.0.0.1:8410/status
http://127.0.0.1:8410/waf/inspect
```

Three consumers default to a `/api/v1` base URL:

| Consumer | Default `api_url` |
|---|---|
| `cpanel/whm-plugin/pillar_whm.conf` | `http://127.0.0.1:8410/api/v1` |
| `cpanel/user-plugin/cpanel/addon_pillar/PillarUser.pm` | `http://127.0.0.1:8410/api/v1` |
| `cpanel/hooks/lib/PillarHooks.pm` | `http://127.0.0.1:8410/api/v1` |

An HTTP middleware strips the `/api/v1` prefix from `path` and `raw_path`
before routing (`pillar/api/app.py`), so both base URLs work:

```bash
curl -s http://127.0.0.1:8410/health        # 200
curl -s http://127.0.0.1:8410/api/v1/health # 200
```

This also covers the PHP sensor's ML call to
`{PILLAR_AGENT_URL}/api/v1/waf/inspect`. The sensor still fails open, so a
missing agent degrades to "ML never blocks", not "site breaks".

---

## Authentication

Every endpoint except `GET /health` requires a bearer token.

```http
Authorization: Bearer <PILLAR_API_TOKEN>
```

Implementation (`pillar/api/auth.py`):

- `HTTPBearer(auto_error=False)` so a missing header reaches the handler and
  gets a consistent JSON body plus `WWW-Authenticate: Bearer`.
- The expected token is `settings.api_token.get_secret_value()`.
- Comparison is `secrets.compare_digest(...)` — constant time, so there is no
  timing oracle on the token.
- If the configured token is empty, the request is rejected with `503`
  (`API token is not configured; refusing to serve requests`). The app also
  refuses to **start** without a token (see below).

### The app refuses to start without a token

`create_app()`'s lifespan handler raises before serving:

```text
RuntimeError: PILLAR_API_TOKEN is not set; refusing to start the API.
Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"
```

`pillar-api.service` therefore fails to start, and systemd's
`StartLimitBurst=5` / `StartLimitIntervalSec=300` stops it from looping.

### Auth failure responses

| Situation | Status | Body |
|---|---|---|
| No `Authorization` header | `401` | `{"detail":"missing bearer token"}` + `WWW-Authenticate: Bearer` |
| Wrong scheme (e.g. `Basic`) | `401` | `{"detail":"missing bearer token"}` |
| Wrong token | `401` | `{"detail":"invalid token"}` + `WWW-Authenticate: Bearer` |
| Token not configured at all | `503` | `{"detail":"API token is not configured; refusing to serve requests"}` |

---

## Error format

Every error is a JSON object with a single `detail` string:

```json
{"detail": "path is outside the allowed scan roots: /etc/passwd"}
```

| Source | Status | `detail` |
|---|---|---|
| `PathNotAllowed` handler | `403` | The exception message |
| `HTTPException` | as raised | The message |
| Pydantic validation | `422` | FastAPI's standard validation array |
| Any unhandled exception | `500` | `"internal error"` |

The global handler for `Exception` logs the full traceback with
`log.exception(...)` and returns only `{"detail":"internal error"}`. No
traceback, path or internal state reaches the client.

Request bodies set `extra="forbid"`, so a typo in a plugin call fails loudly
with `422` instead of being silently ignored.

---

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | **no** | Liveness probe |
| `GET` | `/status` | yes | Aggregate findings, intel and ML status |
| `POST` | `/scan` | yes | Scan a file or directory |
| `GET` | `/findings` | yes | Recent findings |
| `GET` | `/quarantine` | yes | Quarantined files |
| `POST` | `/quarantine/{record_id}/restore` | yes | Restore a quarantined file |
| `GET` | `/intel` | yes | Feed sync state and artifacts |
| `GET` | `/waf/events` | yes | Recent WAF events |
| `POST` | `/waf/inspect` | yes | Score a request (rules + both ML models) |
| `POST` | `/waf/observe` | yes | Feed a benign request into a site baseline |
| `POST` | `/waf/upload-check` | yes | Check uploaded file hashes against intel |
| `GET` | `/ml/status` | yes | Model metadata, thresholds, baseline sites |
| `GET` | `/watch` | yes | Accounts the real-time watcher covers |
| `POST` | `/watch/register` | yes | Register an account's web roots |
| `POST` | `/watch/unregister` | yes | Drop an account |
| `POST` | `/watch/suspend` | yes | Stop watching a suspended account |
| `POST` | `/watch/unsuspend` | yes | Resume watching an unsuspended account |

OpenAPI is served at **`/docs`** (Swagger UI). `redoc_url=None`, so there is no
`/redoc`.

---

### `GET /health`

Liveness probe. **No authentication.**

Response `200`:

```json
{
  "status": "ok",
  "version": "0.1.0",
  "uptime_seconds": 42.5,
  "components": {"yara": true, "ml": true, "intel": true}
}
```

| Field | Type | Meaning |
|---|---|---|
| `status` | `"ok"` | Always `ok` when the process is up |
| `version` | str | Agent version |
| `uptime_seconds` | float | Seconds since the API started |
| `components` | dict[str, bool] | `yara`, `ml`, `intel` availability |

```bash
curl -s http://127.0.0.1:8410/health | jq
```

---

### `GET /status`

Aggregate status. Counts findings by reading up to 10 000 recent rows.

Response `200`:

```json
{
  "version": "0.1.0",
  "uptime_seconds": 42.5,
  "mode": "detect-only",
  "components": {"yara": true, "ml": true, "intel": true},
  "findings": {"clean": 0, "suspicious": 2, "malicious": 1},
  "intel": {"counts": {...}, "sync_state": [...], "feed_files": [...]},
  "ml": {"enabled": true, "thresholds": {...}, "supervised": {...},
         "model_path": "...", "baselines": {"dir": "...", "sites": [...]}}
}
```

`mode` is the configured `PILLAR_MODE`. `intel` and `ml` are the same payloads
as `GET /intel` and `GET /ml/status`.

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/status | jq
```

---

### `POST /scan`

Scan a file or directory tree.

Request body:

```json
{"path": "/home/alice/public_html", "mode": "detect-only"}
```

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `path` | str | yes | — | Absolute path. Must resolve inside an allowed scan root. |
| `mode` | `detect-only` \| `active` | no | `detect-only` | Echoed back in the response |

Response `200`:

```json
{
  "path": "/home/alice/public_html",
  "mode": "detect-only",
  "scanned": 412,
  "counts": {"clean": 409, "suspicious": 2, "malicious": 1},
  "results": [
    {
      "path": "/home/alice/public_html/x.php",
      "verdict": "malicious",
      "reasons": ["YARA rule Core_Source_Hit (source core-source, tier core, license DRL-1.1)"],
      "yara_rules": ["Core_Source_Hit"],
      "heuristic_hits": [],
      "duration_ms": 12,
      "sha256": null,
      "rule_source": "core-source",
      "rule_tier": "core",
      "rule_license": "DRL-1.1",
      "quarantined": null
    }
  ]
}
```

`rule_source` / `rule_tier` / `rule_license` describe **where the matching YARA
rule came from**, so a caller can judge how much to trust the finding.
`rule_source` is `null` for Pillar's own rules and for any rule the index does
not claim, but the two are **not** equivalent: Pillar's own rules
(namespace `pillar_builtin`) are `rule_tier: "core"`, while an unclaimed
namespace — a legacy flat pack with no `INDEX.json`, or a source the index
dropped — is `rule_tier: "extended"`. A match from an `extended`-tier rule is
reported, not auto-quarantined, unless `PILLAR_RULES_EXTENDED_ACTION=quarantine`.

| Status | When |
|---|---|
| `200` | Scan completed |
| `403` | Path outside the allowlist (`PathNotAllowed`) |
| `404` | Path does not exist |
| `422` | Unknown field in the body, or `path` empty |
| `503` | Scanner unavailable (intel cache failed to open) |

> **`mode` in the request is informational.** `POST /scan` does not apply
> policy at all: it scans and returns results. It never quarantines. The
> `mode` field is echoed back. Remediation happens in `pillar scan` and
> `pillar watch`, not through this endpoint.
>
> `sha256` and `quarantined` are always `null` from this endpoint — the handler
> does not populate them.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"path":"/home/alice/public_html"}' \
  http://127.0.0.1:8410/scan | jq '.counts'
```

#### The scan allowlist

`pillar/api/deps.py` is the security boundary of `POST /scan`. Without it the
API would be an arbitrary-file-read primitive for anyone holding the token.

`scan_roots()` reads `PILLAR_API_SCAN_ROOTS`:

- `:`-separated on POSIX, `;`-separated on Windows.
- Empty/unset → the default `/home:/var/www:/tmp` on POSIX, `$HOME` on Windows.
- Each entry is `expanduser().resolve()`d; an unusable entry is logged and
  dropped.

`resolve_scan_path()` then:

1. Rejects an empty path or one containing a NUL byte.
2. Rejects a relative path (`path must be absolute`).
3. Rejects when the allowlist is empty (`no scan roots are configured`).
4. `resolve(strict=False)` — **follows symlinks**.
5. Accepts only if the resolved path equals a root or is relative to one.

Because step 4 follows symlinks, a symlink inside `/home` that points at
`/etc/passwd` resolves to `/etc/passwd` and fails step 5. That is why `/scan`
returns `403` for a path that looks allowed.

```bash
# 403: outside the allowlist
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"path":"/etc/passwd"}' http://127.0.0.1:8410/scan
```

---

### `GET /findings`

Recent findings, newest first.

Query parameters:

| Name | Type | Default | Constraint |
|---|---|---|---|
| `limit` | int | `100` | `1`–`1000` |
| `verdict` | str | *(none)* | `clean`, `suspicious` or `malicious` |

Response `200`:

```json
{
  "count": 1,
  "findings": [
    {
      "id": 42,
      "ts": 1717000000,
      "path": "/home/alice/public_html/x.php",
      "verdict": "malicious",
      "reasons": ["YARA rule Core_Source_Hit (source core-source, tier core, license DRL-1.1)"],
      "sha256": "3f2a…",
      "scan_type": "ondemand",
      "rule_source": "core-source",
      "rule_tier": "core",
      "rule_license": "DRL-1.1"
    }
  ]
}
```

`rule_source`, `rule_tier` and `rule_license` are `null` for a finding written
before this field existed (the columns were added by an additive migration, so
old rows keep their data and simply report no origin) and for a built-in rule.

| Status | When |
|---|---|
| `200` | Always, when the DB is open (empty list is fine) |
| `422` | `limit` out of range |
| `503` | Findings DB unavailable |

> **No `owner` or `vhost` filter.** The user plugin sends
> `?owner=<user>` and the WHM plugin sends `?vhost=...`; FastAPI ignores
> unknown query parameters, so those calls succeed but are **not filtered**.
> The user plugin compensates with `filter_own()` client-side. See
> [security-model.md](security-model.md#33-account-scoping-in-the-user-plugin).

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/findings?limit=20&verdict=malicious' | jq
```

---

### `GET /quarantine`

Quarantined files.

Query parameters:

| Name | Type | Default | Meaning |
|---|---|---|---|
| `include_restored` | bool | `false` | Include records that have already been restored |

Response `200`:

```json
{
  "count": 1,
  "records": [
    {
      "id": "abcdef0123456789",
      "original_path": "/home/alice/public_html/x.php",
      "quarantine_path": "/var/lib/pillar/quarantine/ab/abcdef0123456789",
      "sha256": "3f2a…",
      "verdict": "malicious",
      "reasons": ["known-bad hash (sha256) in threat intel"],
      "owner": "alice",
      "quarantined_at": 1717000000,
      "restored_at": null
    }
  ]
}
```

| Status | When |
|---|---|
| `200` | Always, when the DB is open |
| `503` | Findings DB unavailable |

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/quarantine?include_restored=true' | jq '.count'
```

---

### `POST /quarantine/{record_id}/restore`

Restore a quarantined file to its original location.

No request body.

Response `200`:

```json
{"record_id": "abcdef0123456789", "restored_to": "/home/alice/public_html/x.php"}
```

| Status | When | `detail` |
|---|---|---|
| `200` | Restored | — |
| `404` | Unknown record id | `unknown quarantine record: <id>` |
| `409` | Record already restored | `record <id> already restored` |
| `410` | Vault file missing | `quarantined file missing: <path>` |
| `503` | Vault unavailable | `quarantine vault is unavailable` |

> **The restored file keeps mode `000`.** `QuarantineVault.quarantine()` does
> `chmod 000` and `restore()` never reverses it. Fix the mode after restoring.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8410/quarantine/abcdef0123456789/restore | jq
```

---

### `GET /intel`

Threat-intel cache state.

Response `200`:

```json
{
  "counts": {"malwarebazaar": 1200, "urlhaus": 340},
  "sync_state": [
    {"feed": "hub", "last_sync": 1717000000, "items": 512}
  ],
  "feed_files": [
    {
      "feed": "hub_yara_rules",
      "path": "/var/lib/pillar/yara-rules",
      "sha256": "…",
      "size": 2147483,
      "items": 214,
      "fetched_at": 1717000100
    }
  ],
  "rule_pack": {
    "installed": true,
    "generated_at": "2026-11-29T00:00:00Z",
    "rule_files": 214,
    "skipped": 0,
    "sources": [
      {
        "id": "signature-base",
        "ref": "1ac3a0b7f2d1",
        "tier": "core",
        "license": "DRL-1.1",
        "attribution": "Florian Roth / Nextron Systems",
        "files": 13,
        "rules": 402
      }
    ]
  }
}
```

`counts` is keyed by indicator **source**, preserving the name of the feed each
indicator actually came from (`malwarebazaar`, `urlhaus`, ...) rather than
relabelling everything `hub` — otherwise the per-source numbers would be a lie.

`sync_state` has one entry, `hub`: it is the only sync job. `feed_files` holds
the four artifacts a snapshot installs — `hub_waf_rules`, `hub_waf_rules_c`,
`hub_ml_model`, `hub_yara_rules` — with the checksum and size of each, so an
operator can see exactly what is on disk.

`rule_pack` describes the **installed tiered YARA pack**, read from the
snapshot's `INDEX.json` (which sits beside the rules). `installed` is `false`
when there is no index — a client with no hub, or a snapshot from before
tiering — which is a normal state, not an error; while it is `false` every
external rule is treated as `extended` (report-only), because there is no
provenance to trust. `tier` is `core` (hub-proven clean, may be
auto-quarantined) or `extended` (reported only, unless
`PILLAR_RULES_EXTENDED_ACTION=quarantine`). `ref` is the short commit sha the
source was pinned to. `rule_files` and `skipped` come from the live engine, so
they describe what was actually compiled rather than what the index claims.

| Status | When |
|---|---|
| `200` | Cache open |
| `503` | `intel cache is unavailable` |

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/intel | jq '.counts'
```

---

### `GET /waf/events`

Recent WAF events, newest first.

Query parameters:

| Name | Type | Default | Constraint |
|---|---|---|---|
| `limit` | int | `100` | `1`–`1000` |

Response `200`:

```json
{
  "count": 1,
  "events": [
    {
      "id": 7,
      "ts": 1717000000,
      "client_ip": "203.0.113.9",
      "vhost": "alice.example.com",
      "rule_id": "PILLAR_SQLI",
      "action": "block",
      "detail": null
    }
  ]
}
```

| Status | When |
|---|---|
| `200` | Always, when the DB is open |
| `422` | `limit` out of range |
| `503` | Findings DB unavailable |

> **Nothing writes this table.** `FindingsDB.save_waf_event()` has no caller
> and there is no `/waf/event` endpoint. The list is empty in practice. The
> sensor's `PILLAR_WAF_LOG` JSON-lines file is the working event source.

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/waf/events?limit=50' | jq
```

---

### `POST /waf/inspect`

Score a request with the deterministic rules plus both ML models.

**This endpoint is called by the PHP sensor on the request path.** It is
therefore designed never to fail: an unavailable or broken detector returns
`action=allow` with `degraded=true` and HTTP `200`. It never returns `500`.

Request body:

```json
{
  "params": {"q": "1' UNION SELECT username, password FROM users-- -"},
  "site": "shop.example.com",
  "user_agent": "Mozilla/5.0 ..."
}
```

| Field | Type | Required | Default | Constraint |
|---|---|---|---|---|
| `params` | dict[str, str] | no | `{}` | Values flattened to strings by the caller |
| `site` | str | no | `""` | `max_length=253`. Selects the per-site baseline. |
| `user_agent` | str | no | `""` | `max_length=1024`. Scored alongside the parameters. |

Response `200`:

```json
{
  "action": "block",
  "score": 0.96,
  "blocked": true,
  "signals": [
    {"kind": "rule", "name": "PILLAR-SQLI-UNION", "score": 1.0,
     "detail": "high on GET:q"},
    {"kind": "supervised", "name": "request", "score": 0.96,
     "detail": "param q scored 0.961"}
  ],
  "explain": "block (score 1.00): rule:PILLAR-SQLI-UNION=1.00, supervised:request=0.96",
  "degraded": false
}
```

| Field | Type | Meaning |
|---|---|---|
| `action` | `allow` \| `log` \| `block` | Recommended action |
| `score` | float | Combined score in `[0, 1]` — the **maximum** signal score |
| `blocked` | bool | `true` iff `action == "block"` |
| `signals` | list | Contributing signals, strongest first |
| `explain` | str | One-line human-readable summary |
| `degraded` | bool | `true` when the detector was unavailable and the request was allowed |

`signals[].kind` is one of `rule`, `supervised`, `baseline`.

#### The contract, in detail

1. **Detector missing** → `200` with
   `{"action":"allow","score":0.0,"blocked":false,"signals":[],"explain":"allow (score 0.00): detector unavailable","degraded":true}`.
2. **Detector raises** → the exception is logged and the same fail-open body is
   returned with `explain: "allow (score 0.00): detector error"`.
3. **Normal path** → `degraded: false`, signals sorted by score descending,
   scores rounded to 4 decimal places.
4. **Learning side effect.** When `PILLAR_ML_LEARN_ENABLED=true`, `site` is
   non-empty and the verdict is `allow`, the request is sampled into that
   site's baseline. A `log` or `block` verdict is never learned from. A failure
   in learning is logged and does not affect the response.
5. **Empty `params`** → `allow` with no signals.

The response shape is stable: the PHP sensor parses exactly these six keys.

> **The agent's detector currently loads no rule pack.** `build_state()` passes
> `rules_dir=Path(__file__).parent.parent / "waf" / "rules"`, which resolves to
> `pillar/waf/rules/` — a directory that does not exist. The shipped pack is at
> `waf/rules/builtin.json` (repository root, 21 rules). `Detector.from_paths()`
> silently skips a missing directory, so `state.detector._rules is None` and
> `/waf/inspect` scores with the ML models only. Verified: a UNION SELECT
> payload returns `signals: [("supervised", "request")]` with no `rule` signal.
>
> Consequence: rule-based blocking through the API does not happen today. The
> PHP sensor's own built-in rules and the C extension are unaffected — they
> carry their own rule sets. `pillar waf inspect --rules-dir waf/rules` shows
> the intended behaviour.

| Status | When |
|---|---|
| `200` | Always, including every failure mode |
| `401` | Missing/invalid token |
| `422` | Unknown field in the body, or `site`/`user_agent` too long |

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"params":{"q":"1'"'"' UNION SELECT password FROM users--"},"site":"shop.example.com"}' \
  http://127.0.0.1:8410/waf/inspect | jq '{action, score, degraded}'
```

```bash
# benign
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"params":{"q":"customer@example.com"}}' \
  http://127.0.0.1:8410/waf/inspect | jq -r '.action'
```

---

### `POST /waf/observe`

Feed a request the operator considers benign into a site baseline.

Request body:

```json
{"site": "shop.example.com", "params": {"q": "blue running shoes"}}
```

| Field | Type | Required | Constraint |
|---|---|---|---|
| `site` | str | **yes** | `min_length=1`, `max_length=253` |
| `params` | dict[str, str] | no | Default `{}` |

Response `200`:

```json
{"site": "shop.example.com", "observed": 1, "ready": false, "observations": 1}
```

| Field | Meaning |
|---|---|
| `observed` | Number of parameters fed in |
| `ready` | Whether the baseline now holds `min_samples` (50) observations |
| `observations` | Total observations recorded for the site |

| Status | When |
|---|---|
| `200` | Observed |
| `422` | `site` missing or empty |

> **This endpoint overwrites the site's baseline file.** It constructs a fresh
> `BaselineStore`, never calls `load_all()`, observes the new values and calls
> `save_all()`. Any previously learned statistics for that site are replaced by
> just the new observations. Verified: 60 observations, then one call, leaves
> `observations: 1`. Use `pillar waf ml baseline` or live learning instead.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"site":"shop.example.com","params":{"q":"blue shoes"}}' \
  http://127.0.0.1:8410/waf/observe | jq
```

---

### `POST /waf/upload-check`

Check the SHA-256 hashes of uploaded files against the threat-intel cache. The
PHP sensor calls this while handling an upload, with a hard 500 ms timeout.

Request body:

```json
{"hashes": ["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]}
```

| Field | Type | Required | Constraint |
|---|---|---|---|
| `hashes` | list[str] | **yes** | 1–100 items, each a 64-character hexadecimal SHA-256 |

Response `200`:

```json
{
  "count": 1,
  "verdicts": [
    {
      "hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "verdict": "malicious",
      "source": "malwarebazaar"
    }
  ],
  "degraded": false
}
```

| Field | Meaning |
|---|---|
| `verdict` | `malicious` when the intel cache knows the hash, otherwise `unknown` |
| `source` | The feed that reported the hash, or `null` |
| `degraded` | `true` when the intel cache was unavailable or a lookup failed |

**Never fails the caller.** An unavailable cache, or a lookup that raises,
yields `unknown` verdicts with `degraded: true` and HTTP 200 — the sensor then
fails open and serves the upload.

| Status | When |
|---|---|
| `200` | Checked (possibly degraded) |
| `401` | Missing or wrong bearer token |
| `422` | `hashes` empty, more than 100 items, or not a hex SHA-256 |

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"hashes":["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]}' \
  http://127.0.0.1:8410/waf/upload-check | jq
```

> Off by default: the sensor only calls this when an operator sets
> `PILLAR_WAF_UPLOAD_CHECK=1`. It authenticates with `PILLAR_API_TOKEN`, the
> same setting the ML call uses.

---

### `GET /ml/status`

Supervised model metadata, active thresholds and baseline sites.

Response `200`:

```json
{
  "enabled": true,
  "thresholds": {
    "supervised_block": 0.9,
    "supervised_log": 0.6,
    "baseline_block": 0.95,
    "baseline_log": 0.75,
    "require_agreement": false
  },
  "supervised": {
    "trained_at": "2026-11-27T23:35:15Z",
    "samples": 120,
    "positives": 60,
    "negatives": 60,
    "epochs": 40,
    "lr": 0.5,
    "l2": 0.0001,
    "seed": 0,
    "hash_dim": 4096,
    "weight_count": 3811,
    "threshold": 0.5,
    "trained": true
  },
  "model_path": "/var/lib/pillar/ml/supervised.json",
  "baselines": {"dir": "/var/lib/pillar/ml/baselines", "sites": ["shop.example.com"]}
}
```

`supervised` is `{}` if the model could not be loaded. `baselines.sites` is
`[]` if the directory could not be read. Neither failure changes the status
code.

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/ml/status | jq '.thresholds'
```

---

### `GET /watch`

Accounts the real-time watcher covers. Backed by
`pillar/api/watch_registry.py`, persisted as JSON at
`<state_dir>/watch/accounts.json`.

Response `200`:

```json
{
  "count": 1,
  "accounts": [
    {
      "user": "alice",
      "roots": ["/home/alice/public_html"],
      "suspended": false,
      "registered_at": 1717000000
    }
  ]
}
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/watch | jq
```

---

### `POST /watch/register`

Register or update an account's web roots. Called by the `postwwwacct` hook.

Request body:

```json
{"user": "alice", "roots": ["/home/alice/public_html", "/home/alice/public_ftp"]}
```

| Field | Type | Required | Constraint |
|---|---|---|---|
| `user` | str | yes | `min_length=1`, `max_length=64` |
| `roots` | list[str] | no | Default `[]`. Max 64 after cleaning. |

Response `200`:

```json
{"user": "alice", "roots": ["/home/alice/public_html"], "suspended": false, "accounts": 1}
```

| Status | When | `detail` |
|---|---|---|
| `200` | Registered | — |
| `400` | Invalid account name | `invalid account name: '../etc'` |
| `400` | More than 64 roots | `too many roots for alice (max 64)` |
| `422` | `user` missing or too long | — |

Behaviour worth knowing:

- **Idempotent.** Registering the same account twice rewrites the same record.
- **Roots merge, they do not replace.** A hook that reports only the roots it
  discovered cannot silently reduce coverage.
- **Relative roots are dropped silently.** `"relative"` is discarded; the call
  still returns `200` with the roots that survived.
- **Registering clears `suspended`.**

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"user":"alice","roots":["/home/alice/public_html"]}' \
  http://127.0.0.1:8410/watch/register | jq
```

---

### `POST /watch/unregister`

Drop an account. Called by the `prekillacct` hook.

Request body:

```json
{"user": "alice"}
```

Response `200`:

```json
{"user": "alice", "roots": [], "suspended": false, "accounts": 0}
```

Unregistering an unknown account is **not** an error: it returns `200` with the
current account count. That makes the hook idempotent.

| Status | When |
|---|---|
| `200` | Always (unknown account included) |
| `422` | `user` missing or too long |

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user":"alice"}' \
  http://127.0.0.1:8410/watch/unregister | jq
```

---

### `POST /watch/suspend` and `POST /watch/unsuspend`

Stop or resume watching an account's roots.

Request body (both):

```json
{"user": "alice"}
```

Response `200` (both):

```json
{"user": "alice", "roots": ["/home/alice/public_html"], "suspended": true, "accounts": 1}
```

`suspended` is `true` for `/watch/suspend` and `false` for `/watch/unsuspend`.

Suspending an account the registry has never seen **creates** it with an empty
root list, so the state is not lost when the agent was installed after the
account existed.

| Status | When |
|---|---|
| `200` | Always |
| `422` | `user` missing or too long |

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user":"alice"}' \
  http://127.0.0.1:8410/watch/suspend | jq

curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user":"alice"}' \
  http://127.0.0.1:8410/watch/unsuspend | jq
```

> **`pillar watch` reads this registry.** On start it calls
> `WatchRegistry.active_roots()` and combines every non-suspended account's
> roots with `--path` / `PILLAR_WATCH_PATHS`. Registering an account adds it to
> the scan set; suspending or unregistering one removes it the next time the
> watcher starts or the service restarts. A corrupt or unreadable registry is
> logged and skipped — the watcher still runs with its configured roots.

---

## Every endpoint a consumer calls is served

The PHP sensor, the cPanel plugins and the CLI only call paths this API
implements. `/waf/inspect`, `/waf/upload-check`, `/waf/event` and `/watch/*`
exist at the root and under `/api/v1` (the prefix is stripped in middleware).

All of them require the bearer token, and every consumer fails open: a 401, a
404 or a timeout means "no signal", never a broken site or a failed cPanel
operation. The one feature that is off until an operator asks for it is upload
checking, which needs `PILLAR_WAF_UPLOAD_CHECK=1` in the sensor's environment.

---

## OpenAPI

Swagger UI is at **`/docs`**:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8410/docs
# 200
```

The raw schema is at `/openapi.json`. `redoc_url=None`, so `/redoc` is `404`.

The schema is generated from the Pydantic models in `pillar/api/schemas.py`,
which carry field descriptions and examples. It is the authoritative machine
readable contract; this document is the human one.

---

## Quick reference: every endpoint with curl

```bash
TOKEN='<your token>'
BASE=http://127.0.0.1:8410
AUTH="Authorization: Bearer $TOKEN"
JSON='Content-Type: application/json'

# health (no auth)
curl -s "$BASE/health" | jq

# status
curl -s -H "$AUTH" "$BASE/status" | jq

# scan a directory
curl -s -X POST -H "$AUTH" -H "$JSON" \
  -d '{"path":"/home/alice/public_html"}' "$BASE/scan" | jq '.counts'

# findings
curl -s -H "$AUTH" "$BASE/findings?limit=20&verdict=malicious" | jq

# quarantine
curl -s -H "$AUTH" "$BASE/quarantine?include_restored=false" | jq

# restore
curl -s -X POST -H "$AUTH" "$BASE/quarantine/abcdef0123456789/restore" | jq

# intel
curl -s -H "$AUTH" "$BASE/intel" | jq

# waf events
curl -s -H "$AUTH" "$BASE/waf/events?limit=50" | jq

# waf inspect
curl -s -X POST -H "$AUTH" -H "$JSON" \
  -d '{"params":{"q":"<script>alert(1)</script>"}}' "$BASE/waf/inspect" | jq

# waf observe
curl -s -X POST -H "$AUTH" -H "$JSON" \
  -d '{"site":"shop.example.com","params":{"q":"blue shoes"}}' "$BASE/waf/observe" | jq

# waf upload-check (what the PHP sensor sends for an uploaded file)
curl -s -X POST -H "$AUTH" -H "$JSON" \
  -d '{"hashes":["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]}' \
  "$BASE/waf/upload-check" | jq

# ml status
curl -s -H "$AUTH" "$BASE/ml/status" | jq

# watch registry
curl -s -H "$AUTH" "$BASE/watch" | jq
curl -s -X POST -H "$AUTH" -H "$JSON" \
  -d '{"user":"alice","roots":["/home/alice/public_html"]}' "$BASE/watch/register" | jq
curl -s -X POST -H "$AUTH" -H "$JSON" -d '{"user":"alice"}' "$BASE/watch/suspend" | jq
curl -s -X POST -H "$AUTH" -H "$JSON" -d '{"user":"alice"}' "$BASE/watch/unsuspend" | jq
curl -s -X POST -H "$AUTH" -H "$JSON" -d '{"user":"alice"}' "$BASE/watch/unregister" | jq

# openapi
curl -s -o /dev/null -w '%{http_code}\n' "$BASE/docs"
```
