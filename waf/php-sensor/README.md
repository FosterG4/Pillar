# Pillar WAF — PHP Sensor (Phase A)

Pure-PHP request sensor for cPanel-hosted sites. Loaded on every request via
`auto_prepend_file`; inspects `$_GET`, `$_POST`, `$_COOKIE` and the User-Agent
for attack payloads, optionally checks uploaded files against the Pillar agent,
and reports events back to the agent.

## Design contract

- **Never fatal** — a sensor bug must never break the hosted site. Every path
  is wrapped; on internal error the sensor silently disables itself.
- **Fail-open** — blocking decisions require explicit `block` mode; any
  internal error results in allowing the request.
- **Privacy** — parameter *names* are logged, never full values. Evidence
  strings are capped at 32 sanitized characters.
- **Performance** — precompiled regexes, single pass over params, no I/O
  unless a rule hits or uploads are present. Target <1 ms on clean traffic.
- **Runs once per request** — include guard + static rules memoization.

## Requirements

- PHP 7.4+ / 8.x (tested on 8.1, 8.2, 8.3)
- Extensions: `json`, `pcre`, `spl` only — **no mbstring required**

## Install

Pick **one** mechanism per vhost/pool:

**Apache / LiteSpeed (per-directory `.htaccess`):**

```apache
<IfModule mod_php.c>
  php_value auto_prepend_file /home/USER/pillar/waf/php-sensor/pillar-sensor.php
</IfModule>
```

**php.ini (system-wide or per-vhost custom php.ini):**

```ini
auto_prepend_file = /home/USER/pillar/waf/php-sensor/pillar-sensor.php
```

**PHP-FPM (pool config, e.g. `/opt/cpanel/ea-php81/root/etc/php-fpm.d/USER.conf`):**

```ini
php_admin_value[auto_prepend_file] = /home/USER/pillar/waf/php-sensor/pillar-sensor.php
```

Then: `systemctl reload ea-php81-php-fpm`

## Configuration (environment variables, all optional)

| Variable | Default | Meaning |
|---|---|---|
| `PILLAR_AGENT_URL` | `http://127.0.0.1:8410` | Agent base URL for events/upload checks/ML |
| `PILLAR_WAF_MODE` | `monitor` | `monitor` (log only) or `block` (403 on high-severity hits) |
| `PILLAR_WAF_LOG` | *(empty)* | Path to JSON-lines log; empty = PHP `error_log` |
| `PILLAR_WAF_UPLOAD_CHECK` | `0` | sha256 uploaded tmp files against the agent |
| `PILLAR_WAF_TEST_MODE` | *(empty)* | Truthy = no auto-run, no exit/403 (for testing) |
| `PILLAR_WAF_ML` | `1` | Enable ML scoring (needs `PILLAR_API_TOKEN`) |
| `PILLAR_WAF_ML_BLOCK` | `1` | Allow ML verdicts to block (still requires `PILLAR_WAF_MODE=block`) |
| `PILLAR_WAF_ML_TIMEOUT_MS` | `150` | Hard timeout for the ML call, clamped to 10–2000 ms |
| `PILLAR_WAF_SITE` | *(derived)* | Site id for the per-site baseline; defaults to the vhost |
| `PILLAR_API_TOKEN` | *(empty)* | Bearer token for the agent API — used for ML scoring **and** for the `/waf/event` and `/waf/upload-check` posts. Empty: ML is skipped and event/upload posts are sent unauthenticated (the agent rejects them) |

## Machine-learning scoring

After the rule pass, the sensor asks the agent to score the request with both
ML models (see [docs/ml-model.md](../../docs/ml-model.md)):

```
POST {PILLAR_AGENT_URL}/api/v1/waf/inspect
Authorization: Bearer {PILLAR_API_TOKEN}
{"params": {...}, "site": "shop.example.com", "user_agent": "..."}
→ {"action": "block", "score": 0.96, "signals": [...], "degraded": false}
```

Design points:

- **Opt-in.** No `PILLAR_API_TOKEN` → no ML call at all. Sites that do not want
  ML pay nothing.
- **Bounded.** One attempt, hard timeout (default 150 ms), no retries, at most
  32 parameters, values flattened to scalars.
- **Fail-open.** Any failure — connection refused, timeout, bad JSON, unknown
  action — yields `action=allow, degraded=true`. The sensor never blocks on an
  ML error.
- **Skipped when a rule already blocked**, so a deterministic hit never pays the
  round-trip.
- **Separately gated.** `PILLAR_WAF_ML_BLOCK=0` keeps rules blocking while ML
  only logs — useful while a baseline is still learning.
- **Why the agent and not in-process PHP:** the supervised model is a 4096-dim
  logistic regression and the baseline keeps per-site Welford statistics.
  Reimplementing them in PHP would duplicate the model and drift from the Python
  implementation. The agent is local (`127.0.0.1`).

The C extension exposes the same decision surface natively
(`pillar_waf_ml_should_block()`, `pillar_waf_ml_enabled()`) so a native caller
reaches an identical verdict.

## Monitor → block rollout

1. Deploy with `PILLAR_WAF_MODE=monitor` (default). Hits are logged and
   reported to the agent but nothing is blocked. Watch the log for a few days
   for false positives.
2. When confident, switch to `PILLAR_WAF_MODE=block`. Only **high** severity
   hits block.
3. Roll out per-vhost, not globally: enable block mode on low-risk sites
   first, then the rest.
4. For ML, raise the agent's block thresholds to `1.01` first so ML only logs,
   let the baseline learn for a few days, then lower them. See
   [docs/ml-model.md](../../docs/ml-model.md#rollout).

## Rules

Built-in rule families (see `pillar_waf_rules()`):

| ID | Severity | Sources | Patterns |
|---|---|---|---|
| `PILLAR_SQLI` | high | params | `union select`, `sleep(`, `benchmark(`, `information_schema`, `load_file(`, `into outfile`, `' or '1'='1` |
| `PILLAR_XSS` | high | params, UA | `<script`, `javascript:`, `onerror=`, `onload=`, `document.cookie`, `eval(` |
| `PILLAR_TRAVERSAL` | high | params (name-filtered: page/file/path/template/include/lang) | `../` |
| `PILLAR_PHPI` | high | params, UA | `<?php`, `base64_decode(`, `system(`, `passthru(`, `shell_exec(` |

Rule packs from the agent (`pillar/waf/rules/builtin.json`, 21 rules) are
loaded by the Python-side engine (`pillar/waf/rules.py`); the PHP sensor ships
a self-contained subset so it protects even when the agent is down.

## Agent endpoints used

All three posts carry the same bearer credentials as the ML call —
`Authorization: Bearer {PILLAR_API_TOKEN}` — because the agent's control plane
rejects unauthenticated requests with 401. The header is only sent when the
token is non-empty; a sensor with no token configured sends no `Authorization`
header at all (never an empty `Bearer `).

- `POST {agent}/waf/event` — fire-and-forget block-worthy hit report (300 ms timeout)
- `POST {agent}/waf/upload-check` — `{"hashes": [...]}` → `{"verdicts": [{"verdict": "malicious"}]}` (500 ms timeout). A `malicious` verdict blocks the upload in block mode. `pillar_waf_agent_request()` returns the response body; `pillar_waf_agent_post()` is the bool wrapper used by the fire-and-forget event posts.

Both fail silently when the agent is unreachable, returns an error, or rejects
the token: one attempt, bounded timeout, no retries, nothing thrown, and no
change to the request being served. A missing or wrong token therefore makes
event reporting and upload checking inert — it never breaks the site.

## Testing

```bash
php test-sensor.php
```

37 self-contained cases: detection per rule family, clean-traffic zero-hit,
evidence privacy caps, monitor/block gating, log format, include guard,
weird-input survival, and the outgoing agent requests (bearer token sent, no
header without a token, fail-open when the agent is unreachable, and a
`malicious` upload verdict reaching the block decision).

Validated on PHP 8.1, 8.2, 8.3, 8.4 — 37/37 on all.

## End-to-end smoke test

```bash
PILLAR_WAF_MODE=block PILLAR_WAF_LOG=/tmp/waf.log \
  php -S 127.0.0.1:8411 -t docroot -c php.ini   # php.ini sets auto_prepend_file
curl 'http://127.0.0.1:8411/index.php?id=hello'                          # → 200
curl 'http://127.0.0.1:8411/index.php?id=1 UNION SELECT password FROM x' # → 403
```
