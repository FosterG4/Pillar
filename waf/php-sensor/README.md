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
| `PILLAR_AGENT_URL` | `http://127.0.0.1:8410` | Agent base URL for events/upload checks |
| `PILLAR_WAF_MODE` | `monitor` | `monitor` (log only) or `block` (403 on high-severity hits) |
| `PILLAR_WAF_LOG` | *(empty)* | Path to JSON-lines log; empty = PHP `error_log` |
| `PILLAR_WAF_UPLOAD_CHECK` | `0` | sha256 uploaded tmp files against the agent |
| `PILLAR_WAF_TEST_MODE` | *(empty)* | Truthy = no auto-run, no exit/403 (for testing) |

## Monitor → block rollout

1. Deploy with `PILLAR_WAF_MODE=monitor` (default). Hits are logged and
   reported to the agent but nothing is blocked. Watch the log for a few days
   for false positives.
2. When confident, switch to `PILLAR_WAF_MODE=block`. Only **high** severity
   hits block.
3. Roll out per-vhost, not globally: enable block mode on low-risk sites
   first, then the rest.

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

- `POST {agent}/waf/event` — fire-and-forget block-worthy hit report (300 ms timeout)
- `POST {agent}/waf/upload-check` — `{"hashes": [...]}` → `{"verdicts": [{"verdict": "malicious"}]}` (500 ms timeout)

Both fail silently when the agent is unreachable.

## Testing

```bash
php test-sensor.php
```

20 self-contained cases: detection per rule family, clean-traffic zero-hit,
evidence privacy caps, monitor/block gating, log format, include guard,
weird-input survival. Exits nonzero on failure.

Validated on PHP 8.1.34, 8.2.35 (NTS, no mbstring), 8.3.33 — 20/20 on all.

## End-to-end smoke test

```bash
PILLAR_WAF_MODE=block PILLAR_WAF_LOG=/tmp/waf.log \
  php -S 127.0.0.1:8411 -t docroot -c php.ini   # php.ini sets auto_prepend_file
curl 'http://127.0.0.1:8411/index.php?id=hello'                          # → 200
curl 'http://127.0.0.1:8411/index.php?id=1 UNION SELECT password FROM x' # → 403
```
