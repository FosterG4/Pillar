# Pillar — Copilot repository instructions

Pillar is a self-hosted **antimalware + WAF platform for cPanel hosting
servers**. Read `AGENTS.md` for the full multi-agent workflow; this file is the
short version that applies to every task.

## Layout

| Layer | Language | Path |
|---|---|---|
| Agent (scanner, intel, remediation, REST API) | Python 3.11+ | `pillar/` |
| ML detection (supervised + per-site baseline) | Python | `pillar/waf/ml/` |
| WAF PHP sensor | PHP 7.4+/8.x | `waf/php-sensor/` |
| WAF C Zend extension | C | `waf/ext/` |
| cPanel/WHM plugins + hooks | Perl | `cpanel/` |
| Packaging (systemd, RPM, DEB) | shell | `deploy/` |
| Tests | pytest / phpt / Perl | `tests/`, `waf/ext/tests/`, `cpanel/*/tests/` |
| Integration tests | Python + Docker | `tests/integration/` |

## Build and test

```powershell
# Python gate — must be green before any task is considered done
.\.venv\Scripts\python.exe -m pytest -o addopts=
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy pillar
```

`addopts = "-q"` is set in `pyproject.toml`, so a bare `pytest -q` becomes
`-qq` and hides the summary line. Pass `-o addopts=` or `-v`.

```powershell
# PHP sensor (37 cases, must pass on 8.1/8.2/8.3/8.4)
docker run --rm -v D:\project\Pillar\waf\php-sensor:/src -w /src php:8.3-cli php test-sensor.php

# C extension (11 phpt cases)
docker run --rm -v D:\project\Pillar\waf\ext:/src:ro -w /tmp php:8.3-cli bash -c `
  "apt-get update -qq && apt-get install -y -qq libpcre2-dev && mkdir -p /b && `
   cp /src/pillar_waf.c /src/php_pillar_waf.h /src/config.m4 /src/rules.sample.txt /b/ && `
   cp -r /src/tests /b/ && cd /b && phpize && ./configure --enable-pillar_waf && `
   make -j4 && NO_INTERACTION=1 make test TESTS='-q'"

# Perl plugins and hooks
perl cpanel/whm-plugin/tests/test_pillar_pm.pl
perl cpanel/user-plugin/tests/test_pillar_user_pm.pl
perl cpanel/hooks/tests/test_pillar_hooks.pl

# Deploy scripts
sh deploy/tests/test_deploy.sh
```

## Non-negotiable rules

1. **Fail-open on the request path, fail-closed on the control plane.** A WAF
   must never take a site down. An API that can restore quarantined malware must
   never run unauthenticated.
2. **Never log, render, or commit a secret.** Keys live in `.env` (gitignored)
   and `/etc/pillar/pillar.env` (chmod 600). `.env.example` holds empty
   placeholders only. Use `SecretStr` and `redact()`.
3. **No real malware in the repo or CI.** EICAR and synthetic samples only.
   Windows Defender quarantines synthetic webshells written to disk — use
   in-memory `scan_data()` for YARA tests.
4. **Use `tmp_path` for all state.** Never touch the real `~/.pillar`.
5. **Phase-gated work.** Do not start Phase N+1 until Phase N is integrated and
   the gate is green.
6. **Never use a real-looking credential format in a test**, even a fake one.
   GitHub push protection blocked a push because a test contained
   `sk_live_9f3c...`. Use `test-token-not-a-real-credential-0000`.
7. **Integration tests must skip, never fail**, when Docker is unavailable.

## Language conventions

### Python
- `from __future__ import annotations` in every module.
- Full type hints; `mypy` runs with `check_untyped_defs = true`.
- Ruff: line-length 100, rules `E,F,W,I,UP,B` (`E501` ignored).
- `Depends()` in FastAPI argument defaults is allowed (`per-file-ignores`).

### PHP
- **No mbstring** — some builds lack it. Use `strlen`/`substr`.
- Wrap every function in `if (!function_exists('name'))` so re-inclusion is safe.
- Escape `/` when wrapping a PCRE pattern in `//` delimiters.
- Every path wrapped in `try/catch`; the sensor must never fatal.

### C
- Public PCRE2 API only (`pcre2_compile`, `pcre2_match`, link `-lpcre2-8`).
- `ZEND_ARG_TYPE_INFO(0, ...)` — the first argument is the **by-reference**
  flag; `1` breaks plain string arguments.
- Register INI entries with `PHP_INI_ALL` when tests need `ini_set()`.
- Diagnostics go to `php_log_err()`, never into the response body.

### Perl (cPanel plugins)
- `use strict; use warnings;` always.
- `HTTP::Tiny` and `JSON::PP` are core — add no CPAN dependencies.
- Never trust the agent's filtering: re-check `owner` and path containment
  client-side (`assert_own_path`).
- Escape everything rendered into a template.

## Multi-agent workflow

This project is built phase by phase with **parallel agents on disjoint file
scopes**. When delegating:

- State the exact file scope, including what the agent must **not** touch.
- Paste the real interface signatures the agent must use.
- End the prompt with the exact validation commands and require their output.
- Cap iterations and forbid open-ended exploration.
- **Verify the output yourself** — agents get interrupted and leave partial work.
- **Never let an agent own a shared resource while you validate.** An agent that
  runs `docker compose down` will kill your test runs.
- **Ask agents to verify claims mechanically** (code vs docs). This found 13
  real bugs in this repo.

See `AGENTS.md` for the full workflow, including a real example of an agent that
wrote 72 probe scripts and zero C code.

## Key design notes

- **Threat intel comes from a Pillar Hub, and only from a hub.** There is no
  standalone feed mode: the feed clients (`malwarebazaar.py`, `otx.py`,
  `urlhaus.py`, `yaraify.py`, `mb_batches.py`, `fetch.py`) were deleted and the
  settings that configured them are gone. The client verifies a signed snapshot
  (`pillar_common/bundle.py`) and installs it (`pillar/intel/hub.py`); the
  scheduler has exactly one job, `hub`. Do not reintroduce a mode switch, a
  per-server feed key, or a skip option for the hub check.
- **YARA**: the built-in PHP/webshell rules are always merged with the hub's
  pack — a public rule pack is largely Windows-PE malware and would otherwise
  replace the rules that matter on a hosting server. The hub's rules directory
  is **replaced**, not appended to, so a rule the hub withdraws actually stops
  running.
- **Fail-open on updates, fail-closed on unverified data.** A hub that is down, a
  bad signature or a tampered part keeps the last good snapshot and returns
  `-1`; scanning never stops. A client with no pinned public key refuses to
  fetch at all.
- **ML**: two models, mirroring open-appsec. Supervised = logistic regression
  over signed-hashed n-grams (JSON weights). Unsupervised = per-site Welford
  statistics with robust z-score scoring. Pure Python, no numpy. An untrained
  model scores 0.0, not 0.5. See `docs/ml-model.md`.
- **cPanel FPM**: `php_admin_value[<unknown>]` kills the worker at startup and
  Apache returns **404**, not 500. Only real INI names belong in a pool file.
