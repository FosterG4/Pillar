# AGENTS.md — working on Pillar

Guidance for AI agents and humans contributing to this repository.

## What Pillar is

A self-hosted antimalware + WAF platform for cPanel hosting servers.

| Layer | Language | Path |
|---|---|---|
| Agent (scanner, intel, remediation, REST API) | Python 3.11+ | `pillar/` |
| ML detection (supervised + per-site baseline) | Python | `pillar/waf/ml/` |
| WAF PHP sensor (Phase 4A) | PHP 7.4+/8.x | `waf/php-sensor/` |
| WAF C Zend extension (Phase 4B) | C | `waf/ext/` |
| cPanel/WHM plugins + hooks | Perl | `cpanel/` |
| Packaging | shell / RPM / DEB | `deploy/` |
| Integration tests | Python + Docker | `tests/integration/` |

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Scaffold, config, secrets | ✅ done |
| 1 | Intel pipeline + hash scanner | ✅ done |
| 2 | YARA + heuristics + quarantine | ✅ done |
| 3 | Full remediation | ✅ done |
| 4A | WAF PHP sensor | ✅ done |
| 4B | WAF C Zend extension | ✅ done |
| 5 | REST API + cPanel/WHM plugins + hooks | ✅ done |
| 6 | Packaging, docs, integration tests | ✅ done |
| 7 | ML detection (dual model) | ✅ done |

**Gate: 958 tests (853 unit + 105 integration), ruff clean, mypy clean (40 files).**
Plus 37/37 PHP sensor cases and 11/11 phpt on PHP 8.1–8.4, 110 hook assertions,
23 WHM, 54 user-plugin, 111 deploy.

**Active mode is safe to enable as of phase 8.** Before it, quarantine ran
before cleaning, so a repairable file was deleted from the web root while the
log reported a successful clean (P0-2), the CLI never wired the cleaner so
`CLEAN` silently skipped (P0-3), and a single heuristic hit was enough to reach
`MALICIOUS` (P0-4). See the review in `PILLAR-REVIEW-AGENTS.md` and the
`docs/admin-guide.md` verdict table for the current aggregation rule.

### Known gaps

The `p8-*` items and the upload-check gap are closed:

- `pillar watch` combines `WatchRegistry.active_roots()` with
  `--path` / `PILLAR_WATCH_PATHS`.
- `PILLAR_WATCH_PATHS`, `PILLAR_WATCH_DEBOUNCE_SECONDS` and the
  `PILLAR_*_INTERVAL_*` settings are read (scheduler passes each interval to
  its client).
- `/api/v1` is stripped in HTTP middleware, so all consumers' default base
  URLs work.
- `waf/ext/README.md` documents all four INI settings.
- `PILLAR_ML_BASELINE_EXACT_CACHE` can disable the exact-value cache, and
  loading with it off drops values already on disk.
- The agent serves `POST /waf/upload-check` and the PHP sensor authenticates
  every agent post with `PILLAR_API_TOKEN`, so upload checking works end to end
  when `PILLAR_WAF_UPLOAD_CHECK=1`. Found and fixed as three separate bugs:
  the endpoint did not exist, the sensor sent no bearer token, and
  `pillar_waf_upload_check()` fed a bool into `json_decode()`. The last one
  meant upload checking could never have blocked anything even once the first
  two were fixed — cover that class of bug with an e2e test, not just the
  endpoint's unit tests.

## Use multiple agents

This project is built **phase by phase with parallel agents**. Follow this
workflow — it is not optional, it is how the codebase was produced and how it
stays coherent.

### 1. One phase at a time

Do not start Phase N+1 until Phase N is integrated and the gate is green.
Agents that span phases produce conflicting designs and half-finished modules.

### 2. Split a phase into disjoint file scopes

Each agent owns a **non-overlapping** set of files. State the scope explicitly
in the prompt, including what the agent must **not** touch:

```
# Your scope — ONLY these files
- CREATE pillar/api/app.py
- CREATE tests/test_api.py

Do NOT touch ANY other file. Specifically do NOT edit pillar/cli.py,
pillar/config.py, pyproject.toml, or anything under pillar/intel/.
```

The parent agent owns integration: `pillar/cli.py`, `pillar/config.py`,
`pyproject.toml`, `README.md`, and the final gate.

### 3. Give each agent the interfaces it needs

Agents cannot guess your APIs. Paste the real signatures into the prompt:

```
# Read these first (they are the interfaces you must use)
- pillar/config.py — Settings: api_token: SecretStr, resolved_db_path, ...
- pillar/findings_db.py — FindingsDB: save_finding(...), recent_findings(...)
```

### 4. Demand validation, not claims

Every agent prompt ends with the exact commands it must run and show output for:

```
# Validation you MUST run before reporting done
.\.venv\Scripts\python.exe -m pytest tests/test_api.py -q
.\.venv\Scripts\python.exe -m ruff check pillar/api tests/test_api.py
.\.venv\Scripts\python.exe -m mypy pillar
.\.venv\Scripts\python.exe -m pytest -q          # no regressions
```

An agent that reports "done" without command output has not finished.

### 5. Constrain runaway agents

Agents can burn hours on the wrong problem. Real example from this repo: an
agent wrote **72 probe scripts in 36 minutes and zero C code**, stuck
reverse-engineering `php_pcre.c` internals. The corrective message was:

> Use the public PCRE2 API (`pcre2_compile`/`pcre2_match`, `-lpcre2-w`).
> Use a simple line-based rules format instead of JSON. Write the C now.
> Max 10 build iterations. Skip benchmark and multi-version until 8.3 is green.
> Delete the probe files.

Put hard limits in the prompt: iteration caps, "write code first", "no
exploration beyond these files".

### 6. Verify agent output yourself

Agents get interrupted. In this repo three agents finished with truncated
reports and left incomplete work (`pillar/api/` had `schemas.py` but no
`app.py`; the user plugin had `PillarUser.pm` but no CGI or templates).
**Always list the files and run the gate yourself** before trusting a report.

### 7. Parallelism rules

- Independent agents may run in parallel — different directories, no shared
  files.
- Never let two agents edit the same file.
- The parent does integration and the gate; agents do leaf modules.
- Prefer a fresh agent for a new independent task over replying to an idle one.
- **Never let an agent own a shared resource while you validate.** The
  integration-tests agent ran 86 minutes and its `docker compose down` in the
  session teardown kept killing the parent's test runs. If an agent owns Docker,
  a port, or a database, stop it before you run the gate.

### 8. Ask agents to verify claims mechanically

The highest-yield review technique found in this repo: tell the docs agent to
extract every setting, command and route from the source and confirm each
appears in the docs with the correct default. It found **13 real bugs** — a
detector loading a non-existent rule path, an endpoint that destroyed a
baseline, a restore that left files unreadable, a cleaner called with the wrong
signature, and more.

A verification script that compares code to prose is cheap and finds things
tests miss, because tests only cover what someone thought to test.

### 9. Integration tests find what unit tests cannot

The Docker suite found three more bugs the unit tests missed: `POST /scan` never
persisted findings, the PHP router cached `realpath()` so a restored file looked
missing, and a test wrote to the wrong account's web root.

Write the end-to-end test even when the unit tests are green.

## The gate

Every phase must pass all of this before it is considered done:

```powershell
cd D:\project\Pillar
.\.venv\Scripts\python.exe -m pytest -o addopts=   # all tests, incl. integration
.\.venv\Scripts\python.exe -m ruff check .         # lint
.\.venv\Scripts\python.exe -m mypy pillar          # types
```

`addopts = "-q"` is set in `pyproject.toml`, so a bare `pytest -q` becomes
`-qq` and **hides the summary line**. Pass `-o addopts=` (as above) or `-v`
when you need the counts.

Plus, for the WAF components:

```powershell
# PHP sensor — 37 cases, must pass on 8.1/8.2/8.3/8.4
docker run --rm -v D:\project\Pillar\waf\php-sensor:/src -w /src php:8.3-cli php test-sensor.php

# C extension — 11 phpt cases, must pass on 8.1/8.2/8.3/8.4
docker run --rm -v D:\project\Pillar\waf\ext:/src:ro -w /tmp php:8.3-cli bash -c \
  "apt-get update -qq && apt-get install -y -qq libpcre2-dev && \
   mkdir -p /b && cp /src/pillar_waf.c /src/php_pillar_waf.h /src/config.m4 \
   /src/rules.sample.txt /b/ && cp -r /src/tests /b/ && cd /b && \
   phpize && ./configure --enable-pillar_waf && make -j4 && \
   NO_INTERACTION=1 make test TESTS='-q'"

# Perl plugins
perl -c cpanel/whm-plugin/whostmgr/docroot/cgi/addon_pillar/Pillar.pm
perl -c cpanel/user-plugin/cpanel/addon_pillar/PillarUser.pm
perl cpanel/whm-plugin/tests/test_pillar_pm.pl
```

## Conventions

### Python
- `from __future__ import annotations` in every module.
- Type hints everywhere; `mypy` runs with `check_untyped_defs = true`.
- Ruff: line-length 100, rules `E,F,W,I,UP,B` (`E501` ignored).
- `Depends()` in FastAPI defaults is allowed — see `per-file-ignores` in
  `pyproject.toml`.
- **Fail-open on the request path, fail-closed on the control plane.** A WAF
  must never take a site down; an API that can restore malware must never run
  unauthenticated.
- Never log or render a secret. Use `SecretStr` and `redact()`.

### PHP
- No mbstring dependency (some builds lack it) — use `strlen`/`substr`.
- Wrap every function in `if (!function_exists(...))` so re-inclusion is safe.
- Escape `/` when wrapping a PCRE pattern in `//` delimiters.
- Every code path wrapped in `try/catch`; the sensor must never fatal.

### C
- Public PCRE2 API only (`pcre2_compile`, `pcre2_match`, `-lpcre2-8`).
- `ZEND_ARG_TYPE_INFO(0, ...)` — the first argument is the **by-reference**
  flag; `1` breaks plain string arguments.
- Register INI entries with `PHP_INI_ALL` if tests need `ini_set()`.
- Diagnostics go to `php_log_err()`, never into the response body.

### Perl (cPanel plugins)
- `use strict; use warnings;` always.
- `HTTP::Tiny` and `JSON::PP` are core — do not add CPAN dependencies.
- Never trust the agent's filtering: re-check `owner` and path containment
  client-side (`assert_own_path`).
- Escape everything rendered into a template.

## Testing rules

- **No real malware in the repo or CI.** EICAR and synthetic samples only.
- Windows Defender quarantines synthetic webshells written to disk — use
  in-memory `scan_data()` for YARA tests.
- Use `tmp_path` for all state; never touch the real `~/.pillar`.
- Add tests only for behaviour the change introduces or fixes.
- **Never use a real-looking credential format in a test**, even a fake one.
  GitHub push protection blocked a push because a test contained
  `sk_live_9f3c...` — a synthetic Stripe-shaped string. Use
  `test-token-not-a-real-credential-0000` instead.
- Integration tests must **skip, never fail**, when Docker is unavailable.

## Secrets

- Keys live in `.env` (gitignored) and `/etc/pillar/pillar.env` (chmod 600).
- `.env.example` holds **empty placeholders only**.
- Before committing, verify:
  ```powershell
  git add -A --dry-run | Select-String '\.env|secret|\.key|\.pem|\.db|sk_live'
  ```
  It must return nothing.

## Documentation

Every doc must be verifiable against the code. Before claiming a doc is done,
extract the facts mechanically:

- every `PILLAR_*` field from `pillar/config.py` appears in `docs/install.md`
  with the correct default
- every `@*.command()` from `pillar/cli.py` appears in `docs/admin-guide.md`
- every `@app.<verb>()` route from `pillar/api/app.py` appears in `docs/api.md`
- every repo-relative path mentioned in a doc exists

This check found 13 real bugs. Do not skip it.

## Phase status

| Phase | Scope | Status |
|---|---|---|
| 0 | Scaffold, config, secrets | ✅ done |
| 1 | Intel pipeline + hash scanner | ✅ done |
| 2 | YARA + heuristics + quarantine | ✅ done |
| 3 | Full remediation | ✅ done |
| 4A | WAF PHP sensor | ✅ done |
| 4B | WAF C Zend extension | ✅ done |
| 5 | REST API + cPanel/WHM plugins + hooks | ✅ done |
| 6 | Packaging, docs, integration tests | ✅ done |
| 7 | ML detection (dual model) | ✅ done |

See [docs/how-it-works.md](docs/how-it-works.md) for the system end to end and
[docs/ml-model.md](docs/ml-model.md) for the ML design.
