# AGENTS.md — working on Pillar

Guidance for AI agents and humans contributing to this repository.

## What Pillar is

A self-hosted antimalware + WAF platform for cPanel hosting servers.

**Pillar is the client, not the data source.** A separate server (the
**Pillar Hub**) collects threat data from upstream feeds, curates it, runs a QA
gate, signs it and publishes immutable snapshots. Pillar verifies and installs
those snapshots, then does the work that needs to be on the box: scanning, the
real-time watcher, the WAF, ML detection, quarantine and cleaning.

| | Pillar-Hub | Pillar (this repo) |
|---|---|---|
| Job | Collect, curate, gate, sign, publish | Scan, block, quarantine |
| Runs on | one server of its own | every cPanel server |
| Holds | feed API keys, the offline signing key | the hub's **public** key, the downloaded data |
| Never | scans customer files | fetches from upstream feeds |

**Read [`docs/ECOSYSTEM.md`](docs/ECOSYSTEM.md) before writing code that touches
intel.** It is the shared contract with the hub repo: what each side owns, the
frozen snapshot format, and the failure behaviour that must never change.

**There is no standalone feed mode.** It was removed deliberately: two code paths
wrote the same cache and could disagree, and a server holding feed credentials is
a server that can leak them. Do not reintroduce a mode switch, a "legacy" flag, a
per-server feed key, or a skip option for the hub check — see
[`docs/hub.md`](docs/hub.md) for what replaced it.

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

"Done" below means **the component exists and its tests pass** — not "safe to
run in active mode on a paying customer's site". The distinction matters; see
the Known gaps section.

| Phase | Scope | Status |
|---|---|---|
| 0 | Scaffold, config, secrets | ✅ done |
| 1 | Intel pipeline + hash scanner | ✅ done |
| 2 | YARA + heuristics + quarantine | ✅ done |
| 3 | Full remediation | ✅ done (cleaner refuses to write invalid PHP) |
| 4A | WAF PHP sensor | ✅ done |
| 4B | WAF C Zend extension | ✅ done |
| 5 | REST API + cPanel/WHM plugins + hooks | ✅ done |
| 6 | Packaging, docs, integration tests | ✅ RPM + DEB build, install and run verified |
| 7 | ML detection (dual model) | ✅ done (no precision benchmark) |
| 8 | Active-mode safety + privilege split (P0/P1 from review) | ✅ done |
| 9 | WHM/cPanel integration, cleaner safety gate, hub client (H4/H5/H6) | ✅ done — hub client proven against a real published snapshot |
| 10 | **Standalone feed mode removed** — the hub is the only intel source | ✅ done |
| 11 | **Tiered YARA rules from the hub** — per-source pack, rule origin in findings, only `pillar_builtin` is `core` (unknown provenance is `extended`/report-only) | ✅ done — client half; the hub half ships `INDEX.json` in `yara-rules.tar.zst` |

Phase 10 deleted the five upstream feed clients and their tests, the `fetch`
helper, and every setting that configured them. The scheduler now has exactly one
job. `cryptography` and `zstandard` became hard dependencies (they were an
optional `hub` extra, and `install.sh` installed without it — so that install
path synced nothing). Three defects found while doing it, all fixed and pinned:

- **The YARA rules directory accumulated forever.** `_extract_yara` wrote into
  the live directory and never deleted, so a rule the hub withdrew kept running
  on every client, and a server upgraded from the old feed mode still carried the
  broad YARAify rules the hub's QA gate and denylist exist to keep out. The
  install is now a staged extract plus an atomic directory swap, so the directory
  equals the snapshot exactly and a failed extraction leaves the previous rules
  intact (`tests/test_hub_yara_swap.py`).
- **`setup_logging` silently skipped secret redaction** in any process that had
  already configured logging, because `logging.basicConfig` is a no-op when root
  has handlers. It now attaches the filter to existing handlers
  (`tests/test_log_redaction.py`).
- **The migration must not delete intel.** A first attempt dropped every
  indicator whose source was not named in the manifest's `sources` block. But
  that block maps *feed* names to sync times, while indicators carry *source*
  names — a real published manifest named only `seeded` while its indicators were
  attributed to `malwarebazaar`/`urlhaus`/`yaraify`. That would have wiped every
  client's intel on its first sync. Withdrawals stay with
  `_withdraw_unmentioned`, which compares value sets per source and is precise
  (`tests/test_hub_migration.py`).

**Not production-ready for active mode.** Detect-only is safe. Before telling
anyone otherwise, the Known gaps list must be empty and the OS matrix in
`README.md` must not contain a "not tested" row.

**Gate: 1198 tests (1090 unit + 108 integration); 1073 passed, 17 skipped**
(unit suite, `--ignore=tests/integration`). The hub handoff fixture
`tests/fixtures/sample-yara-rules.tar.zst` is present, so the cross-repo tests in
`tests/test_rulepack_hub_fixture.py` run rather than skip.
ruff clean, mypy clean (38 files), deploy 140/140, WHM 24/24, user-plugin 54/54,
PHP sensor 37/37, phpt 11/11, 110 hook assertions.

**Install paths verified end to end on real hosts, not just unit-tested:**
`install.sh` on AlmaLinux 10.3 + cPanel 11.138 (25/25 checks), the **RPM** built
and installed on AlmaLinux 10.3 (26/26), and the **DEB** built and installed on
**Ubuntu 24.04** (24/24). Each run covers: token generated, env file `0640`,
`pillar_common` importable, every unit present and active, `pillar.db`
group-writable by the service user, socket `root:pillar 0660`, every API route,
a live scan that detects a synthetic webshell and persists the finding, and
`pillar_waf_rules_count() > 0`.

Phase 8 fixed the three defects that made active mode *actively destructive*:
quarantine ran before cleaning, so a repairable file was deleted from the web
root while the log reported a successful clean (P0-2); the CLI never wired the
cleaner so `CLEAN` silently skipped (P0-3); and a single heuristic hit was
enough to reach `MALICIOUS` (P0-4). Those are gone — see the review in
`PILLAR-REVIEW-AGENTS.md` and the `docs/admin-guide.md` verdict table.

That does **not** make active mode production-ready: repairable injections are
still quarantined rather than cleaned (Known gaps above), and several OS rows in
the README matrix are untested. Detect-only remains the supported mode until
both are resolved.

### The privilege model (do not undo this)

cPanel web roots are `/home/<user>/public_html`, owned by that account. A
random system user cannot read them and cannot write them. Pillar therefore
splits into two trust domains:

| Unit | User | /home | Purpose |
|---|---|---|---|
| `pillar-watch.service` | `pillar` | **read-only** | detect + report |
| `pillar-api.service` | `pillar` | **read-only** | REST control plane |
| `pillar-intel.service` | `pillar` | none | hub snapshot sync |
| `pillar-remediate.service` | **root** | **read-write** | the only writer |

`pillar-remediate.service` runs `pillar remediate-serve`: it has **no network**
(`RestrictAddressFamilies=AF_UNIX`), accepts exactly four operations (ping,
quarantine, clean, restore) over `/var/lib/pillar/remediate.sock`, and validates
every path against an allowlist before touching it. The socket is `root:pillar`
mode `0660`; the helper checks `SO_PEERCRED` and refuses any uid/gid but the
service account's.

Rules for future changes:
- Never give `pillar-watch` or `pillar-api` write access to `/home`. If a new
  feature needs to write there, add an operation to the helper instead.
- Never widen the helper's allowlist to `/` or add an "exec"/"run" operation.
- Keep `ReadWritePaths` entries for optional web roots prefixed with `-`.
  A non-optional path that does not exist aborts the unit with
  `226/NAMESPACE` before `ExecStart` — this really happened on AlmaLinux 10.3
  and left a crash-loop with no socket.

### Known gaps

**A second Pillar instance on `localhost:8410` silently fails the integration
suite.** The Docker suite talks to the agent at `127.0.0.1:8410`. On a Windows
host with WSL, a Pillar install *inside* WSL is reachable from the Windows side
through `wslrelay` on the same port. It serves `/health` 200, so nothing looks
broken, but it has a different `PILLAR_API_TOKEN`, so all 61 authenticated
integration tests fail with 401 while the container itself is perfectly healthy
and `docker exec … curl` returns 200.

Diagnose with `Get-NetTCPConnection -LocalPort 8410` (Windows) or
`ss -tlnp | grep 8410` (Linux) and check whether the owner is `wslrelay` or a
stray `uvicorn`. Stop the other instance before running the gate — this is the
same class of mistake as letting an agent own a shared resource (§7 above), just
with a port instead of a Docker daemon.

**Packaging was declared done before it was ever installed.** Phase 6's spec and
`debian/` directory were validated by reading them. Building and installing the
actual packages found **nine** defects, every one of which produced an install
that reported success while the agent could not work:

1. `/etc/pillar/pillar.env` installed `0600 root:pillar`, so the watcher and API
   could not read their own configuration and died with
   `PermissionError: /etc/pillar/pillar.env`. Must be `0640`. The same bug was
   in `install.sh`, the RPM spec, **and** the DEB postinst.
2. The RPM `%post` ran `pip install /opt/pillar/lib/pillar[api,yara]` — a path
   that does not exist (the tree installs to `/usr/lib/pillar`) **and** with
   extras appended to a bare path, which pip parses as a filename. The failure
   was redirected into `/dev/null`, so it was invisible.
3. Neither package shipped `pillar_common/`, which `pyproject.toml` packages —
   so `pip install` of the tree failed and hub mode could never work.
4. `debian/pillar.service` was a copy of the watch unit, so the DEB shipped the
   watcher under a name `postinst` never enabled: **the real-time watcher was
   never installed on Ubuntu**, and nothing noticed because the API came up.
5. The DEB postinst never enabled `pillar-api.service` and never generated
   `PILLAR_API_TOKEN`, so the API crash-looped by design.
6. `pillar-remediate.service` ran `Group=root`, so the root helper created
   `/var/lib/pillar/pillar.db` as root and the unprivileged watcher could not
   write it: `attempt to write a readonly database`, `/findings` and `/intel`
   answered 503 while `/health` stayed green. SQLite also ignores the process
   umask (creates 0644), so `UMask=0002` alone was not enough — `FindingsDB`
   now sets the mode explicitly.
7. `deploy/install.sh` wrote units to `/etc/systemd/system`, which **shadows**
   `/usr/lib/systemd/system`. After a package upgrade the distro unit was
   ignored and the stale copy kept running.
8. The env template had CRLF in the working tree, so a generated token came out
   44 characters instead of 43 and the API refused to start.
9. **Neither package shipped `waf/rules/builtin.json`.** The C extension reads a
   line-format file generated from that JSON, and only
   `cpanel/install-integration.sh` ever generated it — so an RPM or DEB install
   left the extension loaded with **0 rules**. Because the extension and the
   sensor share function names, the sensor's `function_exists` guard then
   skipped its own implementation and the WAF silently matched nothing. Found by
   re-running the integration sweep after the RPM install, where
   `php -r 'echo pillar_waf_rules_count();'` printed `0`. The conversion now
   lives in `pillar/waf/rules_pack.py` and runs at agent start-up, so every
   install path arms the WAF; the pack is shipped by both packages too.

The pattern worth remembering: **an installer can exit 0 and still be wrong.**
Verify by installing, then asserting on the running system — token length,
`stat` output, `systemctl is-active`, an authenticated API call, a scan that
persists a finding, and `pillar_waf_rules_count() > 0`.
`tests/test_packaging_regressions.py` and `tests/test_waf_rules_pack.py` pin the
packaging ones without needing a server.

**WAF: extension and sensor share function names by design.** The C extension
and the PHP sensor define the *same* functions (`pillar_waf_inspect`,
`pillar_waf_should_block`, ...) so the sensor can prefer the faster C path —
its `if (!function_exists(...))` guard skips the PHP version when the extension
is loaded. **That only works when the extension actually has rules.** With an
empty `pillar_waf.rules_path` it defines the functions, matches nothing, and the
sensor's own implementation is never installed: the WAF silently protects
nothing while every health check looks fine.

Three field bugs came out of this on the real cPanel host, all now fixed and
pinned by `tests/test_waf_deploy.py`:

1. the installer enabled the extension but never generated its rule file
   (`/var/lib/pillar/waf-rules/pillar.rules`);
2. the generated ini pinned `pillar_waf.mode = monitor`, overriding the
   operator's `PILLAR_WAF_MODE=block` — attacks were logged as `action: monitor`
   and served with HTTP 200;
3. the extension compiled patterns **without `PCRE2_CASELESS`**, so
   `UNION SELECT` slipped past a rule written for `union select`, while the same
   extension blocked XSS. Every rule in the pack is written for `/i` matching.

Rules for future changes:
- Never edit one side of the shared function names without the other.
- Never pin `pillar_waf.mode` in an ini; the environment variable is the
  operator-facing switch and both halves must read it.
- `cpanel/install-integration.sh` must keep generating the rules file before it
  builds the extension.

Verified on AlmaLinux 10.3 + cPanel 11.138: 10/10 attack classes blocked with
403 and logged `action: block`, 5/5 benign requests served with 200.

**WHM plugin CSRF: cPanel has no token API.** The plugin originally required a
session token "from cPanel" and called a `verify_token` method on
`Cpanel::Security::Authz`. On cPanel 11.138 that module exposes **only** the
`verify_*` authorization helpers — no issuer, no verifier — so every request,
including the first page load, was rejected and the plugin rendered
"Request rejected" forever. It itemised as *working* because the unit tests
never ran it against a real cPanel.

The CGI now mints and verifies its own per-session token
(`csrf_token_for_session`, 32 bytes from `/dev/urandom`, stored `0600` under
`<state_dir>/csrf/`, compared in constant time). A `GET` with no token is
allowed (that is how the first page load gets one); a state-changing `POST`
without a matching token is refused. WHM's own session authentication still
gates the CGI, so this is the second factor.

The chicken-and-egg variant is worth remembering: `build_base_vars` used to
render `$params->{token}` — the *request's* token — so the first load rendered
an empty hidden field and no later form could ever work. It now always renders
the session token.

**cPanel user plugin: same empty-render bug as WHM.** The end-user CGI had the
identical `_render()` defect -- `Cpanel::Template::process_template('pillar')`
returns without printing when no such template set is registered, and
`return if $ok` handed back undef. The page body came out empty (407 bytes of
"Use of uninitialized value" warnings) so the cPanel icon led nowhere.
Fixed the same way: capture the output, accept the cPanel renderer only when it
actually produced a page, else use the bundled MiniTT. _page() also guards
against an undef body now. Verified: 5731 bytes titled "Pillar Security --
Security overview".

**cPanel feature flag must be registered, not just noted.** The DynamicUI entry
declares `feature=pillar_security`, and cPanel hides the icon for an account
whose feature list lacks that flag. The installer used to print "add it in
Feature Manager" and move on, so on a fresh server the icon never appeared.
cpanel/user-plugin/install.sh now writes pillar_security=1 into
/var/cpanel/features/* itself.

**Cleaner span granularity (mitigated).** `detect_injections()` returns the span
the *heuristic matched* — for `eval($_POST["cmd"]);` that is `eval($_POST`, not
the statement. Excising it alone leaves `["cmd"]);`: invalid PHP, on a file that
previously parsed.

`clean_file()` now **refuses to write** a result that `php -l` rejects
(`PILLAR_PHP_BINARY`, skipped when no PHP binary exists), returning
`success=False` with the reason, so the policy layer falls back to quarantine
instead of breaking a site. Verified against a real `php -l`: all four
reproduction cases now leave the file intact and report failure.

Still open: a *repairable* injection is quarantined rather than cleaned, because
excision is span-based. The durable fix is to widen the span to a whole
statement before excising, which requires `detect_injections` to keep returning
match-precise offsets for its other callers. Until then active mode is safe but
blunt.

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

- Keys live in `.env` (gitignored) and `/etc/pillar/pillar.env`, which is
  **`0640 root:pillar`** — group-readable, because the watcher and API run as
  the `pillar` user and must read their own configuration. `0600` makes those
  units die with `PermissionError`.
- `.env.example` holds **empty placeholders only**.
- Before committing, verify:
  ```powershell
  git add -A --dry-run | Select-String '\.env|secret|\.key|\.pem|\.db|sk_live'
  ```
  It must return nothing.

## Documentation

### The standing rule: every change updates this file

**Any change to code, packaging, tests or docs updates `AGENTS.md` in the same
commit.** Not "later", not "in the follow-up PR". If you fix a bug, add a
feature, change a setting, add a command or discover a gap, the matching
section here changes too. Specifically:

| If you changed… | Update |
|---|---|
| test counts, file counts, gate numbers | the **Gate** line |
| a phase's scope or status | the **Phase status** table |
| systemd units, users, permissions | **The privilege model** |
| a `PILLAR_*` setting | `docs/install.md`, `deploy/config/pillar.env.example` |
| a CLI command | `docs/admin-guide.md` (command table) |
| an API route | `docs/api.md` |
| behaviour operators must know | `docs/admin-guide.md` |
| a limitation you could not fix | **Known gaps**, with a reproduction |

The numbers in the Gate line are the ones a fresh `pytest -o addopts=`
prints — never hand-waved, never copied from an older run.

### Verifying the docs

Every doc must be verifiable against the code. Before claiming a doc is done,
extract the facts mechanically:

- every `PILLAR_*` field from `pillar/config.py` appears in `docs/install.md`
  with the correct default
- every `@*.command()` from `pillar/cli.py` appears in `docs/admin-guide.md`
- every `@app.<verb>()` route from `pillar/api/app.py` appears in `docs/api.md`
- every repo-relative path mentioned in a doc exists

This check found 13 real bugs. Do not skip it.

See [docs/how-it-works.md](docs/how-it-works.md) for the system end to end and
[docs/ml-model.md](docs/ml-model.md) for the ML design.

Makesure it Support OS : Alamalinux,Debian,Ubuntu,Cloudlinux