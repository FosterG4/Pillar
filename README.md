# Pillar

Antimalware and WAF platform for cPanel hosting servers. Detects and remediates
website malware using threat intelligence delivered from a **Pillar Hub**, plus
YARA rules, behaviour heuristics and two machine-learning models, with in-process
PHP request blocking.

Pillar is the **client**: it scans files, watches web roots, blocks attacks and
quarantines what it finds. It does not collect threat data — a separate hub
server owns that, and publishes signed snapshots this agent verifies and installs.
That split means a cPanel server holds **no feed API keys** and makes no upstream
call to abuse.ch or anywhere else. See [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md) for
the full picture and [docs/hub.md](docs/hub.md) for the client procedure.

> **Status: detect-only is usable; active mode is not production-ready yet.**
>
> All nine phases have code and tests, and the gate is green — but "phase done"
> means "the component exists and its tests pass", not "safe to run in active
> mode on customer sites". Read [Known limitations](#known-limitations) before
> enabling remediation.
>
> **Gate**: 1049 tests collected (941 unit + 108 Docker integration); 1032 passed,
> 17 skipped. ruff clean, mypy clean (44 files). Deploy suite 133/133, WHM 24/24,
> user-plugin 54/54, PHP sensor 37/37, phpt 11/11.
>
> **Three install paths are verified by installing and then asserting on the
> running system**, not by reading the files:
>
> | Path | Host | Result |
> |---|---|---|
> | `install.sh` | AlmaLinux 10.3 + cPanel 11.138 | 25/25 |
> | **RPM** (`pillar-0.1.0-1.el10.noarch.rpm`) | AlmaLinux 10.3 | 23/23 |
> | **DEB** (`pillar_0.1.0-1_all.deb`) | **Ubuntu 24.04** | 24/24 |
>
> Each covers: API token generated, env file `0640`, `pillar_common` importable,
> every unit enabled and active, `pillar.db` group-writable, socket
> `root:pillar 0660`, every API route including the unauthenticated 401, and a
> live scan that detects a synthetic webshell and persists the finding.
> CloudLinux is RHEL-based and expected to behave like AlmaLinux, but has **not
> been tested on a real CloudLinux host** — there are no public container images.

**New here? Read [docs/how-it-works.md](docs/how-it-works.md)** — it explains
what Pillar does, where its threat data comes from, and how every component fits
together.

## Known limitations

These are real, verified gaps — not a wishlist. Each was reproduced on a real
host or in a test.

| Area | Limitation | Impact |
|---|---|---|
| **Cleaner** | `detect_injections()` returns the span the *heuristic* matched (`eval($_POST`), not the whole statement. Excising it leaves `["cmd"]);` — invalid PHP | **A repairable injection is quarantined instead of cleaned.** `clean_file()` refuses to write invalid PHP and the policy falls back to quarantine, so a site is never left broken — but it also never gets its file repaired in place. Use `--mode detect-only` if you do not want files moved at all |
| **cPanel integration** | `cpanel/install-integration.sh` wires the WHM plugin, the user plugin, the hooks, the C extension and its rules file into EasyApache 4 automatically — but only for the EA4 PHP versions it finds installed | Adding a PHP version later requires re-running the integration script |
| **Privilege split** | Verified on AlmaLinux + cPanel; the helper needs `SO_PEERCRED`/`AF_UNIX` | Linux only. Not available on Windows or on kernels without unix sockets |
| **CloudLinux** | No real-host testing; only inferred from RHEL 8/9 compatibility. The RPM is the same one verified on AlmaLinux 10.3 | Treat as beta on CloudLinux |
| **Rocky Linux** | No real-host testing | Treat as beta, though it uses the verified RPM |
| **RPM/DEB** | `rpmbuild`/`dpkg-buildpackage` are exercised by the deploy suite as *spec/control files*, not as installed packages | Untested RPM/DEB installs on a clean host |
| **Active mode** | No labelled corpus benchmark, no false-positive budget enforced in CI beyond the benign corpus test | Precision on real hosting traffic is unknown |

> **Bottom line:** run Pillar in `detect-only` mode first, review findings, and
> only then consider active mode per-account (`per_user`). The WAF PHP sensor
> and C extension are safe to deploy — they fail open by design.

## Components

"Working" below means the component exists, has tests, and passed the gate. It
does not by itself mean production-hardened — see
[Known limitations](#known-limitations).

| Component | Path | Status |
|---|---|---|
| Intel sync (signed snapshots from a Pillar Hub) | `pillar/intel/hub.py` | ✅ working — proven against a real published hub |
| Intel scheduler (one source) | `pillar/intel/scheduler.py` | ✅ working |
| Scanner (hash + YARA + heuristics) | `pillar/scanner/` | ✅ working |
| Real-time watcher | `pillar/scanner/watcher.py` | ✅ working |
| Quarantine vault | `pillar/remediation/` | ✅ working |
| Injection cleaner | `pillar/remediation/cleaner.py` | ⚠️ **bug: leaves broken PHP** (see limitations) |
| WordPress remediation | `pillar/remediation/wordpress.py` | ✅ working |
| Cron / process remediation | `pillar/remediation/process.py` | ✅ working |
| Policy engine | `pillar/remediation/policy.py` | ✅ working |
| Privileged remediation helper | `pillar/remediation/privileged.py` | ✅ working (Linux only) |
| Findings DB | `pillar/findings_db.py` | ✅ working |
| CLI | `pillar/cli.py` | ✅ working |
| WAF rule engine | `pillar/waf/rules.py` | ✅ working |
| WAF PHP sensor (Phase 4A) | `waf/php-sensor/` | ✅ working (manual EA4 build) |
| WAF C extension (Phase 4B) | `waf/ext/` | ✅ working (manual EA4 build) |
| ML detection (Phase 7) | `pillar/waf/ml/` | ✅ working (unbenchmarked) |
| REST API | `pillar/api/` | ✅ working |
| Watch registry | `pillar/api/watch_registry.py` | ✅ working |
| WHM admin plugin | `cpanel/whm-plugin/` | ✅ working |
| cPanel user plugin | `cpanel/user-plugin/` | ✅ working |
| Standardized Hooks | `cpanel/hooks/` | ✅ working |
| Packaging (systemd, RPM, DEB) | `deploy/` | ⚠️ systemd verified; RPM/DEB untested as packages |
| Integration tests | `tests/integration/` | ✅ working |

## Supported operating systems

Pillar ships its **own CPython 3.12** (`deploy/install.sh` downloads a
relocatable build into `/opt/pillar/python`). The OS Python is not used, because
the target distros ship 3.9–3.12 and Debian/Ubuntu mark theirs
`EXTERNALLY-MANAGED`. This is why the same installer works everywhere.

| OS | Version | Python shipped by OS | Installer | Tested |
|---|---|---|---|---|
| AlmaLinux | 8, 9, 10 | 3.9 / 3.9 / 3.12 | ✅ bundled Python | ✅ containers; **10.3 + cPanel 11.138 real host** — `install.sh` 25/25, **RPM installed 23/23** |
| Rocky Linux | 8, 9 | 3.9 | ✅ bundled Python | ⚠️ not run (RHEL-compatible; expected identical to AlmaLinux) |
| CloudLinux | 8, 9 | 3.9 | ✅ bundled Python | ⚠️ **not tested on a real host** (no public images) |
| Debian | 12, 13 | 3.11 / 3.13 | ✅ bundled Python | ✅ container + real host (12) |
| Ubuntu | 22.04, 24.04 | 3.10 / 3.12 | ✅ bundled Python | ✅ containers; **24.04 real host — DEB built and installed 24/24** |

"Tested" above means the package was **built, installed and then exercised**,
not that the files were read: token generated, env file `0640`, every unit
present and `systemctl is-active`, `pillar.db` writable by the service user,
socket `root:pillar 0660`, every API route (including the 401), and a live scan
that detects a synthetic webshell and persists the finding.

CloudLinux remains the one supported OS with **no real-host evidence**. It is
RHEL 8/9-based like AlmaLinux and uses the same RPM, but that is inference, not
a test result — treat it as beta there.

Architectures: `x86_64` and `aarch64`.

### cPanel notes

- The agent installs without cPanel; the **WAF components need EasyApache 4**.
- `install.sh` prints the exact per-PHP-version build commands for
  `pillar_waf.so`; it does not build it for you.
- The privileged helper requires `AF_UNIX` + `SO_PEERCRED` (any Linux kernel).

## Install (dev)

```bash
cd Pillar
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
copy .env.example .env   # then fill in your keys
```

For a production cPanel server see [docs/install.md](docs/install.md).

## Configure

Pillar needs a Pillar Hub to get threat data. Copy `.env.example` to `.env` and
set:

- `PILLAR_HUB_URL` — the hub's published web root, e.g.
  `https://hub.example.net/pillar/`
- `PILLAR_HUB_PUBKEYS` — the hub's base64 ed25519 **public** key (printed by
  `pillar-hub keygen` on the hub). Comma-separate several to rotate keys.
- `PILLAR_API_TOKEN` — generate with `pillar token create`

There are no feed API keys to set. The hub owns those; a cPanel server holds
none. `pillar intel sync` exits non-zero and names the missing setting if either
hub variable is absent — it does not silently sync nothing.

The two secrets this process holds (`PILLAR_API_TOKEN`, and an optional
`PILLAR_HUB_TOKEN` for a private hub) are never logged: a redaction filter
replaces them in every log record, and `.env` is gitignored.

## Usage

```bash
# Threat intel (the hub is the only source; there are no per-feed commands)
pillar intel sync                              # pull and install the latest snapshot
pillar intel status                            # snapshot age, artifacts, rule sources

# Scanning
pillar scan /home/alice/public_html            # detect-only
pillar scan /home/alice/public_html --quarantine
pillar scan /home/alice/public_html --mode active --owner alice

# Real-time protection
pillar watch --path /home --debounce 2.0

# Quarantine
pillar quarantine list
pillar quarantine restore <record-id>

# Remediation
pillar remediate cron
pillar remediate processes
pillar remediate wordpress --apply

# API token
pillar token create
pillar token show
```

## Machine-learning detection

Pillar uses the same two-model design as open-appsec: an **offline-trained
supervised model** shipped with the product, plus an **unsupervised baseline**
built in real time from each site's own traffic. Both are pure Python and both
model files are inspectable JSON.

```bash
# Model and baseline status
pillar waf ml status

# Inspect one value through rules + both models
pillar waf inspect --value "1' UNION SELECT password FROM users--"

# Train your own supervised model
pillar waf ml train corpus.jsonl --epochs 50

# Build a per-site baseline from benign traffic
pillar waf ml baseline shop.example.com benign.jsonl
```

Live learning can fold allowed traffic into baselines automatically
(`PILLAR_ML_LEARN_ENABLED=true`). It never learns from a blocked request.

See [docs/ml-model.md](docs/ml-model.md) for the feature set, scoring formulas,
thresholds, rollout procedure and privacy stance.

## REST API

The agent exposes a FastAPI control plane on `127.0.0.1:8410` (loopback only).
Every endpoint except `/health` requires a bearer token, and the app **refuses
to start** without one.

```bash
pillar token create
uvicorn pillar.api.app:app --host 127.0.0.1 --port 8410
```

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness (no auth) |
| GET | `/status` | Findings, intel and ML status |
| POST | `/scan` | Scan a file or directory (persists findings) |
| GET | `/findings` | Recent findings |
| GET | `/quarantine` | Quarantined files |
| POST | `/quarantine/{id}/restore` | Restore a file |
| GET | `/intel` | Feed sync state and artifacts |
| GET | `/waf/events` | Recent WAF events |
| POST | `/waf/event` | Record one WAF event (sensor) |
| POST | `/waf/inspect` | Score a request (rules + both ML models) |
| POST | `/waf/observe` | Feed a benign request into a site baseline |
| GET | `/ml/status` | Model metadata and thresholds |
| GET | `/watch` | Accounts the watcher covers |
| POST | `/watch/register` | Register an account's roots (hook) |
| POST | `/watch/unregister` | Drop an account (hook) |
| POST | `/watch/suspend` | Stop watching a suspended account |
| POST | `/watch/unsuspend` | Resume watching |

OpenAPI docs at `/docs`. `POST /scan` rejects any path outside
`PILLAR_API_SCAN_ROOTS` (default `/home:/var/www:/tmp`), including symlinks that
escape the root.

## cPanel / WHM integration

| Plugin | Path | Audience |
|---|---|---|
| WHM admin | `cpanel/whm-plugin/` | Hosting admin: all findings, quarantine browser, feed health, ML status |
| cPanel user | `cpanel/user-plugin/` | Customer: their own findings, quarantine, WAF blocks |
| Standardized Hooks | `cpanel/hooks/` | Account create/terminate/suspend/rename |

The plugins are Perl CGI using `Cpanel::Template` with a built-in fallback
renderer. Install with `sh install.sh` as root, then set the API token in
`/etc/pillar/whm.conf` or `/etc/pillar/user.conf`.

The user plugin enforces account scoping **client-side** as well as relying on
the agent's filtering: `assert_own_path()` rejects traversal, NUL/newline
injection and symlinks that escape `/home/<user>/`.

The hooks register an account's web roots on creation and drop them on
termination. **A hook can never fail a cPanel operation**: four layers of
containment, a 3 s timeout, and an unconditional `exit 0`.

## Deployment

```bash
cd deploy
sh install.sh --dry-run     # show what would happen
sh install.sh               # install
```

Installs a `pillar` system user, a venv at `/opt/pillar/venv`, systemd units
(`pillar-intel.timer`, `pillar-api.service`, `pillar-watch.service`,
`pillar-remediate.service`), logrotate
and tmpfiles configs. Idempotent — re-running never clobbers
`/etc/pillar/pillar.env`.

RPM spec at `deploy/rpm/pillar.spec`, Debian packaging at `deploy/deb/`.

## Threat intel

There is one source: a **Pillar Hub**. The hub collects from upstream feeds,
curates the data, runs a QA gate against a benign corpus, signs the result with
an ed25519 key kept offline, and publishes it as an immutable snapshot. Every
Pillar server verifies the signature and hashes, then installs it.

A snapshot carries hashes (SHA-256/1/MD5), IOCs, public YARA rules, WAF rules and
a seed supervised ML model. Because the hub — not each server — does the
collecting:

- a cPanel server needs **no feed API keys** and makes **no upstream calls**;
- every server sees the same indicators, so two servers cannot disagree about a
  file;
- **withdrawals propagate.** A hash that turns out to be a false positive is
  removed by the next snapshot instead of being flagged on each server until its
  own cache expires.

Upstream collection, the benign-corpus QA gate, the YARA denylist and signing are
the hub's job and documented in its repo. See [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md)
for the ownership split and [docs/hub.md](docs/hub.md) for the client settings,
the failure messages and the upgrade procedure.

Two client-side behaviours worth knowing:

- After a successful sync the YARA rules directory contains **exactly** the
  snapshot's rules; it is replaced atomically, not appended to. A rule the hub
  withdraws actually stops running.
- The built-in PHP/webshell rules are **always** merged in. A hub's public rule
  pack is largely Windows-PE malware and must never displace the rules that
  matter most on a hosting server. A malformed rule file is skipped rather than
  disabling YARA entirely, and the built-ins are compiled separately so a
  duplicate rule name in a third-party pack cannot take them down.

### Tiered YARA rules

The hub publishes third-party YARA rules **per source**, each with a trust tier
in the snapshot's `INDEX.json`. The client installs them into
`<state_dir>/yara-rules/<source_id>/`, compiles each file under the namespace
`<source_id>/<filename>`, and verifies every file against the sha256 in the
index before compiling it.

| Tier | Meaning | Active-mode behaviour |
|---|---|---|
| `core` | The hub measured zero benign-corpus hits for the source. | Cleaned and quarantined automatically, as before. |
| `extended` | A real upstream project, but not proven clean. | **Reported only** by default; set `PILLAR_RULES_EXTENDED_ACTION=quarantine` to let it act. |
| `pillar_builtin` | Pillar's own webshell rules — the only rules trusted without an index entry. | `core`. |
| *(unknown)* | A rule whose source `INDEX.json` does not claim, including a **legacy flat pack with no `INDEX.json` at all**. | `extended`, i.e. reported only. |

Every finding carries `rule_source`, `rule_tier` and `rule_license`, visible in
`GET /findings`, `pillar intel status` and the WHM page. A confirmed
threat-intel hash always outranks rule provenance — exact evidence is never
downgraded by the tier of a rule that also matched. External-pack rules run only
on the file types they are written for (`PILLAR_RULES_FILE_TYPES`); the built-in
rules run on everything.

A hub outage, a rejected snapshot or an expired manifest never stops scanning:
the last good snapshot keeps working and health reports "stale". A client that
has never synced — an empty rules directory and no `INDEX.json` — simply runs the
three built-in rules.

A client upgraded from the old standalone feed mode still carries thousands of
flat rule files with no index. Those rules keep matching and keep producing
findings, but every one of them is `extended`, so nothing is auto-quarantined on
their word. `pillar intel status` reports `rule_pack.installed: false` and says
so explicitly; `pillar intel sync` against a snapshot that carries `INDEX.json`
restores per-source tiers.

## Testing

```bash
# Unit tests
.venv\Scripts\python.exe -m pytest

# Docker integration tests (98 assertions against a real stack)
.venv\Scripts\python.exe -m pytest tests/integration -v

# Lint and types
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m mypy pillar

# WAF PHP sensor (37 cases, PHP 8.1-8.4)
docker run --rm -v %CD%/waf/php-sensor:/src -w /src php:8.3-cli php test-sensor.php

# WAF C extension (11 phpt cases, PHP 8.1-8.4)
# see waf/ext/README.md for the build command

# Perl plugins
perl cpanel/whm-plugin/tests/test_pillar_pm.pl
perl cpanel/user-plugin/tests/test_pillar_user_pm.pl
perl cpanel/hooks/tests/test_pillar_hooks.pl

# Deploy scripts
sh deploy/tests/test_deploy.sh
```

## Legal / fair use

The upstream feeds that supply this data are governed by their own terms, and
**the hub is the only component that touches them** — a Pillar client fetches
nothing but its own hub's published snapshots. Compliance therefore concentrates
in one place, which is the point:

- abuse.ch data (MalwareBazaar, URLhaus, YARAify) is free under the
  [Fair Use Principles](https://abuse.ch/terms-of-use/#principles):
  not-for-profit use within query/export limits; commercial use of MalwareBazaar,
  URLhaus and ThreatFox may require a Spamhaus subscription.
- **abuse.ch data must not be used for AI training without written consent.**
- Fetch intervals belong to the hub (it is the one making the requests), not to
  individual servers.
- Redistributing this data to servers the operator does not run may count as
  redistribution under those terms. If third parties pull from your hub, read the
  hub's legal checklist before you publish to them.

Pillar's ML never trains on abuse.ch data: the seed model (built by the hub) uses
an embedded hand-written corpus, and per-site baselines learn only from that
site's own traffic. See
[docs/how-it-works.md § 3.5.1](docs/how-it-works.md#351-using-abusech-data-for-ai-training--the-consent-requirement)
for what is permitted and how to request consent.

## Safety

- Real malware samples are **never** committed to this repo. CI uses EICAR and
  synthetic samples only.
- Quarantined files are stored outside the repo with `chmod 000` and full
  metadata for rollback. Restore puts the original mode back.
- Pillar never uploads a customer file, URL, hash or request to any third party.
  The feeds are pull-only; there is no telemetry.

## Documentation

| Document | What it covers |
|---|---|
| [how-it-works.md](docs/how-it-works.md) | **Start here** — the whole system end to end |
| [install.md](docs/install.md) | Step-by-step install on a cPanel server |
| [admin-guide.md](docs/admin-guide.md) | Day-to-day operation and tuning |
| [api.md](docs/api.md) | Every REST endpoint |
| [ml-model.md](docs/ml-model.md) | The two ML models in depth |
| [security-model.md](docs/security-model.md) | Threat model and controls |
| [troubleshooting.md](docs/troubleshooting.md) | Symptom → cause → fix |
| [AGENTS.md](AGENTS.md) | Multi-agent development workflow |
| [waf/php-sensor/README.md](waf/php-sensor/README.md) | PHP sensor install and config |
| [waf/ext/README.md](waf/ext/README.md) | C extension build and API |
| [cpanel/whm-plugin/README.md](cpanel/whm-plugin/README.md) | WHM admin plugin |
| [cpanel/user-plugin/README.md](cpanel/user-plugin/README.md) | cPanel user plugin |
| [cpanel/hooks/README.md](cpanel/hooks/README.md) | Standardized Hooks |
| [deploy/README.md](deploy/README.md) | systemd, RPM, DEB, installer |
| [tests/integration/README.md](tests/integration/README.md) | Docker integration tests |

## License

Apache-2.0
