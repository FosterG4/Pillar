# Installing Pillar on a cPanel server

This is the ordered, end-to-end install guide for a production cPanel server.
It covers the Python agent, the systemd units, the WAF PHP sensor, the C
extension, the WHM/cPanel plugins and the Standardized Hooks.

Everything here was derived from the code in this repository. Where a step
depends on something the code does **not** do yet, it says so explicitly rather
than pretending.

Related documents:

- [`deploy/README.md`](../deploy/README.md) — packaging, units, RPM/DEB
- [`waf/php-sensor/README.md`](../waf/php-sensor/README.md) — sensor reference
- [`waf/ext/README.md`](../waf/ext/README.md) — C extension reference
- [`cpanel/whm-plugin/README.md`](../cpanel/whm-plugin/README.md)
- [`cpanel/user-plugin/README.md`](../cpanel/user-plugin/README.md)
- [`cpanel/hooks/README.md`](../cpanel/hooks/README.md)
- [`docs/ml-model.md`](ml-model.md) — ML design
- [`docs/hub.md`](hub.md) — the hub client: settings, staleness, failure paths
- [`docs/admin-guide.md`](admin-guide.md) — day-to-day operation
- [`docs/api.md`](api.md) — REST API reference
- [`docs/security-model.md`](security-model.md) — threat model
- [`docs/troubleshooting.md`](troubleshooting.md) — symptom → fix

Pillar is the **client**, not the data source. Threat intel reaches this server
from exactly one place: a **Pillar Hub**, a separate server that collects from the
upstream feeds, runs a QA gate on the result, signs it and publishes immutable
snapshots. This server verifies the signature and installs the snapshot. It holds
no feed credentials and makes no outbound request except to its hub.

---

## 1. Requirements

| Item | Requirement | Why |
|---|---|---|
| OS | AlmaLinux / RHEL / Rocky / Fedora 8, 9 or 10 (also Ubuntu/Debian, and CloudLinux) | `deploy/install.sh` detects the distro from `/etc/os-release` and uses `dnf`, `yum` or `apt-get` |
| Python | **3.11 or newer** | `pyproject.toml` declares `requires-python = ">=3.11"`; the installer probes `python3.13`, `3.12`, `3.11`, `python3` in that order |
| cPanel/WHM | Any current release with the Jupiter theme | The plugins are Perl CGI + `dynamicui`; the hooks use `/usr/local/cpanel/scripts/<event>` |
| EasyApache 4 | One PHP build per version you serve (8.1–8.4) | The C extension must be compiled against each `ea-php<XY>` |
| systemd | Required for the units | `pillar.target`, `pillar-intel.timer`, `pillar-api.service`, `pillar-watch.service` |
| Disk | ~200 MB for the venv + package; **≥ 2 GB** for `/var/lib/pillar` | Hub snapshots (a staging copy plus the retained snapshots), the YARA rule pack, the WAF rule pack, the ML model, SQLite cache, quarantine vault |
| RAM | 512 MB free is enough; units cap at `MemoryMax=1G` | `pillar-api.service` and `pillar-watch.service` each set `MemoryMax=1G`, `CPUQuota=50%` |
| Network egress | HTTPS to **your Pillar Hub** only | The only outbound traffic the agent makes. Upstream feeds are the hub's problem |
| A Pillar Hub | A published snapshot and its base64 ed25519 **public** key | `PILLAR_HUB_URL` and `PILLAR_HUB_PUBKEYS` are required; the installer refuses to finish without them |
| Root | All install steps run as root | `install.sh` refuses to run otherwise |

The agent itself is pure Python. `yara-python` is an **optional** extra: without
it the scanner still runs hash lookups and heuristics, and logs
`yara-python not installed; YARA scanning disabled`. `cryptography` and
`zstandard` are **not** optional — verifying and unpacking a hub snapshot needs
both, so they are hard dependencies of the package.

---

## 2. Get the code and create the venv

The installer does this for you, but doing it by hand is useful for a staging
box or a non-standard prefix.

```bash
# as root
git clone https://github.com/FosterG4/Pillar.git /usr/local/src/Pillar
cd /usr/local/src/Pillar

# the installer creates the venv and installs the package with the
# `api` and `yara` extras
sh deploy/install.sh --dry-run     # review every action first
sh deploy/install.sh
```

By hand, the equivalent is:

```bash
python3.11 -m venv /opt/pillar/venv
/opt/pillar/venv/bin/pip install --upgrade pip
/opt/pillar/venv/bin/pip install "/usr/local/src/Pillar[api,yara]"
```

The package is `pillar-security` (import name `pillar`, version `0.1.0`). The
console entry point is `pillar = pillar.cli:app`, so the CLI lives at
`/opt/pillar/venv/bin/pillar`.

Extras declared in `pyproject.toml`:

| Extra | Pulls in | Needed for |
|---|---|---|
| `api` | `fastapi>=0.111`, `uvicorn>=0.30` | `pillar-api.service` |
| `yara` | `yara-python>=4.5` | YARA rule scanning |
| `dev` | `pytest>=8`, `ruff>=0.4`, `mypy>=1.10` | development only |

Base dependencies: `httpx>=0.27`, `typer>=0.12`, `pydantic>=2.7`,
`pydantic-settings>=2.3`, `watchdog>=4.0`, `cryptography>=42`, `zstandard>=0.22`.

`cryptography` and `zstandard` were an optional `hub` extra until the standalone
feed mode was removed. That extra is gone and both are required: an install
without them cannot verify a snapshot, so it would sync nothing while still
looking healthy.

`deploy/install.sh` accepts:

| Option | Effect |
|---|---|
| `--dry-run` | Print every action, change nothing |
| `--prefix DIR` | Install prefix for the venv (default `/opt/pillar`) |
| `-h`, `--help` | Usage |
| `PILLAR_SRC` (env) | Path to the source tree or a built wheel |
| `NO_COLOR` (env) | Disable coloured output |

---

## 3. Configure `/etc/pillar/pillar.env`

`deploy/install.sh` seeds this file from `deploy/config/pillar.env.example` with
mode `0640 root:pillar` — **only if it does not already exist**. Re-running the
installer never clobbers it.

`0640`, not `0600`: the watcher and API run as the `pillar` user and must be able
to read their own configuration. A `0600` file makes those units die with
`PermissionError: /etc/pillar/pillar.env`. The group-read bit is the minimum that
lets the services start; the secrets are still unreadable to anyone else.

Every unit reads it via `EnvironmentFile=-/etc/pillar/pillar.env`. Every
variable maps to a field on `pillar.config.Settings`; the `PILLAR_` prefix is
added by pydantic-settings.

### 3.1 The two hub settings

Pillar has **no standalone feed mode**. A server gets threat intel from exactly
one place: a **Pillar Hub**. The hub collects from the upstream feeds, runs a QA
gate, signs the result and publishes immutable snapshots; this server verifies
the signature and installs the snapshot. So there is no feed key on this box —
only the hub's address and the public key it signs with.

| Setting | Where to get it | Used by |
|---|---|---|
| `PILLAR_HUB_URL` | Whoever runs your hub tells you the published web root, e.g. `https://hub.example.net/pillar/` | The channel pointer, the manifest and every snapshot part |
| `PILLAR_HUB_PUBKEYS` | The hub operator: `pillar-hub keygen` prints the base64 ed25519 **public** key at key-creation time, and `pillar-hub status` shows the key currently in use | Verifying the manifest signature before any field in it is read |

**Both are required.** Without a URL the client has nowhere to fetch from;
without a pinned key it would have nothing to verify against, so it refuses to
fetch at all rather than trusting whatever the network returns. A malformed key
is an error, not a warning that continues.

`PILLAR_HUB_PUBKEYS` accepts a comma-separated list. That list is the key-rotation
path: a snapshot signed by **any** pinned key is accepted, so the hub can sign
with a new key while every server still trusts the old one, and the old key is
removed once every server has synced.

Beware the two easy mistakes: pasting the **private** key (the client has no use
for it and it must never be on a cPanel server), or pointing `PILLAR_HUB_URL` at
the hub's repository root instead of the directory that contains `channels/` and
`snapshots/`.

A server with no hub configured is not broken: `pillar scan`, `pillar watch`, the
API and the cPanel hooks all keep working, and heuristics plus YARA still flag
webshells with no intel at all. What fails is the sync, loudly — see
[§6](#6-first-intel-sync-and-how-to-verify-it).

### 3.2 Every setting

Defaults below are the literal defaults in `pillar/config.py`. Where a default
is `None`, the resolved path is shown.

#### Pillar Hub (the only threat-intel source)

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_HUB_URL` | str | *(empty)* | Base URL of the hub's published web root, e.g. `https://hub.example.net/pillar/`. **Required to sync.** |
| `PILLAR_HUB_PUBKEYS` | secret | *(empty)* | Comma-separated base64 ed25519 **public** keys. **Required to sync.** A snapshot signed by any pinned key is accepted, which is the key-rotation path. |
| `PILLAR_HUB_CHANNEL` | `stable` \| `canary` | `stable` | Which channel pointer to follow. |
| `PILLAR_HUB_TOKEN` | secret | *(empty)* | Optional bearer token for a private hub. Never logged. |
| `PILLAR_HUB_INTERVAL_MINUTES` | int | `15` | `>= 5`. Minimum minutes between syncs. An unchanged channel costs one `304` and no download. |
| `PILLAR_HUB_MAX_STALE_HOURS` | int | `72` | `>= 1`. Past this age the installed snapshot counts as stale. Staleness is a warning, never a failure: it **never** blocks scanning. |

> `pillar-intel.timer` fires every 15 minutes. `PILLAR_HUB_INTERVAL_MINUTES` is a
> floor inside the client: a longer value skips syncs, a shorter one cannot make
> the timer fire sooner. See
> [troubleshooting.md](troubleshooting.md#27-the-sync-interval-seems-to-be-ignored).

#### Paths

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_STATE_DIR` | path | `~/.pillar` | Root of all runtime state. On a server set this to `/var/lib/pillar`. |
| `PILLAR_QUARANTINE_DIR` | path | *(unset → `<state_dir>/quarantine`)* | Quarantine vault. |
| `PILLAR_BACKUP_DIR` | path | *(unset → `<state_dir>/backups`)* | Pre-clean copies the injection cleaner writes before editing a file. |
| `PILLAR_DB_PATH` | path | *(unset → `<state_dir>/pillar.db`)* | SQLite file holding indicators, findings, quarantine records and WAF events. |
| `PILLAR_YARA_RULES_DIR` | path | *(unset → `<state_dir>/yara-rules`)* | Where the hub sync installs `.yar` files and where the scanner compiles from. After a sync it contains **exactly** the snapshot's rules. |

#### Tiered YARA rules

A hub snapshot publishes each rule source with a trust **tier** in its
`INDEX.json`: `core` (the hub proved it produces no benign-corpus hits) or
`extended` (a real upstream source, but not proven clean). The tier decides
whether a match may be acted on automatically.

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_RULES_EXTENDED_ACTION` | `report` \| `quarantine` | `report` | What a match from an `extended`-tier rule may do in `active` mode. `report` records a finding for review; `quarantine` lets it behave like a `core` rule. A confirmed threat-intel hash is unaffected by this setting — exact evidence always outranks rule provenance. |
| `PILLAR_RULES_FILE_TYPES` | list | `.php,.php3,.php4,.php5,.php7,.php8,.phtml,.pht,.phar,.inc,.js,.html,.htm,.xhtml,.shtml,.htaccess,.user.ini,.sh,.bash,.pl,.py,.cgi,elf` | File types the **external** rule pack runs on. Pillar's built-in webshell rules always run on every file. Empty means "scan every type with every rule", which is costlier. `elf` matches binaries by magic bytes, not by suffix, so a dropped binary under a misleading name is still inspected. |
| `PILLAR_RULES_MAX_FAILED_FRACTION` | float | `0.25` | `pillar intel status` warns when more than this fraction of installed rule files fail sha256 verification or compilation. |

Installed sources, their tiers and their licence are visible in
`pillar intel status` (`rule_pack`), `GET /intel` (`rule_pack`) and on each
finding (`rule_source`, `rule_tier`, `rule_license`).

#### Machine learning

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_ML_ENABLED` | bool | `true` | Master switch for ML scoring in the detector. |
| `PILLAR_ML_MODEL_PATH` | path | *(unset → `<state_dir>/ml/supervised.json`)* | Supervised model file. Missing/corrupt → the built-in seed model is used. |
| `PILLAR_ML_BASELINE_DIR` | path | *(unset → `<state_dir>/ml/baselines`)* | One JSON file per site. |
| `PILLAR_ML_SUPERVISED_BLOCK` | float | `0.90` | Supervised score at or above which to block. |
| `PILLAR_ML_SUPERVISED_LOG` | float | `0.60` | Supervised score at or above which to log. |
| `PILLAR_ML_BASELINE_BLOCK` | float | `0.95` | Baseline anomaly score at or above which to block. |
| `PILLAR_ML_BASELINE_LOG` | float | `0.75` | Baseline anomaly score at or above which to log. |
| `PILLAR_ML_REQUIRE_AGREEMENT` | bool | `false` | Require **both** models to exceed their block threshold before an ML-only block. |
| `PILLAR_ML_LEARN_ENABLED` | bool | `false` | Learn per-site baselines from live traffic. Only **allowed** requests are sampled. |
| `PILLAR_ML_LEARN_SAMPLE_RATE` | float | `0.1` | Fraction of allowed requests to learn from (`0.0`–`1.0`). |
| `PILLAR_ML_LEARN_FLUSH_SECONDS` | int | `60` | How often accumulated observations are written (`5`–`3600`). |
| `PILLAR_ML_BASELINE_EXACT_CACHE` | bool | `true` | Remember up to 200 exact values per parameter so repeats score 0. Set `false` to keep raw request values off disk; existing values are dropped on load and repeats score statistically. |

See [`docs/ml-model.md`](ml-model.md) for the feature set, scoring formulas and
rollout procedure.

#### Scanner

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_MAX_FILE_SIZE_MB` | int | `20` | Files larger than this are skipped with a reason, not scanned. |
| `PILLAR_HEURISTICS_ENABLED` | bool | `true` | Run the content heuristics (PHP/JS/.htaccess/cron patterns). |

#### Policy

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_MODE` | `detect-only` \| `active` | `detect-only` | `detect-only` logs only. `active` quarantines malicious files. |

#### REST API

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_API_TOKEN` | secret | *(empty)* | Bearer token. **The API refuses to start when this is empty.** |
| `PILLAR_API_HOST` | str | `127.0.0.1` | Bind address. |
| `PILLAR_API_PORT` | int | `8410` | Bind port. |

> **Honest note.** `pillar-api.service` hardcodes
> `--host 127.0.0.1 --port 8410` in its `ExecStart`. `PILLAR_API_HOST` and
> `PILLAR_API_PORT` are read by `Settings` but the unit does not use them. To
> change the bind address, edit the unit (and do not bind `0.0.0.0`).

#### Real-time watcher

| Variable | Type | Default | Meaning |
|---|---|---|---|
| `PILLAR_WATCH_PATHS` | str | *(empty → `/home`)* | `:`-separated roots for `pillar watch`. Combined with the watch registry; `--path` overrides this list. |
| `PILLAR_WATCH_DEBOUNCE_SECONDS` | float | `2.0` | Per-file coalescing window (`0.1`–`60.0`). `--debounce` overrides it. |

The watch registry at `<state_dir>/watch/accounts.json` is maintained by the
cPanel hooks (`/watch/register`, `/watch/suspend`, …). `pillar watch` includes
every non-suspended account's roots on each start, so suspending an account
removes its files from coverage on the next watcher restart or service reload.

#### Read outside `Settings`

Two variables are read directly from the process environment, not through
`Settings`:

| Variable | Read by | Default | Meaning |
|---|---|---|---|
| `PILLAR_ENV_FILE` | `pillar.config.load_settings()` | *(unset → `.env` in the CWD)* | Alternate env-file path. The systemd units do not set it; they use `EnvironmentFile=`. |
| `PILLAR_API_SCAN_ROOTS` | `pillar.api.deps.scan_roots()` | `/home:/var/www:/tmp` on POSIX | `:`-separated allowlist for `POST /scan`. See [api.md](api.md#the-scan-allowlist). |

Because the units use `EnvironmentFile=-/etc/pillar/pillar.env`, adding
`PILLAR_API_SCAN_ROOTS=/home` to that file does reach the API process.

### 3.3 A complete server env file

```ini
# /etc/pillar/pillar.env — mode 0640 root:pillar

# Threat intel: one Pillar Hub. This server holds no feed credentials.
# The installer refuses to finish without the first two.
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=<the hub's base64 ed25519 public key>
PILLAR_HUB_CHANNEL=stable
# PILLAR_HUB_TOKEN=<only if your hub requires authentication>
PILLAR_HUB_INTERVAL_MINUTES=15
PILLAR_HUB_MAX_STALE_HOURS=72

PILLAR_STATE_DIR=/var/lib/pillar
PILLAR_QUARANTINE_DIR=/var/lib/pillar/quarantine
PILLAR_BACKUP_DIR=/var/lib/pillar/backups
PILLAR_DB_PATH=/var/lib/pillar/pillar.db

# Watcher: roots and coalescing window (also: the watch registry)
PILLAR_WATCH_PATHS=/home
PILLAR_WATCH_DEBOUNCE_SECONDS=2.0

PILLAR_ML_ENABLED=true
PILLAR_ML_SUPERVISED_BLOCK=0.90
PILLAR_ML_SUPERVISED_LOG=0.60
PILLAR_ML_BASELINE_BLOCK=0.95
PILLAR_ML_BASELINE_LOG=0.75
PILLAR_ML_REQUIRE_AGREEMENT=false
PILLAR_ML_LEARN_ENABLED=false
PILLAR_ML_LEARN_SAMPLE_RATE=0.1
PILLAR_ML_LEARN_FLUSH_SECONDS=60
PILLAR_ML_BASELINE_EXACT_CACHE=true

PILLAR_MAX_FILE_SIZE_MB=20
PILLAR_HEURISTICS_ENABLED=true

PILLAR_MODE=detect-only

PILLAR_API_TOKEN=<generated in step 4>
PILLAR_API_HOST=127.0.0.1
PILLAR_API_PORT=8410

PILLAR_API_SCAN_ROOTS=/home:/var/www:/tmp
```

There are deliberately no feed keys in this file: this server holds no upstream
credentials, so there is nothing on a cPanel box worth stealing to read the
feeds. A server upgraded from the old standalone feed mode may still carry lines
naming upstream feed credentials and their intervals. They are ignored, and the
first successful sync removes the state they produced — but delete the lines
anyway, because one of them is a secret that no longer needs to exist here.
[hub.md](hub.md#upgrading-a-server-that-ran-the-old-standalone-feed-mode) lists
them by name.

Then lock it down:

```bash
chown root:pillar /etc/pillar/pillar.env
chmod 0640 /etc/pillar/pillar.env
```

---

## 4. Generate the API token

The API is a security control plane: it can scan files, restore quarantined
malware and change WAF policy. It therefore **refuses to start** without a
token (`RuntimeError: PILLAR_API_TOKEN is not set; refusing to start the API`).

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
```

Put the value in `/etc/pillar/pillar.env` as `PILLAR_API_TOKEN=...`, and use the
**same** value in every consumer:

| Consumer | File | Key |
|---|---|---|
| WHM plugin | `/etc/pillar/whm.conf` | `api_token=` |
| cPanel user plugin | `/etc/pillar/user.conf` | `api_token=` |
| Standardized Hooks | `/etc/pillar/hooks.conf` | `api_token=` |
| PHP sensor | FPM pool / `php.ini` env | `PILLAR_API_TOKEN` |

There is **no** `pillar token create` command. Some installers and config
templates mention one; it does not exist in `pillar/cli.py`. Use the
`secrets.token_urlsafe(32)` one-liner above.

---

## 5. Install the systemd units

`deploy/install.sh` installs and enables everything:

```bash
sh deploy/install.sh
```

What it does, in order:

1. Detects the distro and package manager.
2. Detects cPanel (`/usr/local/cpanel/cpanel`) and prints the EasyApache 4 build
   instructions for the WAF extension.
3. Creates the `pillar` system user (`--system`, home `/var/lib/pillar`, shell
   `/sbin/nologin`).
4. Creates the directory tree and permissions:

   | Path | Mode | Owner |
   |---|---|---|
   | `/opt/pillar` | default | root |
   | `/etc/pillar` | `0750` | `root:pillar` |
   | `/var/lib/pillar` | `0750` | `pillar:pillar` |
   | `/var/lib/pillar/quarantine` | `0700` | `pillar:pillar` |
   | `/var/lib/pillar/feeds` | `0750` | `pillar:pillar` |
   | `/var/lib/pillar/yara-rules` | `0750` | `pillar:pillar` |
   | `/var/lib/pillar/ml` | `0750` | `pillar:pillar` |
   | `/var/lib/pillar/ml/baselines` | `0750` | `pillar:pillar` |
   | `/var/log/pillar` | `0750` | `pillar:pillar` |

   `/var/lib/pillar/feeds` is a leftover from the removed standalone feed mode.
   The installer still creates it, and the first successful hub sync removes it
   once it holds anything. Nothing reads it.

5. Creates `/opt/pillar/venv` and installs the package with `[api,yara]`.
6. Seeds `/etc/pillar/pillar.env` (only if absent) and re-asserts `0640`.
7. Generates `PILLAR_API_TOKEN` when the env file does not have one, and
   normalises CRLF line endings (a stray `\r` makes a 43-character token read
   back as 44 and the API refuses to start).
8. **Refuses to finish unless `PILLAR_HUB_URL` and `PILLAR_HUB_PUBKEYS` are
   both set in the env file.** There is no standalone feed mode to fall back to,
   and a skip flag would just be standalone mode with extra steps. Add both and
   re-run the installer.
9. Installs the five units to `/etc/systemd/system/`.
10. Probes `import pillar.api.app`; if it fails it writes
    `/etc/systemd/system/pillar.target.d/10-no-api.conf` to keep the API out of
    the target. On a complete install the import succeeds and the drop-in is
    removed.
11. Installs `/etc/logrotate.d/pillar` and `/usr/lib/tmpfiles.d/pillar.conf`,
    then runs `systemd-tmpfiles --create`.
12. `systemctl daemon-reload`, `enable --now pillar-intel.timer`,
    `enable --now pillar-remediate.service` (before the others — it creates the
    socket they delegate to), `enable --now pillar-watch.service`, and
    `enable --now pillar-api.service` **only when `PILLAR_API_TOKEN` is set**
    (the API fails closed without a token; the installer warns and leaves it
    disabled rather than exiting non-zero), then `enable pillar.target`.

    A unit that fails to start is reported and the install continues: the venv,
    config and units are already in place, so a broken service must not make
    `install.sh` exit 1 after a successful installation.

### The units

| Unit | `ExecStart` | Notes |
|---|---|---|
| `pillar.target` | — | `Wants=pillar-intel.timer pillar-api.service pillar-watch.service pillar-remediate.service` |
| `pillar-intel.service` | `/opt/pillar/venv/bin/pillar intel sync` | `Type=oneshot`, `TimeoutStartSec=1800` |
| `pillar-intel.timer` | — | `OnBootSec=5min`, `OnUnitActiveSec=15min`, `RandomizedDelaySec=60`, `Persistent=true` |
| `pillar-api.service` | `/opt/pillar/venv/bin/uvicorn pillar.api.app:app --host 127.0.0.1 --port 8410` | Loopback only. `Restart=on-failure`, `RestartSec=5`. Refuses to serve without a token |
| `pillar-watch.service` | `/opt/pillar/venv/bin/pillar watch` | Roots from `PILLAR_WATCH_PATHS` + the watch registry. `Restart=on-failure`, `RestartSec=10`, `ReadOnlyPaths=/home` |
| `pillar-remediate.service` | `/opt/pillar/venv/bin/pillar remediate-serve` | **Runs as root** — the only process that writes under `/home`. `RestrictAddressFamilies=AF_UNIX` (no network), `ProtectHome=no`, `ReadWritePaths=/home …`. Reads its allowlist from `/var/lib/pillar/remediate.sock` clients |

The first three run as `pillar:pillar` with the hardening set
documented in [`deploy/README.md`](../deploy/README.md#hardening) and analysed
in [security-model.md](security-model.md#38-systemd-hardening). They are
**read-only** on `/home`.

`pillar-remediate.service` is the exception and exists because they cannot
write there: cPanel web roots belong to each account, so a random system user
can read at best and never write. Rather than run the network-facing API as
root, the write capability is isolated in one socket-only helper that accepts
four structured operations (`ping`, `quarantine`, `clean`, `restore`) and
path-checks every request against `/home`, `/var/www` and `/srv/www`.

### Verify

```bash
systemctl status pillar.target
systemctl list-timers pillar-intel.timer
systemctl status pillar-api.service
systemctl status pillar-watch.service
```

Expected: `pillar.target` is `active (active)`, the timer shows a next run
within 15 minutes, and both services are `active (running)`.

---

## 6. First intel sync and how to verify it

### Run the sync

```bash
systemctl start pillar-intel.service
journalctl -u pillar-intel.service -n 50 --no-pager
```

Or by hand, which prints the result dictionary directly:

```bash
/opt/pillar/venv/bin/pillar intel sync
```

The client asks for `channels/<channel>.json`, verifies the manifest signature
against `PILLAR_HUB_PUBKEYS` **before reading any field in it**, checks the
snapshot is newer than what is installed and not expired, downloads each part
while checking its size and SHA-256, then swaps it into place. The previous
snapshot is kept for rollback.

Success looks like a log line naming the version and indicator count, and a
result dictionary with `"hub": <number of indicators written>`:

```json
{ "hub": 1200 }
```

A `-1` means the hub was unreachable or the snapshot was rejected. That is not a
fatal state: the command still exits 0 and the last good snapshot keeps serving
the scanner. The log line says which it was and never contains the token or a
key. The command also prints a `cache:` line with the per-source indicator
counts.

> **`pillar intel sync` exits non-zero when the hub is not configured**, and names
> the missing setting. That is deliberate — a failed `pillar-intel.service` is
> visible, whereas a sync that silently does nothing is not. `pillar scan`,
> `pillar watch`, the API and the cPanel hooks do **not** validate the hub, so
> they keep running on a server whose hub settings are missing or wrong.

### What the failure messages mean

| Message | Meaning and fix |
|---|---|
| `PILLAR_HUB_URL is required` | No hub URL is configured, and there is no standalone feed mode to fall back to. Set `PILLAR_HUB_URL` to the hub's published web root and re-run. |
| `PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data` | A URL with no pinned key. Nothing could verify a snapshot, so the client refuses to fetch at all. Paste the hub's base64 ed25519 **public** key. |
| `PILLAR_HUB_PUBKEYS is malformed` | The value is not a base64 ed25519 public key — a truncated paste, a private key, or extra whitespace/quotes. A malformed key is an error, not a warning that continues. |
| `channel pointer returned HTTP 404` | `PILLAR_HUB_URL` points somewhere that is not the published web root. The client asks for `<url>/channels/<channel>.json`. |
| `manifest signature rejected: … does not match any pinned public key` | The snapshot was signed with a different key than this server pins. Usually the hub rotated its key. Add the new key to `PILLAR_HUB_PUBKEYS`, comma-separated with the old one, and remove the old one once every server has synced. |

Each of these is expanded in
[troubleshooting.md §2](troubleshooting.md#2-pillar-intel-sync-fails).

### Verify with `pillar intel status`

```bash
/opt/pillar/venv/bin/pillar intel status
```

Expected shape (values will differ):

```json
{
  "hub_configured": true,
  "hub_url": "https://hub.example.net/pillar/",
  "hub_channel": "stable",
  "counts": {"<source>": 1200},
  "sync_state": {
    "hub": [1717000100, 2040]
  },
  "feed_files": {
    "hub_waf_rules": {"feed": "hub_waf_rules", "path": "…/waf-rules/builtin.json", "…": "…"},
    "hub_waf_rules_c": {"feed": "hub_waf_rules_c", "path": "…/waf-rules/pillar.rules", "…": "…"},
    "hub_ml_model": {"feed": "hub_ml_model", "path": "…/ml/supervised.json", "…": "…"},
    "hub_yara_rules": {"feed": "hub_yara_rules", "path": "…/yara-rules.tar.zst", "…": "…"}
  },
  "yara_rules_dir": "/var/lib/pillar/yara-rules"
}
```

What to check:

- `hub_configured` is `true`. `false` means the URL or the key is missing and
  nothing will ever sync — the sync itself would exit non-zero.
- `hub_url` and `hub_channel` are the values you intended.
- `counts` is not empty: it holds indicator counts keyed by **source**, and each
  indicator keeps the name of the feed it actually came from rather than being
  relabelled `hub`, so the WHM Threat intel page stays truthful.
- `sync_state` has a `hub` entry whose timestamp is recent.
- `feed_files` lists the four artifacts a snapshot installs. Each value is the
  last recorded download: path, SHA-256, size, item count and `fetched_at`. An
  absent key means the snapshot did not carry that part.

Confirm the YARA rules landed on disk:

```bash
ls -1 /var/lib/pillar/yara-rules/*.yar | wc -l
```

Expected: the snapshot's rule count. **After a successful sync that directory
contains exactly the snapshot's rules** — it is replaced atomically, not appended
to, so a rule the hub withdrew stops running. If the count is `0`, read
[troubleshooting.md](troubleshooting.md#34-yara-rules-never-appear).

### Verify through the API

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/intel | jq
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/status | jq '.intel, .components'
```

`/intel` returns `counts`, `sync_state` and `feed_files`. `/status` also reports
`components.intel` (`true` when the cache is available) and the ML state. A `503`
on `/intel` means the intel cache is unavailable — that is a database problem,
not a hub problem.

> **A server with no intel at all still works.** Heuristics and YARA still flag
> webshells, and scanning never depends on the hub being reachable. Stale intel
> is a warning (`PILLAR_HUB_MAX_STALE_HOURS`), never a failure.

### `--only`

`--only` filters the *result dictionary* after the sync pass has run, so it does
not save the work. There is one source, so there is only one job name:

```bash
/opt/pillar/venv/bin/pillar intel sync --only hub
```

---

## 7. First scan

Start in `detect-only` (the default) so nothing is moved:

```bash
/opt/pillar/venv/bin/pillar scan /home/alice/public_html
```

Expected output ends with a summary line:

```text
Scanned: 412 files | clean: 409 | suspicious: 2 | malicious: 1
```

Each non-clean file prints its verdict, reasons, the policy decision and the
per-action outcome. In `detect-only` the only action is `log`:

```text
[MALICIOUS ] /home/alice/public_html/x.php
    - YARA rule Webshell_PHP_Obfuscated_Eval
    - heuristic PHP_EVAL_CHAIN: eval() over nested decode/gzip chains (classic webshell obfuscation)
    policy: [malicious] actions=[log] (notify): detect-only mode (server): log-only observation; notify operator about malicious file
    action log: [ok] log-only: finding persistence is the caller's responsibility
```

Nothing is moved. `detect-only` never produces a quarantine action at all — the
policy engine returns `[log]` for every verdict in that mode.

Detection does not depend on intel: heuristics and YARA still flag a webshell on
a server whose hub sync has never succeeded. What a working hub adds is the hash
and IOC data, the WAF rule pack and the ML model.

When you are ready to remediate, either flip the server default or override for
one run:

```bash
# one run only
/opt/pillar/venv/bin/pillar scan /home/alice/public_html --mode active

# server-wide (edit /etc/pillar/pillar.env, then restart the watcher)
PILLAR_MODE=active
systemctl restart pillar-watch.service
```

Read [admin-guide.md](admin-guide.md#1-the-two-policy-modes) before switching to
`active`.

---

## 8. Install the WAF PHP sensor

The sensor is a single PHP file loaded on every request via
`auto_prepend_file`. It inspects `$_GET`, `$_POST`, `$_COOKIE` and the
User-Agent, optionally checks uploads against the agent, and reports events.

Requirements: PHP 7.4+/8.x with `json`, `pcre`, `spl`. **No mbstring.**

### 8.1 Put the file somewhere the account can read

```bash
install -d -m 0755 /home/alice/pillar/waf/php-sensor
install -m 0644 /usr/local/src/Pillar/waf/php-sensor/pillar-sensor.php \
    /home/alice/pillar/waf/php-sensor/pillar-sensor.php
chown -R alice:alice /home/alice/pillar
```

### 8.2 Pick exactly one mechanism per vhost/pool

**Apache / LiteSpeed, per-directory `.htaccess`:**

```apache
<IfModule mod_php.c>
  php_value auto_prepend_file /home/alice/pillar/waf/php-sensor/pillar-sensor.php
</IfModule>
```

**`php.ini` (system-wide or a per-vhost custom `php.ini`):**

```ini
auto_prepend_file = /home/alice/pillar/waf/php-sensor/pillar-sensor.php
```

**PHP-FPM pool config** (e.g.
`/opt/cpanel/ea-php81/root/etc/php-fpm.d/alice.conf`):

```ini
php_admin_value[auto_prepend_file] = /home/alice/pillar/waf/php-sensor/pillar-sensor.php
```

Then reload the pool:

```bash
systemctl reload ea-php81-php-fpm
```

### 8.3 The FPM pool gotcha — read this

> **`php_admin_value[<unknown>]` in an FPM pool file kills the worker at
> startup, and Apache then returns `404`, not `500`.**
>
> Only real INI names may appear in a pool file. `auto_prepend_file` is a real
> INI name, so `php_admin_value[auto_prepend_file]` is fine. But
> `php_admin_value[pillar_waf.mode]` is **not** — the extension's settings are
> `pillar_waf.*`, which are not PHP INI directives the pool parser accepts in
> that position. Put `pillar_waf.*` in `php.d/*.ini` instead.
>
> The symptom is a site that returns 404 for every URL while the FPM log shows
> the worker dying. See
> [troubleshooting.md](troubleshooting.md#4-the-waf-sensor-returns-404-for-every-url).

### 8.4 Sensor environment variables

All optional. Set them in the pool (`env[...]`), in the vhost, or in
`php.ini` via `$_SERVER`-visible configuration.

| Variable | Default | Meaning |
|---|---|---|
| `PILLAR_AGENT_URL` | `http://127.0.0.1:8410` | Agent base URL for events, upload checks and ML |
| `PILLAR_WAF_MODE` | `monitor` | `monitor` (log only) or `block` (403 on high-severity hits) |
| `PILLAR_WAF_LOG` | *(empty)* | Path to a JSON-lines log; empty = PHP `error_log` |
| `PILLAR_WAF_UPLOAD_CHECK` | `0` | sha256 uploaded tmp files against the agent |
| `PILLAR_WAF_TEST_MODE` | *(empty)* | Truthy = no auto-run, no exit/403 (for testing) |
| `PILLAR_WAF_ML` | `1` | Enable ML scoring (needs `PILLAR_API_TOKEN`) |
| `PILLAR_WAF_ML_BLOCK` | `1` | Allow ML verdicts to block (still requires `PILLAR_WAF_MODE=block`) |
| `PILLAR_WAF_ML_TIMEOUT_MS` | `150` | Hard timeout for the ML call, clamped to 10–2000 ms |
| `PILLAR_WAF_SITE` | *(derived)* | Site id for the per-site baseline; defaults to the vhost |
| `PILLAR_API_TOKEN` | *(empty)* | Bearer token for the agent API. **ML is skipped when empty** |

> **`PILLAR_WAF_MODE` is the only block/monitor switch.** When the C extension
> is loaded it *shares function names with the PHP sensor* (so the sensor can
> use the faster C path), which means the extension's answer to "should this
> block?" is final. It reads `PILLAR_WAF_MODE` first and falls back to the
> `pillar_waf.mode` INI setting. **Never pin `pillar_waf.mode` in an ini file**:
> it silently overrides the environment and leaves a server that logs every
> attack but blocks none. After changing the variable, reload PHP-FPM
> (`systemctl reload ea-php83-php-fpm`) — `auto_prepend_file` is read per
> request, but the extension's mode is resolved when the module initialises.

> **The extension needs a rule file.** `cpanel/install-integration.sh` generates
> `/var/lib/pillar/waf-rules/pillar.rules` from `waf/rules/builtin.json` and
> points `pillar_waf.rules_path` at it. With an empty `rules_path` the extension
> still defines the WAF functions, so the sensor's own PHP implementation is
> never installed and the WAF matches nothing. Verify with
> `php -r 'echo pillar_waf_rules_count();'` — it must not be `0`.

### 8.5 Verify the sensor

```bash
php /usr/local/src/Pillar/waf/php-sensor/test-sensor.php
```

Expected: 33 self-contained cases pass, exit code 0.

> **Known integration mismatch.** The sensor posts ML requests to
> `{PILLAR_AGENT_URL}/api/v1/waf/inspect`, but the agent serves
> `/waf/inspect` (no `/api/v1` prefix). Until that is reconciled the ML call
> returns 404, the sensor treats it as a failure and falls back to
> `action=allow, degraded=true`. Rule-based blocking is unaffected. See
> [troubleshooting.md](troubleshooting.md#66-ml-never-blocks-from-the-php-sensor).

---

## 9. Build and install the C extension

The extension is the in-process fast path. The PHP sensor remains the
orchestrator and the fallback when the extension is absent.

Requirements: PHP 8.1–8.4 (NTS or ZTS), system `libpcre2-8` + `pcre2.h`,
`gcc`, `make`, `autoconf`, `phpize`.

```bash
# AlmaLinux / RHEL / Rocky
dnf install -y pcre2-devel gcc make autoconf

# Debian / Ubuntu
apt-get install -y libpcre2-dev gcc make autoconf
```

### 9.1 Build per EasyApache PHP version

The Zend module API number must match, so build once per version you serve:

```bash
for V in 81 82 83 84; do
  PREFIX=/opt/cpanel/ea-php${V}/root/usr
  [ -x "$PREFIX/bin/phpize" ] || continue

  rm -rf /tmp/pillar-build && cp -r /usr/local/src/Pillar/waf/ext /tmp/pillar-build
  cd /tmp/pillar-build
  "$PREFIX/bin/phpize"
  ./configure --enable-pillar_waf --with-php-config="$PREFIX/bin/php-config"
  make -j"$(nproc)"
  make test          # 11 phpt cases expected

  EXT_DIR=$("$PREFIX/bin/php-config" --extension-dir)
  install -m 0755 modules/pillar_waf.so "$EXT_DIR/pillar_waf.so"
done
```

`php-config --extension-dir` resolves the
`no-debug-non-zts-<api>` directory for you, which is more reliable than
guessing it.

### 9.2 Enable it per PHP version

```ini
; /opt/cpanel/ea-php83/root/etc/php.d/99-pillar_waf.ini
extension=pillar_waf.so
pillar_waf.mode=monitor
pillar_waf.rules_path=/opt/pillar/rules/waf.txt
pillar_waf.ml_enabled=1
pillar_waf.ml_block=1
```

| INI setting | Default | Changeable | Meaning |
|---|---|---|---|
| `pillar_waf.mode` | `monitor` | `PHP_INI_ALL` | `monitor` logs only; `block` returns 403 on high-severity hits |
| `pillar_waf.rules_path` | *(empty)* | `PHP_INI_ALL` | Rules file. Empty = no rules, fail-open |
| `pillar_waf.ml_enabled` | `1` | `PHP_INI_ALL` | Whether ML scoring is on |
| `pillar_waf.ml_block` | `1` | `PHP_INI_ALL` | Whether an ML `block` verdict may block |

`PHP_INI_ALL` is deliberate: it lets the sensor and the test suite switch modes
at runtime with `ini_set()`.

> `waf/ext/README.md` documents only `mode` and `rules_path`. The C source
> registers all four (`pillar_waf.c`, `PHP_INI_ENTRY` block).

### 9.3 Create the rules file

Nothing creates `/opt/pillar/rules/` for you. Do it explicitly:

```bash
install -d -m 0755 /opt/pillar/rules
install -m 0644 /usr/local/src/Pillar/waf/ext/rules.sample.txt \
    /opt/pillar/rules/waf.txt
```

Rules are one per line, `#` comments and blank lines ignored:

```text
id|severity|sources|pattern
```

| Field | Meaning |
|---|---|
| `id` | Rule identifier, returned as `rule_id` |
| `severity` | `low` \| `medium` \| `high` — only `high` can block |
| `sources` | Comma list of `param`, `ua` |
| `pattern` | PCRE2 pattern, extends to end of line (may contain `\|`) |

Malformed lines and patterns that fail to compile are **skipped**, not fatal.
`rules.sample.txt` ships 20 rules.

### 9.4 Restart the pools

```bash
/scripts/restartsrv_apache_php_fpm
```

### 9.5 Verify

```bash
/opt/cpanel/ea-php83/root/usr/bin/php -m | grep pillar_waf
/opt/cpanel/ea-php83/root/usr/bin/php -r 'var_dump(pillar_waf_rules_count());'
```

Expected: `pillar_waf` in the module list, and an integer rule count (20 with
the sample file).

---

## 10. Install the WHM and cPanel plugins

Both are Perl CGI plugins using `Cpanel::Template` with a built-in fallback
renderer. Core Perl only (`HTTP::Tiny`, `JSON::PP`, `File::Temp`).

### 10.1 WHM admin plugin

```bash
cd /usr/local/src/Pillar/cpanel/whm-plugin
sh install.sh
```

It installs to `/usr/local/cpanel/whostmgr/docroot/cgi/addon_pillar/`, writes
`/etc/pillar/whm.conf` (mode `0600`, never overwritten) and registers the plugin
with `register_appconfig`.

Then set the token:

```bash
vi /etc/pillar/whm.conf      # api_token=<the value from step 4>
```

### 10.2 cPanel user plugin

```bash
cd /usr/local/src/Pillar/cpanel/user-plugin
sh install.sh
```

It installs to `/usr/local/cpanel/base/3rdparty/pillar/`, registers the
`dynamicui` icon and writes `/etc/pillar/user.conf` (mode `0600`).

Then set the token:

```bash
vi /etc/pillar/user.conf     # api_token=<the value from step 4>
```

Finally make sure the account's feature list includes `pillar_security`
(WHM → Packages → Feature Manager), or the icon will not appear.

### 10.3 The `/api/v1` base URL

Both plugins default `api_url` to `http://127.0.0.1:8410/api/v1`, and the agent
serves its routes at the root (`/health`, `/findings`, …). An HTTP middleware
strips the `/api/v1` prefix (for both `path` and `raw_path`), so the defaults
work unchanged; `http://127.0.0.1:8410` also works.

If a plugin still reports 404, the agent predates the middleware — upgrade it,
or set the base URL explicitly in both config files:

```ini
api_url=http://127.0.0.1:8410
```

The same applies to `/etc/pillar/hooks.conf`. See
[api.md](api.md#base-url-and-the-apiv1-prefix).

### 10.4 Verify

```bash
perl -c /usr/local/cpanel/whostmgr/docroot/cgi/addon_pillar/Pillar.pm
perl -c /usr/local/cpanel/base/3rdparty/pillar/PillarUser.pm
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/health
```

Expected: both `syntax OK`, and a JSON body with `"status":"ok"`.

---

## 11. Install the Standardized Hooks

The hooks register an account's document roots with the agent when the account
is created, and clean up when it is suspended, unsuspended, renamed or
terminated.

```bash
cd /usr/local/src/Pillar/cpanel/hooks
sh install.sh
```

The installer refuses to overwrite a script that is not Pillar's (cPanel ships
some of these names itself). It prints the conflicts and exits 1. Use
`--force` to back them up to `<name>.pillar-backup` and install anyway.

Then set the token:

```bash
vi /etc/pillar/hooks.conf    # api_token=<the value from step 4>
```

Installed layout:

| Source | Destination | Mode |
|---|---|---|
| `lib/PillarHooks.pm` | `/usr/local/cpanel/3rdparty/pillar/lib/PillarHooks.pm` | `0644` |
| `scripts/<event>` | `/usr/local/cpanel/scripts/<event>` | `0755` |
| — | `/etc/pillar/hooks.conf` (only if absent) | `0600` |
| — | `/var/lib/pillar/hooks/` | `0750` |

The six events are `postwwwacct`, `prekillacct`, `postkillacct`,
`postsuspendacct`, `postunsuspendacct`, `postmodifyacct`.

> **Known gap.** The hooks call `POST /api/v1/watch/register`,
> `/watch/unregister`, `/watch/suspend` and `/watch/unsuspend`. The agent strips
> the `/api/v1` prefix in middleware, so the shipped default
> `api_url=http://127.0.0.1:8410/api/v1` works. If the log shows a 404, the agent
> is an older build; upgrade or set `api_url=http://127.0.0.1:8410` in
> `/etc/pillar/hooks.conf`. See
> [troubleshooting.md](troubleshooting.md#10-hooks-log-404-watchregister).
>
> The registry is read by `pillar watch` on every start (and whenever the
> service restarts), so registering an account adds its roots to the scan set
> and suspending one removes them.

### Verify

```bash
perl -c /usr/local/cpanel/3rdparty/pillar/lib/PillarHooks.pm
/usr/local/cpanel/scripts/postwwwacct alice
tail -n 20 /var/log/pillar/hooks.log
```

Expected: `syntax OK`, the script exits 0, and the log shows
`registered alice (N roots)`.

---

## 12. Verification checklist

Run these in order. Each row gives the command and the expected result.

| # | Command | Expected |
|---|---|---|
| 1 | `/opt/pillar/venv/bin/pillar version` | `pillar 0.1.0` |
| 2 | `systemctl is-active pillar.target` | `active` |
| 3 | `systemctl is-active pillar-api.service pillar-watch.service` | `active` on both lines |
| 4 | `systemctl list-timers pillar-intel.timer --no-pager` | one timer, next run ≤ 15 min |
| 5 | `curl -s http://127.0.0.1:8410/health` | `{"status":"ok","version":"0.1.0",...}` |
| 6 | `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8410/status` | `401` (no token) |
| 7 | `curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/status` | `200` with `mode`, `components`, `findings`, `intel`, `ml` |
| 8 | `/opt/pillar/venv/bin/pillar intel status` | `"hub_configured": true`, non-empty `counts` and a recent `hub` entry in `sync_state` |
| 9 | `ls -1 /var/lib/pillar/yara-rules/*.yar \| wc -l` | > 0, and equal to the snapshot's rule count |
| 10 | `/opt/pillar/venv/bin/pillar waf ml status` | JSON with `enabled`, `thresholds`, `supervised`, `baselines` |
| 11 | `/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules --value "1' UNION SELECT password FROM users--"` | `verdict: BLOCK` with a `rule:PILLAR-SQLI-UNION` signal |
| 12 | `/opt/pillar/venv/bin/pillar quarantine list` | `No quarantined files.` (or a list) |
| 13 | `stat -c '%a %U:%G' /etc/pillar/pillar.env` | `640 root:pillar` |
| 14 | `stat -c '%a' /var/lib/pillar/quarantine` | `700` |
| 15 | `journalctl -u 'pillar-*' --since today --no-pager \| grep -i error` | no unhandled tracebacks |
| 16 | `php /usr/local/src/Pillar/waf/php-sensor/test-sensor.php` | 33/33 pass |
| 17 | `perl /usr/local/src/Pillar/cpanel/whm-plugin/tests/test_pillar_pm.pl` | all groups pass |
| 18 | `perl /usr/local/src/Pillar/cpanel/user-plugin/tests/test_pillar_user_pm.pl` | all assertions pass |

### Testing the sensor end to end

```bash
PILLAR_WAF_MODE=block PILLAR_WAF_LOG=/tmp/waf.log \
  php -S 127.0.0.1:8411 -t docroot -c php.ini   # php.ini sets auto_prepend_file

curl 'http://127.0.0.1:8411/index.php?id=hello'                          # → 200
curl 'http://127.0.0.1:8411/index.php?id=1 UNION SELECT password FROM x' # → 403
```

### Testing through Apache

> **Gotcha.** `curl 127.0.0.1` with a `Host:` header returns **404** on cPanel.
> Apache matches the vhost on the destination IP, and `127.0.0.1` is not the
> server's vhost address. Use the server's real IP (or the domain, with
> `--resolve`):

```bash
SERVER_IP=$(hostname -I | awk '{print $1}')
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Host: alice.example.com" "http://$SERVER_IP/index.php?id=hello"
```

---

## 13. Upgrade and uninstall

### Upgrade

```bash
cd /usr/local/src/Pillar
git pull
sh deploy/install.sh
```

The installer is idempotent. It upgrades the package in place, re-asserts unit
and config state, and **never** touches `/etc/pillar/pillar.env` or
`/var/lib/pillar`. Runtime data and configuration survive an upgrade.

After an upgrade that changes a unit, `systemctl daemon-reload` runs
automatically. Restart the services if the code changed:

```bash
systemctl restart pillar-api.service pillar-watch.service
```

### Uninstall

```bash
sh deploy/uninstall.sh            # keeps /etc/pillar and /var/lib/pillar
sh deploy/uninstall.sh --purge    # also deletes config + quarantine vault
sh deploy/uninstall.sh --dry-run  # print every action
```

`--purge` deletes `/etc/pillar`, `/var/lib/pillar` and `/var/log/pillar` and
removes the `pillar` user. **The quarantine vault is lost.** Export anything you
need first.

The plugins and hooks have their own uninstallers:

```bash
sh cpanel/whm-plugin/uninstall.sh   [--purge]
sh cpanel/user-plugin/uninstall.sh  [--purge]
sh cpanel/hooks/uninstall.sh        [--purge]
```

The C extension is removed by deleting its `php.d/*.ini` file and the `.so`,
then restarting the pools.

---

## 14. Gotchas found during development

These are real, reproduced problems. Each one is expanded in
[troubleshooting.md](troubleshooting.md).

| Gotcha | Symptom | Where |
|---|---|---|
| `php_admin_value[<unknown>]` in an FPM pool | Worker dies, Apache returns **404**, not 500 | [§8.3](#83-the-fpm-pool-gotcha--read-this) |
| `curl 127.0.0.1` with a `Host:` header | 404 on cPanel; use the server's real IP | [§12](#testing-through-apache) |
| cPanel password policy | Rejects a password containing the username | [troubleshooting](troubleshooting.md#12-cpanel-rejects-a-password-that-contains-the-username) |
| `/etc/pillar/pillar.env` left at `0600` | The watcher and API die with `PermissionError: /etc/pillar/pillar.env`; it must be `0640 root:pillar` | [§3](#3-configure-etcpillarpillarenv) |
| `PILLAR_HUB_URL` without `PILLAR_HUB_PUBKEYS` | The sync refuses to fetch at all: nothing could verify the snapshot | [§6](#6-first-intel-sync-and-how-to-verify-it) |
| `PILLAR_HUB_URL` at the hub's repository root | `channel pointer returned HTTP 404`: the client asks for `<url>/channels/stable.json` | [troubleshooting](troubleshooting.md#24-channel-pointer-returned-http-404) |
| The wrong key is pinned, or the hub rotated it | `manifest signature does not match any pinned public key`; pin both keys while rotating | [troubleshooting](troubleshooting.md#25-manifest-signature-does-not-match-any-pinned-public-key) |

The client only ever asks the hub for the channel pointer and the snapshot parts
it names:

| Request | Path |
|---|---|
| Channel pointer | `<PILLAR_HUB_URL>/channels/<stable\|canary>.json` |
| Manifest and signature | `<PILLAR_HUB_URL>/snapshots/<snapshot>/manifest.json` and `manifest.sig` |
| Snapshot parts | `<PILLAR_HUB_URL>/snapshots/<snapshot>/<file>` as the manifest names them |

The channel pointer is what tells the client which snapshot is current; it is
written last by the hub, so a client never sees a pointer to a half-written
snapshot. If your hub publishes under a subdirectory, that subdirectory is what
`PILLAR_HUB_URL` must name.
