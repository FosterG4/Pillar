# Pillar deployment

Packaging and service management for the Pillar agent on cPanel servers
(AlmaLinux / RHEL / Rocky / Fedora 8/9/10, plus Ubuntu / Debian).

The agent is the Python package `pillar-security` (import name `pillar`,
version `0.1.0`) with the CLI entry point `pillar = pillar.cli:app`.

## Layout

```
deploy/
├── install.sh                  one-line installer (POSIX sh, idempotent)
├── uninstall.sh                remover (--purge to drop config + state)
├── systemd/
│   ├── pillar.target           groups the services
│   ├── pillar-intel.service    oneshot: `pillar intel sync`
│   ├── pillar-intel.timer      cadence for the above (15 min)
│   ├── pillar-api.service      uvicorn on 127.0.0.1:8410
│   ├── pillar-remediate.service  privileged helper: the only writer under /home
│   └── pillar-watch.service    real-time file watcher (`pillar watch`)
├── tmpfiles/pillar.conf        /var/lib/pillar, /var/log/pillar, /etc/pillar
├── logrotate/pillar            /var/log/pillar/*.log
├── rpm/pillar.spec             RPM spec (noarch)
├── deb/debian/                 DEB packaging (control, rules, postinst, prerm)
├── config/
│   ├── pillar.env.example      /etc/pillar/pillar.env template
│   └── pillar.toml.example     optional TOML config (not read by the agent yet)
└── tests/test_deploy.sh        shell test suite
```

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/FosterG4/Pillar/main/deploy/install.sh | sh
```

Or from a checkout:

```sh
sudo sh deploy/install.sh              # install / upgrade
sudo sh deploy/install.sh --dry-run    # print every action, change nothing
sudo sh deploy/install.sh --prefix /opt/pillar
```

The installer:

1. Detects the distro from `/etc/os-release` and the package manager
   (`dnf` / `yum` / `apt-get`).
2. Detects cPanel (`/usr/local/cpanel/cpanel`) and prints the EasyApache 4
   build instructions for the WAF PHP extension.
3. Creates the `pillar` system user (`--system`, home `/var/lib/pillar`,
   shell `/sbin/nologin`) if it does not exist.
4. Creates `/opt/pillar/venv` and installs the package with the `api` and
   `yara` extras.
5. Seeds `/etc/pillar/pillar.env` from `config/pillar.env.example` with mode
   `0600 root:pillar` — **only if the file is absent**.
6. Installs the systemd units, logrotate and tmpfiles configs, then
   `systemctl daemon-reload` and `systemctl enable --now pillar.target`.
   `pillar-remediate.service` is enabled **before** `pillar-watch.service` so
   the helper socket exists before anything tries to delegate to it.

### Idempotency

Re-running the installer is safe. Every mutating step is guarded:

| Step | Guard |
|---|---|
| user creation | `id -u pillar` |
| venv creation | `[ -x /opt/pillar/venv/bin/python ]` |
| env file | `[ -f /etc/pillar/pillar.env ]` → "keeping existing" |
| package install | `pip install --upgrade` (converges, never fails on re-run) |
| unit install | `install -m 0644` (overwrites identical content) |
| enable | `systemctl enable --now` (no-op when already enabled) |
| directories | `mkdir -p` |

Runtime data (`/var/lib/pillar`) and configuration (`/etc/pillar`) are never
deleted by an upgrade.

## Services

| Unit | `ExecStart` | Why |
|---|---|---|
| `pillar-intel.service` | `/opt/pillar/venv/bin/pillar intel sync` | `Type=oneshot`. `pillar.intel.scheduler` has no `__main__`, so `python -m pillar.intel.scheduler` is not a valid entry point. `pillar intel sync` runs one pass of `IntelScheduler.sync_once()`, which already honours each feed's own minimum interval. |
| `pillar-intel.timer` | — | `OnBootSec=5min`, `OnUnitActiveSec=15min`, `Persistent=true`. |
| `pillar-api.service` | `/opt/pillar/venv/bin/uvicorn pillar.api.app:app --host 127.0.0.1 --port 8410` | Loopback only: the cPanel/WHM plugins call it locally. Never bind `0.0.0.0`. Remediation is delegated to `pillar-remediate.service`. |
| `pillar-remediate.service` | `/opt/pillar/venv/bin/pillar remediate-serve` | The privileged helper: `User=root`, no network (`RestrictAddressFamilies=AF_UNIX`), and the **only** process that writes under `/home`. It accepts four structured operations (ping / quarantine / clean / restore) on `<state_dir>/remediate.sock` and path-checks every request against the remediation roots. |
| `pillar-watch.service` | `/opt/pillar/venv/bin/pillar watch` | Real-time scanning, **read-only** on `/home`. It detects and reports; it hands every remediation to `pillar-remediate.service` over `<state_dir>/remediate.sock`. `pillar watch` marshals watcher callbacks through a queue onto the main thread, because the SQLite handles behind `IntelCache`/`FindingsDB` are thread-bound. |

### The watcher entry point

`pillar watch` drives `Watcher` → `Scanner` → `PolicyEngine`/`RemediationExecutor`
and handles `SIGTERM` for a clean systemd shutdown. It runs unprivileged, so the
executor's vault and cleaner are a client for `pillar-remediate.service`: no
step of it writes to `/home` itself.

```bash
pillar watch --path /home --path /var/www --debounce 2.0 --mode detect-only
```

`--path` is repeatable; it defaults to `/home` on POSIX. `--mode` overrides the
configured policy for that run.

**Threading note:** `Watcher` fires its callback on a background thread, but the
SQLite connections are thread-bound. `pillar watch` therefore only enqueues the
path in the callback and performs every scan on the main thread. Scanning on the
callback thread raises `sqlite3.ProgrammingError`.

Watcher configuration (from `/etc/pillar/pillar.env`):

- `PILLAR_WATCH_PATHS` — colon-separated roots, default `/home`
- `PILLAR_WATCH_DEBOUNCE_SECONDS` — per-file coalescing window, default `2.0`

The roots above are combined with the **watch registry** at
`<state_dir>/watch/accounts.json`, which the cPanel hooks update when an
account is created, suspended or terminated. `--path` on the command line
overrides `PILLAR_WATCH_PATHS` (the registry is still included); `--debounce`
overrides `PILLAR_WATCH_DEBOUNCE_SECONDS`.

### The REST API

`pillar/api/app.py` provides the FastAPI app. `install.sh` probes
`import pillar.api.app` before enabling `pillar-api.service`; if the import
fails (a partial install) it keeps the service out of `pillar.target` via a
`pillar.target.d/10-no-api.conf` drop-in and re-enables it on the next run.

The API **refuses to start without `PILLAR_API_TOKEN`**. Generate one with:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

and put it in `/etc/pillar/pillar.env`.

## Hardening

The three unprivileged services (`pillar-intel`, `pillar-api`, `pillar-watch`)
run as `pillar:pillar` with:

```
NoNewPrivileges=yes        PrivateTmp=yes          PrivateDevices=yes
ProtectSystem=strict       ProtectHome=read-only   ProtectKernelTunables=yes
ProtectKernelModules=yes   ProtectControlGroups=yes ProtectClock=yes
ProtectHostname=yes        RestrictSUIDSGID=yes    RestrictRealtime=yes
RestrictNamespaces=yes     LockPersonality=yes     MemoryDenyWriteExecute=yes
RemoveIPC=yes              ReadWritePaths=/var/lib/pillar /var/log/pillar
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallFilter=@system-service   SystemCallErrorNumber=EPERM
MemoryMax=1G               CPUQuota=50%
```

`pillar-watch.service` additionally sets `ReadOnlyPaths=/home` so the watcher
can read hosted sites without being able to write to them.

### The privilege split

cPanel web roots are `/home/<user>/public_html`, owned by that user with mode
`0711` at best, so the unprivileged `pillar` user can neither read nor write
them. Running the whole agent as root would put a network-facing REST API and a
YARA/ML engine in the root trust domain, so the model is split in two:

- **read-only (detect):** `pillar-watch`, `pillar-api` and `pillar-intel` run as
  `pillar` with `ProtectHome=read-only`. They find things and never write under
  `/home`.
- **privileged (act):** `pillar-remediate.service` runs as `root` with no
  network, and is the only writer. It listens on
  `<state_dir>/remediate.sock` (mode `0660`, owned `root:pillar`, in the `0750`
  state directory) and accepts only four structured operations, each
  path-checked against the remediation roots.

The watcher and API therefore delegate every write: quarantine, clean and
restore are requests to the helper, not local filesystem calls. A compromise of
the parser, the API token or the ML model does not by itself become root — the
attacker would also have to get through the helper's own validation.

`pillar-remediate.service` keeps the same hardening as the unprivileged units
(`NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
`MemoryDenyWriteExecute`, `SystemCallFilter=@system-service`,
`RemoveIPC`, …) with three deliberate differences: `User=root`,
`ProtectHome=no`, and `RestrictAddressFamilies=AF_UNIX`. The last one means the
root process can reach no host on the network, and no host on the network can
reach it.

`/var/lib/pillar` stays owned by `pillar:pillar`; the helper needs no ownership
change because root ignores the ownership of the directories it writes.

## Configuration

`/etc/pillar/pillar.env` (mode `0640 root:pillar`) is read by every unit via
`EnvironmentFile=-/etc/pillar/pillar.env`. Every variable maps to a field on
`pillar.config.Settings`; the `PILLAR_` prefix is added by pydantic-settings.

**Required** — the hub is the only threat-intel source; there is no standalone
feed mode and no per-server feed credential:

- `PILLAR_HUB_URL` — the hub's published web root, e.g.
  `https://hub.example.net/pillar/`
- `PILLAR_HUB_PUBKEYS` — the hub's base64 ed25519 **public** key. Comma-separate
  several to rotate keys.

`install.sh` refuses to finish without both. `pillar intel sync` exits non-zero
and names the missing setting. There is a test-only override
`PILLAR_INSTALL_ALLOW_NO_HUB=1` for the deploy suite; it is not a supported
operator configuration and prints a warning when set.

`cryptography` and `zstandard` are hard dependencies (verifying and unpacking a
snapshot cannot work without them), so every install path uses `.[api,yara]`.

`config/pillar.toml.example` documents an optional TOML layout. **The agent
does not read TOML yet** — `pillar.config.Settings` uses pydantic-settings
with an env file only. The file is a forward-looking template.

## RPM

```sh
rpmbuild -ta pillar-0.1.0.tar.gz      # tarball must contain deploy/ and pillar/
```

The spec is `noarch`, requires `python3 >= 3.11` and `systemd`, creates the
`pillar` user in `%pre`, builds the venv in `%post`, and ships
`/etc/pillar/pillar.env` as `%config(noreplace)` with `%attr(0600,root,pillar)`.

## DEB

`debian/` must live at the source tree root for `dpkg-buildpackage`, so copy it
there first:

```sh
cp -a deploy/deb/debian ./debian
dpkg-buildpackage -us -uc -b
rm -rf ./debian          # do not commit it
```

`debian/control` declares `debhelper-compat (= 13)`, so **no `debian/compat`
file is needed** — debhelper 13 reads the compat level from the
`Build-Depends` field. If you must build on an older debhelper (< 13), add a
`debian/compat` file containing `12` and change the dependency to
`debhelper (>= 12)`.

`debian/source/format` is `3.0 (native)` because Pillar versions are plain
`0.1.0` with no Debian revision in the upstream tarball name.

`debian/pillar.service` is a **copy** of `deploy/systemd/pillar-watch.service`
(`ExecStart=/opt/pillar/venv/bin/pillar watch`, read-only `/home`) so
`dh_installsystemd` picks it up under the package name; the other units —
including `pillar-remediate.service` — are listed in `debian/pillar.install`.
Keep both in sync.

## Logs

Services log to the journal:

```sh
journalctl -u pillar-watch -f
journalctl -u 'pillar-*' --since today
```

`logrotate/pillar` covers `/var/log/pillar/*.log` for any component configured
to write files there (`daily`, `rotate 14`, `compress`, `create 0640
pillar pillar`).

## Tests

```sh
sh tests/test_deploy.sh
```

Checks shell syntax, `install.sh --dry-run`, unit structure and hardening,
absence of secrets in the env template, spec sections, logrotate validity and
the idempotency guards. No external dependencies; exits non-zero on failure.

## Uninstall

```sh
sudo sh deploy/uninstall.sh            # keeps /etc/pillar and /var/lib/pillar
sudo sh deploy/uninstall.sh --purge    # also deletes config + quarantine vault
```
