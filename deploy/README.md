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
├── bin/
│   └── pillar-watch-runner     real-time watcher entry point (see below)
├── systemd/
│   ├── pillar.target           groups the services
│   ├── pillar-intel.service    oneshot: `pillar intel sync`
│   ├── pillar-intel.timer      cadence for the above (15 min)
│   ├── pillar-api.service      uvicorn on 127.0.0.1:8410
│   └── pillar-watch.service    real-time file watcher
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
| `pillar-api.service` | `/opt/pillar/venv/bin/uvicorn pillar.api.app:app --host 127.0.0.1 --port 8410` | Loopback only: the cPanel/WHM plugins call it locally. Never bind `0.0.0.0`. |
| `pillar-watch.service` | `/opt/pillar/venv/bin/python /opt/pillar/bin/pillar-watch-runner` | See the gap below. |

### Known gap: the watcher has no CLI entry point

`pillar/scanner/watcher.py` defines the `Watcher` class but has **no
`if __name__ == "__main__"` block**, and `pillar/cli.py` has **no `watch`
command** (its commands are `version`, `scan`, `intel sync|status`,
`quarantine list|restore`, `remediate cron|processes|wordpress`,
`waf inspect`, `waf ml status|train|baseline`). There is therefore no
`pillar watch` to call.

Rather than ship a unit that cannot start, `deploy/bin/pillar-watch-runner`
is a small, real entry point that wires `Watcher` → `Scanner` →
`PolicyEngine`/`RemediationExecutor` and handles `SIGTERM`. It is installed to
`/opt/pillar/bin/pillar-watch-runner`.

When a `pillar watch` command is added, change the unit to:

```ini
ExecStart=/opt/pillar/venv/bin/pillar watch
```

and delete `deploy/bin/pillar-watch-runner`.

Watcher configuration (from `/etc/pillar/pillar.env`):

- `PILLAR_WATCH_PATHS` — colon-separated roots, default `/home`
- `PILLAR_WATCH_DEBOUNCE_SECONDS` — per-file coalescing window, default `2.0`

### Known gap: the REST API module does not exist yet

`pillar/api/` exists but is **empty** — there is no `pillar/api/app.py`, so
`uvicorn pillar.api.app:app` fails on import. The unit is installed and
hardened but `install.sh` keeps it out of `pillar.target` (via a
`pillar.target.d/10-no-api.conf` drop-in) until `import pillar.api.app`
succeeds. Re-run the installer after Phase 5 lands and it will enable the
service automatically.

## Hardening

All three services run as `pillar:pillar` with:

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

## Configuration

`/etc/pillar/pillar.env` (mode `0600 root:pillar`) is read by every unit via
`EnvironmentFile=-/etc/pillar/pillar.env`. Every variable maps to a field on
`pillar.config.Settings`; the `PILLAR_` prefix is added by pydantic-settings.

Required for full intel coverage (both free):

- `PILLAR_MALWAREBAZAAR_AUTH_KEY` — <https://auth.abuse.ch/>
- `PILLAR_OTX_API_KEY` — <https://otx.alienvault.com/>

A missing key disables only the feeds that need it; the keyless YARAify feed
still syncs.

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
so `dh_installsystemd` picks it up under the package name; the other units are
listed in `debian/pillar.install`. Keep both in sync.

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
