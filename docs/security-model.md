# Pillar security model

What Pillar protects, what it trusts, how each control is implemented, and what
it explicitly does **not** protect against.

Every control below names the code that implements it. If a control is
described but you cannot find it in the named file, treat that as a bug in this
document.

Related: [install.md](install.md), [admin-guide.md](admin-guide.md),
[api.md](api.md), [troubleshooting.md](troubleshooting.md).

---

## 1. Assets

What an attacker would want, in rough order of value.

| Asset | Where it lives | Why it matters |
|---|---|---|
| **API token** | `/etc/pillar/pillar.env`, `/etc/pillar/whm.conf`, `/etc/pillar/user.conf`, `/etc/pillar/hooks.conf`, the FPM pool env | Full control of the agent: scan any allowed path, restore quarantined malware, change WAF policy |
| **Hub bearer token** (optional) | `/etc/pillar/pillar.env` | Read access to a private hub's snapshot channel; not needed for a public hub |
| **Quarantine vault** | `/var/lib/pillar/quarantine` | Contains live malware. Readable = a sample to copy; writable = a way to plant one |
| **Findings DB** | `/var/lib/pillar/pillar.db` | Full inventory of what was found and where — a map of the server's weak points |
| **ML models** | `/var/lib/pillar/ml/supervised.json`, `/var/lib/pillar/ml/baselines/*.json` | Writable = an attacker can teach the WAF that their payload is normal |
| **YARA rules** | `/var/lib/pillar/yara-rules` | Writable = an attacker can delete the rules that detect them |
| **The agent process** | `pillar-api.service`, `pillar-watch.service` | Runs as `pillar`; a compromise is a foothold with read access to `/home` |

---

## 2. Trust boundaries

```text
                    ┌──────────────────────────────────────────┐
   internet ───────▶│ Apache / LiteSpeed  (vhost, PHP-FPM)     │
                    │   └─ pillar-sensor.php  (auto_prepend)   │
                    │        └─ pillar_waf.so  (optional)      │
                    └───────────────┬──────────────────────────┘
                                    │ HTTP, loopback, bearer token
                                    ▼
                    ┌──────────────────────────────────────────┐
                    │ pillar-api.service  127.0.0.1:8410       │
                    │   FastAPI control plane                  │
                    └───────────────┬──────────────────────────┘
                                    │
              ┌─────────────────────┼─────────────────────┐
              ▼                     ▼                     ▼
      /var/lib/pillar         /home (read-only)      internet
      (state, vault, DB)      (scan targets)         (feeds only)
              ▲
              │ HTTP, loopback, bearer token
    ┌─────────┴──────────┐   ┌────────────────────┐
    │ WHM plugin (root)  │   │ cPanel user plugin │
    │ hooks (root)       │   │ (per-account)      │
    └────────────────────┘   └────────────────────┘
```

| Boundary | Direction | Control |
|---|---|---|
| PHP sensor → agent | loopback HTTP | Bearer token; fail-open on any failure |
| Plugins → agent | loopback HTTP | Bearer token; `0600` config files |
| Hooks → agent | loopback HTTP | Bearer token; 3 s timeout; `exit 0` always |
| Agent → internet | outbound HTTPS | Only the six feed hosts; no inbound listener |
| Watcher/API → helper | unix socket | `root:pillar` `0660`, `SO_PEERCRED` uid/gid check, 4 fixed operations, path allowlist |
| Agent → `/home` | read | `ProtectHome=read-only` on all units; `ReadOnlyPaths=/home` additionally on `pillar-watch.service` |
| Agent → `/var/lib/pillar` | read/write | `ReadWritePaths=/var/lib/pillar /var/log/pillar` |

The agent **never** listens on a non-loopback address. `pillar-api.service`
hardcodes `--host 127.0.0.1`, and the unit comment says "Do not change to
0.0.0.0."

### 2.1 The hub boundary (optional)

In `hub` mode the agent stops fetching from abuse.ch itself and installs a
**signed snapshot** published by a Pillar Hub. That adds one inbound trust
relationship, and it is the only case where the agent consumes data it did not
fetch itself:

```text
   hub (publisher)                 client (this server)
   ───────────────                 ────────────────────
   build → qa → sign  ──────▶  manifest.json
                               manifest.sig  ──▶ verify against PINNED keys
                                                └─▶ only then read any field
```

| Boundary | Direction | Control |
|---|---|---|
| Hub → agent | outbound HTTPS (poll) | **ed25519 signature over the manifest, verified before a single field is interpreted**; the key set is pinned locally in `PILLAR_HUB_PUBKEYS` |
| Hub bundle parts | inbound files | size + SHA-256 checked against the signed manifest; YARA archives treated as hostile (caps on uncompressed bytes and rule count; `..`, absolute members, drive letters, backslashes and symlinks refused; the resolved target must stay inside the extract root) |
| Hub snapshot → live state | local | staged in `hub/staging/v<N>/` and swapped by rename; the previous snapshot is kept |

### 2.1 Third-party rules inside a signed snapshot

A hub snapshot can carry YARA rules from upstream projects the hub did not
write. The signature proves the **hub** published them; it says nothing about
whether an upstream rule is *correct*, and a broad rule that matches legitimate
code is a false positive that could delete a customer's file in `active` mode.
Four controls bound that:

1. **Per-file digest.** `INDEX.json` (inside the signed snapshot) records the
   sha256 of every rule file. The client recomputes it and **skips any file that
   does not match**, so a tampered or half-written rule is never compiled.
2. **Namespace isolation.** Each source compiles under `<source_id>/<basename>`,
   so a rule can always be attributed to the source that shipped it and two
   sources cannot overwrite each other's file. Attribution is read from the
   index in the same directory as the rules — never guessed from a rule name.
3. **Tier gating.** The hub assigns each source `core` (zero benign-corpus hits,
   measured by its QA gate, inside the signed bytes) or `extended` (unproven).
   A match that came only from `extended` is **reported, never auto-quarantined**,
   unless the operator sets `PILLAR_RULES_EXTENDED_ACTION=quarantine`. An unknown
   tier fails safe to report.
4. **Missing provenance is untrusted.** Only the namespace `pillar_builtin`
   (Pillar's own rules) is treated as `core` without an index entry. A rule whose
   namespace the active `INDEX.json` does not claim — a Phase-10-era flat pack of
   ~2,017 YARAify files with no index at all, or a source the index dropped — is
   `extended` and report-only. Assuming `core` there would make every broad
   upstream rule eligible for automatic quarantine in `active` mode: the
   mass-quarantine failure the hub QA gate and denylist exist to prevent.
5. **Hash evidence outranks provenance.** A confirmed threat-intel hash is exact
   evidence, so it is never downgraded by an `extended` tier.

The residual risk is accepted and visible: an `extended` rule can still produce a
false-positive *finding* (which an operator reviews), and a hub whose benign
corpus was unrepresentative could mis-grade a source as `core`. The hub's
benign-corpus measurement is inside the signed manifest, so a client is never
trusting an unauthenticated claim about rule quality.

The **opposite** risk is what control 4 closes: a client on a legacy pack loses
automatic remediation for third-party YARA matches until it syncs a snapshot
that carries `INDEX.json`. That is deliberate — a reported finding an operator
can act on is recoverable; an automatic quarantine driven by an untrusted rule
is not. `pillar intel status` reports the state (`rule_pack.installed` is
`false`), and `PILLAR_RULES_EXTENDED_ACTION=quarantine` restores the old
behaviour for an operator who accepts the risk.

**Extraction is the client's hostile-input boundary.** A pack is a tar from the
network, so it is parsed as hostile: member-count and uncompressed-size caps,
regular files only (symlinks and hardlinks refused), and every member path
reduced to a relative path with absolute names, drive letters, backslashes,
`..`/`.`/empty components and Windows-reserved names refused. The target is then
resolved and required to be inside the extract root — comparing **resolved**
paths, because a string prefix can be defeated by a symlinked state directory.

Three properties matter here:

1. **The signature is checked first.** `verify_manifest()` validates the
   signature and only then parses the closed schema, so a hostile manifest
   cannot reach the parser that would interpret it. `check_acceptance()`
   separately rejects rollback, expiry, an unknown schema, and a
   `min_client_version` newer than the client.
2. **`qa` is inside the signed bytes.** The benign-corpus measurement the hub
   performed is part of what the signature covers, so a client is never trusting
   an unauthenticated claim about rule quality.
3. **An unreachable or invalid hub degrades, it does not fail.** A rejected or
   unavailable bundle leaves the last good snapshot active, and the agent keeps
   scanning, blocking and quarantining with what it already has. Health reports
   "stale"; nothing stops serving pages.

`cryptography` and `zstandard` are an **optional extra** (`pillar[hub]`) so
`standalone` mode — the default — needs no new dependency. The hub task runs as
the unprivileged `pillar` user, writes only under `/var/lib/pillar`, and never
touches the privileged remediation helper.

See [hub.md](hub.md) for the client settings and operator procedure.

---

## 3. Controls

### 3.1 API token

**Threat:** anyone who can reach `127.0.0.1:8410` and guess or steal the token
owns the control plane.

**Implementation:** `pillar/config.py`, `pillar/api/auth.py`,
`pillar/api/app.py`.

| Property | How |
|---|---|
| Never a plain `str` in config | `api_token: SecretStr = SecretStr("")` — `repr()` and `str()` of `Settings` show `**********` |
| Constant-time comparison | `secrets.compare_digest(credentials.credentials, expected)` |
| Refuses to start without one | `create_app()`'s lifespan raises `RuntimeError` before serving |
| Refuses to serve if it becomes empty | `require_token()` returns `503` when `expected` is empty |
| Consistent challenge | `HTTPBearer(auto_error=False)` + explicit `WWW-Authenticate: Bearer` |
| Never logged | `SecretRedactingFilter` replaces the literal token in every log record |

The token is a single shared secret. There is no per-consumer token, no
rotation, and no revocation list. Rotating it means editing four config files
and restarting the API.

### 3.2 Path allowlist on `/scan`

**Threat:** the API can read files. Without a boundary, a stolen token is an
arbitrary-file-read primitive — `/etc/shadow`, `/root/.ssh/id_rsa`, another
tenant's data.

**Implementation:** `pillar/api/deps.py` — `scan_roots()` and
`resolve_scan_path()`.

| Check | Rejects |
|---|---|
| Empty or NUL byte | `""`, `"/tmp/a\x00b"` |
| Not absolute | `"relative/path"` |
| Empty allowlist | everything (`no scan roots are configured`) |
| `resolve(strict=False)` then containment | `..` traversal, and **symlinks that escape the root** |

`resolve()` follows symlinks, so a link at `/home/alice/link` pointing to
`/etc/passwd` resolves to `/etc/passwd`, fails the containment check, and
produces `403`. This is the specific case the test suite covers
(`test_resolve_rejects_escaping_symlink`).

Default allowlist: `/home:/var/www:/tmp` on POSIX. Override with
`PILLAR_API_SCAN_ROOTS`.

> **`/tmp` is in the default allowlist.** That is deliberate — uploads and
> session files land there — but it means a token holder can read any
> world-readable file in `/tmp`. Narrow the allowlist on a shared server.

### 3.3 Account scoping in the user plugin

**Threat:** a hosting customer uses the cPanel plugin to read or restore
another customer's files.

**Implementation:** `cpanel/user-plugin/cpanel/addon_pillar/PillarUser.pm`.

The agent filters by `owner` server-side, but the plugin **never trusts that**.
Two functions are the boundary:

`assert_own_path($path, $user)` returns 1 only when the path is provably inside
`/home/<user>/`:

| Check | Rejects |
|---|---|
| Defined and non-empty | `undef`, `""` |
| No NUL | `"/home/a/x\0y"` |
| No CR/LF | header/line injection |
| Absolute | `"public_html/x.php"` |
| No `..` component | `"/home/alice/../../etc/passwd"` |
| Lexically under home | `"/home/bob/x"` |
| **Symlink-resolved** under home | a link inside `/home/alice` pointing at `/etc` |

`_resolve_symlinks()` walks component by component with a hop cap
(`$MAX_SYMLINK_HOPS`), so a symlink loop cannot hang the request.

`filter_own($records, $user)` drops any record whose `owner` differs from the
caller, or whose `original_path` fails `assert_own_path()`.

`restore` and `scan` are POST-only with a CSRF token, and both call
`assert_own_path` before touching the agent. `restore` additionally re-checks
the `restored_to` path the agent reports.

This is defence in depth: the agent's filtering is the primary control, and the
plugin's checks are the backstop for a bug in the agent.

### 3.4 Quarantine vault

**Threat:** quarantined malware is read, executed, or used to plant a file.

**Implementation:** `pillar/remediation/quarantine.py`.

| Property | How |
|---|---|
| Outside every web root | `/var/lib/pillar/quarantine`, mode `0700`, owned `pillar:pillar` |
| Not readable | `os.chmod(dest, 0o000)` after the move |
| Not guessable | 16-hex-character random record id, sharded into `<id[:2]>/<id>` |
| Rollback metadata | `<id>.meta.json` next to the file, plus a row in the `quarantine` table |
| Restore is explicit | `restore(record_id)` only; no bulk restore |
| Restore is idempotent-safe | A second restore raises `ValueError` → API `409` |

`chmod 000` is best effort: the `OSError` is swallowed. On a filesystem that
does not support it (or when the process lacks permission) the file is still
outside the web root, which is the primary control.

> **Restore does not restore the original mode.** A restored file keeps mode
> `000`. That is a usability bug, not a security one — but it means a restored
> file is unreadable until you `chmod` it.

### 3.5 Secrets handling

**Threat:** a key leaks through a log line, a git commit, a world-readable
config, or an error message.

**Implementation:** `pillar/config.py`, `pillar/logging_setup.py`,
`.gitignore`, `deploy/install.sh`, the plugin installers.

| Control | Where |
|---|---|
| `.env` is gitignored | `.gitignore` line 2 |
| `.env.example` holds empty placeholders only | `.env.example` |
| `/etc/pillar/pillar.env` is `0640 root:pillar` | `deploy/install.sh` re-asserts it on every run. Group-readable because the watcher and API run as `pillar` and must read it |
| `/etc/pillar/whm.conf`, `user.conf`, `hooks.conf` are `0600` | Each installer creates them `0600` and re-asserts on upgrade |
| Secrets are `SecretStr` | `api_token`, `hub_token`. There are no feed credentials on a client: the hub owns those |
| `redact()` for display | `pillar/config.py` — `value[:4]…<redacted>` |
| Log filter strips secrets | `SecretRedactingFilter` replaces the literal key/token and any `auth-key=`, `api-key=`, `token=` pattern |
| Plugins redact too | `Pillar.pm::redact`, `PillarUser.pm::redact`, `PillarHooks::redact` |
| The token is never in a URL | Every consumer sends `Authorization: Bearer`, never `?token=` |

`SecretRedactingFilter` is installed on the root handler by
`setup_logging()`, which both the CLI and the API call at startup. It replaces
the **literal** secret values, so a secret that is transformed before logging
(e.g. base64) is not caught.

### 3.6 Fail-open on the request path, fail-closed on the control plane

This is the central design rule, and it is deliberate.

| Path | Failure behaviour | Why |
|---|---|---|
| `/waf/inspect` (request path) | **Fail open** — `allow`, `degraded=true`, HTTP 200 | A WAF that 500s takes every hosted site down. A missed block is recoverable; a broken checkout is not. |
| PHP sensor | **Fail open** — every function wrapped, `try/catch`, silent disable on error | A sensor bug must never break a hosted site |
| C extension | **Fail open** — missing rules file, OOM, match error all allow | Same reason |
| `/scan`, `/quarantine/*`, policy | **Fail closed** — auth required, path allowlist, `503` when a component is missing | An unauthenticated control plane that can restore malware is worse than no API |
| API startup | **Fail closed** — refuses to start without a token | Same |

Concretely, in `pillar/api/app.py`:

```python
if state.detector is None:
    return WafInspectResponse(action="allow", ..., degraded=True)
try:
    detection = state.detector.inspect(...)
except Exception:
    log.exception("detector failed; allowing the request")
    return WafInspectResponse(action="allow", ..., degraded=True)
```

and in `pillar/api/auth.py`:

```python
if not expected:
    raise HTTPException(status_code=503, detail="API token is not configured; ...")
```

The asymmetry is the point. `degraded: true` is the signal that the request
path is running without protection, so an operator can alert on it.

### 3.7 ML privacy

**Threat:** the WAF becomes a keystroke logger — request values (passwords,
tokens, personal data) persisted to disk in a readable file.

**Implementation:** `pillar/waf/ml/features.py`,
`pillar/waf/ml/baseline.py`, `pillar/waf/ml/supervised.py`.

What is persisted:

| Model | Persisted | Not persisted |
|---|---|---|
| Supervised | Sparse weight vector over 4096 hashed n-gram buckets, bias, threshold, training metadata | The training corpus, the raw values |
| Baseline | Per-parameter Welford statistics (`count`, `mean`, `M2`, `min`, `max`) for 35 named features, plus a bounded exact-value counter | The raw values, except the bounded cache below |

The 35 named features are derived quantities: `length`, `entropy`,
character-class ratios, `log1p`-scaled punctuation counts, and boolean flags
(`has_sql_kw`, `has_traversal`, …). None of them is reversible to the input.

**The one exception:** the baseline keeps up to `MAX_EXACT_VALUES = 200`
distinct exact values per parameter, so a value seen verbatim during training
scores as perfectly normal. That cache is what makes "this exact query was seen
400 times" work.

> **The cache cannot be disabled by a setting today.** `docs/ml-model.md` says
> "the cache can be disabled"; there is no `PILLAR_ML_*` setting that does it.
> The only way to avoid persisting raw values is to not build a baseline
> (`PILLAR_ML_LEARN_ENABLED=false` and no `pillar waf ml baseline` run), or to
> patch `_remember_value()`.

Values are truncated to `MAX_VALUE_LEN = 2048` characters before hashing or
caching.

Model files are plain JSON, so an operator can audit exactly what the WAF
learned.

### 3.8 systemd hardening

**Threat:** a bug in the agent, or a compromise of it, escalates to the host.

**Implementation:** `deploy/systemd/pillar-*.service`.

The three detection/control services (`pillar-watch`, `pillar-api`,
`pillar-intel`) run as the unprivileged `pillar:pillar` with the directives
below. They are **read-only** on `/home`.

The fourth unit, `pillar-remediate.service`, is deliberately different: it runs
as **root**, because it is the only component that may write inside customer web
roots. That capability is boxed in rather than spread across the agent:

| Directive | Effect on the helper |
|---|---|
| `RestrictAddressFamilies=AF_UNIX` | **No network at all** — it cannot be reached from outside, only via its unix socket |
| `ProtectHome=no` | Required; the point of this unit is writing under `/home` |
| `ReadWritePaths=-/home -/var/www -/srv/www …` | Only these trees are writable; the leading `-` keeps a missing directory from aborting the unit |
| `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes` | The generic hardening still applies even as root |

It accepts exactly four operations — `ping`, `quarantine`, `clean`, `restore` —
over `/var/lib/pillar/remediate.sock`, and there is no operation that runs a
command. Every path is resolved (following symlinks) and must fall inside the
allowlist, so a compromised unprivileged client cannot turn the helper into an
arbitrary-file read or write. It also checks `SO_PEERCRED` and refuses any
uid/gid other than the service account's.

Net effect: compromising the parser, the API token or the ML model gives an
attacker the unprivileged side, which cannot write to customer files. Reaching
root additionally requires a hole in the helper's small, deny-by-default
validate-then-act surface.

The detection services run with:

| Directive | Effect |
|---|---|
| `NoNewPrivileges=yes` | Cannot gain privileges via setuid |
| `PrivateTmp=yes` | Private `/tmp`, so a planted file is not visible to the host |
| `PrivateDevices=yes` | No raw device access |
| `ProtectSystem=strict` | `/usr`, `/boot`, `/etc` read-only |
| `ProtectHome=read-only` | `/home` readable, not writable |
| `ProtectKernelTunables=yes` | No `/proc/sys` writes |
| `ProtectKernelModules=yes` | Cannot load modules |
| `ProtectControlGroups=yes` | No cgroup manipulation |
| `ProtectClock=yes` | Cannot change the clock |
| `ProtectHostname=yes` | Cannot change the hostname |
| `RestrictSUIDSGID=yes` | Cannot create setuid/setgid files |
| `RestrictRealtime=yes` | No realtime scheduling |
| `RestrictNamespaces=yes` | No namespace creation |
| `LockPersonality=yes` | No `personality()` changes |
| `MemoryDenyWriteExecute=yes` | No W+X mappings — blocks a large class of exploits |
| `RemoveIPC=yes` | No shared-memory IPC with other users |
| `ReadWritePaths=/var/lib/pillar /var/log/pillar` | The only writable paths |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | No raw/packet sockets |
| `SystemCallFilter=@system-service` + `SystemCallErrorNumber=EPERM` | Syscall allowlist |
| `MemoryMax=1G`, `CPUQuota=50%` | Bounded blast radius |

`pillar-watch.service` adds `ReadOnlyPaths=/home`, so the watcher can read
hosted sites but cannot write to them. That is what makes `active` mode's
quarantine work: the file is **moved** by the vault, which writes to
`/var/lib/pillar`, not to `/home`.

> **Consequence to know about.** Because `/home` is read-only to the watcher,
> `active` mode cannot clean a file in place. It can only move it into the
> vault. That matches the current behaviour (the cleaner is not wired in), but
> it is a constraint, not an accident.
>
> `pillar-api.service` does **not** set `ReadOnlyPaths=/home`; it relies on
> `ProtectHome=read-only`. Restoring a quarantined file through the API
> therefore fails with `PermissionError` — restore from the CLI as root
> instead. See
> [troubleshooting.md](troubleshooting.md#75-restore-fails-with-a-permission-error).

### 3.9 Hook safety

**Threat:** a Pillar bug aborts a cPanel account operation, leaving an account
half-created or half-deleted.

**Implementation:** `cpanel/hooks/lib/PillarHooks.pm` and the six scripts.

| Layer | Control |
|---|---|
| 1 | Every public function returns `(1, $data)` or `(0, $error)`; nothing dies |
| 2 | Every script wraps its body in `eval` |
| 3 | Every script ends with `exit 0`, unconditionally |
| 4 | HTTP timeout is 3 s, so a hung agent cannot stall provisioning |

Additionally, discovered document roots are untrusted: the per-account
userdata cache is writable by the hosting user, so `_safe_docroot()` requires
an absolute path, free of `..`, inside the account home. Without that, a
customer could write `documentroot: /etc` and make Pillar watch the whole
system.

### 3.10 Installer safety

**Threat:** an installer overwrites a cPanel-shipped script or a config file
holding a token.

**Implementation:** `deploy/install.sh`, `cpanel/*/install.sh`.

| Control | Where |
|---|---|
| Never clobbers `/etc/pillar/pillar.env` | `[ -f "$ENV_FILE" ]` → "keeping existing" |
| Never clobbers `whm.conf` / `user.conf` / `hooks.conf` | Same guard in each installer |
| Refuses to overwrite a non-Pillar hook script | `is_pillar_script()` checks for the `# Pillar hook:` marker; exits 1 without `--force` |
| Backs up before `--force` | `<name>.pillar-backup`, only if absent |
| `--dry-run` on every installer | Prints every action, changes nothing |
| Perl syntax check before install | `perl -c` on the module and CGI before touching the live tree |

---

## 4. What Pillar does NOT protect against

Being explicit here is more useful than a longer feature list.

### Kernel-level rootkits

Pillar runs in user space and reads files. A kernel rootkit can hide files from
`readdir`, hide processes from `/proc`, and hide network connections. Pillar
will report a clean server. Detecting this needs an out-of-band integrity
mechanism (Secure Boot, `dm-verity`, an external file-integrity monitor).

### A compromised root account

If an attacker has root, they can:

- read `/etc/pillar/pillar.env` and take the API token,
- stop `pillar-api.service` and `pillar-watch.service`,
- edit the YARA rules and the ML models,
- delete findings and quarantine records,
- replace the agent binary.

Pillar has no self-integrity check and no tamper-evident log. Treat a root
compromise as a full rebuild.

### Attacks that never touch PHP

Pillar's WAF inspects PHP request parameters. It does not inspect:

- attacks against non-PHP services (SSH, FTP, MySQL, mail, DNS),
- attacks against a CGI/Perl/Python application on the same vhost,
- attacks that arrive over a protocol the sensor never sees (WebSocket frames
  after the handshake, raw TCP),
- attacks in file uploads unless the operator sets `PILLAR_WAF_UPLOAD_CHECK=1`;
  the agent then serves `/waf/upload-check` and the sensor blocks on a
  `malicious` verdict from the intel cache,
- attacks that exploit a vulnerability in the web server itself.

The scanner covers files on disk. It does not cover runtime memory, and it does
not cover a database-only compromise.

### Supply-chain compromise of the agent itself

Pillar installs from PyPI (`httpx`, `typer`, `pydantic`, `pydantic-settings`,
`watchdog`, plus `fastapi`, `uvicorn`, `yara-python`). A malicious release of
any of those, or of `pillar-security` itself, runs with the agent's privileges.

Mitigations available to you, none of which Pillar implements:

- pin and hash dependencies (`pip install --require-hashes`),
- vendor a wheel and install from it,
- run the agent in a container with a read-only root filesystem.

### Other honest limitations

| Limitation | Consequence |
|---|---|
| The API token is a single shared secret | No per-consumer revocation; rotation touches four files |
| No rate limiting on the API | A local process can hammer `/waf/inspect` |
| `waf_events` rows are fire-and-forget | A failed insert returns `200 {"recorded": false}`; the sensor keeps no copy |
| `/waf/observe` accepts operator-supplied values | An attacker with the token can poison a site's baseline over time |
| The ML exact-value cache stores raw values by default | Up to 200 distinct values per parameter, per site; set `PILLAR_ML_BASELINE_EXACT_CACHE=false` to disable |
| `chmod 000` is best effort | On a filesystem that ignores it, the vault relies on directory permissions alone |
| No integrity check on the agent | A root attacker can replace it silently |

---

## 5. Hardening checklist

Beyond the defaults, on a server you care about:

```bash
# 1. Narrow the scan allowlist to what you actually host
PILLAR_API_SCAN_ROOTS=/home

# 2. Confirm the config files are 0600 and root-owned
stat -c '%a %U:%G' /etc/pillar/pillar.env /etc/pillar/whm.conf \
                   /etc/pillar/user.conf /etc/pillar/hooks.conf

# 3. Confirm the vault is 0700 and outside every docroot
stat -c '%a %U:%G' /var/lib/pillar/quarantine

# 4. Confirm the API is loopback only
ss -ltnp | grep 8410        # must show 127.0.0.1:8410, never 0.0.0.0:8410

# 5. Confirm no secret is in a world-readable file
grep -rl 'PILLAR_API_TOKEN=.\+' /etc /home 2>/dev/null

# 6. Confirm the units are hardened
systemd-analyze security pillar-api.service
systemd-analyze security pillar-watch.service

# 7. Confirm the sensor is not in block mode before you have tuned it
grep -r 'PILLAR_WAF_MODE' /opt/cpanel/*/root/etc/php-fpm.d/ 2>/dev/null
```

`systemd-analyze security` should report a low exposure score. If it does not,
a directive was dropped from the unit.

---

## 6. Reporting a vulnerability

Do not open a public issue for a security problem.

Report privately to the maintainers through GitHub's private vulnerability
reporting on the repository
(<https://github.com/FosterG4/Pillar/security/advisories/new>), or by email to
the address in `pyproject.toml`'s maintainer metadata if one is published.

Please include:

- the affected version (`pillar version`),
- the component (`pillar/`, `waf/php-sensor/`, `waf/ext/`, `cpanel/`,
  `deploy/`),
- a minimal reproduction,
- the impact you believe it has.

Do not include live malware samples. EICAR or a synthetic equivalent is enough
to demonstrate a detection or quarantine issue.

There is no bug bounty and no formal SLA. This is a self-hosted project; a
coordinated disclosure after a fix is available is the expectation.
