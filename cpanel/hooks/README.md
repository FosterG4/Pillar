# Pillar — cPanel Standardized Hooks

Account lifecycle integration. When a hosting account is created, suspended,
unsuspended, terminated or renamed, Pillar reacts: the account's document roots
are registered with the agent's real-time watcher, or its state is cleaned up.

This is the piece that makes Pillar notice a **new** account immediately
instead of waiting for the next scheduled scan.

## Files

| Path | Purpose |
|---|---|
| `lib/PillarHooks.pm` | Shared logic: config, API client, path derivation, state |
| `scripts/postwwwacct` | Account created → register roots |
| `scripts/prekillacct` | Account about to be terminated → unregister |
| `scripts/postkillacct` | Account terminated → retry unregister, drop state |
| `scripts/postsuspendacct` | Account suspended → suspend watching |
| `scripts/postunsuspendacct` | Account unsuspended → resume watching |
| `scripts/postmodifyacct` | Account modified → handle rename |
| `install.sh` | Install / upgrade |
| `uninstall.sh` | Remove, restoring any displaced cPanel script |
| `tests/test_pillar_hooks.pl` | Unit tests (`Test::More`, core only) |

## Install

```sh
# as root on the cPanel server
sh install.sh
```

Then set the API token in `/etc/pillar/hooks.conf`:

```sh
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
vi /etc/pillar/hooks.conf      # api_token=<the value>
```

Uninstall:

```sh
sh uninstall.sh            # keeps /etc/pillar/hooks.conf, state and logs
sh uninstall.sh --purge    # removes them too
```

### Files installed

| Source | Destination | Mode |
|---|---|---|
| `lib/PillarHooks.pm` | `/usr/local/cpanel/3rdparty/pillar/lib/PillarHooks.pm` | 0644 |
| `scripts/<event>` | `/usr/local/cpanel/scripts/<event>` | 0755 |
| — | `/etc/pillar/hooks.conf` (created only if absent) | 0600 |
| — | `/var/lib/pillar/hooks/` | 0750 |
| — | `/var/log/pillar/` | 0750 |

## Configuration

`/etc/pillar/hooks.conf`:

```ini
api_url=http://127.0.0.1:8410/api/v1
api_token=
timeout=3
home_root=/home
state_dir=/var/lib/pillar/hooks
log_file=/var/log/pillar/hooks.log
```

Environment variables override the file: `PILLAR_API_URL`,
`PILLAR_API_TOKEN`, `PILLAR_API_TIMEOUT`, `PILLAR_HOME_ROOT`,
`PILLAR_STATE_DIR`, `PILLAR_LOG_FILE`, `PILLAR_HOOKS_CONF`.

`timeout` defaults to **3 seconds** on purpose. A hook runs inside a cPanel
operation; a slow or hung agent must not make account creation hang.

## Agent endpoints used

| Method | Path | Body |
|---|---|---|
| POST | `/api/v1/watch/register` | `{"user": "...", "roots": ["/home/u/public_html", ...]}` |
| POST | `/api/v1/watch/unregister` | `{"user": "..."}` |
| POST | `/api/v1/watch/suspend` | `{"user": "..."}` |
| POST | `/api/v1/watch/unsuspend` | `{"user": "..."}` |

Bearer auth via the `Authorization` header. The token is **never** placed in a
URL, so it cannot leak through a proxy log or an error message that quotes the
request URL.

> **Note:** these four `/watch/*` endpoints are the contract this component was
> written against. They are not present in `pillar/api/app.py` as of this
> writing — the agent side must implement them. If the agent returns 404, the
> hooks log a warning and the cPanel operation still succeeds.

## How a hook failure is prevented from breaking cPanel

Four independent layers, because a hook that aborts `prekillacct` leaves an
account half-deleted:

1. **`PillarHooks` never dies.** Every public function returns
   `(1, $data)` or `(0, $error)`. Network errors, malformed responses, invalid
   JSON, unwritable state directories and missing config are all converted into
   a return value.
2. **Every hook script wraps its body in `eval`** and logs `$@` if something
   escapes anyway.
3. **Every hook script ends with `exit 0`**, unconditionally. There is no code
   path that exits non-zero — including "cannot load `PillarHooks`", which is
   logged and then exits 0.
4. **The HTTP timeout is 3 seconds**, so even a hung agent cannot stall the
   operation for long.

Verified: all six scripts exit 0 with the agent unreachable, and with the
module missing entirely.

## How `install.sh` avoids clobbering a cPanel-shipped script

cPanel ships some of these script names itself. Overwriting
`/usr/local/cpanel/scripts/postwwwacct` would silently disable whatever cPanel
or another vendor put there.

- Every Pillar hook carries the marker `# Pillar hook:` in its first five
  lines. `is_pillar_script()` checks for it.
- **Before writing anything**, the installer scans all six destinations. If any
  existing file is not a Pillar script, it prints the list and **exits 1**
  without touching the system.
- With `--force`, the existing file is copied to `<name>.pillar-backup` (only
  if that backup does not already exist, so a real cPanel script is never
  overwritten by a Pillar one) and then replaced.
- Re-running the installer over Pillar's own scripts upgrades in place and does
  **not** create or churn backups.
- `uninstall.sh` only deletes files that carry the Pillar marker, and restores
  `<name>.pillar-backup` in place if one exists.

Verified end-to-end against a scratch tree (`DESTDIR`): refusal without
`--force`, backup + install with `--force`, clean upgrade on re-run, and
restore of the original script on uninstall.

## What was assumed vs. verified

I could not test against a real cPanel server. This section is deliberately
explicit about which parts are documented convention and which are guesses.

### Verified (by test, in this repo)

- Module and all six scripts compile (`perl -c`).
- 110 unit tests pass, covering redaction, username validation, root
  discovery, request shape, failure handling, token non-leakage, state
  round-trip and idempotency.
- All six scripts exit 0 when the agent is unreachable and when the module is
  missing.
- `install.sh` / `uninstall.sh` behave correctly against a `DESTDIR` tree.

### Assumed — high confidence

- **Script location and naming.** cPanel Standardized Hooks run
  `/usr/local/cpanel/scripts/<event>`. The six event names used here
  (`postwwwacct`, `prekillacct`, `postkillacct`, `postsuspendacct`,
  `postunsuspendacct`, `postmodifyacct`) are the documented ones.
- **cPanel Perl.** `#!/usr/local/cpanel/3rdparty/bin/perl` is the interpreter
  cPanel ships and the one its own scripts use.
- **Account name in `$ARGV[0]`.** The scripts read `$ARGV[0]` first and fall
  back to `$ENV{REMOTE_USER}`, which covers both conventions. If neither is
  present the hook logs a warning and exits 0.
- **`HTTP::Tiny`, `JSON::PP`, `File::Path`, `File::Spec`, `Sys::Syslog` are
  available.** All are core Perl and ship with cPanel's Perl.

### Assumed — uncertain, flagged honestly

- **`$ENV{OLD_USER}` for renames in `postmodifyacct`.** This is the weakest
  assumption in the component. cPanel's `postmodifyacct` fires for *every*
  account modification, and I could not confirm the exact variable that
  carries the previous account name on a rename. The script checks
  `$ENV{OLD_USER}` then `$ENV{OLDUSER}`; if neither is set, or it equals the
  new name, the hook does nothing. **Consequence:** a rename may go unnoticed
  until the next full scan. It will not cause an error, and it will not leave
  a wrong registration — the old account's state file is only removed when a
  rename is actually detected. If you can confirm the real variable name on
  your cPanel version, change it in `scripts/postmodifyacct` only.
- **Account data on stdin.** The prompt mentions a serialized hash on stdin.
  These hooks do not read stdin at all — they only need the account name, which
  is available from `$ARGV[0]`/`REMOTE_USER`. Not reading stdin means a hook
  can never block waiting for input that is not there.
- **`/var/cpanel/userdata/<user>/` layout.** The `documentroot:` key is the
  documented userdata format, but the exact file set per domain (main domain,
  addon, subdomain, parked) varies by cPanel version. Discovery is best-effort
  and additive: anything not found there is simply not watched until the next
  full scan.
- **`/home/<user>/.cpanel/userdata/`.** This per-account cache is not present
  on every server (it depends on the userdata cache setting). It is read when
  it exists and ignored otherwise.

### Deliberately not attempted

- **Reading the account's home from `Cpanel::Config::LoadCpUserFile`.** The
  prompt mentions it, and it would be more authoritative than assuming
  `/home/<user>`. It is not used because (a) it is a cPanel-internal module
  that is not available on a development box, so the module could not be
  tested at all, and (b) `home_root` is configurable, which covers the
  non-default case. If your server uses a non-`/home` home root, set
  `home_root=` in `hooks.conf`.
- **Registering the hook events with cPanel.** Installing a script at the
  documented path is the mechanism; no `register_hooks` call is made. If your
  cPanel version requires explicit registration, that is a gap.

## Security notes

- **Username validation.** `^[a-zA-Z0-9_.-]+$` plus explicit rejection of `.`,
  `..`, and leading `-`/`.`. The regex alone would accept `..`, which is
  exactly the traversal being defended against.
- **Discovered document roots are untrusted.** The per-account userdata cache
  is writable by the hosting user, so a customer could write
  `documentroot: /etc` and make Pillar watch the whole system. Every
  discovered path must be absolute, free of `..`, and inside the account home,
  or it is dropped. Covered by a test.
- **The token is never logged.** `redact()` strips the configured token,
  `Bearer ...` headers and `token=`/`api_token=`/`auth-key=` parameters. It is
  applied to every error string and every log line.
- **State files are per-account JSON** in `/var/lib/pillar/hooks`, written via
  a temp file + `rename` so a crash cannot leave a half-written file.

## State and idempotency

`/var/lib/pillar/hooks/<user>.json` records which accounts are registered:

```json
{"user":"alice","roots":["/home/alice/public_html"],"registered_at":"2026-11-28T00:00:00Z","version":"0.1.0"}
```

- Registering twice rewrites the same file — no duplicates, no growth.
- A **failed** register leaves no state file, so the account is retried on the
  next lifecycle event rather than being silently marked as done.
- `prekillacct` unregisters while the home directory still exists, so the agent
  can drop its inotify handles before the tree is deleted.
- `postkillacct` retries the unregister only if a state file is still present,
  then removes it unconditionally — a re-created account of the same name
  starts clean.

## Tests

```sh
cd cpanel/hooks
perl -c lib/PillarHooks.pm
perl tests/test_pillar_hooks.pl
sh -n install.sh
sh -n uninstall.sh
```

`HTTP::Tiny` is injected via `PillarHooks::configure(http => $mock)`, so the
tests never touch the network. The fake `/home` tree is built in
`tests/.tmp-<pid>/` and removed at the end.

## Design decisions

- **`logmsg()` not `log()`.** `log` collides with `CORE::log`; a forward
  declaration does not win, so the function is named `logmsg`.
- **`syslog` is a configurable option.** Default on. Tests force it off so the
  file fallback is exercised deterministically.
- **`rename_account()` removes the old state file even if the agent call
  fails.** A stale record for a deleted account is worse than a missing one,
  and `postkillacct` never fires for a rename.
- **`postunsuspendacct` re-registers if the account is unknown.** This is the
  recovery path for an account created while the agent was down.
- **`DESTDIR` support in the installers.** Standard packaging convention, and
  it is what made the conflict/backup logic testable without a cPanel server.
- **`postmodifyacct` ignores non-rename modifications.** Re-registering on
  every quota or theme change would churn inotify watches for no benefit.
