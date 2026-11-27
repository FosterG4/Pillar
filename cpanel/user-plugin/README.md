# Pillar — cPanel end-user plugin

The "Pillar Security" icon a hosting **customer** sees in their own cPanel. It
shows only that account's data: their scan findings, their quarantined files,
and WAF blocks against their own domains.

## What the customer sees

| Page | Content |
|---|---|
| Overview | Malicious/suspicious finding counts, quarantine count, a scan form |
| Findings | Their own findings: time, path, verdict, reasons |
| Quarantine | Their own quarantined files, with a Restore button |
| WAF blocks | Attacks blocked against their own domains |

## Security model

The agent filters results server-side by `owner` and `vhost`, but **this plugin
never trusts that**. Every record is re-checked against the calling account:

- `assert_own_path($path, $user)` is the single security boundary. It rejects
  relative paths, NUL and newline injection, any `..` component, and any path
  whose **symlink-resolved** form escapes `/home/<user>/`.
- `filter_own($records, $user)` drops any record whose `owner` differs from the
  caller or whose `original_path` fails `assert_own_path()`.
- `restore` and `scan` are **POST-only** with a CSRF token, and both call
  `assert_own_path` before touching the agent.
- The API token is never rendered and never logged: every error string passes
  through `redact()`.

The test suite covers the cross-account cases explicitly, including a symlink
that points outside the home directory.

## Install

```sh
# as root on the cPanel server
sh install.sh
```

Then set the API token:

```sh
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
vi /etc/pillar/user.conf      # api_token=<the value>
```

Finally make sure the account's feature list includes `pillar_security`
(WHM → Packages → Feature Manager), or the icon will not appear.

Uninstall:

```sh
sh uninstall.sh            # keeps /etc/pillar/user.conf
sh uninstall.sh --purge    # removes it too
```

## Files installed

| Source | Destination |
|---|---|
| `cpanel/addon_pillar/pillar.cgi` | `/usr/local/cpanel/base/3rdparty/pillar/pillar.cgi` |
| `cpanel/addon_pillar/PillarUser.pm` | `/usr/local/cpanel/base/3rdparty/pillar/PillarUser.pm` |
| `cpanel/addon_pillar/templates/*.tmpl` | `/usr/local/cpanel/base/3rdparty/pillar/templates/` |
| `dynamicui/pillar.conf` | `/usr/local/cpanel/base/frontend/jupiter/dynamicui/dynamicui_pillar.conf` |
| `pillar_user.conf` | `/etc/pillar/user.conf` (mode 0600, never overwritten) |

## Configuration

`/etc/pillar/user.conf`:

```ini
api_url=http://127.0.0.1:8410
api_token=
timeout=5
```

Environment variables `PILLAR_API_URL` and `PILLAR_API_TOKEN` override the file.

## Agent endpoints used

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Agent liveness banner |
| GET | `/findings?owner=<user>&limit=N` | The account's findings |
| GET | `/quarantine?owner=<user>` | The account's quarantined files |
| POST | `/quarantine/{id}/restore` | Restore one file |
| GET | `/waf/events?vhost=<domain>&limit=N` | WAF blocks for one domain |
| POST | `/scan` | Scan a path inside the home directory |

## Template rendering

The plugin uses `Cpanel::Template` when it is available. When it is not
(development, or a stripped install) it falls back to a small built-in renderer
that supports the subset the templates use: `[% name %]`, `[% a.b %]`,
`[% IF %]/[% ELSE %]/[% END %]` and `[% FOREACH x IN list %]`, nestable.

The fallback is a real parser, not a regex: nested `IF` blocks make a
non-greedy "first `END`" match wrong, which is exactly the bug the first
implementation had.

## Tests

```sh
perl -c cpanel/addon_pillar/PillarUser.pm
perl -c cpanel/addon_pillar/pillar.cgi
perl tests/test_pillar_user_pm.pl
```

54 assertions, core Perl only (`Test::More`, `HTTP::Tiny`, `JSON::PP`), no
network access — `HTTP::Tiny` is replaced by a local mock.

## Requirements

- cPanel with the Jupiter theme
- Perl 5.10+ with core modules only (`HTTP::Tiny`, `JSON::PP`, `File::Temp`)
- The Pillar agent reachable at `api_url`
