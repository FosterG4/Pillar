# Pillar — WHM admin plugin

The server-wide dashboard a hosting **admin** uses: findings across all
accounts, the quarantine browser, threat-intel feed health, and ML model status.

## Pages

| Page | Content |
|---|---|
| Overview | Agent health, finding counts by verdict, intel indicator counts, ML status |
| Findings | All findings: time, path, verdict, reasons, SHA-256, scan type |
| Quarantine | All quarantined files, with a Restore button per row |
| Intel | Per-feed sync state and downloaded artifacts (path, size, items, fetched) |
| ML | Active thresholds, supervised model metadata, baseline site list |

## Install

```sh
# as root on the cPanel server
sh install.sh
```

Then set the API token in `/etc/pillar/whm.conf`:

```sh
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
vi /etc/pillar/whm.conf      # api_token=<the value>
```

Uninstall:

```sh
sh uninstall.sh            # keeps /etc/pillar/whm.conf
sh uninstall.sh --purge    # removes it too
```

## Files installed

| Source | Destination |
|---|---|
| `whostmgr/docroot/cgi/addon_pillar/pillar.cgi` | `/usr/local/cpanel/whostmgr/docroot/cgi/addon_pillar/pillar.cgi` |
| `whostmgr/docroot/cgi/addon_pillar/Pillar.pm` | same directory |
| `whostmgr/docroot/cgi/addon_pillar/templates/*.tmpl` | same directory, `templates/` |
| `pillar_whm.conf` | `/etc/pillar/whm.conf` (mode 0600, never overwritten) |

## Configuration

`/etc/pillar/whm.conf`:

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
| GET | `/status` | Aggregate counts for the overview |
| GET | `/findings?limit=N&verdict=V` | Findings table |
| GET | `/quarantine?include_restored=false` | Quarantine browser |
| POST | `/quarantine/{id}/restore` | Restore one file |
| GET | `/intel` | Feed sync state and artifacts |
| GET | `/waf/events?limit=N` | WAF event log |
| GET | `/ml/status` | Thresholds, model metadata, baselines |
| POST | `/scan` | Trigger a scan |

## Security notes

- The API token is never rendered and never logged: every error string passes
  through `redact()`.
- All API data rendered into templates is HTML-escaped — findings contain
  attacker-controlled file paths and reasons.
- `restore` is POST-only with a confirm step and a CSRF token check when
  `Cpanel::Security::Authz` is available.
- A network failure renders a friendly "agent unreachable" banner rather than a
  500, so the WHM UI stays usable when the agent is down.

## Template rendering

Uses `Cpanel::Template` when available, with a built-in fallback renderer for
development. The fallback supports `[% name %]`, `[% a.b %]`,
`[% IF %]/[% ELSE %]/[% END %]` and `[% FOREACH x IN list %]`, nestable.

## Tests

```sh
perl -c Pillar.pm
perl -c whostmgr/docroot/cgi/addon_pillar/Pillar.pm
perl -c whostmgr/docroot/cgi/addon_pillar/pillar.cgi
perl tests/test_pillar_pm.pl
```

23 test groups, core Perl only, no network access — `HTTP::Tiny` is replaced by
a local mock.

`Pillar.pm` at the plugin root is a thin loader that `require`s the real module
under `whostmgr/docroot/cgi/addon_pillar/`, so there is exactly one
implementation and the tested file is the deployed file.

## Requirements

- cPanel/WHM with the Jupiter theme
- Perl 5.10+ with core modules only (`HTTP::Tiny`, `JSON::PP`, `File::Temp`)
- The Pillar agent reachable at `api_url`
