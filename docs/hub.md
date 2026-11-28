# Pillar Hub — client-side operations

Pillar can take its threat intel from a central **hub** instead of polling
abuse.ch from every server. This page documents the client half: the settings,
what "stale" means, how to confirm the hub is working, and what a hub outage
does to a server (short version: nothing that matters).

> The hub itself lives in a separate repo (`Pillar-Hub`). Its operator guide
> covers publishing and the QA gate. This page is only about the server that
> **consumes** a hub.

## Why hub mode exists

In `standalone` mode each server independently fetches MalwareBazaar and OTX.
That has three problems on a fleet:

- every server needs its own abuse.ch and OTX credentials;
- the same indicators arrive at different times on different servers, so two
  servers can disagree about whether a file is malicious;
- you cannot withdraw a bad indicator. If a hash turns out to be a false
  positive, every server keeps flagging it until its own cache expires.

Hub mode fixes all three: one place fetches, measures and signs; every server
verifies and installs the same bundle. Withdrawals propagate, because each
snapshot is a full statement of what the intel *is*.

## The two modes

| `PILLAR_INTEL_SOURCE` | Behaviour |
|---|---|
| `standalone` (default) | The abuse.ch and OTX clients run on this server. Nothing about this mode changed. |
| `hub` | The standalone clients are **not constructed**. Only the hub client syncs. |

The modes are exclusive on purpose. Running both would let a local abuse.ch
fetch silently overwrite a hub-managed indicator, and then the WHM feed-health
page would report a state that does not exist.

`hub` with no `PILLAR_HUB_URL` or no pinned key is **disabled, not half-enabled**:
`Settings.hub_enabled` is false, no hub client is built, and the scheduler
reports the gap rather than pretending to sync.

## Settings

All are `PILLAR_*` and belong in `/etc/pillar/pillar.env`
(`0640 root:pillar`).

| Setting | Default | Meaning |
|---|---|---|
| `PILLAR_INTEL_SOURCE` | `standalone` | `standalone` or `hub` |
| `PILLAR_HUB_URL` | *(empty)* | Base URL of the published web root, e.g. `https://hub.example.net/pillar/` |
| `PILLAR_HUB_PUBKEYS` | *(empty)* | Comma-separated **base64 ed25519 public keys**. This is the rotation mechanism |
| `PILLAR_HUB_CHANNEL` | `stable` | `stable` or `canary` |
| `PILLAR_HUB_TOKEN` | *(empty)* | Optional bearer token if the hub requires auth (`SecretStr`; never logged) |
| `PILLAR_HUB_INTERVAL_MINUTES` | `15` | Minimum minutes between syncs (`ge=5`) |
| `PILLAR_HUB_MAX_STALE_HOURS` | `72` | Past this, health reports "stale" (`ge=1`) |

`PILLAR_HUB_PUBKEYS` is the security boundary. A bundle that does not verify
against one of these keys is discarded **before any field in it is read** — the
signature is checked first, then the schema. Adding a second key and
republishing lets you rotate without a flag day; removing the old key once
clients have caught up completes the rotation.

```sh
# /etc/pillar/pillar.env
PILLAR_INTEL_SOURCE=hub
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=MCowBQYDK2VwAyEA...=
PILLAR_HUB_CHANNEL=stable
```

In hub mode the MalwareBazaar and OTX keys may be left empty. That is the point:
one server holds those credentials, not the fleet.

## What a sync does

1. `GET channels/<channel>.json` with `If-None-Match`. A `304` means nothing
   changed — the sync ends immediately and costs one request.
2. Fetch `manifest.json` and `manifest.sig`.
3. **Verify the signature** against the pinned keys. Only then interpret fields.
4. Check acceptance: rollback, expiry, unknown schema, and whether
   `min_client_version` is newer than this client. Any of those rejects the
   bundle and keeps whatever is installed.
5. Download each part into `<state_dir>/hub/staging/v<N>/`, checking size and
   SHA-256 against the manifest. YARA archives are treated as hostile: caps on
   uncompressed size and rule count, paths flattened, `..`, absolute members
   and symlinks refused.
6. **Stage, then swap.** The new YARA and rules directories are built
   completely, then renamed into place. The previous snapshot is kept.
7. Import indicators with their **original source** preserved, apply
   withdrawals, record each artifact with `record_feed_file(...)`.
8. Reload the in-process engines so the change takes effect without a restart.

Because the swap is a rename and the previous snapshot is retained, a sync that
fails at any step leaves the last good intel active. `sync()` never raises; a
failure returns `-1` and logs a redacted warning.

## Hot reload

A published rule change reaches a **running** agent. The YARA engine and the WAF
rule holder expose `reload()`, called after a successful swap. The scanner also
reloads its rules periodically (`RULES_RELOAD_SECONDS`), so a rule file edited
by hand is picked up too.

For the request path, point the C extension at the bundle's line-format rules:

```ini
pillar_waf.rules_path = /var/lib/pillar/waf-rules/pillar.rules
```

The extension reloads that file when it changes inode or mtime; no PHP restart is
needed. See `waf/ext/README.md`.

## What "stale" means

`pillar intel status` and `GET /api/v1/intel` report the age of the installed
snapshot. Past `PILLAR_HUB_MAX_STALE_HOURS` the status is **stale**: the WHM
Threat intel page says so, and `pillar intel status` exits non-zero.

Stale is a **warning, not a failure**. Scanning, the WAF and quarantine keep
working with the intel already on disk — it is simply old. This is deliberate:
an unreachable hub must never stop a server from protecting itself or from
serving pages.

## Confirming it works

```sh
# 1. does the client see hub mode?
sudo -u pillar /opt/pillar/venv/bin/pillar intel status

# 2. force a sync and read the result
sudo -u pillar /opt/pillar/venv/bin/pillar intel sync

# 3. what is installed?
curl -s -H "Authorization: Bearer $PILLAR_API_TOKEN" \
     http://127.0.0.1:8410/api/v1/intel | jq
```

A healthy sync logs the snapshot version it installed. `-1` in the exit code, or
a `hub sync failed` warning, means the hub was unreachable or the bundle was
rejected — the log line names which, and never contains the token or a key.

The most common first-run failure is a **mismatched key**: `PILLAR_HUB_PUBKEYS`
must be the public half of the key the hub signed with. The second is the URL
pointing at the repository root instead of the published web root, so
`channels/stable.json` 404s.

## Testing the failure paths on purpose

These are worth running once on a staging server, because each one is invisible
until it happens:

| Change | Expected |
|---|---|
| Corrupt a byte in `manifest.json` | bundle rejected, previous snapshot stays |
| Publish an older version | rollback rejected by `check_acceptance` |
| Point `PILLAR_HUB_URL` at a dead host | sync returns `-1`, scanning unaffected |
| Remove the key from `PILLAR_HUB_PUBKEYS` | bundle rejected (no trusted key) |
| Leave the server offline for > `MAX_STALE_HOURS` | health says "stale", nothing breaks |

## Relationship to the standalone feeds

`standalone` and `hub` install intel into the same cache with the same
provenance rules, so everything downstream — the scanners, the WHM pages, the
`counts_by_source()` health numbers — works identically in both modes. Switching
mode does not require wiping the cache, and switching back to `standalone` simply
resumes the local clients.
