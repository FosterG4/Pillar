# Pillar Hub — client-side operations

Every Pillar server gets its threat intel from a **Pillar Hub**. There is no
standalone feed mode: a cPanel server holds no abuse.ch or OTX credentials, polls
no upstream, and makes no outbound request except to the hub.

Read [ECOSYSTEM.md](ECOSYSTEM.md) first — it explains which repo owns what. This
page is the operator procedure for the client half: the settings, what "stale"
means, how to confirm the hub is working, what a hub outage does to a server,
and how to upgrade a server that still runs the old feed mode.

> The hub itself lives in a separate repo (`Pillar-Hub`). Its operator guide
> covers collecting, the QA gate, signing and publishing.

## Why there is only one source

The hub fetches and curates the data once; every server verifies and installs the
same signed snapshot. That means:

- no feed credentials on a cPanel server — the hub holds them;
- every server sees the same indicators at the same time, so two servers cannot
  disagree about whether a file is malicious;
- **withdrawals propagate.** A hash that turns out to be a false positive is
  removed by the next snapshot instead of being flagged until each server's own
  cache expires.

The modes are not a switch because a switch is a way to silently keep the old
behaviour. A server with no hub configured fails loudly at sync time (see below)
rather than quietly syncing nothing.

## Settings

All are `PILLAR_*` and belong in `/etc/pillar/pillar.env`
(`0640 root:pillar`).

| Setting | Default | Meaning |
|---|---|---|
| `PILLAR_HUB_URL` | *(empty)* | Base URL of the published web root, e.g. `https://hub.example.net/pillar/`. **Required.** |
| `PILLAR_HUB_PUBKEYS` | *(empty)* | Comma-separated **base64 ed25519 public keys**. **Required.** This is the rotation mechanism |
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
PILLAR_HUB_URL=https://hub.example.net/pillar/
PILLAR_HUB_PUBKEYS=MCowBQYDK2VwAyEA...=
PILLAR_HUB_CHANNEL=stable
```

## Failing loudly

Nothing is validated in `Settings`, because `pillar scan`, `pillar watch`, the
API and the cPanel hooks all build it and must keep working on a server whose
hub settings are missing or wrong. Detection never depends on intel being
available — heuristics and YARA still flag a webshell with no intel at all.

The failure is where intel is actually needed:

- `pillar intel sync` exits **non-zero** and names the missing setting
  (`PILLAR_HUB_URL is required`, or
  `PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data`), so
  `pillar-intel.service` shows as failed instead of quietly doing nothing;
- a **malformed** public key is an error, not a warning that continues;
- `deploy/install.sh` refuses to finish without both settings.

There is no skip option and no "legacy" mode. The deploy test suite uses
`PILLAR_INSTALL_ALLOW_NO_HUB=1`, which exists only for the test harness and
prints a warning if anyone sets it.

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
   uncompressed size and rule count, paths flattened, `..`, absolute members and
   symlinks refused.
6. **Stage, then swap.** The previous snapshot is kept for rollback.
7. Import indicators with their **original source** preserved (`malwarebazaar`,
   `urlhaus`, ...), apply withdrawals, record each artifact.
8. Install the WAF rules, ML model and YARA pack, then reload the in-process
   engines so the change takes effect without a restart.

**The YARA rules directory is replaced, not appended to.** After a sync it
contains exactly the snapshot's rules. This matters: `YaraEngine` compiles every
`*.yar` in that directory, so an append-only install would keep a rule the hub
withdrew (a false positive, a denylisted upstream rule) running on every client
forever. The swap is staged and atomic, so a reader never sees a mixed
directory, and a failed extraction leaves the previous rules untouched.

## Hot reload

A published rule change reaches a **running** agent. The YARA engine and the WAF
rule holder expose `reload()`, called after a successful swap. The scanner also
reloads its rules periodically (`RULES_RELOAD_SECONDS`), so a rule file edited by
hand is picked up too.

For the request path, point the C extension at the bundle's line-format rules:

```ini
pillar_waf.rules_path = /var/lib/pillar/waf-rules/pillar.rules
```

The extension reloads that file when its inode or mtime changes; no PHP restart
is needed. See `waf/ext/README.md`.

## What "stale" means

`pillar intel status` reports the installed snapshot's age and staleness (the
`hub_health` block), and the WHM Threat intel page shows the same. Past
`PILLAR_HUB_MAX_STALE_HOURS` the snapshot is **stale**:

```json
"hub_health": {"installed": true, "stale": false, "version": 12, "age_hours": 3.4}
```

Stale is a **warning, not a failure**. Scanning, the WAF and quarantine keep
working with the intel already on disk — it is simply old. This is deliberate:
an unreachable hub must never stop a server from protecting itself or from
serving pages.

## Confirming it works

```sh
# 1. is the hub configured, and how old is the snapshot?
sudo -u pillar /opt/pillar/venv/bin/pillar intel status

# 2. force a sync and read the result
sudo -u pillar /opt/pillar/venv/bin/pillar intel sync

# 3. what is installed?
curl -s -H "Authorization: Bearer $PILLAR_API_TOKEN" \
     http://127.0.0.1:8410/api/v1/intel | jq
```

A healthy sync logs the snapshot version it installed. `-1` in the output, or a
`hub sync failed` warning, means the hub was unreachable or the bundle was
rejected — the log line names which, and never contains the token or a key.

The most common first-run failure is a **mismatched key**: `PILLAR_HUB_PUBKEYS`
must be the public half of the key the hub signed with. The second is the URL
pointing at the repository root instead of the published web root, so
`channels/stable.json` 404s.

## Upgrading a server that ran the old standalone feed mode

Order matters: **point the server at the hub before upgrading**, so it never
runs a version whose only intel source was just deleted.

1. On the hub, make sure a snapshot is published and the public key is known.
2. On the server, add `PILLAR_HUB_URL` and `PILLAR_HUB_PUBKEYS` to
   `/etc/pillar/pillar.env`.
3. Upgrade Pillar.
4. Run `pillar intel sync` once and confirm it installs a snapshot.
5. Delete the now-dead lines from `/etc/pillar/pillar.env`:
   `PILLAR_MALWAREBAZAAR_AUTH_KEY`, `PILLAR_OTX_API_KEY`,
   `PILLAR_INTEL_SOURCE`, and any `PILLAR_YARAIFY_*`, `PILLAR_URLHAUS_*`,
   `PILLAR_MB_*` you had set. They are ignored, but they are dead weight and
   one of them is a secret worth removing from the disk.

The upgrade performs the cleanup itself on the **first successful sync** —
never before, because deleting legacy data before a verified replacement is
installed could leave a server with no rules:

- `sync_state` and `feed_files` rows for the removed feeds are dropped, so
  `/status` and the WHM page stop showing feeds that will never update again;
- the legacy `feeds/` directory is removed;
- the YARA rules directory is replaced with the snapshot's rules, which is what
  deletes the old YARAify pack.

It is idempotent and logged. It does **not** delete cached indicators by source:
withdrawals are driven by the signed manifest and are already precise.

## Testing the failure paths on purpose

These are worth running once on a staging server, because each one is invisible
until it happens:

| Change | Expected |
|---|---|
| Corrupt a byte in `manifest.json` | bundle rejected, previous snapshot stays |
| Publish an older version | rollback rejected |
| Point `PILLAR_HUB_URL` at a dead host | sync reports `-1`, scanning unaffected |
| Remove a key from `PILLAR_HUB_PUBKEYS` | bundle rejected (no trusted key) |
| Leave the server offline for > `MAX_STALE_HOURS` | health says "stale", nothing breaks |
| Unset `PILLAR_HUB_URL` entirely | `pillar intel sync` exits non-zero naming it; scanning still works |
