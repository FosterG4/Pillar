# How Pillar works

A complete description of what Pillar does, where its data comes from, and how
every part fits together.

---

## 1. What Pillar is

Pillar is a **self-hosted security platform for cPanel hosting servers**. It
does two jobs:

1. **Antimalware** — finds malicious files on the server (webshells, backdoors,
   injected code, SEO spam) and removes them.
2. **WAF / RASP** — blocks attacks against hosted websites *while the request is
   being processed*, before the application sees it.

It is built for the specific shape of a shared-hosting box: hundreds of accounts
under `/home`, PHP running under FPM, cPanel managing the accounts, and no
budget for a commercial per-site licence.

### Why not just ClamAV

ClamAV is a file scanner. It does not know that `/home/alice/public_html/x.php`
is a webshell written 30 seconds ago, it cannot block a SQL injection in flight,
and it cannot tell you which cPanel account owns a finding. Pillar adds:

- **Real-time** detection (inotify), not just scheduled scans
- **PHP-aware** detection (YARA rules for webshell patterns, behaviour
  heuristics for obfuscation chains)
- **In-process blocking** (a PHP sensor and a C extension)
- **Per-account attribution** and remediation
- **Machine learning** for payloads no signature covers

---

## 2. The big picture

```
      ┌──────────────────────────────────────────────────────────────────────────────┐
      │  UPSTREAM FEEDS — only the hub talks to these                                │
      │  abuse.ch (MalwareBazaar · URLhaus · YARAify) · AlienVault OTX               │
      └─────────────────────────────────────────┬────────────────────────────────────┘
                                                │  no feed key on a cPanel server,
                                                │  no upstream request from a client
                                                ▼
      ┌──────────────────────────────────────────────────────────────────────────────┐
      │  PILLAR HUB — one server of its own, a separate repo                         │
      │  collect → curate → QA gate on a benign corpus → sign offline                │
      │  → publish immutable versioned snapshots as static files                     │
      └─────────────────────────────────────────┬────────────────────────────────────┘
                                                │  HTTPS, static files only: the channel
                                                │  pointer first, then the snapshot itself
                                                ▼
      ┌──────────────────────────────────────────────────────────────────────────────┐
      │  PILLAR AGENT — this repo, one per cPanel server                             │
      │  channel pointer (If-None-Match) → manifest + manifest.sig                   │
      │  → verify the signature BEFORE reading any field                             │
      │  → check_acceptance → stage parts, checking size + SHA-256                   │
      │  → atomic swap → import → install WAF/ML/YARA → go live                      │
      └──────────┬────────────────────────────┬────────────────────────────┬─────────┘
                 ▼                            ▼                            ▼
      ┌────────────────────┐      ┌──────────────────────┐    ┌────────────────────────┐
      │ INTEL CACHE        │      │ FILE SCANNER         │    │ WAF / RASP             │
      │ SQLite             │      │ bloom → hash →       │    │ rules + 2 ML           │
      │ indicators         │      │ YARA → heuristics    │    │ models, live           │
      └──────────┴─────────┘      └───────────┴──────────┘    └────────────┴───────────┘
                 ▼                            ▼                            ▼
      ┌────────────────────┐      ┌──────────────────────┐    ┌────────────────────────┐
      │ REMEDIATION        │      │ PHP sensor 4A        │    │ REST API               │
      │ quarantine · clean │      │ C extension 4B       │    │ 127.0.0.1:8410         │
      │ · WordPress · cron │      │ auto_prepend_file    │    │ cPanel/WHM (Perl)      │
      └────────────────────┘      └──────────────────────┘    └────────────────────────┘
```

Data flows one way: the hub publishes, the client pulls. A Pillar server holds
the hub's **public** key and the data it downloaded. It holds no feed
credential, and it sends nothing back.

Three entry points, one shared core:

| Entry point | Who uses it | What it does |
|---|---|---|
| `pillar` CLI | admins, cron, systemd | scan, watch, intel sync, remediate, ML training |
| REST API | PHP sensor, cPanel plugins | the same operations over HTTP |
| PHP sensor / C extension | every web request | inspect and block in-process |

---

## 3. Where the data comes from

There is one answer, and only one: a **Pillar Hub**.

A hub is a separate server in a separate repository. It collects from the
upstream feeds (abuse.ch — MalwareBazaar, URLhaus, YARAify — and AlienVault OTX),
curates what it collected, runs a QA gate against a corpus of known-benign files,
signs the result with a key that never exists on a cPanel server, and publishes
immutable versioned snapshots as static files.

This repository is the **client**. It fetches a snapshot, verifies it, installs
it, and uses it to scan files and score requests. It never fetches from an
upstream feed, and it holds no feed credential.

| | Pillar Hub | Pillar (this repo) |
|---|---|---|
| Job | collect, curate, gate, sign, publish | verify, install, scan, block, quarantine |
| Runs on | one server of its own | every cPanel server |
| Holds | feed API keys, the offline signing key | the hub's **public** key, the downloaded data |
| Never | scans customer files | fetches from upstream feeds |

There is no standalone feed mode. It was removed deliberately rather than
disabled: two code paths wrote the same cache and could disagree, and a cPanel
server holding feed credentials is a cPanel server that can leak them. So there
is no mode switch, no `legacy` flag, no per-server feed key, and no way to skip
the verification step. `pillar/intel/` contains four modules — `__init__.py`,
`cache.py`, `hub.py`, `scheduler.py` — and the scheduler has exactly one job,
named `hub`.

`cryptography` and `zstandard` are hard dependencies for the same reason: nothing
can be verified or unpacked without them. They used to be an optional `hub`
extra, and an install that skipped the extra synced nothing while looking
healthy.

### 3.1 What a snapshot contains

A **snapshot** is an immutable directory named `v<version>-<UTC timestamp>`, for
example `v000042-20261128T093000Z`. Every publish creates a new one; nothing is
edited in place.

| File | What it is |
|---|---|
| `manifest.json` | The signed description of the snapshot: schema version, snapshot version, `created_at`, `expires_at`, channel, `min_client_version`, the previous version, the part list (file, size, SHA-256, item count), the `sources` map and the QA block |
| `manifest.sig` | A detached **raw 64-byte ed25519 signature over the exact bytes of `manifest.json`** |
| `hashes.sha256.bin.zst` | The SHA-256 set as sorted 32-byte digests — no text and no per-hash metadata |
| `hashes.sha1` / `hashes.md5` parts | Optional, same binary format, 20 and 16 bytes per digest |
| `iocs.jsonl.zst` | One JSON record per line for the non-hash indicators (IPv4, domain, hostname, URL), each carrying its own source |
| `yara-rules.tar.zst` | The YARA pack, installed as a whole directory rather than merged |
| `waf-rules.json` | The WAF rule pack in the agent's JSON format |
| `waf-rules.txt` | The same rules in the C extension's line format (`id|severity|sources|pattern`) |
| `ml-supervised.json` | The seed supervised ML model: hashed n-gram weights and metadata |

`manifest.json` is **closed**: unknown top-level fields, unknown part keys and an
unknown schema are rejected rather than ignored, so a future hub cannot smuggle
semantics past an older client. `expires_at` is mandatory, and every part named
in the manifest must be present.

One file in this repository is shared with the hub repository rather than
implemented twice: `pillar_common/bundle.py`. The two copies are **byte-identical
on purpose** — it is the definition of the format, and it is what makes "the hub
writes it, the client reads it" one piece of code instead of two that agree by
accident. Change it in one repo and copy it to the other in the same change.

### 3.2 The channel pointer

The one mutable object the hub serves is the channel pointer:

```json
{"latest": 42, "manifest": "snapshots/v000042-20261128T093000Z/manifest.json"}
```

`channels/stable.json` and `channels/canary.json` are the two channels. `stable`
is the default; `canary` exists so a server can take a publish before it is
promoted.

The pointer is **written last**. A snapshot directory is uploaded in full before
the channel file mentions it, so a client can never follow a pointer to a
half-written snapshot; the worst case is that it keeps seeing the previous one
for a little longer.

### 3.3 The sync sequence

`pillar intel sync` — run by `pillar-intel.timer` every 15 minutes, or by hand —
does one pass:

```
1. GET channels/<channel>.json with If-None-Match: <last ETag>.
   304 Not Modified means nothing changed: done, one request, no download.
2. GET snapshots/<name>/manifest.json and snapshots/<name>/manifest.sig.
3. VERIFY THE SIGNATURE before reading a single field of the manifest. A bundle
   that does not verify is discarded, not parsed "carefully".
4. check_acceptance(): rollback (a version not newer than the installed one),
   expiry, unknown schema, and min_client_version newer than this build. Any of
   these rejects the whole bundle and keeps what is installed.
5. Download each part into <state_dir>/hub/staging/<name>/, checking the size
   and SHA-256 the manifest recorded for it as the bytes land.
6. Re-verify the staged directory as a whole: signature plus every part.
7. Rename the staged directory into snapshots/<name>, then repoint the active
   pointer — a small text file, replaced atomically.
8. Import the indicators; install the WAF rules, the ML model and the YARA pack
   where the agent reads them, and record each artifact so the intel pages show
   what is installed.
9. Purge state left by the removed feed mode (idempotent, a no-op after the
   first success) and prune old snapshots, keeping the last three besides the
   active one.
```

Steps 3 and 5 are the ones that carry the security property. Verification is
ordered deliberately:

- **Signature before parse.** The ed25519 check runs over the raw manifest bytes
  first, so a forged manifest never reaches the parser. Fields are read only
  after a pinned key has proved the publisher wrote them.
- **Part hashes before use.** Each part is checked against the SHA-256 recorded
  *inside the already-verified manifest*, so a tampered part is caught even
  though it arrived as an ordinary HTTP response body.
- **Pinned keys, more than one allowed.** `PILLAR_HUB_PUBKEYS` is a
  comma-separated list of base64 ed25519 public keys; a snapshot signed by any
  one of them is accepted. That is the rotation mechanism: add the new key,
  publish, then remove the old one once servers have caught up. There is no flag
  day and no fork in the code.

**Staging, then swap.** Nothing is written into the live locations while it is
being downloaded. A sync that dies in the middle leaves a staging directory
behind (the next sync deletes it) and the previous snapshot still active; there
is no state where half of the new data and half of the old are both installed.
The active pointer is a text file rather than a symlink, so the swap works on
filesystems without symlink support too.

A running agent does not need a restart to use the new data. `pillar watch`
re-reads its rule directory every 60 seconds and the scanner rebuilds its hash
lookup on a short TTL, so a withdrawn hash or a published rule change takes
effect on its own. The hub client also takes an optional activation callback —
`on_activate`, called with the newly active snapshot directory after the swap —
so a long-lived process can reload the moment a snapshot lands instead of waiting
for its next tick.

The whole configuration is six settings in `/etc/pillar/pillar.env`:

| Setting | Default | Meaning |
|---|---|---|
| `PILLAR_HUB_URL` | *(empty)* | Base URL of the hub's published web root. **Required** |
| `PILLAR_HUB_PUBKEYS` | *(empty)* | Comma-separated base64 ed25519 public keys. **Required** |
| `PILLAR_HUB_CHANNEL` | `stable` | Which channel pointer to follow: `stable` or `canary` |
| `PILLAR_HUB_TOKEN` | *(empty)* | Optional bearer token, if the hub requires auth |
| `PILLAR_HUB_INTERVAL_MINUTES` | `15` | Minimum minutes between syncs |
| `PILLAR_HUB_MAX_STALE_HOURS` | `72` | Past this age the snapshot is reported stale |

### 3.4 Provenance is preserved

Each indicator is stored with the name of the **feed it originally came from** —
`malwarebazaar`, `urlhaus`, `yaraify`, `otx` — not relabelled `hub`.

This is not cosmetic. `pillar intel status`, `GET /api/v1/intel` and the WHM
Threat intel page report counts per source, and an operator asking "did the
MalwareBazaar half of the snapshot stop arriving?" needs those numbers to be
true. It also keeps withdrawals precise: a hash removed by one feed is deleted
for that source only, so a takedown cannot drop a digest another feed still
publishes.

Withdrawals are computed as a **set difference**, not by timestamp. For every
source the snapshot mentions, the `(value, itype)` pairs it carries are
subtracted from what is cached for that source and the difference is deleted.
Comparing timestamps fails when two syncs land inside the same clock second, and
it fails silently.

A source the manifest names but the snapshot no longer carries anything for is a
complete withdrawal for that source. That is how a false positive the hub pulled
stops being flagged on every client, instead of surviving until each local cache
happens to expire.

### 3.5 Fair use, and the consent requirement

The upstream feeds are the hub's problem, not the client's — but their terms
still bind what a client installs:

- abuse.ch data is free under the
  [Fair Use Principles](https://abuse.ch/terms-of-use/#principles): free for
  **not-for-profit** use within query/export volume limits.
- **Commercial** use of MalwareBazaar, URLhaus and ThreatFox may require a
  Spamhaus subscription.
- **The data must not be used to train AI models without written consent.**

Upstream fetch intervals belong to the hub, because the hub is the process making
the requests. A cPanel server has no per-feed cadence to tune and no key to leak.

### 3.5.1 Using abuse.ch data for AI training — the consent requirement

This is a hard legal constraint, not a suggestion. The abuse.ch terms say the
data may not be used to train AI models **without written consent from abuse.ch**.
Pillar is built so that the default path is compliant and the non-compliant path
is impossible by accident.

**What Pillar does by default (compliant):**

| Activity | Uses abuse.ch data? | Status |
|---|---|---|
| Hash lookup during a scan | Yes — reads the indicator table | Allowed: operational use, not training |
| YARA matching | Yes — reads the rule pack | Allowed: operational use |
| URL/domain blocklist | Yes | Allowed: operational use |
| **Training the supervised model** | **No** | The seed model is built **by the hub** from an **embedded, hand-written corpus** of synthetic benign and malicious strings. No abuse.ch data is involved. The client keeps the same seed as a fallback for a server that has no snapshot yet. |
| **Building a per-site baseline** | **No** | Learned only from that site's own live traffic. |
| **Training on your own labelled corpus** | **No** | `pillar waf ml train` reads a JSONL file you supply. |

So the ML features work fully without ever touching abuse.ch data for training.
That is why the seed model uses a hand-written corpus rather than, say, deriving
training data from MalwareBazaar samples.

**What would require written consent:**

- Feeding MalwareBazaar hashes, YARAify rules, or URLhaus URLs into a model as
  training data.
- Deriving features from abuse.ch samples (e.g. n-grams from the actual malware
  binaries).
- Using abuse.ch indicators as labels for a classifier.
- Any fine-tuning, embedding, or distillation step that reads abuse.ch data.

**How to request consent:**

1. Read the current terms at <https://abuse.ch/terms-of-use/#principles> — they
   can change, and the version in force is the one on the site.
2. Contact abuse.ch through the channels listed on that page (or via
   <https://auth.abuse.ch/>) describing: the intended use, the model type, whether
   the model will be shared or sold, and how the data will be stored.
3. Keep the written approval on file. If you are a commercial entity, abuse.ch may
   direct you to the Spamhaus commercial API instead.
4. Only then enable a training path that reads abuse.ch data.

**If you are unsure, do not do it.** The operational use (looking up a hash,
matching a YARA rule) is clearly permitted. Training is clearly restricted. The
grey area in between is not worth the risk without written approval.

**What neither repo will do for you:** there is no flag, environment variable, or
CLI option — on the hub or on the client — that trains a model on abuse.ch data.
Adding one would require the consent above, and it is deliberately absent from
both codebases.

### 3.6 The YARA rules directory is replaced, not appended to

After a sync, `<state_dir>/yara-rules/` contains **exactly** the snapshot's rules
and nothing else.

That guarantee is worth stating because the alternative was a real defect.
`YaraEngine` compiles every `*.yar` and `*.yara` file in that directory, so an
install that only ever added files would:

- keep running a rule the hub withdrew — a false positive, or an upstream rule
  the hub's denylist exists to exclude — on every client, forever;
- leave a server upgraded from the old feed mode carrying thousands of broad
  public rules the hub had already rejected for exactly the reason the denylist
  exists.

The install is a staged extract plus a directory swap:

```
1. extract the pack into <state_dir>/yara-rules.staging-<pid>/
2. rename <state_dir>/yara-rules/ to yara-rules.previous/
3. rename the staging directory into place
4. delete yara-rules.previous/
```

A reader therefore never sees a mixed or half-written directory, and **a failed
extraction leaves the previous rules untouched** — a bad snapshot cannot disarm a
working client. Extraction is also treated as hostile input: caps on uncompressed
size, member count and rule count, every member path validated (absolute paths,
drive letters, backslashes, `..`/empty/`.` components and Windows-reserved names
are refused), and the resolved target required to stay inside the extract root.
Dotfiles are skipped. A compromised hub must not be able to fill a client's disk or
write outside the rules directory.

**The built-in PHP/webshell rules are always merged in.** They are compiled
alongside whatever pack is on disk, never replaced by it — and they are compiled
as a **separate unit**, so a duplicate rule name or a malformed file inside a
third-party pack cannot discard them. A hub's public rule set is largely
Windows-PE malware; on a hosting server the rules that decide most findings are
the PHP webshell ones, and those must never be displaced.

### 3.7 Tiered third-party rules and rule origin

The pack is **not flat**: each source gets its own directory, and the snapshot
carries an `INDEX.json` describing it.

```
<state_dir>/yara-rules/
  INDEX.json                       # generated_at + one entry per source
  NOTICE.txt                       # attribution text
  <source_id>/<original path>.yar  # the rules themselves
```

`INDEX.json` is the only place the trust level lives, and it is read from the
**same directory** the rules were extracted into, so a stale index from an older
snapshot can never describe files that are no longer installed. Per source it
carries `id`, `ref` (pinned commit sha), `license`, `attribution`, `tier`
(`core`/`extended`) and the `sha256` + `rule_count` of every file.

Each file is compiled under the namespace `<source_id>/<basename>`. That key is
what comes back on `YaraMatch.namespace`, which makes it the transport for
`rule_source`: the engine maps namespace → source → tier/licence/attribution. It
also means two sources that both ship `php.yar` no longer collide — the old
code namespaced by file stem, so the second silently replaced the first.

| Tier | Meaning | What it may do |
|---|---|---|
| `core` | The hub measured zero benign-corpus hits for the source. | Clean/quarantine automatically, unchanged. |
| `extended` | Real upstream source, not proven clean. | **Reported only** by default (`PILLAR_RULES_EXTENDED_ACTION=report`). |
| `pillar_builtin` | Pillar's own rules; the **only** name that is trusted without an index entry. | `core`; always compiled. |
| *unknown* | A rule file whose namespace no index entry claims — a legacy flat pack with no `INDEX.json`, or a source the index dropped. | `extended` (report-only). Unknown provenance is never trusted. |

A **confirmed threat-intel hash always outranks rule provenance**: an exact hash
hit is its own evidence, so it is never downgraded because an `extended` rule
also matched. Loading is fail-safe — only an explicit `core` tier may act, so a
tier string this client does not recognise is reported rather than quarantined,
and an unclaimed namespace counts as `extended`, not `core`.

**sha256 is verified per file.** A file whose content does not match the index is
skipped and logged, never compiled: that is what stops a tampered or
half-written rule from running.

**External-pack rules do not run on every file.** They are written for web
content, so they run only on the configured types
(`PILLAR_RULES_FILE_TYPES`: PHP and its alternate handlers, JS/HTML, `.htaccess`,
shell/Perl/Python, and ELF binaries by magic bytes). Pillar's built-in rules still
run on everything. A few hundred PHP/WordPress rules over every image on the box
was pure cost.

There is no index after an older snapshot or on a client with no hub. The
directory is then still loaded by walking it recursively, but **no tier
information is attached and unknown provenance is never trusted**: every match
from a file the index does not claim resolves to `extended` (report-only) with
`rule_source = None`. Only the namespace `pillar_builtin` — Pillar's own rules —
is `core`.

That distinction is a safety boundary, not a lookup detail. A Phase-10-era
client still carries ~2,017 flat YARAify files with no `INDEX.json` at all; if
"no index" meant `core`, every one of those broad upstream rules would be
eligible for automatic quarantine in `active` mode, which is exactly the
mass-quarantine failure the hub's QA gate and denylist exist to prevent.

An **empty** `yara-rules/` — the state of a client that has never synced — is a
normal start-up: three built-in rules, no error.

### 3.7 Failure behaviour: fail open on updates, fail closed on unverified data

These pull in opposite directions on purpose, and the boundary between them is
exactly "is this the update path or the control plane".

**Fail open — the update path.** A hub that is unreachable or serving a bad
bundle never affects protection:

| Failure | What happens |
|---|---|
| Hub unreachable | Keep the last good snapshot, log a redacted warning, `sync()` returns `-1` |
| Signature does not verify | Bundle discarded before it is parsed; previous snapshot stays |
| A part fails its size or SHA-256 | Staged data discarded; previous snapshot stays |
| Expired manifest, unknown schema, client too old | Rejected; previous snapshot stays |
| Rollback (older version offered) | Rejected and logged as a warning, not a silent no-op |

Scanning, the WAF and quarantine keep running through all of them, off the data
already on disk. Past `PILLAR_HUB_MAX_STALE_HOURS` (default 72) the health output
reports the snapshot as **stale** — a warning shown by `pillar intel status` and
the WHM page, never a failure and never a reason to stop scanning.

**Fail closed — before an unverified install.** A sync with nothing to verify
against must not fetch at all:

- `pillar intel sync` and building the scheduler raise `HubConfigError` naming
  the missing setting — `PILLAR_HUB_URL is required` or
  `PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data` — so
  `pillar-intel.service` shows as failed instead of quietly doing nothing.
- A **malformed** public key is an error, not a warning that continues. A key set
  that verifies nothing is indistinguishable from trusting whatever the network
  returns, so it is refused.
- The hub is never treated as "not needed yet": there is no skip option.

`Settings` itself deliberately does **not** validate the hub. `pillar scan`,
`pillar watch`, the REST API and the cPanel hooks all build `Settings` and must
keep working on a server with no hub configured — heuristics and YARA still flag
a webshell with no intel at all. The failure belongs where intel is actually
required, which is `pillar intel sync` and the scheduler.

### 3.8 What Pillar does *not* send anywhere

Nothing. Pillar never uploads a customer file, a URL, a hash, or a request to any
third party, and it never phones home. The one outbound request a server makes is
a `GET` to its own hub, and the hub serves static files.

There is no telemetry, no cloud component, and no data flowing back up to the
hub. This is a hard design constraint: a hosting provider cannot leak customer
data to a vendor, and a server that reports what it found is a server that leaks
what its customers run.

## 4. The intel cache

Everything a snapshot installs lands in one SQLite database (`<state_dir>/pillar.db`).

```sql
CREATE TABLE indicators (
    value TEXT, itype TEXT, source TEXT, source_ref TEXT,
    first_seen INTEGER, last_seen INTEGER,
    PRIMARY KEY (value, itype, source)
);
CREATE TABLE sync_state  (feed TEXT PRIMARY KEY, last_sync INTEGER, items INTEGER);
CREATE TABLE feed_files  (feed TEXT PRIMARY KEY, path TEXT, sha256 TEXT,
                          size INTEGER, items INTEGER, fetched_at INTEGER);
```

- `indicators` — the actual IOCs. `itype` is `sha256|sha1|md5|ipv4|domain|hostname|url`,
  and `source` is the feed the indicator originally came from.
- `sync_state` — one row, `hub`: when the last sync ran and how many indicators it
  wrote. It is what `pillar intel status` and the WHM page read.
- `feed_files` — the artifacts a snapshot installs (`hub_waf_rules`,
  `hub_waf_rules_c`, `hub_ml_model`, `hub_yara_rules`), with their path, size and
  SHA-256, so a corrupted install is detectable and the intel pages can show what
  is actually on disk.

A server upgraded from the removed feed mode still has `sync_state` and
`feed_files` rows for feeds that no longer exist (`mb_recent`, `otx`,
`yaraify_rules`, `urlhaus_urls`, ...). The first successful sync drops them, so the
health pages stop showing a feed that stopped months ago and looks permanently
broken. Cached indicators are **not** dropped by source: the signed manifest drives
withdrawals, and those are already precise.

**Why SQLite:** a hosting server has no database budget. SQLite is a single file,
needs no daemon, and handles the read pattern (many lookups, occasional bulk
writes) well.

---

## 5. File scanning — how a file is judged

Every file goes through the same pipeline. The order matters: cheap checks first,
expensive checks only if needed.

```
file event (inotify) or scheduled walk
        │
        ▼
┌───────────────────────┐
│ 1. PATH FILTER        │  web roots only; skip vendor/, node_modules/,
│                       │  .git/, cache dirs; skip files > max_file_size_mb
└───────────┬───────────┘
            ▼
┌───────────────────────┐
│ 2. SHA-256            │  stream the file, compute the digest
└───────────┬───────────┘
            ▼
┌───────────────────────┐
│ 3. BLOOM FILTER       │  millions of hashes in a few MB of RAM.
│                       │  A negative answer is definitive → CLEAN, stop.
└───────────┬───────────┘
            │ possible hit
            ▼
┌───────────────────────┐
│ 4. EXACT SET LOOKUP   │  confirm against the SQLite indicator table.
│                       │  Hit → MALICIOUS, stop.
└───────────┬───────────┘
            ▼
┌───────────────────────┐
│ 5. YARA               │  built-in PHP/webshell rules + the hub pack,
│                       │  loaded per source. A YARA match → MALICIOUS
│                       │  and carries rule_source / rule_tier /
│                       │  rule_license into the finding.
└───────────┬───────────┘
            ▼
┌───────────────────────┐
│ 6. HEURISTICS         │  behaviour patterns, no signatures needed.
│                       │  One high hit → SUSPICIOUS (a signal, not a
│                       │  verdict); ≥2 independent high hits → MALICIOUS.
└───────────┬───────────┘
            ▼
        verdict: clean | suspicious | malicious
```

### Why a bloom filter first

A snapshot's SHA-256 set is millions of digests. Loading them into a Python
`set` costs hundreds of MB. A bloom filter answers "definitely not present" in
constant time using a few MB, and that is the answer for almost every file on a
server. Only the rare "maybe" pays for a SQLite lookup.

### The heuristics

These catch what signatures miss, and they are what makes Pillar useful on a
hosting box where the malware is PHP, not Windows executables.

| Pattern | What it catches |
|---|---|
| `eval(gzinflate(base64_decode(...)))` chains | Obfuscated webshells |
| Long hex/rot13 blobs with a decode primitive | Packed payloads |
| `assert()`, `preg_replace /e`, `create_function` | Code-execution primitives |
| Variable functions `$f()` with request input | Dynamic dispatch shells |
| `$_GET`/`$_POST` combined with `system`/`exec`/`passthru` | Command shells |
| Remote inclusion (`include $_GET[...]`) | RFI backdoors |
| Injected `<iframe>` / `<script src>` to known-bad hosts | SEO spam, redirects |
| `.htaccess` `RewriteRule` to an external host | Traffic hijacking |
| `.htaccess` `php_value auto_prepend_file` | Persistence hijack |
| Cron entries referencing web-writable paths | Persistence |
| Processes running from `/tmp` or `/dev/shm` | In-memory malware |
| WordPress core checksum mismatch | Modified core files |

Each heuristic returns a reason string, so a finding is explainable rather than
"something matched".

---

## 6. Real-time protection

`pillar watch` uses inotify (via `watchdog`) on the web roots.

```
inotify event → debounce (2 s per file) → queue → main thread → scan
```

**Why the queue:** `Watcher` fires its callback on a background thread, but the
SQLite connections behind `IntelCache` and `FindingsDB` are thread-bound. Scanning
on the callback thread raises `sqlite3.ProgrammingError`. The callback therefore
only enqueues the path; every scan happens on the main thread, which owns the
database handles.

**Why debounce:** a single `scp` of a 500-file site would otherwise trigger 500
scans. Coalescing per file for 2 seconds collapses that to one scan per file.

---

## 7. The WAF — three layers

The WAF runs **inside the PHP process**, before the application code executes.
That is what makes it a RASP (runtime application self-protection) rather than a
reverse proxy: it sees the request exactly as PHP sees it, including the
post-decoding values.

### Layer 1 — deterministic rules

21 PCRE rules covering SQL injection, XSS, path traversal, PHP injection,
admin-abuse and open-redirect patterns. A **high**-severity hit blocks
unconditionally.

Rules are plain text, one per line:

```
id|severity|sources|pattern
PILLAR-SQLI-UNION|high|param,ua|(?i)union\s+(all\s+)?select
```

Malformed lines and patterns that fail to compile are **skipped**, not fatal, so
one bad rule cannot disable the WAF.

### Layer 2 — supervised model

A logistic regression over a **signed-hashed n-gram vector** of the request value.

- Character 2-, 3- and 4-grams are hashed into 4096 dimensions with FNV-1a.
- The top hash bit picks the sign, so collisions cancel in expectation instead of
  systematically inflating the dot product.
- The vector is L2-normalized, so a 10 KB payload does not dominate a 20-byte one.
- Trained offline with SGD; shipped as a ~73 KB JSON weight file.

It generalizes: a SQLi variant no rule covers still scores high because the
n-grams look like attack traffic.

**An untrained model scores 0.0, not 0.5.** A fresh model has zero weights, so a
raw sigmoid would return 0.5 and flag every request. A WAF must fail open.

### Layer 3 — unsupervised per-site baseline

Welford statistics over 35 named features, learned **per site** from that site's
own traffic.

- For each feature, a one-sided z-score against the baseline, with a floored
  denominator so a zero-variance feature does not turn one benign character into
  a 20-sigma alarm.
- `has_*` flags never observed as 1 get a fixed high z-score and double weight —
  "this parameter has never contained a SQL keyword" is a strong signal.
- The top three weighted deviations combine with diminishing returns and saturate
  into `[0, 1]`.
- Exact repeats score exactly 0, via a bounded value cache.

This catches what no global model can: a parameter that has only ever carried a
three-word search query suddenly carrying 2 KB of base64 is anomalous *here*,
regardless of what it contains.

### How the three combine

```
1. high-severity rule hit          → BLOCK (authoritative)
2. no signal at all                → ALLOW
3. either model over its threshold → BLOCK   (or both, with require_agreement)
4. either model over its log level → LOG
5. otherwise                       → ALLOW
```

Step 2 exists because of a real bug: with a log threshold of `0.0`, `0.0 >= 0.0`
logged every request, including ones no model had scored.

### Where the ML runs

The models live in the **Python agent**, not in PHP or C. The PHP sensor calls
`POST /api/v1/waf/inspect` over loopback.

Why: the supervised model is a 4096-dim logistic regression and the baseline
keeps per-site Welford statistics. Reimplementing them in PHP or C would duplicate
the model and drift from the Python implementation. The call is:

- **opt-in** — no `PILLAR_API_TOKEN`, no call at all
- **bounded** — one attempt, hard 150 ms timeout, no retries, max 32 params
- **fail-open** — any failure yields `allow` with `degraded: true`
- **skipped when a rule already blocked**, so a deterministic hit never pays the
  round-trip

### The two WAF implementations

| | Phase 4A — PHP sensor | Phase 4B — C extension |
|---|---|---|
| Install | `auto_prepend_file` | compile a `.so` per PHP version |
| Overhead | ~1 ms | **4.9 µs** (0.98% of a 500 µs request) |
| Rules | PHP PCRE | PCRE2 with JIT |
| Portability | any PHP 7.4+ | needs a build per EA4 version |

The sensor is the orchestrator and works everywhere. The extension is the fast
path: it exposes the same `inspect` / `should_block` / `block` surface plus the ML
verdict functions, so a native caller reaches an identical decision.

The extension's speed comes from three things: PCRE2 JIT, one shared match-data
block per request instead of one per rule per parameter, and a
`PCRE2_INFO_MINLENGTH` pre-filter that rejects a subject shorter than a pattern's
minimum without entering the matcher.

---

## 8. Remediation

Detection without remediation is a report. Pillar acts, and every action is
journaled so it can be undone.

| Action | What it does |
|---|---|
| **Quarantine** | Move the file to `/var/lib/pillar/quarantine/<id>`, `chmod 000`, write a metadata JSON with the original path and SHA-256 |
| **Clean** | Excise the injected block from PHP/HTML/JS using anchors, with a backup |
| **WordPress** | `wp-cli` update of vulnerable plugins/themes/core; remove malicious admin users; clean `wp_options` |
| **Cron** | Remove malicious crontab lines |
| **Process** | Kill processes running from `/tmp` or `/dev/shm`, then re-scan for persistence |
| **Rollback** | `pillar rollback <finding-id>` restores the original bytes |

### Policy modes

| Mode | Behaviour |
|---|---|
| `detect-only` | Log and notify. Nothing is moved or killed. |
| `active` | Apply the action matrix: quarantine malicious files, kill processes, patch WordPress. |

The default is `detect-only`. An operator flips to `active` after reviewing the
findings, per-server or per-user.

---

## 9. The REST API

FastAPI on `127.0.0.1:8410`. Loopback only — the plugins and the sensor are
local, and the API must never be exposed.

**It refuses to start without `PILLAR_API_TOKEN`.** An unauthenticated control
plane that can restore quarantined malware is worse than no API.

| Group | Endpoints |
|---|---|
| Health | `GET /health` (no auth) |
| Status | `GET /status` |
| Scan | `POST /scan` |
| Findings | `GET /findings` |
| Quarantine | `GET /quarantine`, `POST /quarantine/{id}/restore` |
| Intel | `GET /intel` |
| WAF | `GET /waf/events`, `POST /waf/inspect`, `POST /waf/observe` |
| ML | `GET /ml/status` |
| Watch | `GET /watch`, `POST /watch/register|unregister|suspend|unsuspend` |

Two security properties worth calling out:

- **`POST /scan` has a path allowlist.** `resolve_scan_path()` rejects relative
  paths, NUL bytes, `..` traversal, and symlinks whose resolved form escapes the
  root. Without it the API is an arbitrary-file-read primitive.
- **`/waf/inspect` never returns 500.** The PHP sensor calls it on the request
  path; an unavailable detector returns `allow` with `degraded: true`.

---

## 10. cPanel integration

### The plugins

| Plugin | Audience | What it shows |
|---|---|---|
| WHM admin | hosting admin | all findings, quarantine browser, intel health, ML status |
| cPanel user | customer | their own findings, their own quarantine, WAF blocks on their domains |

Both are Perl CGI using `Cpanel::Template`, with a built-in fallback renderer so
they work off-server.

**The user plugin enforces account scoping client-side.** The agent filters by
`owner` too, but the plugin never trusts that: `assert_own_path()` rejects
traversal, NUL/newline injection, and symlinks that escape `/home/<user>/`.
`filter_own()` drops any record whose owner differs. A customer must never see
another customer's files.

### Standardized Hooks

cPanel runs scripts from `/usr/local/cpanel/scripts/` on account lifecycle
events. Pillar installs six:

| Hook | Action |
|---|---|
| `postwwwacct` | register the new account's web roots |
| `prekillacct` | unregister **before** the home directory is removed |
| `postkillacct` | clean up leftover state |
| `postsuspendacct` | stop watching the account's roots |
| `postunsuspendacct` | resume watching |
| `postmodifyacct` | handle a rename |

**A hook must never fail a cPanel operation.** Four layers of containment: the
module never dies, each script wraps its body in `eval`, each ends with an
unconditional `exit 0`, and the HTTP timeout is 3 seconds. If the agent is down,
the hook logs a warning and the account creation still succeeds.

`install.sh` refuses to overwrite a non-Pillar script at those paths without
`--force`, because cPanel ships some of them and clobbering one would break the
server.

---

## 11. Deployment

```
/opt/pillar/venv/          Python venv with the package
/etc/pillar/pillar.env     configuration, mode 0640 root:pillar
/var/lib/pillar/           state: pillar.db, quarantine/, ml/, watch/
/var/log/pillar/           logs
```

Four systemd units, split across two trust domains:

| Unit | Runs as | What it runs |
|---|---|---|
| `pillar-intel.timer` → `pillar-intel.service` | `pillar` | `pillar intel sync` every 15 min |
| `pillar-api.service` | `pillar` | `uvicorn pillar.api.app:app` on loopback |
| `pillar-watch.service` | `pillar` | `pillar watch` (roots from `PILLAR_WATCH_PATHS` + the watch registry) |
| `pillar-remediate.service` | **root** | `pillar remediate-serve` — the privileged helper |

The first three run as the unprivileged `pillar` user with
`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`,
`SystemCallFilter=@system-service`, `ReadOnlyPaths=/home`, `MemoryMax=1G`,
`CPUQuota=50%`. They can **read** customer web roots; they cannot write them.

Why that split exists: a cPanel account's web root is `/home/<user>/public_html`,
owned by that account, so a random system user can neither read nor write it.
Quarantine, clean and restore all need write access there, but running the whole
agent as root would put a network-facing REST API and a YARA/ML engine in the
root trust domain. So the write capability is isolated in
`pillar-remediate.service`:

- runs as root, but with **no network** (`RestrictAddressFamilies=AF_UNIX`);
- accepts exactly four operations — `ping`, `quarantine`, `clean`, `restore` —
  over `/var/lib/pillar/remediate.sock`; there is no "exec" or "run" operation;
- validates every path against an allowlist (`/home`, `/var/www`, `/srv/www`)
  **after** resolving symlinks, and refuses `..`, relative paths and symlink
  escapes;
- the socket is `root:pillar` mode `0660` and the helper checks `SO_PEERCRED`,
  refusing any uid/gid but the service account's.

The watcher and API hold a `PrivilegedClient` instead of a local vault/cleaner,
so their remediation calls are forwarded to the helper. If the helper is
unreachable they log it and fall back, which only works for an operator running
the command as root by hand.

Packaging: RPM spec and Debian packaging in `deploy/`, plus an idempotent
`install.sh` with `--dry-run`. A unit that fails to start does not abort the
install; the installer reports it and continues.

---

## 12. Security model

### Trust boundaries

```
internet ──▶ Apache/PHP ──▶ sensor ──loopback──▶ agent ──▶ internet (the hub only)
                              │                    │
                              └── cPanel plugins ──┘
```

The agent trusts nothing from the network except the bearer token. The sensor and
plugins are local.

### Controls

| Asset | Control |
|---|---|
| API token | `SecretStr`, constant-time compare, refuses to start without one |
| Hub secret | `PILLAR_HUB_TOKEN` is a `SecretStr` and is redacted in every log path; the pinned public key is public by definition |
| Filesystem | `/scan` path allowlist with symlink resolution |
| Cross-account data | `assert_own_path` + `filter_own` in the user plugin |
| Quarantined malware | `chmod 000`, outside the web root, metadata for rollback |
| ML privacy | only derived features persisted; raw values never written (except the bounded exact-value cache, which can be disabled) |

### Fail-open vs fail-closed

This distinction is deliberate and appears throughout:

- **Request path → fail open.** A WAF bug must never take a site down. A missing
  model, a corrupt rule file, an unreachable agent: allow the request.
- **Control plane → fail closed.** An API that can restore malware must never run
  unauthenticated. A missing token is a startup failure, not a warning — and a
  client with no pinned hub key refuses to sync rather than install unverified
  data.

### What Pillar does not protect against

Being honest matters more than a long feature list:

- Kernel-level rootkits
- A compromised root account
- Attacks that never touch PHP (a vulnerable SSH config, a weak password)
- A supply-chain compromise of the agent itself
- Zero-days in PHP or Apache

Pillar is one layer. It is not a substitute for patching, least privilege, or
backups.

---

## 13. A request, end to end

A customer loads `https://shop.example.com/search?q=1' UNION SELECT ...`.

```
1. Apache routes to PHP-FPM.
2. auto_prepend_file loads pillar-sensor.php before the application.
3. The sensor inspects $_GET/$_POST/$_COOKIE against 21 PCRE rules.
   → PILLAR-SQLI-UNION matches, severity high.
4. Because a rule already blocked, the ML call is skipped (no round-trip).
5. Mode is block → the sensor emits 403 and exits. The application never runs.
6. The sensor writes a JSON event to its log and POSTs to the agent.
7. The agent records a WAF event with the rule id, client IP and vhost.
8. The customer's cPanel plugin shows the block on their WAF page.
9. The WHM admin sees it in the server-wide event log.
```

If the rule had *not* matched, step 4 would call
`POST /api/v1/waf/inspect`, which would run the supervised model and the site
baseline. A block verdict there would also produce a 403 — but only if the
operator has lowered the ML thresholds after reviewing monitor-mode data.

---

## 14. A file, end to end

Someone uploads `shell.php` to `/home/alice/public_html/`.

```
1. inotify fires on the write.
2. The watcher debounces for 2 s, then enqueues the path.
3. The main thread scans it:
   - path filter: inside a web root, .php, under the size cap → proceed
   - SHA-256 computed
   - bloom filter: not a known hash → continue
   - YARA: Webshell_PHP_Simple_Cmd matches (system() + $_GET)
   - heuristics: PHP_SHELL_EXEC also fires
   → verdict: MALICIOUS
4. The finding is persisted with the path, verdict, reasons and SHA-256.
5. Policy mode is detect-only → log and notify. In active mode the file is
   quarantined: moved to /var/lib/pillar/quarantine/<id>, chmod 000, metadata
   written.
6. The customer sees it in their cPanel plugin and can request a restore.
7. The admin sees it in WHM with the owning account.
```

---

## 15. Component map

| Path | Language | Role |
|---|---|---|
| `pillar/intel/` | Python | Hub client, cache, scheduler |
| `pillar_common/bundle.py` | Python | Signed-bundle format, verification and acceptance checks — byte-identical to the hub repo's copy |
| `pillar/scanner/` | Python | Pipeline, YARA engine, heuristics, watcher |
| `pillar/remediation/` | Python | Quarantine, cleaner, WordPress, process, policy |
| `pillar/waf/rules.py` | Python | Rule pack loading and evaluation |
| `pillar/waf/ml/` | Python | Features, supervised model, baseline, detector, learner |
| `pillar/api/` | Python | FastAPI app, auth, schemas, watch registry |
| `pillar/cli.py` | Python | The `pillar` command |
| `waf/php-sensor/` | PHP | Phase 4A sensor |
| `waf/ext/` | C | Phase 4B Zend extension |
| `cpanel/whm-plugin/` | Perl | WHM admin UI |
| `cpanel/user-plugin/` | Perl | cPanel customer UI |
| `cpanel/hooks/` | Perl | Standardized Hooks |
| `deploy/` | shell | systemd, RPM, DEB, installer |

---

## 16. Further reading

- [Machine-learning detection](ml-model.md) — the two models in depth
- [Pillar Hub, client side](hub.md) — settings, staleness, confirming a sync, upgrades
- [Install guide](install.md) — step by step on a cPanel server
- [Admin guide](admin-guide.md) — day-to-day operation and tuning
- [API reference](api.md) — every endpoint
- [Security model](security-model.md) — threat model and controls
- [Troubleshooting](troubleshooting.md) — symptom → cause → fix
- [WAF PHP sensor](../waf/php-sensor/README.md)
- [WAF C extension](../waf/ext/README.md)
- [WHM plugin](../cpanel/whm-plugin/README.md) · [cPanel plugin](../cpanel/user-plugin/README.md) · [Hooks](../cpanel/hooks/README.md)
- [Deployment](../deploy/README.md)
