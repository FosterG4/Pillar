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
                        ┌──────────────────────────────────────┐
   abuse.ch / OTX       │            THREAT INTEL              │
   ────────────────▶    │  MalwareBazaar · OTX · YARAify ·     │
                        │  URLhaus · MB hourly/daily batches   │
                        └──────────────┬───────────────────────┘
                                       │ hashes, YARA rules, URLs
                                       ▼
                        ┌──────────────────────────────────────┐
                        │         INTEL CACHE (SQLite)         │
                        │  indicators · sync_state · feed_files│
                        └──────────────┬───────────────────────┘
                                       │
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                        ▼
   ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐
   │   FILE SCANNER     │  │    WAF / RASP      │  │   REST API         │
   │  bloom → hash →    │  │  rules + 2 ML      │  │  FastAPI on        │
   │  YARA → heuristics │  │  models            │  │  127.0.0.1:8410    │
   └─────────┬──────────┘  └─────────┬──────────┘  └─────────┬──────────┘
             │                       │                       │
             ▼                       ▼                       ▼
   ┌────────────────────┐  ┌────────────────────┐  ┌────────────────────┐
   │   REMEDIATION      │  │  PHP sensor (4A)   │  │  cPanel / WHM      │
   │  quarantine ·      │  │  C extension (4B)  │  │  plugins (Perl)    │
   │  clean · WP · cron │  │  auto_prepend_file │  │  + Standardized    │
   └────────────────────┘  └────────────────────┘  │    Hooks           │
                                                   └────────────────────┘
```

Three entry points, one shared core:

| Entry point | Who uses it | What it does |
|---|---|---|
| `pillar` CLI | admins, cron, systemd | scan, watch, intel sync, remediate, ML training |
| REST API | PHP sensor, cPanel plugins | the same operations over HTTP |
| PHP sensor / C extension | every web request | inspect and block in-process |

---

## 3. Where the data comes from

Pillar uses **free, crowd-sourced threat intelligence**. Nothing is proprietary
and nothing is trained on customer data.

### 3.1 MalwareBazaar (abuse.ch)

**What it gives:** SHA-256 / SHA-1 / MD5 hashes of known malware samples.

| Feed | URL | Cadence | Content |
|---|---|---|---|
| Recent export | `https://mb-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv` | ≥ 5 min | Hashes from the last 48 h |
| Full export | `https://mb-api.abuse.ch/v2/files/exports/<AUTH_KEY>/full.csv` | ≥ 1 h | The whole hash set |
| Hourly batches | `https://datalake.abuse.ch/malware-bazaar/hourly/` | hourly | ZIPs of fresh samples |
| Daily batches | `https://datalake.abuse.ch/malware-bazaar/daily/` | daily | ZIPs of fresh samples |

**Important detail:** the auth key goes **in the URL path**, not in a header.
The header form returns 404. This is the single most common integration mistake.

**Batches are hash-only.** Pillar never unpacks or executes a sample. It streams
each archive member through SHA-256 and discards it. Only the digest reaches the
cache. This is deliberate: a hosting server must never store live malware.

### 3.2 AlienVault OTX

**What it gives:** indicators from "pulses" (community threat reports) —
file hashes, IPv4 addresses, domains, hostnames, URLs.

```
GET https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20&page=N
GET https://otx.alienvault.com/api/v1/pulses/<id>/indicators?limit=100
Header: X-OTX-API-KEY: <key>
```

Free tier is roughly 10k calls/day. Pillar syncs incrementally and stores the
indicator type alongside the value, so a domain hit and a hash hit are
distinguishable.

### 3.3 YARAify / YARAhub

**What it gives:** ~2000 public YARA rules, contributed by the community.

```
https://yaraify.abuse.ch/yarahub/yaraify-rules.zip
```

**Gotcha:** the documented `/download/yaraify-rules.zip` URL now serves the HTML
API page. The real bundle is under `/yarahub/`. The ZIP is regenerated every 5
minutes; do not fetch more often.

Only rules whose author set `yarahub_rule_sharing_tlp = TLP:WHITE` are included,
so the pack is safe to redistribute internally.

**Critical behaviour:** the YARAify pack is **Windows-PE malware** rules. On a
hosting server the rules that matter most are PHP webshell rules, which the pack
does not contain. Pillar therefore **always merges its built-in PHP/webshell
rules** with any external pack. Loading a pack replaces nothing.

### 3.4 URLhaus

**What it gives:** malware-distribution URLs and a ClamAV signature database.

```
https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/<segment>/<file>
```

**Gotcha:** every `urlhaus.abuse.ch/downloads/*` path returns **410 Gone**. The
service moved to `urlhaus-api.abuse.ch` with the same key-in-path scheme as
MalwareBazaar. The exact segment names are behind a login, so Pillar's client
follows the documented pattern but this feed is the least verified one.

### 3.5 Fair use

abuse.ch data is free under the
[Fair Use Principles](https://abuse.ch/terms-of-use/#principles):

- Free for **not-for-profit** use within query/export volume limits.
- **Commercial** use of MalwareBazaar, URLhaus and ThreatFox may require a
  Spamhaus subscription.
- **The data must not be used to train AI models without written consent.**

Pillar enforces the fetch intervals client-side (recent ≥ 5 min, full ≥ 1 h,
YARAify ≥ 5 min) so it never hammers the service.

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
| **Training the supervised model** | **No** | Pillar's seed model is trained on an **embedded, hand-written corpus** of synthetic benign and malicious strings. No abuse.ch data is involved. |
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

**What Pillar will not do for you:** there is no flag, environment variable, or
CLI option that trains a model on abuse.ch data. Adding one would require the
consent above, and it is deliberately absent from the codebase.

### 3.6 What Pillar does *not* send anywhere

Nothing. Pillar never uploads a customer file, a URL, a hash, or a request to any
third party. The feeds are **pull-only**. There is no telemetry, no cloud
component, and no phone-home. This is a hard design constraint: a hosting
provider cannot leak customer data to a vendor.

---

## 4. The intel cache

Everything downloaded lands in one SQLite database (`<state_dir>/pillar.db`).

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

- `indicators` — the actual IOCs. `itype` is `sha256|sha1|md5|ipv4|domain|hostname|url`.
- `sync_state` — when each feed last ran, so the minimum interval is respected
  even across restarts.
- `feed_files` — downloaded artifacts (the YARA pack, the ClamAV DB), with their
  SHA-256 so a corrupted download is detectable.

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
│ 5. YARA               │  built-in PHP/webshell rules + the YARAify pack.
│                       │  A YARA match → MALICIOUS.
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

The full MalwareBazaar dump is millions of hashes. Loading them into a Python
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
| WHM admin | hosting admin | all findings, quarantine browser, feed health, ML status |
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
/etc/pillar/pillar.env     configuration, mode 0600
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
internet ──▶ Apache/PHP ──▶ sensor ──loopback──▶ agent ──▶ internet (feeds only)
                              │                    │
                              └── cPanel plugins ──┘
```

The agent trusts nothing from the network except the bearer token. The sensor and
plugins are local.

### Controls

| Asset | Control |
|---|---|
| API token | `SecretStr`, constant-time compare, refuses to start without one |
| Intel keys | `.env` gitignored, `/etc/pillar/*.conf` mode 0600, `redact()` in every log path |
| Filesystem | `/scan` path allowlist with symlink resolution |
| Cross-account data | `assert_own_path` + `filter_own` in the user plugin |
| Quarantined malware | `chmod 000`, outside the web root, metadata for rollback |
| ML privacy | only derived features persisted; raw values never written (except the bounded exact-value cache, which can be disabled) |

### Fail-open vs fail-closed

This distinction is deliberate and appears throughout:

- **Request path → fail open.** A WAF bug must never take a site down. A missing
  model, a corrupt rule file, an unreachable agent: allow the request.
- **Control plane → fail closed.** An API that can restore malware must never run
  unauthenticated. A missing token is a startup failure, not a warning.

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
| `pillar/intel/` | Python | Feed clients, cache, scheduler |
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
- [Install guide](install.md) — step by step on a cPanel server
- [Admin guide](admin-guide.md) — day-to-day operation and tuning
- [API reference](api.md) — every endpoint
- [Security model](security-model.md) — threat model and controls
- [Troubleshooting](troubleshooting.md) — symptom → cause → fix
- [WAF PHP sensor](../waf/php-sensor/README.md)
- [WAF C extension](../waf/ext/README.md)
- [WHM plugin](../cpanel/whm-plugin/README.md) · [cPanel plugin](../cpanel/user-plugin/README.md) · [Hooks](../cpanel/hooks/README.md)
- [Deployment](../deploy/README.md)
