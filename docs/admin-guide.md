# Pillar administrator guide

Day-to-day operation of a Pillar-protected cPanel server: policy, findings,
quarantine, WAF events, the monitor → block rollout, false-positive tuning,
baselines, intel cadence, maintenance and incident response.

Installation is covered in [install.md](install.md). The REST API is in
[api.md](api.md). The ML design is in [ml-model.md](ml-model.md).

All commands below assume the packaged layout:

| Thing | Path |
|---|---|
| CLI | `/opt/pillar/venv/bin/pillar` |
| Config | `/etc/pillar/pillar.env` |
| State | `/var/lib/pillar` |
| Quarantine vault | `/var/lib/pillar/quarantine` |
| Findings DB | `/var/lib/pillar/pillar.db` |
| YARA rules | `/var/lib/pillar/yara-rules` |
| ML models | `/var/lib/pillar/ml` |
| Per-site baselines | `/var/lib/pillar/ml/baselines` |
| Logs | `journalctl -u 'pillar-*'` |

---

## 1. The two policy modes

`PILLAR_MODE` (or `--mode` on a single run) selects one of two modes.

| Mode | What it does | When to use |
|---|---|---|
| `detect-only` | Logs every finding. The policy engine returns `[log]` for every verdict, so nothing is moved. | Default. First weeks on a new server, and permanently on accounts where a false positive is expensive. |
| `active` | Malicious verdicts trigger the full remediation action list. | After you have reviewed findings and are confident in the rules. |

### The action matrix

`pillar/remediation/policy.py` maps a verdict to actions. This is the exact
matrix, not an approximation.

| Mode | Verdict | Actions | Notify |
|---|---|---|---|
| `detect-only` | `clean` | `log` | no |
| `detect-only` | `suspicious` | `log` | no |
| `detect-only` | `malicious` | `log` | **yes** |
| `active` | `clean` | `log` | no |
| `active` | `suspicious` | `log` | **yes** |
| `active` | `malicious` | `quarantine`, `clean`, `patch_wordpress`, `kill_process` | **yes** |

Notes that matter in practice:

- **`suspicious` never remediates**, even in `active` mode. It is logged and
  flagged for a human. Only `malicious` triggers the action list.
- **`clean` is never persisted by the CLI.** `pillar scan` skips clean results
  entirely, so the findings DB only grows with things worth looking at.
- **`kill_process` almost always reports `skipped: finding carries no pid`.**
  A file finding has no PID. Process killing is driven by
  `pillar remediate processes --kill`, not by the file policy.
- **`clean` reports `skipped: no cleaner configured`.** The CLI wires only the
  vault into `RemediationExecutor`; it does not pass an `InjectionCleaner`,
  a `WordPressRemediator` or a `ProcessRemediator`. So in `active` mode a
  malicious file is **quarantined** and the other three actions report
  "skipped". That is the honest current behaviour.
- **The executor never raises.** Any collaborator error becomes
  `{"success": false, "detail": "error: ..."}` for that action; the rest still
  run.

### Per-account policy

`PolicyEngine` accepts a `per_user` mapping, so one account can be
`detect-only` inside an `active` server (or the reverse). The CLI does not
expose a flag for it; it is available to code that constructs the engine:

```python
from pillar.remediation.policy import PolicyEngine

engine = PolicyEngine(mode="active", per_user={"careful": "detect-only"})
decision = engine.decide(scan_result, owner="careful")
```

The `owner` is the first path component under `/home`, derived by
`_owner_of()` in `pillar/cli.py`. `pillar scan --owner alice` sets it
explicitly.

### Switching modes

```bash
# one run only
/opt/pillar/venv/bin/pillar scan /home/alice/public_html --mode active

# server-wide
vi /etc/pillar/pillar.env        # PILLAR_MODE=active
systemctl restart pillar-watch.service
```

`pillar watch --mode active` overrides the configured mode for that process
only.

---

## 2. Reading findings

### CLI

```bash
/opt/pillar/venv/bin/pillar scan /home/alice/public_html
```

Output per non-clean file (real output from `--mode active`):

```text
[MALICIOUS ] /home/alice/public_html/wp-content/uploads/x.php
    - known-bad hash (sha256) in threat intel
    - YARA rule Webshell_PHP_Obfuscated_Eval
    - heuristic PHP_EVAL_CHAIN: eval() over nested decode/gzip chains (classic webshell obfuscation)
    policy: [malicious] actions=[quarantine, clean, patch_wordpress, kill_process] (notify): active mode (server): malicious verdict triggers full remediation
    action quarantine: [ok] quarantined /home/alice/public_html/wp-content/uploads/x.php -> /var/lib/pillar/quarantine/ab/abcdef0123456789
    action clean: [--] skipped: no cleaner configured
    action patch_wordpress: [--] skipped: no WordPress patcher configured
    action kill_process: [--] skipped: finding carries no pid
```

The three detection layers, in the order the scanner runs them:

| Layer | Produces | Verdict effect |
|---|---|---|
| Hash lookup | `known-bad hash (sha256\|sha1\|md5) in threat intel` | `malicious` on its own |
| YARA | `YARA rule <name>` (plus source/tier/licence when a hub pack matched) | `malicious` on its own (never downgrades a hash hit) |
| Heuristics | `heuristic <RULE_ID>: <description>` | needs **≥2 independent `high` signals** for `malicious`; one `high` hit is `suspicious` |

A heuristic hit is a *signal*, not a verdict. One `high` heuristic alone is at
most `suspicious`, so a single pattern that also occurs in legitimate code (an
analytics iframe, a domain-migration rewrite) cannot by itself trigger
quarantine. Two independent `high` signals — distinct rule ids — do reach
`malicious`, and so does any hash or YARA match. Hits whose `kind` is
`config_rewrite` or `behavior` never escalate on their own, and a `.htaccess`
finding is capped at `suspicious` even with several signals, because a
one-line `auto_prepend` hijack is indistinguishable from a legitimate
migration without operator review.

### Rule origin: where a YARA match came from

The hub publishes third-party YARA rules from several upstream projects, each
with a trust **tier** in the snapshot's `INDEX.json`:

| Tier | Meaning | Active-mode behaviour |
|---|---|---|
| `core` | The hub measured **zero** benign-corpus hits for every file in the source. | May be cleaned and quarantined automatically, exactly as before. |
| `extended` | A real upstream source, but not proven clean against the benign corpus. | **Reported only** by default. A finding is recorded and the operator is notified; the file is not touched. |
| `pillar_builtin` | Pillar's own webshell rules. | `core`; always compiled, cannot be removed by a broken pack. |
| *(unknown)* | A rule whose source `INDEX.json` does not claim — **a legacy flat pack with no `INDEX.json` at all**, or a source the index dropped. | `extended`, i.e. reported only. Unknown provenance is never trusted as `core`. |

Why: an `extended` source is exactly the class of rule that produces false
positives on a shared-hosting box, and an automatic quarantine deletes a
customer's file. A **confirmed threat-intel hash is never downgraded** by rule
tier — exact evidence outranks provenance.

### Upgrading a client that still carries the old flat rule pack

If the server ran the removed standalone feed mode, or has not synced since
tiering shipped, `<state_dir>/yara-rules/` holds ~2,017 flat `.yar` files and
**no `INDEX.json`**. `pillar intel status` shows that plainly:

```bash
pillar intel status | jq '.rule_pack | {installed, rule_files, sources}'
```

```json
{
  "installed": false,
  "rule_files": 2017,
  "sources": []
}
```

`"installed": false` means **tiered metadata unavailable — every external rule is
report-only**. YARA still matches and findings are still recorded; the difference
is that a third-party match no longer auto-quarantines, because there is no
provenance to justify deleting a customer's file.

**The fix is to sync a snapshot that carries `INDEX.json`** — after that the
rules are per-source with real tiers and `installed` becomes `true`:

```bash
pillar intel sync
pillar intel status | jq '.rule_pack.installed'   # -> true
```

**One-line rollback** if you deliberately want the old act-on-everything
behaviour before upgrading (only while you accept that unknown upstream rules can
quarantine good files):

```bash
# /etc/pillar/pillar.env
PILLAR_RULES_EXTENDED_ACTION=quarantine
```

Then `systemctl restart pillar-api.service pillar-watch.service`. Set it back to
`report` to restore the safe default.

**See where a finding came from.** Every finding carries `rule_source`,
`rule_tier` and `rule_license`:

```bash
pillar intel status | jq '.rule_pack'
```

```json
{
  "installed": true,
  "generated_at": "2026-11-29T00:00:00Z",
  "rule_files": 214,
  "skipped": 0,
  "sources": [
    {"id": "pressidium", "ref": "9f3c1a2b7d10", "tier": "extended",
     "license": "GPL-3.0", "attribution": "Pressidium", "files": 6, "rules": 88},
    {"id": "signature-base", "ref": "1ac3a0b7f2d1", "tier": "core",
     "license": "DRL-1.1", "attribution": "Florian Roth / Nextron Systems",
     "files": 13, "rules": 402}
  ],
  "warnings": []
}
```

`GET /findings` and the WHM page show the same fields per finding.

**Raising `extended` to act automatically.** Only after reviewing what the
extended sources match on your own servers:

```bash
# /etc/pillar/pillar.env
PILLAR_RULES_EXTENDED_ACTION=quarantine
```

Then `systemctl restart pillar-api.service pillar-watch.service`. Set it back to
`report` to roll back — no code change, no reinstall.

**Silencing one false positive without waiting for the hub.** The existing
heuristics allowlist works on hash or path and suppresses a finding regardless
of which tier produced it, so a rule that keeps firing on a known-good file can
be pinned locally:

```bash
pillar heuristics allowlist --help
```

A rule that is wrong for *everyone*, rather than for one file, belongs in the
hub's denylist instead — that fixes it on every client at the next sync.

Heuristic rule ids you will see: `PHP_EVAL_CHAIN`, `PHP_ASSERT_EVAL`,
`PHP_EVAL_REQUEST`, `PHP_BACKTICK_EXEC`, `PHP_PREG_E`, `PHP_VAR_FUNC`,
`PHP_CONCAT_FUNC`, `PHP_LONG_HEX`, `PHP_REMOTE_INCL`,
`PHP_SHELL_EXEC`, `PHP_GZWRITE_SELF`, `INI_AUTO_PREPEND`, `JS_HIDDEN_IFRAME`,
`JS_EVAL_UNPACK`, `JS_META_REFRESH`, `HTACCESS_REWRITE_EXT`,
`HTACCESS_REWRITE_MIGRATION`, `HTACCESS_PREPEND`,
`CRON_WEBDIR_EXEC`.

### API

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/findings?limit=50&verdict=malicious'
```

`limit` is `1`–`1000` (default `100`). `verdict` filters to `clean`,
`suspicious` or `malicious`. Results are newest first.

### WHM plugin

WHM → **Pillar Antimalware & WAF** → *Findings*. Shows time, path, verdict,
reasons, SHA-256 and scan type for every account.

### What is stored

The `findings` table holds `ts`, `path`, `verdict`, `reasons` (JSON array),
`sha256` and `scan_type`. `scan_type` is `ondemand` for `pillar scan` and
`realtime` for `pillar watch`.

---

## 3. Quarantine

### How the vault works

`QuarantineVault.quarantine()`:

1. Generates a 16-hex-character record id.
2. Moves the file to `<vault>/<first two hex chars>/<record id>`.
3. `chmod 000` on the moved file (best effort — a failure is swallowed).
4. Writes `<record id>.meta.json` next to it with the full record.
5. Inserts the record into the `quarantine` table.

The vault lives at `/var/lib/pillar/quarantine` (mode `0700`), which is
**outside every web root**. A quarantined file is not reachable over HTTP even
if the permissions were wrong.

### Listing

```bash
/opt/pillar/venv/bin/pillar quarantine list
```

```text
[abcdef0123456789] /home/alice/public_html/x.php (malicious, 3f2a1b0c9d8e…)
```

Restored records are hidden by default. The API can include them:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/quarantine?include_restored=true'
```

### Restoring

```bash
/opt/pillar/venv/bin/pillar quarantine restore abcdef0123456789
```

```text
Restored to /home/alice/public_html/x.php
```

Restore is deliberately strict:

| Condition | Result |
|---|---|
| Unknown record id | `KeyError` → API `404` |
| Record already restored | `ValueError` → API `409` |
| Vault file missing | `FileNotFoundError` → API `410` |
| Success | File moved back, `restored_at` set, `.meta.json` deleted |

> **Restore does not restore the original mode.** `chmod 000` is applied on
> quarantine and never reversed. A restored file keeps mode `000`, so PHP
> cannot read it and the site breaks in a new way. Fix it explicitly:
>
> ```bash
> chmod 0644 /home/alice/public_html/x.php
> chown alice:alice /home/alice/public_html/x.php
> ```
>
> See [troubleshooting.md](troubleshooting.md#74-the-restored-file-is-unreadable).

### Retention

Nothing prunes the vault. It grows until you prune it. See
[§9 Routine maintenance](#10-routine-maintenance).

---

## 4. Reading WAF events

### API

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  'http://127.0.0.1:8410/waf/events?limit=100'
```

Each event has `id`, `ts`, `client_ip`, `vhost`, `rule_id`, `action`, `detail`.

> **Honest note.** Nothing in the agent writes to the `waf_events` table.
> `FindingsDB.save_waf_event()` exists but has no caller, and the agent has no
> `/waf/event` endpoint for the sensor to post to. The table is therefore empty
> unless something else populates it. The sensor's own JSON-lines log
> (`PILLAR_WAF_LOG`) is the working event source today. See
> [troubleshooting.md](troubleshooting.md#11-waf-events-are-always-empty).

### The sensor log

Set `PILLAR_WAF_LOG` to a path and the sensor writes one JSON object per line:

```json
{"ts":"2026-11-28T00:12:03+07:00","ip":"203.0.113.9","method":"GET","uri":"/index.php?id=1%20UNION%20SELECT","rule_id":"PILLAR_SQLI","severity":"high","action":"block","param":"id"}
```

Only parameter **names** are logged, never values. Evidence strings are capped
at 32 sanitized characters.

### The C extension

The extension does not write an event log of its own. It returns hits to the
caller (`pillar_waf_inspect()`), and the PHP sensor logs them.

---

## 5. Monitor → block rollout

Rules and ML roll out **separately**, with separate switches and separate
thresholds. Do rules first.

### 5.1 Rules

1. **Deploy in monitor mode.** This is the default:
   - PHP sensor: `PILLAR_WAF_MODE=monitor`
   - C extension: `pillar_waf.mode=monitor`

   Hits are logged and reported; nothing is blocked.

2. **Watch the log for a few days.** Look for legitimate traffic that matched:

   ```bash
   jq -r 'select(.action=="monitor") | [.rule_id, .uri] | @tsv' /var/log/pillar/waf.log \
     | sort | uniq -c | sort -rn | head -30
   ```

3. **Tune out false positives** (see [§6](#6-tuning-false-positives)).

4. **Flip to block, per vhost, not globally.** Only `high` severity hits block;
   `medium` and `low` are logged either way.

   ```ini
   ; one pool at a time
   php_admin_value[auto_prepend_file] = /home/alice/pillar/waf/php-sensor/pillar-sensor.php
   ```

   Then set the mode for that vhost. The sensor reads it from the process
   environment (`getenv`, then `$_ENV`, then `$_SERVER`), so an FPM pool
   `env[...]` entry is the reliable place:

   ```ini
   ; /opt/cpanel/ea-php83/root/etc/php-fpm.d/alice.conf
   env[PILLAR_WAF_MODE] = block
   ```

   For the extension, `pillar_waf.mode=block` in that PHP version's
   `php.d/*.ini`.

5. **Start with low-risk sites.** A brochure site with no forms is a better
   first candidate than a checkout.

### 5.2 ML

ML has its own gates and must not be enabled at the same time as rule blocking
on a site you have not baselined.

1. **Make ML log-only.** Set both block thresholds to `1.0`:

   ```ini
   PILLAR_ML_SUPERVISED_BLOCK=1.0
   PILLAR_ML_BASELINE_BLOCK=1.0
   ```

   `Settings` validates `0.0 <= value <= 1.0`, so `1.01` is **rejected** at
   startup. `1.0` is the right value and it is a hard guarantee: the supervised
   score is a sigmoid (strictly `< 1.0`) and the baseline score is
   `1 - exp(-x)` (strictly `< 1.0`), so neither can ever reach `1.0`. ML can
   still `log`; it cannot `block`.

   If you want ML off entirely, set `PILLAR_ML_ENABLED=false` and use
   `pillar waf inspect` offline.

2. **Let the baseline learn.** Either feed it a corpus
   ([§7](#7-building-per-site-baselines)) or enable live learning:

   ```ini
   PILLAR_ML_LEARN_ENABLED=true
   PILLAR_ML_LEARN_SAMPLE_RATE=0.1
   PILLAR_ML_LEARN_FLUSH_SECONDS=60
   ```

   Only **allowed** requests are sampled, so the baseline never learns from an
   attack.

3. **Check readiness.**

   ```bash
   /opt/pillar/venv/bin/pillar waf ml status
   ```

   A site appears under `baselines.sites` once it has a file. A baseline is
   `ready` at `min_samples` observations (default `50`), and a single parameter
   is judged only after `MIN_PARAM_SAMPLES = 5` observations.

4. **Review the logged signals.** `pillar waf inspect --site <site> --value ...`
   shows the per-signal scores without touching live traffic.

5. **Lower the thresholds** to the defaults (`0.90` / `0.95`) once the log is
   clean.

6. **Consider `PILLAR_ML_REQUIRE_AGREEMENT=true`** on high-traffic sites where
   a false positive is expensive. It requires **both** models to exceed their
   block threshold before an ML-only block.

### 5.3 The ML block decision, exactly

From `Detector._decide()`:

1. Any `high` severity rule hit → `block`, score `1.0`. Rules are
   authoritative; ML is not consulted.
2. No signals at all → `allow`.
3. `ml_block = sup_max >= supervised_block or base_max >= baseline_block`.
4. With `require_agreement`, `ml_block` becomes
   `sup_max >= supervised_block and base_max >= baseline_block`.
5. `ml_block` → `block`.
6. Otherwise `sup_max >= supervised_log or base_max >= baseline_log` → `log`.
7. Otherwise `allow`.

The reported `score` is the **maximum** signal score, not a sum.

---

## 6. Tuning false positives

### 6.1 Find which rule fired

The sensor log names it:

```bash
jq -r 'select(.action=="monitor" and .rule_id=="PILLAR_SQLI") | .uri' \
  /var/log/pillar/waf.log | head
```

Or ask the detector directly. `--rules-dir` is required to include the rule
pass; without it the CLI loads no pack and you see ML signals only:

```bash
/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules \
  --param q --value "1' UNION SELECT x FROM y"
```

```text
block (score 1.00): rule:PILLAR-SQLI-UNION=1.00, supervised:request=0.92
  rule       PILLAR-SQLI-UNION        1.000  high on GET:q
  supervised request                  0.920  param q scored 0.920
verdict: BLOCK
```

A `medium` or `low` rule hit alone does **not** produce `log`:

```bash
/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules \
  --param q --value "wp-login.php"
```

```text
allow (score 0.50): rule:PILLAR-ADMIN-WPPROBE=0.50
  rule       PILLAR-ADMIN-WPPROBE     0.500  medium on UA:q
verdict: ALLOW
```

`Detector._decide()` only returns `log` when an **ML** score crosses a log
threshold. A non-high rule hit contributes a signal and raises the reported
score, but on its own it neither blocks nor logs. The PHP sensor logs every hit
it sees (including `medium` and `low`), so the sensor log is the better source
for "what matched". The C extension does not log hits at all — it returns them
to the caller.

### 6.2 Editing rule packs (Python engine)

> **The agent does not load a rule pack today.** `build_state()` points the
> detector at `pillar/waf/rules/`, which does not exist; the shipped pack is at
> `waf/rules/builtin.json` in the repository root. `Detector.from_paths()`
> skips a missing directory silently, so `/waf/inspect` runs ML-only. See
> [api.md](api.md#post-wafinspect). The section below describes the pack format
> for when that path is fixed, and for `pillar waf inspect --rules-dir`.

The agent loads every `*.json` pack from the directory it is given. The shipped
pack is `waf/rules/builtin.json` (21 rules). A pack is:

```json
{
  "name": "pillar-builtin",
  "version": "1.0.0",
  "rules": [
    {
      "id": "PILLAR-SQLI-UNION",
      "severity": "high",
      "action": "block",
      "targets": ["GET", "POST", "COOKIE"],
      "pattern": "union\\s+(all\\s+)?select",
      "flags": "i",
      "description": "SQL injection: UNION SELECT statement",
      "tags": ["sqli", "injection"]
    }
  ]
}
```

| Field | Allowed values |
|---|---|
| `severity` | `low`, `medium`, `high` |
| `action` | `block`, `log` |
| `targets` | any of `GET`, `POST`, `COOKIE`, `UA` |
| `flags` | any of `i`, `m`, `s`, `x`, `u` |

A pack that fails to parse or compile is **skipped with a warning**; the other
packs still load. Duplicate rule ids across packs are dropped, first pack wins
(packs load in sorted filename order).

To lower a rule's impact without deleting it, change `severity` from `high` to
`medium`. It will still be logged but can no longer block.

> **The agent's rule directory is `pillar/waf/rules/` inside the installed
> package**, which does not exist in this repository — the shipped pack lives at
> `waf/rules/builtin.json`. Until that path is corrected, editing a pack has no
> effect on `/waf/inspect`. There is no supported override directory today.

### 6.3 Editing the C extension rules

The extension reads a flat text file (`pillar_waf.rules_path`), one rule per
line:

```text
PILLAR-SQLI-UNION|high|param,ua|(?i)union\s+(all\s+)?select
PILLAR-XSS-SCRIPT|high|param,ua|(?i)<script\b
PILLAR-TRAVERSAL-DOTDOT|high|param|\.\.[/\\]
```

To disable a rule, delete its line or lower its severity to `medium`. Reload
without restarting:

```php
<?php pillar_waf_reload(); ?>
```

`pillar_waf_reload()` returns the number of rules loaded, or `false` if the file
could not be opened. **A failed reload keeps the previously loaded rules
active**, so a transient filesystem problem never disables the WAF.

### 6.4 Raising ML thresholds

| Symptom | Change |
|---|---|
| Supervised model logs too much | Raise `PILLAR_ML_SUPERVISED_LOG` (default `0.60`) |
| Supervised model blocks too much | Raise `PILLAR_ML_SUPERVISED_BLOCK` (default `0.90`) |
| Baseline logs too much | Raise `PILLAR_ML_BASELINE_LOG` (default `0.75`) |
| Baseline blocks too much | Raise `PILLAR_ML_BASELINE_BLOCK` (default `0.95`) |
| Both models are individually noisy | `PILLAR_ML_REQUIRE_AGREEMENT=true` |
| ML is not wanted at all | `PILLAR_ML_ENABLED=false` |

Thresholds are read at startup. Restart `pillar-api.service` after changing
them.

### 6.5 `require_agreement` in practice

With `require_agreement=false` (default), either model alone can block. That is
the right setting for a site with a well-trained baseline.

With `require_agreement=true`, a block needs both. This roughly halves the
false-positive rate and also halves the true-positive rate. Use it when:

- the site has a large, stable baseline, and
- a blocked checkout costs more than a missed attack.

### 6.6 Allowlisting a specific value

There is no per-value allowlist. The supported options are:

1. Lower the rule's severity so it logs instead of blocking.
2. Raise the ML thresholds.
3. Turn on `require_agreement`.
4. Disable the rule for that vhost by giving that pool a different
   `pillar_waf.rules_path` (extension) — the sensor's built-in rules are not
   configurable per vhost.

---

## 7. Building per-site baselines

A baseline is per-site statistics of what *normal* looks like. It is what lets
the detector flag "this parameter never looks like this here" without a
signature.

### 7.1 From a corpus (recommended for a new site)

Collect benign requests as JSONL, one parameter per line:

```jsonl
{"param": "q", "value": "blue cotton shirt"}
{"param": "page", "value": "2"}
{"param": "sort", "value": "price_asc"}
```

Then:

```bash
/opt/pillar/venv/bin/pillar waf ml baseline shop.example.com benign.jsonl \
  --min-samples 50
```

```json
{
  "site": "shop.example.com",
  "observed": 1200,
  "stats": {
    "site_id": "shop.example.com",
    "observations": 1200,
    "params": 14,
    "ready": true,
    "min_samples": 50,
    "param_counts": {"q": 400, "page": 300, ...}
  }
}
baseline written to /var/lib/pillar/ml/baselines/shop_example_com.json
```

Blank lines and lines starting with `#` are skipped. Malformed lines are
reported and skipped, not fatal.

The site id is sanitized into a filename: every character outside
`[A-Za-z0-9_-]` becomes `_`, so `shop.example.com` becomes
`shop_example_com.json`. The sanitizer also rejects `..`, path separators and
Windows device names.

### 7.2 From live traffic

```ini
PILLAR_ML_LEARN_ENABLED=true
PILLAR_ML_LEARN_SAMPLE_RATE=0.1
PILLAR_ML_LEARN_FLUSH_SECONDS=60
```

`BaselineLearner` samples 10% of **allowed** requests, folds them into the
in-memory baseline, and flushes every 60 seconds. At most 32 parameters per
request are observed. Any error is logged and swallowed; learning never affects
a request.

Check progress:

```bash
/opt/pillar/venv/bin/pillar waf ml status
```

### 7.3 Feeding one request explicitly

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"site":"shop.example.com","params":{"q":"blue shoes"}}' \
  http://127.0.0.1:8410/waf/observe
```

```json
{"site":"shop.example.com","observed":1,"ready":false,"observations":1}
```

> **Bug to be aware of.** `POST /waf/observe` builds a **fresh**
> `BaselineStore`, never calls `load_all()`, observes the new values and then
> `save_all()` — which overwrites the site's file with only the new
> observations. Calling it on a site that already has a baseline **resets that
> baseline**. Verified: 60 observations, then one `/waf/observe` call, leaves
> `observations: 1`. Use `pillar waf ml baseline` (which also overwrites, but
> from a full corpus) or live learning instead. See
> [troubleshooting.md](troubleshooting.md#65-post-wafobserve-resets-a-baseline).

### 7.4 Refreshing a baseline

Rebuild it from a fresh corpus and write over the file:

```bash
/opt/pillar/venv/bin/pillar waf ml baseline shop.example.com benign-2026-12.jsonl
systemctl restart pillar-api.service
```

The API loads baselines at startup, so a restart is required for a rebuilt file
to take effect in the detector.

---

## 8. Training a custom supervised model

The shipped model is a seed trained on a small built-in corpus. Training on
your own labelled traffic is the "advanced model" path.

### 8.1 Corpus format

One JSON object per line:

```jsonl
{"value": "customer@example.com", "label": 0}
{"value": "blue cotton shirt", "label": 0}
{"value": "1 union select password from users", "label": 1}
{"value": "<script>document.cookie</script>", "label": 1}
```

`label` is `0` (benign) or `1` (malicious). Blank lines and `#` comments are
skipped; malformed lines are reported and skipped.

### 8.2 Train

```bash
/opt/pillar/venv/bin/pillar waf ml train corpus.jsonl \
  --epochs 50 --lr 0.1 --l2 1e-4 --seed 0 \
  --output /var/lib/pillar/ml/supervised.json
```

| Option | Default | Range |
|---|---|---|
| `--epochs` | `20` | 1–500 |
| `--lr` | `0.1` | 0.0001–10.0 |
| `--l2` | `1e-4` | ≥ 0 |
| `--seed` | `0` | any int |
| `--output` | `<state>/ml/supervised.json` | path |

Output:

```json
{
  "samples": 4200,
  "metrics": {"accuracy": 0.981, "precision": 0.973, "recall": 0.966, "f1": 0.969, ...}
}
model written to /var/lib/pillar/ml/supervised.json
```

The model is a logistic regression over a 4096-dimension signed hashed n-gram
vector (character 2-, 3- and 4-grams). It is pure Python — no numpy, no
scikit-learn.

### 8.3 Deploy it

```bash
systemctl restart pillar-api.service
/opt/pillar/venv/bin/pillar waf ml status     # confirm the new metadata
```

`load_or_seed()` loads the file if it is valid. A corrupt or wrong-format file
is logged and **replaced by the seed model** rather than raising, so a bad model
can never take the WAF offline.

### 8.4 Validate before deploying

```bash
/opt/pillar/venv/bin/pillar waf inspect --value "1' UNION SELECT password FROM users--"
/opt/pillar/venv/bin/pillar waf inspect --value "customer@example.com"
```

Expect `BLOCK` and `ALLOW` respectively. If a benign sample blocks, the corpus
is unbalanced or the thresholds are too low.

Add `--rules-dir /usr/local/src/Pillar/waf/rules` to include the deterministic
rule pass. Without it the CLI (like the agent) loads no rule pack and you are
testing the ML models alone.

---

## 9. Threat intel: the hub, and what fair use means here

### What syncs, and how often

There is one source: your **Pillar Hub**. The client asks for
`channels/<channel>.json`; if the channel has not changed the hub answers `304`
and the sync costs one conditional request and no download.

| Setting | Default | Meaning |
|---|---|---|
| `PILLAR_HUB_URL` | *(empty, required)* | The hub's published web root |
| `PILLAR_HUB_PUBKEYS` | *(empty, required)* | The hub's base64 ed25519 public key(s) |
| `PILLAR_HUB_CHANNEL` | `stable` | `stable` or `canary` |
| `PILLAR_HUB_INTERVAL_MINUTES` | `15` | Minimum minutes between syncs |
| `PILLAR_HUB_MAX_STALE_HOURS` | `72` | Past this, health reports "stale" |

`pillar-intel.timer` fires every 15 minutes. `PILLAR_HUB_INTERVAL_MINUTES` is a
floor inside the client: a longer value skips syncs, a shorter one cannot make
the timer fire sooner.

There are no feed credentials on this server and no per-feed cadence to tune. The
upstream fetch intervals belong to the hub — it is the one making those requests.

### What a snapshot gives you

A verified snapshot installs hashes (SHA-256/1/MD5), IOCs, public YARA rules, WAF
rules and a seed supervised ML model. Two properties matter operationally:

- **Withdrawals propagate.** The hub removes a hash that turned out to be a false
  positive, and the next sync deletes it here. The directory of YARA rules is
  replaced to match the snapshot, so a withdrawn rule stops running.
- **Provenance is preserved.** Each indicator keeps the name of the feed it
  actually came from, so the per-source counts on the Threat intel page are
  truthful rather than all relabelled "hub".

The built-in PHP/webshell rules are always merged in. A hub's public rule pack is
largely Windows-PE malware and must never displace the rules that matter on a
hosting server.

### Fair use

Your hub is the component that fetches upstream data, so the upstream terms bind
the hub, not each cPanel server:

- abuse.ch data is free under the
  [Fair Use Principles](https://abuse.ch/terms-of-use/#principles) — free for
  not-for-profit use within query/export volume limits.
- **Commercial use of MalwareBazaar, URLhaus and ThreatFox may require a Spamhaus
  subscription.**
- abuse.ch data **must not** be used to train AI models without written consent.
- **Redistributing the data to servers you do not run may count as
  redistribution** under those terms. If third parties pull from your hub, read
  the hub's legal checklist before you publish to them.

Pillar never trains on feed data. The ML corpora are operator-supplied, and
per-site baselines learn only from that site's own traffic.

### Manual sync

```bash
systemctl start pillar-intel.service
/opt/pillar/venv/bin/pillar intel sync
/opt/pillar/venv/bin/pillar intel status
```

`--only` filters the reported result dictionary; the pass still runs the sync.
There is only one job, named `hub`.

`pillar intel sync` **exits non-zero** when the hub is not configured, naming the
missing setting. That is deliberate: a failed `pillar-intel.service` is visible,
whereas a sync that silently does nothing is not. A sync that runs but cannot
reach the hub reports `-1` and still exits 0 — the previous snapshot keeps
working.

### Force a full re-download

The ETag of the last channel pointer is cached under `<state_dir>/hub/`. Removing
it makes the next sync a full fetch rather than a conditional one:

```bash
rm -f /var/lib/pillar/hub/*.etag
/opt/pillar/venv/bin/pillar intel sync
```

---

---

## 10. Routine maintenance

### Log rotation

`/etc/logrotate.d/pillar` covers `/var/log/pillar/*.log`:

```text
daily, rotate 14, compress, delaycompress, missingok, notifempty,
create 0640 pillar pillar
```

Services log to the journal, so this only matters for files written to
`/var/log/pillar` (the sensor's `PILLAR_WAF_LOG`, the hooks' `hooks.log`).

```bash
journalctl --disk-usage
journalctl -u 'pillar-*' --vacuum-time=30d
```

### Cache growth

| Artifact | Location | Typical size | Grows because |
|---|---|---|---|
| Intel SQLite | `/var/lib/pillar/pillar.db` | tens of MB | Every indicator, finding, quarantine record and WAF event |
| YARA rules | `/var/lib/pillar/yara-rules` | ~2–20 MB | Replaced wholesale each sync; never grows unbounded |
| Hub snapshots | `/var/lib/pillar/hub/snapshots` | bounded | The last three are kept; older ones are pruned |
| Baselines | `/var/lib/pillar/ml/baselines` | ~50–500 KB per site | One file per site |
| Quarantine vault | `/var/lib/pillar/quarantine` | unbounded | Nothing prunes it |

Check:

```bash
du -sh /var/lib/pillar/*
sqlite3 /var/lib/pillar/pillar.db \
  "SELECT 'indicators', COUNT(*) FROM indicators
   UNION ALL SELECT 'findings', COUNT(*) FROM findings
   UNION ALL SELECT 'quarantine', COUNT(*) FROM quarantine
   UNION ALL SELECT 'waf_events', COUNT(*) FROM waf_events;"
```

### Quarantine retention

Nothing prunes the vault. Decide a retention window and prune deliberately.
**Never** delete a vault file without also deleting its record, or the record
becomes a dangling `410` on restore.

```bash
# list records older than 90 days (quarantined_at is a Unix timestamp)
sqlite3 /var/lib/pillar/pillar.db \
  "SELECT id, original_path, datetime(quarantined_at,'unixepoch')
   FROM quarantine
   WHERE restored_at IS NULL
     AND quarantined_at < strftime('%s','now','-90 days');"
```

To drop one, remove the file, its `.meta.json`, and the row:

```bash
ID=abcdef0123456789
rm -f "/var/lib/pillar/quarantine/${ID:0:2}/$ID" \
      "/var/lib/pillar/quarantine/${ID:0:2}/$ID.meta.json"
sqlite3 /var/lib/pillar/pillar.db "DELETE FROM quarantine WHERE id='$ID';"
```

### Findings retention

The `findings` table is append-only. Prune it on the same schedule:

```bash
sqlite3 /var/lib/pillar/pillar.db \
  "DELETE FROM findings WHERE ts < strftime('%s','now','-180 days');"
sqlite3 /var/lib/pillar/pillar.db "VACUUM;"
```

### Baseline hygiene

A baseline that has learned from a compromised period is worse than none.
After cleaning an incident, rebuild that site's baseline from a fresh corpus.

### Health check

```bash
systemctl is-active pillar.target pillar-api.service pillar-watch.service \
                         pillar-remediate.service
curl -s http://127.0.0.1:8410/health | jq
/opt/pillar/venv/bin/pillar intel status | jq '.sync_state'
/opt/pillar/venv/bin/pillar waf ml status | jq '.baselines.sites'
```

`/health` reports `components.yara`, `components.ml` and `components.intel` as
booleans. A `false` there is the fastest way to spot a degraded install.

### The privileged remediation helper

`pillar-remediate.service` is the only Pillar process that writes under `/home`.
The watcher and API run unprivileged and cannot touch customer web roots, so
they forward quarantine/clean/restore to this helper over a unix socket.

```bash
systemctl status pillar-remediate.service
ls -l /var/lib/pillar/remediate.sock     # expect: srw-rw---- root pillar
journalctl -u pillar-remediate -f
```

**If remediation silently does nothing** — files are found but never
quarantined, and the log says `skipped: no cleaner configured` — the socket is
the cause. Check, in order:

1. `systemctl is-active pillar-remediate.service` — if it is crash-looping,
   `journalctl -u pillar-remediate` names the reason. A `226/NAMESPACE` error
   means a `ReadWritePaths=` entry names a directory that does not exist; the
   optional web roots must be written with a leading `-`.
2. `ls -l /var/lib/pillar/remediate.sock` — it must exist and be `root:pillar`
   mode `0660`. If it is `root:root`, the helper could not resolve the `pillar`
   group and the clients get `EACCES`.
3. The helper has no network access by design
   (`RestrictAddressFamilies=AF_UNIX`); it is not supposed to reach anything
   except its socket.

---

## 11. When malware is found

### 11.1 Triage

1. **Read the reasons.** They tell you which layer fired:

   ```bash
   curl -s -H "Authorization: Bearer $TOKEN" \
     'http://127.0.0.1:8410/findings?verdict=malicious&limit=20' | jq
   ```

2. **Decide whether it is real.** A hash hit is near-certain. A single YARA hit
   is `suspicious` and needs a look. A heuristic hit is a pattern, not proof.

3. **Look at the file before it moves.** In `detect-only` nothing has moved yet:

   ```bash
   head -c 2000 /home/alice/public_html/suspect.php
   ```

4. **Check the account's other sites.** Malware usually arrives with a
   foothold:

   ```bash
   /opt/pillar/venv/bin/pillar scan /home/alice
   ```

### 11.2 Quarantine

In `active` mode this happens automatically. To do it for one file without
changing the server mode:

```bash
/opt/pillar/venv/bin/pillar scan /home/alice/public_html/suspect.php --mode active
```

The file moves to the vault with `chmod 000` and a metadata record.

### 11.3 Clean

The CLI does **not** wire an `InjectionCleaner` into the executor, so `clean`
reports `skipped: no cleaner configured`. Cleaning is a manual step today:

1. Quarantine the file (above), or move it aside yourself.
2. Replace it from a known-good source (the plugin/theme vendor, a backup).
3. Re-scan the directory.

`pillar/remediation/cleaner.py` implements byte-exact injection excision
(`InjectionCleaner.clean_file(path, injections)`), but nothing in the CLI calls
it. Do not assume `active` mode cleans anything.

### 11.4 Restore

Only if the finding was a false positive:

```bash
/opt/pillar/venv/bin/pillar quarantine restore <record-id>
chmod 0644 /home/alice/public_html/suspect.php   # restore does NOT fix the mode
chown alice:alice /home/alice/public_html/suspect.php
```

### 11.5 Escalate

Beyond a single file, work the host:

```bash
# suspicious cron entries (report only)
/opt/pillar/venv/bin/pillar remediate cron

# remove them
/opt/pillar/venv/bin/pillar remediate cron --apply

# suspicious processes (report only)
/opt/pillar/venv/bin/pillar remediate processes

# kill them
/opt/pillar/venv/bin/pillar remediate processes --kill

# WordPress integrity + vulnerable plugins/themes + suspicious admins
/opt/pillar/venv/bin/pillar remediate wordpress /home/alice/public_html

# and apply core/plugin/theme updates
/opt/pillar/venv/bin/pillar remediate wordpress /home/alice/public_html --apply
```

`remediate cron` scans `/var/spool/cron` by default; `--dir` overrides it.
`remediate wordpress` requires `wp-cli` on `PATH` and exits 1 if it is missing.

If the account is compromised at the OS level, Pillar cannot help. See
[security-model.md](security-model.md#4-what-pillar-does-not-protect-against).

### 11.6 After the incident

1. Rebuild the site's baseline (it may have learned the attacker's traffic).
2. Re-scan the whole account.
3. Review `pillar remediate cron` output for persistence.
4. Rotate the account's cPanel password and any credentials in the site's
   config files.

---

## 12. Multi-account operations

### Scanning one account

```bash
/opt/pillar/venv/bin/pillar scan /home/alice --owner alice
```

`--owner` sets the account name used for per-user policy and for the
quarantine record's `owner` field. Without it, `pillar scan` passes `None`, so
per-user policy does not apply and the quarantine record has no owner.

`pillar watch` derives the owner automatically from the path
(`/home/<user>/...`).

### Scanning every account

```bash
for d in /home/*/; do
  user=$(basename "$d")
  echo "== $user"
  /opt/pillar/venv/bin/pillar scan "$d" --owner "$user"
done
```

This is serial on purpose. Running many scans in parallel multiplies YARA
memory and SQLite write contention; see
[troubleshooting.md](troubleshooting.md#9-high-cpu-memory).

### Per-account policy

`PolicyEngine(mode=..., per_user={...})` is the mechanism. The CLI has no flag
for it, so per-account policy today means either:

- running `pillar scan --mode detect-only` for the accounts you want to protect
  from remediation, or
- calling `PolicyEngine` from your own script.

### Account scoping in the user plugin

The cPanel user plugin never trusts the agent's filtering. Every record is
re-checked against the calling account:

- `assert_own_path($path, $user)` rejects relative paths, NUL and newline
  injection, any `..` component, and any path whose **symlink-resolved** form
  escapes `/home/<user>/`.
- `filter_own($records, $user)` drops any record whose `owner` differs from the
  caller or whose `original_path` fails `assert_own_path()`.
- `restore` and `scan` are POST-only with a CSRF token, and both call
  `assert_own_path` before touching the agent.

This is defence in depth, not a substitute for the agent's own checks. See
[security-model.md](security-model.md#33-account-scoping-in-the-user-plugin).

### Suspending an account

The hooks call `POST /api/v1/watch/suspend`, which the agent serves at
`/watch/suspend` (the `/api/v1` prefix is stripped in middleware).

`pillar watch` reads the watch registry on start and includes only
non-suspended accounts' roots. Suspending an account therefore records the
state immediately, and removes its files from coverage when the watcher next
starts:

```bash
systemctl restart pillar-watch.service   # pick up the new registry state
```

A suspension does not interrupt an already-running watcher mid-scan; restart
the unit (or the whole `pillar.target`) when immediate effect matters.

```bash
# what the registry knows
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/watch | jq
```

---

## 13. Command reference

Every command in `pillar/cli.py`.

| Command | Arguments / options | Purpose |
|---|---|---|
| `pillar version` | — | Print `pillar 0.1.0` |
| `pillar watch` | `--path/-p` (repeatable, overrides `PILLAR_WATCH_PATHS`), `--debounce` (0.1–60.0, overrides `PILLAR_WATCH_DEBOUNCE_SECONDS`), `--mode` | Real-time scanning of the given roots plus the watch registry, until SIGINT/SIGTERM |
| `pillar scan PATH` | `--mode`, `--owner` | Scan a file or tree and apply policy |
| `pillar intel sync` | `--only` (comma-separated feed names) | One sync pass across all enabled feeds |
| `pillar intel status` | — | Feed sync state, artifacts, cache counts |
| `pillar quarantine list` | — | List quarantined files |
| `pillar quarantine restore ID` | record id | Restore a quarantined file |
| `pillar remediate cron` | `--dir` (default `/var/spool/cron`), `--apply` | Find (and optionally remove) suspicious cron entries |
| `pillar remediate processes` | `--kill` | Find (and optionally kill) suspicious processes |
| `pillar remediate wordpress PATH` | `--apply` | Audit (and optionally update) a WordPress install |
| `pillar remediate-serve` | `--socket` (default `<state_dir>/remediate.sock`), `--allow-root` (repeatable) | Run the privileged remediation helper. Started by `pillar-remediate.service`; not meant to be run by hand |
| `pillar waf inspect` | `--param` (default `q`), `--value` (required), `--site`, `--rules-dir` | Score one value through rules + both models |
| `pillar waf ml status` | — | Supervised model and baseline status |
| `pillar waf ml train CORPUS` | `--output`, `--epochs`, `--lr`, `--l2`, `--seed` | Train the supervised model |
| `pillar waf ml baseline SITE CORPUS` | `--min-samples` (default 50) | Build a per-site baseline |

`pillar` with no arguments prints help (`no_args_is_help=True`).

> **Not a command:** `pillar token create`. It appears in
> `cpanel/whm-plugin/install.sh` and `pillar_whm.conf` but does not exist.
> Generate tokens with
> `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`.
