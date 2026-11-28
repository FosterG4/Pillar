# Pillar troubleshooting

Symptom → cause → fix, organised by area. Every entry names the command that
confirms the diagnosis.

Related: [install.md](install.md), [admin-guide.md](admin-guide.md),
[api.md](api.md), [security-model.md](security-model.md).

Paths assume the packaged layout: CLI at `/opt/pillar/venv/bin/pillar`, config
at `/etc/pillar/pillar.env`, state at `/var/lib/pillar`.

---

## 1. The agent will not start

### 1.1 `RuntimeError: PILLAR_API_TOKEN is not set`

**Symptom**

```bash
systemctl status pillar-api.service
```

```text
RuntimeError: PILLAR_API_TOKEN is not set; refusing to start the API.
Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"
```

**Cause** — `create_app()`'s lifespan handler refuses to serve an
unauthenticated control plane. `PILLAR_API_TOKEN` is empty or the unit cannot
see it.

**Fix**

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(32))'
vi /etc/pillar/pillar.env          # PILLAR_API_TOKEN=<the value>
chown root:pillar /etc/pillar/pillar.env
chmod 0600 /etc/pillar/pillar.env
systemctl restart pillar-api.service
```

**Confirm**

```bash
systemctl show pillar-api.service -p EnvironmentFiles
grep -c '^PILLAR_API_TOKEN=.\+' /etc/pillar/pillar.env    # must print 1
```

If the file is correct but the service still fails, the unit is not reading it.
Check `EnvironmentFile=-/etc/pillar/pillar.env` is present in the unit.

### 1.2 `address already in use` on port 8410

**Symptom**

```text
ERROR:    [Errno 98] error while attempting to bind on address ('127.0.0.1', 8410):
          address already in use
```

**Cause** — something else holds 8410, or an old `uvicorn` was started by hand
and never stopped.

**Fix**

```bash
ss -ltnp | grep 8410
```

If the PID belongs to a stray `uvicorn`, stop it:

```bash
kill <PID>
systemctl restart pillar-api.service
```

If it belongs to another service, change the port in the unit **and** in every
consumer (`/etc/pillar/whm.conf`, `/etc/pillar/user.conf`,
`/etc/pillar/hooks.conf`, `PILLAR_AGENT_URL` for the sensor).

**Confirm**

```bash
ss -ltnp | grep 8410     # exactly one listener, 127.0.0.1:8410
curl -s http://127.0.0.1:8410/health | jq .status
```

### 1.3 `database is locked`

**Symptom** — the API or CLI hangs, then:

```text
sqlite3.OperationalError: database is locked
```

**Cause** — SQLite allows one writer. Two processes writing
`/var/lib/pillar/pillar.db` at once (typically `pillar watch` and a manual
`pillar scan`, or two `pillar scan` runs in parallel) will contend.

**Fix**

1. Do not run scans in parallel. The admin guide's per-account loop is serial
   on purpose.
2. Stop the watcher while doing a large manual scan:

   ```bash
   systemctl stop pillar-watch.service
   /opt/pillar/venv/bin/pillar scan /home/alice
   systemctl start pillar-watch.service
   ```

3. If the lock persists, a process died holding it:

   ```bash
   fuser -v /var/lib/pillar/pillar.db
   ```

**Confirm**

```bash
sqlite3 /var/lib/pillar/pillar.db 'PRAGMA integrity_check;'   # → ok
```

### 1.4 `pillar-api.service` is not in `pillar.target`

**Symptom** — `systemctl status pillar.target` is active but
`pillar-api.service` is inactive, and the API is unreachable.

**Cause** — `deploy/install.sh` probes `import pillar.api.app`. If the import
fails it writes
`/etc/systemd/system/pillar.target.d/10-no-api.conf`, which removes the API
from the target's `Wants=`.

**Fix**

```bash
/opt/pillar/venv/bin/python -c 'import pillar.api.app; print("ok")'
```

If that fails, the install is incomplete — reinstall:

```bash
sh deploy/install.sh
```

If it succeeds, remove the stale drop-in:

```bash
rm -f /etc/systemd/system/pillar.target.d/10-no-api.conf
systemctl daemon-reload
systemctl enable --now pillar-api.service
```

**Confirm**

```bash
systemctl show pillar.target -p Wants
```

---

## 2. `pillar intel sync` fails

There is one intel source: a Pillar Hub. These are the hub failures you can hit,
in the order you are likely to hit them.

### 2.1 `PILLAR_HUB_URL is required`

**Symptom**

```text
error: PILLAR_HUB_URL is required: Pillar has no standalone feed mode, so
threat intel can only come from a Pillar Hub
```

and `systemctl status pillar-intel.service` shows a failed unit.

**Cause** — the server has no hub configured. Pillar used to fall back to
fetching the feeds itself; that mode is gone, so there is nothing to fall back
to. This is a *loud* failure by design: the alternative is a server that looks
healthy and has no threat data.

**Fix**

```bash
grep -E '^PILLAR_HUB_(URL|PUBKEYS)=' /etc/pillar/pillar.env
```

Add both, then `systemctl restart pillar-intel.timer` and
`pillar intel sync`. Note that `pillar scan` never needed this and still works
without a hub — a server with no intel still flags webshells from heuristics and
YARA.

### 2.2 `PILLAR_HUB_PUBKEYS is required; refusing to sync unverified data`

**Cause** — a URL with no pinned key. Nothing could verify a snapshot, so the
client refuses to fetch at all rather than trust whatever the network returns.

**Fix** — put the hub's base64 ed25519 **public** key in
`PILLAR_HUB_PUBKEYS`. Comma-separate several during a key rotation.

### 2.3 `PILLAR_HUB_PUBKEYS is malformed`

**Symptom** — `error: PILLAR_HUB_PUBKEYS is malformed: ...`

**Cause** — the value is not a base64 ed25519 public key: a truncated paste, a
private key pasted by mistake, or extra whitespace/quotes.

**Fix** — copy the key exactly as `pillar-hub keygen` printed it. A malformed
key is an error rather than a warning that continues, because continuing would
mean verifying against a key set that verifies nothing.

```bash
grep '^PILLAR_HUB_PUBKEYS=' /etc/pillar/pillar.env | cat -A
```

Expected: `PILLAR_HUB_PUBKEYS=<base64>=$` — no `^M`, no trailing space, no
surrounding quotes.

### 2.4 `channel pointer returned HTTP 404`

**Cause** — `PILLAR_HUB_URL` points somewhere that is not the published web
root. The client asks for `<url>/channels/stable.json`.

**Fix** — the URL must be the directory that contains `channels/` and
`snapshots/`, e.g. `https://hub.example.net/pillar/`, not the repository root
and not the snapshot directory.

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  "$(grep '^PILLAR_HUB_URL=' /etc/pillar/pillar.env | cut -d= -f2-)/channels/stable.json"
# must be 200
```

### 2.5 `manifest signature does not match any pinned public key`

**Cause** — the snapshot on the hub was signed with a different key than the one
this server pinned. Usually the hub rotated its signing key, or the client was
given the key from a different channel.

**Fix** — read the public key from the hub (`pillar-hub status` shows it, or the
hub's `.env`), and add it to `PILLAR_HUB_PUBKEYS`, comma-separated with the old
one, so both verify during the rotation. Remove the old key once every server has
synced.

Confirmed behaviour, reproduced against a real published hub: a tampered
manifest is rejected, the previous snapshot stays active, and the cache is
untouched.

### 2.6 The snapshot is always "stale"

**Cause** — the hub is unreachable, or the sync is failing and the last good
snapshot keeps ageing. Staleness is a warning, not a failure: scanning, the WAF
and quarantine keep working.

**Fix**

```bash
pillar intel sync              # is the sync failing, and why?
journalctl -u pillar-intel -n 50 --no-pager
pillar intel status            # age of the installed snapshot
```

If the sync reports `-1` while the hub is healthy, the bundle is being rejected —
look for the reason in the warning line.

### 2.7 The sync interval seems to be ignored

**Cause** — `pillar intel sync` is run by `pillar-intel.timer`, which fires
every 15 minutes. `PILLAR_HUB_INTERVAL_MINUTES` is a *floor* inside the client:
if it is set longer than the timer, syncs are skipped until the floor passes. A
setting shorter than the timer cannot take effect; change the timer instead.

One thing to know before you lower it: an unchanged channel costs **one**
conditional request (`If-None-Match` → `304`) and no download, so a fast timer is
cheap. The upstream abuse.ch/OTX rate limits are the *hub's* problem now, not
each server's.

```ini
[Timer]
OnUnitActiveSec=5min
```

```bash
systemctl daemon-reload
systemctl restart pillar-intel.timer
```

**Confirm**

```bash
systemctl list-timers pillar-intel.timer --no-pager
pillar intel status
```
---

---

## 3. YARA is not loading

### 3.1 `yara-python` is missing

**Symptom** — `/health` reports `"yara": false`, and the journal shows:

```text
yara-python not installed; YARA scanning disabled
```

**Cause** — the `yara` extra was not installed.

**Fix**

```bash
/opt/pillar/venv/bin/pip install 'yara-python>=4.5'
systemctl restart pillar-api.service pillar-watch.service
```

**Confirm**

```bash
/opt/pillar/venv/bin/python -c 'import yara; print(yara.__version__)'
curl -s http://127.0.0.1:8410/health | jq .components.yara   # → true
```

### 3.2 One bad rule file disables everything

**Symptom** — YARA loads but `rule_count` is far below the number of files, or
zero.

**Cause** — a malformed rule. `YaraEngine._largest_compilable()` bisects the
source set to isolate offenders, so a single bad file should **not** disable
YARA. If it does, the failure is at the top level (e.g. `yara.compile` itself
is broken).

**Fix** — check the journal for the skip messages:

```bash
journalctl -u pillar-api.service --since today | grep -i yara
```

```text
YARA: compiled 1987 rule files from /var/lib/pillar/yara-rules (3 skipped)
YARA: skipping rule bad_rule (does not compile)
```

Skipped files are expected and harmless. To find them:

```bash
/opt/pillar/venv/bin/python - <<'PY'
from pathlib import Path
import yara
d = Path("/var/lib/pillar/yara-rules")
bad = []
for p in sorted(d.glob("*.yar")) + sorted(d.glob("*.yara")):
    try:
        yara.compile(filepath=str(p))
    except Exception as exc:
        bad.append((p.name, str(exc).splitlines()[0]))
print(f"{len(bad)} bad of {len(list(d.glob('*.yar')))}")
for name, err in bad[:20]:
    print(name, "->", err)
PY
```

**Confirm**

```bash
/opt/pillar/venv/bin/python -c '
from pillar.scanner.yara_engine import YaraEngine
e = YaraEngine(__import__("pathlib").Path("/var/lib/pillar/yara-rules"))
print("available:", e.available, "rules:", e.rule_count, "skipped:", e.skipped_count)
'
```

### 3.3 Antivirus is locking the rule files

**Symptom** — on a Windows development box, rules written by the hub sync are
unreadable immediately after the swap.

**Cause** — Windows Defender scans a freshly written file and holds a lock.
`_compile_dir()` catches `OSError` per file and counts it in `_skipped`.

**Fix** — this is a development-only problem. On a Linux server it does not
occur. On Windows, add an exclusion for the state directory, or re-run the
compile after a moment.

**Confirm**

```bash
journalctl -u pillar-api.service | grep 'cannot read'
```

### 3.4 YARA rules never appear

**Symptom** — `/var/lib/pillar/yara-rules` is empty, or rule files from an old
install are still there, after a sync.

**Cause** — the snapshot's YARA part was not installed. Possibilities:

1. the last sync was rejected or the hub was unreachable — it logs
   `hub sync failed, keeping the previous snapshot: <reason>`;
2. the snapshot genuinely carries no rules (a hub-side data problem, not a
   client one);
3. a stale snapshot is still active because every newer one failed verification.

**Fix**

```bash
/opt/pillar/venv/bin/pillar intel sync          # what does the sync say?
/opt/pillar/venv/bin/pillar intel status        # installed version and artifacts
ls -1 /var/lib/pillar/yara-rules/*.yar | wc -l
```

Two behaviours worth knowing:

- **The rules directory is replaced, not appended to.** After a successful sync
  it contains exactly the snapshot's rules, so a rule the hub withdrew is
  deleted. If files from an older install are still present and the sync reports
  success, the snapshot itself contains them.
- `pillar intel status` reports the rule-file count under
  `feed_files.hub_yara_rules`.

If you need to force a re-download, the ETag is cached under
`<state_dir>/hub/`; deleting that file makes the next sync a full fetch:

```bash
rm -f /var/lib/pillar/hub/*.etag
/opt/pillar/venv/bin/pillar intel sync
```
---

## 4. The WAF sensor returns 404 for every URL

### 4.1 The FPM `php_admin_value` gotcha

**Symptom** — every URL on one vhost returns **404**, not 500. The site worked
before the sensor was installed. Apache's error log shows the FPM worker dying
at startup.

**Cause** — `php_admin_value[<unknown>]` in an FPM pool file. The pool parser
accepts only real INI directive names in that position. An unknown name kills
the worker, and Apache then has no handler for the vhost, so it returns 404.

The most common mistake is putting the extension's settings there:

```ini
; WRONG — pillar_waf.mode is not a PHP INI directive
php_admin_value[pillar_waf.mode] = block
```

**Fix** — remove the offending line from the pool file. Put `pillar_waf.*` in
`php.d/*.ini` instead:

```ini
; /opt/cpanel/ea-php83/root/etc/php.d/99-pillar_waf.ini
extension=pillar_waf.so
pillar_waf.mode=monitor
pillar_waf.rules_path=/opt/pillar/rules/waf.txt
```

`php_admin_value[auto_prepend_file]` **is** valid — `auto_prepend_file` is a
real INI name.

**Confirm**

```bash
# the pool file must contain only real INI names
grep -n 'php_admin_value' /opt/cpanel/ea-php83/root/etc/php-fpm.d/alice.conf
systemctl reload ea-php83-php-fpm
curl -s -o /dev/null -w '%{http_code}\n' https://alice.example.com/   # → 200
```

Check the FPM log for the worker death:

```bash
tail -n 50 /opt/cpanel/ea-php83/root/var/log/php-fpm/error.log
```

### 4.2 `curl 127.0.0.1` with a `Host:` header returns 404

**Symptom**

```bash
curl -H 'Host: alice.example.com' http://127.0.0.1/index.php
# 404
```

**Cause** — Apache matches the vhost on the destination IP. `127.0.0.1` is not
the vhost's address, so the request falls through to the default vhost, which
has no matching document root.

**Fix** — use the server's real IP, or `--resolve`:

```bash
SERVER_IP=$(hostname -I | awk '{print $1}')
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Host: alice.example.com' "http://$SERVER_IP/index.php"

# or, without touching DNS
curl -s -o /dev/null -w '%{http_code}\n' \
  --resolve alice.example.com:80:$SERVER_IP \
  http://alice.example.com/index.php
```

**Confirm** — the second form returns the same status as a real browser
request.

### 4.3 The sensor file is not readable by the account

**Symptom** — 500 with `failed to open stream: Permission denied` in the PHP
error log.

**Cause** — `auto_prepend_file` points at a path the FPM user cannot read.

**Fix**

```bash
ls -l /home/alice/pillar/waf/php-sensor/pillar-sensor.php
# must be readable by the account that runs the pool
chown alice:alice /home/alice/pillar/waf/php-sensor/pillar-sensor.php
chmod 0644 /home/alice/pillar/waf/php-sensor/pillar-sensor.php
```

Also check that every parent directory is traversable by that user.

**Confirm**

```bash
sudo -u alice test -r /home/alice/pillar/waf/php-sensor/pillar-sensor.php && echo readable
```

---

## 5. The WAF blocks legitimate traffic

### 5.1 Find which rule fired

**Symptom** — a real customer gets a 403.

**Cause** — a `high` severity rule matched. Only `high` can block.

**Fix** — identify it from the sensor log:

```bash
jq -r 'select(.action=="block") | [.ts, .rule_id, .param, .uri] | @tsv' \
  /var/log/pillar/waf.log | tail -20
```

Or reproduce it offline. `--rules-dir` is required to include the rule pass:

```bash
/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules \
  --param q --value "the exact value"
```

```text
block (score 1.00): rule:PILLAR-SQLI-UNION=1.00, supervised:request=0.92
  rule       PILLAR-SQLI-UNION        1.000  high on GET:q
  supervised request                  0.920  param q scored 0.920
verdict: BLOCK
```

### 5.2 Allowlist it

There is no per-value allowlist. In order of preference:

1. **Lower the rule's severity** so it logs instead of blocking.

   Extension rules file (`pillar_waf.rules_path`):

   ```
   # before
   PILLAR-SQLI-UNION|high|param,ua|(?i)union\s+(all\s+)?select
   # after
   PILLAR-SQLI-UNION|medium|param,ua|(?i)union\s+(all\s+)?select
   ```

   Then reload without a restart:

   ```php
   <?php var_dump(pillar_waf_reload()); ?>
   ```

   A failed reload keeps the previous rules active, so this is safe.

2. **Narrow the rule's targets.** Remove `ua` if the false positive is in a
   User-Agent, or restrict to `param`.

3. **Give that vhost a different rules file.** Set a per-pool
   `pillar_waf.rules_path` pointing at a trimmed copy.

4. **Turn the rule off for the whole server** by deleting its line.

For the Python engine's packs, edit the JSON and restart
`pillar-api.service`. Note the pack lives at `waf/rules/builtin.json` in the
repository, while the agent looks in `pillar/waf/rules/` — a directory that does
not exist, so the agent currently loads no pack at all. See
[api.md](api.md#post-wafinspect).

**Confirm**

```bash
/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules \
  --param q --value "the exact value"
# verdict: ALLOW (or BLOCK if an ML score still crosses a threshold)
```

Note that lowering a rule from `high` to `medium` removes its ability to block
but does **not** make the detector return `log`: `Detector._decide()` only logs
on an ML threshold crossing. The rule hit still appears as a signal and still
raises the reported score.

### 5.3 The block is from ML, not a rule

**Symptom** — the log shows `rule_id` starting with `PILLAR_ML_`.

**Cause** — the supervised model or the baseline scored the request above its
block threshold.

**Fix** — see [§6](#6-ml-blocks-too-much).

**Confirm**

```bash
jq -r 'select(.rule_id | startswith("PILLAR_ML_")) | [.rule_id, .param] | @tsv' \
  /var/log/pillar/waf.log | sort | uniq -c | sort -rn | head
```

---

## 6. ML blocks too much

### 6.1 Thresholds are too low

**Symptom** — benign requests get `action: block` with a `supervised` or
`baseline` signal.

**Cause** — the default block thresholds (`0.90` supervised, `0.95` baseline)
are too aggressive for this traffic.

**Fix**

```ini
PILLAR_ML_SUPERVISED_BLOCK=0.95
PILLAR_ML_BASELINE_BLOCK=0.98
```

```bash
systemctl restart pillar-api.service
```

**Confirm**

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/ml/status \
  | jq '.thresholds'
```

### 6.2 `require_agreement` is off

**Symptom** — either model alone can block, and one of them is noisy.

**Cause** — `PILLAR_ML_REQUIRE_AGREEMENT=false` (the default) means
`sup_max >= supervised_block OR base_max >= baseline_block` blocks.

**Fix**

```ini
PILLAR_ML_REQUIRE_AGREEMENT=true
```

```bash
systemctl restart pillar-api.service
```

This requires **both** models to exceed their block threshold. It roughly
halves both false positives and true positives.

**Confirm**

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/ml/status \
  | jq '.thresholds.require_agreement'    # → true
```

### 6.3 The baseline is not ready

**Symptom** — the baseline never produces a signal, or produces wild ones.

**Cause** — a baseline is `ready` only at `min_samples` observations (default
`50`), and a single parameter is judged only after `MIN_PARAM_SAMPLES = 5`
observations. Below that, `score()` returns `ready=False` and the detector
ignores it.

**Fix** — check readiness:

```bash
/opt/pillar/venv/bin/pillar waf ml status | jq '.baselines.sites'
jq '{observations, ready, min_samples, params}' \
  /var/lib/pillar/ml/baselines/shop_example_com.json
```

If `observations` is low, feed it a corpus:

```bash
/opt/pillar/venv/bin/pillar waf ml baseline shop.example.com benign.jsonl
systemctl restart pillar-api.service
```

**Confirm**

```bash
jq '.ready' /var/lib/pillar/ml/baselines/shop_example_com.json   # → true
```

### 6.4 The baseline learned from an attack

**Symptom** — after an incident, the baseline no longer flags the attacker's
payloads.

**Cause** — the baseline was built from a corpus that included attack traffic,
or `PILLAR_ML_LEARN_ENABLED=true` was on during the compromise. (Live learning
only samples `allow` verdicts, so this needs the attack to have been allowed.)

**Fix** — rebuild from a clean corpus:

```bash
/opt/pillar/venv/bin/pillar waf ml baseline shop.example.com clean-benign.jsonl
systemctl restart pillar-api.service
```

**Confirm**

```bash
/opt/pillar/venv/bin/pillar waf inspect --rules-dir /usr/local/src/Pillar/waf/rules \
  --site shop.example.com --value "1' UNION SELECT password FROM users--"
# verdict: BLOCK
```

### 6.5 `POST /waf/observe` resets a baseline

**Symptom** — a site that had thousands of observations suddenly reports
`observations: 1`.

**Cause** — `POST /waf/observe` builds a fresh `BaselineStore`, never calls
`load_all()`, observes the new values and calls `save_all()`. That overwrites
the site's file with only the new observations.

Verified: 60 observations, then one `/waf/observe` call, leaves
`observations: 1`.

**Fix** — do not use `/waf/observe` on a site that already has a baseline.
Rebuild from a corpus, or use live learning:

```bash
/opt/pillar/venv/bin/pillar waf ml baseline shop.example.com benign.jsonl
```

**Confirm**

```bash
jq '.observations' /var/lib/pillar/ml/baselines/shop_example_com.json
```

### 6.6 ML never blocks from the PHP sensor

**Symptom** — `pillar waf inspect` blocks a payload, but the same request
through Apache is allowed.

**Cause** — the sensor posts to `{PILLAR_AGENT_URL}/api/v1/waf/inspect`, and
the agent serves `/waf/inspect`. The 404 is treated as a failure and the sensor
falls back to `action=allow, degraded=true`.

**Fix** — until the paths agree, ML cannot block from the sensor. Options:

1. Wait for the agent to grow a `/api/v1` prefix (or the sensor to drop it).
2. Rely on the rule pass, which is in-process and unaffected.
3. Use the C extension's `pillar_waf_ml_should_block()` from your own code.

**Confirm**

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"params":{"q":"x"}}' http://127.0.0.1:8410/api/v1/waf/inspect
# 404 → this is the cause
```

---

## 7. Quarantine restore fails

### 7.1 `409` — record already restored

**Symptom**

```bash
/opt/pillar/venv/bin/pillar quarantine restore abcdef0123456789
```

```text
ValueError: record abcdef0123456789 already restored
```

**Cause** — `restored_at` is set. Restore is one-shot by design.

**Fix** — nothing to do; the file is already back. Confirm:

```bash
sqlite3 /var/lib/pillar/pillar.db \
  "SELECT id, original_path, datetime(restored_at,'unixepoch')
   FROM quarantine WHERE id='abcdef0123456789';"
```

### 7.2 `410` — quarantined file missing

**Symptom**

```text
FileNotFoundError: quarantined file missing: /var/lib/pillar/quarantine/ab/abcdef0123456789
```

**Cause** — the vault file was deleted (manual cleanup, a restore that was
interrupted, or a filesystem problem) but the DB row remains.

**Fix** — the file is gone; it cannot be restored. Remove the dangling row so
the UI stops offering it:

```bash
sqlite3 /var/lib/pillar/pillar.db \
  "DELETE FROM quarantine WHERE id='abcdef0123456789';"
```

**Confirm**

```bash
/opt/pillar/venv/bin/pillar quarantine list
```

### 7.3 `404` — unknown record

**Symptom**

```text
KeyError: unknown quarantine record: deadbeef
```

**Cause** — wrong id, or the record was pruned.

**Fix**

```bash
/opt/pillar/venv/bin/pillar quarantine list
```

Copy the id from the output. Ids are 16 hex characters.

### 7.4 The restored file is unreadable

**Symptom** — restore succeeds, but the site still 500s with
`Permission denied`.

**Cause** — `QuarantineVault.quarantine()` does `chmod 000`, and `restore()`
never reverses it. The file comes back with mode `000`.

**Fix**

```bash
chmod 0644 /home/alice/public_html/x.php
chown alice:alice /home/alice/public_html/x.php
```

**Confirm**

```bash
stat -c '%a %U:%G' /home/alice/public_html/x.php
```

### 7.5 Restore fails with a permission error

**Symptom**

```text
PermissionError: [Errno 13] Permission denied: '/home/alice/public_html/x.php'
```

**Cause** — the agent runs as `pillar`, and every unit sets
`ProtectHome=read-only` (`pillar-watch.service` additionally sets
`ReadOnlyPaths=/home`). The agent cannot write into `/home`.

**Fix** — restore from the CLI as root, or relax the unit. Restoring through
the API will fail while `/home` is read-only to the service.

```bash
# as root
/opt/pillar/venv/bin/pillar quarantine restore abcdef0123456789
```

**Confirm**

```bash
systemctl show pillar-api.service -p ProtectHome -p ReadOnlyPaths
```

---

## 8. The plugin shows "agent unreachable"

### 8.1 The base URL has a `/api/v1` suffix

**Symptom** — the WHM or cPanel plugin shows "agent unreachable" while
`curl http://127.0.0.1:8410/health` works.

**Cause** — the plugins default `api_url` to
`http://127.0.0.1:8410/api/v1`. The agent strips that prefix in middleware, so
this is only a problem when the agent is an older build or the URL is wrong in
some other way (bad port, wrong host).

**Fix** — first confirm whether the prefix itself is the problem:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8410/api/v1/health
```

`200` means the prefix works. If it is `404`, upgrade the agent, or remove the
suffix from the plugin configs:

```bash
vi /etc/pillar/whm.conf     # api_url=http://127.0.0.1:8410
vi /etc/pillar/user.conf    # api_url=http://127.0.0.1:8410
vi /etc/pillar/hooks.conf   # api_url=http://127.0.0.1:8410
```

### 8.2 The token is wrong or missing

**Symptom** — the plugin shows "unauthorised" or "agent unreachable", and the
agent log shows `401`.

**Cause** — `api_token` in the plugin config does not match
`PILLAR_API_TOKEN`.

**Fix**

```bash
grep '^api_token' /etc/pillar/whm.conf /etc/pillar/user.conf /etc/pillar/hooks.conf
grep '^PILLAR_API_TOKEN=' /etc/pillar/pillar.env
```

All four must be the same value. Then:

```bash
chmod 0600 /etc/pillar/whm.conf /etc/pillar/user.conf /etc/pillar/hooks.conf
```

**Confirm**

```bash
TOKEN=$(grep '^api_token' /etc/pillar/whm.conf | cut -d= -f2- | tr -d ' ')
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8410/status    # → 200
```

### 8.3 The API service is not running

**Symptom** — connection refused.

**Cause** — `pillar-api.service` is stopped or failed.

**Fix**

```bash
systemctl status pillar-api.service
journalctl -u pillar-api.service -n 50 --no-pager
```

See [§1](#1-the-agent-will-not-start) for the startup failures.

**Confirm**

```bash
systemctl is-active pillar-api.service
ss -ltnp | grep 8410
```

### 8.4 The plugin cannot read its config file

**Symptom** — the plugin page shows "no config file found, using built-in
defaults".

**Cause** — the config file is missing, or the CGI user cannot read it.

**Fix**

```bash
ls -l /etc/pillar/whm.conf /etc/pillar/user.conf
# must be 0600 root:root
```

The WHM plugin runs as root, so `0600 root:root` is correct. The user plugin's
CGI also runs as root in cPanel's `3rdparty` tree.

**Confirm**

```bash
perl -e 'print -r "/etc/pillar/whm.conf" ? "readable\n" : "not readable\n"'
```

---

## 9. High CPU / memory

### 9.1 Too many scans at once

**Symptom** — load spikes, `pillar-watch.service` hits its `CPUQuota=50%`, and
scans queue up.

**Cause** — parallel `pillar scan` runs, or a watcher on a very large tree.

**Fix** — scan serially:

```bash
for d in /home/*/; do
  /opt/pillar/venv/bin/pillar scan "$d" --owner "$(basename "$d")"
done
```

Narrow the watcher's roots:

```bash
systemctl edit pillar-watch.service
```

```ini
[Service]
ExecStart=
ExecStart=/opt/pillar/venv/bin/pillar watch --path /home/alice/public_html
```

**Confirm**

```bash
systemctl status pillar-watch.service | grep -E 'CPU|Memory'
top -b -n1 | head -15
```

### 9.2 Too many YARA rules

**Symptom** — every scan is slow; memory grows with the rule count.

**Cause** — the YARAify pack is ~2000 rules and each compile holds them in
memory. `MAX_RULES = 20_000` and `MAX_UNCOMPRESSED_BYTES = 256 MB` are the
caps.

**Fix** — reduce the rule set. Keep only the families you need:

```bash
cd /var/lib/pillar/yara-rules
mkdir -p /root/yara-archive
# example: archive rules whose name suggests Windows PE malware
mv *win* *pe_* /root/yara-archive/ 2>/dev/null
systemctl restart pillar-api.service pillar-watch.service
```

The built-in PHP/webshell rules are **always** compiled in addition to the
directory, so trimming the pack never removes the rules that matter most on a
hosting server.

**Confirm**

```bash
/opt/pillar/venv/bin/python -c '
from pathlib import Path
from pillar.scanner.yara_engine import YaraEngine
e = YaraEngine(Path("/var/lib/pillar/yara-rules"))
print("rules:", e.rule_count, "skipped:", e.skipped_count)
'
```

### 9.3 The baseline directory is huge

**Symptom** — `/ml/status` is slow; memory grows with the number of sites.

**Cause** — `_ml_status()` calls `BaselineStore.load_all()`, which parses every
`*.json` in the directory on every request. Each baseline holds up to 200 exact
values per parameter.

**Fix** — prune baselines for sites that no longer exist:

```bash
ls -la /var/lib/pillar/ml/baselines | wc -l
du -sh /var/lib/pillar/ml/baselines
```

Remove stale files (the site id is the filename stem):

```bash
rm /var/lib/pillar/ml/baselines/old-site_example_com.json
```

**Confirm**

```bash
time curl -s -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:8410/ml/status > /dev/null
```

### 9.4 The intel cache is enormous

**Symptom** — `pillar intel status` is slow; the DB is hundreds of MB.

**Cause** — the `indicators` table grows with every sync. `full.csv` alone is
large.

**Fix** — check the row counts and prune old indicators:

```bash
sqlite3 /var/lib/pillar/pillar.db \
  "SELECT source, itype, COUNT(*) FROM indicators GROUP BY source, itype;"
```

```bash
# drop indicators not seen in 180 days
sqlite3 /var/lib/pillar/pillar.db \
  "DELETE FROM indicators WHERE last_seen < strftime('%s','now','-180 days');"
sqlite3 /var/lib/pillar/pillar.db "VACUUM;"
```

**Confirm**

```bash
du -h /var/lib/pillar/pillar.db
```

### 9.5 The watcher is watching too much

**Symptom** — `pillar-watch.service` uses a lot of memory and inotify watches.

**Cause** — `--path /home` watches every account, including `node_modules` and
`.git` (which the scanner prunes but the watcher still has to observe).

**Fix** — narrow the roots, or raise the inotify limit:

```bash
sysctl fs.inotify.max_user_watches
sysctl -w fs.inotify.max_user_watches=524288
echo 'fs.inotify.max_user_watches=524288' > /etc/sysctl.d/99-pillar.conf
```

**Confirm**

```bash
cat /proc/sys/fs/inotify/max_user_watches
journalctl -u pillar-watch.service | grep -i inotify
```

---

## 10. Hooks log 404 `/watch/register`

**Symptom**

```bash
tail -n 20 /var/log/pillar/hooks.log
```

```text
pillar-hooks[warning]: postwwwacct: could not register alice:
  agent returned HTTP 404 (Not Found) for POST /watch/register
```

**Cause** — the hooks call `POST /api/v1/watch/register`,
`/watch/unregister`, `/watch/suspend` and `/watch/unsuspend`. The agent serves
those routes at `/watch/*` and strips `/api/v1` in middleware, so the shipped
base URL works. A 404 therefore means an agent build that predates the
middleware, a wrong `api_url` (host/port), or a missing bearer token.

**Fix** — check the route and the token, then correct the base URL only if the
prefix genuinely fails:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"user":"alice","roots":[]}' http://127.0.0.1:8410/api/v1/watch/register
```

`200` means the prefix and token are fine. If it is `404`, upgrade the agent or
remove `/api/v1` from `api_url` in `/etc/pillar/hooks.conf`.

The hooks fail open either way: every script ends with `exit 0`, so account
creation, suspension and termination all succeed even while the integration is
inert.

Once the hook succeeds, `pillar watch` reads `<state_dir>/watch/accounts.json`
on start and includes every non-suspended account's roots.

**Confirm**

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/watch | jq
systemctl restart pillar-watch.service
journalctl -u pillar-watch.service -n 20 --no-pager
```

---

## 11. WAF events are always empty

**Symptom**

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8410/waf/events | jq '.count'
# 0
```

even though the sensor is blocking traffic.

**Cause** — nothing writes the `waf_events` table. `FindingsDB.save_waf_event()`
exists but has no caller, and the agent has no `/waf/event` endpoint for the
sensor to post to.

**Fix** — use the sensor's own log. Set `PILLAR_WAF_LOG` to a path:

```ini
; FPM pool or php.ini
env[PILLAR_WAF_LOG] = /var/log/pillar/waf.log
```

Then:

```bash
jq -r '[.ts, .rule_id, .action, .uri] | @tsv' /var/log/pillar/waf.log | tail
```

**Confirm**

```bash
ls -l /var/log/pillar/waf.log
wc -l /var/log/pillar/waf.log
```

---

## 12. cPanel rejects a password that contains the username

**Symptom** — creating an account for testing fails with a password-policy
error, even though the password is long and complex.

**Cause** — cPanel's password strength policy rejects a password that contains
the account name. This is a cPanel rule, not a Pillar one, but it bites during
Pillar testing because test accounts are often `alice` / `alice12345!`.

**Fix** — use a password that does not contain the username:

```bash
# generate one
openssl rand -base64 24
```

**Confirm** — the account is created and `postwwwacct` fires:

```bash
tail -n 5 /var/log/pillar/hooks.log
```

---

## 13. Collecting diagnostics for a bug report

Run this and attach the output. It contains no secrets — every command either
prints a boolean, a version, or a redacted value.

```bash
#!/bin/sh
# pillar-diagnostics.sh — safe to share
set -u

echo "=== version ==="
/opt/pillar/venv/bin/pillar version 2>&1

echo "=== os ==="
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"
uname -a

echo "=== python ==="
/opt/pillar/venv/bin/python -V 2>&1

echo "=== cpanel ==="
cat /usr/local/cpanel/version 2>/dev/null || echo "not cPanel"

echo "=== services ==="
systemctl is-active pillar.target pillar-api.service pillar-watch.service \
  pillar-intel.timer 2>&1

echo "=== health ==="
curl -s --max-time 5 http://127.0.0.1:8410/health 2>&1

echo "=== config keys present (values redacted) ==="
sed -E 's/=(.+)$/=<set>/' /etc/pillar/pillar.env 2>/dev/null | grep '^PILLAR_'

echo "=== permissions ==="
stat -c '%a %U:%G %n' /etc/pillar/pillar.env /var/lib/pillar \
  /var/lib/pillar/quarantine 2>&1

echo "=== disk ==="
du -sh /var/lib/pillar/* 2>/dev/null

echo "=== db counts ==="
sqlite3 /var/lib/pillar/pillar.db \
  "SELECT 'indicators', COUNT(*) FROM indicators
   UNION ALL SELECT 'findings', COUNT(*) FROM findings
   UNION ALL SELECT 'quarantine', COUNT(*) FROM quarantine
   UNION ALL SELECT 'waf_events', COUNT(*) FROM waf_events;" 2>&1

echo "=== yara ==="
/opt/pillar/venv/bin/python -c '
from pathlib import Path
from pillar.scanner.yara_engine import YaraEngine
e = YaraEngine(Path("/var/lib/pillar/yara-rules"))
print("available:", e.available, "rules:", e.rule_count, "skipped:", e.skipped_count)
' 2>&1

echo "=== ml ==="
/opt/pillar/venv/bin/pillar waf ml status 2>&1

echo "=== intel ==="
/opt/pillar/venv/bin/pillar intel status 2>&1

echo "=== recent errors ==="
journalctl -u 'pillar-*' --since '24 hours ago' -p err --no-pager 2>&1 | tail -50
```

Save it as `pillar-diagnostics.sh`, run it as root, and attach the output.

**Do not attach:**

- `/etc/pillar/pillar.env` (contains keys),
- `/var/lib/pillar/pillar.db` (contains file paths and hashes),
- anything from `/var/lib/pillar/quarantine` (live malware),
- a full `journalctl` dump without checking it for paths you consider private.

If a maintainer needs the DB, they will ask for a specific query result, not
the file.

### What to include in the report

| Item | Why |
|---|---|
| `pillar version` | Rules out a fixed bug |
| The exact command and its full output | Reproducibility |
| The relevant journal lines | The traceback is there, not in the HTTP response |
| Whether the install is packaged or from a checkout | Different paths |
| The PHP version and whether the C extension is loaded | Two different WAF paths |
| Whether `PILLAR_MODE` is `detect-only` or `active` | Changes the behaviour entirely |
