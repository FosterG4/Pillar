# Pillar

Antimalware and WAF platform for cPanel hosting servers. Detects and remediates
website malware using free crowd-sourced threat intelligence (MalwareBazaar,
AlienVault OTX) plus YARA rules and behavior heuristics, with a PHP-based WAF
sensor for runtime protection.

> **Status**: Phases 0–4 and 7 complete (scaffold, intel pipeline, scanner,
> remediation, WAF, ML detection). See `docs/` for the roadmap.

## Components

| Component | Path | Status |
|---|---|---|
| Intel sync (MalwareBazaar + OTX) | `pillar/intel/` | ✅ working |
| Intel sync (YARAify + URLhaus + MB batches) | `pillar/intel/` | ✅ working |
| Scanner (hash + YARA + heuristics) | `pillar/scanner/` | ✅ working |
| Quarantine vault | `pillar/remediation/` | ✅ working |
| Findings DB | `pillar/findings_db.py` | ✅ working |
| CLI | `pillar/cli.py` | ✅ working |
| WAF rule engine | `pillar/waf/` | ✅ working |
| WAF PHP sensor (Phase 4A) | `waf/php-sensor/` | ✅ working |
| WAF C extension (Phase 4B) | `waf/ext/` | ✅ working |
| ML detection (Phase 7) | `pillar/waf/ml/` | ✅ working |
| REST API | `pillar/api/` | planned |
| cPanel/WHM plugins | `cpanel/` | planned |

## Install (dev)

```bash
cd Pillar
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
copy .env.example .env   # then fill in your keys
```

## Configure

Copy `.env.example` to `.env` and set:

- `PILLAR_MALWAREBAZAAR_AUTH_KEY` — free key from https://auth.abuse.ch/
- `PILLAR_OTX_API_KEY` — free key from https://otx.alienvault.com/

Keys are secrets: they are never logged (automatic redaction) and `.env` is
gitignored.

## Usage

```bash
# Sync threat intel feeds (respects abuse.ch fetch limits)
pillar intel sync

# Sync only specific feeds
pillar intel sync --only yaraify_rules,urlhaus_clamav

# Show feed status, downloaded artifacts and cache counts
pillar intel status

# Scan a directory (detect-only)
pillar scan C:\websites\site1

# Scan and quarantine malicious files
pillar scan C:\websites\site1 --quarantine

# Quarantine management
pillar quarantine list
pillar quarantine restore <record-id>
```

## Machine-learning detection

Pillar uses the same two-model design as open-appsec: an **offline-trained
supervised model** shipped with the product, plus an **unsupervised baseline**
built in real time from each site's own traffic. Both are pure Python and both
model files are inspectable JSON.

```bash
# Model and baseline status
pillar waf ml status

# Inspect one value through rules + both models
pillar waf inspect --value "1' UNION SELECT password FROM users--"

# Train your own supervised model
pillar waf ml train corpus.jsonl --epochs 50

# Build a per-site baseline from benign traffic
pillar waf ml baseline shop.example.com benign.jsonl
```

See [docs/ml-model.md](docs/ml-model.md) for the feature set, scoring formulas,
thresholds, rollout procedure and privacy stance.

## Threat intel feeds

| Feed | Key needed | Cadence | What it gives you |
|---|---|---|---|
| MalwareBazaar `recent.csv` | abuse.ch Auth-Key | ≥ 5 min | SHA-256/SHA-1/MD5 of the last 48 h |
| MalwareBazaar `full.csv` | abuse.ch Auth-Key | ≥ 1 h | Full hash dump |
| AlienVault OTX pulses | OTX API key | ≥ 10 min | Hashes, IPs, domains, URLs |
| **YARAify / YARAhub** | none | ≥ 5 min | ~2000 public YARA rules (TLP:WHITE only) |
| **URLhaus ClamAV DB** | abuse.ch Auth-Key | ≥ 5 min | Active malware-distribution signatures |
| **URLhaus URL list** | abuse.ch Auth-Key | ≥ 5 min | One malware URL per line (IOC list) |
| **MalwareBazaar batches** | none | hourly / daily | Fresh samples, hashed then discarded |

The YARAify pack is written to `<state_dir>/yara-rules/` and compiled by the
scanner at startup. The built-in PHP/webshell rules are **always** merged in —
the public pack is Windows-PE malware and would otherwise replace the rules
that matter most on a hosting server. A malformed or unreadable rule file is
skipped (bisected out) rather than disabling YARA entirely.

MalwareBazaar batches are **hash-only**: samples are streamed through SHA-256
and discarded, never written to disk or unpacked.

## Legal / fair use

abuse.ch data (MalwareBazaar, URLhaus, YARAify) is free under the
[Fair Use Principles](https://abuse.ch/terms-of-use/#principles):
not-for-profit use within query/export limits; commercial use of MalwareBazaar,
URLhaus and ThreatFox may require a Spamhaus subscription; abuse.ch data must
not be used for AI training without written consent. Fetch intervals are
enforced client-side (recent ≥ 5 min, full ≥ 1 h, YARAify ≥ 5 min).

## Safety

- Real malware samples are **never** committed to this repo. CI uses EICAR and
  synthetic samples only.
- Quarantined files are stored outside the repo with `chmod 000` and full
  metadata for rollback.
