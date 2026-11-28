# Changelog

Notable changes to the Pillar agent. Newest first.

---

## Unreleased — tiered YARA rules from the hub

The hub now publishes third-party YARA rules per source, with a trust tier,
inside the signed `yara-rules.tar.zst`. This change adds the client half: it
loads that pack per source, verifies every file, attributes each match to its
source, and refuses to auto-quarantine a rule the hub has not proven clean.

### What changed

**The rule pack is loaded per source.** `<state_dir>/yara-rules/` used to be a
flat directory globbed non-recursively (`*.yar` at the top level only), with each
file namespaced by its bare stem. A snapshot now installs
`<source_id>/<original path>.yar`, so:

- loading walks the directory recursively, or (preferred) follows `INDEX.json`;
- each file compiles under the namespace `<source_id>/<basename>`;
- two sources shipping `php.yar` no longer silently overwrite each other.

A pre-tiering flat pack still loads exactly as before.

**Matches carry their origin.** `ScanResult`, the findings table (additive,
nullable columns), `GET /findings`, `GET /scan` and the WHM page now report
`rule_source`, `rule_tier` and `rule_license`. The migration only adds columns;
an existing `pillar.db` keeps every row and opens normally.

**`extended` rules report, they do not act.** *This is a default behaviour
change.* A match that came only from an `extended`-tier rule is recorded and
notified, not cleaned or quarantined, even in `active` mode. `core` rules and
confirmed threat-intel hashes behave exactly as before — a hash hit is never
downgraded by rule tier.

*Why:* an `extended` source is a real upstream project but one the hub has not
proven produces zero benign-corpus hits. That is the class of rule that produces
false positives on shared hosting, and an automatic quarantine deletes a
customer's file.

**Unknown provenance counts as `extended`, not `core`.** Only Pillar's own rules
(namespace `pillar_builtin`) are trusted without an index entry. A rule file
whose namespace `INDEX.json` does not claim — including **every rule in a legacy
flat pack that has no `INDEX.json` at all** (a Phase-10-era client still carries
~2,017 of them) — is `extended` and therefore report-only.

*Why:* treating "no index" as `core` would have made every broad upstream rule on
those servers eligible for automatic quarantine the moment they were upgraded into
`active` mode. That is precisely the mass-quarantine failure the hub's QA gate and
denylist exist to prevent.

*What an upgrading operator sees:* `pillar intel status` reports
`rule_pack.installed: false` plus a `provenance` line saying tiered metadata is
unavailable and external rules are report-only, listing the remedy (`pillar intel
sync`) and the override. YARA keeps matching and findings keep being recorded —
only the automatic action is withheld.

Also fixed in this change: the built-in rules were compiled with a bare
`yara.compile(source=...)`, which puts every match in the namespace `"default"`.
Once unknown provenance stopped meaning `core`, that would have classified
Pillar's own webshell rules as `extended` and stopped them auto-quarantining a
confirmed webshell. They now compile under the explicit `pillar_builtin`
namespace and are pinned by a test.

*How to roll back:* set `PILLAR_RULES_EXTENDED_ACTION=quarantine` in
`/etc/pillar/pillar.env` and restart `pillar-api.service` and
`pillar-watch.service`. The old (act-on-everything) behaviour returns with no
code change or reinstall.

**External rules only run on relevant file types.** *New setting.*
`PILLAR_RULES_FILE_TYPES` defaults to the web subset a cPanel host executes
(PHP and alternate handlers, JS/HTML, `.htaccess`, shell/Perl/Python) plus `elf`
(detected by magic bytes). Pillar's built-in rules still run on every file. Set
it to an empty value to scan every type with every rule (the previous, costlier
behaviour).

### Fixed

- **`INDEX.json` and `NOTICE.txt` never reached the client.** The extractor only
  accepted `.yar`/`.yara` members, so the tier/licence/attribution metadata the
  hub ships alongside the rules was dropped before extraction even started.
- **The extractor flattened every path** with `os.path.basename()`, so two
  sources with the same filename silently overwrote one another. That flatten
  was, by accident, also the only thing preventing a traversal write — so the fix
  adds explicit validation: absolute paths, drive letters, backslashes,
  `..`/`.`/empty components and Windows-reserved names are refused, and the
  resolved target must stay inside the extract root.
- **Built-in rules could be lost with a bad pack.** They were compiled in the
  same call as the external pack, so a duplicate rule name across two upstream
  files could make the bisection discard half the set, built-ins included. They
  are now compiled as a separate unit and always kept.
- **Rules using YARA `include` never compiled.** Compiling from strings
  (`sources=`) gives `include` no base directory; the loader now uses
  `filepaths=` and defines the usual external variables (`filepath`, `filename`,
  `extension`, `filetype`, `owner`) with empty defaults as a safety net.
- **A tampered rule file was compiled.** Every file is now checked against the
  sha256 in `INDEX.json`; a mismatch skips that file and logs a warning.

### Unchanged on purpose

- The staged extract plus atomic directory swap (the rules directory always
  equals the snapshot; a withdrawn rule is deleted).
- The hostile-archive caps (50000 members, 20000 rule files, 512 MB
  uncompressed).
- Fail-open behaviour: an unreachable hub, a missing index or an empty rules
  directory never stops scanning. A client with no hub runs its three built-in
  rules.
- No standalone feed mode. There is no mode switch, no per-server feed key and
  no skip option for the hub check.
