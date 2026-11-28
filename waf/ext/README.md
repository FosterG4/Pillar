# pillar_waf — in-process WAF/RASP accelerator for PHP

A PHP Zend extension that inspects request parameters against PCRE2 rules
**inside the PHP process**, before application code runs. It is the Phase 4B
fast path for the Pillar WAF; the pure-PHP sensor in
[`../php-sensor/`](../php-sensor/) remains the orchestrator and the fallback
when the extension is not installed.

Design contract:

- **Fail-open.** Any internal error (missing rules file, OOM, match error)
  allows the request. A WAF must never take a site down.
- **Privacy.** Evidence strings are capped at 32 bytes with control characters
  stripped. Only parameter *names* are reported, never full values.
- **No response leakage.** Diagnostics go to the error log, never into the
  HTTP body.
- **Drop-in.** Exposes the same `inspect` / `should_block` / `block` surface as
  the PHP sensor, so the sensor can delegate to it when present.

## Requirements

| Component | Version |
|---|---|
| PHP | 8.1 – 8.4 (NTS or ZTS) |
| PCRE2 | system `libpcre2-8` + headers (`pcre2.h`) |
| Build | `gcc`, `make`, `autoconf`, `phpize` |

Install the PCRE2 development package first:

```bash
# AlmaLinux / RHEL / Rocky
dnf install -y pcre2-devel gcc make autoconf

# Debian / Ubuntu
apt-get install -y libpcre2-dev gcc make autoconf
```

## Build

```bash
cd waf/ext
phpize
./configure --enable-pillar_waf
make -j"$(nproc)"
make test          # 10/10 expected
```

The module lands in `modules/pillar_waf.so`.

### Building for cPanel's EasyApache PHP

cPanel ships one PHP build per version under `/opt/cpanel/ea-php<XY>/`. Build
against the exact version you will load it into — the Zend module API number
must match:

```bash
for V in 81 82 83 84; do
  PREFIX=/opt/cpanel/ea-php${V}/root/usr
  [ -x "$PREFIX/bin/phpize" ] || continue

  rm -rf /tmp/pillar-build && cp -r waf/ext /tmp/pillar-build
  cd /tmp/pillar-build
  "$PREFIX/bin/phpize"
  ./configure --enable-pillar_waf --with-php-config="$PREFIX/bin/php-config"
  make -j"$(nproc)"
  make test

  install -m 0755 modules/pillar_waf.so \
    "/opt/cpanel/ea-php${V}/root/usr/lib/php/extensions/no-debug-non-zts-$(...)/pillar_waf.so"
done
```

Then enable it per PHP version in the EA4 INI:

```ini
; /opt/cpanel/ea-php83/root/etc/php.d/99-pillar_waf.ini
extension=pillar_waf.so
pillar_waf.mode=monitor
pillar_waf.rules_path=/opt/pillar/rules/waf.txt
```

Restart the FPM pool for the affected accounts:

```bash
/scripts/restartsrv_apache_php_fpm
```

> **Gotcha:** `php_admin_value[<unknown>]` in an FPM pool file kills the worker
> at startup and Apache then returns **404**, not 500. Only real INI names may
> appear there — set `pillar_waf.*` in `php.d/*.ini`, not in the pool config.

## INI settings

| Setting | Default | Changeable | Meaning |
|---|---|---|---|
| `pillar_waf.mode` | `monitor` | `PHP_INI_ALL` | `monitor` logs only; `block` returns 403 on high-severity hits |
| `pillar_waf.rules_path` | *(empty)* | `PHP_INI_ALL` | Path to the rules file. Empty = no rules, fail-open |
| `pillar_waf.ml_enabled` | `1` | `PHP_INI_ALL` | Whether ML scoring is switched on |
| `pillar_waf.ml_block` | `1` | `PHP_INI_ALL` | Whether an ML `block` verdict may block (still requires `mode=block`) |

`PHP_INI_ALL` is deliberate: it lets the sensor (and the test suite) switch
modes at runtime with `ini_set()`.

## API

### `pillar_waf_inspect(array $params, string $source = 'param'): array`

Inspects every scalar in `$params` (nested arrays are flattened up to depth 4)
and returns a list of hits:

```php
[
  [
    'rule_id'  => 'PILLAR-SQLI-UNION',
    'severity' => 'high',
    'param'    => 'q',              // parameter NAME only
    'evidence' => "1' UNION SELECT username, pass",  // <= 32 bytes, sanitized
  ],
]
```

`$source` selects which rules apply: `'param'` (default) or `'ua'`. A rule
declared for `ua` never fires on parameters and vice versa.

Returns `[]` when no rules are loaded — never throws.

### `pillar_waf_should_block(array $hits): bool`

`true` only when `pillar_waf.mode=block` **and** at least one hit has
`severity === 'high'`. Medium and low hits are logged but never block.

### `pillar_waf_block(): void`

Emits `403 Forbidden` with a minimal generic body. No-ops if headers were
already sent (fail-open).

### `pillar_waf_reload(): int|false`

Re-reads `pillar_waf.rules_path`. Returns the number of rules loaded, or
`false` if the file could not be opened. **A failed reload keeps the previously
loaded rules active** — a transient filesystem problem never disables the WAF.

### `pillar_waf_rules_count(): int`

Number of active rules.

### `pillar_waf_last_reload(): int|false`

Unix timestamp of the last successful reload, or `false` if never reloaded.

## Rules format

One rule per line, `#` comments and blank lines ignored:

```
id|severity|sources|pattern
```

| Field | Meaning |
|---|---|
| `id` | Rule identifier, returned as `rule_id` |
| `severity` | `low` \| `medium` \| `high` — only `high` can block |
| `sources` | Comma list of `param`, `ua` |
| `pattern` | PCRE2 pattern, extends to end of line (may contain `\|`) |

Use inline `(?i)` for case-insensitive matching. Malformed lines and patterns
that fail to compile are **skipped**, not fatal — the rest of the file still
loads. See [`rules.sample.txt`](rules.sample.txt) for the 20-rule starter set.

```
PILLAR-SQLI-UNION|high|param,ua|(?i)union\s+(all\s+)?select
PILLAR-XSS-SCRIPT|high|param,ua|(?i)<script\b
PILLAR-TRAVERSAL-DOTDOT|high|param|\.\.[/\\]
```

## Performance

Measured with [`benchmark.php`](benchmark.php): 13 parameters (12 benign, one
SQLi payload) against the 20-rule sample set.

```bash
php -d extension=modules/pillar_waf.so \
    -d pillar_waf.rules_path=rules.sample.txt benchmark.php
```

| PHP | inspect() | Overhead vs 500 µs request |
|---|---|---|
| 8.1.34 | 4.72 µs | 0.94 % |
| 8.2.36 | 4.95 µs | 0.99 % |
| 8.3.37 | 4.92 µs | 0.98 % |
| 8.4.28 | 4.76 µs | 0.95 % |

Target is < 2 %. Three optimizations get there:

1. **PCRE2 JIT** (`pcre2_jit_compile`) — the same patterns run against every
   parameter, so JIT pays for itself immediately.
2. **One shared match-data block per request** instead of allocating one per
   rule per parameter.
3. **`PCRE2_INFO_MINLENGTH` pre-filter** — a subject shorter than a pattern's
   minimum length is rejected without entering the matcher.

## Testing

```bash
make test TESTS='-q'
```

10 `.phpt` cases cover: module load, hit detection, clean traffic, mode gating,
reload, evidence capping, hostile input (binary, deep nesting, scalars),
403 emission, source gating, and malformed rules files.

## Rollout: monitor → block

1. Deploy with `pillar_waf.mode=monitor` and watch the event log for a few days.
2. Tune out false positives by editing the rules file (no restart needed —
   call `pillar_waf_reload()` or wait for the sensor's reload tick).
3. Flip to `pillar_waf.mode=block` once the log is clean.

## License

MIT
