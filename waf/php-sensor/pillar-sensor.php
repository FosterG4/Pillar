<?php
/**
 * Pillar WAF — PHP Sensor (Phase A)
 * =================================
 *
 * Pure-PHP request sensor for cPanel-hosted sites. Loaded on every request via
 * php.ini `auto_prepend_file` (or .htaccess / php-fpm pool equivalents). It
 * inspects $_GET, $_POST and $_COOKIE for obvious attack payloads, optionally
 * consults the Pillar agent (http://127.0.0.1:8410) for upload hash checks and
 * reports block-worthy events back to the agent.
 *
 * Design contract:
 *   - NEVER fatal. A sensor bug must never break the hosted site. Every code
 *     path is wrapped; on any internal error the sensor silently disables
 *     itself for the rest of the request.
 *   - Runs once per request (static guard).
 *   - Privacy: parameter NAMES are logged, never full values. Evidence strings
 *     are capped at 32 sanitized chars.
 *   - Performance: precompiled regexes, single pass over params, no I/O
 *     unless a rule hits or uploads are present. Target <1ms on clean traffic.
 *
 * Install (pick ONE mechanism per vhost/pool):
 *
 *   Apache (mod_php, per-directory .htaccess):
 *     <IfModule mod_php7.c>
 *       php_value auto_prepend_file /home/USER/pillar/waf/php-sensor/pillar-sensor.php
 *     </IfModule>
 *     <IfModule mod_php.c>
 *       php_value auto_prepend_file /home/USER/pillar/waf/php-sensor/pillar-sensor.php
 *     </IfModule>
 *
 *   LiteSpeed (per-vhost .htaccess, same directives as Apache):
 *     <IfModule LiteSpeed>
 *       php_value auto_prepend_file /home/USER/pillar/waf/php-sensor/pillar-sensor.php
 *     </IfModule>
 *
 *   php.ini (system-wide or per-vhost custom php.ini):
 *     auto_prepend_file = /home/USER/pillar/waf/php-sensor/pillar-sensor.php
 *
 *   PHP-FPM (pool config, e.g. /opt/cpanel/ea-php81/root/etc/php-fpm.d/USER.conf):
 *     php_admin_value[auto_prepend_file] = /home/USER/pillar/waf/php-sensor/pillar-sensor.php
 *     ; then: systemctl reload ea-php81-php-fpm
 *
 * Monitor -> block rollout:
 *   1. Deploy with PILLAR_WAF_MODE=monitor (default). Hits are logged and
 *      reported to the agent but nothing is blocked. Watch the log for a few
 *      days for false positives.
 *   2. When confident, switch to PILLAR_WAF_MODE=block. Only "high" severity
 *      hits block, and only when the mode is block.
 *   3. Roll out per-vhost, not globally: enable block mode on low-risk sites
 *      first, then the rest.
 *
 * Environment variables (all optional):
 *   PILLAR_AGENT_URL        Agent base URL. Default http://127.0.0.1:8410
 *   PILLAR_WAF_MODE         monitor | block. Default monitor.
 *   PILLAR_WAF_LOG          Empty = PHP error_log fallback. A path = JSON-lines file.
 *   PILLAR_WAF_UPLOAD_CHECK 0/1. Default 0. sha256 upload tmp files against agent.
 *
 * Test mode: if PILLAR_WAF_TEST_MODE is truthy, the sensor does NOT auto-run
 * on include, does not exit/emit 403, and exposes its namespaced functions for
 * direct testing (see test-sensor.php).
 *
 * PHP 7.4+ / 8.x compatible. No composer, only json/pcre/spl.
 */

if (defined('PILLAR_SENSOR_VERSION')) {
    return; // already loaded in this request: skip auto-run
}

define('PILLAR_SENSOR_VERSION', '1.0.0');

/* -------------------------------------------------------------------------
 * Guard: run once per request
 * ---------------------------------------------------------------------- */

$GLOBALS['__pillar_sensor_ran'] = $GLOBALS['__pillar_sensor_ran'] ?? false;

/* -------------------------------------------------------------------------
 * Config accessors (env with defaults)
 * ---------------------------------------------------------------------- */

if (!function_exists('pillar_waf_env')) {
    /**
     * @return mixed
     */
    function pillar_waf_env(string $key, string $default = '')
    {
        $v = getenv($key);
        if ($v === false || $v === '') {
            $v = $_ENV[$key] ?? $_SERVER[$key] ?? null;
            if ($v === null || $v === '') {
                return $default;
            }
        }
        return $v;
    }
}

if (!function_exists('pillar_waf_truthy')) {
function pillar_waf_truthy($v): bool
{
    if (is_bool($v)) {
        return $v;
    }
    $s = strtolower(trim((string) $v));
    return in_array($s, ['1', 'true', 'yes', 'on'], true);
}
}

if (!function_exists('pillar_waf_agent_url')) {
function pillar_waf_agent_url(): string
{
    $u = (string) pillar_waf_env('PILLAR_AGENT_URL', 'http://127.0.0.1:8410');
    return rtrim($u, '/');
}
}

if (!function_exists('pillar_waf_mode')) {
function pillar_waf_mode(): string
{
    $m = strtolower(trim((string) pillar_waf_env('PILLAR_WAF_MODE', 'monitor')));
    return $m === 'block' ? 'block' : 'monitor';
}
}

if (!function_exists('pillar_waf_log_path')) {
function pillar_waf_log_path(): string
{
    return (string) pillar_waf_env('PILLAR_WAF_LOG', '');
}
}

if (!function_exists('pillar_waf_upload_check_enabled')) {
function pillar_waf_upload_check_enabled(): bool
{
    return pillar_waf_truthy(pillar_waf_env('PILLAR_WAF_UPLOAD_CHECK', '0'));
}
}

/* -------------------------------------------------------------------------
 * Rules (precompiled, static)
 * ---------------------------------------------------------------------- */

/**
 * Precompiled regexes, memoized per request.
 *
 * @return array<string, array<string, mixed>>
 */
if (!function_exists('pillar_waf_rules')) {
function pillar_waf_rules(): array
{
    static $rules = null;
    if ($rules !== null) {
        return $rules;
    }

    $rules = [
        'sqli' => [
            'id' => 'PILLAR_SQLI',
            'severity' => 'high',
            'patterns' => [
                'union\s+select',
                'sleep\s*\(',
                'benchmark\s*\(',
                'information_schema',
                'load_file\s*\(',
                'into\s+outfile',
                '\'\s*or\s*\'1\'\s*=\s*\'1',
            ],
        ],
        'xss' => [
            'id' => 'PILLAR_XSS',
            'severity' => 'high',
            'patterns' => [
                '<script',
                'javascript:',
                'onerror\s*=',
                'onload\s*=',
                'document\.cookie',
                'eval\s*\(',
            ],
            'sources' => ['param', 'ua'],
        ],
        'traversal' => [
            'id' => 'PILLAR_TRAVERSAL',
            'severity' => 'high',
            'patterns' => ['\.\./'],
            'sources' => ['param'],
            'param_names' => ['page', 'file', 'path', 'template', 'include', 'lang'],
        ],
        'phpi' => [
            'id' => 'PILLAR_PHPI',
            'severity' => 'high',
            'patterns' => [
                '<\?php',
                'base64_decode\s*\(',
                'system\s*\(',
                'passthru\s*\(',
                'shell_exec\s*\(',
            ],
            'sources' => ['param', 'ua'],
        ],
    ];

    foreach ($rules as $k => $r) {
        foreach ($r['patterns'] as $i => $p) {
            // Escape the '/' delimiter so patterns like '\.\./' compile.
            $re = '/(' . str_replace('/', '\/', $p) . ')/i';
            $rules[$k]['compiled'][$i] = @preg_match($re, '') !== false ? $re : false;
        }
    }

    return $rules;
}
}

/* -------------------------------------------------------------------------
 * Evidence sanitization
 * ---------------------------------------------------------------------- */

/**
 * Max 32 chars, control chars stripped.
 */
if (!function_exists('pillar_waf_sanitize')) {
function pillar_waf_sanitize(string $s, int $max = 32): string
{
    $s = preg_replace('/[\x00-\x1F\x7F]/u', '', $s) ?? '';
    // Byte-based cap: no mbstring dependency (some PHP builds ship without it).
    if (strlen($s) > $max) {
        $s = substr($s, 0, $max);
    }
    return $s;
}
}

/* -------------------------------------------------------------------------
 * JSON helper
 * ---------------------------------------------------------------------- */

/**
 * @param array<string, mixed> $data
 */
if (!function_exists('pillar_waf_json')) {
function pillar_waf_json(array $data): string
{
    $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($json === false) {
        $json = json_encode($data, JSON_PARTIAL_OUTPUT_ON_ERROR);
    }
    return $json !== false ? $json : '{"error":"json_encode_failed"}';
}
}

/* -------------------------------------------------------------------------
 * Logging
 * ---------------------------------------------------------------------- */

if (!function_exists('pillar_waf_client_ip')) {
function pillar_waf_client_ip(): string
{
    return (string) ($_SERVER['REMOTE_ADDR'] ?? '');
}
}

/**
 * One JSON line per event: {ts, ip, method, uri, rule_id, severity, action, param}
 * Never logs full param values.
 */
if (!function_exists('pillar_waf_log_event')) {
function pillar_waf_log_event(string $rule_id, string $severity, string $action, string $param = ''): void
{
    static $failed = false;
    if ($failed) {
        return;
    }

    $rec = [
        'ts' => date('c'),
        'ip' => pillar_waf_client_ip(),
        'method' => (string) ($_SERVER['REQUEST_METHOD'] ?? 'CLI'),
        'uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
        'rule_id' => $rule_id,
        'severity' => $severity,
        'action' => $action,
        'param' => $param,
    ];
    $line = pillar_waf_json($rec);

    $path = pillar_waf_log_path();
    if ($path !== '') {
        $ok = @file_put_contents($path, $line . "\n", FILE_APPEND | LOCK_EX);
        if ($ok === false) {
            $failed = true;
            @error_log('[pillar-waf] ' . $line);
        }
        return;
    }
    @error_log('[pillar-waf] ' . $line);
}
}

/* -------------------------------------------------------------------------
 * Agent communication (fire-and-forget, short timeouts)
 * ---------------------------------------------------------------------- */

/**
 * @param array<string, mixed> $payload
 */
if (!function_exists('pillar_waf_agent_post')) {
function pillar_waf_agent_post(string $path, array $payload, int $timeout_ms): bool
{
    try {
        $url = pillar_waf_agent_url() . $path;
        if ($url === $path) {
            return false;
        }
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\nConnection: close\r\n",
                'content' => pillar_waf_json($payload),
                'timeout' => $timeout_ms / 1000,
                'ignore_errors' => true,
            ],
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        return $resp !== false;
    } catch (\Throwable $e) {
        return false;
    }
}
}

/* -------------------------------------------------------------------------
 * Inspection
 * ---------------------------------------------------------------------- */

/**
 * Inspect a params array. Returns list of hits:
 *   ['rule_id','severity','param','evidence']
 * `param` is the parameter NAME only (privacy). Evidence <=32 sanitized chars.
 *
 * @param array<string, mixed> $params
 */
if (!function_exists('pillar_waf_inspect')) {
function pillar_waf_inspect(array $params, string $source): array
{
    $hits = [];
    try {
        $rules = pillar_waf_rules();
        foreach ($params as $name => $value) {
            $name = (string) $name;
            $vals = pillar_waf_flatten($value);
            foreach ($rules as $rule) {
                $sources = $rule['sources'] ?? ['param'];
                if (!in_array('param', $sources, true)) {
                    continue;
                }
                $names = $rule['param_names'] ?? null;
                if ($names !== null && !in_array(strtolower($name), $names, true)) {
                    continue;
                }
                foreach ($vals as $v) {
                    foreach ($rule['compiled'] as $re) {
                        if ($re === false) {
                            continue;
                        }
                        if (@preg_match($re, $v)) {
                            $hits[] = [
                                'rule_id' => $rule['id'],
                                'severity' => $rule['severity'],
                                'param' => $name,
                                'evidence' => pillar_waf_sanitize($v),
                            ];
                            break 2; // one hit per (param, rule)
                        }
                    }
                }
            }
        }
    } catch (\Throwable $e) {
        // Never fatal.
    }
    return $hits;
}
}

/**
 * Inspect the User-Agent header for PHP-injection / XSS patterns.
 *
 * @return array<int, array<string, string>>
 */
if (!function_exists('pillar_waf_inspect_user_agent')) {
function pillar_waf_inspect_user_agent(): array
{
    $hits = [];
    try {
        $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
        if ($ua === '') {
            return $hits;
        }
        $rules = pillar_waf_rules();
        foreach ($rules as $rule) {
            $sources = $rule['sources'] ?? ['param'];
            if (!in_array('ua', $sources, true)) {
                continue;
            }
            foreach ($rule['compiled'] as $re) {
                if ($re === false) {
                    continue;
                }
                if (@preg_match($re, $ua)) {
                    $hits[] = [
                        'rule_id' => $rule['id'],
                        'severity' => $rule['severity'],
                        'param' => 'user_agent',
                        'evidence' => pillar_waf_sanitize($ua),
                    ];
                    break;
                }
            }
        }
    } catch (\Throwable $e) {
        // Never fatal.
    }
    return $hits;
}
}

/**
 * @param mixed $value
 * @return array<int, string>
 */
if (!function_exists('pillar_waf_flatten')) {
function pillar_waf_flatten($value): array
{
    if (is_array($value)) {
        $out = [];
        foreach ($value as $v) {
            $out = array_merge($out, pillar_waf_flatten($v));
        }
        return $out;
    }
    if (is_scalar($value) || $value === null) {
        return [(string) $value];
    }
    return [];
}
}

/* -------------------------------------------------------------------------
 * Block decision + response
 * ---------------------------------------------------------------------- */

/**
 * True iff mode=block AND any high hit.
 */
if (!function_exists('pillar_waf_should_block')) {
function pillar_waf_should_block(array $hits): bool
{
    try {
        if (pillar_waf_mode() !== 'block') {
            return false; // monitor mode never blocks
        }
        foreach ($hits as $h) {
            if (($h['severity'] ?? '') === 'high') {
                return true;
            }
        }
    } catch (\Throwable $e) {
        return false; // fail-open: never block on internal error
    }
    return false;
}
}

/**
 * Emit 403 with minimal generic HTML (no server details), log, exit.
 * Real mode only (test mode never exits).
 */
if (!function_exists('pillar_waf_block')) {
function pillar_waf_block(): void
{
    if (pillar_waf_truthy(pillar_waf_env('PILLAR_WAF_TEST_MODE', ''))) {
        return; // test mode: never exit
    }
    try {
        pillar_waf_log_event('PILLAR_BLOCK', 'high', 'block', '');
        pillar_waf_agent_post('/waf/event', [
            'ip' => pillar_waf_client_ip(),
            'rule' => 'PILLAR_BLOCK',
            'severity' => 'high',
            'uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
        ], 300);
        @http_response_code(403);
        header('Content-Type: text/html; charset=utf-8');
        echo '<!DOCTYPE html><html><head><title>403 Forbidden</title></head>'
            . '<body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>';
    } catch (\Throwable $e) {
        // Even the block path must not fatal.
    }
    exit;
}
}

/* -------------------------------------------------------------------------
 * Upload check
 * ---------------------------------------------------------------------- */

/**
 * If enabled and $_FILES non-empty: sha256 each tmp_name, POST to
 * {agent}/waf/upload-check. Any 'malicious' verdict + block mode -> block.
 * Failures silently ignored.
 */
if (!function_exists('pillar_waf_upload_check')) {
function pillar_waf_upload_check(): void
{
    try {
        if (!pillar_waf_upload_check_enabled() || empty($_FILES)) {
            return;
        }
        $hashes = [];
        array_walk_recursive($_FILES, function ($v, $k) use (&$hashes): void {
            if ($k === 'tmp_name' && is_string($v) && $v !== '' && is_file($v)) {
                $h = @hash_file('sha256', $v);
                if ($h !== false) {
                    $hashes[] = $h;
                }
            }
        });
        if ($hashes === []) {
            return;
        }
        $resp = pillar_waf_agent_post('/waf/upload-check', ['hashes' => $hashes], 500);
        if ($resp === false) {
            return;
        }
        $data = json_decode((string) $resp, true);
        if (!is_array($data)) {
            return;
        }
        $verdicts = $data['verdicts'] ?? ($data['results'] ?? null);
        if (is_array($verdicts)) {
            foreach ($verdicts as $v) {
                $verdict = '';
                if (is_array($v)) {
                    $verdict = strtolower((string) ($v['verdict'] ?? ''));
                } elseif (is_string($v) || is_numeric($v)) {
                    $verdict = strtolower((string) $v);
                }
                if ($verdict === 'malicious') {
                    if (pillar_waf_should_block([['severity' => 'high']])) {
                        pillar_waf_block();
                    }
                    return;
                }
            }
        }
    } catch (\Throwable $e) {
        // Never fatal.
    }
}
}

/* -------------------------------------------------------------------------
 * Event reporting
 * ---------------------------------------------------------------------- */

/**
 * Fire-and-forget POST to {agent}/waf/event for block-worthy hits.
 * Timeout 300ms, failures ignored.
 *
 * @param array<int, array<string, string>> $hits
 */
if (!function_exists('pillar_waf_report_events')) {
function pillar_waf_report_events(array $hits): void
{
    try {
        foreach ($hits as $h) {
            if (($h['severity'] ?? '') !== 'high') {
                continue;
            }
            pillar_waf_agent_post('/waf/event', [
                'ip' => pillar_waf_client_ip(),
                'rule' => (string) ($h['rule_id'] ?? ''),
                'severity' => (string) ($h['severity'] ?? ''),
                'uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
            ], 300);
        }
    } catch (\Throwable $e) {
        // Never fatal.
    }
}
}

/* -------------------------------------------------------------------------
 * Auto-run (non-test mode)
 * inspects $_GET + $_POST + $_COOKIE, blocks if needed, upload check
 * ---------------------------------------------------------------------- */

if (!function_exists('pillar_waf_autorun')) {
function pillar_waf_autorun(): void
{
    try {
        $hits = array_merge(
            pillar_waf_inspect($_GET, 'GET'),
            pillar_waf_inspect($_POST, 'POST'),
            pillar_waf_inspect($_COOKIE, 'COOKIE')
        );
        $ua_hits = pillar_waf_inspect_user_agent();
        $all = array_merge($hits, $ua_hits);

        foreach ($all as $h) {
            $action = pillar_waf_should_block([$h]) ? 'block' : 'monitor';
            pillar_waf_log_event($h['rule_id'], $h['severity'], $action, $h['param']);
        }
        if ($all !== []) {
            pillar_waf_report_events($all);
        }

        if (pillar_waf_should_block($all)) {
            pillar_waf_block(); // exits in real mode
        }

        pillar_waf_upload_check();
    } catch (\Throwable $e) {
        // Sensor must never break the site.
    }
}
}

if (!pillar_waf_truthy(pillar_waf_env('PILLAR_WAF_TEST_MODE', ''))) {
    pillar_waf_autorun();
}
