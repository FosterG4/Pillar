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

if (!function_exists('pillar_waf_ml_enabled')) {
function pillar_waf_ml_enabled(): bool
{
    return pillar_waf_truthy(pillar_waf_env('PILLAR_WAF_ML', '1'));
}
}

if (!function_exists('pillar_waf_ml_timeout_ms')) {
function pillar_waf_ml_timeout_ms(): int
{
    $v = (int) pillar_waf_env('PILLAR_WAF_ML_TIMEOUT_MS', '150');
    if ($v < 10) {
        $v = 10;
    }
    if ($v > 2000) {
        $v = 2000;
    }
    return $v;
}
}

if (!function_exists('pillar_waf_ml_token')) {
function pillar_waf_ml_token(): string
{
    return (string) pillar_waf_env('PILLAR_API_TOKEN', '');
}
}

if (!function_exists('pillar_waf_site_id')) {
/**
 * Site id for the per-site baseline: the vhost, falling back to the host
 * header, then to a stable placeholder.
 *
 * A well-formed hostname is kept verbatim (lowercased, port stripped) so the
 * id matches what an operator sees in `pillar waf ml status`. Anything that is
 * not a plausible hostname is collapsed through
 * `pillar_waf_sanitize_site_id`, which mirrors
 * `pillar.waf.ml.baseline.sanitize_site_id`. The agent sanitizes again when it
 * turns the id into a filename, so a hostile id cannot escape the baseline
 * directory either way.
 */
function pillar_waf_site_id(): string
{
    $explicit = (string) pillar_waf_env('PILLAR_WAF_SITE', '');
    if ($explicit !== '') {
        return pillar_waf_normalize_site_id($explicit);
    }
    $host = (string) ($_SERVER['SERVER_NAME'] ?? '');
    if ($host === '') {
        $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
    }
    $id = pillar_waf_normalize_site_id($host);
    return $id !== '' ? $id : 'default';
}
}

if (!function_exists('pillar_waf_normalize_site_id')) {
/**
 * Lowercase, strip a port, and keep the value only if it is a plausible
 * hostname; otherwise fall back to the collapsed form.
 */
function pillar_waf_normalize_site_id(string $raw): string
{
    $host = strtolower(trim($raw));
    $host = preg_replace('/:\d+$/', '', $host) ?? '';
    if ($host === '') {
        return '';
    }
    // A real hostname: labels of [a-z0-9-], dot-separated, no empty labels.
    if (preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/', $host) === 1) {
        return strlen($host) > 253 ? substr($host, 0, 253) : $host;
    }
    return pillar_waf_sanitize_site_id($host);
}
}

if (!function_exists('pillar_waf_sanitize_site_id')) {
function pillar_waf_sanitize_site_id(string $site_id): string
{
    $cleaned = preg_replace('/[^A-Za-z0-9_-]+/', '_', $site_id) ?? '';
    $cleaned = trim($cleaned, '_');
    if ($cleaned === '') {
        return 'site';
    }
    if (strlen($cleaned) > 128) {
        $cleaned = substr($cleaned, 0, 128);
    }
    return $cleaned;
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
 *
 * The agent's control plane authenticates every request with the API token
 * (`require_token` -> 401), so an unauthenticated post is silently dropped.
 * Both event reporting and upload checking therefore reuse the same bearer
 * token as the ML call: `pillar_waf_ml_token()` (PILLAR_API_TOKEN). There is
 * exactly one token setting; do not add a second one.
 *
 * The token is only sent when non-empty — an empty `Bearer ` header is both
 * useless and invalid. All existing guarantees hold: bounded timeout, single
 * attempt, no retries, and total silence on failure.
 * ---------------------------------------------------------------------- */

/**
 * POST to the agent and return the response body, or null on any failure.
 *
 * Separate from `pillar_waf_agent_post()` because callers that only care
 * whether the post landed want a bool, while callers that must read the
 * response (upload checking) need the body. `pillar_waf_agent_post()` returning
 * a bool that was then fed to `json_decode()` is exactly how upload checking
 * silently became inert: `(string) true` is `"1"`, which never decodes to an
 * array.
 *
 * @param array<string, mixed> $payload
 */
if (!function_exists('pillar_waf_agent_request')) {
function pillar_waf_agent_request(string $path, array $payload, int $timeout_ms): ?string
{
    try {
        $url = pillar_waf_agent_url() . $path;
        if ($url === $path) {
            return null;
        }
        $header = "Content-Type: application/json\r\n";
        $token = pillar_waf_ml_token();
        if ($token !== '') {
            $header .= 'Authorization: Bearer ' . $token . "\r\n";
        }
        $header .= "Connection: close\r\n";
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => $header,
                'content' => pillar_waf_json($payload),
                'timeout' => $timeout_ms / 1000,
                'ignore_errors' => true,
            ],
        ]);
        $resp = @file_get_contents($url, false, $ctx);
        return $resp === false ? null : (string) $resp;
    } catch (\Throwable $e) {
        return null;
    }
}
}

/**
 * @param array<string, mixed> $payload
 */
if (!function_exists('pillar_waf_agent_post')) {
function pillar_waf_agent_post(string $path, array $payload, int $timeout_ms): bool
{
    return pillar_waf_agent_request($path, $payload, $timeout_ms) !== null;
}
}

/* -------------------------------------------------------------------------
 * Machine-learning scoring (Phase 7)
 *
 * The Python agent owns the models; the sensor asks it for a verdict over the
 * request parameters. This is a *bounded* call: a hard timeout, a single
 * attempt, no retries, and any failure means "no ML signal" (fail-open).
 *
 * Why the agent and not in-process PHP: the supervised model is a 4096-dim
 * logistic regression and the baseline keeps per-site Welford statistics.
 * Reimplementing that in PHP would duplicate the model and drift from the
 * Python implementation. The agent is local (127.0.0.1) and the call is
 * skipped entirely when no token is configured.
 * ---------------------------------------------------------------------- */

if (!function_exists('pillar_waf_ml_available')) {
/**
 * ML scoring is opt-in: it needs an API token and must not be disabled.
 */
function pillar_waf_ml_available(): bool
{
    return pillar_waf_ml_enabled() && pillar_waf_ml_token() !== '';
}
}

if (!function_exists('pillar_waf_ml_inspect')) {
/**
 * Ask the agent to score the request. Returns a normalized verdict:
 *   ['action' => 'allow'|'log'|'block', 'score' => float,
 *    'signals' => list<array{kind,name,score,detail}>, 'degraded' => bool]
 *
 * Never throws. On any failure returns action=allow, degraded=true.
 *
 * @param array<string, mixed> $params
 * @return array<string, mixed>
 */
function pillar_waf_ml_inspect(array $params): array
{
    $fallback = ['action' => 'allow', 'score' => 0.0, 'signals' => [], 'degraded' => true];

    try {
        if (!pillar_waf_ml_available() || $params === []) {
            return $fallback;
        }

        // Flatten to scalars: the agent scores strings, and nested arrays
        // would only inflate the payload.
        $flat = [];
        foreach ($params as $name => $value) {
            $vals = pillar_waf_flatten($value);
            if ($vals === []) {
                continue;
            }
            $flat[(string) $name] = $vals[0];
            if (count($flat) >= 32) {
                break; // bound the request size
            }
        }
        if ($flat === []) {
            return $fallback;
        }

        $payload = [
            'params' => $flat,
            'site' => pillar_waf_site_id(),
            'user_agent' => (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''),
        ];

        $url = pillar_waf_agent_url() . '/api/v1/waf/inspect';
        $ctx = stream_context_create([
            'http' => [
                'method' => 'POST',
                'header' => "Content-Type: application/json\r\n"
                    . 'Authorization: Bearer ' . pillar_waf_ml_token() . "\r\n"
                    . "Connection: close\r\n",
                'content' => pillar_waf_json($payload),
                'timeout' => pillar_waf_ml_timeout_ms() / 1000,
                'ignore_errors' => true,
            ],
        ]);

        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false || $raw === '') {
            return $fallback;
        }

        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return $fallback;
        }

        $action = strtolower((string) ($data['action'] ?? 'allow'));
        if (!in_array($action, ['allow', 'log', 'block'], true)) {
            $action = 'allow';
        }
        $score = (float) ($data['score'] ?? 0.0);
        if ($score < 0.0) {
            $score = 0.0;
        }
        if ($score > 1.0) {
            $score = 1.0;
        }

        $signals = [];
        foreach ((array) ($data['signals'] ?? []) as $s) {
            if (!is_array($s)) {
                continue;
            }
            $signals[] = [
                'kind' => (string) ($s['kind'] ?? ''),
                'name' => (string) ($s['name'] ?? ''),
                'score' => (float) ($s['score'] ?? 0.0),
                'detail' => pillar_waf_sanitize((string) ($s['detail'] ?? ''), 120),
            ];
        }

        return [
            'action' => $action,
            'score' => $score,
            'signals' => $signals,
            'degraded' => (bool) ($data['degraded'] ?? false),
        ];
    } catch (\Throwable $e) {
        return $fallback;
    }
}
}

if (!function_exists('pillar_waf_ml_should_block')) {
/**
 * True only when mode=block AND the agent recommended blocking.
 *
 * ML blocking is gated separately from rule blocking: an operator can run
 * rules in block mode while ML is still learning (or vice versa).
 *
 * @param array<string, mixed> $verdict
 */
function pillar_waf_ml_should_block(array $verdict): bool
{
    try {
        if (pillar_waf_mode() !== 'block') {
            return false;
        }
        if (!pillar_waf_truthy(pillar_waf_env('PILLAR_WAF_ML_BLOCK', '1'))) {
            return false;
        }
        return ($verdict['action'] ?? 'allow') === 'block';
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
        $resp = pillar_waf_agent_request('/waf/upload-check', ['hashes' => $hashes], 500);
        if ($resp === null) {
            return;
        }
        $data = json_decode($resp, true);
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

        // Machine-learning pass. Only runs when no rule already blocked, so a
        // deterministic hit never pays the agent round-trip.
        $ml = pillar_waf_ml_inspect(array_merge($_GET, $_POST));
        if ($ml['action'] !== 'allow') {
            $top = $ml['signals'][0] ?? ['kind' => 'ml', 'name' => 'request'];
            pillar_waf_log_event(
                'PILLAR_ML_' . strtoupper((string) $top['kind']),
                $ml['action'] === 'block' ? 'high' : 'medium',
                $ml['action'],
                (string) $top['name']
            );
            pillar_waf_agent_post('/api/v1/waf/event', [
                'ip' => pillar_waf_client_ip(),
                'rule' => 'PILLAR_ML_' . strtoupper((string) $top['kind']),
                'severity' => $ml['action'] === 'block' ? 'high' : 'medium',
                'uri' => (string) ($_SERVER['REQUEST_URI'] ?? ''),
                'detail' => 'score=' . number_format((float) $ml['score'], 3),
            ], 300);
        }
        if (pillar_waf_ml_should_block($ml)) {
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
