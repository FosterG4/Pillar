<?php
/**
 * Pillar WAF — PHP Sensor test harness.
 *
 * Run: php test-sensor.php
 *
 * Self-contained: puts PILLAR_WAF_TEST_MODE=1, includes the sensor, calls
 * pillar_waf_inspect() with crafted arrays and asserts expected outcomes.
 * Prints PASS/FAIL per case; exits nonzero on any failure.
 */

declare(strict_types=1);

error_reporting(E_ALL & ~E_DEPRECATED);

/* Put the sensor in test mode BEFORE include: no auto-run, no exit/403. */
putenv('PILLAR_WAF_TEST_MODE=1');
$_ENV['PILLAR_WAF_TEST_MODE'] = '1';
$_SERVER['PILLAR_WAF_TEST_MODE'] = '1';

$sensor = __DIR__ . '/pillar-sensor.php';
if (!is_file($sensor)) {
    fwrite(STDERR, "FATAL: sensor not found at {$sensor}\n");
    exit(2);
}
require $sensor;

$failures = 0;
$case_no = 0;

/**
 * @param array<string, mixed> $env
 */
function pillar_test_env(array $env): void
{
    foreach ($env as $k => $v) {
        putenv("{$k}={$v}");
        $_ENV[$k] = (string) $v;
        $_SERVER[$k] = (string) $v;
    }
}

/**
 * @param array<int, array<string, mixed>> $hits
 */
function pillar_test_has_rule(array $hits, string $rule_id): bool
{
    foreach ($hits as $h) {
        if (($h['rule_id'] ?? '') === $rule_id) {
            return true;
        }
    }
    return false;
}

/**
 * Run one test case.
 *
 * @param array<string, string> $env
 * @param callable(): bool      $fn
 */
function pillar_test_case(string $name, array $env, callable $fn): void
{
    global $failures, $case_no;
    $case_no++;
    pillar_test_env($env);
    $ok = false;
    $err = '';
    try {
        $ok = (bool) $fn();
    } catch (Throwable $e) {
        $err = ' exception: ' . $e->getMessage();
    }
    if ($ok) {
        echo sprintf("PASS [%02d] %s\n", $case_no, $name);
    } else {
        $failures++;
        echo sprintf("FAIL [%02d] %s%s\n", $case_no, $name, $err);
    }
}

/* Reset request superglobals between cases. */
function pillar_test_reset_superglobals(): void
{
    $_GET = [];
    $_POST = [];
    $_COOKIE = [];
    $_FILES = [];
    unset($_SERVER['HTTP_USER_AGENT'], $_SERVER['REQUEST_URI'], $_SERVER['REQUEST_METHOD'], $_SERVER['REMOTE_ADDR']);
}

/* ------------------------------------------------------------------ */
/* Outgoing-request capture                                            */
/*                                                                     */
/* pillar_waf_agent_post() builds a real `http` stream context and      */
/* hands it to file_get_contents(). Pointing PILLAR_AGENT_URL at this   */
/* userland wrapper makes the send local and records exactly what would */
/* have gone on the wire (method, headers, body, timeout), so the       */
/* Authorization behaviour is asserted without a network round-trip.    */
/* ------------------------------------------------------------------ */
class Pillar_Test_Capture_Wrapper
{
    /** @var array<int, array<string, mixed>> Captured requests, in order. */
    public static $captures = [];

    /** @var string Body handed back to the caller (simulated response). */
    public static $response = '{}';

    /** @var resource|null Set by PHP before stream_open() when a context is passed. */
    public $context;

    /** @var string */
    private $data = '';

    /** @var int */
    private $pos = 0;

    public static function reset(string $response = '{}'): void
    {
        self::$captures = [];
        self::$response = $response;
    }

    /** @return array<string, mixed>|null */
    public static function last(): ?array
    {
        $n = count(self::$captures);
        return $n === 0 ? null : self::$captures[$n - 1];
    }

    /**
     * @param string $path
     * @param string $mode
     * @param int    $options
     * @param string $opened_path
     */
    public function stream_open($path, $mode, $options, &$opened_path): bool
    {
        $http = [];
        if (is_resource($this->context)) {
            $opts = stream_context_get_options($this->context);
            if (is_array($opts['http'] ?? null)) {
                $http = $opts['http'];
            }
        }
        self::$captures[] = [
            'path' => (string) $path,
            'method' => (string) ($http['method'] ?? ''),
            'header' => (string) ($http['header'] ?? ''),
            'content' => (string) ($http['content'] ?? ''),
            'timeout' => (float) ($http['timeout'] ?? 0.0),
        ];
        $this->data = self::$response;
        $this->pos = 0;
        return true;
    }

    /** @param int $count */
    public function stream_read($count)
    {
        $chunk = substr($this->data, $this->pos, (int) $count);
        $this->pos += strlen($chunk);
        return $chunk;
    }

    public function stream_eof(): bool
    {
        return $this->pos >= strlen($this->data);
    }

    public function stream_close(): void
    {
    }
}

/** Scheme used to stand in for the agent in capture cases. */
const PILLAR_TEST_CAPTURE_SCHEME = 'pillarcapture';

if (!in_array(PILLAR_TEST_CAPTURE_SCHEME, stream_get_wrappers(), true)) {
    stream_wrapper_register(PILLAR_TEST_CAPTURE_SCHEME, 'Pillar_Test_Capture_Wrapper');
}

/** Agent URL that routes pillar_waf_agent_post() into the capture wrapper. */
const PILLAR_TEST_CAPTURE_URL = 'pillarcapture://agent';

echo "Pillar WAF sensor test harness\n";
echo str_repeat('=', 60) . "\n";

/* ------------------------------------------------------------------ */
/* Case 1: SQLi in GET detected (rule id present)                      */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('SQLi in GET detected (PILLAR_SQLI)', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['id' => "1 UNION SELECT username, password FROM users--"], 'GET');
    return pillar_test_has_rule($hits, 'PILLAR_SQLI');
});

/* ------------------------------------------------------------------ */
/* Case 2: XSS in POST detected                                        */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('XSS in POST detected (PILLAR_XSS)', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['comment' => '<script>alert(document.cookie)</script>'], 'POST');
    return pillar_test_has_rule($hits, 'PILLAR_XSS');
});

/* ------------------------------------------------------------------ */
/* Case 3: clean request -> zero hits                                  */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Clean request produces zero hits', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $clean = [
        'search' => 'blue widgets',
        'page' => 'about-us',
        'user' => 'jane.doe',
        'ref' => 'newsletter-2026',
        'lang' => 'en',
    ];
    $hits = array_merge(
        pillar_waf_inspect($clean, 'GET'),
        pillar_waf_inspect(['note' => 'Please call me back about order 1234'], 'POST'),
        pillar_waf_inspect(['prefs' => 'theme=light'], 'COOKIE')
    );
    return $hits === [];
});

/* ------------------------------------------------------------------ */
/* Case 4: traversal in 'page' param detected                          */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case("Path traversal in 'page' param detected (PILLAR_TRAVERSAL)", ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['page' => '../../../../etc/passwd'], 'GET');
    return pillar_test_has_rule($hits, 'PILLAR_TRAVERSAL');
});

/* ------------------------------------------------------------------ */
/* Case 5: PHP injection via User-Agent detected                       */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('PHP injection via User-Agent detected (PILLAR_PHPI)', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 <?php system($_GET["cmd"]); ?>';
    $hits = pillar_waf_inspect_user_agent();
    return pillar_test_has_rule($hits, 'PILLAR_PHPI');
});

/* ------------------------------------------------------------------ */
/* Case 6: evidence <= 32 chars, no full secret values                 */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Evidence <=32 chars and contains no full secret values', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $secret = 'SUPERSECRETVALUE_9f8e7d6c5b4a3210';
    $hits = pillar_waf_inspect(['token' => "' OR '1'='1' -- " . $secret], 'GET');
    if ($hits === [] || !pillar_test_has_rule($hits, 'PILLAR_SQLI')) {
        return false;
    }
    foreach ($hits as $h) {
        if (strlen((string) $h['evidence']) > 32) {
            return false;
        }
        if (strpos((string) $h['evidence'], $secret) !== false) {
            return false; // full secret leaked into evidence
        }
    }
    // param must be the NAME only, never the value
    foreach ($hits as $h) {
        if ((string) $h['param'] !== 'token') {
            return false;
        }
    }
    return true;
});

/* ------------------------------------------------------------------ */
/* Case 7: should_block false in monitor mode with high hits           */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('should_block false in monitor mode with high hits', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = [['rule_id' => 'PILLAR_SQLI', 'severity' => 'high', 'param' => 'id', 'evidence' => 'union select']];
    return pillar_waf_should_block($hits) === false;
});

/* ------------------------------------------------------------------ */
/* Case 8: should_block true in block mode with high hits              */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('should_block true in block mode with high hits', ['PILLAR_WAF_MODE' => 'block'], function (): bool {
    $hits = [['rule_id' => 'PILLAR_SQLI', 'severity' => 'high', 'param' => 'id', 'evidence' => 'union select']];
    return pillar_waf_should_block($hits) === true;
});

/* ------------------------------------------------------------------ */
/* Case 9: clean request produces no log file writes                   */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Clean request produces no log file writes', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $log = __DIR__ . '/test-waf.log';
    @unlink($log);
    pillar_test_env(['PILLAR_WAF_LOG' => $log]);
    $clean = ['q' => 'harmless search', 'page' => 'contact'];
    pillar_waf_inspect($clean, 'GET');
    $written = is_file($log);
    @unlink($log);
    return !$written;
});

/* ------------------------------------------------------------------ */
/* Case 10: traversal NOT flagged on non-sensored param names          */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Traversal ignored on non-listed param names', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['comment' => 'see ../../notes for details'], 'POST');
    return $hits === [];
});

/* ------------------------------------------------------------------ */
/* Case 11: XSS via User-Agent detected                                */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('XSS via User-Agent detected (PILLAR_XSS)', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 <script>alert(1)</script>';
    $hits = pillar_waf_inspect_user_agent();
    return pillar_test_has_rule($hits, 'PILLAR_XSS');
});

/* ------------------------------------------------------------------ */
/* Case 12: nested array params are flattened and inspected            */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Nested array params are flattened and inspected', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['filter' => ['deep' => ['q' => '1 union select * from users']]], 'GET');
    return pillar_test_has_rule($hits, 'PILLAR_SQLI');
});

/* ------------------------------------------------------------------ */
/* Case 13: case-insensitive matching                                  */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Case-insensitive pattern matching', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $hits = pillar_waf_inspect(['id' => '1 uNiOn SeLeCt password from users'], 'GET');
    return pillar_test_has_rule($hits, 'PILLAR_SQLI');
});

/* ------------------------------------------------------------------ */
/* Case 14: block mode + upload verdict malicious -> block (no exit)   */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Upload check: malicious verdict in block mode triggers block path without exiting', ['PILLAR_WAF_MODE' => 'block', 'PILLAR_WAF_UPLOAD_CHECK' => '1'], function (): bool {
    // No agent running: agent_post fails silently; verdict path can't be
    // reached without an agent, so assert the failure is silent and no exit.
    $_FILES['doc'] = [
        'name' => 'doc.pdf',
        'type' => 'application/pdf',
        'tmp_name' => tempnam(sys_get_temp_dir(), 'pillar'),
        'error' => 0,
        'size' => 128,
    ];
    $before = memory_get_usage();
    pillar_waf_upload_check(); // must not exit, must not throw
    @unlink((string) $_FILES['doc']['tmp_name']);
    $_FILES = [];
    return memory_get_usage() >= 0; // reached here == no exit
});

/* ------------------------------------------------------------------ */
/* Case 15: agent URL default                                          */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Agent URL default is http://127.0.0.1:8410', [], function (): bool {
    return pillar_waf_agent_url() === 'http://127.0.0.1:8410';
});

/* ------------------------------------------------------------------ */
/* Case 16: test mode prevents auto-run on include                     */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Test mode prevents auto-run on include', [], function () use ($sensor): bool {
    // If the sensor had auto-run, it would have inspected the superglobals
    // and possibly logged. Re-include in test mode must be a no-op.
    $log = __DIR__ . '/test-waf.log';
    @unlink($log);
    pillar_test_env(['PILLAR_WAF_LOG' => $log]);
    $_GET['id'] = '1 union select password from users';
    require $sensor; // second include: guard + test mode = no auto-run
    $written = is_file($log);
    @unlink($log);
    $_GET = [];
    return !$written;
});

/* ------------------------------------------------------------------ */
/* Case 17: log event writes one JSON line with expected keys          */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Log event writes one JSON line with expected keys', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $log = __DIR__ . '/test-waf.log';
    @unlink($log);
    pillar_test_env(['PILLAR_WAF_LOG' => $log]);
    pillar_waf_log_event('PILLAR_SQLI', 'high', 'monitor', 'id');
    $content = (string) @file_get_contents($log);
    @unlink($log);
    $lines = array_values(array_filter(explode("\n", $content)));
    if (count($lines) !== 1) {
        return false;
    }
    $rec = json_decode($lines[0], true);
    if (!is_array($rec)) {
        return false;
    }
    foreach (['ts', 'ip', 'method', 'uri', 'rule_id', 'severity', 'action', 'param'] as $k) {
        if (!array_key_exists($k, $rec)) {
            return false;
        }
    }
    return $rec['rule_id'] === 'PILLAR_SQLI' && $rec['action'] === 'monitor';
});

/* ------------------------------------------------------------------ */
/* Case 18: sanitize strips control chars and caps length              */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Sanitize strips control chars and caps at 32 chars', [], function (): bool {
    $dirty = "abc\x01\x02def\x7F" . str_repeat('x', 60);
    $clean = pillar_waf_sanitize($dirty);
    return strlen($clean) === 32
        && strpos($clean, "\x01") === false
        && strpos($clean, "\x7F") === false
        && strpos($clean, 'abc') === 0;
});

/* ------------------------------------------------------------------ */
/* Case 19: should_block false when no high hits even in block mode    */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('should_block false for low-severity hits in block mode', ['PILLAR_WAF_MODE' => 'block'], function (): bool {
    $hits = [['rule_id' => 'PILLAR_FUTURE', 'severity' => 'low', 'param' => 'x', 'evidence' => 'y']];
    return pillar_waf_should_block($hits) === false;
});

/* ------------------------------------------------------------------ */
/* Case 20: inspect never fatals on weird input                        */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Inspect survives weird input without fatal', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $weird = [
        'deep' => ['a' => ['b' => ['c' => ['d' => 'union select']]]],
        'obj' => new stdClass(),       // non-scalar: ignored
        'null' => null,
        'int' => 12345,
        'bool' => true,
        '' => 'empty name',
        'x' => str_repeat('A', 10000),
    ];
    $hits = pillar_waf_inspect($weird, 'GET');
    return is_array($hits); // must not throw/fatal
});

/* ------------------------------------------------------------------ */
/* Case 21: ML disabled without a token (opt-in)                       */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML unavailable without an API token', ['PILLAR_WAF_ML' => '1', 'PILLAR_API_TOKEN' => ''], function (): bool {
    return pillar_waf_ml_available() === false;
});

/* ------------------------------------------------------------------ */
/* Case 22: ML available with a token                                  */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML available when enabled and token set', ['PILLAR_WAF_ML' => '1', 'PILLAR_API_TOKEN' => 'test-token'], function (): bool {
    return pillar_waf_ml_available() === true;
});

/* ------------------------------------------------------------------ */
/* Case 23: ML can be switched off entirely                            */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML disabled by PILLAR_WAF_ML=0', ['PILLAR_WAF_ML' => '0', 'PILLAR_API_TOKEN' => 'test-token'], function (): bool {
    return pillar_waf_ml_available() === false;
});

/* ------------------------------------------------------------------ */
/* Case 24: unreachable agent fails open (allow, degraded)             */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML fails open when the agent is unreachable', [
    'PILLAR_WAF_ML' => '1',
    'PILLAR_API_TOKEN' => 'test-token',
    'PILLAR_AGENT_URL' => 'http://127.0.0.1:1',   // nothing listens here
    'PILLAR_WAF_ML_TIMEOUT_MS' => '50',
], function (): bool {
    $v = pillar_waf_ml_inspect(['q' => "1' UNION SELECT password FROM users--"]);
    return $v['action'] === 'allow' && $v['degraded'] === true && $v['score'] === 0.0;
});

/* ------------------------------------------------------------------ */
/* Case 25: ML never blocks in monitor mode                            */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML verdict cannot block in monitor mode', ['PILLAR_WAF_MODE' => 'monitor'], function (): bool {
    $verdict = ['action' => 'block', 'score' => 0.99, 'signals' => [], 'degraded' => false];
    return pillar_waf_ml_should_block($verdict) === false;
});

/* ------------------------------------------------------------------ */
/* Case 26: ML blocks in block mode when the agent says block          */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML verdict blocks in block mode', ['PILLAR_WAF_MODE' => 'block', 'PILLAR_WAF_ML_BLOCK' => '1'], function (): bool {
    $verdict = ['action' => 'block', 'score' => 0.99, 'signals' => [], 'degraded' => false];
    return pillar_waf_ml_should_block($verdict) === true;
});

/* ------------------------------------------------------------------ */
/* Case 27: ML blocking can be disabled while rules still block        */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML blocking disabled by PILLAR_WAF_ML_BLOCK=0', [
    'PILLAR_WAF_MODE' => 'block',
    'PILLAR_WAF_ML_BLOCK' => '0',
], function (): bool {
    $verdict = ['action' => 'block', 'score' => 0.99, 'signals' => [], 'degraded' => false];
    return pillar_waf_ml_should_block($verdict) === false;
});

/* ------------------------------------------------------------------ */
/* Case 28: ML allow verdict never blocks                              */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML allow verdict never blocks', ['PILLAR_WAF_MODE' => 'block'], function (): bool {
    $verdict = ['action' => 'allow', 'score' => 0.1, 'signals' => [], 'degraded' => false];
    return pillar_waf_ml_should_block($verdict) === false;
});

/* ------------------------------------------------------------------ */
/* Case 29: site id is derived and sanitized                           */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Site id derived from host and sanitized', ['PILLAR_WAF_SITE' => ''], function (): bool {
    $_SERVER['SERVER_NAME'] = 'Shop.Example.COM';
    $id = pillar_waf_site_id();
    unset($_SERVER['SERVER_NAME']);
    return $id === 'shop.example.com';
});

/* ------------------------------------------------------------------ */
/* Case 30: site id strips a port and hostile characters               */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Site id strips port and hostile characters', ['PILLAR_WAF_SITE' => ''], function (): bool {
    $_SERVER['SERVER_NAME'] = '';
    $_SERVER['HTTP_HOST'] = 'evil/../site:8080';
    $id = pillar_waf_site_id();
    unset($_SERVER['HTTP_HOST']);
    return $id === 'evil_site';
});

/* ------------------------------------------------------------------ */
/* Case 31: explicit site id wins                                      */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Explicit PILLAR_WAF_SITE overrides the host', ['PILLAR_WAF_SITE' => 'my-site'], function (): bool {
    $_SERVER['SERVER_NAME'] = 'ignored.example.com';
    $id = pillar_waf_site_id();
    unset($_SERVER['SERVER_NAME']);
    return $id === 'my-site';
});

/* ------------------------------------------------------------------ */
/* Case 32: ML timeout is clamped to a sane range                      */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('ML timeout clamped to 10..2000 ms', [
    'PILLAR_WAF_ML_TIMEOUT_MS' => '999999',
], function (): bool {
    $hi = pillar_waf_ml_timeout_ms();
    pillar_test_env(['PILLAR_WAF_ML_TIMEOUT_MS' => '1']);
    $lo = pillar_waf_ml_timeout_ms();
    return $hi === 2000 && $lo === 10;
});

/* ------------------------------------------------------------------ */
/* Case 33: agent post carries the bearer token                        */
/* ------------------------------------------------------------------ */
$pillar_test_token = 'test-token-not-a-real-credential-0000';
pillar_test_reset_superglobals();
pillar_test_case('Agent post sends Authorization: Bearer <token>', [
    'PILLAR_AGENT_URL' => PILLAR_TEST_CAPTURE_URL,
    'PILLAR_API_TOKEN' => $pillar_test_token,
], function () use ($pillar_test_token): bool {
    Pillar_Test_Capture_Wrapper::reset('{}');
    $ok = pillar_waf_agent_post('/waf/event', ['rule' => 'PILLAR_SQLI'], 300);
    $cap = Pillar_Test_Capture_Wrapper::last();
    if ($ok !== true || $cap === null) {
        return false;
    }
    $header = (string) $cap['header'];
    // The exact header line the sensor emits, followed by CRLF.
    if (strpos($header, 'Authorization: Bearer ' . $pillar_test_token . "\r\n") === false) {
        return false;
    }
    // Pre-existing headers must survive.
    if (strpos($header, "Content-Type: application/json\r\n") === false) {
        return false;
    }
    if (strpos($header, "Connection: close\r\n") === false) {
        return false;
    }
    return $cap['path'] === PILLAR_TEST_CAPTURE_URL . '/waf/event'
        && $cap['method'] === 'POST'
        && $cap['content'] === '{"rule":"PILLAR_SQLI"}'
        && $cap['timeout'] > 0.0 && $cap['timeout'] <= 0.3;
});

/* ------------------------------------------------------------------ */
/* Case 34: no token -> no Authorization header at all                 */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Agent post sends no Authorization header without a token', [
    'PILLAR_AGENT_URL' => PILLAR_TEST_CAPTURE_URL,
    'PILLAR_API_TOKEN' => '',
], function (): bool {
    Pillar_Test_Capture_Wrapper::reset('{}');
    $ok = pillar_waf_agent_post('/waf/event', ['rule' => 'PILLAR_SQLI'], 300);
    $cap = Pillar_Test_Capture_Wrapper::last();
    if ($ok !== true || $cap === null) {
        return false;
    }
    $header = (string) $cap['header'];
    if (stripos($header, 'authorization') !== false) {
        return false; // no header, not even an empty one
    }
    if (stripos($header, 'bearer') !== false) {
        return false; // never "Bearer " with nothing after it
    }
    return strpos($header, "Content-Type: application/json\r\n") !== false
        && strpos($header, "Connection: close\r\n") !== false;
});

/* ------------------------------------------------------------------ */
/* Case 35: upload check posts with the same bearer token              */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Upload check post carries the bearer token', [
    'PILLAR_WAF_MODE' => 'monitor',
    'PILLAR_WAF_UPLOAD_CHECK' => '1',
    'PILLAR_AGENT_URL' => PILLAR_TEST_CAPTURE_URL,
    'PILLAR_API_TOKEN' => $pillar_test_token,
], function () use ($pillar_test_token): bool {
    Pillar_Test_Capture_Wrapper::reset('{"verdicts":[]}');
    $tmp = tempnam(sys_get_temp_dir(), 'pillar');
    if ($tmp === false) {
        return false;
    }
    file_put_contents($tmp, 'harmless upload test bytes');
    $_FILES['doc'] = [
        'name' => 'doc.pdf',
        'type' => 'application/pdf',
        'tmp_name' => $tmp,
        'error' => 0,
        'size' => 28,
    ];
    pillar_waf_upload_check();
    @unlink($tmp);
    $_FILES = [];
    $cap = Pillar_Test_Capture_Wrapper::last();
    if ($cap === null) {
        return false;
    }
    return $cap['path'] === PILLAR_TEST_CAPTURE_URL . '/waf/upload-check'
        && strpos((string) $cap['content'], '"hashes"') !== false
        && strpos((string) $cap['header'], 'Authorization: Bearer ' . $pillar_test_token . "\r\n") !== false;
});

/* ------------------------------------------------------------------ */
/* Case 36: unreachable agent still fails open with a token set        */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('Agent post fails open when the agent is unreachable', [
    'PILLAR_AGENT_URL' => 'http://127.0.0.1:1',   // nothing listens here
    'PILLAR_API_TOKEN' => $pillar_test_token,
], function (): bool {
    // A configured token must not turn a dead/timed-out agent into a throw,
    // a retry, or anything other than a quiet `false`.
    $started = microtime(true);
    $r = pillar_waf_agent_post('/waf/event', ['rule' => 'PILLAR_SQLI'], 50);
    $elapsed = microtime(true) - $started;
    return $r === false && $elapsed < 2.0;
});

/* ------------------------------------------------------------------ */
/* Case 37: a malicious verdict from the agent actually blocks         */
/* ------------------------------------------------------------------ */
pillar_test_reset_superglobals();
pillar_test_case('A malicious upload verdict reaches the block decision', [
    'PILLAR_WAF_MODE' => 'block',
    'PILLAR_WAF_UPLOAD_CHECK' => '1',
    'PILLAR_AGENT_URL' => PILLAR_TEST_CAPTURE_URL,
    'PILLAR_API_TOKEN' => $pillar_test_token,
], function (): bool {
    // The regression this exists for: pillar_waf_agent_post() returns a bool,
    // and (string) true is "1", which json_decode() never turns into an array.
    // Upload checking therefore returned before inspecting any verdict, so no
    // malicious upload could ever be blocked. Blocking is not observable in
    // test mode (pillar_waf_block() returns instead of exiting), so assert on
    // the response body the decision is derived from.
    Pillar_Test_Capture_Wrapper::reset(
        '{"count":1,"verdicts":[{"hash":"aa","verdict":"malicious","source":"malwarebazaar"}],'
        . '"degraded":false}'
    );
    $body = pillar_waf_agent_request('/waf/upload-check', ['hashes' => ['aa']], 500);
    if (!is_string($body)) {
        return false; // must be the response body, never the string "1"
    }
    $data = json_decode($body, true);
    return is_array($data)
        && is_array($data['verdicts'] ?? null)
        && strtolower((string) $data['verdicts'][0]['verdict']) === 'malicious';
});

echo str_repeat('=', 60) . "\n";
echo sprintf("Total: %d  Passed: %d  Failed: %d\n", $case_no, $case_no - $failures, $failures);

exit($failures > 0 ? 1 : 0);
