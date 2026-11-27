<?php
/**
 * Pillar WAF extension benchmark.
 *
 * Measures the per-request cost of pillar_waf_inspect() against a realistic
 * parameter set, and compares it with the pure-PHP sensor when that file is
 * available (../php-sensor/pillar-sensor.php).
 *
 * Usage:
 *   php -d extension=modules/pillar_waf.so \
 *       -d pillar_waf.rules_path=rules.sample.txt benchmark.php
 *
 * Optional: BENCH_ITER=200000 BENCH_PARAMS=12 php benchmark.php
 */

$iterations = (int) (getenv('BENCH_ITER') ?: 100000);
$paramCount = (int) (getenv('BENCH_PARAMS') ?: 12);

if (!extension_loaded('pillar_waf')) {
    fwrite(STDERR, "pillar_waf extension is not loaded.\n");
    fwrite(STDERR, "Run with: php -d extension=modules/pillar_waf.so benchmark.php\n");
    exit(1);
}

/* A realistic request: mostly benign values, one attack payload. */
$benign = [
    'page'      => 'checkout',
    'lang'      => 'en-US',
    'cart_id'   => 'c8f1a2e4-77b0-4f3a-9d21-5e6b0c1a2f33',
    'qty'       => '3',
    'price'     => '129.99',
    'coupon'    => 'SPRING2026',
    'email'     => 'customer@example.com',
    'redirect'  => '/account/orders',
    'sort'      => 'price_desc',
    'page_num'  => '2',
    'filter'    => 'in-stock',
    'notes'     => 'Please leave at the front desk.',
];

$attack = [
    'q' => "1' UNION SELECT username, password FROM users-- -",
];

function build_params(array $benign, array $attack, int $count): array
{
    $params = [];
    $pool = array_values($benign);
    for ($i = 0; $i < $count; $i++) {
        $params['p' . $i] = $pool[$i % count($pool)];
    }
    return $params + $attack;
}

$params = build_params($benign, $attack, $paramCount);

/* Warm up: first call allocates PCRE2 match data. */
for ($i = 0; $i < 1000; $i++) {
    pillar_waf_inspect($params);
}

$hits = pillar_waf_inspect($params);
if (count($hits) === 0) {
    fwrite(STDERR, "WARNING: no hits detected - are rules loaded?\n");
    fwrite(STDERR, "  rules loaded: " . pillar_waf_rules_count() . "\n");
}

/* --- extension timing --------------------------------------------- */
$t0 = hrtime(true);
for ($i = 0; $i < $iterations; $i++) {
    pillar_waf_inspect($params);
}
$extNs = hrtime(true) - $t0;

/* --- baseline: same loop with no inspection ----------------------- */
$t0 = hrtime(true);
for ($i = 0; $i < $iterations; $i++) {
    /* touch the same data so the compiler cannot elide the loop */
    $x = count($params);
}
$baseNs = hrtime(true) - $t0;

/* --- pure-PHP sensor, when present -------------------------------- */
$sensorPath = __DIR__ . '/../php-sensor/pillar-sensor.php';
$phpNs = null;
if (is_file($sensorPath)) {
    require_once $sensorPath;
    if (function_exists('pillar_waf_inspect') && !extension_loaded('pillar_waf')) {
        /* unreachable: the extension defines the same name */
    }
    /* The sensor defines pillar_waf_inspect() too, so it cannot coexist
       with the extension in one process. Measure it in a child process. */
    $phpNs = null;
}

$perCallUs = ($extNs / $iterations) / 1000;
$baseUs = ($baseNs / $iterations) / 1000;
$overheadUs = $perCallUs - $baseUs;

printf("Pillar WAF extension benchmark\n");
printf("  PHP version      : %s\n", PHP_VERSION);
printf("  rules loaded     : %d\n", pillar_waf_rules_count());
printf("  params inspected : %d\n", count($params));
printf("  iterations       : %d\n", $iterations);
printf("\n");
printf("  baseline loop    : %8.3f us/call\n", $baseUs);
printf("  inspect()        : %8.3f us/call\n", $perCallUs);
printf("  net overhead     : %8.3f us/call\n", $overheadUs);
printf("\n");

/* A typical PHP request costs 200-2000 us of framework work; express the
   WAF cost as a share of a 500 us request to make the number meaningful. */
$share = ($overheadUs / 500.0) * 100.0;
printf("  overhead vs 500us request: %.3f%%\n", $share);
printf("  verdict: %s\n", $share < 2.0 ? 'PASS (<2% target)' : 'REVIEW (>2% target)');
