<?php
/**
 * Router for `php -S` in the Pillar integration stack.
 *
 * PHP's built-in server does not apply `auto_prepend_file` to a router script,
 * so the sensor is required here as well. The sensor guards itself with
 * `defined('PILLAR_SENSOR_VERSION')`, so loading it twice is a no-op. The
 * `auto_prepend_file` directive stays in php.ini because that is how the real
 * install wires the sensor in, and it is what applies to any request the
 * router does not handle.
 *
 * A blocked request never reaches the code below: the sensor emits 403 and
 * exits. Everything that does reach here is a request the WAF allowed.
 */

if (!defined('PILLAR_SENSOR_VERSION')) {
    require '/srv/pillar-sensor.php';
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($path === '/__health') {
    header('Content-Type: application/json');
    echo json_encode(
        [
            'status' => 'ok',
            'sensor' => defined('PILLAR_SENSOR_VERSION') ? PILLAR_SENSOR_VERSION : null,
            'mode' => function_exists('pillar_waf_mode') ? pillar_waf_mode() : null,
        ]
    );
    return true;
}

$docroot = rtrim($_SERVER['DOCUMENT_ROOT'] ?? '', '/');
// The integration tests quarantine and restore files while this server runs.
// PHP caches realpath() results, so a restored file would still look missing.
clearstatcache(true);
$target = realpath($docroot . $path);

header('Content-Type: application/json');
echo json_encode(
    [
        'ok' => true,
        'path' => $path,
        'served' => $target !== false && is_file($target) ? basename($target) : null,
        'mode' => function_exists('pillar_waf_mode') ? pillar_waf_mode() : null,
    ],
    JSON_UNESCAPED_SLASHES
);
return true;
