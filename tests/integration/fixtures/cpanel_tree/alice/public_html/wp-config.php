<?php
/**
 * WordPress configuration for the Pillar integration fixture tree.
 *
 * Deliberately clean: a real wp-config.php contains credentials, which is
 * exactly why the scanner must not flag it. The values below are fake.
 */

define('DB_NAME', 'alice_wp');
define('DB_USER', 'alice_wp');
define('DB_PASSWORD', 'not-a-real-password');
define('DB_HOST', 'localhost');
define('DB_CHARSET', 'utf8mb4');
define('DB_COLLATE', '');

$table_prefix = 'wp_';

define('AUTH_KEY', 'put your unique phrase here');
define('SECURE_AUTH_KEY', 'put your unique phrase here');
define('LOGGED_IN_KEY', 'put your unique phrase here');
define('NONCE_KEY', 'put your unique phrase here');

define('WP_DEBUG', false);

if (!defined('ABSPATH')) {
    define('ABSPATH', __DIR__ . '/');
}

require_once ABSPATH . 'wp-settings.php';
