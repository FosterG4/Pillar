--TEST--
pillar_waf extension loads and exposes its API
--SKIPIF--
<?php if (!extension_loaded('pillar_waf')) die('skip pillar_waf not loaded'); ?>
--FILE--
<?php
var_dump(extension_loaded('pillar_waf'));
var_dump(function_exists('pillar_waf_inspect'));
var_dump(function_exists('pillar_waf_should_block'));
var_dump(function_exists('pillar_waf_block'));
var_dump(function_exists('pillar_waf_reload'));
var_dump(function_exists('pillar_waf_rules_count'));
echo ini_get('pillar_waf.mode'), "\n";
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
monitor
