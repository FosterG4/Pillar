--TEST--
pillar_waf_should_block() gates on mode and severity
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
$high = [['rule_id' => 'X', 'severity' => 'high', 'param' => 'q', 'evidence' => 'x']];
$med  = [['rule_id' => 'Y', 'severity' => 'medium', 'param' => 'q', 'evidence' => 'y']];
$low  = [['rule_id' => 'Z', 'severity' => 'low', 'param' => 'q', 'evidence' => 'z']];

// monitor mode (default): never blocks
var_dump(pillar_waf_should_block($high));
var_dump(pillar_waf_should_block($med));
var_dump(pillar_waf_should_block([]));

ini_set('pillar_waf.mode', 'block');
var_dump(pillar_waf_should_block($high));  // true
var_dump(pillar_waf_should_block($med));   // false: only high blocks
var_dump(pillar_waf_should_block($low));   // false
var_dump(pillar_waf_should_block([]));     // false
var_dump(pillar_waf_should_block(array_merge($med, $high))); // true

ini_set('pillar_waf.mode', 'monitor');
var_dump(pillar_waf_should_block($high));  // false again
?>
--EXPECT--
bool(false)
bool(false)
bool(false)
bool(true)
bool(false)
bool(false)
bool(false)
bool(true)
bool(false)

