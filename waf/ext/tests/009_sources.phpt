--TEST--
Source gating: ua rules only match source "ua", param rules only params
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_sources.txt
--FILE--
<?php
// param-only rule: matches params, not ua
$hits = pillar_waf_inspect(['q' => 'parammarker']);
var_dump(count($hits) === 1);
var_dump($hits[0]['rule_id']);

// same string as "ua" source: no hit (rule is param-only)
$hits = pillar_waf_inspect(['user_agent' => 'parammarker'], 'ua');
var_dump(count($hits) === 0);

// ua-only rule: matches ua source, not params
$hits = pillar_waf_inspect(['user_agent' => 'uamarker'], 'ua');
var_dump(count($hits) === 1);
var_dump($hits[0]['rule_id']);
var_dump($hits[0]['param']);

$hits = pillar_waf_inspect(['q' => 'uamarker']);
var_dump(count($hits) === 0);
?>
--EXPECT--
bool(true)
string(17) "PILLAR-TEST-PARAM"
bool(true)
bool(true)
string(14) "PILLAR-TEST-UA"
string(10) "user_agent"
bool(true)
