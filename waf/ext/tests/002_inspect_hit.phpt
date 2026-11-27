--TEST--
pillar_waf_inspect() detects attack payloads
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
$hits = pillar_waf_inspect(['q' => "1 UNION SELECT * FROM users"]);
var_dump(count($hits));
var_dump($hits[0]['rule_id']);
var_dump($hits[0]['severity']);
var_dump($hits[0]['param']);

// XSS
$hits = pillar_waf_inspect(['c' => '<script>alert(1)</script>']);
var_dump(count($hits) >= 1);

// traversal
$hits = pillar_waf_inspect(['page' => '../../../etc/passwd']);
var_dump(count($hits) >= 1);

// nested arrays are flattened
$hits = pillar_waf_inspect(['a' => ['b' => ['c' => 'union select 1']]]);
var_dump(count($hits) >= 1);

// multiple params, multiple hits
$hits = pillar_waf_inspect(['a' => '<script>', 'b' => 'union select']);
var_dump(count($hits) >= 2);
?>
--EXPECT--
int(1)
string(17) "PILLAR-SQLI-UNION"
string(4) "high"
string(1) "q"
bool(true)
bool(true)
bool(true)
bool(true)
