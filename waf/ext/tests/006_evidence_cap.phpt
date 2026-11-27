--TEST--
Evidence strings are capped at 32 chars, control chars stripped
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
// long payload: evidence must be <= 32 chars
$long = str_repeat('A', 200) . ' union select ' . str_repeat('B', 200);
$hits = pillar_waf_inspect(['q' => $long]);
var_dump(count($hits) >= 1);
var_dump(strlen($hits[0]['evidence']));
var_dump($hits[0]['evidence'] === str_repeat('A', 32));

// control chars stripped
$hits = pillar_waf_inspect(['q' => "\x01\x02union\x03 select\x7F"]);
var_dump(count($hits) >= 1);
var_dump($hits[0]['evidence']);
?>
--EXPECT--
bool(true)
int(32)
bool(true)
bool(true)
string(12) "union select"

