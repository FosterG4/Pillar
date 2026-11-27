--TEST--
Weird input survives: binary, deep nesting, scalars, empty values
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
pillar_waf.mode=block
--FILE--
<?php
// binary garbage (invalid UTF-8) must not crash or throw
$bin = "\xFF\xFE\x00\x01\x80\x81" . "union select";
$hits = pillar_waf_inspect(['q' => $bin]);
var_dump(count($hits) >= 1);

// deep nesting beyond the depth cap
$deep = ['a' => ['b' => ['c' => ['d' => ['e' => ['f' => 'union select']]]]]];
$hits = pillar_waf_inspect($deep);
var_dump(is_array($hits));

// scalar / null / bool / float values
var_dump(pillar_waf_inspect(['i' => 42, 'f' => 1.5, 'n' => null, 't' => true, 's' => '']));
var_dump(pillar_waf_inspect(['arr' => []]));

// numeric keys
$hits = pillar_waf_inspect([0 => 'union select']);
var_dump(count($hits) >= 1);
var_dump($hits[0]['param']);

// huge array of clean values
$big = [];
for ($i = 0; $i < 1000; $i++) { $big["k$i"] = "value$i"; }
var_dump(pillar_waf_inspect($big));
?>
--EXPECT--
bool(true)
bool(true)
array(0) {
}
array(0) {
}
bool(true)
string(1) "0"
array(0) {
}
