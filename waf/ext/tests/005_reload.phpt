--TEST--
pillar_waf_reload() re-reads the rules file
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_reload_a.txt
--FILE--
<?php
$b = __DIR__ . '/fixtures/rules_reload_b.txt';

var_dump(pillar_waf_rules_count() > 0);

// point at file B (different rule set) and reload
ini_set('pillar_waf.rules_path', $b);
$n = pillar_waf_reload();
var_dump(is_int($n));
var_dump($n > 0);
var_dump(pillar_waf_rules_count() === $n);

// new rules take effect immediately
$hits = pillar_waf_inspect(['q' => 'zzreloadmarkerzz']);
var_dump(count($hits) >= 1);

// back to A
ini_set('pillar_waf.rules_path', __DIR__ . '/fixtures/rules_reload_a.txt');
var_dump(pillar_waf_reload() > 0);
$hits = pillar_waf_inspect(['q' => 'zzreloadmarkerzz']);
var_dump(count($hits) === 0);
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
