--TEST--
Malformed rules file: bad lines skipped, extension stays functional
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_malformed.txt
pillar_waf.mode=monitor
--FILE--
<?php
// file has comments, blanks, malformed lines and one bad pattern;
// the two valid rules must still load and match
var_dump(pillar_waf_rules_count() === 2);

$hits = pillar_waf_inspect(['q' => 'goodmarker']);
var_dump(count($hits) === 1);
var_dump($hits[0]['rule_id']);

$hits = pillar_waf_inspect(['q' => 'othermarker']);
var_dump(count($hits) === 1);
var_dump($hits[0]['rule_id']);

// missing rules file: fail-open, keeps the previously loaded rules active
ini_set('pillar_waf.rules_path', __DIR__ . '/fixtures/does-not-exist.txt');
var_dump(pillar_waf_reload());
var_dump(pillar_waf_rules_count() === 2);
var_dump(pillar_waf_inspect(['q' => 'goodmarker']));
var_dump(pillar_waf_should_block([['severity' => 'high']]));
?>
--EXPECT--
bool(true)
bool(true)
string(16) "PILLAR-TEST-GOOD"
bool(true)
string(17) "PILLAR-TEST-OTHER"
bool(false)
bool(true)
array(1) {
  [0]=>
  array(4) {
    ["rule_id"]=>
    string(16) "PILLAR-TEST-GOOD"
    ["severity"]=>
    string(4) "high"
    ["param"]=>
    string(1) "q"
    ["evidence"]=>
    string(10) "goodmarker"
  }
}
bool(false)
