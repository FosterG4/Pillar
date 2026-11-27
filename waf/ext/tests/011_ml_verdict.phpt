--TEST--
pillar_waf_ml_should_block() applies local policy to an agent verdict
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
$block = ['action' => 'block', 'score' => 0.97, 'signals' => [], 'degraded' => false];
$log   = ['action' => 'log',   'score' => 0.70, 'signals' => [], 'degraded' => false];
$allow = ['action' => 'allow', 'score' => 0.05, 'signals' => [], 'degraded' => false];

// monitor mode: never blocks, whatever the agent says
var_dump(pillar_waf_ml_should_block($block));

// block mode: the agent's block verdict is honoured
ini_set('pillar_waf.mode', 'block');
var_dump(pillar_waf_ml_should_block($block));
var_dump(pillar_waf_ml_should_block($log));
var_dump(pillar_waf_ml_should_block($allow));

// ML blocking can be disabled while rules still block
ini_set('pillar_waf.ml_block', '0');
var_dump(pillar_waf_ml_should_block($block));
ini_set('pillar_waf.ml_block', '1');

// malformed verdicts fail open
var_dump(pillar_waf_ml_should_block([]));
var_dump(pillar_waf_ml_should_block(['action' => 123]));
var_dump(pillar_waf_ml_should_block(['action' => 'BLOCK']));

// ml_enabled reflects the ini setting
var_dump(pillar_waf_ml_enabled());
ini_set('pillar_waf.ml_enabled', '0');
var_dump(pillar_waf_ml_enabled());
?>
--EXPECT--
bool(false)
bool(true)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(false)
bool(true)
bool(false)
