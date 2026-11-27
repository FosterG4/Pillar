--TEST--
pillar_waf_inspect() returns empty array on clean traffic
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
var_dump(pillar_waf_inspect([]));
var_dump(pillar_waf_inspect(['name' => 'John Doe']));
var_dump(pillar_waf_inspect(['email' => 'user@example.com', 'id' => 12345]));
var_dump(pillar_waf_inspect(['q' => 'search term with spaces']));
var_dump(pillar_waf_inspect(['nested' => ['deep' => ['clean' => 'value']]]));
?>
--EXPECT--
array(0) {
}
array(0) {
}
array(0) {
}
array(0) {
}
array(0) {
}
