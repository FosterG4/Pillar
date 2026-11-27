--TEST--
pillar_waf_block() emits a 403 response
--INI--
pillar_waf.rules_path={PWD}/fixtures/rules_basic.txt
--FILE--
<?php
// In CLI the 403 is emitted via the SAPI header + body. We verify the
// function runs, writes the body, and does not exit.
pillar_waf_block();
echo "still-alive\n";
?>
--EXPECTHEADERS--
Status: 403 Forbidden
--EXPECT--
<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1><p>Access denied.</p></body></html>still-alive
