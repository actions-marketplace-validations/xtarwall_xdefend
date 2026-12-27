# xtarwall/xdefend-console

The Xtarwall console plug-in for the XDefend PHP guard (`xtarwall/xdefend`): the only XDefend package for PHP with
network code. `XDefend\Console\Reporter` sends signed, minimal rule-match events and pulls the console's answers
(mode, toggles, blocks, slams), applied only after their signature, time window and org verify;
`XDefend\Console\DecoyReporter` sends signed decoy touch reports.

Requires `xtarwall/xdefend` >= 0.1.11, PHP 8.2+ and ext-curl. Usage, caps, the shared-store behaviour under PHP-FPM
and the note for long-running servers: the "Console reporting and slam" section of the core README
(https://github.com/xtarwall/xdefend/blob/main/php/README.md).

Tests: `php tests/run.php` (the core checkout next to this folder; one loopback `php -S` server for the curl tests).
