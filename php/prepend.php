<?php

// XDefend for any PHP app with zero code change: one php.ini (or .user.ini / pool) line
//     auto_prepend_file = /path/to/vendor/xtarwall/xdefend/prepend.php
// Options come from the environment: XDEFEND_MODE=block (default observe), XDEFEND_DISABLE=rule.a,rule.b,
// XDEFEND_HINTS=0, XDEFEND_PROXY_HOPS=1, XDEFEND_MAX_READ, XDEFEND_MAX_UPLOAD, and the response tripwire (off unless
// markers are set; never logged): XDEFEND_TRIPWIRE_MARKERS=a,b (comma-separated) or XDEFEND_TRIPWIRE_MARKERS_FILE=/path
// (one per line), XDEFEND_TRIPWIRE_MAX_SCAN=65536, and decoy routes: XDEFEND_DECOYS=/admin-old,/wp-login.php (exact
// paths, comma-separated; a touch answers 404 and, with the shared store, the source's next request 403; a bad entry is
// skipped on its own and the valid ones stay on). A bad decoy entry or tripwire setting is written to the error log once
// (a bad tripwire setting leaves only the tripwire off). Command-line scripts are left alone.
if (PHP_SAPI !== 'cli' && !class_exists('XDefend\\Globals', false)) {
    require_once __DIR__ . '/src/autoload.php';
}
if (PHP_SAPI !== 'cli') {
    \XDefend\Globals::guard(\XDefend\Globals::optionsFromEnv());
}
