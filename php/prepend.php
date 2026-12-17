<?php

// XDefend for any PHP app with zero code change: one php.ini (or .user.ini / pool) line
//     auto_prepend_file = /path/to/vendor/xtarwall/xdefend/php/prepend.php
// Options come from the environment: XDEFEND_MODE=block (default observe), XDEFEND_DISABLE=rule.a,rule.b,
// XDEFEND_HINTS=0, XDEFEND_PROXY_HOPS=1, XDEFEND_MAX_READ, XDEFEND_MAX_UPLOAD. Command-line scripts are left alone.
if (PHP_SAPI !== 'cli' && !class_exists('XDefend\\Globals', false)) {
    require_once __DIR__ . '/src/autoload.php';
}
if (PHP_SAPI !== 'cli') {
    \XDefend\Globals::guard(\XDefend\Globals::optionsFromEnv());
}
