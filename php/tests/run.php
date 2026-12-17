<?php

declare(strict_types=1);

// php tests/run.php [filter]: every *Test.php in this folder. Uses vendor/autoload.php when composer installed the
// dev dependencies (PSR-15 and framework tests), else the package's own autoloader (core tests only).
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if (!(error_reporting() & $no)) {
        return false; // silenced with @
    }
    throw new \ErrorException($msg, 0, $no, $file, $line); // a warning or notice anywhere is a failure
});
$vendor = __DIR__ . '/../vendor/autoload.php';
if (is_file($vendor)) {
    require $vendor;
} else {
    require __DIR__ . '/../src/autoload.php';
}
require __DIR__ . '/T.php';
define('XDEFEND_REPO', realpath(__DIR__ . '/../..'));
foreach (glob(__DIR__ . '/*Test.php') as $f) {
    require $f;
}
exit(T::run($argv[1] ?? null));
