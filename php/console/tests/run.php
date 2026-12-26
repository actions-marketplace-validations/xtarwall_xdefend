<?php

declare(strict_types=1);

// php tests/run.php [filter]: the console package against the core in this checkout (no Composer needed)
error_reporting(E_ALL);
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    if (!(error_reporting() & $no)) {
        return false;
    }
    throw new \ErrorException($msg, 0, $no, $file, $line);
});
require __DIR__ . '/../../src/autoload.php';
require __DIR__ . '/../src/autoload.php';
require __DIR__ . '/../../tests/T.php';
foreach (glob(__DIR__ . '/*Test.php') as $f) {
    require $f;
}
exit(T::run($argv[1] ?? null));
