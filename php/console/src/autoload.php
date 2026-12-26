<?php

declare(strict_types=1);

// Without Composer: require the core's php/src/autoload.php first, then this file.
spl_autoload_register(static function (string $class): void {
    if (strncmp($class, 'XDefend\\Console\\', 16) === 0) {
        $f = __DIR__ . '/' . str_replace('\\', '/', substr($class, 16)) . '.php';
        if (is_file($f)) {
            require $f;
        }
    }
});
