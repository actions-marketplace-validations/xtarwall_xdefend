<?php

// Autoloader for use without Composer (auto_prepend_file, plain PHP apps): require this file once.
// With Composer, "xtarwall/xdefend" autoloads XDefend\ from src/ (PSR-4) and this file is not needed.
spl_autoload_register(static function (string $class): void {
    if (strncmp($class, 'XDefend\\', 8) !== 0) {
        return;
    }
    $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, 8)) . '.php';
    if (is_file($file)) {
        require $file;
    }
});
