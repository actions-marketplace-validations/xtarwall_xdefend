<?php

declare(strict_types=1);

// One PHP-FPM-style request in a fresh process, for bench/latency/php_bench.php: from before the autoloader to after one
// benign decide (the autoloader, rules.json, the decoy guard, the guard, the decide). Prints microseconds.
$t0 = hrtime(true);
require dirname(__DIR__, 2) . '/php/src/autoload.php';
$g = XDefend\XDefend::create(['mode' => 'block', 'contain' => true, 'hints' => false,
    'decoys' => XDefend\DecoyGuard::create(['routes' => [['decoyId' => 'd1', 'path' => '/.env.bak']]])]);
$g->decide(['method' => 'GET', 'url' => '/products?page=2', 'headers' => ['host' => 'shop.example', 'user-agent' => 'Mozilla/5.0'], 'ip' => '203.0.113.7']);
echo (hrtime(true) - $t0) / 1000.0, "\n";
