<?php

// php -S router for SharedStateTest: Globals::guard() first, with a decoy route, a low repeat-match limit and the
// shared store in a folder the test names (XDEFEND_TEST_STATE_DIR), in APCu (XDEFEND_TEST_BACKEND=apcu) or turned off
// (XDEFEND_TEST_STATE=off). Each request
// is a fresh PHP state, so anything that carries from one request to the next came through the shared store.
require __DIR__ . '/../../src/autoload.php';
$dir = getenv('XDEFEND_TEST_STATE_DIR');
$opts = [
    'mode' => getenv('XDEFEND_TEST_MODE') ?: 'block',
    'hints' => false,
    'proxyHops' => getenv('XDEFEND_TEST_HOPS') === false ? 1 : (int) getenv('XDEFEND_TEST_HOPS'),
    'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],
    'rateLimit' => ['matches' => 3, 'perSeconds' => 60, 'holdSeconds' => 60],
    'sharedState' => getenv('XDEFEND_TEST_STATE') === 'off' ? false : (getenv('XDEFEND_TEST_BACKEND') === 'apcu'
        ? ['dir' => $dir, 'namespace' => 'shared-test-apcu', 'backend' => 'apcu'] // real APCu (php -S is one process)
        : ['dir' => $dir, 'namespace' => 'shared-test']),
];
$g = \XDefend\XDefend::create($opts);
header('X-XDefend-Store: ' . ($g->sharedState() ?? 'none'));
\XDefend\Globals::guard($g);
echo 'ok';
