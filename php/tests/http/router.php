<?php

// php -S router for the HTTP tests: Globals::guard() is the first line, as in an app's index.php. The mode comes from
// the server's environment (never from the request bytes); the app answers 200 "app" and names the observed rule.
require __DIR__ . '/../../src/autoload.php';
$d = \XDefend\Globals::guard(['mode' => getenv('XDEFEND_TEST_MODE') ?: 'observe', 'hints' => false]);
header('X-XDefend-Rule: ' . ($d['rule'] ?? '-'));
if (getenv('XDEFEND_TEST_DUMP')) {
    header('Content-Type: application/json');
    echo json_encode(['post' => $_POST, 'files' => array_map(static fn ($f) => ['name' => $f['name'], 'error' => $f['error']], $_FILES),
        'input' => file_get_contents('php://input')], JSON_INVALID_UTF8_SUBSTITUTE);
    return;
}
echo 'app';
