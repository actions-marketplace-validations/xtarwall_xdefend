<?php

// php -S router for the HTTP tests: Globals::guard() is the first line, as in an app's index.php. The mode comes from
// the server's environment (never from the request bytes); the app answers 200 "app" and names the observed rule.
require __DIR__ . '/../../src/autoload.php';
// sharedState off: every conformance case is one request on its own (SharedStateTest covers the shared store)
$opts = ['mode' => getenv('XDEFEND_TEST_MODE') ?: 'observe', 'hints' => false, 'sharedState' => false];
if (getenv('XDEFEND_TEST_STRICT')) {
    $opts['strictUploads'] = true; // the strictUploads conformance cases run against a strict guard (server-level, not request bytes)
}
if ($dis = getenv('XDEFEND_TEST_DISABLE')) {
    $opts['disable'] = explode(',', $dis); // a disableRules case runs against a server variant with these rules off
}
$d = \XDefend\Globals::guard($opts);
header('X-XDefend-Rule: ' . ($d['rule'] ?? '-'));
if (getenv('XDEFEND_TEST_DUMP')) {
    header('Content-Type: application/json');
    echo json_encode(['post' => $_POST, 'files' => array_map(static fn ($f) => ['name' => $f['name'], 'error' => $f['error']], $_FILES),
        'input' => file_get_contents('php://input')], JSON_INVALID_UTF8_SUBSTITUTE);
    return;
}
echo 'app';
