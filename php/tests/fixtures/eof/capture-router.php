<?php
// capture router for `php -S`: what the built-in server hands PHP ($_SERVER subset, php://input, $_POST) per request
$keep = ['REQUEST_METHOD', 'REQUEST_URI', 'SERVER_PROTOCOL', 'CONTENT_TYPE', 'CONTENT_LENGTH', 'HTTP_TRANSFER_ENCODING', 'HTTP_CONTENT_TYPE', 'HTTP_CONTENT_LENGTH', 'HTTP_HOST', 'HTTP_X_CAP_CASE'];
$server = array_intersect_key($_SERVER, array_flip($keep));
$case = $_SERVER['HTTP_X_CAP_CASE'] ?? 'unknown';
file_put_contents(getenv('CAP_OUT') . '/' . $case . '.json', json_encode(['kind' => 'php-globals', 'server' => $server,
    'input' => file_get_contents('php://input'), 'post' => $_POST], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
echo 'ok';
