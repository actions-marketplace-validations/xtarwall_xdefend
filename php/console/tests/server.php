<?php

declare(strict_types=1);

// router for `php -S` (PHP_CLI_SERVER_WORKERS > 1): a fake console for the curl tests. Env: XDC_KEY (hex K), XDC_ORG, XDC_LOG.
$p = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$log = getenv('XDC_LOG');
file_put_contents($log, $p . ' ' . ($_SERVER['HTTP_ACCEPT_ENCODING'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
$answer = static function (array $j): void {
    $b = json_encode($j + ['orgId' => getenv('XDC_ORG')]);
    $t = time();
    header('x-xtarwall-defend-signature: t=' . $t . ',v1=' . hash_hmac('sha256', $t . '.' . $b, hex2bin(getenv('XDC_KEY'))));
    header('content-type: application/json');
    echo $b;
};
if ($p === '/stall/api/defend/event') {
    sleep(8); // never answers within any deadline used here
    exit;
}
if ($p === '/stall/api/defend/pull' || $p === '/ok/api/defend/pull' || $p === '/ok/api/defend/event') {
    $answer(['mode' => 'block']);
    exit;
}
if ($p === '/redir/api/defend/event') {
    header('Location: /hit', true, 302);
    exit;
}
if ($p === '/big/api/defend/pull') {
    $answer(['mode' => 'block', 'pad' => str_repeat('x', 1000001)]);
    exit;
}
if ($p === '/trickle/api/defend/pull') {
    header('content-type: application/json');
    echo str_repeat(' ', 10);
    flush();
    sleep(8);
    exit;
}
// exporter tests (ExportersTest.php): an OTLP collector that logs what it got, a redirect, an error, a stall, a huge body
if (str_starts_with($p, '/v1/')) {
    $hd = function_exists('getallheaders') ? array_change_key_case(getallheaders()) : [];
    file_put_contents($log . '.otlp', json_encode(['p' => $p, 'auth' => $hd['authorization'] ?? '', 'ct' => $hd['content-type'] ?? '', 'b' => file_get_contents('php://input')]) . "\n", FILE_APPEND | LOCK_EX);
    if ($p === '/v1/redir') {
        header('Location: /v1/stolen', true, 307);
    } elseif ($p === '/v1/err') {
        http_response_code(503);
    } elseif ($p === '/v1/stall') {
        sleep(8);
    } elseif ($p === '/v1/big') {
        header('content-length: 50000000');
        for ($i = 0; $i < 50; $i++) {
            echo str_repeat('x', 1000000);
            flush();
            usleep(100000);
        }
    }
    exit;
}
http_response_code(404);
