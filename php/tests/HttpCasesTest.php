<?php

declare(strict_types=1);

// conformance/http-cases.json through PHP's REAL request parser: `php -S` with Globals::guard() as the router's first
// line, each case's raw bytes written to the socket. A case PHP's SAPI hands the app differently (it drops or re-reads
// the bytes before any PHP code runs) is listed with its PHP answer and why in tests/http-cases-php.json; the runner
// holds the guard to that answer, and PhpParserTest proves each listed reading.
require_once __DIR__ . '/Server.php';

function http_router_port(string $mode): int
{
    $dir = __DIR__ . '/http';
    return Server::start('router-' . $mode, ['XDEFEND_TEST_MODE' => $mode], [[], [$dir . '/router.php']]);
}

T::test('http-cases: every case through php -S (block status, observe report)', static function (): void {
    $cases = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/http-cases.json'), true);
    $dev = [];
    foreach (json_decode((string) file_get_contents(__DIR__ . '/http-cases-php.json'), true)['cases'] as $d) {
        $dev[$d['id']] = $d;
    }
    $block = http_router_port('block');
    $observe = http_router_port('observe');
    $bad = [];
    $seen = [];
    foreach ($cases['cases'] as $c) {
        // capability-gating (conformance/README.md): this port advertises no extra capability yet, so a case that
        // requires one (e.g. strictUploads) is skipped. A follow-on wave adds strictUploads to the adapter.
        if (!empty($c['requires'])) {
            continue;
        }
        $body = base64_decode($c['body64'] ?? '', true);
        $headers = $c['headers'];
        $raw = Server::raw($c['method'], $c['target'], $headers, (string) $body, !empty($c['chunked']))[0];
        [$st] = Server::send($block, $raw);
        [, $h] = Server::send($observe, $raw);
        $reported = ($h['x-xdefend-rule'] ?? '-') !== '-';
        $want = isset($dev[$c['id']]) ? ['block' => $dev[$c['id']]['php']['block'], 'observe' => $dev[$c['id']]['php']['observe']] : ['block' => $c['block'], 'observe' => $c['observe']];
        if (isset($dev[$c['id']])) {
            $seen[$c['id']] = true;
            if ($dev[$c['id']]['js'] !== ['block' => $c['block'], 'observe' => $c['observe']]) {
                $bad[] = $c['id'] . ': http-cases-php.json carries a stale JS answer';
            }
        }
        if ($st !== $want['block'] || $reported !== $want['observe']) {
            $bad[] = sprintf('%s: block %d (want %d), observe %s [%s] (want %s)', $c['id'], $st, $want['block'], $reported ? 'yes' : 'no', $h['x-xdefend-rule'] ?? '?', $want['observe'] ? 'yes' : 'no');
        }
    }
    foreach ($dev as $id => $d) {
        if (!isset($seen[$id])) {
            $bad[] = "$id: listed in http-cases-php.json but not a case";
        }
    }
    T::ok(!$bad, implode("\n", $bad));
});
