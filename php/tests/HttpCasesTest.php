<?php

declare(strict_types=1);

// conformance/http-cases.json through PHP's REAL request parser: `php -S` with Globals::guard() as the router's first
// line, each case's raw bytes written to the socket. A case PHP's SAPI hands the app differently (it drops or re-reads
// the bytes before any PHP code runs) is listed with its PHP answer and why in tests/http-cases-php.json; the runner
// holds the guard to that answer, and PhpParserTest proves each listed reading.
require_once __DIR__ . '/Server.php';

// the capabilities this port's adapter advertises; a case requiring one it does not is skipped (see conformance/README.md).
// disableRules: the php -S router reads XDEFEND_TEST_DISABLE, so the runner starts a strict server variant per disable-set
// (the body is consumed by the SAPI before any PHP runs, so the guard's options are server-level, not request bytes).
const HTTP_CASES_CAPS = ['strictUploads', 'disableRules'];

function http_router_port(string $mode, bool $strict = false, array $disable = []): int
{
    $dir = __DIR__ . '/http';
    $env = ['XDEFEND_TEST_MODE' => $mode];
    if ($strict) {
        $env['XDEFEND_TEST_STRICT'] = '1';
    }
    if ($disable) {
        $env['XDEFEND_TEST_DISABLE'] = implode(',', $disable);
    }
    $key = 'router-' . $mode . ($strict ? '-strict' : '') . ($disable ? '-dis-' . str_replace(['.', ','], '_', implode(',', $disable)) : '');
    return Server::start($key, $env, [[], [$dir . '/router.php']]);
}

T::test('http-cases: every case through php -S (block status, observe report)', static function (): void {
    $cases = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/http-cases.json'), true);
    $dev = [];
    foreach (json_decode((string) file_get_contents(__DIR__ . '/http-cases-php.json'), true)['cases'] as $d) {
        $dev[$d['id']] = $d;
    }
    $block = http_router_port('block');
    $observe = http_router_port('observe');
    // the strictUploads option is server-level under php -S (the SAPI consumes the body before any PHP runs), so the
    // strict cases run against a guard built with strictUploads on; the control case (m-strict-off) uses the plain pair
    $blockStrict = http_router_port('block', true);
    $observeStrict = http_router_port('observe', true);
    $bad = [];
    $seen = [];
    foreach ($cases['cases'] as $c) {
        // capability-gating (conformance/README.md): a case requiring a capability this port does not advertise is skipped
        if (array_diff($c['requires'] ?? [], HTTP_CASES_CAPS)) {
            continue;
        }
        $strict = !empty(($c['options'] ?? [])['strictUploads']);
        $disable = ($c['options'] ?? [])['disable'] ?? [];
        $body = base64_decode($c['body64'] ?? '', true);
        $headers = $c['headers'];
        $raw = Server::raw($c['method'], $c['target'], $headers, (string) $body, !empty($c['chunked']))[0];
        if ($disable) {
            // a per-case disable set: its own strict server variants (started lazily, cached by Server::start)
            $blockPort = http_router_port('block', $strict, $disable);
            $observePort = http_router_port('observe', $strict, $disable);
        } else {
            $blockPort = $strict ? $blockStrict : $block;
            $observePort = $strict ? $observeStrict : $observe;
        }
        [$st] = Server::send($blockPort, $raw);
        [, $h] = Server::send($observePort, $raw);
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
