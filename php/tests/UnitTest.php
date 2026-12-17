<?php

declare(strict_types=1);

use XDefend\Body;
use XDefend\DecoyGuard;
use XDefend\XDefend;

T::test('unit: an internal error while inspecting fails closed (onError is told; body.uninspectable, 403 in block mode)', static function (): void {
    $seen = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function ($e) use (&$seen) {
        $seen[] = $e;
    }]);
    $d = $g->decide(['method' => 'GET', 'url' => new \stdClass(), 'headers' => []]);
    T::eq(['respond' => ['status' => 403, 'text' => 'Forbidden'], 'rule' => 'body.uninspectable'], $d);
    T::eq(1, count($seen));
    $o = XDefend::create(['hints' => false, 'onError' => static function (): void {
    }]);
    T::eq(['respond' => null, 'rule' => 'body.uninspectable'], $o->decide(['method' => 'GET', 'url' => new \stdClass(), 'headers' => []]), 'observe reports it');
    $off = XDefend::create(['mode' => 'block', 'hints' => false, 'disable' => ['body.uninspectable'], 'onError' => static function (): void {
    }]);
    T::eq(['respond' => null, 'rule' => null], $off->decide(['method' => 'GET', 'url' => new \stdClass(), 'headers' => []]), 'only with the rule turned off does it pass');
});

T::test('unit: a PCRE engine error on request input is never a silent pass (body.uninspectable)', static function (): void {
    $jit = ini_get('pcre.jit');
    $lim = ini_get('pcre.backtrack_limit');
    ini_set('pcre.jit', '0');
    ini_set('pcre.backtrack_limit', '1');
    try {
        $errors = 0;
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function () use (&$errors) {
            $errors++;
        }]);
        $d = $g->decide(['method' => 'GET', 'url' => '/a?q=' . str_repeat('x ', 50), 'headers' => []]);
    } finally {
        ini_set('pcre.backtrack_limit', (string) $lim);
        ini_set('pcre.jit', (string) $jit);
    }
    T::eq('body.uninspectable', $d['rule']);
    T::eq(403, $d['respond']['status']);
    T::ok($errors >= 1, 'onError is told');
});

T::test('unit: observe reports, block answers; disable turns a rule off; decoys answer 404 / 401', static function (): void {
    $info = ['method' => 'GET', 'url' => '/x?id=1%27%20OR%201=1--', 'headers' => [], 'ip' => '198.51.100.7'];
    T::eq(['respond' => null, 'rule' => 'sqli.tautology'], XDefend::create(['hints' => false])->decide($info));
    T::eq(['respond' => ['status' => 403, 'text' => 'Forbidden'], 'rule' => 'sqli.tautology'], XDefend::create(['mode' => 'block', 'hints' => false])->decide($info));
    T::eq(['respond' => null, 'rule' => null], XDefend::create(['mode' => 'block', 'hints' => false, 'disable' => ['sqli.tautology']])->decide($info));
    $decoys = DecoyGuard::create(['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']], 'canaries' => [['decoyId' => 'c1', 'sha256' => DecoyGuard::canarySha256('sk_live_canary')]]]);
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'decoys' => $decoys]);
    T::eq(404, $g->decide(['url' => '/admin-old/', 'headers' => [], 'ip' => '203.0.113.9'])['respond']['status']);
    T::eq(403, $g->decide(['url' => '/', 'headers' => [], 'ip' => '203.0.113.9'])['respond']['status'], 'the decoy toucher is blocked');
    T::eq(401, $g->decide(['url' => '/', 'headers' => ['authorization' => 'Bearer sk_live_canary'], 'ip' => '203.0.113.10'])['respond']['status']);
});

T::test('unit: options are checked (unknown and console options refused)', static function (): void {
    foreach ([['bogus' => 1], ['consoleUrl' => 'https://x']] as $o) {
        $threw = false;
        try {
            XDefend::create($o);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, 'refused: ' . json_encode($o));
    }
});

T::test('unit: body views (raw multipart scan fails closed; gzip inflated; unknown encoding)', static function (): void {
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $scan = Body::startMultipart('multipart/form-data; boundary=XyZ', 102400);
    $scan->feed("hello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ--\r\n", true);
    T::eq(null, $scan->result()[0], 'a preamble in raw bytes is uninspectable');
    if (function_exists('gzencode') && function_exists('inflate_init')) {
        [$v] = Body::info('json', 'gzip', (string) gzencode('{"u":"http://169.254.169.254/"}'), true, 'application/json', 102400);
        $d = $g->decide(['url' => '/', 'headers' => [], 'views' => $v]);
        T::eq('ssrf.metadata-host', $d['rule']);
    } else {
        T::eq([null, 'encoding', false], Body::info('json', 'gzip', "\x1f\x8b", true, 'application/json', 102400), 'no zlib: unread');
    }
    T::eq(['json', null, 'encoding'], Body::plan($g, ['content-type' => 'application/json', 'content-encoding' => 'br']));
});

T::test('no network code in php/src (like go/nonet_test.go)', static function (): void {
    $bad = [];
    $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(__DIR__ . '/../src'));
    foreach ($it as $f) {
        if (!$f->isFile() || substr($f->getFilename(), -4) !== '.php') {
            continue;
        }
        $src = (string) file_get_contents($f->getPathname());
        foreach (['curl_', 'fsockopen', 'pfsockopen', 'stream_socket_client', 'stream_socket_server', 'socket_create', 'socket_connect',
            'mail(', 'http://', 'https://', 'ftp://', 'gethostbyname', 'dns_get_record', 'stream_context_create', 'get_headers('] as $needle) {
            foreach (explode("\n", $src) as $i => $line) {
                $code = preg_replace('~^\s*(//|\*|/\*).*$~', '', $line); // comments may name URLs
                if (stripos((string) $code, $needle) !== false) {
                    $bad[] = $f->getFilename() . ':' . ($i + 1) . ' ' . trim($line);
                }
            }
        }
        if (preg_match('/(?:file_get_contents|fopen|file|readfile)\s*\(\s*[\'"](?!php:\/\/)[a-z][a-z0-9+.-]*:\/\//i', $src)) {
            $bad[] = $f->getFilename() . ': a URL wrapper';
        }
    }
    T::ok(!$bad, implode("\n", $bad));
});
