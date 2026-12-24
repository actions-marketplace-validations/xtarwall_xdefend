<?php

declare(strict_types=1);

// PHP's own request parser in the loop (php -S): $_POST key mangling, nested arrays, duplicate keys, $_FILES text vs
// binary, JSON bodies, observe vs block, auto_prepend_file, and the proof for every case in http-cases-php.json.
require_once __DIR__ . '/Server.php';

function pp_ports(): array
{
    $r = __DIR__ . '/http/router.php';
    return [
        Server::start('router-block', ['XDEFEND_TEST_MODE' => 'block'], [[], [$r]]),
        Server::start('router-observe', ['XDEFEND_TEST_MODE' => 'observe'], [[], [$r]]),
        Server::start('dump', ['XDEFEND_TEST_DUMP' => '1'], [[], [$r]]),
    ];
}

/** [block status, observed rule, what the app read] for one form body */
function pp_form(string $body, string $ct = 'application/x-www-form-urlencoded'): array
{
    [$b, $o, $d] = pp_ports();
    [$st] = Server::post($b, '/f', $ct, $body);
    [, $h] = Server::post($o, '/f', $ct, $body);
    [, , $reads] = Server::post($d, '/f', $ct, $body);
    $p = strpos($reads, '{"post"');
    return [$st, $h['x-xdefend-rule'] ?? '?', $p === false ? null : json_decode(substr($reads, $p), true)];
}

function pp_multipart(array $parts): string
{
    $s = '';
    foreach ($parts as [$disp, $ct, $content]) {
        $s .= "--XyZ\r\nContent-Disposition: form-data; $disp\r\n" . ($ct ? "Content-Type: $ct\r\n" : '') . "\r\n$content\r\n";
    }
    return $s . "--XyZ--\r\n";
}

T::test('php parser: $_POST key mangling (. and space become _) is what the guard reads, and keys carry payloads', static function (): void {
    [$st, $rule, $reads] = pp_form('a.b+c=1&u[http://169.254.169.254/latest]=1');
    T::eq(['a_b_c' => '1', 'u' => ['http://169.254.169.254/latest' => '1']], $reads['post'], 'PHP mangles and nests');
    T::eq(403, $st);
    T::eq('ssrf.metadata-host', $rule, 'the payload sat in a key');
});

T::test('php parser: nested arrays (item[x][amount]=-5 is an amount the app reads)', static function (): void {
    [$st, $rule, $reads] = pp_form('item%5Bx%5D%5Bamount%5D=-5&ok=1');
    T::eq(['item' => ['x' => ['amount' => '-5']], 'ok' => '1'], $reads['post']);
    T::eq(403, $st);
    T::eq('money.negative-amount', $rule);
    [$st2] = pp_form('item%5Bx%5D%5Bamount%5D=5');
    T::eq(200, $st2, 'a positive amount passes');
});

T::test('php parser: duplicate keys (the last wins in $_POST; every value is inspected)', static function (): void {
    [$st, $rule, $reads] = pp_form('amount=1&amount=-5');
    T::eq(['amount' => '-5'], $reads['post']);
    T::eq(403, $st);
    T::eq('money.negative-amount', $rule);
    [$st2, $rule2] = pp_form('amount=-5&amount=1');
    T::eq('money.negative-amount', $rule2, 'the first value is inspected too (express reads it)');
    T::eq(403, $st2);
});

T::test('php parser: $_FILES text file inspected, real binary file not, file name and type inspected', static function (): void {
    $ct = 'multipart/form-data; boundary=XyZ';
    [$st, $rule] = pp_form(pp_multipart([['name="f"; filename="a.txt"', 'text/plain', 'see http://169.254.169.254/latest/meta-data/']]), $ct);
    T::eq(403, $st, 'a text file is inspected');
    T::eq('ssrf.metadata-host', $rule);
    [$st2, $rule2, $reads] = pp_form(pp_multipart([['name="f"; filename="a.bin"', 'application/octet-stream', "\x01\x02see http://169.254.169.254/latest/meta-data/"]]), $ct);
    T::eq(200, $st2, 'a binary upload is never inspected');
    T::eq('-', $rule2);
    T::eq('a.bin', $reads['files']['f']['name']);
    [$st3, $rule3] = pp_form(pp_multipart([['name="f"; filename="http://169.254.169.254/x.bin"', 'application/octet-stream', "\x01\x02"]]), $ct);
    T::eq(403, $st3, 'the file name is inspected');
    T::eq('ssrf.metadata-host', $rule3);
    [$st4, $rule4] = pp_form(pp_multipart([['name="f[a]"; filename="x.json"', 'application/json', '{"amount": -3}']]), $ct);
    T::eq('money.negative-amount', $rule4, 'a nested JSON file is parsed');
    T::eq(403, $st4);
});

T::test('php parser: filename* alone is a FIELD to PHP, so its bytes are inspected (the JVM filename* lesson)', static function (): void {
    $ct = 'multipart/form-data; boundary=XyZ';
    [$st, $rule, $reads] = pp_form(pp_multipart([["name=\"q\"; filename*=UTF-8''a.bin", 'application/octet-stream', "\x01see http://169.254.169.254/latest/meta-data/"]]), $ct);
    T::ok(isset($reads['post']['q']) && !$reads['files'], 'PHP puts it in $_POST');
    T::eq(403, $st);
    T::eq('ssrf.metadata-host', $rule);
});

T::test('php parser: a JSON body (php://input) is inspected, chunked too; observe reports, block answers 403', static function (): void {
    [$b, $o] = pp_ports();
    $body = '{"user":{"avatar":"http://169.254.169.254/latest/meta-data/"}}';
    [$st] = Server::post($b, '/j', 'application/json', $body);
    T::eq(403, $st);
    [$st2, $h2, $txt] = Server::post($o, '/j', 'application/json', $body);
    T::eq(200, $st2, 'observe mode lets it through');
    T::eq('ssrf.metadata-host', $h2['x-xdefend-rule'] ?? null);
    T::eq('app', $txt);
    $raw = Server::raw('POST', '/j', [['Host', 'h.test'], ['Content-Type', 'application/json'], ['Connection', 'close']], $body, true)[0];
    [$st3] = Server::send($b, $raw);
    T::eq(403, $st3, 'chunked');
    [$st4] = Server::post($b, '/j', 'application/json', '{"user":{"avatar":"https://example.com/a.png"}}');
    T::eq(200, $st4, 'benign JSON passes');
});

T::test('php parser: a %A0 in a form value (not UTF-8) is also read as Latin-1 (U+00A0 is JS whitespace)', static function (): void {
    [$st, $rule, $reads] = pp_form('amount=-%A05');
    T::eq("-\u{fffd}5", \XDefend\Js::scrub($reads['post']['amount']), 'PHP hands the app the raw 0xA0 byte');
    T::eq('money.negative-amount', $rule, 'read as Latin-1, "-\u{a0}5" is a negative amount (JS \\s holds U+00A0)');
    T::eq(403, $st);
});

T::test('auto_prepend_file: php/prepend.php guards an app with no XDefend code (block and observe)', static function (): void {
    $prepend = realpath(__DIR__ . '/../prepend.php');
    $app = __DIR__ . '/http/app.php';
    // docroot mode (php -S -t dir): the app is an ordinary script, as under FPM or Apache (PHP 8.1's built-in server
    // does not prepend to a router script)
    $doc = dirname($app);
    $b = Server::start('prepend-block', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0'], [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]]);
    $o = Server::start('prepend-observe', ['XDEFEND_HINTS' => '0'], [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]]);
    $get = static fn (int $port, string $t) => Server::send($port, "GET $t HTTP/1.1\r\nHost: h.test\r\nConnection: close\r\n\r\n");
    [$st, , $txt] = $get($b, "/app.php?q=1'%20OR%201=1--");
    T::eq(403, $st);
    T::eq('Forbidden', $txt);
    [$st2, , $txt2] = $get($b, '/app.php?q=shoes');
    T::eq(200, $st2);
    T::eq('app', $txt2);
    [$st3, $h3] = $get($o, "/app.php?q=1'%20OR%201=1--");
    T::eq(200, $st3, 'observe is the default');
    T::eq('sqli.tautology', $h3['x-xdefend-rule'] ?? null);
    [$st4] = Server::post($b, '/app.php', 'application/x-www-form-urlencoded', 'amount=-5');
    T::eq(403, $st4, 'the body too');
});

T::test('http-cases-php.json: PHP reads each listed case as appReads (the proof for every deviation)', static function (): void {
    [, , $d] = pp_ports();
    $cases = [];
    foreach (json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/http-cases.json'), true)['cases'] as $c) {
        $cases[$c['id']] = $c;
    }
    $bad = [];
    foreach (json_decode((string) file_get_contents(__DIR__ . '/http-cases-php.json'), true)['cases'] as $dev) {
        $c = $cases[$dev['id']];
        $raw = Server::raw($c['method'], $c['target'], $c['headers'], (string) base64_decode($c['body64'] ?? '', true), !empty($c['chunked']))[0];
        [$st, , $body] = Server::send($d, $raw);
        if ($dev['appReads'] === null) {
            if ($st !== 0) {
                $bad[] = "{$dev['id']}: expected php -S to refuse the request, got $st";
            }
            continue;
        }
        $p = strpos($body, '{"post"');
        $reads = $p === false ? null : json_decode(substr($body, $p), true);
        if (is_array($reads) && isset($dev['appReads']['postCount'])) {
            $reads = ['postCount' => count($reads['post']), 'firstKeys' => array_slice(array_keys($reads['post']), 0, 3), 'lastKey' => array_key_last($reads['post']), 'files' => $reads['files'], 'input' => $reads['input']];
        }
        if (T::norm($reads) !== T::norm($dev['appReads'])) {
            $bad[] = "{$dev['id']}: PHP read " . T::norm($reads) . ' not ' . T::norm($dev['appReads']);
        }
    }
    T::ok(!$bad, implode("\n", $bad));
});

T::test('auto_prepend_file + XDEFEND_DECOYS (XD018 9): an env decoy route answers 404 and the next request from that source is 403; others 200', static function (): void {
    $prepend = realpath(__DIR__ . '/../prepend.php');
    $doc = __DIR__ . '/http';
    $dir = sys_get_temp_dir() . '/xdefend-prepdecoy-' . bin2hex(random_bytes(6));
    register_shutdown_function(static function () use ($dir): void {
        exec('rm -rf ' . escapeshellarg($dir));
    });
    $p = Server::start('prepend-decoys', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_PROXY_HOPS' => '1',
        'XDEFEND_DECOYS' => '/app.php/old-admin,/wp-login.php', 'XDEFEND_SHARED_STATE' => 'file', 'XDEFEND_SHARED_STATE_DIR' => $dir],
        [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]]);
    $get = static fn (string $t, string $ip) => Server::send($p, "GET $t HTTP/1.1\r\nHost: h.test\r\nX-Forwarded-For: $ip\r\nConnection: close\r\n\r\n");
    T::eq(404, $get('/app.php/old-admin', '203.0.113.130')[0], 'the env decoy answers 404');
    T::eq(403, $get('/app.php?q=shoes', '203.0.113.130')[0], 'the toucher is blocked on its next request');
    T::eq(200, $get('/app.php?q=shoes', '203.0.113.131')[0], 'another visitor passes');
});
