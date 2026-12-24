<?php

declare(strict_types=1);

// The shared store (SharedState) under `php -S`, where every request starts with fresh PHP state: a decoy touch is
// answered 404 and the NEXT request from that source is 403; repeated matches build the 429 hold; observe mode and
// sharedState => false keep the old per-request behaviour. Each case uses its own X-Forwarded-For source.

function xdSharedServer(string $name, array $env): int
{
    return Server::start($name, $env, [[], [__DIR__ . '/http/shared.php']]);
}

function xdSharedGet(int $port, string $path, string $ip): array
{
    return Server::send($port, "GET $path HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: $ip\r\nConnection: close\r\n\r\n");
}

function xdSharedDir(): string
{
    static $d = null;
    if ($d === null) {
        $d = sys_get_temp_dir() . '/xdefend-sharedtest-' . bin2hex(random_bytes(6));
        register_shutdown_function(static function () use (&$d): void {
            foreach (glob($d . '/*') ?: [] as $f) {
                @unlink($f);
            }
            @rmdir($d);
        });
    }
    return $d;
}

T::test('shared state: decoy 404 then 403 for the next request from that source, other sources 200 (php -S)', function (): void {
    $p = xdSharedServer('shared-block', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir()]);
    T::eq(200, xdSharedGet($p, '/', '203.0.113.10')[0], 'before');
    $r = xdSharedGet($p, '/', '203.0.113.10');
    T::eq('file', $r[1]['x-xdefend-store'] ?? null, 'file store in use (no APCu)');
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.10')[0], 'decoy first touch');
    T::eq(403, xdSharedGet($p, '/', '203.0.113.10')[0], 'toucher blocked on its next request');
    T::eq(403, xdSharedGet($p, '/clean', '203.0.113.10')[0], 'and the one after');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.11')[0], 'another source untouched');
    // the store holds no address: only hashed keys, and the folder is closed to others
    $files = glob(xdSharedDir() . '/*state.json') ?: [];
    T::eq(1, count($files), 'one state file');
    $json = (string) file_get_contents($files[0]);
    T::ok(strpos($json, '203.0.113') === false, 'no IP in the store');
    T::eq(0700, fileperms(xdSharedDir()) & 0777, 'folder 0700');
    T::eq(0600, fileperms($files[0]) & 0777, 'file 0600');
});

T::test('shared state: repeated matches from one source build the 429 hold across requests (php -S)', function (): void {
    $p = xdSharedServer('shared-block', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir()]);
    $probe = '/?file=../../../../etc/passwd';
    for ($i = 0; $i < 3; $i++) {
        T::eq(403, xdSharedGet($p, $probe, '203.0.113.20')[0], "match $i");
    }
    $r = xdSharedGet($p, '/', '203.0.113.20');
    T::eq(429, $r[0], 'held after 3 matches');
    T::ok(isset($r[1]['retry-after']), 'Retry-After');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.21')[0], 'another source untouched');
});

T::test('shared state: observe mode never blocks the decoy toucher (php -S)', function (): void {
    $p = xdSharedServer('shared-observe', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir(), 'XDEFEND_TEST_MODE' => 'observe']);
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.30')[0], 'decoy still answered 404');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.30')[0], 'not blocked');
});

T::test('shared state: sharedState => false keeps per-request state (old behaviour) (php -S)', function (): void {
    $p = xdSharedServer('shared-off', ['XDEFEND_TEST_STATE' => 'off']);
    T::eq('none', xdSharedGet($p, '/', '203.0.113.40')[1]['x-xdefend-store'] ?? null, 'no store');
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.40')[0], 'decoy');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.40')[0], 'not carried to the next request');
});

T::test('shared state: options, default off under CLI, unsafe folder and corrupt file fail open', function (): void {
    T::eq(null, XDefend\XDefend::create([])->sharedState(), 'off by default under plain CLI');
    T::eq('file', XDefend\XDefend::create(['sharedState' => ['backend' => 'file']])->sharedState(), 'on when asked');
    foreach ([['sharedState' => 'yes'], ['sharedState' => ['bogus' => 1]], ['sharedState' => ['backend' => 'redis']], ['sharedState' => ['dir' => '']]] as $bad) {
        $threw = false;
        try {
            XDefend\XDefend::create($bad);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, 'refused: ' . json_encode($bad));
    }
    $base = sys_get_temp_dir() . '/xdefend-unit-' . bin2hex(random_bytes(6));
    mkdir($base, 0700);
    try {
        // a corrupt store file: onError told, the guard still decides (a probe is 403, a clean request 200)
        $dir = $base . '/s';
        $errs = [];
        $mk = static function () use ($dir, &$errs) {
            return XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => ['dir' => $dir, 'namespace' => 'u'],
            'onError' => static function (\Throwable $e) use (&$errs): void {
                $errs[] = $e->getMessage();
            }]);
        };
        $g = $mk();
        T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'ip' => '198.51.100.1', 'headers' => []])['respond'], 'clean, store made');
        foreach (glob($dir . '/*state.json') ?: [] as $f) {
            unlink($f);
        }
        $state = $dir . '/xdefend-' . substr(hash('sha256', 'u'), 0, 24) . '-state.json';
        file_put_contents($state, '{not json');
        chmod($state, 0600);
        $g = $mk();
        T::eq(403, $g->decide(['method' => 'GET', 'url' => '/?file=../../../../etc/passwd', 'ip' => '198.51.100.2', 'headers' => []])['respond']['status'] ?? null, 'probe still 403');
        T::ok($errs !== [], 'onError told about the corrupt store');
        // an open (0777) folder is refused: fail open to per-process state, never a shut door
        $open = $base . '/open';
        mkdir($open, 0700);
        chmod($open, 0777);
        $errs = [];
        $g = XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => ['dir' => $open], 'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
        T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'ip' => '198.51.100.3', 'headers' => []])['respond'], 'clean request passes');
        T::eq(null, $g->sharedState(), 'store turned off');
        T::ok($errs !== [] && strpos($errs[0], '0700') !== false, 'onError names the folder rule');
        // a symlinked store file is never followed
        $ln = $base . '/ln';
        mkdir($ln, 0700);
        file_put_contents($base . '/victim', 'keep');
        symlink($base . '/victim', $ln . '/xdefend-' . substr(hash('sha256', 'v'), 0, 24) . '-key');
        $errs = [];
        $g = XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => ['dir' => $ln, 'namespace' => 'v'], 'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
        T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'ip' => '198.51.100.4', 'headers' => []])['respond'], 'clean passes');
        T::eq('keep', file_get_contents($base . '/victim'), 'symlink target untouched');
        T::ok($errs !== [] && strpos($errs[0], 'symlink') !== false, 'onError names the symlink');
    } finally {
        exec('rm -rf ' . escapeshellarg($base));
    }
});
