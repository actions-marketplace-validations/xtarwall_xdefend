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
    $files = glob(xdSharedDir() . '/*-r-*.json') ?: [];
    T::ok(count($files) >= 1, 'record file(s) written');
    foreach ($files as $f) {
        T::ok(strpos((string) file_get_contents($f), '203.0.113') === false, 'no IP in the store');
    }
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
        foreach (glob($dir . '/*-r-*.json') ?: [] as $f) {
            unlink($f);
        }
        $state = $dir . '/xdefend-' . substr(hash('sha256', 'u'), 0, 24) . '-r-' . xdRecord($dir, 'u', '198.51.100.2') . '.json';
        file_put_contents($state, '{not json');
        chmod($state, 0600);
        XDefend\SharedState::resetToldForTests();
        $g = $mk();
        T::eq(403, $g->decide(['method' => 'GET', 'url' => '/?file=../../../../etc/passwd', 'ip' => '198.51.100.2', 'headers' => []])['respond']['status'] ?? null, 'probe still 403');
        T::ok($errs !== [], 'onError told about the corrupt store');
        T::eq('file', $g->sharedState(), 'a corrupt store is treated as empty, never turns the store off');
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

// ---- fix round (24 Dec): ambiguous sources, corrupt-store recovery, APCu opt-in (MAC, owned lock, TTL) ----

/** a stand-in for the APCu extension (not loaded on this Mac): records what was stored and with which TTL */
final class XdFakeApcu
{
    public array $data = [];
    public array $ttls = [];

    public function fetch(string $k)
    {
        return $this->data[$k] ?? null;
    }

    /** true: apcu_store() of a record refuses (APCu full) */
    public bool $refuse = false;

    public function store(string $k, $v, int $ttl): bool
    {
        if ($this->refuse && strpos($k, ':r:') !== false) {
            return false;
        }
        $this->data[$k] = $v;
        $this->ttls[$k] = $ttl;
        return true;
    }

    public function add(string $k, $v, int $ttl): bool
    {
        if (array_key_exists($k, $this->data)) {
            return false;
        }
        return $this->store($k, $v, $ttl);
    }

    public function delete(string $k): bool
    {
        unset($this->data[$k]);
        return true;
    }

    /** apcu_inc: a missing key starts at 0; a value that is not an int fails (false), as the extension does */
    public function inc(string $k, int $ttl)
    {
        if (!array_key_exists($k, $this->data)) {
            $this->store($k, 1, $ttl);
            return 1;
        }
        if (!is_int($this->data[$k])) {
            return false;
        }
        return ++$this->data[$k];
    }
}

/** a block-mode guard on a shared store in $dir, decoy /admin-old, errors into $errs */
function xdSharedGuard(string $dir, array &$errs, array $extra = []): XDefend\XDefend
{
    return XDefend\XDefend::create($extra + ['mode' => 'block', 'hints' => false,
        'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],
        'sharedState' => ['dir' => $dir, 'namespace' => 'fix'],
        'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
}

/** the record a source lands in (both backends: the first HMAC byte of its ADDRESS key, never a network) */
function xdRecord(string $dir, string $ns, string $ip, bool $apcu = false): string
{
    $key = trim((string) file_get_contents($dir . '/xdefend-' . substr(hash('sha256', $ns), 0, 24) . '-key'));
    return substr(hash_hmac('sha256', XDefend\XDefend::sourceKeys($ip)[0], $key), 0, 2);
}

function xdReq(string $url, string $ip, array $headers = []): array
{
    return ['method' => 'GET', 'url' => $url, 'ip' => $ip, 'headers' => $headers];
}

function xdTmpDir(): string
{
    $d = sys_get_temp_dir() . '/xdefend-fix-' . bin2hex(random_bytes(6));
    register_shutdown_function(static function () use ($d): void {
        exec('rm -rf ' . escapeshellarg($d));
    });
    return $d;
}

T::test('shared state: two visitors behind one proxy with proxyHops 0 -> no shared block (php -S)', function (): void {
    $p = xdSharedServer('shared-proxy0', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir(), 'XDEFEND_TEST_HOPS' => '0']);
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.50')[0], 'visitor A touches the decoy: 404 as before');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.51')[0], 'visitor B behind the same proxy is not blocked');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.50')[0], 'nothing was shared for the proxy address');
});

T::test('shared state: the peer decides; a public peer is persisted whatever forwarding headers say', function (): void {
    XDefend\SharedState::resetToldForTests();
    $msg = 'xdefend: shared block skipped: set proxyHops or ipOf';
    $fwd = 'xdefend: forwarding headers seen from a public peer: set proxyHops or ipOf';
    // a public peer that adds X-Forwarded-For / Forwarded (to dodge the shared block) is still blocked next request;
    // onError is told once that forwarding headers came from a public peer (a CDN front with no proxyHops set)
    $all = [];
    foreach ([['x-forwarded-for' => '198.51.100.9'], ['Forwarded' => 'for=198.51.100.9']] as $i => $hdr) {
        $dir = xdTmpDir();
        $errs = [];
        $g = xdSharedGuard($dir, $errs);
        T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.60', $hdr))['respond']['status'] ?? null, "decoy answer unchanged ($i)");
        $g2 = xdSharedGuard($dir, $errs);
        T::eq(403, $g2->decide(xdReq('/', '203.0.113.60', $hdr))['respond']['status'] ?? null, "public peer + forged header blocked next request ($i)");
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.60'))['respond']['status'] ?? null, "and without the header ($i)");
        T::eq([], array_values(array_diff($errs, [$fwd])), "only the forwarding-header note for a public peer ($i)");
        $all = array_merge($all, $errs);
    }
    T::eq(1, count(array_keys($all, $fwd, true)), 'forwarding headers from a public peer reported once');
    // a private / loopback / link-local / unique-local / CGNAT peer (a proxy's own address) with proxyHops 0 is
    // skipped, IPv4-mapped IPv6 (dotted and hex) judged as its IPv4; onError told once for all of them
    XDefend\SharedState::resetToldForTests();
    $errs = [];
    foreach (['10.0.0.5', '127.0.0.1', '100.64.1.2', '::1', 'fd00::5', 'fe80::5', '::ffff:10.0.0.5', '::ffff:127.0.0.1',
        '::ffff:100.64.1.2', '::ffff:a00:5', '0:0:0:0:0:ffff:7f00:1'] as $ip) {
        $dir = xdTmpDir();
        $g = xdSharedGuard($dir, $errs);
        T::eq(404, $g->decide(xdReq('/admin-old', $ip, ['x-forwarded-for' => '203.0.113.99']))['respond']['status'] ?? null, "decoy 404 for $ip");
        T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond'], "$ip not blocked next request");
    }
    T::eq(1, count(array_keys($errs, $msg, true)), 'proxy-peer skip reported once');
    // IPv4-mapped public peers are shared (dotted and hex forms)
    foreach (['::ffff:203.0.113.64', '::ffff:cb00:7141'] as $ip) {
        $dir = xdTmpDir();
        $errs = [];
        xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip));
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, "$ip shared");
        T::eq([], $errs, "$ip nothing to report");
    }
    // an explicit peer (the Symfony / Laravel adapter sets REMOTE_ADDR there) wins over the client ip
    $dir = xdTmpDir();
    $errs = [];
    $r = xdReq('/admin-old', '203.0.113.65') + ['peer' => '10.0.0.9'];
    xdSharedGuard($dir, $errs)->decide($r);
    T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.65'))['respond'], 'private framework peer: skipped');
    $r = xdReq('/admin-old', '203.0.113.66') + ['peer' => '198.51.100.66'];
    xdSharedGuard($dir, $errs)->decide($r);
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.66') + ['peer' => '198.51.100.66'])['respond']['status'] ?? null, 'public framework peer: shared');
    // control: with proxyHops set, a private client address taken from X-Forwarded-For (intranet / VPN) IS shared
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs, ['proxyHops' => 1])->decide(xdReq('/admin-old', '10.0.0.6', ['x-forwarded-for' => '10.0.0.6']));
    T::eq(403, xdSharedGuard($dir, $errs, ['proxyHops' => 1])->decide(xdReq('/', '10.0.0.6'))['respond']['status'] ?? null, 'proxyHops 1: private client shared');
    T::eq([], $errs, 'proxyHops 1: nothing to report');
    // control: a public source with no forwarding header IS shared, and ipOf makes any source unambiguous
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.61'));
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.61'))['respond']['status'] ?? null, 'public direct source shared');
    $ipOf = static fn ($x) => '10.0.0.62';
    xdSharedGuard($dir, $errs, ['ipOf' => $ipOf])->decide(xdReq('/admin-old', '10.0.0.62'));
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '10.0.0.62'))['respond']['status'] ?? null, 'with ipOf the block is shared');
    // the repeat-match hold is not persisted for a proxy peer either
    $dir = xdTmpDir();
    $errs = [];
    $rl = ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 60]];
    for ($i = 0; $i < 3; $i++) {
        xdSharedGuard($dir, $errs, $rl)->decide(xdReq('/?file=../../../../etc/passwd', '10.0.0.7', ['x-forwarded-for' => '1.2.3.4']));
    }
    T::eq(null, xdSharedGuard($dir, $errs, $rl)->decide(xdReq('/', '10.0.0.7'))['respond'], 'no shared 429 hold');
});

T::test('shared state: proxyHops > 0 with too few X-Forwarded-For entries falls back to the peer: shared only if the peer is public', function (): void {
    // php -S: the peer is 127.0.0.1; proxyHops 2 and ONE X-Forwarded-For entry -> the source is the proxy itself
    $p = xdSharedServer('shared-hops2', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir(), 'XDEFEND_TEST_HOPS' => '2']);
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.70')[0], 'decoy 404 as before');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.70')[0], 'peer fallback (private peer): nothing shared');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.79')[0], 'another visitor behind the proxy untouched');
    // control: two entries -> the client address from X-Forwarded-For is shared
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.71, 10.0.0.1')[0], 'decoy 404 (xff source)');
    T::eq(403, xdSharedGet($p, '/', '203.0.113.71, 10.0.0.2')[0], 'xff source shared');
    // decide(): ipSource says where the address came from (Globals / PSR-15 / Symfony / Laravel set it)
    XDefend\SharedState::resetToldForTests();
    $few = 'xdefend: shared block skipped: fewer X-Forwarded-For entries than proxyHops and the peer is not public';
    $errs = [];
    $h2 = ['proxyHops' => 2];
    foreach (['10.0.0.8', '127.0.0.1', '100.64.0.8', '104.16.0.8'] as $ip) {
        $dir = xdTmpDir();
        xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/admin-old', $ip) + ['ipSource' => 'peer']);
        T::eq(null, xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/', $ip) + ['ipSource' => 'peer'])['respond'], "peer fallback $ip skipped");
    }
    T::eq([$few], $errs, 'peer fallback reported once');
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/admin-old', '198.51.100.72') + ['ipSource' => 'peer']);
    T::eq(403, xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/', '198.51.100.72') + ['ipSource' => 'peer'])['respond']['status'] ?? null, 'public fallback peer shared');
    T::eq([], $errs, 'nothing to report for a public peer');
    // review finding 4 (24 Dec): a SHARED address taken from X-Forwarded-For (a private hop, CGNAT or a CDN edge in
    // front of the proxy you counted) is never persisted: one visitor would block everyone behind it. An intranet /
    // VPN client behind proxyHops now needs ipOf for cross-request blocking.
    xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/admin-old', '10.0.0.73') + ['ipSource' => 'xff']);
    T::eq(null, xdSharedGuard($dir, $errs, $h2)->decide(xdReq('/', '10.0.0.73') + ['ipSource' => 'xff'])['respond'], 'private client from xff: not persisted');
    T::eq([XDefend\XDefend::MSG_XFF_SHARED], $errs, 'xff shared client reported once');
    // the adapters record the source
    $g = XDefend\XDefend::create(['hints' => false, 'proxyHops' => 2]);
    $_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/', 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '203.0.113.74'];
    T::eq('peer', XDefend\Globals::info($g)['ipSource'] ?? null, 'Globals: one entry under proxyHops 2 = peer');
    $_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.74, 10.0.0.2';
    $i = XDefend\Globals::info($g);
    T::eq(['203.0.113.74', 'xff'], [$i['ip'], $i['ipSource'] ?? null], 'Globals: xff');
    $g = XDefend\XDefend::create(['hints' => false, 'ipOf' => static fn () => '203.0.113.75']);
    T::eq('ipOf', XDefend\Globals::info($g)['ipSource'] ?? null, 'Globals: ipOf');
    $g = XDefend\XDefend::create(['hints' => false]);
    T::eq('peer', XDefend\Globals::info($g)['ipSource'] ?? null, 'Globals: proxyHops 0 = peer');
    $_SERVER = [];
});

T::test('shared state: published CDN edge ranges count as ambiguous peers (proxyHops 0); near misses are shared', function (): void {
    XDefend\SharedState::resetToldForTests();
    $errs = [];
    foreach (['104.16.1.1', '172.64.0.1', '173.245.63.255', '131.0.75.1', '2606:4700::1', '2400:cb00:1::1', '2a06:98c7:ffff::1',
        '2c0f:f248::9', '::ffff:104.16.1.1'] as $ip) {
        $dir = xdTmpDir();
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip, ['x-forwarded-for' => '203.0.113.80']))['respond']['status'] ?? null, "decoy 404 for $ip");
        T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond'], "edge $ip not shared");
    }
    T::eq(['xdefend: shared block skipped: set proxyHops or ipOf'], $errs, 'edge skip reported once');
    foreach (['104.28.0.1', '172.72.0.1', '2a06:98c8::1', '2606:4701::1', '131.0.76.1'] as $ip) {
        $dir = xdTmpDir();
        $errs = [];
        xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip));
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, "near miss $ip shared");
    }
});

T::test('shared state: Symfony / Laravel with proxyHops 0 key the block on the peer, never the (forgeable) client ip', function (): void {
    XDefend\SharedState::resetToldForTests();
    $diff = 'xdefend: getClientIp() differs from REMOTE_ADDR; the shared block is keyed on REMOTE_ADDR: set proxyHops or ipOf';
    $dir = xdTmpDir();
    $errs = [];
    // trust-all proxies: the client ip is whatever X-Forwarded-For says, a new one per request
    $r = static fn (string $url, int $n) => xdReq($url, "192.0.2.$n", ['x-forwarded-for' => "192.0.2.$n"]) + ['peer' => '198.51.100.90', 'ipSource' => 'peer'];
    T::eq(404, xdSharedGuard($dir, $errs)->decide($r('/admin-old', 1))['respond']['status'] ?? null, 'decoy 404');
    T::eq(403, xdSharedGuard($dir, $errs)->decide($r('/', 2))['respond']['status'] ?? null, 'blocked next request with a new forged client ip');
    T::eq(403, xdSharedGuard($dir, $errs)->decide($r('/', 3))['respond']['status'] ?? null, 'and the one after');
    T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', '192.0.2.1') + ['peer' => '198.51.100.91'])['respond'], 'the forged address itself is not blocked for another peer');
    T::eq(1, count(array_keys($errs, $diff, true)), 'differing client ip vs peer reported once');
    // the same in one long-lived guard (no store): keyed on the peer too
    $errs = [];
    $g = XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => false,
        'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]]]);
    $g->decide($r('/admin-old', 4));
    T::eq(403, $g->decide($r('/', 5))['respond']['status'] ?? null, 'in-process block keyed on the peer');
    // IPv4-mapped peer is the same source as its IPv4
    $dir = xdTmpDir();
    xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '192.0.2.9') + ['peer' => '::ffff:198.51.100.92']);
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '192.0.2.10') + ['peer' => '198.51.100.92'])['respond']['status'] ?? null, 'normalised peer');
});

T::test('shared state: a corrupt store recovers on the next write (file backend)', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.70'));
    $rid = xdRecord($dir, 'fix', '203.0.113.70');
    $state = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-' . $rid . '.json';
    file_put_contents($state, '{"v":2,"b":{"trunc');
    $g = xdSharedGuard($dir, $errs);
    T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.70'))['respond']['status'] ?? null, 'decoy on a corrupt store');
    T::eq('file', $g->sharedState(), 'store still on');
    T::eq(1, count(array_filter($errs, static fn ($m) => strpos($m, 'treated as empty') !== false)), 'told once');
    T::ok(is_array(json_decode((string) file_get_contents($state), true)), 'store is valid JSON again');
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.70'))['respond']['status'] ?? null, 'block reached the next request');
    T::eq([], glob($dir . '/*-tmp-*') ?: [], 'no temp files left');
    T::ok(is_file($dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-' . $rid . '.lock'), 'separate stable lock file per record');
    T::eq(0600, fileperms($state) & 0777, 'replaced store is 0600');
    // an oversized store is treated as empty too
    file_put_contents($state, str_repeat(' ', XDefend\SharedState::MAX_BYTES + 10));
    $errs = [];
    $g = xdSharedGuard($dir, $errs);
    T::eq(null, $g->decide(xdReq('/', '203.0.113.71'))['respond'], 'oversized: clean request passes');
    T::eq('file', $g->sharedState(), 'oversized: store still on');
});

T::test('shared state: an empty record file is unusable (onError told), never read silently as no record (PR #116 LOW)', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.72'));
    $rid = xdRecord($dir, 'fix', '203.0.113.72');
    $state = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-' . $rid . '.json';
    file_put_contents($state, '');
    $errs = [];
    $g = xdSharedGuard($dir, $errs);
    T::eq(null, $g->decide(xdReq('/', '203.0.113.72'))['respond'], 'clean request passes');
    T::eq(1, count(array_filter($errs, static fn ($m) => strpos($m, 'treated as empty') !== false)), 'told once');
    T::eq('file', $g->sharedState(), 'store still on');
});

/** what an APCu test reads and writes: the fake's arrays, or the real extension (APCu loaded with apc.enable_cli=1) */
final class XdApcuView
{
    private ?XdFakeApcu $fake;

    public function __construct(?XdFakeApcu $fake)
    {
        $this->fake = $fake;
    }

    public function real(): bool
    {
        return $this->fake === null;
    }

    public function get(string $k)
    {
        if ($this->fake) {
            return $this->fake->data[$k] ?? null;
        }
        $v = apcu_fetch($k, $ok);
        return $ok ? $v : null;
    }

    public function put(string $k, $v, int $ttl = 0): void
    {
        $this->fake ? $this->fake->store($k, $v, $ttl) : apcu_store($k, $v, $ttl);
    }

    public function del(string $k): void
    {
        $this->fake ? $this->fake->delete($k) : apcu_delete($k);
    }

    /** every entry whose key starts with $prefix */
    public function all(string $prefix): array
    {
        if ($this->fake) {
            return array_filter($this->fake->data, static fn ($k) => strpos((string) $k, $prefix) === 0, ARRAY_FILTER_USE_KEY);
        }
        $out = [];
        foreach (new \APCUIterator('/^' . preg_quote($prefix, '/') . '/', APC_ITER_KEY | APC_ITER_VALUE) as $k => $e) {
            $out[$k] = $e['value'];
        }
        return $out;
    }

    public function ttl(string $k): ?int
    {
        if ($this->fake) {
            return $this->fake->ttls[$k] ?? null;
        }
        $i = apcu_key_info($k);
        return is_array($i) ? (int) $i['ttl'] : null;
    }
}

function xdApcuReal(): bool
{
    return function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled();
}

/** CI's APCu job sets XDEFEND_REQUIRE_APCU=1: a real-APCu test then fails instead of skipping when APCu is not loaded */
function xdNeedApcu(): bool
{
    if (xdApcuReal()) {
        return true;
    }
    if (getenv('XDEFEND_REQUIRE_APCU')) {
        throw new \RuntimeException('APCu is not loaded or apc.enable_cli is off (XDEFEND_REQUIRE_APCU=1)');
    }
    echo "     (skipped: APCu not loaded with apc.enable_cli=1)\n";
    return false;
}

/** the APCu opt-in checks, against the fake (always) and the real extension (when loaded) */
function xdApcuCase(XdApcuView $v, string $name): void
{
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    T::eq('file', xdSharedGuard($dir, $errs)->sharedState(), 'APCu loaded but not asked: file');
    T::eq('file', XDefend\XDefend::create(['sharedState' => true])->sharedState(), 'true = file');
    putenv('XDEFEND_SHARED_STATE=apcu');
    putenv('XDEFEND_SHARED_STATE_DIR=' . $dir);
    try {
        $env = XDefend\Globals::optionsFromEnv();
        T::eq(['backend' => 'apcu', 'dir' => $dir], $env['sharedState'] ?? null, 'XDEFEND_SHARED_STATE=apcu opts in (prepend.php)');
        T::eq('apcu', XDefend\XDefend::create($env)->sharedState(), 'and the guard uses APCu');
        putenv('XDEFEND_SHARED_STATE=0');
        T::eq(false, XDefend\Globals::optionsFromEnv()['sharedState'] ?? null, '0 still turns it off');
    } finally {
        putenv('XDEFEND_SHARED_STATE');
        putenv('XDEFEND_SHARED_STATE_DIR');
    }
    $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => $name, 'backend' => 'apcu']];
    $g = xdSharedGuard($dir, $errs, $apcu);
    T::eq('apcu', $g->sharedState(), 'backend apcu opts in');
    T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.80'))['respond']['status'] ?? null, 'decoy');
    T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.80'))['respond']['status'] ?? null, 'blocked next request via APCu');
    $ns = substr(hash('sha256', $name), 0, 24);
    $pre = 'xdefend:' . $ns . ':';
    $rid = xdRecord($dir, $name, '203.0.113.80', true);
    $stateKey = $pre . 'r:' . $rid;
    T::eq(2, strlen($rid), 'APCu: 256 record keys at most (first HMAC byte of the address key)');
    $key = trim((string) file_get_contents($dir . '/xdefend-' . $ns . '-key'));
    T::eq(64, strlen($key), 'HMAC key in the 0600 file');
    T::eq(0600, fileperms($dir . '/xdefend-' . $ns . '-key') & 0777, 'key file 0600');
    foreach ($v->all($pre) as $k => $val) {
        T::ok(strpos((string) $k, ':key') === false && strpos((string) $val, $key) === false, 'key never in APCu: ' . $k);
    }
    T::eq(null, $v->get($pre . 'lock:' . $rid), 'lock released');
    T::ok((bool) preg_match('/^[0-9a-f]{64}\./', (string) $v->get($stateKey)), 'blob carries a MAC');
    T::ok(strpos((string) $v->get($stateKey), '203.0.113') === false, 'no IP in APCu');
    // the freshness counter: the blob's count (inside the MAC) equals the record's counter key, which has no TTL
    T::eq(1, $v->get($pre . 'n:' . $rid), 'freshness counter 1 after one write');
    T::ok(strpos((string) $v->get($stateKey), '"n":1') !== false, 'the blob carries its count inside the MACed JSON');
    T::eq(0, $v->ttl($pre . 'n:' . $rid), 'the counter key never expires');
    // the authoritative counter is a file beside the key (0.1.9; REVIEW-AUTO-XD024 1): the APCu key is only a copy
    $nfile = $dir . '/xdefend-' . $ns . '-n-' . $rid;
    T::eq('1', @file_get_contents($nfile), 'counter file holds 1 after one write');
    T::eq(0600, fileperms($nfile) & 0777, 'counter file 0600');
    // a tampered blob fails its MAC: treated as empty, reported, never turns the store off
    $blob = (string) $v->get($stateKey);
    $v->put($stateKey, substr($blob, 0, 65) . str_replace('"b":{"', '"b":{"0', substr($blob, 65)), 600);
    $errs = [];
    $g = xdSharedGuard($dir, $errs, $apcu);
    T::eq(null, $g->decide(xdReq('/', '203.0.113.80'))['respond'], 'tampered store not trusted');
    T::ok(count(array_filter($errs, static fn ($m) => strpos($m, 'MAC') !== false)) === 1, 'MAC failure reported');
    T::eq('apcu', $g->sharedState(), 'store still on');
    // someone else holds the lock: no whole-blob write, the answer is unchanged, their lock is left alone
    $rid81 = xdRecord($dir, $name, '203.0.113.81', true); // the record of the next toucher (address-keyed)
    $v->put($pre . 'lock:' . $rid81, 'someone-else', 60);
    $before = $v->get($pre . 'r:' . $rid81);
    $errs = [];
    T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '203.0.113.81'))['respond']['status'] ?? null, 'decoy while locked');
    T::eq($before, $v->get($pre . 'r:' . $rid81), 'no write without the lock');
    T::eq('someone-else', $v->get($pre . 'lock:' . $rid81), 'foreign lock not deleted');
    T::ok(count(array_filter($errs, static fn ($m) => strpos($m, 'busy') !== false)) === 1, 'busy reported');
    $v->del($pre . 'lock:' . $rid81);
    // TTL covers the repeat-match window (window start + 2 * perMs), not only block / hold ends
    xdSharedGuard($dir, $errs, $apcu + ['rateLimit' => ['matches' => 5, 'perSeconds' => 600, 'holdSeconds' => 10]])
        ->decide(xdReq('/?file=../../../../etc/passwd', '203.0.113.82'));
    $k82 = $pre . 'r:' . xdRecord($dir, $name, '203.0.113.82', true);
    T::ok(($v->ttl($k82) ?? 0) >= 1200, 'TTL >= 2 * perSeconds: ' . ($v->ttl($k82) ?? 'none'));
}

/** 0.1.8 item 2: every source in one record; A then B touch the decoy (two writes); returns [dir, apcu option, blob after A] */
function xdApcuTwoWrites(XdApcuView $v, string $name, array &$errs): array
{
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => $name, 'backend' => 'apcu']];
    $pre = 'xdefend:' . substr(hash('sha256', $name), 0, 24) . ':';
    T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.31'))['respond']['status'] ?? null, 'A touches the decoy');
    $old = $v->get($pre . 'r:aa');
    T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.32'))['respond']['status'] ?? null, 'B touches the decoy');
    T::eq(2, $v->get($pre . 'n:aa'), 'two writes: counter 2');
    return [$dir, $apcu, $old, $pre];
}

function xdApcuReplayCase(XdApcuView $v, string $name): void
{
    $stale = static fn (array $errs): int => count(array_keys($errs, XDefend\SharedState::STALE, true));
    $nfile = static fn (string $dir, string $pre): string => $dir . '/xdefend-' . substr($pre, 8, 24) . '-n-aa';
    XDefend\SharedState::$forceRecordForTests = 'aa';
    try {
        // an attacker who can write APCu puts the OLDER valid blob (MAC intact, A only) back: it is not trusted
        $errs = [];
        [$dir, $apcu, $old, $pre] = xdApcuTwoWrites($v, $name . '-replay', $errs);
        T::eq([], $errs, 'no report on legitimate writes');
        $v->put($pre . 'r:aa', $old, 600);
        $g = xdSharedGuard($dir, $errs, $apcu);
        T::eq(null, $g->decide(xdReq('/', '198.51.100.31'))['respond'], 'a replayed older blob is not trusted (treated as empty, as a failed MAC)');
        T::eq(1, $stale($errs), 'the replay is reported (STALE)');
        T::eq('apcu', $g->sharedState(), 'store still on');
        // the next write supersedes it: C is blocked, no more reports
        T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.33'))['respond']['status'] ?? null, 'C touches the decoy');
        T::eq(3, $v->get($pre . 'n:aa'), 'counter 3');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.33'))['respond']['status'] ?? null, 'C blocked: the store heals on the next write');
        T::eq(1, $stale($errs), 'reported once');

        // REVIEW-AUTO-XD024 1: an APCu writer puts the old blob AND the old APCu counter back together: the counter
        // file (outside APCu, in the 0700 folder) still says 2, so the replay is refused
        $errs = [];
        [$dir, $apcu, $old, $pre] = xdApcuTwoWrites($v, $name . '-pair', $errs);
        $v->put($pre . 'r:aa', $old, 600);
        $v->put($pre . 'n:aa', 1);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.31'))['respond'], 'old blob + old APCu counter replayed together: not trusted (the counter file wins)');
        T::eq(1, $stale($errs), 'the pair replay is reported (STALE)');
        T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.33'))['respond']['status'] ?? null, 'C touches the decoy');
        T::eq('3', file_get_contents($nfile($dir, $pre)), 'the next write counts on from the file (3), not from the APCu copy set back');
        T::eq(3, $v->get($pre . 'n:aa'), 'APCu copy follows');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.33'))['respond']['status'] ?? null, 'and the store heals');

        // REVIEW-AUTO-XD024 5: a counter file that exists but cannot be read (here: not a count) fails CLOSED for its
        // record: read as empty and reported, never written (was: the APCu copy, which an APCu writer can set back,
        // became the reference and the next count); removing the file resets the record (the upgrade seed path)
        foreach (['junk', '12345678901234567890', ''] as $i => $badFile) {
            XDefend\SharedState::resetToldForTests();
            $errs = [];
            [$dir, $apcu, $old, $pre] = xdApcuTwoWrites($v, $name . '-badfile' . $i, $errs);
            file_put_contents($nfile($dir, $pre), $badFile);
            $bad = static fn (array $e): int => count(array_keys($e, XDefend\SharedState::COUNTER_BAD, true));
            $g = xdSharedGuard($dir, $errs, $apcu);
            T::eq(null, $g->decide(xdReq('/', '198.51.100.32'))['respond'], "unreadable counter file '$badFile': its record reads as empty (fail closed)");
            T::eq(1, $bad($errs), "unreadable counter file '$badFile': reported");
            T::eq('apcu', $g->sharedState(), 'store still on (other records)');
            $blob = $v->get($pre . 'r:aa');
            T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.34'))['respond']['status'] ?? null, 'decoy answer unchanged');
            T::eq($badFile, file_get_contents($nfile($dir, $pre)), 'unreadable counter file: not rewritten from the APCu copy');
            T::eq($blob, $v->get($pre . 'r:aa'), 'unreadable counter file: nothing stored');
            T::eq(1, $bad($errs), 'reported once');
            T::eq(0, $stale($errs), 'no replay report');
        }
        unlink($nfile($dir, $pre)); // the reset: as after a removed file
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.34'));
        T::eq('3', file_get_contents($nfile($dir, $pre)), 'removed: the next write restarts from the APCu copy (2) + 1');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.34'))['respond']['status'] ?? null, 'and the record is usable again');

        // a reader that read the counter just before a write finished sees blob n > counter: fresh, never a false replay
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-window', $errs);
        file_put_contents($nfile($dir, $pre), '1');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'blob ahead of its counter is read (write in progress)');
        T::eq(0, $stale($errs), 'no false replay report');

        // the APCu counter key deleted (to make a replay pass) while a counted blob is there: still refused (the file)
        $errs = [];
        [$dir, $apcu, $old, $pre] = xdApcuTwoWrites($v, $name . '-gone', $errs);
        $v->del($pre . 'n:aa');
        $v->put($pre . 'r:aa', $old, 600);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.31'))['respond'], 'older blob with the APCu counter gone: not trusted');
        T::eq(1, $stale($errs), 'reported');
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.34'));
        T::eq(3, $v->get($pre . 'n:aa'), 'the next write counts on from the file (3) and puts the APCu copy back');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.34'))['respond']['status'] ?? null, 'and read again');

        // an APCu counter copy that is not a number, or bumped far ahead: ignored (the file decides), nothing refused
        foreach (['junk', 100] as $bad) {
            XDefend\SharedState::resetToldForTests();
            $errs = [];
            [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-bump-' . $bad, $errs);
            $v->put($pre . 'n:aa', $bad);
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, "APCu counter $bad: blob still trusted (the counter file decides)");
            T::eq(0, $stale($errs), "APCu counter $bad: no report");
            xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.35'));
            T::eq(3, $v->get($pre . 'n:aa'), "APCu counter $bad: the next write counts from the file (3)");
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.35'))['respond']['status'] ?? null, "counter $bad: store usable again");
        }

        // a 0.1.7 blob (no count) is read while no counter exists; once a counter exists, a count-less blob is a replay
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-old', $errs);
        $key = trim((string) file_get_contents($dir . '/xdefend-' . substr(hash('sha256', $name . '-old'), 0, 24) . '-key'));
        $blob = (string) $v->get($pre . 'r:aa');
        $json = (string) preg_replace('/,?"n":\d+/', '', substr($blob, 65));
        $json = str_replace('{,', '{', $json);
        $v->put($pre . 'r:aa', hash_hmac('sha256', 'xdefend-state:v3:aa:' . $json, $key) . '.' . $json, 600);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'count-less blob with a counter present: refused');
        T::eq(1, $stale($errs), 'reported');
        $mac = static fn (array $e): int => count(array_filter($e, static fn ($m) => strpos($m, 'MAC') !== false));
        $v->put($pre . 'r:aa', hash_hmac('sha256', 'xdefend-state:aa:' . $json, $key) . '.' . $json, 600);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'a blob with the 0.1.8 MAC while the counter file exists: refused');
        T::eq(1, $mac($errs), 'reported as a failed MAC');
        $v->del($pre . 'n:aa');
        unlink($nfile($dir, $pre)); // as before any 0.1.9 write: no counter file, no APCu counter
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'a 0.1.7 blob (no count, no counter) is still read after the upgrade');

        // REVIEW-AUTO-XD024 3: the upgrade window. A counted 0.1.8 blob (0.1.8 MAC, n 2) under a HIGHER APCu counter (3)
        // and no counter file: a missing file is not count 0, the APCu counter is the reference, so it is refused
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-upg', $errs);
        $key = trim((string) file_get_contents($dir . '/xdefend-' . substr($pre, 8, 24) . '-key'));
        $json = substr((string) $v->get($pre . 'r:aa'), 65); // A + B, "n":2
        $legacy = static fn (string $j): string => hash_hmac('sha256', 'xdefend-state:aa:' . $j, $key) . '.' . $j;
        unlink($nfile($dir, $pre));
        $v->put($pre . 'r:aa', $legacy($json), 600);
        $v->put($pre . 'n:aa', 3);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'upgrade: 0.1.8 blob n 2 below the APCu counter 3, no counter file: refused (a missing file is not 0)');
        T::eq(1, $stale($errs), 'upgrade: reported (STALE)');
        // a 0.1.8 blob at the APCu counter is carried over, and the first write seeds the file past it
        $v->put($pre . 'n:aa', 2);
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'upgrade: 0.1.8 blob at its APCu counter is read (state carried over)');
        $v->put($pre . 'r:aa', $legacy($json), 600);
        $v->put($pre . 'n:aa', 3);
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.36'));
        T::eq('4', file_get_contents($nfile($dir, $pre)), 'upgrade: the first write seeds the counter file from max(APCu 3, blob 2) + 1 = 4');
        T::eq(4, $v->get($pre . 'n:aa'), 'upgrade: APCu copy follows');
        // the epoch: a 0.1.8-MACed blob with a count far ahead no longer verifies once the counter file exists
        $v->put($pre . 'r:aa', $legacy((string) preg_replace('/"n":\d+/', '"n":50', $json)), 600);
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'upgrade: a 0.1.8-MACed blob (n 50) after the seed: refused (v3 MAC only)');
        T::eq(1, $mac($errs), 'upgrade: reported as a failed MAC');

        // REVIEW-XD-PR81 1 + REVIEW-AUTO-XD024 6: the count is reserved in the counter file BEFORE the blob is stored.
        // B is blocked (blob n 2); a writer holds the record's file lock between reserving 3 and storing its blob. The
        // reader retries briefly, then reads the last committed blob (n == counter - 1): B's block still holds (was:
        // read as empty, so a blocked caller's requests passed while its own record was rewritten). An older blob in
        // flight reads as empty, not reported; once the lock is free, a blob below the counter is a replay (STALE)
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-inflight', $errs);
        file_put_contents($nfile($dir, $pre), '3'); // reserved, blob (n 2) not yet stored
        $lk = fopen($dir . '/xdefend-' . substr($pre, 8, 24) . '-r-aa.lock', 'c+');
        T::ok(flock($lk, LOCK_EX), 'the test holds the record lock (a writer between reserve and store)');
        try {
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'write in flight: the last committed blob (counter - 1) is read, the block holds (block mode 403)');
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.31'))['respond']['status'] ?? null, 'write in flight: A blocked too');
            T::eq(0, $stale($errs), 'write in flight: no replay report');
            file_put_contents($nfile($dir, $pre), '4'); // blob n 2 is two below: not the last committed one
            T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'write in flight, blob older than counter - 1: empty');
            T::eq(0, $stale($errs), 'write in flight, older blob: not reported while the lock is held');
            // CARD-XD024E: a counter file that will not read while the lock is held (as in a rename caught mid-way) is
            // not settled at once: the MAC-valid blob holds the block, nothing reported (COUNTER_BAD needs the lock)
            file_put_contents($nfile($dir, $pre), 'junk');
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'counter unreadable while the lock is held: the MAC-valid blob is read, the block holds');
            T::eq(0, count(array_keys($errs, XDefend\SharedState::COUNTER_BAD, true)), 'counter unreadable while the lock is held: not reported');
            file_put_contents($nfile($dir, $pre), '3');
        } finally {
            flock($lk, LOCK_UN);
            fclose($lk);
        }
        T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond'], 'lock free, blob still below the counter (even counter - 1): refused');
        T::eq(1, $stale($errs), 'lock free: reported (STALE)');

        // REVIEW-AUTO-XD024 5: the seed is bounded. No counter file (0.1.8's state), a 0.1.8 blob n 2, and an APCu
        // counter copy that is huge, negative or at 10**15: ignored, the file starts at blob n + 1 = 3 (a readable count)
        foreach ([PHP_INT_MAX, -5, 1000000000000000, 'junk'] as $i => $bad) {
            XDefend\SharedState::resetToldForTests();
            $errs = [];
            [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-seed' . $i, $errs);
            $key = trim((string) file_get_contents($dir . '/xdefend-' . substr($pre, 8, 24) . '-key'));
            $json = substr((string) $v->get($pre . 'r:aa'), 65);
            unlink($nfile($dir, $pre));
            $v->put($pre . 'r:aa', hash_hmac('sha256', 'xdefend-state:aa:' . $json, $key) . '.' . $json, 600);
            $v->put($pre . 'n:aa', $bad);
            // CARD-XD024E: the read reference in the upgrade window is bounded too: an out-of-range copy is no reference
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'upgrade read: APCu copy ' . var_export($bad, true) . ' ignored, the 0.1.8 blob is read');
            T::eq(0, $stale($errs), 'upgrade read: no STALE from an out-of-range copy');
            if ($i === 0) {
                // the copy deleted (APCu restarted, or an APCu writer): reference 0, the counted 0.1.8 blob is read
                $v->del($pre . 'n:aa');
                T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.32'))['respond']['status'] ?? null, 'upgrade read: APCu copy deleted, the counted 0.1.8 blob is read (reference 0)');
                T::eq(0, $stale($errs), 'upgrade read: copy deleted, no STALE');
                $v->put($pre . 'n:aa', $bad);
            }
            xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.37'));
            T::eq('3', @file_get_contents($nfile($dir, $pre)), 'seed: APCu copy ' . var_export($bad, true) . ' ignored, the file starts at blob n 2 + 1');
            T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.37'))['respond']['status'] ?? null, 'seed ' . $i . ': the store reads on');
        }

        // REVIEW-AUTO-XD024 5: a counter file at the 18-digit limit: the next count is refused, the file is unchanged
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        [$dir, $apcu, , $pre] = xdApcuTwoWrites($v, $name . '-max', $errs);
        file_put_contents($nfile($dir, $pre), '999999999999999999');
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.38'));
        T::eq('999999999999999999', file_get_contents($nfile($dir, $pre)), 'counter at its limit: not written past 18 digits');
        T::eq(1, count(array_keys($errs, XDefend\SharedState::COUNTER_FULL, true)), 'counter at its limit: told');

        // REVIEW-XD-PR81 1 + 3 (the reviewer's probe1): the counter-file write fails (an unwritable / full store folder)
        // on write 2; write 3 succeeds; the blob captured after write 2 is put back: refused. Before the fix write 2
        // stored its blob (n 2) and then failed to raise the counter, so write 3 reused n 2 and the replay was trusted.
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        $dir = xdTmpDir();
        $nm = $name . '-probe1';
        $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => $nm, 'backend' => 'apcu']];
        $pre = 'xdefend:' . substr(hash('sha256', $nm), 0, 24) . ':';
        T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.41'))['respond']['status'] ?? null, 'probe1: write 1 (A)');
        chmod($dir, 0500);
        clearstatcache();
        if (is_writable($dir)) {
            chmod($dir, 0700);
            echo "     (probe1 part skipped: running as a user that writes into a 0500 folder)\n";
        } else {
            try {
                T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.42'))['respond']['status'] ?? null, 'probe1: write 2 (B) fails, the answer is unchanged');
            } finally {
                chmod($dir, 0700);
            }
            T::ok(count(array_filter($errs, static fn ($m) => strpos($m, 'temp file') !== false)) >= 1, 'probe1: the failed counter write reached onError');
            T::eq('1', file_get_contents($nfile($dir, $pre)), 'probe1: counter still 1');
            $captured = $v->get($pre . 'r:aa');
            T::ok(strpos((string) $captured, '"n":1') !== false, 'probe1: nothing stored by the failed write (the blob is still write 1)');
            T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '198.51.100.43'))['respond']['status'] ?? null, 'probe1: write 3 (C)');
            T::eq('2', file_get_contents($nfile($dir, $pre)), 'probe1: write 3 counts 2');
            $errs = [];
            $v->put($pre . 'r:aa', $captured, 600); // the co-tenant replays the older blob
            T::eq(null, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '198.51.100.41'))['respond'], 'probe1: the replayed older blob is refused');
            T::eq(1, $stale($errs), 'probe1: reported (STALE)');
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
}

T::test('shared state: APCu only by opt-in; MACed blob, key never in APCu, owned lock, TTL covers rate windows (fake APCu)', function (): void {
    if (!xdApcuReal()) {
        $threw = false;
        try {
            XDefend\XDefend::create(['sharedState' => ['backend' => 'apcu']]);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, 'backend apcu without APCu is refused');
    }
    $fake = new XdFakeApcu();
    XDefend\SharedState::$apcuFake = $fake;
    try {
        xdApcuCase(new XdApcuView($fake), 'fix');
    } finally {
        XDefend\SharedState::$apcuFake = null;
    }
    T::eq(3600 + 60, XDefend\SharedState::ttl(['x' => 3600]), 'ttl = life + 60 s');
    T::eq(60, XDefend\SharedState::ttl([]), 'ttl floor 60 s');
});

T::test('shared state: APCu freshness counter (0.1.8 item 2): a replayed older blob is refused and reported; the store heals (fake APCu)', function (): void {
    $fake = new XdFakeApcu();
    XDefend\SharedState::$apcuFake = $fake;
    try {
        xdApcuReplayCase(new XdApcuView($fake), 'fresh');
    } finally {
        XDefend\SharedState::$apcuFake = null;
    }
});

T::test('shared state: APCu refusing a write (cache full) is told once, the answer is unchanged and the store stays on (fake APCu)', function (): void {
    $fake = new XdFakeApcu();
    XDefend\SharedState::$apcuFake = $fake;
    try {
        XDefend\SharedState::resetToldForTests();
        $dir = xdTmpDir();
        $errs = [];
        $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => 'full', 'backend' => 'apcu']];
        $fake->refuse = true;
        $g = xdSharedGuard($dir, $errs, $apcu);
        T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.95'))['respond']['status'] ?? null, 'decoy answer unchanged');
        T::eq('apcu', $g->sharedState(), 'store stays on');
        T::eq(1, count(array_keys($errs, XDefend\SharedState::APCU_FULL, true)), 'told');
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '203.0.113.96'));
        T::eq(1, count(array_keys($errs, XDefend\SharedState::APCU_FULL, true)), 'told once, not on every request');
        T::eq(200, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.95'))['respond']['status'] ?? 200, 'nothing carried over while refused');
        T::eq(0, count(array_keys($errs, XDefend\SharedState::STALE, true)), 'a refused store after the count is reserved reads as empty, never as a replay (REVIEW-XD-PR81 1)');
        $fake->refuse = false;
        xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '203.0.113.97'));
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.97'))['respond']['status'] ?? null, 'carried over again once APCu has room');
    } finally {
        XDefend\SharedState::$apcuFake = null;
    }
});

T::test('shared state: the same APCu checks against the REAL extension (0.1.8 item 3; CI job php-apcu)', function (): void {
    if (!xdNeedApcu()) {
        return;
    }
    T::eq(null, XDefend\SharedState::$apcuFake, 'no fake: apcu_* functions run');
    T::eq('0', (string) ini_get('apc.use_request_time'), 'apc.use_request_time off (TTLs count from now, not request start)');
    $run = bin2hex(random_bytes(4));
    $v = new XdApcuView(null);
    xdApcuCase($v, 'real-' . $run);
    xdApcuReplayCase($v, 'real-' . $run);
    // a lock left by a killed worker expires (its 2 s TTL) and the next write goes through
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $name = 'real-lock-' . $run;
    $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => $name, 'backend' => 'apcu']];
    xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.90')); // makes the key file
    $pre = 'xdefend:' . substr(hash('sha256', $name), 0, 24) . ':';
    $rid = xdRecord($dir, $name, '203.0.113.90', true);
    apcu_store($pre . 'lock:' . $rid, 'killed-worker', 1);
    sleep(2);
    T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '203.0.113.90'))['respond']['status'] ?? null, 'decoy');
    T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.90'))['respond']['status'] ?? null, 'expired lock taken over: blocked next request');
    T::eq([], array_values(array_filter($errs, static fn ($m) => strpos($m, 'busy') !== false)), 'no busy report');
});

/**
 * CARD-XD024E (REVIEW-AUTO-XD024 7 + the dispatcher's 19:36 note): the APCu read path under real concurrency. One
 * record holds an active decoy block; 4 writer processes rewrite that record as fast as they can (every write renames
 * the counter file and stores a new blob) while 4 reader processes (this one included) build a fresh guard per request
 * and decide() for the blocked source, about 10 000 reads in all. Not one read may come back unblocked, and no false
 * report (STALE, a failed MAC, COUNTER_BAD) may appear: the writes are all legitimate. Writers fork from this process
 * so they share its APCu memory (separate php processes would each have their own); 8 PHP processes at most, bounded
 * at ~20 s. Children end with SIGKILL so they never run this process's shutdown functions (the temp-folder clean-up).
 * XD029P: every process waits at a start barrier (an APCu go flag set once all are forked), and the run ends on
 * progress, not on a fixed read count: each reader keeps reading until it has done its share AND the writers have
 * written at least XD_STRESS_WRITES times between them (a shared APCu counter), or the 20 s deadline. On a runner where a
 * write costs ~9 ms, the readers' 10 000 reads used to end in 0.4 s, before the writers had written 50 times.
 */
const XD_STRESS_WRITES = 200;

function xdApcuStress(): array
{
    $dir = xdTmpDir();
    $nm = 'stress-' . bin2hex(random_bytes(4));
    $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => $nm, 'backend' => 'apcu']];
    $errs = [];
    XDefend\SharedState::resetToldForTests();
    XDefend\SharedState::$forceRecordForTests = 'aa';
    $ip = '198.51.100.77';
    T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', $ip))['respond']['status'] ?? null, 'stress: the source touches the decoy');
    T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', $ip))['respond']['status'] ?? null, 'stress: blocked before the run');
    $stop = $dir . '/stop';
    $deadline = microtime(true) + 20.0;
    $writers = 4;
    $readers = 4;
    $readsEach = 2500;
    $go = 'xdefend-test:' . $nm . ':go';
    $written = 'xdefend-test:' . $nm . ':writes';
    apcu_store($written, 0);
    apcu_delete($go);
    $wait = static function () use ($go, $deadline): void {
        while (apcu_fetch($go) !== 1 && microtime(true) < $deadline) {
            usleep(1000);
        }
    };
    $reader = static function () use ($dir, $apcu, $ip, $readsEach, $deadline, $wait, $written): array {
        $out = ['reads' => 0, 'open' => 0, 'reports' => []];
        XDefend\SharedState::resetToldForTests();
        $wait();
        for ($i = 0; ($i < $readsEach || (int) apcu_fetch($written) < XD_STRESS_WRITES) && microtime(true) < $deadline; $i++) {
            $errs = [];
            $r = xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', $ip));
            $out['reads']++;
            if (($r['respond']['status'] ?? null) !== 403) {
                $out['open']++;
            }
            foreach ($errs as $m) {
                $out['reports'][$m] = ($out['reports'][$m] ?? 0) + 1;
            }
            XDefend\SharedState::resetToldForTests(); // every report shows (the 24 h marker aside)
        }
        return $out;
    };
    $writer = static function () use ($dir, $nm, $stop, $deadline, $wait, $written): array {
        $out = ['writes' => 0, 'busy' => 0, 'lost' => 0, 'errors' => []];
        $st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => $nm, 'backend' => 'apcu']);
        $st->setReporter(static function (\Throwable $e) use (&$out): void {
            $out['errors'][$e->getMessage()] = ($out['errors'][$e->getMessage()] ?? 0) + 1;
        });
        $wait();
        while (!file_exists($stop) && microtime(true) < $deadline) {
            try {
                $st->update('aa', static function (?array $t) use (&$out): ?array {
                    if ($t === null || empty($t['b'])) {
                        $out['lost']++; // the locked read lost the block: never write that back
                        return null;
                    }
                    $t['w'] = ($t['w'] ?? 0) + 1; // the writers' hit count
                    return $t;
                }, XDefend\SharedState::DECOY_LOCK_BUDGET_NS);
                $out['writes']++;
                apcu_inc($written);
            } catch (\RuntimeException $e) {
                if ($e->getMessage() === XDefend\SharedState::BUSY) {
                    $out['busy']++;
                } else {
                    $out['errors'][$e->getMessage()] = ($out['errors'][$e->getMessage()] ?? 0) + 1;
                }
            }
        }
        return $out;
    };
    $pids = [];
    $results = [];
    try {
        for ($i = 0; $i < $writers + $readers - 1; $i++) {
            $res = $dir . '/res-' . $i;
            $pid = pcntl_fork();
            if ($pid === -1) {
                throw new \RuntimeException('stress: fork failed');
            }
            if ($pid === 0) {
                try {
                    $r = $i < $writers ? $writer() : $reader();
                } catch (\Throwable $e) {
                    $r = ['crash' => get_class($e) . ': ' . $e->getMessage()];
                }
                file_put_contents($res, json_encode($r));
                posix_kill(posix_getpid(), SIGKILL); // never this process's shutdown functions
            }
            $pids[$pid] = $res;
        }
        apcu_store($go, 1); // the start barrier: every process is forked
        $results[] = $reader();
        touch($stop);
        $until = microtime(true) + 10.0;
        while ($pids && microtime(true) < $until) {
            foreach (array_keys($pids) as $pid) {
                if (pcntl_waitpid($pid, $status, WNOHANG) !== 0) {
                    $results[] = json_decode((string) @file_get_contents($pids[$pid]), true) ?: ['crash' => 'no result from child'];
                    unset($pids[$pid]);
                }
            }
            usleep(10000);
        }
    } finally {
        @touch($stop);
        foreach (array_keys($pids) as $pid) {
            posix_kill($pid, SIGKILL);
            pcntl_waitpid($pid, $status);
            $results[] = ['crash' => 'child did not finish in time'];
        }
        XDefend\SharedState::$forceRecordForTests = null;
    }
    $sum = ['reads' => 0, 'open' => 0, 'writes' => 0, 'busy' => 0, 'lost' => 0, 'reports' => [], 'crash' => []];
    foreach ($results as $r) {
        foreach (['reads', 'open', 'writes', 'busy', 'lost'] as $k) {
            $sum[$k] += (int) ($r[$k] ?? 0);
        }
        foreach (array_merge($r['reports'] ?? [], $r['errors'] ?? []) as $m => $c) {
            $sum['reports'][$m] = ($sum['reports'][$m] ?? 0) + $c;
        }
        if (isset($r['crash'])) {
            $sum['crash'][] = $r['crash'];
        }
    }
    return $sum;
}

T::test('shared state: real APCu stress: 4 writers rewrite a blocked record while 4 readers decide ~10k times; the block never reads as open, no false report (CARD-XD024E)', function (): void {
    if (!xdNeedApcu()) {
        return;
    }
    if (!function_exists('pcntl_fork') || !function_exists('posix_kill')) {
        if (getenv('XDEFEND_REQUIRE_APCU')) {
            throw new \RuntimeException('the APCu stress test needs pcntl and posix (XDEFEND_REQUIRE_APCU=1)');
        }
        echo "     (skipped: pcntl / posix not loaded)\n";
        return;
    }
    $t0 = microtime(true);
    $s = xdApcuStress();
    echo sprintf("     (stress: %d reads, %d open, %d writes, %d busy, %d lost, reports %s, %.1f s)\n", $s['reads'], $s['open'], $s['writes'], $s['busy'], $s['lost'], json_encode($s['reports']), microtime(true) - $t0);
    T::eq([], $s['crash'], 'stress: every process finished');
    T::ok($s['reads'] >= 2000, 'stress: enough reads ran (' . $s['reads'] . ')');
    T::ok($s['writes'] >= XD_STRESS_WRITES, 'stress: the writers really wrote (' . $s['writes'] . ')');
    T::eq(0, $s['open'], 'stress: an active block never read as open while its record was rewritten (reports: ' . json_encode($s['reports']) . ')');
    T::eq(0, $s['lost'], 'stress: no writer read its locked record without the block');
    T::eq([], $s['reports'], 'stress: no false report (STALE, MAC, COUNTER_BAD) on legitimate writes');
});

T::test('shared state: real APCu under php -S (fresh state per request): decoy 404 then 403, 429 hold (0.1.8 item 3)', function (): void {
    if (!xdNeedApcu()) {
        return;
    }
    $p = xdSharedServer('shared-apcu', ['XDEFEND_TEST_STATE_DIR' => xdSharedDir(), 'XDEFEND_TEST_BACKEND' => 'apcu']);
    $r = xdSharedGet($p, '/', '203.0.113.91');
    T::eq(200, $r[0], 'before');
    T::eq('apcu', $r[1]['x-xdefend-store'] ?? null, 'APCu store in use in the php -S child');
    T::eq(404, xdSharedGet($p, '/admin-old', '203.0.113.91')[0], 'decoy first touch');
    T::eq(403, xdSharedGet($p, '/', '203.0.113.91')[0], 'toucher blocked on its next request (via real APCu)');
    T::eq(200, xdSharedGet($p, '/', '203.0.113.92')[0], 'another source untouched');
    for ($i = 0; $i < 3; $i++) {
        T::eq(403, xdSharedGet($p, '/?file=../../../../etc/passwd', '203.0.113.93')[0], "match $i");
    }
    T::eq(429, xdSharedGet($p, '/', '203.0.113.93')[0], 'held after 3 matches (via real APCu)');
    T::eq([], glob(xdSharedDir() . '/xdefend-' . substr(hash('sha256', 'shared-test-apcu'), 0, 24) . '-r-*.json') ?: [], 'no record files: the state is in APCu');
});

// ---- review fix round of PR #68 (24 Dec): findings 3 and 4, FIX-LIST item 18 ----

T::test('shared state: CloudFront and Fastly edges (published lists) are shared peers with proxyHops 0; near misses are persisted', function (): void {
    XDefend\SharedState::resetToldForTests();
    $errs = [];
    foreach (['3.10.17.130', '13.32.0.1', '151.101.1.1', '146.75.0.9', '199.27.72.1', '2a04:4e42::1', '2a04:4e40:1::1',
        '2001:3fc6:4::1', '2400:7fc0:500::9', '::ffff:151.101.1.1'] as $ip) {
        $dir = xdTmpDir();
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip, ['x-forwarded-for' => '203.0.113.81']))['respond']['status'] ?? null, "decoy 404 for $ip");
        T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond'], "edge $ip not shared");
    }
    T::eq([XDefend\XDefend::MSG_SKIPPED], $errs, 'edge skip reported once');
    foreach (['151.102.0.1', '2a04:4e46::1', '3.10.17.1'] as $ip) {
        $dir = xdTmpDir();
        $errs = [];
        xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip));
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, "near miss $ip shared");
    }
});

T::test('shared state: proxyHops 1 + X-Forwarded-For "<attacker>, 162.158.1.1" (a CDN edge in front of your proxy): never persisted', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $h1 = ['proxyHops' => 1];
    $g = xdSharedGuard($dir, $errs, $h1);
    $_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/admin-old', 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '198.51.100.30, 162.158.1.1'];
    try {
        $info = XDefend\Globals::info($g);
        T::eq(['162.158.1.1', 'xff'], [$info['ip'], $info['ipSource'] ?? null], 'the resolved client is the edge, from xff');
        T::eq(404, $g->decide($info)['respond']['status'] ?? null, 'attacker touches the decoy: 404');
        $_SERVER['REQUEST_URI'] = '/';
        $_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.31, 162.158.1.1';
        $g2 = xdSharedGuard($dir, $errs, $h1);
        T::eq(null, $g2->decide(XDefend\Globals::info($g2))['respond'], 'another visitor on the same edge is not blocked');
    } finally {
        $_SERVER = [];
    }
    T::eq([XDefend\XDefend::MSG_XFF_SHARED], $errs, 'reported once');
    // control: a public client from X-Forwarded-For is still persisted
    $errs = [];
    xdSharedGuard($dir, $errs, $h1)->decide(xdReq('/admin-old', '198.51.100.32') + ['ipSource' => 'xff']);
    T::eq(403, xdSharedGuard($dir, $errs, $h1)->decide(xdReq('/', '198.51.100.32') + ['ipSource' => 'xff'])['respond']['status'] ?? null, 'public xff client persisted');
});

T::test('proxied() (FIX-LIST 19): any X-Forwarded-*, any Forwarded or a client-address header; nothing else', function (): void {
    $p = static fn (array $h) => XDefend\XDefend::proxied(['headers' => $h]);
    foreach (['X-Forwarded-For' => '1.2.3.4', 'X-Forwarded-Proto' => 'https', 'x-forwarded-host' => 'shop.example',
        'X-Forwarded-Port' => '443', 'X-Forwarded-Prefix' => '/app', 'Forwarded' => 'proto=https', 'forwarded' => ['by=10.0.0.1'],
        'X-Real-IP' => '1.2.3.4', 'CF-Connecting-IP' => '1.2.3.4', 'Fastly-Client-IP' => '1.2.3.4'] as $h => $v) {
        T::ok($p([$h => $v]), "$h means a proxy");
    }
    foreach (['Host' => 'shop.example', 'X-Forwarded' => 'x', 'Via' => '1.1 lb', 'User-Agent' => 'x', 'X-Request-Id' => '1'] as $h => $v) {
        T::ok(!$p([$h => $v]), "$h does not");
    }
    T::ok(!$p([]), 'no headers: not proxied');
});

T::test('clientAddressHeader(): client-address headers only (words MSG_FORWARDED): X-Forwarded-Proto / -Host / -Port and Forwarded without for= are not', function (): void {
    $f = static fn (array $h) => XDefend\XDefend::clientAddressHeader(['headers' => $h]);
    foreach (['X-Forwarded-For' => '1.2.3.4', 'x-real-ip' => '1.2.3.4', 'X-Original-Forwarded-For' => '1.2.3.4',
        'CF-Connecting-IP' => '1.2.3.4', 'True-Client-IP' => '1.2.3.4', 'X-Client-IP' => '1.2.3.4',
        'X-Cluster-Client-IP' => '1.2.3.4', 'Fastly-Client-IP' => '1.2.3.4', 'Forwarded' => 'for=1.2.3.4',
        'forwarded' => 'proto=https;For="[2001:db8::1]"'] as $h => $v) {
        T::ok($f([$h => $v]), "$h counts");
        T::ok($f([$h => [$v]]), "$h counts as a list value");
    }
    foreach (['X-Forwarded-Proto' => 'https', 'X-Forwarded-Host' => 'shop.example', 'X-Forwarded-Port' => '443',
        'X-Forwarded-Prefix' => '/app', 'Forwarded' => 'proto=https;host=shop.example', 'forwarded' => ['by=10.0.0.1']] as $h => $v) {
        T::ok(!$f([$h => $v]), "$h does not count");
    }
    T::ok($f(['Forwarded' => ['proto=https', 'for=1.2.3.4']]), 'for= in a later list value counts');
});

// ---- review fix round of PR #68 (24 Dec): findings 1, 2, 5, 6, 7 ----

T::test('shared state: no store write when a change cannot alter anything (rateLimit off: a match writes nothing)', function (): void {
    $dir = xdTmpDir();
    $errs = [];
    for ($i = 0; $i < 3; $i++) {
        T::eq(403, xdSharedGuard($dir, $errs, ['rateLimit' => false])->decide(xdReq('/?file=../../../../etc/passwd', '203.0.113.90'))['respond']['status'] ?? null, "match $i still 403");
    }
    $files = array_map('basename', glob($dir . '/*') ?: []);
    T::eq(['xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-key'], $files, 'only the key file: no record, no lock taken');
    T::eq([], $errs, 'nothing to report');
});

T::test('shared state: a busy record (lock held) fails open at once: answer unchanged, nothing written, busy told once across requests', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.91'));
    $lock = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-' . xdRecord($dir, 'fix', '203.0.113.91') . '.lock';
    $old = umask(0077);
    $h = fopen($lock, 'c+');
    umask($old);
    T::ok(flock($h, LOCK_EX), 'the test holds the record lock');
    try {
        $g = xdSharedGuard($dir, $errs);
        $t0 = hrtime(true);
        T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.91'))['respond']['status'] ?? null, 'decoy answered');
        $ms = (hrtime(true) - $t0) / 1e6;
        T::ok($ms < 50, sprintf('a busy store never holds the request (%.2f ms)', $ms));
        T::eq('file', $g->sharedState(), 'the store stays on');
        T::eq(1, count(array_keys($errs, XDefend\SharedState::BUSY, true)), 'busy told once');
        XDefend\SharedState::resetToldForTests(); // the next FPM request: fresh process state
        xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.92'));
        T::eq(1, count(array_keys($errs, XDefend\SharedState::BUSY, true)), 'not told again on the next request (24 h marker)');
    } finally {
        flock($h, LOCK_UN);
        fclose($h);
    }
    T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.91'))['respond'], 'nothing was written while busy');
});

/**
 * the hostile-timing scenario once (XD029P): a fresh store with every record full (blocks 5 short of the cap), one
 * untimed warm-up clean request and decoy hit (first-call costs: autoload, opcache-less compile, the key file), then 21
 * fresh guards each timing a clean request and a decoy hit. $net keeps a retry's sources apart from the first try's.
 * @return array{clean: list<float>, decoy: list<float>}
 */
function xdHostileTiming(array &$errs, int $net): array
{
    $dir = xdTmpDir();
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '198.51.100.1'));
    $st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => 'fix']);
    $now = microtime(true) * 1000;
    $far = $now + 300000; // 5 min: ends before a new 600 s block, as older blocks do
    $cap = XDefend\SharedState::RECORD_CAP;
    $r16 = static fn () => bin2hex(random_bytes(16));
    for ($r = 0; $r < XDefend\SharedState::RECORDS; $r++) {
        $st->update(sprintf('%02x', $r), static function () use ($cap, $far, $now, $r16): array {
            $b = $h = $c = [];
            for ($i = 0; $i < $cap; $i++) {
                // tagged as the guard stores them: the IPv6 half full, the IPv4 half 5 short (59 blocks in all, as before)
                $f = $i < XDefend\SharedState::FAMILY_CAP ? '6.' : '4.';
                [$n1, $n2] = [$f . $r16(), $f . $r16()];
                if ($i < $cap - 5) { // 5 free IPv4 block slots per record: every decoy below really adds (and writes) a block
                    $b[$r16()] = [$far, $n1, $n2];
                }
                $h[$r16()] = [$far, $n1, $n2];
                $c[$r16()] = [$now, 1.0, 1.0, [$n1, $n2]];
            }
            return ['b' => $b, 'h' => $h, 'c' => $c, 'x' => 3600];
        });
    }
    T::eq(XDefend\SharedState::RECORDS, count(glob($dir . '/*-r-*.json') ?: []), 'every record written, full');
    // the untimed warm-up: one clean request and one decoy hit through fresh guards
    T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', $net . '.200.1.7'))['respond'], 'warm-up clean passes');
    T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $net . '.200.1.8'))['respond']['status'] ?? null, 'warm-up decoy');
    $clean = [];
    $decoy = [];
    for ($i = 0; $i < 21; $i++) {
        $g = xdSharedGuard($dir, $errs);
        $t0 = hrtime(true);
        $r = $g->decide(xdReq('/', $net . '.' . ($i + 10) . '.1.7'));
        $clean[] = (hrtime(true) - $t0) / 1e6;
        T::eq(null, $r['respond'], "clean $i passes");
        $g = xdSharedGuard($dir, $errs);
        $t0 = hrtime(true);
        $r = $g->decide(xdReq('/admin-old', $net . '.' . ($i + 10) . '.1.8'));
        $decoy[] = (hrtime(true) - $t0) / 1e6;
        T::eq(404, $r['respond']['status'] ?? null, "decoy $i");
    }
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $net . '.10.1.8'))['respond']['status'] ?? null, 'the decoy block reached the next request');
    sort($clean);
    sort($decoy);
    return ['clean' => $clean, 'decoy' => $decoy];
}

T::test('shared state: hostile timing: every record full (blocks 5 short of the cap); a clean request and a decoy hit each take well under 2 ms (median of 21 fresh guards; never loosen)', function (): void {
    $errs = [];
    $med = static fn (array $xs): float => $xs[intdiv(count($xs), 2)]; // sorted by xdHostileTiming()
    $ms = static fn (array $xs): string => implode(' ', array_map(static fn (float $x): string => sprintf('%.3f', $x), $xs));
    $s = xdHostileTiming($errs, 45);
    if ($med($s['clean']) >= 2.0 || $med($s['decoy']) >= 2.0) {
        // at most ONE retry of the whole scenario (a fresh store), the first try's numbers printed; the bar is the same
        // (XD029P: on GitHub's NVMe-disk runners a decoy's write, a rename over the existing record file, sometimes stalls
        // 7-9 ms in ext4's flush-on-replace while the runner's disk is busy; clean reads never do. The bar stays.)
        echo sprintf("     (first try: clean median %.3f ms, decoy median %.3f ms; decoys sorted: %s; clean sorted: %s; retrying once)\n",
            $med($s['clean']), $med($s['decoy']), $ms($s['decoy']), $ms($s['clean']));
        $s = xdHostileTiming($errs, 46);
    }
    if ($med($s['clean']) >= 2.0 || $med($s['decoy']) >= 2.0) {
        echo sprintf("     (decoys sorted: %s; clean sorted: %s)\n", $ms($s['decoy']), $ms($s['clean']));
    }
    T::ok($med($s['clean']) < 2.0, sprintf('clean request on a full store: median %.3f ms', $med($s['clean'])));
    T::ok($med($s['decoy']) < 2.0, sprintf('decoy hit on a full store: median %.3f ms', $med($s['decoy'])));
    T::eq([], $errs, 'nothing to report');
});

T::test('shared state (FIX-LIST 22): one IPv6 /48 touching decoys from 5000 /64s (and one IPv4 /16 from 5000 addresses) never evicts a lone IPv4 block and never blocks the /48, all in ONE record', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00'; // the worst case: every source in one record
    XDefend\SharedState::resetToldForTests();
    try {
        $dir = xdTmpDir();
        $errs = [];
        $t = 1.0e12;
        $clock = static function () use (&$t): float {
            return $t += 1; // +1 ms per call: nothing expires during the flood
        };
        $mk = static function () use ($dir, &$errs, $clock) {
            return xdSharedGuard($dir, $errs, ['now' => $clock]);
        };
        T::eq(404, $mk()->decide(xdReq('/admin-old', '198.51.100.77'))['respond']['status'] ?? null, 'A touches a decoy');
        T::eq(403, $mk()->decide(xdReq('/', '198.51.100.77'))['respond']['status'] ?? null, 'A blocked');
        $g = $mk();
        for ($i = 0; $i < 5000; $i++) {
            $g->decide(xdReq('/admin-old', sprintf('2a01:4f8:77:%x::1', $i)));
        }
        T::eq(403, $mk()->decide(xdReq('/', '198.51.100.77'))['respond']['status'] ?? null, 'A still blocked after the /48 flood');
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4f8:77:0::9'))['respond']['status'] ?? null, 'the first flooding /64 stays blocked');
        T::eq(null, $mk()->decide(xdReq('/', '2a01:4f8:77:ff00::9'))['respond'], 'another /56 in the flooded /48 is NOT blocked');
        T::eq(null, $mk()->decide(xdReq('/', '2a01:4f8:77:ffff::9'))['respond'], 'a /64 past the cap is not blocked (not carried over)');
        T::eq(null, $mk()->decide(xdReq('/', '2a01:4f8:78::1'))['respond'], 'another /48 is not');
        for ($i = 0; $i < 5000; $i++) {
            $g->decide(xdReq('/admin-old', sprintf('45.67.%d.%d', intdiv($i, 200), $i % 200 + 1)));
        }
        T::eq(403, $mk()->decide(xdReq('/', '198.51.100.77'))['respond']['status'] ?? null, 'A still blocked after the IPv4 /16 flood');
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4f8:77:0::1'))['respond']['status'] ?? null, 'the first /64 block survived it too');
        T::eq(403, $mk()->decide(xdReq('/', '45.67.0.1'))['respond']['status'] ?? null, 'the first IPv4 flooder stays blocked');
        $rec = json_decode((string) file_get_contents((glob($dir . '/*-r-00.json') ?: [''])[0]), true);
        T::ok(count($rec['b'] ?? []) <= XDefend\SharedState::RECORD_CAP, 'the record stays within its cap');
        T::eq([XDefend\SharedState::CAP], $errs, 'the cap is told once');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

/** a fresh one-record store, a +1 ms clock and the cap message counter */
function xdCapGuard(array &$errs, array $extra = [], ?string &$dirOut = null): callable
{
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $dirOut = $dir;
    $t = 1.0e12;
    $clock = static function () use (&$t): float {
        return $t += 1;
    };
    return static function () use ($dir, &$errs, $clock, $extra) {
        return xdSharedGuard($dir, $errs, $extra + ['now' => $clock]);
    };
}

/**
 * XD018 item 6: fill a family's half of the forced record to SHARE_FROM (3/4, where the small network shares start to
 * apply) from distinct /16s or /32s, one source each (blocks: one decoy touch; holds: two rule matches)
 */
function xdFillToShares(callable $mk, string $fam, bool $holds = false): void
{
    for ($i = 0; $i < XDefend\SharedState::SHARE_FROM; $i++) {
        $ip = $fam === '6' ? sprintf('2a01:%x::1', 0x500 + $i) : '45.' . (100 + $i) . '.1.1';
        foreach ($holds ? [1, 2] : [1] as $_) {
            $mk()->decide(xdReq($holds ? '/?file=../../../../etc/passwd' : '/admin-old', $ip));
        }
    }
}

T::test('shared state (FIX-LIST 22): IPv4 caps never evict: one /16 across /24s, one /24 with 100 touchers (the IPv4 half at 3/4, where the shares apply: XD018 6); the first stays 403, the cap told once', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $share = XDefend\SharedState::WIDE_SHARE;
        $errs = [];
        $mk = xdCapGuard($errs);
        xdFillToShares($mk, '4');
        for ($i = 0; $i <= $share; $i++) { // one more /24 than a network's share, all in one /16
            T::eq(404, $mk()->decide(xdReq('/admin-old', "45.68.$i.1"))['respond']['status'] ?? null, "toucher $i answered 404");
        }
        T::eq(403, $mk()->decide(xdReq('/', '45.68.0.1'))['respond']['status'] ?? null, 'the first /16 toucher stays 403');
        T::eq(null, $mk()->decide(xdReq('/', "45.68.$share.1"))['respond'], 'the one past the share is not carried over');
        T::eq([XDefend\SharedState::CAP], $errs, '/16: cap told once');
        $errs = [];
        $mk = xdCapGuard($errs);
        xdFillToShares($mk, '4');
        for ($i = 1; $i <= 100; $i++) {
            $mk()->decide(xdReq('/admin-old', "45.69.1.$i"));
        }
        T::eq(403, $mk()->decide(xdReq('/', '45.69.1.1'))['respond']['status'] ?? null, 'the first of 100 /24 touchers stays 403');
        T::eq([XDefend\SharedState::CAP], $errs, '/24: cap told once');
        // a lone source in another network still gets a block (the record keeps room)
        $mk()->decide(xdReq('/admin-old', '198.51.100.78'));
        T::eq(403, $mk()->decide(xdReq('/', '198.51.100.78'))['respond']['status'] ?? null, 'a lone source elsewhere is still blocked');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('shared state (FIX-LIST 22): holds never evict: RECORD_CAP + 1 held sources in one /16; the first stays 429', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]]);
        $n = XDefend\SharedState::RECORD_CAP + 1;
        for ($i = 0; $i < $n; $i++) {
            $ip = '45.70.' . intdiv($i, 4) . '.' . ($i % 4 + 1);
            for ($m = 0; $m < 2; $m++) {
                $mk()->decide(xdReq('/?file=../../../../etc/passwd', $ip));
            }
        }
        T::eq(429, $mk()->decide(xdReq('/', '45.70.0.1'))['respond']['status'] ?? null, 'the first held source stays 429');
        T::eq([XDefend\SharedState::CAP], $errs, 'hold cap told once');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('shared state (FIX-LIST 22): IPv6 caps never evict or escalate: share + 1 /48s in one /32 (the IPv6 half at 3/4, where the shares apply: XD018 6); the first stays 403; another /56 in a flooded /48 is not blocked', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $share = XDefend\SharedState::WIDE_SHARE;
        $errs = [];
        $mk = xdCapGuard($errs);
        xdFillToShares($mk, '6');
        for ($i = 0; $i <= $share; $i++) {
            $mk()->decide(xdReq('/admin-old', sprintf('2a01:4f9:%x::1', $i)));
        }
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4f9:0::1'))['respond']['status'] ?? null, 'the first /48 toucher stays 403');
        T::eq(null, $mk()->decide(xdReq('/', sprintf('2a01:4f9:%x::1', $share)))['respond'], 'the one past the /32 share is not carried over');
        T::eq([XDefend\SharedState::CAP], $errs, '/32: cap told once');
        $errs = [];
        $mk = xdCapGuard($errs);
        xdFillToShares($mk, '6');
        for ($i = 0; $i <= XDefend\SharedState::NET_SHARE; $i++) { // flood one /48 from /64s in its first /56
            $mk()->decide(xdReq('/admin-old', sprintf('2a01:4fa:1:%x::1', $i)));
        }
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4fa:1:0::1'))['respond']['status'] ?? null, 'the first /64 stays 403');
        T::eq(null, $mk()->decide(xdReq('/', '2a01:4fa:1:100::1'))['respond'], 'another /56 in the flooded /48 is NOT blocked');
        T::eq([XDefend\SharedState::CAP], $errs, '/48: cap told once');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('shared state: a once-only message is told once per 24 h across requests (marker in the store folder), again after 24 h', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $req = xdReq('/', '192.0.2.1', ['x-forwarded-for' => '192.0.2.1']) + ['proxyTrust' => 'catchAll', 'peer' => '198.51.100.95'];
    xdSharedGuard($dir, $errs)->decide($req);
    T::eq([XDefend\XDefend::MSG_CATCH_ALL], $errs, 'told on the first request');
    XDefend\SharedState::resetToldForTests(); // the next FPM request
    xdSharedGuard($dir, $errs)->decide($req);
    T::eq(1, count($errs), 'not told again on the next request');
    $marker = glob($dir . '/*-told-*') ?: [];
    T::eq(1, count($marker), 'one marker');
    T::eq(0600, fileperms($marker[0]) & 0777, 'marker 0600');
    touch($marker[0], time() - 86401);
    XDefend\SharedState::resetToldForTests();
    xdSharedGuard($dir, $errs)->decide($req);
    T::eq(2, count($errs), 'told again after 24 h');
});

T::test('shared state: stale temp files of this namespace are swept under the lock; the default namespace is the app root above vendor/', function (): void {
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.95'));
    $ns = substr(hash('sha256', 'fix'), 0, 24);
    [$old, $new, $other] = ["$dir/xdefend-$ns-tmp-aaaa", "$dir/xdefend-$ns-tmp-bbbb", "$dir/xdefend-0123456789abcdef01234567-tmp-cccc"];
    foreach ([$old, $new, $other] as $f) {
        file_put_contents($f, 'x');
    }
    touch($old, time() - 600);
    touch($other, time() - 600);
    touch($new, time() - 60);
    XDefend\SharedState::$sweepEvery = 1;
    try {
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.95'))['respond']['status'] ?? null, 'a write');
    } finally {
        XDefend\SharedState::$sweepEvery = 64;
    }
    T::ok(!file_exists($old), 'a 10-minute-old temp file of this namespace is swept');
    T::ok(file_exists($new), 'a 1-minute-old one (a write in flight) is kept');
    T::ok(file_exists($other), "another namespace's files are left alone");
    T::eq('/srv/app', XDefend\SharedState::appRoot('/srv/app/vendor/xtarwall/xdefend/src'), 'app root above vendor/');
    T::eq('/srv/app/releases/7', XDefend\SharedState::appRoot('/srv/app/releases/7/vendor/xtarwall/xdefend/src'), 'a release folder is its own root (name a namespace there)');
    T::eq('/home/me/xdefend/php/src', XDefend\SharedState::appRoot('/home/me/xdefend/php/src'), 'no vendor/: the folder itself');
});

T::test('shared state: a refused default folder (another user pre-created it) falls back to a second default, then tells once how to fix it', function (): void {
    XDefend\SharedState::resetToldForTests();
    $base = xdTmpDir();
    mkdir($base, 0700, true);
    [$first, $second] = ["$base/first", "$base/second"];
    mkdir($first, 0700);
    chmod($first, 0777); // refused, like a folder another local user made
    XDefend\SharedState::$defaultDirsForTests = [$first, $second];
    try {
        $errs = [];
        $mk = static function () use ($base, &$errs) {
            return xdSharedGuard($base, $errs, ['sharedState' => true]);
        };
        T::eq(404, $mk()->decide(xdReq('/admin-old', '203.0.113.96'))['respond']['status'] ?? null, 'decoy');
        T::eq(403, $mk()->decide(xdReq('/', '203.0.113.96'))['respond']['status'] ?? null, 'the second default folder carries the block');
        T::eq([], $errs, 'nothing to report');
        T::eq(0700, fileperms($second) & 0777, 'second folder 0700');
        chmod($second, 0777);
        T::eq(404, $mk()->decide(xdReq('/admin-old', '203.0.113.97'))['respond']['status'] ?? null, 'both refused: the decoy still answers');
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.97'))['respond'], 'nothing carried (fail open)');
        T::eq(1, count(array_filter($errs, static fn ($m) => strpos($m, 'XDEFEND_SHARED_STATE_DIR') !== false)), 'told once, naming XDEFEND_SHARED_STATE_DIR');
    } finally {
        XDefend\SharedState::$defaultDirsForTests = null;
        @chmod($first, 0700);
        @chmod($second, 0700);
    }
});

// ---- XD-FIX68B (24 Dec): FIX-LIST items 19-23 ----

T::test('FIX-LIST 20: proxyHops + a shared X-Forwarded-For client, sharedState => false, ONE long-lived guard: no in-memory block either, told once', function (): void {
    XDefend\SharedState::resetToldForTests();
    $errs = [];
    $g = XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => false, 'proxyHops' => 1,
        'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],
        'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
    T::eq(null, $g->sharedState(), 'no store');
    foreach (['162.158.1.1', '10.0.0.9', '100.64.3.3'] as $ip) {
        T::eq(404, $g->decide(xdReq('/admin-old', $ip) + ['ipSource' => 'xff'])['respond']['status'] ?? null, "decoy 404 ($ip)");
        T::eq(null, $g->decide(xdReq('/', $ip) + ['ipSource' => 'xff'])['respond'], "the next visitor on $ip is not blocked in memory");
    }
    T::eq([XDefend\XDefend::MSG_XFF_SHARED], $errs, 'reported once');
    // control: a public client from X-Forwarded-For is still blocked in memory
    $g->decide(xdReq('/admin-old', '198.51.100.40') + ['ipSource' => 'xff']);
    T::eq(403, $g->decide(xdReq('/', '198.51.100.40') + ['ipSource' => 'xff'])['respond']['status'] ?? null, 'public xff client blocked');
    // ipOf wins: the operator named the client
    $g = XDefend\XDefend::create(['mode' => 'block', 'hints' => false, 'sharedState' => false, 'proxyHops' => 1, 'ipOf' => static fn () => '10.0.0.9',
        'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]]]);
    $g->decide(xdReq('/admin-old', '10.0.0.9') + ['ipSource' => 'ipOf']);
    T::eq(403, $g->decide(xdReq('/', '10.0.0.9') + ['ipSource' => 'ipOf'])['respond']['status'] ?? null, 'ipOf: blocked');
});

T::test('FIX-LIST 23: a busy record: a decoy block waits ~25 ms (bounded) before "store busy", a rule match keeps the ~1 ms budget', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $ip = '203.0.113.93';
    xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip)); // warm: key, folder, rules
    $lock = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-' . xdRecord($dir, 'fix', $ip) . '.lock';
    $old = umask(0077);
    $h = fopen($lock, 'c+');
    umask($old);
    T::ok(flock($h, LOCK_EX), 'the test holds the record lock');
    $median = static function (array $xs): float {
        sort($xs);
        return $xs[intdiv(count($xs), 2)];
    };
    try {
        $match = [];
        $decoy = [];
        for ($i = 0; $i < 5; $i++) {
            $g = xdSharedGuard($dir, $errs);
            $t0 = hrtime(true);
            T::eq(403, $g->decide(xdReq('/?file=../../../../etc/passwd', $ip))['respond']['status'] ?? null, "match $i answered");
            $match[] = (hrtime(true) - $t0) / 1e6;
            $g = xdSharedGuard($dir, $errs);
            $t0 = hrtime(true);
            T::eq(404, $g->decide(xdReq('/admin-old', $ip))['respond']['status'] ?? null, "decoy $i answered");
            $decoy[] = (hrtime(true) - $t0) / 1e6;
        }
        T::ok($median($decoy) >= 20.0, sprintf('a decoy block waits for the lock (median %.2f ms)', $median($decoy)));
        T::ok(max($decoy) < 50.0, sprintf('and the wait is bounded (max %.2f ms)', max($decoy)));
        T::ok($median($match) < 5.0, sprintf('a rule match keeps the ~1 ms budget (median %.2f ms)', $median($match)));
        T::eq(1, count(array_keys($errs, XDefend\SharedState::BUSY, true)), 'busy told once');
    } finally {
        flock($h, LOCK_UN);
        fclose($h);
    }
    // nothing was written while busy; once the record is free the decoy block lands
    T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond'], 'nothing written while busy');
    xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', $ip));
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, 'a free record carries the block');
});

// ---- XD-FIX68C (24 Dec): FIX-LIST items 24-25 + a decoy refused at a cap writes nothing ----

T::test('a decoy block refused at a cap takes no lock and rewrites nothing (CAP told, never BUSY; the record file is the same inode)', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    XDefend\SharedState::resetToldForTests();
    try {
        $dir = xdTmpDir();
        $errs = [];
        $t = 1.0e12;
        $clock = static function () use (&$t): float {
            return $t += 1;
        };
        $share = XDefend\SharedState::NET_SHARE;
        xdFillToShares(static function () use ($dir, &$errs, $clock) { // the IPv4 half at 3/4: the shares apply (XD018 6)
            return xdSharedGuard($dir, $errs, ['now' => $clock]);
        }, '4');
        for ($i = 1; $i <= $share; $i++) { // one /24 at its share of blocks
            xdSharedGuard($dir, $errs, ['now' => $clock])->decide(xdReq('/admin-old', "45.73.1.$i"));
        }
        T::eq([], $errs, 'the share filled with nothing to report');
        $rec = (glob($dir . '/*-r-00.json') ?: [''])[0];
        clearstatcache();
        [$ino, $sum] = [fileinode($rec), sha1_file($rec)];
        T::eq(404, xdSharedGuard($dir, $errs, ['now' => $clock])->decide(xdReq('/admin-old', '45.73.1.200'))['respond']['status'] ?? null, 'a refused decoy is still answered');
        clearstatcache();
        T::eq($ino, fileinode($rec), 'the record was not rewritten (same inode)');
        T::eq([XDefend\SharedState::CAP], $errs, 'CAP told once');
        // with the record lock held by someone else, the refused decoy does not wait for it
        $lock = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-r-00.lock';
        $old = umask(0077);
        $h = fopen($lock, 'c+');
        umask($old);
        T::ok(flock($h, LOCK_EX), 'the test holds the record lock');
        try {
            $t0 = hrtime(true);
            T::eq(404, xdSharedGuard($dir, $errs, ['now' => $clock])->decide(xdReq('/admin-old', '45.73.1.201'))['respond']['status'] ?? null, 'answered');
            $ms = (hrtime(true) - $t0) / 1e6;
            T::ok($ms < 15.0, sprintf('no ~25 ms lock wait for a refused decoy (%.2f ms)', $ms));
            T::eq(0, count(array_keys($errs, XDefend\SharedState::BUSY, true)), 'never BUSY: the lock was not even tried');
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
        clearstatcache();
        T::eq($sum, sha1_file($rec), 'the record is byte for byte the same');
        T::eq(403, xdSharedGuard($dir, $errs, ['now' => $clock])->decide(xdReq('/', '45.73.1.1'))['respond']['status'] ?? null, 'the first block stays');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('FIX-LIST 24: a full repeat-match table evicts from the most crowded network; a lone source is always counted (and held); a full network evicts its own oldest', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $rl = ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]];
        $hit = '/?file=../../../../etc/passwd';
        $share = XDefend\SharedState::WIDE_SHARE;
        $errs = [];
        $mk = xdCapGuard($errs, $rl);
        for ($n = 0; $n < intdiv(XDefend\SharedState::FAMILY_CAP, $share); $n++) { // 8 /16s at their share, one per /24: the IPv4 half is full
            for ($i = 0; $i < $share; $i++) {
                $mk()->decide(xdReq($hit, '45.' . (71 + $n) . ".$i.1"));
            }
        }
        $mk()->decide(xdReq($hit, '198.51.100.9'));
        $mk()->decide(xdReq($hit, '198.51.100.9'));
        T::eq(429, $mk()->decide(xdReq('/', '198.51.100.9'))['respond']['status'] ?? null, 'a lone source in a full table is counted and held');
        T::eq([], $errs, 'counts never report a cap');
        $errs = [];
        $mk = xdCapGuard($errs, $rl);
        for ($i = 0; $i < $share; $i++) {
            $mk()->decide(xdReq($hit, "45.71.$i.1"));
            if ($i < $share - 1) {
                $mk()->decide(xdReq($hit, "45.72.$i.1"));
            }
        }
        $mk()->decide(xdReq($hit, "45.71.$share.1")); // its /16 is at its share: its own oldest window goes
        $mk()->decide(xdReq($hit, '45.72.0.1'));
        T::eq(429, $mk()->decide(xdReq('/', '45.72.0.1'))['respond']['status'] ?? null, "the other network's window was kept (second match = hold)");
        $mk()->decide(xdReq($hit, '45.71.0.1'));
        T::eq(null, $mk()->decide(xdReq('/', '45.71.0.1'))['respond'], "the full network's oldest window was the one dropped (counting again from 1)");
        $mk()->decide(xdReq($hit, "45.71.$share.1"));
        T::eq(429, $mk()->decide(xdReq('/', "45.71.$share.1"))['respond']['status'] ?? null, 'the newcomer was counted');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('FIX-LIST 27: no shared overflow bucket: a hold refused at a cap keeps that source\'s own window, so only THAT source gets 429 (across requests, until its window decays); a full hold table never limits an unrelated clean source; an old record with an \'o\' field still reads', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $rl = ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]];
        $hit = '/?file=../../../../etc/passwd';
        $share = XDefend\SharedState::WIDE_SHARE;
        $twice = static function (callable $mk, string $ip) use ($hit): void {
            $mk()->decide(xdReq($hit, $ip));
            $mk()->decide(xdReq($hit, $ip));
        };
        // (a) one /16 at its share of holds (item 22; the IPv4 hold half at 3/4, where the shares apply: XD018 6): the
        // refused sources keep their own windows and only they get 429
        $errs = [];
        $mk = xdCapGuard($errs, $rl);
        xdFillToShares($mk, '4', true);
        for ($i = 0; $i < $share; $i++) {
            $twice($mk, "45.74.$i.1");
        }
        foreach (['45.74.200.1', '45.74.201.1', '45.74.203.1'] as $ip) {
            $twice($mk, $ip);
        }
        T::eq([XDefend\SharedState::CAP], $errs, '(a) hold cap told once');
        T::eq(null, $mk()->decide(xdReq('/', '45.74.202.1'))['respond'], '(a) a clean source in the /16 at its share passes');
        T::eq(429, $mk()->decide(xdReq('/', '45.74.200.1'))['respond']['status'] ?? null, '(a) a refused source is limited by its own window (no hold carried over)');
        T::eq(429, $mk()->decide(xdReq('/', '45.74.0.1'))['respond']['status'] ?? null, '(a) the first hold stays');
        // (b) the record's IPv4 hold half full (8 /16s at their share)
        XDefend\SharedState::resetToldForTests();
        $errs = [];
        $dir = xdTmpDir();
        $t = 1.0e12;
        $clock = static function () use (&$t): float {
            return $t += 1;
        };
        $mk = static function () use ($dir, &$errs, $clock, $rl) {
            return xdSharedGuard($dir, $errs, $rl + ['now' => $clock]);
        };
        for ($n = 0; $n < intdiv(XDefend\SharedState::FAMILY_CAP, $share); $n++) {
            for ($i = 0; $i < $share; $i++) {
                $twice($mk, '45.' . (74 + $n) . ".$i.1");
            }
        }
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.49'))['respond'], '(b) full hold table: a new clean source passes');
        // three refused sources in three /24s: a /24 keeps NET_SHARE repeat-match windows per record (a third would drop the first's)
        $twice($mk, '198.51.101.11');
        $twice($mk, '198.51.102.12');
        $twice($mk, '198.51.103.13');
        T::eq([XDefend\SharedState::CAP], $errs, '(b) hold cap told once');
        $r = $mk()->decide(xdReq('/', '198.51.101.11'))['respond'];
        T::eq(429, $r['status'] ?? null, '(b) a refused source is limited by its own window on its next request');
        $after = (int) (array_values($r['headers'] ?? [])[0] ?? 0);
        T::ok($after >= 59 && $after <= 61, "(b) Retry-After is when its own window drops below the threshold (~60 s, got $after)");
        T::eq(429, $mk()->decide(xdReq('/', '198.51.102.12'))['respond']['status'] ?? null, '(b) so is the other refused source');
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.50'))['respond'], '(b) an unrelated clean source in the full table passes (no shared bucket)');
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.49'))['respond'], '(b) and so does the earlier clean source, again');
        T::eq(429, $mk()->decide(xdReq('/', '45.74.0.1'))['respond']['status'] ?? null, '(b) the first hold stays');
        // its own window decays: two windows later (120 s) the refused source passes again; the 600 s holds stay
        $t += 120001;
        T::eq(null, $mk()->decide(xdReq('/', '198.51.101.11'))['respond'], '(b) the refused source passes once its own window has decayed');
        T::eq(429, $mk()->decide(xdReq('/', '45.74.0.1'))['respond']['status'] ?? null, '(b) the first hold still stays');
        // (c) an old record carrying the removed bucket ('o', here spent) still reads; the field is ignored and dropped
        $st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => 'fix']);
        $now = $t;
        $st->update('00', static function (?array $cur) use ($now): array {
            $cur = $cur ?? [];
            $cur['o'] = [0.0, $now];
            return $cur;
        });
        T::ok(isset($st->read('00')['o']), "(c) the old 'o' field is in the record");
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.51'))['respond'], "(c) a spent old bucket limits no clean source");
        T::eq(429, $mk()->decide(xdReq('/', '45.74.0.1'))['respond']['status'] ?? null, '(c) the record still reads: the first hold stays');
        $mk()->decide(xdReq($hit, '203.0.113.52')); // one match: a write
        T::eq(false, isset($st->read('00')['o']), "(c) the next write drops the 'o' field");
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

// ---- XD-FIX68E (24 Dec): XD-REVIEW2 findings 1 and 3 ----

T::test('XD-REVIEW2 1: each record is split by address family: two /48s in two /32s flood decoys into EVERY record (no forced record); a fresh IPv4 toucher and a fresh toucher in a third /32 are still 403 on their next request', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $t = 1.0e12;
    $clock = static function () use (&$t): float {
        return $t += 0.001; // ~16k decides stay far inside the 600 s block
    };
    $mk = static function () use ($dir, &$errs, $clock) {
        return xdSharedGuard($dir, $errs, ['now' => $clock]);
    };
    $mk()->decide(xdReq('/', '198.51.100.1')); // makes the store and its key
    $st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => 'fix']);
    // pick, per record, 32 /64s of each flooding /48: under the old shares (half a record per network) that fills
    // every record; now the first /48's /32 takes its WIDE_SHARE plus the half's whole WIDE_EXCESS (XD018 12: below 3/4
    // that is a network's ceiling), the second /32 then only its WIDE_SHARE, and the rest of the IPv6 half stays free
    $per = [];
    foreach (['2001:470:abcd', '2a0e:b107:1234'] as $j => $p48) {
        for ($i = 0, $left = XDefend\SharedState::RECORDS; $left > 0 && $i < 200000; $i++) {
            $ip = sprintf('%s:%x::1', $p48, $i);
            $rid = $st->recordOf($st->hashKey(XDefend\XDefend::sourceKeys($ip)[0]));
            if (count($per[$rid][$j] ?? []) < 32) {
                $per[$rid][$j][] = $ip;
                $left -= count($per[$rid][$j]) === 32 ? 1 : 0;
            }
        }
    }
    T::eq(XDefend\SharedState::RECORDS, count($per), 'the flood reaches every record');
    $g = $mk();
    $first = null;
    foreach ($per as $rid => $byNet) {
        foreach ($byNet as $ips) {
            foreach ($ips as $ip) {
                $first = $first ?? $ip;
                $g->decide(xdReq('/admin-old', $ip));
            }
        }
    }
    $full = 0;
    foreach (glob($dir . '/*-r-*.json') ?: [] as $f) {
        $b = json_decode((string) file_get_contents($f), true)['b'] ?? [];
        $v6 = count(array_filter($b, static fn ($e) => strncmp((string) ($e[2] ?? ''), '6.', 2) === 0));
        $two = 2 * XDefend\SharedState::WIDE_SHARE + XDefend\SharedState::WIDE_EXCESS;
        T::ok($v6 <= $two, "record $f: the two /32s hold at most two wide shares plus the excess allowance ($v6)");
        T::ok($v6 < XDefend\SharedState::FAMILY_CAP, "record $f: the IPv6 half keeps free slots ($v6)");
        $full += $v6 === $two ? 1 : 0;
    }
    T::eq(XDefend\SharedState::RECORDS, $full, 'the flood reached two wide shares plus the excess allowance in every record');
    T::eq(403, $mk()->decide(xdReq('/', $first))['respond']['status'] ?? null, 'the first flooding /64 stays blocked (nothing expired)');
    // 40 fresh IPv4 touchers (one /24) and 40 in a third /32 (one /48 each), each in its own record, so their own
    // network shares (2 per /24, 4 per /32 in a record) never decide the outcome: only the flood could
    $fresh = static function (callable $ipOf) use ($st): array {
        $out = [];
        for ($i = 1; count($out) < 40 && $i < 5000; $i++) {
            $ip = $ipOf($i);
            $out[$st->recordOf($st->hashKey(XDefend\XDefend::sourceKeys($ip)[0]))] ??= $ip;
        }
        return array_values($out);
    };
    $v4 = 0;
    $v6 = 0;
    $as = $fresh(static fn (int $i): string => '203.0.113.' . ($i % 254 + 1));
    $bs = $fresh(static fn (int $i): string => sprintf('2a02:6b8:%x::1', $i));
    T::eq(80, count($as) + count($bs), '40 + 40 fresh touchers in distinct records');
    foreach ($as as $j => $a) {
        T::eq(404, $mk()->decide(xdReq('/admin-old', $a))['respond']['status'] ?? null, "IPv4 toucher $a answered 404");
        $v4 += ($mk()->decide(xdReq('/', $a))['respond']['status'] ?? null) === 403 ? 1 : 0;
        $b = $bs[$j];
        $mk()->decide(xdReq('/admin-old', $b));
        $v6 += ($mk()->decide(xdReq('/', $b))['respond']['status'] ?? null) === 403 ? 1 : 0;
    }
    T::eq(40, $v4, 'every fresh IPv4 decoy toucher is 403 on its next request');
    T::eq(40, $v6, 'every fresh decoy toucher in a third /32 is 403 on its next request');
    T::eq([XDefend\SharedState::CAP], $errs, 'only the cap is told (once), never BUSY');
});

T::test('XD-REVIEW2 3: an X-Forwarded-For entry with a port ("1.2.3.4:56789", "[2001:db8::1]:443") is read as its address; a bare IPv6 address is never cut', function (): void {
    $errs = [];
    $dir = xdTmpDir();
    $g = xdSharedGuard($dir, $errs, ['proxyHops' => 1]);
    T::eq('1.2.3.4', $g->ipFromXff('1.2.3.4:56789'), 'IPv4:port');
    T::eq('1.2.3.4', $g->ipFromXff('9.9.9.9, 1.2.3.4:56789'), 'IPv4:port, rightmost');
    T::eq('2001:db8::1', $g->ipFromXff('[2001:db8::1]:443'), '[IPv6]:port');
    T::eq('2001:db8::1', $g->ipFromXff('[2001:db8::1]'), '[IPv6]');
    T::eq('2001:db8::8080', $g->ipFromXff('2001:db8::8080'), 'a bare IPv6 address keeps its last group');
    T::eq('::ffff:1.2.3.4', $g->ipFromXff('::ffff:1.2.3.4'), 'a mapped address is unchanged');
    T::eq(null, XDefend\XDefend::sourceKeys((string) $g->ipFromXff('1.2.3.4:999999')), 'a port over 5 digits is not stripped (no address)');
    T::eq(null, $g->ipFromXff('[2001:db8::1]x'), 'junk after the brackets is not an address');
    $ip = $g->ipFrom('10.0.0.5', '198.51.100.40:111');
    T::eq(404, $g->decide(xdReq('/admin-old', $ip) + ['ipSource' => 'xff'])['respond']['status'] ?? null, 'decoy via IPv4:port');
    $g2 = xdSharedGuard($dir, $errs, ['proxyHops' => 1]);
    $ip2 = $g2->ipFrom('10.0.0.5', '198.51.100.40:222');
    T::eq(403, $g2->decide(xdReq('/', $ip2) + ['ipSource' => 'xff'])['respond']['status'] ?? null, 'the next request from another port is blocked');
    T::eq([], $errs, 'nothing to report (not taken for a shared address)');
});

// ---- XD018 (24 Dec): XDefend 0.1.8 PHP items 1, 6 and 9 ----

T::test('XD018 1: both temp default folders refused (one open to others, as if another user made it; one a symlink): the third default, this user\'s ~/.cache/xdefend, carries the block', function (): void {
    XDefend\SharedState::resetToldForTests();
    $base = xdTmpDir();
    mkdir("$base/tmp", 0700, true);
    mkdir("$base/home", 0700, true);
    $dirs = XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", "$base/home");
    T::eq(3, count($dirs), 'three default folders');
    T::eq("$base/home/.cache/xdefend", $dirs[2], 'the third is ~/.cache/xdefend');
    T::eq(2, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", null)), 'no home folder: the two temp folders only');
    T::eq(2, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", '')), 'an empty home: the two temp folders only');
    // REVIEW-XD-PR72 LOW: a home that is, holds or sits under the document root is refused (its store and HMAC key
    // could be served); the defaults then end in NO_FOLDER as on 0.1.7
    mkdir("$base/home/public_html", 0700);
    foreach (["$base/home" => 'is', "$base/home/" => 'is (trailing /)', "$base/home/public_html" => 'holds', $base => 'sits under'] as $docRoot => $how) {
        T::eq(2, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", "$base/home", $docRoot)), "a home that $how the document root: refused");
    }
    T::eq(3, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", "$base/home", "$base/tmp")), 'an unrelated document root: kept');
    T::eq(3, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", "$base/home", "$base/homework")), 'a sibling sharing a name prefix: kept');
    T::eq(3, count(XDefend\SharedState::defaultDirsFor('/srv/app', "$base/tmp", "$base/home", '')), 'no document root known: kept');
    $h = XDefend\SharedState::homeDir();
    if ($h !== null) { // the late default reads $_SERVER['DOCUMENT_ROOT']
        $m = new \ReflectionMethod(XDefend\SharedState::class, 'defaultDirs'); // PHP >= 8.1: no setAccessible needed
        $old = $_SERVER['DOCUMENT_ROOT'] ?? null;
        $_SERVER['DOCUMENT_ROOT'] = $h;
        try {
            T::eq(null, $m->invoke(null, '/srv/app')[2](), 'the home default is refused when DOCUMENT_ROOT is the home');
        } finally {
            if ($old === null) {
                unset($_SERVER['DOCUMENT_ROOT']);
            } else {
                $_SERVER['DOCUMENT_ROOT'] = $old;
            }
        }
    }
    $want = function_exists('posix_getpwuid') && function_exists('posix_geteuid')
        ? ((posix_getpwuid(posix_geteuid()) ?: [])['dir'] ?? null) : (getenv('HOME') ?: null);
    T::eq($want ?: null, XDefend\SharedState::homeDir(), 'home from posix_getpwuid(), else $HOME');
    mkdir($dirs[0], 0700);
    chmod($dirs[0], 0777); // refused: open to others (a folder another local user made is refused the same way: not ours)
    mkdir("$base/elsewhere", 0700);
    symlink("$base/elsewhere", $dirs[1]); // refused: a symlink
    XDefend\SharedState::$defaultDirsForTests = $dirs;
    try {
        $errs = [];
        $mk = static function () use ($base, &$errs) {
            return xdSharedGuard($base, $errs, ['sharedState' => true]);
        };
        T::eq(404, $mk()->decide(xdReq('/admin-old', '203.0.113.110'))['respond']['status'] ?? null, 'decoy');
        T::eq(403, $mk()->decide(xdReq('/', '203.0.113.110'))['respond']['status'] ?? null, 'the third default folder carries the block');
        T::eq([], $errs, 'nothing to report');
        T::eq(0700, fileperms($dirs[2]) & 0777, 'third folder 0700');
        T::ok(count(glob($dirs[2] . '/xdefend-*') ?: []) > 0, 'the store is in the third folder');
        T::eq([], glob("$base/elsewhere/*") ?: [], 'nothing written through the symlink');
        T::eq([], glob($dirs[0] . '/*') ?: [], 'nothing written in the refused folder');
    } finally {
        XDefend\SharedState::$defaultDirsForTests = null;
        @chmod($dirs[0], 0700);
    }
});

T::test('XD018 6 + 12: one /48 rotating /64s in an otherwise empty record carries its first WIDE_SHARE + WIDE_EXCESS (7) blocks (below 3/4 a network\'s ceiling, never the whole half); the next is not carried, nothing is evicted, a lone network still gets a block; holds likewise', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        T::eq(intdiv(3 * XDefend\SharedState::FAMILY_CAP, 4), XDefend\SharedState::SHARE_FROM, '3/4 of the family half');
        $ceil = XDefend\SharedState::WIDE_SHARE + XDefend\SharedState::WIDE_EXCESS;
        T::eq(7, $ceil, 'a lone network carries 7 (with 8 one /32 at 8 + six at 4 would fill a half of 32 with 7 networks)');
        $errs = [];
        $mk = xdCapGuard($errs);
        for ($i = 0; $i < $ceil; $i++) {
            $ip = sprintf('2a01:4fc:1:%x::1', $i);
            T::eq(404, $mk()->decide(xdReq('/admin-old', $ip))['respond']['status'] ?? null, "rotating /64 $i answered 404");
            T::eq(403, $mk()->decide(xdReq('/', $ip))['respond']['status'] ?? null, "rotating /64 $i blocked on its next request");
        }
        T::eq([], $errs, 'up to the ceiling nothing is capped');
        $mk()->decide(xdReq('/admin-old', sprintf('2a01:4fc:1:%x::1', $ceil)));
        T::eq(null, $mk()->decide(xdReq('/', sprintf('2a01:4fc:1:%x::1', $ceil)))['respond'], 'past its ceiling the /48 carries no NEW block');
        T::eq([XDefend\SharedState::CAP], $errs, 'the cap told once');
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4fc:1:0::1'))['respond']['status'] ?? null, 'the first /64 stays blocked (nothing evicted)');
        $mk()->decide(xdReq('/admin-old', '2a01:4fd:1::1'));
        T::eq(403, $mk()->decide(xdReq('/', '2a01:4fd:1::1'))['respond']['status'] ?? null, 'a lone /48 in another /32 still gets a block');
        $mk()->decide(xdReq('/admin-old', '45.82.1.1'));
        T::eq(403, $mk()->decide(xdReq('/', '45.82.1.1'))['respond']['status'] ?? null, 'IPv4 is untouched by the IPv6 flood');
        // holds: seven sources in one /24 (NET_SHARE 2) in an empty record are all held
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]]);
        for ($i = 1; $i <= $ceil; $i++) {
            $mk()->decide(xdReq('/?file=../../../../etc/passwd', "45.83.1.$i"));
            $mk()->decide(xdReq('/?file=../../../../etc/passwd', "45.83.1.$i"));
            T::eq(429, $mk()->decide(xdReq('/', "45.83.1.$i"))['respond']['status'] ?? null, "/24 source $i held across requests");
        }
        T::eq([], $errs, 'holds up to the ceiling: nothing capped');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

/**
 * XD018 12: a greedy flood of one family's half of the forced record: network after network, each takes blocks (or
 * holds) from fresh sources until one is refused; stops when a fresh network's first source is refused (the half is
 * full). Returns [networks that carried at least one, entries carried].
 */
function xdGreedyFill(string $fam, bool $holds): array
{
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    $t = 1.0e12;
    $clock = static function () use (&$t): float {
        return $t += 1;
    };
    $extra = ['now' => $clock] + ($holds ? ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]] : []);
    // entries of this family stored in the forced record (a refused hold still answers 429 from its own window, so the
    // record, not the answer, says whether it was carried)
    $stored = static function () use ($dir, $fam, $holds): int {
        $n = 0;
        foreach (glob($dir . '/*-r-*.json') ?: [] as $f) {
            foreach (json_decode((string) file_get_contents($f), true)[$holds ? 'h' : 'b'] ?? [] as $e) {
                $n += strncmp((string) ($e[2] ?? ''), "$fam.", 2) === 0 ? 1 : 0;
            }
        }
        return $n;
    };
    $nets = 0;
    $total = 0;
    for ($n = 0; $n < 40; $n++) {
        $got = 0;
        for ($i = 0; $i < 40; $i++) { // a fresh /48 or /24 for every source, so only the wide network's ceiling binds
            $ip = $fam === '6' ? sprintf('2a01:%x:%x::1', 0x600 + $n, $i) : '46.' . (100 + $n) . ".$i.1";
            $before = $stored();
            foreach ($holds ? [1, 2] : [1] as $_) {
                xdSharedGuard($dir, $errs, $extra)->decide(xdReq($holds ? '/?file=../../../../etc/passwd' : '/admin-old', $ip));
            }
            if ($stored() !== $before + 1) {
                break;
            }
            $got++;
        }
        if ($got === 0) {
            break;
        }
        $nets++;
        $total += $got;
    }
    return [$nets, $total];
}

T::test('XD018 12: a greedy flood needs >= 8 distinct /32s (IPv6) or /16s (IPv4) to fill a family half of blocks (the XD-REVIEW2 1 bar), and of holds', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        foreach (['6' => '/32s', '4' => '/16s'] as $fam => $what) {
            [$nets, $total] = xdGreedyFill((string) $fam, false);
            T::eq(XDefend\SharedState::FAMILY_CAP, $total, "IPv$fam: the greedy flood filled the half");
            T::ok($nets >= 8, "IPv$fam: filling the half took $nets $what (>= 8)");
        }
        [$nets, $total] = xdGreedyFill('4', true);
        T::eq(XDefend\SharedState::FAMILY_CAP, $total, 'holds: the greedy flood filled the IPv4 half');
        T::ok($nets >= 8, "holds: filling the half took $nets /16s (>= 8)");
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD018 9 + 0.1.9 item 18: prepend.php env XDEFEND_DECOYS="/admin-old,/wp-login.php" turns on decoy routes (exact paths); a bad entry is skipped on its own and named in the message', function (): void {
    $env = static fn (array $m): callable => static fn (string $k): ?string => $m[$k] ?? null;
    T::eq(['routes' => [['path' => '/admin-old', 'decoyId' => 'env:/admin-old'], ['path' => '/wp-login.php', 'decoyId' => 'env:/wp-login.php']]],
        XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => ' /admin-old , /wp-login.php,,/admin-old ']), $msg), 'trimmed, blanks and repeats dropped');
    T::eq(null, $msg, 'all good: no message');
    T::eq(null, XDefend\Globals::decoysFromEnv($env([]), $msg), 'unset: no decoys');
    T::eq(null, $msg, 'unset: no message');
    T::eq(null, XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => ' , ']), $msg), 'only blanks: no decoys');
    T::eq(null, $msg, 'only blanks: no message');
    // a bad entry alone: no decoys, and the message names it
    foreach (['admin-old', '/', ' / ', "/x\x01", '/a?b=1', '/a#b', '/' . str_repeat('a', 2048)] as $bad) {
        $msg = null;
        T::eq(null, XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => $bad]), $msg), 'refused alone: ' . json_encode($bad));
        T::ok(is_string($msg) && strpos($msg, 'XDEFEND_DECOYS entry 1 skipped') !== false, 'names the variable and entry: ' . json_encode($msg));
        T::ok(strpos((string) $msg, 'decoy routes are OFF') !== false, 'none left: says the decoy routes are off');
        T::ok(strpos((string) $msg, "\x01") === false && strpos((string) $msg, 'aaaaaaaa') === false, 'never echoes the entry itself');
    }
    // a bad entry among good ones: skipped on its own, the good ones stay on
    foreach (['/ok, / ' => [2], '/ok,/a b' => [2], "/ok,/x\x01,/a?b=1" => [2, 3], '/a#b,/ok' => [1], '/' . str_repeat('a', 2048) . ',/ok' => [1]] as $mixed => $nums) {
        $msg = null;
        T::eq(['routes' => [['path' => '/ok', 'decoyId' => 'env:/ok']]], XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => $mixed]), $msg), 'the good entry stays: ' . json_encode($mixed));
        $want = count($nums) === 1 ? 'XDEFEND_DECOYS entry ' . $nums[0] . ' skipped' : 'XDEFEND_DECOYS entries ' . implode(', ', $nums) . ' skipped';
        T::ok(strpos((string) $msg, $want) !== false, 'names the skipped entries (' . $want . '): ' . json_encode($msg));
        T::ok(strpos((string) $msg, 'the other decoy routes stay on') !== false, 'says the others stay on');
    }
    // many bad entries: the message lists the first 10 numbers, then how many more
    $msg = null;
    XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => '/ok,' . implode(',', array_fill(0, 30, 'bad'))]), $msg);
    T::ok(strpos((string) $msg, 'entries 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 and 20 more skipped') !== false, 'bounded list: ' . json_encode($msg));
    // over 256: the first 256 stay on, the rest skipped, said once
    $msg = null;
    $many = XDefend\Globals::decoysFromEnv($env(['XDEFEND_DECOYS' => implode(',', array_map(static fn ($i) => "/d$i", range(1, 260)))]), $msg);
    T::eq(256, count($many['routes'] ?? []), 'more than 256: the first 256 kept');
    T::eq('/d256', $many['routes'][255]['path'] ?? null, 'in order');
    T::ok(strpos((string) $msg, 'XDEFEND_DECOYS') !== false && strpos((string) $msg, 'at most 256') !== false && strpos((string) $msg, '4 more skipped') !== false, 'too many: named: ' . json_encode($msg));
    putenv('XDEFEND_DECOYS=/admin-old,/wp-login.php');
    try {
        $o = XDefend\Globals::optionsFromEnv();
    } finally {
        putenv('XDEFEND_DECOYS');
    }
    T::eq('/wp-login.php', $o['decoys']['routes'][1]['path'] ?? null, 'optionsFromEnv carries the decoys');
    $dir = xdTmpDir();
    $g = static fn () => XDefend\XDefend::create($o + ['mode' => 'block', 'hints' => false, 'sharedState' => ['dir' => $dir, 'namespace' => 'fix']]);
    T::eq(404, $g()->decide(xdReq('/wp-login.php', '203.0.113.120'))['respond']['status'] ?? null, 'the env decoy route answers 404');
    T::eq(403, $g()->decide(xdReq('/', '203.0.113.120'))['respond']['status'] ?? null, 'and blocks that source on its next request');
    T::eq(null, $g()->decide(xdReq('/', '203.0.113.121'))['respond'], 'another source passes');
    $log = xdTmpDir() . '.log';
    register_shutdown_function(static function () use ($log): void {
        @unlink($log);
    });
    XDefend\SharedState::resetToldForTests();
    putenv('XDEFEND_DECOYS=admin-old');
    putenv('XDEFEND_MODE=block');
    putenv('XDEFEND_SHARED_STATE=off');
    $old = ini_set('error_log', $log);
    try {
        $o = XDefend\Globals::optionsFromEnv();
    } finally {
        ini_set('error_log', (string) $old);
        putenv('XDEFEND_DECOYS');
        putenv('XDEFEND_MODE');
        putenv('XDEFEND_SHARED_STATE');
    }
    T::ok(!isset($o['decoys']), 'the only entry bad: decoys off');
    T::eq('block', $o['mode'] ?? null, 'the rest of the options stay');
    $logged = (string) @file_get_contents($log);
    T::ok(strpos($logged, 'XDEFEND_DECOYS entry 1 skipped') !== false && strpos($logged, 'decoy routes are OFF') !== false, 'logged: ' . $logged);
    XDefend\SharedState::resetToldForTests();
});

T::test('0.1.9 item 18: XDEFEND_DECOYS="/admin-old,/,bad entry" keeps /admin-old on (404 then 403) and logs the two skipped entries once; "/" alone means no decoys and the guard still runs', function (): void {
    $log = xdTmpDir() . '.log';
    register_shutdown_function(static function () use ($log): void {
        @unlink($log);
    });
    $run = static function (array $vars) use ($log): array {
        foreach ($vars as $k => $v) {
            putenv("$k=$v");
        }
        $old = ini_set('error_log', $log);
        try {
            return XDefend\Globals::optionsFromEnv();
        } finally {
            ini_set('error_log', (string) $old);
            foreach ($vars as $k => $v) {
                putenv($k);
            }
        }
    };
    $dir = xdTmpDir();
    XDefend\SharedState::resetToldForTests();
    $vars = ['XDEFEND_DECOYS' => '/admin-old,/,bad entry', 'XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_SHARED_STATE_DIR' => $dir];
    $o = $run($vars);
    $o2 = $run($vars);
    T::eq([['path' => '/admin-old', 'decoyId' => 'env:/admin-old']], $o['decoys']['routes'] ?? null, 'the valid entry stays on');
    T::eq($o, $o2, 'same options on the next request');
    $logged = (string) @file_get_contents($log);
    T::eq(1, substr_count($logged, 'XDEFEND_DECOYS entries 2, 3 skipped'), 'the skipped entries named, once: ' . $logged);
    T::ok(strpos($logged, 'the other decoy routes stay on') !== false, 'and the rest stay on');
    T::ok(strpos($logged, 'bad entry') === false, 'the entry text is not echoed');
    $g = static fn () => XDefend\XDefend::create($o);
    T::eq(404, $g()->decide(xdReq('/admin-old', '203.0.113.140'))['respond']['status'] ?? null, '/admin-old answers 404');
    T::eq(403, $g()->decide(xdReq('/', '203.0.113.140'))['respond']['status'] ?? null, 'that source is 403 on its next request');
    T::eq(null, $g()->decide(xdReq('/', '203.0.113.141'))['respond'], 'the home page is no decoy: another source passes');
    // "/" alone: no decoys, the request guard still runs
    $o = $run(['XDEFEND_DECOYS' => '/', 'XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0', 'XDEFEND_SHARED_STATE_DIR' => $dir]);
    T::ok(!isset($o['decoys']), '"/" alone: no decoys');
    T::eq('block', $o['mode'] ?? null, 'the guard options stay');
    $g = XDefend\XDefend::create($o);
    T::eq(null, $g->decide(xdReq('/', '203.0.113.142'))['respond'], 'the home page passes');
    T::eq(403, $g->decide(xdReq('/?file=../../../../etc/passwd', '203.0.113.143'))['respond']['status'] ?? null, 'the request guard still blocks an attack');
    XDefend\SharedState::resetToldForTests();
});

T::test('0.1.9 item 17: a bad XDEFEND_DECOYS entry (or tripwire setting) is logged once per process and, with the shared store, once per 24 h across requests, never once per request', function (): void {
    $log = xdTmpDir() . '.log';
    register_shutdown_function(static function () use ($log): void {
        @unlink($log);
    });
    $dir = xdTmpDir();
    $run = static function (array $vars) use ($log): array {
        foreach ($vars as $k => $v) {
            putenv("$k=$v");
        }
        $old = ini_set('error_log', $log);
        try {
            return XDefend\Globals::optionsFromEnv();
        } finally {
            ini_set('error_log', (string) $old);
            foreach ($vars as $k => $v) {
                putenv($k);
            }
        }
    };
    $count = static fn (string $needle): int => substr_count((string) @file_get_contents($log), $needle);
    $bad = ['XDEFEND_DECOYS' => 'admin-old', 'XDEFEND_TRIPWIRE_MARKERS' => 'short', 'XDEFEND_SHARED_STATE_DIR' => $dir];
    XDefend\SharedState::resetToldForTests();
    for ($i = 0; $i < 5; $i++) {
        $o = $run($bad);
        T::ok(!isset($o['decoys']) && !isset($o['responseTripwire']), 'each request: decoys and tripwire off');
    }
    T::eq(1, $count('decoy routes are OFF'), 'five requests in one process: the decoy message once');
    T::eq(1, $count('response tripwire is OFF'), 'and the tripwire message once');
    // a new FPM request starts with fresh process state: the marker in the store folder still holds it for 24 h
    XDefend\SharedState::resetToldForTests();
    $run($bad);
    T::eq(1, $count('decoy routes are OFF'), 'a later request (fresh process state, same store): not logged again');
    T::ok(count(glob($dir . '/xdefend-*-told-*') ?: []) >= 2, 'the markers live in the store folder');
    // another bad entry is a different message: told on its own
    $o = $run(['XDEFEND_DECOYS' => '/ok,/a b', 'XDEFEND_SHARED_STATE_DIR' => $dir]);
    $run(['XDEFEND_DECOYS' => '/ok,/a b', 'XDEFEND_SHARED_STATE_DIR' => $dir]);
    T::eq('/ok', $o['decoys']['routes'][0]['path'] ?? null, 'the good entry stays on (0.1.9 item 18)');
    T::eq(1, $count('the other decoy routes stay on'), 'a different bad entry is logged once');
    T::ok($count('XDEFEND_DECOYS entry 2 skipped') === 1, 'naming its entry');
    // no usable store (shared state off): once per process all the same
    XDefend\SharedState::resetToldForTests();
    $run(['XDEFEND_DECOYS' => 'admin-old', 'XDEFEND_SHARED_STATE' => 'off']);
    $run(['XDEFEND_DECOYS' => 'admin-old', 'XDEFEND_SHARED_STATE' => 'off']);
    T::eq(2, $count('XDEFEND_DECOYS entry 1'), 'store off: told again in a fresh process state, then once (fails open, never silent)');
    XDefend\SharedState::resetToldForTests();
});

// ---- XD018C (24 Dec): REVIEW-XD-PR72 HIGH, the reviewer's repro: threshold windows never cost another network's window ----

T::test('REVIEW-XD-PR72 A: 7 attacker /16s (IPv4) or /32s (IPv6) full of threshold windows plus 20 fresh sources never evict a lone victim\'s below-threshold window: its 2nd match still gets 429', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        foreach (['6' => '2001:db9:1::7', '4' => '198.51.100.7'] as $fam => $victim) {
            $errs = [];
            $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]]);
            $ip = static fn (int $n, int $i): string => (int) $fam === 6 ? sprintf('2a01:%x:%x::1', 0x600 + $n, $i) : '46.' . (10 + $n) . ".$i.1";
            for ($n = 0; $n < 7; $n++) {
                for ($i = 0; $i < 10; $i++) {
                    $mk()->decide(xdReq($hit, $ip($n, $i)));
                    $mk()->decide(xdReq($hit, $ip($n, $i)));
                }
            }
            $mk()->decide(xdReq($hit, $victim)); // the victim: 1 match
            for ($i = 0; $i < 20; $i++) {
                $mk()->decide(xdReq($hit, $ip($i % 7, 50 + $i)));
            }
            $mk()->decide(xdReq($hit, $victim)); // its 2nd match
            T::eq(429, $mk()->decide(xdReq('/', (string) $victim))['respond']['status'] ?? null, "IPv$fam: the victim's window was kept and its 2nd match limits it");
            T::eq(null, $mk()->decide(xdReq('/', (int) $fam === 6 ? '2001:db8:77::1' : '203.0.113.140'))['respond'], "IPv$fam: an unrelated clean source passes");
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('REVIEW-XD-PR72 B: the IPv4 hold half full, a lone victim\'s hold is refused and its window gives 429; threshold windows from 8 or 20 attacker /16s plus 20 fresh sources never drop that 429', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        foreach ([8, 20] as $nets) {
            $errs = [];
            $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]]);
            $two = static function (string $ip) use ($mk, $hit): void {
                $mk()->decide(xdReq($hit, $ip));
                $mk()->decide(xdReq($hit, $ip));
            };
            for ($n = 0; $n < 8; $n++) { // the IPv4 hold half full
                for ($i = 0; $i < 4; $i++) {
                    $two('47.' . (10 + $n) . ".$i.1");
                }
            }
            $two('198.51.100.9'); // the victim: hold refused, 429 from its window
            T::eq(429, $mk()->decide(xdReq('/', '198.51.100.9'))['respond']['status'] ?? null, "N=$nets: the victim is limited by its own window");
            for ($r = 0; $r < 3; $r++) {
                for ($n = 0; $n < $nets; $n++) {
                    for ($i = 0; $i < 8; $i++) {
                        $two('46.' . (10 + $n) . '.' . (20 * $r + $i) . '.1');
                    }
                }
            }
            for ($i = 0; $i < 20; $i++) {
                $mk()->decide(xdReq($hit, '46.' . (10 + $i % $nets) . '.' . (100 + $i) . '.1'));
            }
            T::eq(429, $mk()->decide(xdReq('/', '198.51.100.9'))['respond']['status'] ?? null, "N=$nets: the victim's 429 is kept");
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

// ---- XD019C (25 Dec): 0.1.9 items 13 + 15, the reviewer's crowdedness-first design note ----

/** repeat-match windows of family $fam ('4' / '6') stored in the forced record under $dir */
function xdFamWindows(string $dir, string $fam): int
{
    $n = 0;
    foreach (glob($dir . '/*-r-*.json') ?: [] as $f) {
        foreach (json_decode((string) file_get_contents($f), true)['c'] ?? [] as $e) {
            $n += strncmp((string) ($e[3][1] ?? ''), $fam . '.', 2) === 0 ? 1 : 0;
        }
    }
    return $n;
}

T::test('XD019 15: a window at the threshold whose hold was refused is never dropped by a count flood in its own /24 or its own /16 while that network has a below-threshold window; it keeps its 429 (the /24 + /16 parts of the old XD018 6 test)', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]]);
        $share = XDefend\SharedState::WIDE_SHARE;
        for ($n = 0; $n < intdiv(XDefend\SharedState::FAMILY_CAP, $share); $n++) { // the IPv4 hold half full
            for ($i = 0; $i < $share; $i++) {
                $mk()->decide(xdReq($hit, '45.' . (90 + $n) . ".$i.1"));
                $mk()->decide(xdReq($hit, '45.' . (90 + $n) . ".$i.1"));
            }
        }
        $r = '198.51.104.7';
        $mk()->decide(xdReq($hit, $r));
        $mk()->decide(xdReq($hit, $r));
        T::eq([XDefend\SharedState::CAP], $errs, 'its hold was refused at the cap');
        T::eq(429, $mk()->decide(xdReq('/', $r))['respond']['status'] ?? null, 'limited by its own window');
        for ($i = 10; $i < 250; $i++) { // one match each: its /24 at its share over and over
            $mk()->decide(xdReq($hit, "198.51.104.$i"));
        }
        T::eq(429, $mk()->decide(xdReq('/', $r))['respond']['status'] ?? null, 'still limited after a /24 count flood');
        for ($i = 105; $i < 250; $i++) { // its /16 at its share over and over
            $mk()->decide(xdReq($hit, "198.51.$i.1"));
        }
        T::eq(429, $mk()->decide(xdReq('/', $r))['respond']['status'] ?? null, 'still limited after a /16 count flood');
        // the same in IPv6: its /48 (share 2) and its /32 (share 4)
        // never 2001:db8::/32 here: sharedAddress() calls the documentation prefix shared on every PHP since 0.1.9 item 20
        // (before, only PHP 8.1/8.2 did, which skipped the victim on CI php (8.2): XD019D)
        $v = '2001:db9:4:1::7';
        T::ok(!XDefend\XDefend::sharedAddress($v) && !XDefend\XDefend::sharedAddress('2001:db9:4:100::1')
            && !XDefend\XDefend::sharedAddress('2001:db9:100::1'), 'IPv6: the victim and its flood are public peers on this PHP');
        for ($n = 0; $n < intdiv(XDefend\SharedState::FAMILY_CAP, $share); $n++) { // the IPv6 hold half full
            for ($i = 0; $i < $share; $i++) {
                $mk()->decide(xdReq($hit, sprintf('2a02:%x:%x::1', 0x100 + $n, $i)));
                $mk()->decide(xdReq($hit, sprintf('2a02:%x:%x::1', 0x100 + $n, $i)));
            }
        }
        $mk()->decide(xdReq($hit, $v));
        $mk()->decide(xdReq($hit, $v));
        T::eq(429, $mk()->decide(xdReq('/', $v))['respond']['status'] ?? null, 'IPv6: limited by its own window');
        for ($i = 0; $i < 120; $i++) { // its /48: other /64s
            $mk()->decide(xdReq($hit, sprintf('2001:db9:4:%x::1', 0x100 + $i)));
        }
        T::eq(429, $mk()->decide(xdReq('/', $v))['respond']['status'] ?? null, 'IPv6: still limited after a /48 count flood');
        for ($i = 0; $i < 120; $i++) { // its /32: other /48s
            $mk()->decide(xdReq($hit, sprintf('2001:db9:%x::1', 0x100 + $i)));
        }
        T::eq(429, $mk()->decide(xdReq('/', $v))['respond']['status'] ?? null, 'IPv6: still limited after a /32 count flood');
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.140'))['respond'], 'an unrelated clean source passes');
        T::eq(429, $mk()->decide(xdReq('/', '45.90.0.1'))['respond']['status'] ?? null, 'the first hold stays');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD019 15: a network at its share churns its OWN oldest below-threshold window first, then its threshold window closest to expiry; never past its share', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]], $dir);
        for ($n = 0; $n < 8; $n++) { // the IPv4 hold half full
            for ($i = 0; $i < 4; $i++) {
                $mk()->decide(xdReq($hit, '47.' . (10 + $n) . ".$i.1"));
                $mk()->decide(xdReq($hit, '47.' . (10 + $n) . ".$i.1"));
            }
        }
        $mk()->decide(xdReq($hit, '45.120.0.1'));
        $mk()->decide(xdReq($hit, '45.120.0.1')); // threshold (hold refused)
        $mk()->decide(xdReq($hit, '45.120.0.2')); // below the threshold
        $mk()->decide(xdReq($hit, '45.120.0.3')); // the /24 at its share (2): 0.2 goes, 0.1 stays
        T::eq(429, $mk()->decide(xdReq('/', '45.120.0.1'))['respond']['status'] ?? null, 'the threshold window stays while a below-threshold one can go');
        $mk()->decide(xdReq($hit, '45.120.0.2')); // counted afresh: 1, below the threshold (0.3 went)
        T::eq(null, $mk()->decide(xdReq('/', '45.120.0.2'))['respond'], 'the dropped below-threshold source starts again from 0');
        $mk()->decide(xdReq($hit, '45.120.0.4'));
        $mk()->decide(xdReq($hit, '45.120.0.4')); // 0.2 (below) goes; 0.4 reaches the threshold
        $mk()->decide(xdReq($hit, '45.120.0.5')); // share all threshold: the one closest to expiry (0.1) goes
        T::eq(429, $mk()->decide(xdReq('/', '45.120.0.4'))['respond']['status'] ?? null, 'the later threshold window stays');
        T::eq(null, $mk()->decide(xdReq('/', '45.120.0.1'))['respond'], 'the threshold window closest to expiry went for its own network\'s source');
        T::eq(XDefend\SharedState::NET_SHARE + 0, 2, 'NET_SHARE is 2 (the counts above assume it)');
        T::ok(xdFamWindows($dir, '4') <= XDefend\SharedState::FAMILY_CAP, 'the IPv4 windows stay within the half');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD019 13: while one /24 floods (its holds refused) and a family half is full of threshold windows, a new source in a third network is counted and reaches 429; the half never grows past FAMILY_CAP', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]], $dir);
        $two = static function (string $ip) use ($mk, $hit): void {
            $mk()->decide(xdReq($hit, $ip));
            $mk()->decide(xdReq($hit, $ip));
        };
        for ($n = 0; $n < 8; $n++) { // the IPv4 hold half full
            for ($i = 0; $i < 4; $i++) {
                $two('45.' . (90 + $n) . ".$i.1");
            }
        }
        for ($n = 0; $n < 8; $n++) { // a whole IPv4 window half of threshold windows
            for ($i = 0; $i < 4; $i++) {
                $two('46.' . (110 + $n) . ".$i.1");
            }
        }
        T::eq(XDefend\SharedState::FAMILY_CAP, xdFamWindows($dir, '4'), 'the IPv4 window half is full of threshold windows');
        for ($i = 1; $i <= 50; $i++) { // one /24 floods, interleaved with a new source in a third network
            $two("45.130.7.$i");
            if ($i === 25) {
                $two('192.0.2.77');
            }
        }
        T::eq(429, $mk()->decide(xdReq('/', '192.0.2.77'))['respond']['status'] ?? null, 'the new source in a third network was counted and reached 429');
        $two('198.51.100.7');
        T::eq(429, $mk()->decide(xdReq('/', '198.51.100.7'))['respond']['status'] ?? null, 'another new source after the flood is counted');
        T::ok(xdFamWindows($dir, '4') <= XDefend\SharedState::FAMILY_CAP, 'the IPv4 windows stay within FAMILY_CAP (' . xdFamWindows($dir, '4') . ')');
        T::eq(null, $mk()->decide(xdReq('/', '203.0.113.140'))['respond'], 'an unrelated clean source passes');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD019 13 + 15: a greedy attacker with 1..20 /16s (IPv4) or /32s (IPv6) never evicts a lone victim\'s below-threshold window nor drops its live 429; the family half stays within FAMILY_CAP', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        foreach (['4', '6'] as $fam) {
            $ip = static fn (int $n, int $i): string => $fam === '6' ? sprintf('2a01:%x:%x::1', 0x600 + $n, $i) : '46.' . (10 + $n) . ".$i.1";
            $victim = $fam === '6' ? '2001:db9:1::7' : '198.51.100.7';
            foreach (['below', 'live429'] as $state) {
                for ($nets = 1; $nets <= 20; $nets++) {
                    $errs = [];
                    $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]], $dir);
                    $two = static function (string $a) use ($mk, $hit): void {
                        $mk()->decide(xdReq($hit, $a));
                        $mk()->decide(xdReq($hit, $a));
                    };
                    if ($state === 'live429') {
                        for ($n = 0; $n < 8; $n++) { // the family's hold half full
                            for ($i = 0; $i < 4; $i++) {
                                $two($fam === '6' ? sprintf('2a02:%x:%x::1', 0x100 + $n, $i) : '47.' . (10 + $n) . ".$i.1");
                            }
                        }
                        $two($victim); // hold refused: 429 from its own window
                    } else {
                        $mk()->decide(xdReq($hit, $victim)); // 1 match: below the threshold, the oldest window
                    }
                    for ($n = 0; $n < $nets; $n++) { // greedy: each network past its share, two matches per source
                        for ($i = 0; $i < 5; $i++) {
                            $two($ip($n, $i));
                        }
                    }
                    for ($i = 0; $i < 20; $i++) { // fresh single-match sources across its networks
                        $mk()->decide(xdReq($hit, $ip($i % $nets, 50 + $i)));
                    }
                    if ($state === 'below') {
                        $mk()->decide(xdReq($hit, $victim)); // its 2nd match
                    }
                    T::eq(429, $mk()->decide(xdReq('/', $victim))['respond']['status'] ?? null, "IPv$fam $state N=$nets: the victim is limited");
                    $w = xdFamWindows($dir, $fam);
                    T::ok($w <= XDefend\SharedState::FAMILY_CAP, "IPv$fam $state N=$nets: the half holds $w windows, within FAMILY_CAP");
                }
            }
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD019: export()\'s safety-net trim ranks by the same rule: a record past its IPv4 window half (as an older guard could leave it) keeps a network\'s threshold window (its live 429) while that network has below-threshold windows to drop', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        $errs = [];
        $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]], $dir);
        $two = static function (string $ip) use ($mk, $hit): void {
            $mk()->decide(xdReq($hit, $ip));
            $mk()->decide(xdReq($hit, $ip));
        };
        for ($n = 0; $n < 8; $n++) { // the IPv4 hold half full
            for ($i = 0; $i < 4; $i++) {
                $two('47.' . (10 + $n) . ".$i.1");
            }
        }
        $two('198.51.100.9'); // hold refused: 429 from its own window, the oldest window in the record
        T::eq(429, $mk()->decide(xdReq('/', '198.51.100.9'))['respond']['status'] ?? null, 'the victim is limited by its own window');
        $st = XDefend\SharedState::fromOption(['dir' => $dir, 'namespace' => 'fix']);
        $st->update('00', static function (array $r): array {
            T::eq(1, count($r['c'] ?? []), 'one window stored: the victim\'s');
            $w = reset($r['c']);
            for ($i = 0; $i < 40; $i++) { // 40 newer below-threshold windows in the SAME /24 and /16
                $r['c'][bin2hex(random_bytes(16))] = [$w[0] + 1 + $i, 0.0, 1.0, $w[3]];
            }
            return $r;
        });
        T::eq(41, xdFamWindows($dir, '4'), 'the record holds 41 IPv4 windows, past the half');
        T::eq(404, $mk()->decide(xdReq('/admin-old', '203.0.113.50'))['respond']['status'] ?? null, 'a decoy hit rewrites the record');
        T::eq(XDefend\SharedState::FAMILY_CAP, xdFamWindows($dir, '4'), 'the trim keeps the IPv4 half');
        T::eq(429, $mk()->decide(xdReq('/', '198.51.100.9'))['respond']['status'] ?? null, 'the threshold window stayed: below-threshold windows of its network went first');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

// ---- XD020 (25 Dec): 0.1.9 items 19 + 20 ----

T::test('XD020 19: the 31/32-network tie (REVIEW-XD-019C probe76c): the hold half full, one attacker window in each of 31 or 32 /16s (IPv4) or /32s (IPv6), attacker reuse of its own networks never resets a lone victim in 1 request: a below-threshold victim\'s 2nd match and a live 429 still limit it after 1 and 24 requests; at 30 networks never', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        $hit = '/?file=../../../../etc/passwd';
        foreach (['4', '6'] as $fam) {
            $ip = static fn (int $n, int $i): string => $fam === '6' ? sprintf('2a01:%x:%x::1', 0x600 + $n, $i) : '46.' . (10 + $n) . ".$i.1";
            $fill = static fn (int $n, int $i): string => $fam === '6' ? sprintf('2a02:%x:%x::1', 0x700 + $n, $i) : '47.' . (10 + $n) . ".$i.1";
            $victim = $fam === '6' ? '2001:db9:1::7' : '198.51.100.7';
            T::ok(!XDefend\XDefend::sharedAddress($victim) && !XDefend\XDefend::sharedAddress($ip(31, 40))
                && !XDefend\XDefend::sharedAddress($fill(7, 3)), "IPv$fam: the victim, attacker and fill are public peers");
            foreach (['below', 'live429'] as $state) {
                foreach ([[31, 1], [31, 24], [32, 1], [32, 24], [30, 40]] as [$nets, $reuse]) {
                    $errs = [];
                    $mk = xdCapGuard($errs, ['rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 600]], $dir);
                    $two = static function (string $a) use ($mk, $hit): void {
                        $mk()->decide(xdReq($hit, $a));
                        $mk()->decide(xdReq($hit, $a));
                    };
                    for ($n = 0; $n < 8; $n++) { // the family's hold half full
                        for ($i = 0; $i < 4; $i++) {
                            $two($fill($n, $i));
                        }
                    }
                    for ($n = 0; $n < $nets; $n++) { // one threshold window per network (live429: pumped to 4 matches)
                        $two($ip($n, 0));
                        if ($state === 'live429') {
                            $two($ip($n, 0));
                        }
                    }
                    if ($state === 'live429') {
                        $two($victim); // hold refused: 429 from its own window
                    } else {
                        $mk()->decide(xdReq($hit, $victim)); // 1 match: below the threshold
                    }
                    $cnt = new \ReflectionProperty(XDefend\XDefend::class, 'counts'); // readable without setAccessible since PHP 8.1
                    $peak = 0;
                    for ($j = 0; $j < $reuse; $j++) { // reuse only: fresh sources in the attacker's own networks
                        $g = $mk();
                        $g->decide(xdReq($hit, $ip($j % $nets, 10 + $j)));
                        // noteMatch()'s own cap, read in memory before export()'s safety-net trim could hide an off-by-one
                        $peak = max($peak, count(array_filter($cnt->getValue($g), static fn (array $cw): bool => strncmp((string) ($cw[3][1] ?? ''), $fam . '.', 2) === 0)));
                    }
                    T::eq(XDefend\SharedState::FAMILY_CAP, $peak, "IPv$fam $state M=$nets: a new source in a full half drops one window first (noteMatch keeps FAMILY_CAP in memory)");
                    if ($state === 'below') {
                        $mk()->decide(xdReq($hit, $victim)); // its 2nd match
                    }
                    T::eq(429, $mk()->decide(xdReq('/', $victim))['respond']['status'] ?? null, "IPv$fam $state M=$nets after $reuse requests: the victim is limited");
                    $w = xdFamWindows($dir, $fam);
                    T::ok($w <= XDefend\SharedState::FAMILY_CAP, "IPv$fam $state M=$nets: the stored half holds $w windows, within FAMILY_CAP");
                }
            }
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('XD020 20: sharedAddress() answers the same on every supported PHP (8.2+): 2001:db8::/32 (documentation), 2001:10::/28 (ORCHID), 5f::/16, 3ff3::/16 and ::/96 (IPv4-compatible) are pinned shared (PHP 8.2 or 8.3+ alone called them reserved); their neighbours stay public; a dotted IPv4 tail answers as its hex spelling (REVIEW-XD-PR77)', function (): void {
    foreach (['2001:db8::', '2001:db8::1', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', '2001:DB8::1', '2001:0db8:0000::7',
        '2001:10::', '2001:1a::1', '2001:1f:ffff:ffff:ffff:ffff:ffff:ffff', '2001:1F::1',
        '::90.90.90.90', '::5a5a:5a5a', '::0.0.0.2', '::2',
        '5f::', '5f::1', '5f:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '005F::1', '3ff3::', '3ff3::1', '3FF3:ffff::1',
        '2001:db8::1.2.3.4', '5f::1.2.3.4'] as $a) {
        T::ok(XDefend\XDefend::sharedAddress($a), "$a is shared");
    }
    foreach (['2001:db7:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db9::', '2001:db9:1::7', '2001:f:ffff:ffff:ffff:ffff:ffff:ffff',
        '2001:20::', '2001:20::1', '2001:2::1', '3fff::1', '2002:5a5a:5a5a::1', '::1:0:0:0', '::ffff:0:5a5a:5a5a',
        '::ffff:198.51.100.7', '2a01:600::1', '5e:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '60::1', '3ff2:ffff::1', '3ff4::1',
        // a dotted IPv4 tail is judged as the same address in hex (PHP's parser rewrote its first 96 bits to ::ffff:,
        // which 8.3+ call reserved and 8.2 does not)
        '2a01:600::90.90.90.90', '2a01:600::5a5a:5a5a', '64:ff9b::1.2.3.4', '64:ff9b::102:304', '::ffff:0:90.90.90.90',
        '2001:db9::1.2.3.4', '2001:db9::102:304'] as $a) {
        T::ok(!XDefend\XDefend::sharedAddress($a), "$a is public");
    }
    foreach ([['2a01:600::90.90.90.90', '2a01:600::5a5a:5a5a'], ['64:ff9b::1.2.3.4', '64:ff9b::102:304'],
        ['::ffff:0:90.90.90.90', '::ffff:0:5a5a:5a5a'], ['2001:db8::1.2.3.4', '2001:db8::102:304'], ['::1.2.3.4', '::102:304']] as [$d, $h]) {
        T::eq(XDefend\XDefend::sharedAddress($h), XDefend\XDefend::sharedAddress($d), "$d answers as its hex spelling $h");
    }
    T::ok(XDefend\XDefend::sharedAddress('::ffff:10.0.0.1') && XDefend\XDefend::sharedAddress('::ffff:a00:1'),
        'IPv4-mapped private stays shared in both spellings');
});

// 0.1.10 items 7 + 14 (XD029P): ext4 flushes a file renamed OVER an existing one (auto_da_alloc): 7-9 ms decoy hits on
// NVMe-disk VMs. The file backend never renames onto an existing name now; a reader in between reads the old record.
T::test('shared state (0.1.10 item 14): a decoy hit on an existing record never renames onto an existing file; the block still reaches the next request', function (): void {
    $dir = xdTmpDir();
    $errs = [];
    XDefend\SharedState::$forceRecordForTests = '00'; // every write lands on the one existing record
    try {
        xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.140')); // the record exists now
        XDefend\SharedState::$renamesForTests = [];
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.141'))['respond']['status'] ?? null, 'decoy');
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.142'))['respond']['status'] ?? null, 'another decoy');
        $log = XDefend\SharedState::$renamesForTests;
    } finally {
        XDefend\SharedState::$renamesForTests = null;
        XDefend\SharedState::$forceRecordForTests = null;
    }
    T::ok(count($log) >= 2, 'the store was written (' . count($log) . ' renames)');
    T::eq([], array_values(array_filter($log, static fn (array $r): bool => $r[2])), 'no rename onto an existing name');
    XDefend\SharedState::$forceRecordForTests = '00';
    try {
        foreach (['203.0.113.140', '203.0.113.141', '203.0.113.142'] as $ip) {
            T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, "$ip blocked on its next request");
        }
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
    T::eq([], glob($dir . '/*.old') ?: [], 'no moved-aside file left');
    T::eq([], glob($dir . '/*-tmp-*') ?: [], 'no temp file left');
    foreach (glob($dir . '/*-r-*.json') ?: [] as $f) {
        T::eq(0600, fileperms($f) & 0777, 'record 0600');
    }
    T::eq([], $errs, 'nothing to report');
});

T::test('shared state (0.1.10 item 14): a reader between the two renames (record moved aside, new one not in yet) still reads the block; a leftover .old from a killed writer is cleared by the next write', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00'; // every source in one record
    try {
        $dir = xdTmpDir();
        $errs = [];
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.150'))['respond']['status'] ?? null, 'decoy');
        $rec = (glob($dir . '/*-r-00.json') ?: [''])[0];
        T::ok(is_file($rec), 'record written');
        rename($rec, $rec . '.old'); // the moment between the writer's two renames (or a writer killed there)
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.150'))['respond']['status'] ?? null, 'still blocked from the moved-aside record');
        // the next write starts from the moved-aside record and leaves one record, no .old
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.151'))['respond']['status'] ?? null, 'another decoy');
        T::ok(is_file($rec) && !is_file($rec . '.old'), 'record back in place, .old gone');
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.150'))['respond']['status'] ?? null, 'first block survived the write');
        // a stale .old beside a newer record: the record wins, and the next write clears the .old
        file_put_contents($rec . '.old', '{"v":2,"b":{}}');
        chmod($rec . '.old', 0600);
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.150'))['respond']['status'] ?? null, 'the record, not the stale .old, is read');
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.152'))['respond']['status'] ?? null, 'a write to that record');
        T::ok(!is_file($rec . '.old'), 'stale .old cleared');
        foreach (['203.0.113.150', '203.0.113.151', '203.0.113.152'] as $ip) {
            T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', $ip))['respond']['status'] ?? null, "$ip blocked");
        }
        T::eq([], $errs, 'nothing to report');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});

T::test('shared state (W12B, PR #116 review LOW :397): a reader that misses the record and its .old while a writer holds the lock waits for it and never reads a silent "no record"', function (): void {
    XDefend\SharedState::$forceRecordForTests = '00'; // every source in one record
    try {
        $dir = xdTmpDir();
        $errs = [];
        T::eq(404, xdSharedGuard($dir, $errs)->decide(xdReq('/admin-old', '203.0.113.160'))['respond']['status'] ?? null, 'decoy');
        $rec = (glob($dir . '/*-r-00.json') ?: [''])[0];
        $lockf = substr($rec, 0, -strlen('.json')) . '.lock';
        T::ok(is_file($rec) && is_file($lockf), 'record and lock file written');
        // the crash-recovery gap: a writer holds LOCK_EX with neither the record nor its .old in place
        rename($rec, $dir . '/hidden');
        $h = fopen($lockf, 'c+');
        T::ok(flock($h, LOCK_EX | LOCK_NB), 'the "writer" holds the lock');
        try {
            xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.160'));
        } finally {
            flock($h, LOCK_UN);
            fclose($h);
        }
        T::ok((bool) array_filter($errs, static fn ($m) => str_contains($m, 'missing while a write was in flight')), 'told unusable, not read as no record: ' . implode(' | ', $errs));
        // the writer done: the record is back, the reader takes LOCK_SH and reads it
        rename($dir . '/hidden', $rec);
        $errs = [];
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.160'))['respond']['status'] ?? null, 'blocked again');
        // no writer and no record (only the lock file): a plain "no record", nothing told
        unlink($rec);
        T::eq(null, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.160'))['respond']['status'] ?? null, 'no record: passes');
        T::eq([], $errs, 'nothing told for a real "no record"');
    } finally {
        XDefend\SharedState::$forceRecordForTests = null;
    }
});
