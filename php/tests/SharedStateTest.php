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

    public function store(string $k, $v, int $ttl): bool
    {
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
    // a public peer that adds X-Forwarded-For / Forwarded (to dodge the shared block) is still blocked next request
    foreach ([['x-forwarded-for' => '198.51.100.9'], ['Forwarded' => 'for=198.51.100.9']] as $i => $hdr) {
        $dir = xdTmpDir();
        $errs = [];
        $g = xdSharedGuard($dir, $errs);
        T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.60', $hdr))['respond']['status'] ?? null, "decoy answer unchanged ($i)");
        $g2 = xdSharedGuard($dir, $errs);
        T::eq(403, $g2->decide(xdReq('/', '203.0.113.60', $hdr))['respond']['status'] ?? null, "public peer + forged header blocked next request ($i)");
        T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.60'))['respond']['status'] ?? null, "and without the header ($i)");
        T::eq([], $errs, "nothing reported for a public peer ($i)");
    }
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
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.66'))['respond']['status'] ?? null, 'public framework peer: shared');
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

T::test('shared state: a corrupt store recovers on the next write (file backend)', function (): void {
    XDefend\SharedState::resetToldForTests();
    $dir = xdTmpDir();
    $errs = [];
    xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.70'));
    $state = $dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-state.json';
    file_put_contents($state, '{"v":1,"b":{"trunc');
    $g = xdSharedGuard($dir, $errs);
    T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.70'))['respond']['status'] ?? null, 'decoy on a corrupt store');
    T::eq('file', $g->sharedState(), 'store still on');
    T::eq(1, count(array_filter($errs, static fn ($m) => strpos($m, 'treated as empty') !== false)), 'told once');
    T::ok(is_array(json_decode((string) file_get_contents($state), true)), 'store is valid JSON again');
    T::eq(403, xdSharedGuard($dir, $errs)->decide(xdReq('/', '203.0.113.70'))['respond']['status'] ?? null, 'block reached the next request');
    T::eq([], glob($dir . '/*-tmp-*') ?: [], 'no temp files left');
    T::ok(is_file($dir . '/xdefend-' . substr(hash('sha256', 'fix'), 0, 24) . '-state.lock'), 'separate stable lock file');
    T::eq(0600, fileperms($state) & 0777, 'replaced store is 0600');
    // an oversized store is treated as empty too
    file_put_contents($state, str_repeat(' ', XDefend\SharedState::MAX_BYTES + 10));
    $errs = [];
    $g = xdSharedGuard($dir, $errs);
    T::eq(null, $g->decide(xdReq('/', '203.0.113.71'))['respond'], 'oversized: clean request passes');
    T::eq('file', $g->sharedState(), 'oversized: store still on');
});

T::test('shared state: APCu only by opt-in; MACed blob, key never in APCu, owned lock, TTL covers rate windows', function (): void {
    $apcuReal = function_exists('apcu_fetch') && function_exists('apcu_enabled') && apcu_enabled();
    if (!$apcuReal) {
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
        $apcu = ['sharedState' => ['dir' => $dir, 'namespace' => 'fix', 'backend' => 'apcu']];
        $g = xdSharedGuard($dir, $errs, $apcu);
        T::eq('apcu', $g->sharedState(), 'backend apcu opts in');
        T::eq(404, $g->decide(xdReq('/admin-old', '203.0.113.80'))['respond']['status'] ?? null, 'decoy');
        T::eq(403, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/', '203.0.113.80'))['respond']['status'] ?? null, 'blocked next request via APCu');
        $ns = substr(hash('sha256', 'fix'), 0, 24);
        $stateKey = 'xdefend:' . $ns . ':state';
        $key = trim((string) file_get_contents($dir . '/xdefend-' . $ns . '-key'));
        T::eq(64, strlen($key), 'HMAC key in the 0600 file');
        T::eq(0600, fileperms($dir . '/xdefend-' . $ns . '-key') & 0777, 'key file 0600');
        foreach ($fake->data as $k => $v) {
            T::ok(strpos((string) $k, ':key') === false && strpos((string) $v, $key) === false, 'key never in APCu: ' . $k);
        }
        T::ok(!isset($fake->data['xdefend:' . $ns . ':lock']), 'lock released');
        T::ok((bool) preg_match('/^[0-9a-f]{64}\./', (string) $fake->data[$stateKey]), 'blob carries a MAC');
        T::ok(strpos((string) $fake->data[$stateKey], '203.0.113') === false, 'no IP in APCu');
        // a tampered blob fails its MAC: treated as empty, reported, never turns the store off
        $blob = (string) $fake->data[$stateKey];
        $fake->data[$stateKey] = substr($blob, 0, 65) . str_replace('"b":{"', '"b":{"0', substr($blob, 65));
        $errs = [];
        $g = xdSharedGuard($dir, $errs, $apcu);
        T::eq(null, $g->decide(xdReq('/', '203.0.113.80'))['respond'], 'tampered store not trusted');
        T::ok(count(array_filter($errs, static fn ($m) => strpos($m, 'MAC') !== false)) === 1, 'MAC failure reported');
        T::eq('apcu', $g->sharedState(), 'store still on');
        // someone else holds the lock: no whole-blob write, the answer is unchanged, their lock is left alone
        $fake->data['xdefend:' . $ns . ':lock'] = 'someone-else';
        $before = $fake->data[$stateKey];
        $errs = [];
        T::eq(404, xdSharedGuard($dir, $errs, $apcu)->decide(xdReq('/admin-old', '203.0.113.81'))['respond']['status'] ?? null, 'decoy while locked');
        T::eq($before, $fake->data[$stateKey], 'no write without the lock');
        T::eq('someone-else', $fake->data['xdefend:' . $ns . ':lock'], 'foreign lock not deleted');
        T::ok(count(array_filter($errs, static fn ($m) => strpos($m, 'busy') !== false)) === 1, 'busy reported');
        unset($fake->data['xdefend:' . $ns . ':lock']);
        // TTL covers the repeat-match window (window start + 2 * perMs), not only block / hold ends
        $fake->ttls = [];
        xdSharedGuard($dir, $errs, $apcu + ['rateLimit' => ['matches' => 5, 'perSeconds' => 600, 'holdSeconds' => 10]])
            ->decide(xdReq('/?file=../../../../etc/passwd', '203.0.113.82'));
        T::ok(($fake->ttls[$stateKey] ?? 0) >= 1200, 'TTL >= 2 * perSeconds: ' . ($fake->ttls[$stateKey] ?? 'none'));
    } finally {
        XDefend\SharedState::$apcuFake = null;
    }
    T::eq(3600 + 60, XDefend\SharedState::ttl(['x' => 3600]), 'ttl = life + 60 s');
    T::eq(60, XDefend\SharedState::ttl([]), 'ttl floor 60 s');
});
