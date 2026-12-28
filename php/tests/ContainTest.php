<?php

declare(strict_types=1);

// Contain hooks and the bounded tarpit (opt-in, off by default), mirroring python/tests/test_contain.py and
// ruby/test/test_contain.rb: off by default; all three switches needed; each hook gets the right identity / key
// reference / component and nothing else; the browser gate on routes, honey reads and canaries; whole identities;
// dedupe and caps (per process, and across requests with APCu); hooks after the response, rotate -> isolate -> evict,
// a throw never stops the next; the tarpit bounded through the APCu store, one wait per source key, none under php -S.

use XDefend\Contain;
use XDefend\SharedState;
use XDefend\XDefend;

const XC_CANARY = 'sk_live_canary_0123456789';
const XC_SAME = ['sec-fetch-site' => 'same-origin', 'sec-fetch-mode' => 'cors', 'sec-fetch-dest' => 'empty'];

function xcDecoys(): array
{
    return ['routes' => [['decoyId' => 'd-route', 'path' => '/admin/backup.zip']],
        'canaries' => [['decoyId' => 'd-canary', 'sha256' => hash('sha256', XC_CANARY)]],
        'records' => [['decoyId' => 'd-record', 'ref' => 'cust_9999']]];
}

/** a trap that records every hook call into $calls */
function xcTrap(array &$calls, array $over = []): array
{
    return $over + [
        'identify' => static fn ($r) => ['userId' => $r['headers']['x-user'] ?? null, 'sessionId' => $r['headers']['x-session'] ?? null],
        'onEvict' => static function ($who, $ctx) use (&$calls): void {
            $calls[] = ['evict', $who, $ctx];
        },
        'onRotate' => static function ($ref, $ctx) use (&$calls): void {
            $calls[] = ['rotate', $ref, $ctx];
        },
        'onIsolate' => static function ($comp, $ctx) use (&$calls): void {
            $calls[] = ['isolate', $comp, $ctx];
        },
        'keys' => ['d-canary' => 'stripe-live'],
        'components' => ['d-route' => 'backups', 'd-record' => 'customers-api'],
        'isolateOnRoute' => ['d-route'],
    ];
}

function xcReq(string $ip, string $url = '/', array $h = []): array
{
    return ['method' => 'GET', 'url' => $url, 'headers' => $h + ['user-agent' => 't'], 'ip' => $ip];
}

function xcGuard(array $trap, array &$errs, array $o = []): XDefend
{
    return XDefend::create($o + ['mode' => 'block', 'contain' => true, 'decoys' => xcDecoys(), 'trap' => $trap, 'hints' => false,
        'rateLimit' => false, 'sharedState' => false, 'onError' => static function ($e) use (&$errs): void {
            $errs[] = $e;
        }]);
}

/** runs $fn with the after-response runner captured (never a real shutdown function) */
function xcScheduled(callable $fn): array
{
    $runs = [];
    Contain::resetForTests(); // the after-response runner is registered once per PROCESS: each test captures its own
    Contain::$scheduler = static function (callable $r) use (&$runs): void {
        $runs[] = $r;
    };
    try {
        $fn();
    } finally {
        Contain::$scheduler = null;
    }
    return $runs;
}

function xcKinds(array $calls): array
{
    return array_map(static fn ($c) => $c[0], $calls);
}

T::test('contain: off by default; all three switches needed; the decide() answer keeps its shape', static function (): void {
    $calls = [];
    $errs = [];
    foreach ([['contain' => false], ['mode' => 'observe'], ['contain' => 'yes'], ['allowBlock' => false]] as $o) {
        $runs = xcScheduled(static function () use (&$calls, &$errs, $o): void {
            $g = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 10]]), $errs, $o);
            $d = $g->decide(xcReq('203.0.113.10', '/admin/backup.zip', ['x-user' => 'u1', 'x-session' => 's1'] + XC_SAME));
            T::ok(!array_key_exists('tarpit', $d), 'no tarpit key');
            T::eq(['on' => false, 'tarpit' => null, 'hooks' => null], $g->contain());
        });
        T::eq([], $runs);
    }
    T::eq([], $calls);
    T::ok((bool) array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'configured but off') !== false), 'told it is off');
    $plain = XDefend::create(['mode' => 'block', 'decoys' => xcDecoys(), 'hints' => false, 'sharedState' => false]);
    T::eq(['respond' => ['status' => 404, 'text' => 'Not Found'], 'rule' => null], $plain->decide(xcReq('203.0.113.11', '/admin/backup.zip')));
});

T::test('contain: trap options are checked (unknown names and non-callable hooks throw; slam belongs to the console side)', static function (): void {
    foreach ([['onEvict' => 'nope'], ['bogus' => 1]] as $t) {
        $threw = false;
        try {
            XDefend::create(['mode' => 'block', 'contain' => true, 'trap' => $t, 'sharedState' => false]);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, 'threw for ' . json_encode(array_keys($t)));
    }
});

T::test('contain: a decoy route isolates and evicts AFTER the response, rotate -> isolate -> evict, with a minimal ctx', static function (): void {
    $calls = [];
    $errs = [];
    $g = null;
    $runs = xcScheduled(static function () use (&$calls, &$errs, &$g): void {
        $g = xcGuard(xcTrap($calls), $errs, ['now' => static fn () => 1000.0]);
        $d = $g->decide(xcReq('203.0.113.20', '/admin/backup.zip?x=1', ['x-user' => 'u1', 'x-session' => 's1'] + XC_SAME));
        T::eq(404, $d['respond']['status']);
    });
    T::eq([], $calls, 'nothing on the request path');
    T::eq(1, count($runs), 'one after-response runner registered');
    $runs[0]();
    T::eq(['isolate', 'evict'], xcKinds($calls));
    T::eq('backups', $calls[0][1]);
    T::eq(['userId' => 'u1', 'sessionId' => 's1'], $calls[1][1]);
    T::eq(['reason' => 'decoy_route', 'decoyId' => 'd-route', 'source' => '203.0.113.20', 'method' => 'GET', 'path' => '/admin/backup.zip', 'at' => 1000], $calls[1][2]);
    T::eq(0, $g->runContain(), 'nothing left');
});

T::test('contain: a canary rotates (the reference, never the value); the browser gate on evict / isolate', static function (): void {
    $cases = [
        [['authorization' => 'Bearer ' . XC_CANARY, 'x-user' => 'u1'], ['rotate', 'evict'], 'server-side client'],
        [['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'sid=1', 'x-user' => 'u1'], ['rotate'], 'ambient cookie'],
        [['authorization' => 'Basic ' . base64_encode(XC_CANARY . ':x'), 'x-user' => 'u1'], ['rotate'], 'HTTP Basic'],
        [['authorization' => 'Bearer ' . XC_CANARY, 'sec-fetch-site' => 'cross-site', 'x-user' => 'u1'], ['rotate'], 'cross-site'],
        [['authorization' => 'Bearer ' . XC_CANARY, 'referer' => 'https://evil.example/', 'host' => 'app.example', 'x-user' => 'u1'], ['rotate'], 'foreign Referer'],
        [['authorization' => 'Bearer ' . XC_CANARY, 'upgrade-insecure-requests' => '1', 'x-user' => 'u1'], ['rotate'], 'Upgrade-Insecure-Requests'],
        [['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'sid=1', 'x-user' => 'u1'] + XC_SAME, ['rotate', 'evict'], 'same-origin script'],
    ];
    foreach ($cases as [$h, $want, $why]) {
        $calls = [];
        $errs = [];
        $runs = xcScheduled(static function () use (&$calls, &$errs, $h): void {
            $g = xcGuard(xcTrap($calls), $errs);
            T::eq(401, $g->decide(xcReq('198.51.100.7', '/x', $h))['respond']['status']);
        });
        foreach ($runs as $r) {
            $r();
        }
        T::eq($want, xcKinds($calls), $why);
        T::eq('stripe-live', $calls[0][1], 'the key reference');
        T::ok(strpos(json_encode($calls), XC_CANARY) === false, 'never the canary value');
    }
});

T::test('contain: cross-site route / honey read and an anonymous client never evict or isolate', static function (): void {
    $calls = [];
    $errs = [];
    $runs = xcScheduled(static function () use (&$calls, &$errs): void {
        $g = xcGuard(xcTrap($calls), $errs);
        $g->decide(xcReq('203.0.113.30', '/admin/backup.zip', ['x-user' => 'u1', 'sec-fetch-site' => 'cross-site']));
        $g->decide(xcReq('203.0.113.31', '/admin/backup.zip', XC_SAME)); // no identity
        T::eq(['decoyId' => 'd-record'], $g->honeyRead('cust_9999', xcReq('203.0.113.32', '/c', ['x-user' => 'u2'])));
        T::eq(null, $g->honeyRead('cust_1', xcReq('203.0.113.33', '/c', ['x-user' => 'u2'] + XC_SAME)));
        T::eq(['decoyId' => 'd-record'], $g->honeyRead('cust_9999', xcReq('203.0.113.34', '/c', ['x-user' => 'u3'] + XC_SAME)));
        T::ok($g->isBlocked('203.0.113.34'), 'the honey reader is blocked');
    });
    foreach ($runs as $r) {
        $r();
    }
    T::eq(['isolate', 'evict'], xcKinds($calls), 'only the same-origin honey read');
    T::eq('customers-api', $calls[0][1]);
    T::eq('honey_record', $calls[1][2]['reason']);
});

T::test('contain: identities whole (SHA-256 length-prefixed key), over 4096 bytes refused; dedupe and a cap per hook', static function (): void {
    T::ok(Contain::identityKey('a|1:b', null) !== Contain::identityKey('a', '1:b|-'), 'no collision');
    T::eq(hash('sha256', '1:s|2:u1'), Contain::identityKey('s', 'u1'));
    $calls = [];
    $errs = [];
    $clock = 0.0;
    $runs = xcScheduled(static function () use (&$calls, &$errs, &$clock): void {
        $long = str_repeat('x', 5000);
        $g = xcGuard(xcTrap($calls, ['maxPerMinute' => 2, 'dedupeSeconds' => 10, 'isolateOnRoute' => []]), $errs, ['now' => static function () use (&$clock) {
            return $clock;
        }]);
        $g->decide(xcReq('203.0.113.40', '/admin/backup.zip', ['x-user' => $long] + XC_SAME));
        $g->decide(xcReq('203.0.113.41', '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME));
        $g->decide(xcReq('203.0.113.42', '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME)); // deduped
        $g->decide(xcReq('203.0.113.43', '/admin/backup.zip', ['x-user' => 'u2'] + XC_SAME));
        $g->decide(xcReq('203.0.113.44', '/admin/backup.zip', ['x-user' => 'u3'] + XC_SAME)); // past the cap
        $g->runContain();
        T::eq(['called' => 2, 'deduped' => 1, 'dropped' => 1, 'failed' => 0, 'rearmed' => 0, 'pending' => 0, 'alive' => ['evict' => 0, 'rotate' => 0, 'isolate' => 0], 'saturated' => false], $g->contain()['hooks']);
    });
    T::eq(['evict', 'evict'], xcKinds($calls));
    T::eq(['u1', 'u2'], [$calls[0][1]['userId'], $calls[1][1]['userId']]);
    T::ok((bool) array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'over 4096 bytes') !== false));
    T::ok((bool) array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'cap (2 a minute)') !== false));
});

T::test('contain: a throwing hook goes to onError and never stops the next; identify throwing still rotates; rotate once', static function (): void {
    $calls = [];
    $errs = [];
    $clock = 0.0;
    $trap = xcTrap($calls, ['dedupeSeconds' => 10, 'identify' => static function () {
        throw new \LogicException('identify broke');
    }, 'onRotate' => static function ($ref) use (&$calls): void {
        $calls[] = ['rotate', $ref];
        throw new \RuntimeException('rotate broke');
    }]);
    $runs = xcScheduled(static function () use ($trap, &$errs, &$clock, &$g): void {
        $g = xcGuard($trap, $errs, ['now' => static function () use (&$clock) {
            return $clock;
        }]);
        T::eq(401, $g->decide(xcReq('198.51.100.8', '/x', ['authorization' => 'Bearer ' . XC_CANARY]))['respond']['status']);
    });
    T::eq(1, count($runs), 'registered before identify ran');
    $runs[0]();
    T::eq(['rotate'], xcKinds($calls), 'the rotate ran although identify threw');
    $msgs = array_map(static fn ($e) => $e->getMessage(), $errs);
    T::ok(in_array('identify broke', $msgs, true) && in_array('rotate broke', $msgs, true));
    T::eq(1, $g->contain()['hooks']['failed']);
    // a failed rotate may run again after dedupeSeconds; a successful one never again
    $ok = [];
    $g2 = null;
    $runs = xcScheduled(static function () use (&$ok, &$errs, &$clock, &$g2): void {
        $g2 = xcGuard(xcTrap($ok, ['dedupeSeconds' => 10]), $errs, ['now' => static function () use (&$clock) {
            return $clock;
        }]);
        $g2->decide(xcReq('198.51.100.9', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
        $g2->runContain();
        $clock = 60000.0;
        $g2->decide(xcReq('198.51.100.10', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
        $g2->runContain();
    });
    T::eq(['rotate'], xcKinds($ok), 'rotated once');
});

T::test('contain: with the APCu store dedupe, caps and rotate-once hold across requests (a fresh guard per request)', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-contain-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $fake = new XdFakeApcu();
    SharedState::$apcuFake = $fake;
    try {
        $calls = [];
        $errs = [];
        $runs = xcScheduled(static function () use (&$calls, &$errs, $dir): void {
            for ($i = 0; $i < 3; $i++) { // three requests, three guards (PHP-FPM)
                $g = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
                $g->decide(xcReq('198.51.100.2' . $i, '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
                $g->decide(xcReq('203.0.113.5' . $i, '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME));
                $g->runContain();
            }
        });
        T::eq(['rotate', 'evict'], xcKinds($calls), 'one rotate and one evict across three requests');
        $rot = array_values(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rot:') !== false));
        $rotd = array_values(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rotd:') !== false));
        T::eq([0, 1], [count($rot), count($rotd)], 'after a good rotate: the rotated marker only');
        // a rotate taken but never run (worker killed): its in-flight claim is finite; once it expires another worker rotates
        $k2 = [];
        xcScheduled(static function () use (&$k2, &$errs, $dir, $fake): void {
            $a = xcGuard(xcTrap($k2, ['keys' => ['d-canary' => 'key-two']]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
            $a->decide(xcReq('198.51.100.60', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
            $fly = array_values(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rot:') !== false));
            T::ok(count($fly) === 1 && $fake->ttls[$fly[0]] > 0, 'the in-flight claim has a TTL');
            unset($fake->data[$fly[0]]); // expired (ROTATING_TTL is past dedupeSeconds too); $a never runs its hooks
            foreach (array_keys($fake->data) as $k) {
                if (strpos($k, ':c:dd:rotate:') !== false) {
                    unset($fake->data[$k]);
                }
            }
            $b = xcGuard(xcTrap($k2, ['keys' => ['d-canary' => 'key-two']]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
            $b->decide(xcReq('198.51.100.61', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
            $b->runContain();
        });
        T::eq(['rotate'], xcKinds($k2), 'rotation is not blocked for good');
        T::ok(!array_filter(array_keys($fake->data), static fn ($k) => strpos($k, 'stripe-live') !== false || strpos($k, 'u1') !== false), 'APCu names are hashed');
        // a failed rotate frees its APCu claim
        $bad = xcTrap($calls, ['onRotate' => static function (): void {
            throw new \RuntimeException('no');
        }, 'keys' => ['d-canary' => 'other-key'], 'dedupeSeconds' => 10]);
        xcScheduled(static function () use ($bad, &$errs, $dir): void {
            $g = xcGuard($bad, $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
            $g->decide(xcReq('198.51.100.30', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
            $g->runContain();
        });
        T::eq(0, count(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rot:') !== false)), 'a failed rotate frees its claim');
    } finally {
        SharedState::$apcuFake = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('contain tarpit: APCu caps the waits across workers, one wait per source key (/64), none under php -S', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-tarpit-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    SharedState::$apcuFake = new XdFakeApcu();
    try {
        $errs = [];
        $calls = [];
        $mk = static function (array $tp) use (&$calls, &$errs, $dir): XDefend {
            return xcGuard(xcTrap($calls, ['tarpit' => $tp]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
        };
        $a = $mk(['delayMs' => 50]);  // 1 at once across the pool unless maxConcurrent is set
        $b = $mk(['delayMs' => 50]);  // another worker
        $c = $mk(['delayMs' => 50, 'maxConcurrent' => 2]);
        $order = [];
        $inner = [];
        Contain::$sleeper = static function (int $us) use (&$inner, $b, $c, &$order): void {
            $order[] = 'sleep';
            if ($inner === []) {
                $inner[] = $b->tarpit('2001:db8:1:2::ffff');  // same /64: no second wait
                $inner[] = $b->tarpit('198.51.100.1');        // another source, but the one slot is taken
                $inner[] = $c->tarpit('198.51.100.2');        // maxConcurrent 2: the second slot
            }
        };
        $runs = xcScheduled(static function () use ($a, &$order): void {
            $d = $a->decide(xcReq('2001:db8:1:2::1', '/admin/backup.zip', ['x-user' => 'u9'] + XC_SAME));
            T::eq(true, $d['tarpit']);
            $order[] = 'decided';
            T::eq(true, $a->tarpit());
        });
        T::eq([false, false, true], $inner);
        T::eq(['decided', 'sleep', 'sleep'], $order);
        T::eq(1, count($runs), 'the after-response runner was registered before any wait');
        T::eq(['active' => 0, 'applied' => 0, 'skipped' => 2, 'peak' => 0, 'delayMs' => 50, 'maxConcurrent' => null, 'shared' => true], $b->contain()['tarpit']);
        T::eq(true, $a->tarpit('198.51.100.3'), 'slots freed after the wait');
        Contain::$sapiForTests = 'cli-server';
        T::eq(false, $a->tarpit('198.51.100.4'), 'never under php -S');
    } finally {
        Contain::$sleeper = null;
        Contain::$sapiForTests = null;
        SharedState::$apcuFake = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('contain tarpit: without APCu no wait unless maxConcurrent is set (then per process); a blocked source is held', static function (): void {
    $errs = [];
    $calls = [];
    $slept = 0;
    Contain::$sleeper = static function () use (&$slept): void {
        $slept++;
    };
    try {
        $g = xcGuard(xcTrap($calls, ['tarpit' => true]), $errs);
        $d = $g->decide(xcReq('203.0.113.70', '/admin/backup.zip'));
        T::eq(true, $d['tarpit']);
        T::eq(false, $g->tarpit(), 'no APCu, no maxConcurrent: no wait');
        T::eq(true, $g->decide(xcReq('203.0.113.70', '/'))['tarpit'], 'the blocked source 403 is tarpitted');
        $e = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 5, 'maxConcurrent' => 1]]), $errs);
        T::eq(true, $e->tarpit('203.0.113.71'));
        T::eq(1, $slept);
        T::eq(false, $g->decide(xcReq('198.51.100.70', '/x', ['authorization' => 'Bearer ' . XC_CANARY]))['tarpit'] ?? false, 'never a canary 401');
        $g->runContain();
    } finally {
        Contain::$sleeper = null;
    }
});

/** a fake APCu that counts add() calls by name part and can refuse some (XD026C) */
final class XcCountingApcu
{
    public XdFakeApcu $in;
    public array $adds = [];
    public array $refuseAdd = [];
    public bool $incFails = false;

    public function __construct()
    {
        $this->in = new XdFakeApcu();
    }

    public function fetch(string $k)
    {
        return $this->in->fetch($k);
    }

    public function store(string $k, $v, int $ttl): bool
    {
        return $this->in->store($k, $v, $ttl);
    }

    public function add(string $k, $v, int $ttl): bool
    {
        foreach ($this->refuseAdd as $part) {
            if (strpos($k, $part) !== false) {
                $this->adds[$part] = ($this->adds[$part] ?? 0) + 1;
                return false;
            }
        }
        return $this->in->add($k, $v, $ttl);
    }

    public function delete(string $k): bool
    {
        return $this->in->delete($k);
    }

    public function inc(string $k, int $ttl)
    {
        return $this->incFails ? false : $this->in->inc($k, $ttl);
    }
}

T::test('XD026C M1: one after-response registration per guard, also after runContain() (long-running workers)', static function (): void {
    $calls = [];
    $errs = [];
    $runs = xcScheduled(static function () use (&$calls, &$errs): void {
        $g = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs);
        for ($i = 0; $i < 3; $i++) { // one worker, three contained requests, runContain() after each response
            $g->decide(xcReq('203.0.113.8' . $i, '/admin/backup.zip', ['x-user' => 'u' . $i] + XC_SAME));
            T::eq(1, $g->runContain());
        }
    });
    T::eq(['evict', 'evict', 'evict'], xcKinds($calls));
    T::eq(1, count($runs), 'one shutdown function for the guard, never one per contained request');
    $runs[0]();
    T::eq(3, count($calls), 'the runner at exit finds nothing left');
});

T::test('XD026C M3/M4: a multi-process SAPI without APCu: no tarpit even with maxConcurrent, no rotate / isolate unless allowUnshared; evict stays', static function (): void {
    SharedState::resetToldForTests();
    Contain::$sapiForTests = 'fpm-fcgi';
    $slept = 0;
    Contain::$sleeper = static function () use (&$slept): void {
        $slept++;
    };
    try {
        $calls = [];
        $errs = [];
        xcScheduled(static function () use (&$calls, &$errs): void {
            $g = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 5, 'maxConcurrent' => 4]]), $errs);
            $d = $g->decide(xcReq('203.0.113.90', '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME));
            T::ok(!array_key_exists('tarpit', $d), 'no tarpit');
            T::eq(false, $g->tarpit('203.0.113.91'));
            T::eq(null, $g->contain()['tarpit']);
            $g->decide(xcReq('198.51.100.90', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'x-user' => 'u2']));
            $g->runContain();
            $g2 = xcGuard(xcTrap($calls, ['tarpit' => true]), $errs); // the next request: told once only
            $g2->runContain();
        });
        T::eq(0, $slept, 'never a wait');
        T::eq(['evict', 'evict'], xcKinds($calls), 'evict stays; rotate and isolate are not called');
        $told = array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'allowUnshared') !== false);
        T::eq(1, count($told), 'told once');
        T::ok(strpos(reset($told)->getMessage(), 'tarpit') !== false, 'the message names the tarpit too');
        // the app opts in: rotate and isolate run per request (the tarpit stays off)
        $calls = [];
        xcScheduled(static function () use (&$calls, &$errs): void {
            $g = xcGuard(xcTrap($calls, ['allowUnshared' => true, 'tarpit' => ['maxConcurrent' => 2]]), $errs);
            $g->decide(xcReq('198.51.100.91', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'x-user' => 'u3']));
            $g->decide(xcReq('203.0.113.92', '/admin/backup.zip', ['x-user' => 'u4'] + XC_SAME));
            T::eq(null, $g->contain()['tarpit']);
            $g->runContain();
        });
        T::eq(['rotate', 'isolate', 'evict', 'evict'], xcKinds($calls), 'rotate -> isolate -> evict');
        // snake_case works too, and a non-multi-process SAPI is unchanged
        Contain::$sapiForTests = 'cli';
        $calls = [];
        xcScheduled(static function () use (&$calls, &$errs): void {
            $g = xcGuard(xcTrap($calls, ['allow_unshared' => false]), $errs);
            $g->decide(xcReq('198.51.100.93', '/x', ['authorization' => 'Bearer ' . XC_CANARY]));
            $g->runContain();
        });
        T::eq(['rotate'], xcKinds($calls));
    } finally {
        Contain::$sapiForTests = null;
        Contain::$sleeper = null;
    }
});

T::test('XD026C LOW 8: numeric key references keep their dedupe entry when the table is full', static function (): void {
    $t = 0.0;
    $c = new Contain(['onEvict' => static function (): void {
    }, 'maxPerMinute' => 1000, 'dedupeSeconds' => 10], static function (): void {
    }, static function () use (&$t): float {
        return $t;
    }, null);
    for ($i = 0; $i < Contain::SEEN_MAX; $i++) {
        if ($i % 500 === 0) {
            $t += 60000.0; // under the per-minute cap
        }
        T::ok($c->take('evict', (string) (100000 + $i)), 'took ' . $i);
    }
    T::ok($c->take('evict', 'x'), 'a new key at the limit (the oldest entry goes)');
    T::eq(false, $c->take('evict', (string) (100000 + Contain::SEEN_MAX - 1)), 'the last numeric key is still deduped');
});

T::test('XD026C LOW 9/10: a full tarpit pool tries a few slots, never maxConcurrent; an uncountable cap is told once', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-c26c-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $fake = new XcCountingApcu();
    SharedState::$apcuFake = $fake;
    SharedState::resetToldForTests();
    Contain::$sleeper = static function (): void {
    };
    try {
        $calls = [];
        $errs = [];
        $g = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 5, 'maxConcurrent' => 1024]]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
        $fake->refuseAdd = [':c:tpn:'];
        T::eq(false, $g->tarpit('198.51.100.40'), 'every slot taken: no wait');
        T::ok(($fake->adds[':c:tpn:'] ?? 0) <= 8, 'at most 8 slot probes, not 1,024 (got ' . ($fake->adds[':c:tpn:'] ?? 0) . ')');
        $fake->refuseAdd = [];
        T::eq(true, $g->tarpit('198.51.100.41'), 'a free slot is found');
        $fake->incFails = true;
        xcScheduled(static function () use (&$calls, &$errs, $dir): void {
            for ($i = 0; $i < 2; $i++) {
                $g = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
                $g->decide(xcReq('203.0.113.6' . $i, '/admin/backup.zip', ['x-user' => 'w' . $i] + XC_SAME));
                $g->runContain();
            }
        });
        T::eq(2, count($calls), 'the hooks still run (the per-process cap holds)');
        T::eq(1, count(array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'could not count') !== false)), 'told once');
    } finally {
        SharedState::$apcuFake = null;
        Contain::$sleeper = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('XD026C: contain across requests on REAL APCu (the php-apcu CI job): rotate once, evict deduped, a tarpit slot', static function (): void {
    if (!xdNeedApcu()) {
        return;
    }
    SharedState::$apcuFake = null;
    $dir = sys_get_temp_dir() . '/xdefend-c26c-real-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $ref = 'real-key-' . bin2hex(random_bytes(4));
    try {
        $calls = [];
        $errs = [];
        xcScheduled(static function () use (&$calls, &$errs, $dir, $ref): void {
            for ($i = 0; $i < 3; $i++) { // three requests, three guards (PHP-FPM), one APCu
                $g = xcGuard(xcTrap($calls, ['isolateOnRoute' => [], 'keys' => ['d-canary' => $ref]]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
                $g->decide(xcReq('198.51.100.7' . $i, '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
                $g->decide(xcReq('203.0.113.7' . $i, '/admin/backup.zip', ['x-user' => 'real-u'] + XC_SAME));
                $g->runContain();
            }
        });
        T::eq(['rotate', 'evict'], xcKinds($calls), 'one rotate and one evict across three guards on real APCu');
        T::eq($ref, $calls[0][1]);
        Contain::$sleeper = static function (): void {
        };
        $g = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 5]]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
        T::eq(true, $g->tarpit('198.51.100.79'), 'a pool slot claimed and freed through real APCu');
        T::eq(true, $g->tarpit('198.51.100.79'), 'freed after the wait');
    } finally {
        Contain::$sleeper = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('XDefend 0.1.10 item 1: done() frees only its OWN in-flight rotate claim (a hook past ROTATING_TTL, another worker claimed)', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-rotown-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $fake = new XdFakeApcu();
    SharedState::$apcuFake = $fake;
    $rot = static fn (): array => array_values(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rot:') !== false));
    try {
        $errs = [];
        $aCalls = [];
        $bCalls = [];
        $pool = ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]];
        $b = xcGuard(xcTrap($bCalls), $errs, $pool); // worker B
        $bClaimed = null;
        // worker A's rotate hook runs past ROTATING_TTL: its claim expires, worker B takes the same key reference, then A's
        // hook fails (so a rotate may run again) and A's done() must leave B's claim alone
        $aTrap = xcTrap($aCalls, ['onRotate' => static function () use ($fake, $b, $rot, &$bClaimed): void {
            foreach (array_keys($fake->data) as $k) {
                if (strpos($k, ':c:rot:') !== false || strpos($k, ':c:dd:rotate:') !== false) {
                    unset($fake->data[$k]); // A's claim and the dedupe window are past (600 s)
                }
            }
            $b->decide(xcReq('198.51.100.71', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
            $bClaimed = $rot();
            throw new \RuntimeException('rotate failed late');
        }]);
        $a = xcGuard($aTrap, $errs, $pool);
        xcScheduled(static function () use ($a): void {
            $a->decide(xcReq('198.51.100.70', '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']));
            $a->runContain();
        });
        T::eq(1, count($bClaimed ?? []), 'worker B took the in-flight claim while A was still in its hook');
        T::eq($bClaimed, $rot(), "A's done() left B's claim in place");
        // B's own done() frees it
        xcScheduled(static function () use ($b): void {
            $b->runContain();
        });
        T::eq(['rotate'], xcKinds($bCalls), 'B rotated');
        T::eq([], $rot(), "B's done() freed its own claim");
    } finally {
        SharedState::$apcuFake = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('XDefend 0.1.10 item 1: SharedState claim with an owner token is released only by that owner', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-claimown-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    SharedState::$apcuFake = new XdFakeApcu();
    try {
        $s = SharedState::fromOption(['backend' => 'apcu', 'dir' => $dir, 'namespace' => 'own']);
        T::eq(true, $s->claim('rot:x', 600, 'owner-a'));
        T::eq(false, $s->claim('rot:x', 600, 'owner-b'), 'held');
        $s->release('rot:x', 'owner-b');
        T::eq(true, $s->has('rot:x'), 'another owner cannot free it');
        $s->release('rot:x', 'owner-a');
        T::eq(false, $s->has('rot:x'), 'its owner can');
        T::eq(true, $s->claim('plain', 60));
        $s->release('plain');
        T::eq(false, $s->has('plain'), 'an unowned claim is released by name as before');
    } finally {
        SharedState::$apcuFake = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
});

T::test('W11A item 2: an evict still in flight in one worker is not started again by another after dedupeSeconds (owned in-flight claim, every kind)', static function (): void {
    $dir = sys_get_temp_dir() . '/xdefend-contain-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $fake = new XdFakeApcu();
    SharedState::$apcuFake = $fake;
    try {
        $calls = [];
        $errs = [];
        xcScheduled(static function () use (&$calls, &$errs, $dir, $fake): void {
            $a = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
            $a->decide(xcReq('203.0.113.60', '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME)); // taken, still running
            foreach (array_keys($fake->data) as $k) {
                if (strpos($k, ':c:dd:evict:') !== false) {
                    unset($fake->data[$k]); // dedupeSeconds passed; worker A's evict is still running
                }
            }
            $b = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
            $b->decide(xcReq('203.0.113.61', '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME));
            $b->runContain();
            T::eq([], xcKinds($calls), 'worker B does not start a second evict of the same identity');
            T::eq(1, $b->contain()['hooks']['deduped'], 'counted deduped');
            T::eq(0, $b->contain()['hooks']['rearmed'], 'the rearmed key is in the stats (same shape as every port)');
            $a->runContain();
            T::eq(['evict'], xcKinds($calls), 'worker A ran its evict');
            T::eq([], array_values(array_filter(array_keys($fake->data), static fn ($k) => strpos($k, ':c:rot:evict:') !== false)), 'its in-flight claim is freed when it ends');
        });
    } finally {
        SharedState::$apcuFake = null;
    }
});

/** a fake APCu with callbacks: onFetch($k) after a fetch (before its value is returned), onAdd($k) before an add, onDelete($k) after a delete */
final class XcHookApcu
{
    public XdFakeApcu $in;
    public $onFetch = null;
    public $onAdd = null;
    public $onDelete = null;

    public function __construct()
    {
        $this->in = new XdFakeApcu();
    }

    public function fetch(string $k)
    {
        $v = $this->in->fetch($k);
        if ($this->onFetch !== null) {
            ($this->onFetch)($k);
        }
        return $v;
    }

    public function store(string $k, $v, int $ttl): bool
    {
        return $this->in->store($k, $v, $ttl);
    }

    public function add(string $k, $v, int $ttl): bool
    {
        if ($this->onAdd !== null) {
            ($this->onAdd)($k);
        }
        return $this->in->add($k, $v, $ttl);
    }

    public function delete(string $k): bool
    {
        $r = $this->in->delete($k);
        if ($this->onDelete !== null) {
            ($this->onDelete)($k);
        }
        return $r;
    }

    public function inc(string $k, int $ttl)
    {
        return $this->in->inc($k, $ttl);
    }
}

/** runs $fn($fake, $pool) with a hooked fake APCu and a pool option, cleaned up after */
function xcPool(callable $fn): void
{
    $dir = sys_get_temp_dir() . '/xdefend-w11a4-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    $fake = new XcHookApcu();
    SharedState::$apcuFake = $fake;
    try {
        $fn($fake, ['sharedState' => ['backend' => 'apcu', 'dir' => $dir]]);
    } finally {
        SharedState::$apcuFake = null;
        foreach (glob($dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($dir);
    }
}

function xcCanaryReq(string $ip): array
{
    return xcReq($ip, '/x', ['authorization' => 'Bearer ' . XC_CANARY, 'cookie' => 'a=1']); // a canary: rotate only
}

T::test('W11A-4 (a): a successful rotate writes rotd BEFORE it frees rot (no gap for a second rotate)', static function (): void {
    xcPool(static function (XcHookApcu $fake, array $pool): void {
        $calls = [];
        $errs = [];
        $fired = false;
        $fake->onDelete = static function (string $k) use (&$fired, &$calls, &$errs, $pool, $fake): void {
            if ($fired || strpos($k, ':c:rot:rotate:') === false) {
                return;
            }
            $fired = true; // worker B, right after A freed its in-flight claim (A's hook ran past dedupeSeconds)
            foreach (array_keys($fake->in->data) as $d) {
                if (strpos($d, ':c:dd:rotate:') !== false) {
                    unset($fake->in->data[$d]);
                }
            }
            $b = xcGuard(xcTrap($calls), $errs, $pool);
            $b->decide(xcCanaryReq('198.51.100.81'));
            $b->runContain();
        };
        xcScheduled(static function () use (&$calls, &$errs, $pool): void {
            $a = xcGuard(xcTrap($calls), $errs, $pool);
            $a->decide(xcCanaryReq('198.51.100.80'));
            $a->runContain();
        });
        T::eq(true, $fired, 'A freed its claim');
        T::eq(['rotate'], xcKinds($calls), 'the key reference is rotated once, never again in the gap');
    });
});

T::test('W11A-4 (a): take() re-checks rotd after winning rot (rotated by another worker in between: deduped)', static function (): void {
    xcPool(static function (XcHookApcu $fake, array $pool): void {
        $calls = [];
        $errs = [];
        $adds = 0;
        $a = null;
        xcScheduled(static function () use (&$calls, &$errs, &$adds, &$a, $fake, $pool): void {
            $a = xcGuard(xcTrap($calls), $errs, $pool);
            $fake->onAdd = static function (string $k) use (&$adds, &$a, $fake): void {
                if (strpos($k, ':c:rot:rotate:') !== false && ++$adds === 2) {
                    $a->runContain(); // B checked rotd (none) and is about to claim rot: A rotates and finishes now
                    foreach (array_keys($fake->in->data) as $d) {
                        if (strpos($d, ':c:dd:rotate:') !== false) {
                            unset($fake->in->data[$d]); // past dedupeSeconds
                        }
                    }
                }
            };
            $a->decide(xcCanaryReq('198.51.100.82')); // A claims rot (add 1), queued
            $b = xcGuard(xcTrap($calls), $errs, $pool);
            $b->decide(xcCanaryReq('198.51.100.83')); // B: add 2
            $b->runContain();
            T::eq(1, $b->contain()['hooks']['deduped'], 'B counted deduped');
        });
        T::eq(2, $adds, 'B tried to claim after A started');
        T::eq(['rotate'], xcKinds($calls), 'rotated once');
        T::eq([], array_values(array_filter(array_keys($fake->in->data), static fn ($k) => strpos($k, ':c:rot:') !== false)), 'B released the claim it won');
    });
});

T::test('W11A-4 (c): the in-process hold expires after ROTATING_TTL (re-armed, counted, told); done() frees only its own hold', static function (): void {
    $t = 0.0;
    $errs = [];
    $c = null;
    $inSecond = null;
    $n = 0;
    $c = new Contain(['onEvict' => static function () use (&$t, &$c, &$inSecond, &$n): void {
        if (++$n === 1) { // the re-armed call (the stale one is skipped: superseded)
            $t += 11000; // past dedupeSeconds
            $inSecond = $c->take('evict', 'k');
        }
    }, 'dedupeSeconds' => 10, 'maxPerMinute' => 1000], static function ($e) use (&$errs): void {
        $errs[] = $e->getMessage();
    }, static function () use (&$t): float {
        return $t;
    }, null);
    xcScheduled(static function () use (&$t, $c, &$errs, &$inSecond, &$n): void {
        T::eq(true, $c->take('evict', 'k'));
        $c->queue('evict', 'k', [[], []]); // queued; this worker never calls run() for a long time
        $t = 11000.0;
        T::eq(false, $c->take('evict', 'k'), 'held while it is younger than ROTATING_TTL (dedupe past)');
        $t = Contain::ROTATING_TTL * 1000 + 1.0;
        T::eq(true, $c->take('evict', 'k'), 'a hold older than ROTATING_TTL is stale: started again');
        $c->queue('evict', 'k', [[], []]);
        T::eq(1, $c->stats()['rearmed'], 'counted rearmed');
        T::eq(1, count(array_filter($errs, static fn ($m) => strpos($m, 'has not returned after 600 s; started again') !== false)), 'told');
        T::eq(1, $c->run(), 'only the newer call runs (the stale queued one is superseded)');
        T::eq(false, $inSecond, "the stale call's skip left the newer call's hold in place");
        T::eq(1, $n);
    });
});

T::test('W11A-4 (c): without a store a re-armed rotate never runs twice (the stale queued call is superseded)', static function (): void {
    $t = 0.0;
    $rotates = 0;
    $c = new Contain(['onRotate' => static function () use (&$rotates): void {
        $rotates++;
    }, 'dedupeSeconds' => 10, 'maxPerMinute' => 1000], static function (): void {
    }, static function () use (&$t): float {
        return $t;
    }, null);
    xcScheduled(static function () use (&$t, $c): void {
        T::eq(true, $c->take('rotate', 'stripe-live'));
        $c->queue('rotate', 'stripe-live', ['stripe-live', []]);
        $t = Contain::ROTATING_TTL * 1000 + 1.0;
        T::eq(true, $c->take('rotate', 'stripe-live'), 're-armed');
        $c->queue('rotate', 'stripe-live', ['stripe-live', []]);
        $c->run();
    });
    T::eq(1, $rotates, 'the key reference is rotated once');
    T::eq(1, $c->stats()['deduped'], 'the superseded call counted deduped');
});

T::test('W11A-4 (b): a queued evict holds its key QUEUED_TTL only (extended at start); suppression past dedupe is told; a claim lost while queued is not run', static function (): void {
    xcPool(static function (XcHookApcu $fake, array $pool): void {
        $calls = [];
        $errs = [];
        $ttlOf = static function (string $part) use ($fake): array {
            $out = [];
            foreach ($fake->in->ttls as $k => $ttl) {
                if (strpos($k, $part) !== false && array_key_exists($k, $fake->in->data)) {
                    $out[] = $ttl;
                }
            }
            return $out;
        };
        $expire = static function (int $below) use ($fake): void { // time passes: entries with a shorter TTL are gone
            foreach ($fake->in->ttls as $k => $ttl) {
                if (strpos($k, ':c:') !== false && $ttl > 0 && $ttl < $below) {
                    unset($fake->in->data[$k]);
                }
            }
        };
        $msgs = static function () use (&$errs): int {
            return count(array_filter($errs, static fn ($e) => strpos($e->getMessage(), 'still in flight in another worker') !== false));
        };
        $req = static fn (string $ip): array => xcReq($ip, '/admin/backup.zip', ['x-user' => 'u1'] + XC_SAME);
        $inHook = [];
        xcScheduled(static function () use (&$calls, &$errs, &$inHook, $pool, $ttlOf, $expire, $msgs, $req): void {
            $a = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, $pool);
            $a->decide($req('203.0.113.70')); // queued in worker A, never started (yet)
            T::eq([Contain::QUEUED_TTL], $ttlOf(':c:rot:evict:'), 'a queued evict holds its key QUEUED_TTL');
            $expire(Contain::ROTATING_TTL); // QUEUED_TTL passed
            $trapB = xcTrap($calls, ['isolateOnRoute' => [], 'onEvict' => static function ($who) use (&$calls, &$errs, &$inHook, $a, $pool, $ttlOf, $expire, $msgs, $req): void {
                $calls[] = ['evict', $who, null];
                $inHook['ttl'] = $ttlOf(':c:rot:evict:');
                $expire(Contain::ROTATING_TTL); // dedupeSeconds passed, B still running
                $c = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs, $pool);
                $c->decide($req('203.0.113.72'));
                $inHook['takeMsgs'] = $msgs();
                $inHook['aRan'] = $a->runContain(); // A's queued call finds B holding the key
                $inHook['startMsgs'] = $msgs();
                $inHook['aDeduped'] = $a->contain()['hooks']['deduped'];
            }]);
            $b = xcGuard($trapB, $errs, $pool);
            $b->decide($req('203.0.113.71'));
            $b->runContain();
        });
        T::eq(['evict'], xcKinds($calls), 'B (the hit after QUEUED_TTL) evicted; C and A did not start a second one');
        T::eq([Contain::ROTATING_TTL], $inHook['ttl'] ?? null, 'extended to ROTATING_TTL when the hook started');
        T::eq(1, $inHook['takeMsgs'] ?? null, 'C suppressed past dedupeSeconds by an in-flight claim: told');
        T::eq(0, $inHook['aRan'] ?? null, "A's queued call was not run (another worker holds the key now)");
        T::eq(2, $inHook['startMsgs'] ?? null, 'told');
        T::eq(1, $inHook['aDeduped'] ?? null, 'counted deduped');
        T::eq([], $ttlOf(':c:rot:evict:'), 'no claim left');
    });
});

T::test('W11A-4 (d): an owned release is atomic (a claim taken in the gap after the owner check is never freed by the old owner)', static function (): void {
    xcPool(static function (XcHookApcu $fake, array $pool): void {
        $s = SharedState::fromOption($pool['sharedState'] + ['namespace' => 'atom']);
        T::eq(true, $s->claim('rot:x', 600, 'owner-a'));
        $bGot = null;
        $fake->onFetch = static function (string $k) use (&$bGot, $fake, $s): void {
            if ($bGot !== null || strpos($k, ':c:rot:x') === false) {
                return;
            }
            unset($fake->in->data[$k]); // A's claim expires right after A's owner check...
            $bGot = $s->claim('rot:x', 600, 'owner-b'); // ...and worker B claims the name
        };
        $s->release('rot:x', 'owner-a');
        T::ok($bGot !== null, 'B tried in the gap');
        T::ok(!$bGot || $s->has('rot:x'), "B's claim is either refused (the name is locked) or still held");
        $fake->onFetch = null;
        T::eq(true, $s->claim('rot:x', 600, 'owner-c'), 'free again after the release');
    });
});

T::test('W11A-4 (d): tarpit slot claims carry an owner token (a wait stalled past its TTL never frees the slot another worker took)', static function (): void {
    xcPool(static function (XcHookApcu $fake, array $pool): void {
        $calls = [];
        $errs = [];
        $retaken = [];
        Contain::$sleeper = static function () use ($fake, &$retaken): void {
            foreach (array_keys($fake->in->data) as $k) {
                if (strpos($k, ':c:tps:') !== false || strpos($k, ':c:tpn:') !== false) {
                    $fake->in->data[$k] = 'other-worker'; // this wait stalled past its TTL; another worker took the slots
                    $retaken[] = $k;
                }
            }
        };
        try {
            $g = xcGuard(xcTrap($calls, ['tarpit' => ['delayMs' => 5]]), $errs, $pool);
            T::eq(true, $g->tarpit('198.51.100.90'), 'waited');
        } finally {
            Contain::$sleeper = null;
        }
        T::eq(2, count($retaken), 'a source claim and a slot claim');
        foreach ($retaken as $k) {
            T::eq('other-worker', $fake->in->data[$k] ?? null, 'the other worker keeps its claim');
        }
    });
});

T::test('W11A-4 (e): ONE after-response registration per process, for every guard (a guard built per request: Octane / RoadRunner)', static function (): void {
    $calls = [];
    $errs = [];
    $runs = xcScheduled(static function () use (&$calls, &$errs): void {
        for ($i = 0; $i < 3; $i++) { // a fresh guard per request, never runContain(): the runner at exit serves them all
            $g = xcGuard(xcTrap($calls, ['isolateOnRoute' => []]), $errs);
            $g->decide(xcReq('203.0.113.9' . $i, '/admin/backup.zip', ['x-user' => 'p' . $i] + XC_SAME));
        }
        unset($g); // a guard dropped by the app keeps its waiting calls until they run
        gc_collect_cycles();
    });
    T::eq(1, count($runs), 'one shutdown function in the process, never one per guard');
    $runs[0]();
    T::eq(['evict', 'evict', 'evict'], xcKinds($calls), 'every guard\'s waiting call ran');
    $runs[0]();
    T::eq(3, count($calls), 'nothing runs twice');
});

T::test('W11A-5 (b) (AUTO-SEC-W11A item 15): a re-arm refused at a full queue never leaves the queued call of that key run zero times', static function (): void {
    $t = 0.0;
    $ran = [];
    $c = new Contain(['onEvict' => static function ($ids) use (&$ran): void {
        $ran[] = $ids['sessionId'];
    }, 'dedupeSeconds' => 10, 'maxPerMinute' => 1000], static function (): void {
    }, static function () use (&$t): float {
        return $t;
    }, null);
    xcScheduled(static function () use (&$t, $c): void {
        for ($i = 0; $i < Contain::PENDING_MAX; $i++) {
            T::eq(true, $c->take('evict', "k$i"));
            $c->queue('evict', "k$i", [['userId' => null, 'sessionId' => "k$i"], []]);
        }
        T::eq(Contain::PENDING_MAX, $c->stats()['pending']);
        $t = Contain::ROTATING_TTL * 1000 + 1.0;
        T::eq(true, $c->take('evict', 'k7'), 're-armed past ROTATING_TTL');
        $c->queue('evict', 'k7', [['userId' => null, 'sessionId' => 'k7'], []]); // refused: the queue is full
        T::eq(Contain::PENDING_MAX, $c->run());
    });
    T::eq(1, count(array_filter($ran, static fn ($s) => $s === 'k7')), "the queued call of k7 ran exactly once (never zero, never twice)");
    T::eq(Contain::PENDING_MAX, count($ran));
});

T::test('W11A-5 (c): contain stats carry per-kind alive and saturated in the same shape as every port', static function (): void {
    $c = new Contain(['onEvict' => static function (): void {
    }], static function (): void {
    }, static fn (): float => 0.0, null);
    $s = $c->stats();
    T::eq(['evict' => 0, 'rotate' => 0, 'isolate' => 0], $s['alive']);
    T::eq(false, $s['saturated']);
});
