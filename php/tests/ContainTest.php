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

T::test('contain: trap options are checked (slam is local-only, unknown names and non-callable hooks throw)', static function (): void {
    foreach ([['slam' => true], ['onEvict' => 'nope'], ['bogus' => 1]] as $t) {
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
        T::eq(['called' => 2, 'deduped' => 1, 'dropped' => 1, 'failed' => 0, 'pending' => 0], $g->contain()['hooks']);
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
