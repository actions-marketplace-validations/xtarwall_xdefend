<?php

declare(strict_types=1);

// Row 55 + AVAD L2/L3 in the PHP port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
// replayed on XDefend\IdentityList and Avad::toAvad, the response feed golden (feeds.js), the shared store (the list
// lives in one SharedState record so every PHP-FPM worker shares it), then the guard wiring: the list refused across
// guards, quarantine (own hook, own block mode, browser checks, honey read, real expiry), response events only after a
// hook succeeded.

use XDefend\Avad;
use XDefend\Contain;
use XDefend\DecoyGuard;
use XDefend\Feeds;
use XDefend\IdentityList;
use XDefend\XDefend;

function il_cases(): \stdClass
{
    static $c = null;
    // objects stay objects ({} is never read as a list), as JSON.parse reads them
    return $c ??= json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/avad-l2-l3-cases.json'), false, 512, JSON_THROW_ON_ERROR);
}

function il_replay(\stdClass $c, array $extra = []): void
{
    $start = il_cases()->startMs;
    $clock = $start;
    $lst = IdentityList::create(get_object_vars($c->options) + $extra + ['now' => static function () use (&$clock) {
        return $clock;
    }]);
    foreach ($c->steps as $i => $s) {
        $clock = $start + $s->at;
        $args = $s->args ?? [];
        switch ($s->op) {
            case 'add': $got = $lst->add(...$args); break;
            case 'has': $got = $lst->has(...$args); break;
            case 'remove': $got = $lst->remove(...$args); break;
            case 'size': $got = $lst->size(); break;
            case 'snapshot': $got = $lst->snapshot(); break;
            case 'expiresAt': $got = $lst->expiresAt(...$args); break;
            case 'load':
            case 'loadJson': // raw JSON text: an integer too large for a double decodes to INF, as in JavaScript
                try {
                    $got = $lst->load($s->op === 'load' ? $args[0] : json_decode($s->json, false, 512, JSON_THROW_ON_ERROR));
                } catch (\InvalidArgumentException $e) {
                    $got = 'throws';
                }
                break;
            case 'order': $got = $lst->applySignedOrder($s->body, $s->header); break;
            default: throw new \RuntimeException('unknown op ' . $s->op);
        }
        T::eq($s->expect, $got, "{$c->id} step $i ({$s->op})");
    }
    il_avad_mark($c->id);
}

/** records a shared vector this port replayed with the recorded answer, for scripts/avad-port.mjs (the AVAD L2/L3
 *  runner): one id per line in $XDEFEND_AVAD_REPORT; unset (every normal run): nothing is written */
function il_avad_mark(string $id): void
{
    $p = getenv('XDEFEND_AVAD_REPORT');
    if (is_string($p) && $p !== '' && file_put_contents($p, $id . "\n", FILE_APPEND | LOCK_EX) === false) {
        throw new \RuntimeException('XDEFEND_AVAD_REPORT not written');
    }
}

T::test('identity list: tokens', static function (): void {
    foreach (il_cases()->tokens as $t) {
        T::eq($t->accepted, IdentityList::isToken($t->token), json_encode($t->token));
    }
});

T::test('identity list: every sequence vector (snapshot / load / release / loadJson) as identity-list.js', static function (): void {
    T::ok(count(il_cases()->sequences) >= 17, 'the vector file is read whole');
    foreach (il_cases()->sequences as $c) {
        il_replay($c);
    }
});

T::test('identity list: every signed order vector as identity-list.js', static function (): void {
    T::ok(count(il_cases()->orders) >= 19, 'the vector file is read whole');
    foreach (il_cases()->orders as $c) {
        il_replay($c);
    }
});

T::test('identity list: response events map to AVAD class response (avad-l2-l3 vectors)', static function (): void {
    foreach (il_cases()->responses as $c) {
        $a = json_decode((string) json_encode($c), true);
        T::eq($a['avad'], Avad::toAvad($a['event'], $a['opts']), $c->id);
        T::eq(array_keys($a['avad']), array_keys(Avad::toAvad($a['event'], $a['opts'])), "key order: {$c->id}");
        il_avad_mark($c->id);
    }
});

T::test('identity list: response feed rows match the feeds.js golden', static function (): void {
    $raw = (string) file_get_contents(XDEFEND_REPO . '/python/tests/fixtures/response_feed_golden.json');
    $rows = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
    $objs = json_decode($raw, false, 512, JSON_THROW_ON_ERROR);
    T::ok(count($rows) >= 8, 'golden read whole');
    foreach ($rows as $i => $r) {
        $ev = $r['ev'];
        foreach (['ocsf' => 'toOcsf', 'ecs' => 'toEcs', 'siem' => 'toSiemEvent'] as $k => $fn) { // byte for byte, nested key order and {} included
            T::eq(json_encode($objs[$i]->$k, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), json_encode(Feeds::$fn($ev), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), "row $i $k bytes");
        }
        T::eq('high', Feeds::feedSeverity($ev), "row $i");
        T::eq($r['message'], Feeds::describeFeedEvent($ev), "row $i");
        foreach (['ocsf' => Feeds::toOcsf($ev), 'ecs' => Feeds::toEcs($ev), 'siem' => Feeds::toSiemEvent($ev)] as $k => $got) {
            T::eq($r[$k], $got, "row $i $k");
            T::eq(array_keys($r[$k]), array_keys($got), "row $i $k key order");
        }
    }
});

function il_sign(string $key, int $ts, string $body): string
{
    return "t=$ts,v1=" . hash_hmac('sha256', "$ts.$body", $key);
}

T::test('identity list: JSON and header traps match JavaScript', static function (): void {
    $key = 'test-order-key-not-a-secret-0001';
    $lst = IdentityList::create(['orgId' => 'org-1', 'orderKey' => $key]);
    $ts = time();
    foreach (['NaN', 'Infinity'] as $x) {
        $body = '{"orgId":"org-1","issuedAt":' . $ts . ',"identities":[],"x":' . $x . '}';
        T::eq(['ok' => false, 'reason' => 'bad_body'], $lst->applySignedOrder($body, il_sign($key, $ts, $body)), $x);
    }
    $body = '[{"orgId":"org-1"}]';
    T::eq(['ok' => false, 'reason' => 'wrong_org'], $lst->applySignedOrder($body, il_sign($key, $ts, $body)));
    $body = '{"orgId":"org-1","issuedAt":' . $ts . ',"identities":{}}';
    T::eq(['ok' => false, 'reason' => 'bad_body'], $lst->applySignedOrder($body, il_sign($key, $ts, $body)), 'identities {} is not a list');
    $body = '{"orgId":"org-1","issuedAt":' . $ts . ',"identities":[]}';
    T::eq(['ok' => true, 'applied' => 0], $lst->applySignedOrder($body, "\u{00A0}\u{FEFF}" . il_sign($key, $ts, $body) . "\u{3000}\f"), 'the JS whitespace set is trimmed');
    T::eq(['ok' => false, 'reason' => 'bad_signature'], $lst->applySignedOrder($body, il_sign($key, $ts + 1, $body) . "\0"), 'a NUL is not whitespace');
    // a forked worker's in-memory list takes a fresh origin unless one was given (AUTO-SEC 8; pcntl is not in php -n)
    $mem = IdentityList::create();
    $named = IdentityList::create(['originId' => 'worker-1']);
    $o0 = $mem->origin();
    foreach ([$mem, $named] as $x) {
        (new \ReflectionProperty($x, 'pid'))->setValue($x, -1);
    }
    T::ok($mem->origin() !== $o0, 'fresh origin after a fork');
    T::eq('worker-1', $named->origin());
    // a local catch never evicts a live console entry (AUTO-SEC 15)
    $start = 1767000000000;
    $full = IdentityList::create(['maxEntries' => 1, 'orgId' => 'org-1', 'orderKey' => $key, 'now' => static fn () => $start]);
    $ob = '{"orgId":"org-1","issuedAt":1767000000,"identities":[{"token":"' . str_repeat('b', 64) . '","ttlSeconds":60}]}';
    T::eq(['ok' => true, 'applied' => 1], $full->applySignedOrder($ob, il_sign($key, 1767000000, $ob)));
    T::ok(!$full->add(str_repeat('a', 64), 600) && $full->has(str_repeat('b', 64)));
    foreach ([['orderKey' => 'short'], ['originId' => 'bad origin'], ['orgId' => ''], ['bogus' => 1]] as $bad) {
        try {
            IdentityList::create($bad);
            T::ok(false, 'refused: ' . json_encode($bad));
        } catch (\InvalidArgumentException $e) {
            T::ok(true);
        }
    }
});

function il_dir(): string
{
    $d = sys_get_temp_dir() . '/xd-il-' . bin2hex(random_bytes(4));
    mkdir($d, 0700);
    return $d;
}

T::test('identity list: in the shared store every worker (a new object per request) sees the same list', static function (): void {
    $dir = il_dir();
    $opt = ['dir' => $dir, 'namespace' => 'il'];
    $a = IdentityList::create(['sharedState' => $opt]);
    T::eq('file', $a->sharedState());
    T::ok($a->add(str_repeat('a', 64), 600));
    $b = IdentityList::create(['sharedState' => $opt]); // the next request
    T::ok($b->has(str_repeat('a', 64)), 'a catch in one request is on the list in the next');
    T::eq($a->origin(), $b->origin(), 'one list per store: one origin');
    T::ok($b->remove(str_repeat('a', 64)));
    T::ok(!IdentityList::create(['sharedState' => $opt])->has(str_repeat('a', 64)), 'a release reaches every worker');
    // a signed order applied by one worker is the list for all, and its replay is refused in another
    $key = 'order-key-for-shared-store-test';
    $o = ['sharedState' => $opt, 'orgId' => 'org-s', 'orderKey' => $key];
    $ts = time();
    $body = json_encode(['orgId' => 'org-s', 'issuedAt' => $ts, 'identities' => [['token' => str_repeat('b', 64), 'ttlSeconds' => 600]]]);
    T::eq(['ok' => true, 'applied' => 1], IdentityList::create($o)->applySignedOrder($body, il_sign($key, $ts, $body)));
    T::ok(IdentityList::create($o)->has(str_repeat('b', 64)));
    T::eq(['ok' => false, 'reason' => 'replay'], IdentityList::create($o)->applySignedOrder($body, il_sign($key, $ts, $body)));
    // a full shared list (SHARED_MAX_ENTRIES tokens and as many releases) still fits its record and is written
    $errs = [];
    $full = IdentityList::create(['sharedState' => ['dir' => $dir, 'namespace' => 'full'], 'maxEntries' => 100000, 'onError' => static function (\Throwable $e) use (&$errs): void {
        $errs[] = $e->getMessage();
    }]);
    T::ok((bool) array_filter($errs, static fn ($m) => strpos($m, 'at most ' . IdentityList::SHARED_MAX_ENTRIES) !== false), 'lowered maxEntries is told');
    for ($i = 0; $i < IdentityList::SHARED_MAX_ENTRIES; $i++) {
        $full->remove(hash('sha256', "gone$i"));
    }
    for ($i = 0; $i <= IdentityList::SHARED_MAX_ENTRIES; $i++) {
        $full->add(hash('sha256', "t$i"), 604800);
    }
    $errs = array_filter($errs, static fn ($m) => strpos($m, 'at most') === false);
    T::eq([], array_values($errs), 'no store error at the cap');
    $again = IdentityList::create(['sharedState' => ['dir' => $dir, 'namespace' => 'full']]);
    T::eq(IdentityList::SHARED_MAX_ENTRIES, $again->size(), 'the cap is kept and the record written');
    T::ok($again->has(hash('sha256', 't' . IdentityList::SHARED_MAX_ENTRIES)), 'the newest catch made room');
    $t0 = hrtime(true);
    for ($i = 0; $i < 20; $i++) {
        $again->hasAny([hash('sha256', "t$i"), str_repeat('f', 64)]);
    }
    echo '     (one identity check on a full shared list: ' . round((hrtime(true) - $t0) / 20 / 1e6, 2) . " ms)\n";
    // the record lives as long as its latest entry (APCu TTL, AUTO-SEC 13)
    $rec = json_decode((string) file_get_contents(glob("$dir/*full*identity-list.json")[0] ?? glob("$dir/*identity-list.json")[0]), true);
    T::ok(($rec['x'] ?? 0) >= 86000, 'record TTL covers the latest expiry: ' . json_encode($rec['x'] ?? null));
    // an unusable record never throws into the guard: the list reads as empty (onError told)
    foreach (glob("$dir/*identity-list.json") ?: [] as $f) {
        file_put_contents($f, '{not json');
    }
    $told = [];
    $bad = IdentityList::create(['sharedState' => $opt, 'onError' => static function (\Throwable $e) use (&$told): void {
        $told[] = $e->getMessage();
    }]);
    T::ok(!$bad->has(str_repeat('b', 64)) && $told !== [], 'unusable record = empty, told');
    T::ok($bad->add(str_repeat('c', 64)), 'and the next write replaces it');
    T::ok(IdentityList::create(['sharedState' => $opt])->has(str_repeat('c', 64)));
});

// ---- guard wiring ----
const IL_SCRIPT = ['sec-fetch-site' => 'same-origin', 'sec-fetch-mode' => 'cors', 'sec-fetch-dest' => 'empty'];

function il_h(string $v): string
{
    return hash_hmac('sha256', $v, 'id-key-for-tests');
}

function il_sess(): callable
{
    return static function (array $info): ?array {
        $s = $info['headers']['x-session'] ?? null;
        return $s !== null ? ['kind' => 'session', 'hash' => il_h($s), 'hash_key_id' => 'k1'] : null;
    };
}

function il_idof(): callable
{
    return static fn (array $info): ?string => isset($info['headers']['x-session']) ? il_h($info['headers']['x-session']) : null;
}

function il_guard(array $o = []): XDefend
{
    $d = DecoyGuard::create(['routes' => [['decoyId' => 'old-admin', 'path' => '/admin-old']], 'records' => [['decoyId' => 'honey-user', 'ref' => 'user:9999']]]);
    return XDefend::create($o + ['mode' => 'block', 'decoys' => $d, 'hints' => false, 'sharedState' => false]);
}

function il_hit(string $s, string $ip, array $h = IL_SCRIPT): array
{
    return ['method' => 'GET', 'url' => '/admin-old', 'headers' => $h + ['x-session' => $s], 'ip' => $ip];
}

T::test('identity list: guard off by default, misconfiguration refused', static function (): void {
    $lst = IdentityList::create();
    foreach ([['identityList' => new \stdClass()], ['quarantine' => true], ['quarantine' => true, 'identityList' => $lst],
        ['quarantine' => true, 'identityList' => $lst, 'eventIdentity' => il_sess()]] as $bad) {
        try {
            XDefend::create($bad);
            T::ok(false, 'refused: ' . implode(',', array_keys($bad)));
        } catch (\InvalidArgumentException $e) {
            T::ok(true);
        }
    }
    il_guard(['identityList' => $lst, 'identityOf' => il_idof()])->decide(il_hit('A', '198.51.100.1'));
    T::eq(0, $lst->size(), 'no quarantine without quarantine => true');
});

T::test('identity list: guard quarantines, another guard refuses, observe records, a release lets go', static function (): void {
    $lst = IdentityList::create(['originId' => 'app']);
    $events = [];
    $app = il_guard(['identityList' => $lst, 'identityOf' => il_idof(), 'quarantine' => ['seconds' => 600], 'quarantineIdentity' => il_sess(),
        'onEvent' => static function (array $e) use (&$events): void {
            $events[] = $e;
        }]);
    $d = $app->decide(il_hit('A', '198.51.100.2'));
    T::ok($d['respond']['status'] >= 400);
    T::ok($lst->has(il_h('A')));
    $q = array_values(array_filter($events, static fn ($e) => $e['type'] === 'response' && $e['action'] === 'identity_quarantine'));
    T::eq(1, count($q));
    T::eq(il_h('A'), $q[0]['identity']['hash']);
    T::eq($lst->expiresAt(il_h('A')), $q[0]['expires']);
    T::eq('response', Avad::toAvad($q[0])['class']);
    $req = static fn (string $s): array => ['method' => 'GET', 'url' => '/account', 'headers' => ['x-session' => $s], 'ip' => '198.51.100.3'];
    $other = XDefend::create(['mode' => 'block', 'identityList' => $lst, 'identityOf' => il_idof(), 'hints' => false, 'sharedState' => false]);
    T::eq('identity.denied', $other->decide($req('A'))['rule']);
    T::ok(($other->decide($req('B'))['rule'] ?? null) !== 'identity.denied');
    $obs = XDefend::create(['mode' => 'observe', 'identityList' => $lst, 'identityOf' => il_idof(), 'hints' => false, 'sharedState' => false]);
    T::ok(($obs->decide($req('A'))['respond'] ?? null) === null);
    $lst->remove(il_h('A'));
    T::ok(($other->decide($req('A'))['rule'] ?? null) !== 'identity.denied', 'released');
    // the restart cache: same origin only
    $far = IdentityList::create(['originId' => 'far']);
    try {
        $far->load($lst->snapshot());
        T::ok(false, 'a peer snapshot is refused');
    } catch (\InvalidArgumentException $e) {
        T::ok(strpos($e->getMessage(), 'own snapshot') !== false);
    }
});

T::test('identity list: a list that throws fails open', static function (): void {
    $bad = new class {
        public function has($t): bool
        {
            throw new \RuntimeException('down');
        }
    };
    $errs = [];
    $g = XDefend::create(['mode' => 'block', 'identityList' => $bad, 'identityOf' => il_idof(), 'hints' => false, 'sharedState' => false,
        'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
    T::ok(($g->decide(['method' => 'GET', 'url' => '/x', 'headers' => ['x-session' => 'A'], 'ip' => '198.51.100.30'])['respond'] ?? null) === null);
    T::ok(in_array('down', $errs, true));
});

T::test('identity list: quarantine needs the local block mode and allowBlock', static function (): void {
    $lst = IdentityList::create();
    foreach ([['mode' => 'observe'], ['allowBlock' => false]] as $o) {
        $errs = [];
        $g = il_guard($o + ['identityList' => $lst, 'quarantine' => true, 'quarantineIdentity' => il_sess(), 'onError' => static function (\Throwable $e) use (&$errs): void {
            $errs[] = $e->getMessage();
        }]);
        T::ok((bool) array_filter($errs, static fn ($m) => strpos($m, 'quarantine is configured but off') !== false), json_encode($o));
        $g->decide(il_hit('A', '198.51.100.4'));
        T::eq(0, $lst->size());
    }
});

T::test('identity list: quarantine uses its own hook and the browser checks', static function (): void {
    $lst = IdentityList::create();
    $named = static fn (array $i): array => ['kind' => 'user', 'hash' => il_h('user:' . $i['headers']['x-user']), 'hash_key_id' => 'k1'];
    $verified = static fn (array $i): array => ['kind' => 'session', 'hash' => il_h('sess:' . $i['headers']['x-session']), 'hash_key_id' => 'k1'];
    il_guard(['identityList' => $lst, 'eventIdentity' => $named, 'quarantine' => true, 'quarantineIdentity' => $verified])
        ->decide(il_hit('attacker', '198.51.100.5', IL_SCRIPT + ['x-user' => 'victim']));
    T::ok(!$lst->has(il_h('user:victim')) && $lst->has(il_h('sess:attacker')));
    $lst2 = IdentityList::create();
    il_guard(['identityList' => $lst2, 'quarantine' => true, 'quarantineIdentity' => il_sess()])
        ->decide(il_hit('V', '198.51.100.6', ['sec-fetch-site' => 'cross-site', 'sec-fetch-mode' => 'navigate']));
    T::eq(0, $lst2->size(), 'a cross-site navigation never quarantines');
    $errs = [];
    il_guard(['identityList' => $lst2, 'quarantine' => true, 'quarantineIdentity' => static fn ($i) => il_h('x'), 'onError' => static function (\Throwable $e) use (&$errs): void {
        $errs[] = $e->getMessage();
    }])->decide(il_hit('W', '198.51.100.7'));
    T::eq(0, $lst2->size());
    T::ok((bool) array_filter($errs, static fn ($m) => strpos($m, 'quarantineIdentity must return') !== false));
});

T::test('identity list: honey read quarantines in block mode only; expiry is the list\'s', static function (): void {
    $lst = IdentityList::create(['maxTtlSeconds' => 600]);
    $events = [];
    $g = il_guard(['identityList' => $lst, 'quarantine' => ['seconds' => 86400], 'quarantineIdentity' => il_sess(), 'onEvent' => static function (array $e) use (&$events): void {
        $events[] = $e;
    }]);
    $info = ['method' => 'GET', 'url' => '/api/users/9999', 'headers' => IL_SCRIPT + ['x-session' => 'reader'], 'ip' => '198.51.100.8'];
    $t0 = microtime(true) * 1000;
    T::eq('honey-user', $g->honeyRead('user:9999', $info)['decoyId']);
    T::ok($lst->has(il_h('reader')));
    $q = array_values(array_filter($events, static fn ($e) => ($e['action'] ?? null) === 'identity_quarantine'))[0];
    T::ok($q['expires'] >= $t0 + 599000 && $q['expires'] <= microtime(true) * 1000 + 600000, 'capped by the list');
    $lst2 = IdentityList::create();
    il_guard(['mode' => 'observe', 'identityList' => $lst2, 'quarantine' => true, 'quarantineIdentity' => il_sess(), 'onError' => static function (): void {
    }])->honeyRead('user:9999', $info);
    T::eq(0, $lst2->size());
});

T::test('identity list: a response event only after the hook succeeded', static function (): void {
    $canary = 'ck_test_canary_value_789';
    foreach (['ok', 'throws'] as $label) {
        Contain::resetForTests();
        $runs = [];
        Contain::$scheduler = static function (callable $r) use (&$runs): void {
            $runs[] = $r;
        };
        $d = DecoyGuard::create(['canaries' => [['decoyId' => 'key', 'sha256' => DecoyGuard::canarySha256($canary)]]]);
        $events = [];
        $g = XDefend::create(['mode' => 'block', 'contain' => true, 'decoys' => $d, 'hints' => false, 'sharedState' => false,
            'onEvent' => static function (array $e) use (&$events): void {
                $events[] = $e;
            }, 'onError' => static function (): void {
            },
            'trap' => ['keys' => ['key' => 'stripe-live'], 'allowUnshared' => true, 'onRotate' => static function () use ($label): void {
                if ($label === 'throws') {
                    throw new \RuntimeException('rotate down');
                }
            }]]);
        $g->decide(['method' => 'GET', 'url' => '/v1/x', 'headers' => ['authorization' => 'Bearer ' . $canary], 'ip' => '198.51.100.20']);
        foreach ($runs as $r) {
            $r();
        }
        Contain::$scheduler = null;
        Contain::resetForTests();
        $resp = array_values(array_filter($events, static fn ($e) => $e['type'] === 'response'));
        if ($label === 'ok') {
            T::eq(['key_rotate'], array_column($resp, 'action'));
            T::eq('response.key_rotate', Avad::toAvad($resp[0])['signal']);
        } else {
            T::eq([], $resp);
        }
    }
});

T::test('identity list: the APCu backend shares the list too (CI php-apcu job)', static function (): void {
    if (!function_exists('apcu_enabled') || !apcu_enabled()) {
        if (getenv('XDEFEND_REQUIRE_APCU') === '1') {
            T::ok(false, 'APCu required but not loaded');
        }
        echo "     (skipped: APCu not loaded with apc.enable_cli=1)\n";
        return;
    }
    $opt = ['backend' => 'apcu', 'dir' => il_dir(), 'namespace' => 'il-apcu'];
    $a = IdentityList::create(['sharedState' => $opt]);
    T::eq('apcu', $a->sharedState());
    T::ok($a->add(str_repeat('e', 64), 600));
    T::ok(IdentityList::create(['sharedState' => $opt])->has(str_repeat('e', 64)));
    T::ok(IdentityList::create(['sharedState' => $opt])->remove(str_repeat('e', 64)));
    T::ok(!IdentityList::create(['sharedState' => $opt])->has(str_repeat('e', 64)));
});

// ---- W13M-3b-F (review of PR #128) ----

T::test('identity list: a write the store did not keep is reported (record lock held: add false, remove null, no quarantine event)', static function (): void {
    $dir = il_dir();
    $opt = ['dir' => $dir, 'namespace' => 'lk'];
    $errs = [];
    $l = IdentityList::create(['sharedState' => $opt, 'onError' => static function (\Throwable $e) use (&$errs): void {
        $errs[] = $e->getMessage();
    }]);
    T::ok($l->add(str_repeat('a', 64), 600), 'seed (makes the record and its lock file)');
    $lock = glob("$dir/*identity-list.lock")[0] ?? null;
    T::ok(is_string($lock), 'record lock file');
    $h = fopen((string) $lock, 'c');
    T::ok(flock($h, LOCK_EX | LOCK_NB), 'another worker holds the record lock');
    try {
        T::eq(false, $l->add(str_repeat('b', 64), 600), 'add the store did not keep = false');
        T::eq(null, $l->remove(str_repeat('a', 64)), 'remove the store did not keep = null (not false: not-listed)');
        T::eq(false, $l->remove(str_repeat('d', 64)) === false, 'and never reads as not-listed');
        T::ok($errs !== [], 'onError told');
        $ev = [];
        $g = il_guard(['identityList' => IdentityList::create(['sharedState' => $opt]), 'quarantine' => true,
            'quarantineIdentity' => static fn (array $i): array => ['kind' => 'session', 'hash' => str_repeat('c', 64), 'hash_key_id' => 'k1'],
            'onEvent' => static function (array $e) use (&$ev): void {
                $ev[] = $e['type'] . ':' . ($e['action'] ?? '');
            }, 'onError' => static function (): void {
            }]);
        $g->decide(['method' => 'GET', 'url' => '/admin-old', 'ip' => '203.0.113.9', 'headers' => IL_SCRIPT]);
        T::eq([], array_values(array_filter($ev, static fn ($x) => strpos($x, 'response:') === 0)), 'no identity_quarantine for a catch the store did not keep');
    } finally {
        flock($h, LOCK_UN);
        fclose($h);
    }
    $fresh = IdentityList::create(['sharedState' => $opt]);
    T::ok(!$fresh->has(str_repeat('b', 64)) && !$fresh->has(str_repeat('c', 64)), 'nothing kept');
    T::ok($fresh->has(str_repeat('a', 64)), 'the failed release left it listed for every worker (and said so)');
    T::eq(true, $fresh->remove(str_repeat('a', 64)));
    T::eq(false, $fresh->remove(str_repeat('a', 64)), 'not listed = false');
});

T::test('identity list: the order key never shows (print_r, var_dump, a thrown create)', static function (): void {
    $key = 'order-key-SECRET-never-printed';
    $l = IdentityList::create(['orgId' => 'org-1', 'orderKey' => $key, 'originId' => 'w1']);
    T::ok(strpos(print_r($l, true), $key) === false, 'print_r');
    ob_start();
    var_dump($l);
    $d = (string) ob_get_clean();
    T::ok(strpos($d, $key) === false && strpos($d, 'w1') !== false, 'var_dump shows the origin, not the key');
    $old = ini_get('zend.exception_ignore_args');
    ini_set('zend.exception_ignore_args', '0');
    try {
        IdentityList::create(['orgId' => 'org-1', 'orderKey' => $key, 'originId' => 'bad origin']);
        T::ok(false, 'refused');
    } catch (\InvalidArgumentException $e) {
        T::ok(strpos(print_r($e->getTrace(), true), $key) === false, 'trace args hide the key');
        T::ok(strpos((string) $e, $key) === false);
    } finally {
        ini_set('zend.exception_ignore_args', (string) $old);
    }
});

T::test('identity list: a console order making room evicts local-only entries soonest first (AUTO-SEC 18)', static function (): void {
    $key = 'order-key-for-room-test-123';
    $start = 1767000000000;
    $l = IdentityList::create(['maxEntries' => 3, 'orgId' => 'org-1', 'orderKey' => $key, 'now' => static fn () => $start]);
    foreach (['a' => 3600, 'b' => 3000, 'c' => 2400] as $k => $ttl) {
        T::ok($l->add(str_repeat($k, 64), $ttl));
    }
    $body = '{"orgId":"org-1","issuedAt":1767000000,"identities":[{"token":"' . str_repeat('e', 64) . '","ttlSeconds":60},{"token":"'
        . str_repeat('f', 64) . '","ttlSeconds":60},{"token":"' . str_repeat('f', 64) . '","ttlSeconds":60}]}';
    T::eq(['ok' => true, 'applied' => 2], $l->applySignedOrder($body, il_sign($key, 1767000000, $body)), 'applied = tokens on the list');
    T::ok($l->has(str_repeat('e', 64)) && $l->has(str_repeat('f', 64)), 'both order tokens held (one never pushes out the other)');
    T::ok($l->has(str_repeat('a', 64)) && !$l->has(str_repeat('b', 64)) && !$l->has(str_repeat('c', 64)), 'the soonest locals made room');
});

T::test('identity list: after an order the record outlives the longest cached order entry (maxTtlSeconds)', static function (): void {
    $dir = il_dir();
    $key = 'order-key-for-record-ttl-test';
    $l = IdentityList::create(['sharedState' => ['dir' => $dir, 'namespace' => 'ttl'], 'maxTtlSeconds' => 7200, 'orgId' => 'org-1', 'orderKey' => $key]);
    $ts = time();
    $body = json_encode(['orgId' => 'org-1', 'issuedAt' => $ts, 'identities' => []]);
    T::eq(['ok' => true, 'applied' => 0], $l->applySignedOrder($body, il_sign($key, $ts, $body)));
    $rec = json_decode((string) file_get_contents(glob("$dir/*identity-list.json")[0]), true);
    T::ok(($rec['x'] ?? 0) >= 7200, 'x: ' . json_encode($rec['x'] ?? null));
});

// AUTO-SEC-W13M 22 (REVIEW-XD-PR130, as guard.js): evict and isolate used no keyed identity, so their response events
// carry none; identity_quarantine names quarantineIdentity's token; eventIdentity's telemetry hash never rides a response
T::test('identity list: response events carry only the verified identity the action used, never eventIdentity\'s', static function (): void {
    Contain::resetForTests();
    $runs = [];
    Contain::$scheduler = static function (callable $r) use (&$runs): void {
        $runs[] = $r;
    };
    $events = [];
    $isolated = [];
    $evicted = [];
    $named = static fn (array $info): array => ['kind' => 'user', 'hash' => str_repeat('e', 64), 'hash_key_id' => 'k1'];
    $verified = static fn (array $info): array => ['kind' => 'session', 'hash' => str_repeat('f', 64), 'hash_key_id' => 'k1'];
    $g = il_guard(['contain' => true, 'identityList' => IdentityList::create(), 'eventIdentity' => $named, 'quarantine' => true, 'quarantineIdentity' => $verified,
        'onEvent' => static function (array $e) use (&$events): void {
            $events[] = $e;
        }, 'onError' => static function (): void {
        },
        'trap' => ['allowUnshared' => true, 'components' => ['old-admin' => 'admin-panel'], 'isolateOnRoute' => ['old-admin'],
            'identify' => static fn ($r) => ['userId' => null, 'sessionId' => $r['headers']['x-session'] ?? null],
            'onIsolate' => static function ($c) use (&$isolated): void {
                $isolated[] = $c;
            },
            'onEvict' => static function ($who) use (&$evicted): void {
                $evicted[] = $who['sessionId'] ?? null;
            }]]);
    $g->decide(il_hit('B', '198.51.100.13'));
    foreach ($runs as $r) {
        $r();
    }
    Contain::$scheduler = null;
    Contain::resetForTests();
    T::eq(['admin-panel'], $isolated);
    T::eq(['B'], $evicted);
    $resp = array_values(array_filter($events, static fn ($e) => $e['type'] === 'response'));
    $acts = array_map(static fn ($e) => $e['action'], $resp);
    sort($acts);
    T::eq(['component_isolate', 'identity_quarantine', 'session_kill'], $acts);
    foreach ($resp as $e) {
        if ($e['action'] === 'identity_quarantine') {
            T::eq(str_repeat('f', 64), $e['identity']['hash']);
        } else {
            T::ok(!array_key_exists('identity', $e), $e['action'] . ' carries no identity');
        }
    }
    $hit = array_values(array_filter($events, static fn ($e) => $e['type'] === 'decoy_hit'));
    T::eq(str_repeat('e', 64), $hit[0]['identity']['hash'], 'the non-response events keep the opt-in telemetry identity');
});

