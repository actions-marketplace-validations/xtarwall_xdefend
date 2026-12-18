<?php

declare(strict_types=1);

// The opt-in identity deny-list (default OFF) and the hashIdentity helper (src/Identity.php), ported from
// test/defend-identity.test.js. The guard does no crypto and never sees a raw identity: identityOf returns opaque
// token(s), the deny-list holds opaque tokens, a match answers 403 in block mode / records in observe mode, it is never
// rate-limit-counted, and a throwing identityOf fails OPEN. hashIdentity (identity.js / src/Identity.php, not used by the
// guard's hot path) is HMAC-SHA-256; here it is checked byte-for-byte against the stdlib hash_hmac. The F3-hardened
// behaviours are preserved: the examined-count bound (IDENTITY_SCAN_CAP = 1024, guard.js:192), the truncation-bypass
// fix, fail-loud on a bad denyList, and identity_denied delivered via onEvent ONLY (no network path exists in the PHP
// port at all, so it is local by construction).
//
// Not 1:1 with the JS tests (documented): the PHP guard is local-only (no reporter), so the JS reporter-mode assertions
// drop to "nothing is logged"; and PHP has NO async/threads, so identityOf is SYNCHRONOUS. The JS async "hung" / "slow
// resolve after the timeout" / "rejecting async" cases do NOT port: there is no timeout race because identityOf is
// called synchronously (the operator must keep it fast). identityTimeoutMs is accepted and clamped for PARITY but is
// never used. A throwing identityOf still fails OPEN, which does port.

use XDefend\Identity;
use XDefend\XDefend;
use XDefend\Globals;

const IDENT_EVENT_KEYS = ['action', 'asn', 'country', 'ip', 'method', 'path', 'ref', 'ruleId', 'timestamp', 'type', 'userAgent'];
const IDENT_SECRET = 's3cr3t-key';

function ident_token(string $v): string
{
    return hash_hmac('sha256', $v, IDENT_SECRET);
}

function ident_req(string $ip, string $url = '/', string $method = 'GET'): array
{
    return ['method' => $method, 'url' => $url, 'headers' => ['user-agent' => 'ua/1'], 'ip' => $ip];
}

T::test('identity: default off — no denyList, empty denyList, or no identityOf = no-op; identityOf never called', static function (): void {
    $calls = 0;
    $spy = static function ($info) use (&$calls) { $calls++; return 'x'; };
    $g1 = XDefend::create(['mode' => 'block', 'identityOf' => $spy]);                 // no denyList
    $g2 = XDefend::create(['mode' => 'block', 'identityOf' => $spy, 'denyList' => []]); // empty denyList
    $g3 = XDefend::create(['mode' => 'block', 'denyList' => ['x']]);                   // no identityOf
    T::eq(null, $g1->decide(ident_req('203.0.113.1'))['respond']);
    T::eq(null, $g2->decide(ident_req('203.0.113.2'))['respond']);
    T::eq(null, $g3->decide(ident_req('203.0.113.3'))['respond']);
    T::eq(0, $calls, 'identityOf is never called while the feature is off');
});

T::test('identity: block mode — a token on the deny-list answers 403 (rule identity.denied); others/absent pass', static function (): void {
    $bad = ident_token('sess-leaked');
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$bad],
        'identityOf' => static fn ($info) => isset($info['headers']['x-sess']) ? ident_token($info['headers']['x-sess']) : null]);
    $d1 = $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-sess' => 'sess-leaked'], 'ip' => '203.0.113.4']);
    T::eq(403, $d1['respond']['status']);
    T::eq('identity.denied', $d1['rule']);
    T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-sess' => 'sess-ok'], 'ip' => '203.0.113.5'])['respond']);
    T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '203.0.113.6'])['respond']);
});

T::test('identity: observe mode — a hit is recorded via onEvent ONLY, never blocked; minimal fields, no query, nothing logged', static function (): void {
    $bad = ident_token('user-42');
    $events = [];
    XDefend::resetHintForTests();
    $g = XDefend::create(['now' => static fn () => 9000, 'hints' => false,
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'denyList' => [$bad], 'identityOf' => static fn ($info) => ['user' => $bad]]);
    $d = $g->decide(['method' => 'POST', 'url' => '/account?token=QSSECRET', 'headers' => ['user-agent' => 'ua/9'], 'ip' => '203.0.113.7']);
    T::eq(null, $d['respond'], 'observe mode never blocks');
    $ids = array_values(array_filter($events, static fn ($e) => $e['type'] === 'identity_denied'));
    T::eq(1, count($ids));
    $ev = $ids[0];
    $keys = array_keys($ev);
    sort($keys);
    $want = IDENT_EVENT_KEYS;
    sort($want);
    T::eq($want, $keys, 'exactly the minimal fields');
    T::eq('observed', $ev['action']);
    T::eq(null, $ev['ruleId']);
    T::eq(null, $ev['ref']);
    T::eq('POST', $ev['method']);
    T::eq('/account', $ev['path'], 'path carries no query string');
    T::eq('203.0.113.7', $ev['ip']);
    T::eq('ua/9', $ev['userAgent']);
    T::eq(9000, $ev['timestamp']);
    T::ok(strpos(json_encode($events), 'QSSECRET') === false, 'the query secret never appears');
});

T::test('identity: the raw identity and even the opaque token never appear in an event', static function (): void {
    $raw = 'super-secret-session-id';
    $bad = ident_token($raw);
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'denyList' => [$bad], 'identityOf' => static fn ($info) => ident_token($raw)]);
    $g->decide(ident_req('203.0.113.8', '/x'));
    $blob = json_encode($events);
    T::ok(strpos($blob, $raw) === false, 'the raw identity never leaks');
    T::ok(strpos($blob, $bad) === false, 'the opaque token never leaves the process either');
});

T::test('identity: a throwing identityOf fails OPEN — the request still reaches the rules; onError told; response unchanged', static function (): void {
    $errs = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function ($e) use (&$errs) { $errs[] = $e; },
        'denyList' => ['anything'], 'identityOf' => static function () { throw new \RuntimeException('boom'); }]);
    $d1 = $g->decide(ident_req('203.0.113.10', '/.env'));
    T::eq(403, $d1['respond']['status'], 'the rule still fires (identity did not swallow it)');
    T::ok($d1['rule'] !== null, 'blocked by the rule\'s own id');
    T::ok($d1['rule'] !== 'identity.denied', 'not the identity rule');
    T::eq(null, $g->decide(ident_req('203.0.113.11', '/'))['respond'], 'a benign request still passes');
    T::ok(count($errs) >= 1, 'onError was told about the throw');
});

T::test('identity: a FAST synchronous identityOf blocks at once; identityTimeoutMs is accepted (parity) and clamped, never raced', static function (): void {
    $bad = ident_token('fast-bad');
    // identityTimeoutMs = -5 is clamped to the min and otherwise ignored (PHP calls identityOf synchronously).
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'identityTimeoutMs' => -5, 'denyList' => [$bad], 'identityOf' => static fn ($info) => $bad]);
    T::eq(403, $g->decide(ident_req('203.0.113.64'))['respond']['status'], 'a synchronous hit still blocks at once');
    // an out-of-range / garbage identityTimeoutMs never throws at construction (clamped like the other numeric options)
    XDefend::create(['identityTimeoutMs' => 999999, 'denyList' => ['x'], 'identityOf' => static fn ($i) => null]);
    XDefend::create(['identityTimeoutMs' => 'nonsense', 'denyList' => ['x'], 'identityOf' => static fn ($i) => null]);
});

T::test('identity: FIX3 — a deny-listed token PAST position 32 in a bulk array is STILL caught (no truncate-then-test bypass)', static function (): void {
    $bad = ident_token('buried-key');
    $bulk = [];
    for ($i = 0; $i < 40; $i++) {
        $bulk[] = ident_token('noise-' . $i);
    }
    $bulk[] = $bad; // index 40 (> 32)
    for ($i = 0; $i < 60; $i++) {
        $bulk[] = ident_token('more-' . $i);
    }
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$bad], 'identityOf' => static fn ($info) => $bulk]);
    T::eq(403, $g->decide(ident_req('203.0.113.70'))['respond']['status'], 'caught regardless of position up to the scan cap');
});

T::test('identity: FIX3 — a deny-listed token as the ~40th value of an assoc array is STILL caught', static function (): void {
    $bad = ident_token('buried-user');
    $obj = [];
    for ($i = 0; $i < 40; $i++) {
        $obj['k' . $i] = ident_token('noise-' . $i);
    }
    $obj['real'] = $bad;
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$bad], 'identityOf' => static fn ($info) => $obj]);
    T::eq(403, $g->decide(ident_req('203.0.113.71'))['respond']['status']);
});

T::test('identity: the examined-token cap (1024) bounds the scan — a token BEYOND the cap is not caught', static function (): void {
    $bad = ident_token('way-past-cap');
    $within = array_merge(array_fill(0, 1023, 'noise'), [$bad]);          // $bad at index 1023 (< 1024): caught
    $beyond = array_merge(array_fill(0, 1024, 'noise'), [$bad]);          // $bad at index 1024 (== cap): NOT examined
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$bad], 'identityOf' => static fn ($info) => $info['headers']['x-which'] === 'in' ? $within : $beyond]);
    T::eq(403, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-which' => 'in'], 'ip' => '203.0.113.80'])['respond']['status'], 'within the cap: caught');
    T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-which' => 'out'], 'ip' => '203.0.113.81'])['respond'], 'beyond the cap: the scan is bounded, so it passes');
});

T::test('identity: FIX4 — a non-empty denyList with no valid string token THROWS at construction; absent/empty does not', static function (): void {
    $throws = static function (array $o) {
        try {
            XDefend::create($o);
            return false;
        } catch (\InvalidArgumentException $e) {
            return strpos($e->getMessage(), 'denyList must be') !== false;
        }
    };
    T::ok($throws(['denyList' => [1, 2]]), '[1,2] (no strings) throws');
    T::ok($throws(['denyList' => ['']]), '[""] (empty strings are not valid tokens) throws');
    T::ok($throws(['denyList' => [null, false]]), '[null,false] throws');
    // the legitimate default-OFF states do NOT throw
    XDefend::create([]);
    XDefend::create(['denyList' => []]);
    XDefend::create(['denyList' => ['ok'], 'identityOf' => static fn ($i) => null]);
});

T::test('identity: a deny is never rate-limit-counted and never blocks the source IP', static function (): void {
    $bad = ident_token('spammer');
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'rateLimit' => ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 60],
        'denyList' => [$bad], 'identityOf' => static fn ($info) => ($info['headers']['x-id'] ?? null) === 'bad' ? $bad : null]);
    for ($i = 0; $i < 5; $i++) {
        $d = $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-id' => 'bad'], 'ip' => '203.0.113.20']);
        T::eq(403, $d['respond']['status'], 'always 403 from identity, never 429');
    }
    $s = $g->sources();
    T::eq(0, $s['counting'], 'no rate-limit counting entries');
    T::eq(0, $s['held'], 'no holds');
    T::eq(0, $s['blocked'], 'no blockIp lockouts');
    T::eq(false, $g->isBlocked('203.0.113.20'));
    T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '203.0.113.20'])['respond'], 'a benign request from the same IP still passes');
});

T::test('identity: identityOf receives info (method, url, headers), not a raw request', static function (): void {
    $seen = null;
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => ['z'], 'identityOf' => static function ($info) use (&$seen) { $seen = $info; return null; }]);
    $g->decide(['method' => 'DELETE', 'url' => '/a/b?q=1', 'headers' => ['user-agent' => 'ua/x'], 'ip' => '203.0.113.30']);
    T::ok(is_array($seen), 'identityOf was called with an info array');
    T::eq('DELETE', $seen['method']);
    T::eq('/a/b?q=1', $seen['url']);
    T::eq('ua/x', $seen['headers']['user-agent']);
});

T::test('identity: identityOf may return several tokens (assoc array) or a list; any one on the list blocks', static function (): void {
    $badKey = ident_token('revoked-key');
    $gObj = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$badKey],
        'identityOf' => static fn ($info) => ['session' => ident_token('ok'), 'user' => ident_token('ok2'), 'key' => $badKey]]);
    T::eq(403, $gObj->decide(ident_req('203.0.113.40'))['respond']['status']);
    $badArr = ident_token('arr-bad');
    $gArr = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$badArr],
        'identityOf' => static fn ($info) => [ident_token('a'), $badArr, ident_token('c')]]);
    T::eq(403, $gArr->decide(ident_req('203.0.113.41'))['respond']['status']);
});

T::test('identity: construction — identityOf must be callable; denyList must be a non-string iterable', static function (): void {
    $threw = static function (array $o, string $needle) {
        try {
            XDefend::create($o);
            return false;
        } catch (\InvalidArgumentException $e) {
            return strpos($e->getMessage(), $needle) !== false;
        }
    };
    T::ok($threw(['identityOf' => 'no'], 'identityOf must be a function'));
    T::ok($threw(['denyList' => 'abc'], 'denyList must be'), 'a string is not a non-string iterable');
    T::ok($threw(['denyList' => 123], 'denyList must be'), 'an int is not iterable');
    XDefend::create(['identityOf' => static fn ($i) => null, 'denyList' => ['a']]); // the legit pair does not throw
});

T::test('identity: hashIdentity — HMAC-SHA-256, stable, differs by secret, equals hash_hmac, rejects empties', static function (): void {
    $a = Identity::hashIdentity(IDENT_SECRET, 'alice@example.com');
    T::eq($a, Identity::hashIdentity(IDENT_SECRET, 'alice@example.com'), 'stable for the same inputs');
    T::eq(hash_hmac('sha256', 'alice@example.com', IDENT_SECRET), $a, 'equals the stdlib hash_hmac byte for byte');
    T::ok($a !== Identity::hashIdentity('different-secret', 'alice@example.com'), 'differs by secret');
    T::eq(64, strlen($a), 'sha-256 hex is 64 chars');
    $rej = static function ($s, $v, string $needle) {
        try {
            Identity::hashIdentity($s, $v);
            return false;
        } catch (\InvalidArgumentException $e) {
            return strpos($e->getMessage(), $needle) !== false;
        }
    };
    T::ok($rej('', 'x', 'secret'), 'empty secret rejected');
    T::ok($rej(IDENT_SECRET, '', 'value'), 'empty value rejected');
    T::ok($rej(123, 'x', 'secret'), 'non-string secret rejected');
});

// ---- Wave-1 bug guards: phantom double-emit, body.* gating, F5 raw-PUT accumulation --------------------------------
T::test('wave1: among the synthetic body.* rules ONLY body.unscanned emits (too-large / encoding / uninspectable do NOT)', static function (): void {
    // body.unscanned: strict uploads on, an unscanned part -> 403 rule body.unscanned AND exactly one rule_match event.
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'strictUploads' => true, 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $d = $g->decide(['method' => 'POST', 'url' => '/u', 'headers' => [], 'ip' => '203.0.113.90', 'unread' => 'unscanned']);
    T::eq(403, $d['respond']['status']);
    T::eq('body.unscanned', $d['rule']);
    T::eq(1, count($events), 'body.unscanned emits one rule_match');
    T::ok(isset($events[0]), 'event 0 present');
    T::eq('rule_match', $events[0]['type']);
    T::eq('body.unscanned', $events[0]['ruleId']);
    // body.too-large / body.encoding / body.uninspectable: answered, but NEVER emitted.
    foreach ([['unread' => 'too-large', 'status' => 413, 'rule' => 'body.too-large'],
              ['unread' => 'encoding', 'status' => 415, 'rule' => 'body.encoding']] as $case) {
        $ev2 = [];
        $g2 = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$ev2) { $ev2[] = $e; }]);
        $d2 = $g2->decide(['method' => 'PUT', 'url' => '/u', 'headers' => [], 'ip' => '203.0.113.91', 'unread' => $case['unread']]);
        T::eq($case['status'], $d2['respond']['status'], $case['rule'] . ' answered');
        T::eq($case['rule'], $d2['rule']);
        T::eq(0, count($ev2), $case['rule'] . ' is NEVER emitted to onEvent');
    }
    $ev3 = [];
    $g3 = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$ev3) { $ev3[] = $e; }]);
    $d3 = $g3->decide(['method' => 'POST', 'url' => '/u', 'headers' => [], 'ip' => '203.0.113.92', 'uninspectable' => true]);
    T::eq(403, $d3['respond']['status']);
    T::eq('body.uninspectable', $d3['rule']);
    T::eq(0, count($ev3), 'body.uninspectable is NEVER emitted to onEvent');
});

T::test('wave1: phantom double-emit — an early blocked-IP answer never also emits a body.unscanned (one request = one event)', static function (): void {
    // First, a decoy hit blocks the IP and emits ONE decoy_hit. Then a second request from the SAME IP that WOULD be
    // body.unscanned is answered early by the blocked-IP check, and must emit NOTHING (no phantom body.unscanned).
    $events = [];
    $decoys = new \XDefend\DecoyGuard(['routes' => [['decoyId' => 'd9', 'path' => '/trap']]]);
    $g = XDefend::create(['mode' => 'block', 'strictUploads' => true, 'hints' => false, 'decoys' => $decoys,
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $d1 = $g->decide(['method' => 'GET', 'url' => '/trap', 'headers' => [], 'ip' => '203.0.113.95']);
    T::eq(404, $d1['respond']['status'], 'the decoy answered');
    T::eq(1, count($events), 'one decoy_hit event');
    T::ok(isset($events[0]), 'event 0 present');
    T::eq('decoy_hit', $events[0]['type']);
    T::ok($g->isBlocked('203.0.113.95'), 'the decoy blocked the IP');
    $events = []; // clear; now a blocked-IP request that would otherwise be body.unscanned
    $d2 = $g->decide(['method' => 'POST', 'url' => '/u', 'headers' => [], 'ip' => '203.0.113.95', 'unread' => 'unscanned']);
    T::eq(403, $d2['respond']['status'], 'the blocked IP is answered early');
    T::eq(null, $d2['rule'], 'answered by the blocked-IP check, not a rule');
    T::eq(0, count($events), 'no phantom body.unscanned: an early answer emits nothing');
});

T::test('wave1: F5 raw-multipart PUT stays blocked under default config (the too-large accumulation is folded, not overwritten)', static function (): void {
    // A raw multipart PUT (empty $_POST/$_FILES, body on php://input) whose field is past the read budget but under
    // maxUpload: Globals::withBody must fold the scan's too-large signal (line 276, $tooLarge ||= ...) so the request is
    // answered 413, not released. A plain assignment there regressed this to 200. No event (body.too-large never emits).
    $boundary = 'XyZ';
    $body = "--$boundary\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" . str_repeat('A', 300) . "\r\n--$boundary--\r\n";
    $stream = static function () use ($body) {
        $fh = fopen('php://temp', 'r+b');
        fwrite($fh, $body);
        rewind($fh);
        return $fh;
    };
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'maxRead' => 32, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $info = Globals::build($g, 'PUT', '/upload', ['content-type' => "multipart/form-data; boundary=$boundary"], '1.2.3.4', [], [], $stream, null);
    T::eq('too-large', $info['unread'] ?? '(none)', 'the raw over-budget body is marked too-large (not released)');
    $d = $g->decide($info);
    T::eq(413, $d['respond']['status'], 'the raw PUT stays blocked');
    T::eq('body.too-large', $d['rule']);
    T::eq(0, count($events), 'body.too-large never emits');
});

T::test('wave1: F5 raw-multipart PUT stays blocked under DEFAULT config (no maxRead override)', static function (): void {
    // the task's exact wording: default options. A field just past the default maxRead but far under the 25 MB
    // maxUpload still folds the scan's too-large signal (lines 238/276) and is answered 413, not released.
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $boundary = 'XyZ';
    $body = "--$boundary\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" . str_repeat('A', $g->maxRead + 100) . "\r\n--$boundary--\r\n";
    $stream = static function () use ($body) {
        $fh = fopen('php://temp', 'r+b');
        fwrite($fh, $body);
        rewind($fh);
        return $fh;
    };
    $info = Globals::build($g, 'PUT', '/upload', ['content-type' => "multipart/form-data; boundary=$boundary"], '1.2.3.4', [], [], $stream, null);
    T::eq('too-large', $info['unread'] ?? '(none)', 'past the default read budget: marked too-large, not released');
    $d = $g->decide($info);
    T::eq(413, $d['respond']['status'], 'the raw PUT stays blocked under default config');
    T::eq('body.too-large', $d['rule']);
    T::eq(0, count($events), 'body.too-large never emits');
});

T::test('wave1: phantom double-emit — an early DECOY answer never also emits a body.unscanned', static function (): void {
    $events = [];
    $decoys = new \XDefend\DecoyGuard(['routes' => [['decoyId' => 'd7', 'path' => '/trap']]]);
    $g = XDefend::create(['mode' => 'block', 'strictUploads' => true, 'hints' => false, 'decoys' => $decoys,
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    // a request to the decoy route that ALSO carries an unscanned body: the decoy answers first, one event only.
    $d = $g->decide(['method' => 'POST', 'url' => '/trap', 'headers' => [], 'ip' => '203.0.113.96', 'unread' => 'unscanned']);
    T::eq(404, $d['respond']['status'], 'the decoy answered');
    T::eq(1, count($events), 'exactly one event');
    T::ok(isset($events[0]), 'event 0 present');
    T::eq('decoy_hit', $events[0]['type'], 'the single event is the decoy hit, not a phantom body.unscanned');
});

T::test('wave1: phantom double-emit — an early HELD-SOURCE (429) answer never also emits a body.unscanned', static function (): void {
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'strictUploads' => true, 'hints' => false,
        'rateLimit' => ['matches' => 1, 'perSeconds' => 60, 'holdSeconds' => 60],
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    // drive the same IP until it is held (429), not relying on any clamp minimum
    $held = false;
    for ($i = 0; $i < 10; $i++) {
        $d = $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '203.0.113.97']);
        if (($d['respond']['status'] ?? null) === 429) {
            $held = true;
            break;
        }
    }
    T::ok($held, 'the source is now rate-limit held (429)');
    $events = []; // clear the rule_match events from the drive loop
    $d2 = $g->decide(['method' => 'POST', 'url' => '/u', 'headers' => [], 'ip' => '203.0.113.97', 'unread' => 'unscanned']);
    T::eq(429, $d2['respond']['status'], 'the held source is answered 429 early');
    T::eq(0, count($events), 'no phantom body.unscanned: an early held-source answer emits nothing');
});

T::test('identity: a hostile url that makes requestContext throw still emits the identity_denied event (fallback path "/")', static function (): void {
    // observe mode: the deny must still reach onEvent even when the event's path cannot be parsed. evRequest falls back
    // to method-uppercased / "/" / UA-from-headers (matches Python _ev_request), rather than dropping the event.
    $bad = ident_token('obs-hostile');
    $events = [];
    $badUrl = new class implements \Stringable {
        public function __toString(): string
        {
            throw new \RuntimeException('bad url');
        }
    };
    $g = XDefend::create(['hints' => false, 'now' => static fn () => 5, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'denyList' => [$bad], 'identityOf' => static fn ($info) => $bad]);
    $d = $g->decide(['method' => 'post', 'url' => $badUrl, 'headers' => ['user-agent' => 'ua/h'], 'ip' => '203.0.113.100']);
    T::eq(null, $d['respond'], 'observe mode never blocks');
    T::eq('body.uninspectable', $d['rule'], 'the hostile url also makes the rule context uninspectable');
    $ids = array_values(array_filter($events, static fn ($e) => $e['type'] === 'identity_denied'));
    T::eq(1, count($ids), 'the deny still produced one event despite the throwing url');
    T::eq('/', $ids[0]['path'], 'fallback path is "/"');
    T::eq('POST', $ids[0]['method'], 'fallback method is uppercased');
    T::eq('ua/h', $ids[0]['userAgent'], 'fallback user-agent read from the raw headers');
});

T::test('identity: identityOf may return a \\stdClass (a json_decode\'d object); any value on the list blocks', static function (): void {
    $bad = ident_token('obj-key');
    $obj = (object) ['session' => ident_token('ok'), 'key' => $bad];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$bad], 'identityOf' => static fn ($info) => $obj]);
    T::eq(403, $g->decide(ident_req('203.0.113.45'))['respond']['status'], 'a stdClass value on the deny-list blocks');
});

T::test('wave1: Globals::guard called twice in one request (prepend.php + index.php) emits exactly ONE event', static function (): void {
    // the second guard() call returns the cached $_SERVER decision WITHOUT re-deciding, so onEvent fires only once.
    $saved = [$_SERVER, $_POST, $_FILES];
    $events = [];
    $g = XDefend::create(['hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    try {
        $_POST = [];
        $_FILES = [];
        $_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/.env', 'REMOTE_ADDR' => '198.51.100.9', 'HTTP_USER_AGENT' => 'ua/dbl'];
        Globals::resetForTests();
        $d1 = Globals::guard($g, false);
        $d2 = Globals::guard($g, false); // same request: the decision is cached, no second decide/emit
        T::eq('probe.secret-file', $d1['rule']);
        T::eq('probe.secret-file', $d2['rule'], 'the second call returns the cached decision');
        T::eq(1, count($events), 'one request = one event, even across two guard() calls');
        T::ok(isset($events[0]), 'event 0 present');
        T::eq('rule_match', $events[0]['type']);
        T::eq('/.env', $events[0]['path']);
    } finally {
        [$_SERVER, $_POST, $_FILES] = $saved;
        Globals::resetForTests();
    }
});

T::test('wave1: an identity deny in observe mode fires NO one-time hint line (XDefend::$hinted stays false, G2 local-only)', static function (): void {
    // the identity-deny path never calls hintOnce (which writes a stderr line); it emits only to onEvent and, in observe
    // mode, falls through. With a benign path that matches no rule, $hinted must remain false. This stands in for the
    // Python port's capsys "nothing is logged" assertion.
    $bad = ident_token('observed-id');
    XDefend::resetHintForTests();
    $events = [];
    $g = XDefend::create(['now' => static fn () => 1, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'denyList' => [$bad], 'identityOf' => static fn ($info) => $bad]); // hints default ON
    $d = $g->decide(ident_req('203.0.113.99', '/benign'));
    T::eq(null, $d['respond'], 'observe mode never blocks');
    T::eq(1, count(array_filter($events, static fn ($e) => $e['type'] === 'identity_denied')), 'the deny reached onEvent');
    $ref = new \ReflectionProperty(XDefend::class, 'hinted'); // readable without setAccessible since PHP 8.1
    T::eq(false, $ref->getValue(), 'the identity deny fired no one-time hint line');
});
