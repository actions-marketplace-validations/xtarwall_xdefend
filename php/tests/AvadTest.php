<?php

declare(strict_types=1);

// AVAD 0.2 (open agent-defence spec) level 1 in the PHP port: conformance/avad-cases.json (generated from avad.js)
// replayed whole, and the spec's section 8 L1 buyer test through the real guard: touch the decoy route and present the
// canary, see two events with the right fields, a keyed hash and no secret. Plus the PR #100 review findings, as
// requirements: path parameters never reach the wire, and a throwing or async-returning eventIdentity never breaks
// or blocks the guard.

use XDefend\Avad;
use XDefend\DecoyGuard;
use XDefend\Identity;
use XDefend\XDefend;

function avad_cases(): array
{
    static $c = null;
    return $c ??= json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/avad-cases.json'), true, 512, JSON_THROW_ON_ERROR);
}

const AVAD_ORDER = ['spec', 'id', 'time', 'signal', 'class', 'identity', 'decoy', 'http', 'source'];

T::test('avad: every conformance vector (avad-cases.json) maps to the same AVAD event, key order included', static function (): void {
    $c = avad_cases();
    T::ok(count($c['events']) >= 30, 'the vector file is read whole');
    foreach ($c['events'] as $name => $v) {
        $got = Avad::toAvad($v['ev'], $v['opts']);
        T::eq($v['avad'], $got, "vector $name");
        $keys = array_keys($got);
        T::eq(array_values(array_intersect(AVAD_ORDER, $keys)), $keys, "key order: $name");
    }
});

T::test('avad: inert strings, the keyed identity helper, random ids and the spec constant', static function (): void {
    $c = avad_cases();
    foreach ($c['inert'] as $v) {
        T::eq($v['out'], Avad::inert($v['input'], $v['cap']), 'inert: ' . json_encode($v['input']));
    }
    $i = $c['identity'];
    T::eq($i['out'], Identity::avadIdentity($i['kind'], $i['value'], $i['secret'], $i['keyId']));
    $r = $c['randomId'];
    $a = Avad::toAvad($r['ev'], $r['opts']);
    $b = Avad::toAvad($r['ev'], $r['opts']);
    T::ok(preg_match('/' . $r['idPattern'] . '/', $a['id']) === 1, 'a v4 UUID');
    T::ok($a['id'] !== $b['id'], 'a new id each call');
    T::eq($c['spec'], Avad::SPEC);
    T::eq($c['caps'], Avad::CAPS);
    T::eq('', Avad::inert("bad\xC3(utf8", 0));
    T::eq('bad?(utf8', Avad::inert("bad\xC3(utf8", 64), 'invalid UTF-8 never breaks json_encode');
});

T::test('avad: L1 buyer test, decoy route + canary through the real guard: two events, keyed hash, no secret', static function (): void {
    $canary = 'sk_live_CANARYSECRET123456';
    $secret = 'org-hmac-secret';
    $session = 'sess_ALICE_RAW_TOKEN';
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd-route', 'path' => '/admin/backup.zip']],
        'canaries' => [['decoyId' => 'd-canary', 'sha256' => DecoyGuard::canarySha256($canary)]],
        'records' => [['decoyId' => 'd-record', 'ref' => 'cust_9999']]]);
    $events = [];
    $g = XDefend::create(['decoys' => $decoys, 'now' => static fn () => 1766800000000, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'eventIdentity' => static fn (array $info) => Identity::avadIdentity('session', $info['headers']['x-session'], $secret, 'k2026-12')]);
    $h = ['user-agent' => 'agent/1', 'x-session' => $session, 'cookie' => 'sid=COOKIESECRET'];
    $d1 = $g->decide(['method' => 'GET', 'url' => '/admin/backup.zip?token=QSSECRET', 'headers' => $h, 'ip' => '203.0.113.50']);
    $d2 = $g->decide(['method' => 'POST', 'url' => '/api/charge', 'headers' => $h + ['authorization' => 'Bearer ' . $canary], 'ip' => '203.0.113.51', 'body' => ['card' => 'BODYSECRET']]);
    T::eq(404, $d1['respond']['status']);
    T::eq(401, $d2['respond']['status']);
    T::eq(['decoyId' => 'd-record'], $g->honeyRead('cust_9999', ['method' => 'GET', 'url' => '/c', 'headers' => $h, 'ip' => '203.0.113.52']));
    $out = array_map(static fn ($e) => Avad::toAvad($e), $events);
    T::eq(['decoy.route_touched', 'decoy.canary_used', 'decoy.honey_read'], array_column($out, 'signal'));
    T::eq(['kind' => 'route', 'id' => 'd-route'], $out[0]['decoy']);
    T::eq(['kind' => 'canary', 'id' => 'd-canary'], $out[1]['decoy']);
    T::eq(['kind' => 'honey', 'id' => 'd-record'], $out[2]['decoy']);
    foreach ($out as $a) {
        T::eq('avad/0.2', $a['spec']);
        T::eq('near_certain', $a['class']);
        T::eq('2025-12-27T01:46:40.000Z', $a['time']);
        T::eq(['kind' => 'session', 'hash' => Identity::hashIdentity($secret, $session), 'hash_key_id' => 'k2026-12'], $a['identity']);
        $wire = json_encode($a);
        foreach ([$canary, $secret, $session, 'QSSECRET', 'COOKIESECRET', 'BODYSECRET', 'token=', 'sid='] as $s) {
            T::ok(strpos($wire, $s) === false, "no $s on the wire");
        }
    }
});

T::test('avad: path parameters (;jsessionid=, %3Btoken=, ;token=x%2F...) never reach the AVAD wire, through the real guard', static function (): void {
    $events = [];
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd', 'path' => '/old']]]);
    $g = XDefend::create(['decoys' => $decoys, 'now' => static fn () => 1, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $urls = ['/x/../etc/passwd%3Btoken=SECRET2', '/a;token=x%2FSECRET3/../../etc/passwd',
        '/x/../etc/passwd;jsessionid=SECRET4', '/a%3btoken=SECRET5/../../etc/passwd'];
    foreach ($urls as $i => $u) {
        $g->decide(['method' => 'GET', 'url' => $u, 'headers' => ['user-agent' => 'a'], 'ip' => '198.51.100.' . ($i + 1)]);
    }
    T::eq(count($urls), count($events), 'every request made an event');
    T::eq('/x/../etc/passwd;token=SECRET2', $events[0]['path'], 'the local onEvent path stays the decoded one (as before)');
    T::eq('/x/../etc/passwd', $events[0]['reportPath'], 'reportPath is cut from the raw target');
    T::eq('/a/../../etc/passwd', $events[1]['reportPath'], 'an encoded slash inside a parameter is cut before decoding');
    foreach ($events as $e) {
        $wire = json_encode(Avad::toAvad($e));
        foreach (['SECRET', ';', '%3B', '%3b', 'jsessionid', 'token'] as $s) {
            T::ok(strpos($wire, $s) === false, "no $s on the wire: $wire");
        }
    }
    // an ordinary request keeps its shape: no reportPath key
    $events = [];
    $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '198.51.100.99']);
    T::ok(!array_key_exists('reportPath', $events[0]), 'no reportPath without a path parameter');
});

T::test('avad: eventIdentity is off by default; a throw, an object, a Generator or a wrong shape = no identity, onError once, event still delivered', static function (): void {
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd', 'path' => '/old']]]);
    $run = static function ($hook) use ($decoys): array {
        $events = [];
        $errors = [];
        $o = ['decoys' => $decoys, 'now' => static fn () => 1, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
            'onError' => static function ($e) use (&$errors) { $errors[] = $e; }];
        if ($hook !== false) {
            $o['eventIdentity'] = $hook;
        }
        $g = XDefend::create($o);
        $d = $g->decide(['method' => 'GET', 'url' => '/old', 'headers' => [], 'ip' => '192.0.2.' . random_int(1, 250)]);
        T::eq(404, $d['respond']['status'], 'the decoy answer never changes');
        T::eq(1, count($events), 'the event is still delivered');
        return [$events[0], $errors];
    };
    [$ev, $errors] = $run(false);
    T::ok(!array_key_exists('identity', $ev), 'off by default');
    T::eq(0, count($errors));
    $ran = false;
    $gen = static function () use (&$ran) {
        $ran = true;
        yield ['kind' => 'u', 'hash' => str_repeat('a', 64), 'hash_key_id' => 'k'];
    };
    $hooks = [
        'throws' => static function () { throw new \RuntimeException('boom'); },
        'object' => static fn () => new \ArrayObject(['kind' => 'u', 'hash' => str_repeat('a', 64), 'hash_key_id' => 'k']),
        'generator' => static fn () => $gen(),
        'fiber' => static fn () => new \Fiber(static function () use (&$ran) { $ran = true; }),
        'raw id' => static fn () => ['kind' => 'user', 'hash' => 'alice@example.com', 'hash_key_id' => 'k'],
        'upper hex' => static fn () => ['kind' => 'u', 'hash' => str_repeat('A', 64), 'hash_key_id' => 'k'],
        'no key id' => static fn () => ['kind' => 'u', 'hash' => str_repeat('a', 64)],
        'string' => static fn () => 'alice',
    ];
    foreach ($hooks as $name => $hook) {
        [$ev, $errors] = $run($hook);
        T::ok(!array_key_exists('identity', $ev), "$name: no identity");
        T::eq(1, count($errors), "$name: onError told once");
    }
    T::ok($ran === false, 'a Generator or Fiber the hook returns is never run');
    [$ev, $errors] = $run(static fn () => null);
    T::ok(!array_key_exists('identity', $ev), 'null: no identity');
    T::eq(0, count($errors), 'null is "no identity", not an error');
    [$ev, $errors] = $run(static fn () => ['kind' => 'u', 'hash' => str_repeat('a', 64), 'hash_key_id' => 'k', 'raw' => 'alice']);
    T::eq(['kind' => 'u', 'hash' => str_repeat('a', 64), 'hash_key_id' => 'k'], $ev['identity'], 'only the three keys are kept');
    $threw = false;
    try {
        XDefend::create(['eventIdentity' => 'not a function at all']);
    } catch (\InvalidArgumentException $e) {
        $threw = true;
    }
    T::ok($threw, 'a non-callable eventIdentity is refused');
    T::ok(strpos(print_r(XDefend::create(['eventIdentity' => static fn () => null]), true), '[callable]') !== false, 'print_r hides the hook');
});

T::test('avad: a response tripwire event never calls eventIdentity', static function (): void {
    $calls = 0;
    $events = [];
    $g = XDefend::create(['onEvent' => static function ($e) use (&$events) { $events[] = $e; }, 'eventIdentity' => static function () use (&$calls) { $calls++; return null; }]);
    $g->tripEvent('observed', ['method' => 'GET', 'url' => '/r;jsessionid=SECRET6', 'headers' => [], 'ip' => '192.0.2.1'], '1');
    T::eq(0, $calls);
    T::eq('decoy.marker_in_response', Avad::toAvad($events[0])['signal']);
    T::eq('/r', Avad::toAvad($events[0])['http']['path']);
});
