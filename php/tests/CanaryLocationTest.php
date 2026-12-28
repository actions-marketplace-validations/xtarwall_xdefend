<?php

declare(strict_types=1);

// Canary locations (docs/CANARY-LOCATIONS.md) in the PHP port: config-time validation, the hit / event / AVAD field, the
// mint helper, and the replay of ../conformance/canary-location-cases.json (one shared file, no per-port copy), gated on
// the capability "canaryLocation" this port advertises.

use XDefend\Avad;
use XDefend\DecoyGuard;
use XDefend\XDefend;

const CANARY_LOC_CAPS = ['canaryLocation'];
const CANARY_LOC_NOW = 1766800000000;

function canary_loc_cases(): ?array
{
    static $c = null;
    $c ??= json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/canary-location-cases.json'), true, 512, JSON_THROW_ON_ERROR);
    // gated: a case file requiring a capability this port does not advertise is not replayed (never the case here)
    return array_diff($c['requires'] ?? [], CANARY_LOC_CAPS) === [] ? $c : null;
}

function canary_loc_cfg(array $list): array
{
    return array_map(static function (array $c): array {
        unset($c['value']);
        return $c;
    }, $list);
}

/** the message of the exception $fn throws, or fails */
function canary_loc_throws(callable $fn, string $msg): string
{
    try {
        $fn();
    } catch (\InvalidArgumentException $e) {
        return $e->getMessage();
    }
    throw new \RuntimeException("expected a refusal: $msg");
}

/** JS JSON drops undefined fields (asn, country unset); a null decoyLocation would be a bug, checked separately */
function canary_loc_json(array $ev): array
{
    return array_filter($ev, static fn ($v, $k) => $v !== null || $k === 'ruleId' || $k === 'ref', ARRAY_FILTER_USE_BOTH);
}

function canary_loc_guard($decoys, array &$events): XDefend
{
    return XDefend::create(['mode' => 'block', 'hints' => false, 'decoys' => $decoys, 'now' => static fn () => CANARY_LOC_NOW,
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
}

T::test('canary location: one closed list in DecoyGuard, XDefend, Avad, client.js and the vectors', static function (): void {
    $c = canary_loc_cases();
    T::ok($c !== null, 'canaryLocation is advertised');
    T::eq($c['locations'], DecoyGuard::CANARY_LOCATIONS);
    T::eq($c['locations'], XDefend::CANARY_LOCATIONS_GUARD);
    T::eq($c['locations'], Avad::PLACEMENTS);
    $js = (string) file_get_contents(XDEFEND_REPO . '/client.js');
    preg_match('/const VENDOR_KEY_PREFIXES = Object\.freeze\(\[([^\]]+)\]\)/', $js, $m);
    T::eq(array_map(static fn ($v) => trim(trim($v), '"'), explode(',', $m[1])), DecoyGuard::VENDOR_KEY_PREFIXES);
    preg_match('/const B62 = "([^"]+)"/', $js, $m);
    T::eq($m[1], DecoyGuard::B62);
});

T::test('canary location: every config vector is built or refused at config time', static function (): void {
    foreach (canary_loc_cases()['config'] as $c) {
        if ($c['refused']) {
            $msg = canary_loc_throws(static fn () => new DecoyGuard(['canaries' => canary_loc_cfg($c['canaries'])]), $c['id']);
            T::ok(str_contains($msg, 'decoy guard: canary'), $c['id'] . ': ' . $msg);
        } else {
            new DecoyGuard(['canaries' => canary_loc_cfg($c['canaries'])]);
        }
    }
    $msg = canary_loc_throws(static fn () => new DecoyGuard(['canaries' => [['decoyId' => 'x', 'sha256' => str_repeat('a', 64), 'location' => 'desktop']]]), 'desktop');
    T::ok(str_contains($msg, 'env_file, client_bundle'), 'the error names the allowed values');
    foreach ([true, false, 0, 7, 1.5, ['env_file'], '', 'ENV_FILE'] as $bad) {
        canary_loc_throws(static fn () => new DecoyGuard(['canaries' => [['decoyId' => 'x', 'sha256' => str_repeat('a', 64), 'location' => $bad]]]), json_encode($bad));
    }
    $msg = canary_loc_throws(static fn () => new DecoyGuard(['canaries' => [['decoyId' => 'x', 'sha256' => str_repeat('a', 64)],
        ['decoyId' => 'y', 'sha256' => str_repeat('A', 64), 'location' => 'env_file']]]), 'none vs env_file');
    T::ok(str_contains($msg, 'two different locations'), $msg);
});

T::test('canary location: every hit vector replays through the real guard (inspect, answer, event, AVAD) and every mapper case', static function (): void {
    $c = canary_loc_cases();
    foreach ($c['hits'] as $h) {
        $decoys = new DecoyGuard(['routes' => $h['routes'] ?? [], 'canaries' => canary_loc_cfg($h['canaries'])]);
        // the vectors predate the canary hit's header / scheme (pinned by conformance/decoy-presented-cases.json): compared
        // without them
        $got = $decoys->inspect($h['request']);
        if ($got !== null) {
            unset($got['header'], $got['scheme']);
        }
        T::eq($h['inspect'], $got, $h['id'] . ': inspect');
        $events = [];
        $d = canary_loc_guard($decoys, $events)->decide($h['request']);
        $r = $d['respond'] ?? null;
        T::eq($h['respond'], $r !== null ? ['status' => $r['status'], 'text' => $r['text']] : null, $h['id'] . ': respond');
        $ev = null;
        foreach ($events as $e) {
            if ($e['type'] === 'decoy_hit') {
                $ev = $e;
                break;
            }
        }
        T::eq($h['event'], $ev !== null ? canary_loc_json($ev) : null, $h['id'] . ': event');
        if ($ev !== null) {
            T::ok(array_key_exists('decoyLocation', $h['event']) || !array_key_exists('decoyLocation', $ev), $h['id'] . ': no decoyLocation key');
            T::eq($h['avad'], Avad::toAvad($ev, ['id' => $h['avad']['id']]), $h['id'] . ': avad');
        }
    }
    foreach ($c['mapper'] as $name => $m) {
        T::eq($m['avad'], Avad::toAvad($m['ev'], $m['opts']), "mapper $name");
    }
});

T::test('canary location: no location = no location keys on the hit, the event or the AVAD event', static function (): void {
    $v = 'acme_NOLOC_1234567890';
    $decoys = new DecoyGuard(['canaries' => [['decoyId' => 'd', 'sha256' => DecoyGuard::canarySha256($v)]]]);
    $req = ['method' => 'GET', 'url' => '/', 'headers' => ['authorization' => 'Bearer ' . $v], 'ip' => '203.0.113.9'];
    T::eq(['decoyId' => 'd', 'kind' => 'canary', 'header' => 'authorization', 'scheme' => 'bearer'], $decoys->inspect($req));
    $events = [];
    canary_loc_guard($decoys, $events)->decide($req);
    T::ok(!array_key_exists('decoyLocation', $events[0]), 'no decoyLocation');
    T::ok(!array_key_exists('placement', Avad::toAvad($events[0], ['id' => '00000000-0000-4000-8000-000000000001'])['decoy']), 'no placement');
});

T::test('canary location: a hit cannot inject a location into the event (the guard keeps its own list)', static function (): void {
    // DecoyGuard is final and the guard only takes a DecoyGuard, so a custom decoys object cannot exist in PHP; the
    // guard-side filter is still checked directly (defence in depth)
    $with = Closure::bind(static fn (array $e, array $hit) => XDefend::withLocation($e, $hit), null, XDefend::class);
    foreach ([['kind' => 'canary', 'location' => "env_file\n<script>"], ['kind' => 'canary', 'location' => 7],
        ['kind' => 'route', 'location' => 'env_file'], ['kind' => 'canary', 'location' => 'ENV_FILE']] as $hit) {
        T::ok(!array_key_exists('decoyLocation', $with(['type' => 'decoy_hit'], $hit)), json_encode($hit));
    }
    T::eq(['type' => 'decoy_hit', 'decoyLocation' => 'db_row'], $with(['type' => 'decoy_hit'], ['kind' => 'canary', 'location' => 'db_row']));
});

T::test('canary location: DecoyGuard::mintCanaries rules', static function (): void {
    $out = DecoyGuard::mintCanaries(['env_file', 'client_bundle', 'log_line'], ['prefix' => 'acme_svc_', 'idPrefix' => 'acme-']);
    T::eq(['acme-env_file', 'acme-client_bundle', 'acme-log_line'], array_column($out['plant'], 'decoyId'));
    foreach ($out['plant'] as $i => $p) {
        T::ok(preg_match('/^acme_svc_[0-9A-Za-z]{32}$/D', $p['value']) === 1, $p['value']);
        T::eq(['decoyId' => $p['decoyId'], 'sha256' => DecoyGuard::canarySha256($p['value']), 'location' => $p['location']], $out['canaries'][$i]);
    }
    T::eq(3, count(array_unique(array_column($out['plant'], 'value'))));
    T::eq('canary-db_row', DecoyGuard::mintCanaries(['db_row'], ['prefix' => 'intk_'])['canaries'][0]['decoyId']);
    T::eq(5 + 16, strlen(DecoyGuard::mintCanaries(['db_row'], ['prefix' => 'intk_', 'length' => 16])['plant'][0]['value']));
    T::eq(5 + 128, strlen(DecoyGuard::mintCanaries(['db_row'], ['prefix' => 'intk_', 'length' => 128])['plant'][0]['value']));
    $hit = (new DecoyGuard(['canaries' => $out['canaries']]))->inspect(['url' => '/', 'headers' => ['authorization' => 'Bearer ' . $out['plant'][2]['value']]]);
    T::eq(['decoyId' => 'acme-log_line', 'kind' => 'canary', 'header' => 'authorization', 'scheme' => 'bearer', 'location' => 'log_line'], $hit);
    $bad = [
        [[], ['prefix' => 'acme_'], 'non-empty'],
        [['desktop'], ['prefix' => 'acme_'], 'not one of'],
        [['env_file', 'env_file'], ['prefix' => 'acme_'], 'listed twice'],
        [['env_file'], [], 'prefix is required'],
        [['env_file'], ['prefix' => 'a'], 'prefix is required'],
        [['env_file'], ['prefix' => "abc\nsk_live_"], 'prefix is required'],
        [['env_file'], ['prefix' => "abc\n"], 'prefix is required'],
        [['env_file'], ['prefix' => '1abc'], 'prefix is required'],
        [['env_file'], ['prefix' => str_repeat('a', 17)], 'prefix is required'],
        [['env_file'], ['prefix' => 'SK_LIVE_x'], 'real vendor key'],
        [['env_file'], ['prefix' => 'AKIAxyz'], 'real vendor key'],
        [['env_file'], ['prefix' => 'sk-anything'], 'real vendor key'],
        [['env_file'], ['prefix' => 'acme_', 'length' => 15], 'length'],
        [['env_file'], ['prefix' => 'acme_', 'length' => 129], 'length'],
        [['env_file'], ['prefix' => 'acme_', 'length' => '32'], 'length'],
        [['env_file'], ['prefix' => 'acme_', 'length' => 32.0], 'length'],
    ];
    foreach ($bad as [$locs, $o, $want]) {
        $msg = canary_loc_throws(static fn () => DecoyGuard::mintCanaries($locs, $o), json_encode([$locs, $o]));
        T::ok(str_contains($msg, $want), json_encode([$locs, $o]) . ': ' . $msg);
    }
});

// conformance/decoy-presented-cases.json guard[] (W12A presentedScheme): a GET /app with the case's headers; the canary
// hit's decoyId, header (lower-case) and scheme, the strongest match winning (client.js presentationRank), or no hit
T::test('W12A canary: presented header and scheme, strongest match (decoy-presented-cases.json guard)', static function (): void {
    $dp = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/decoy-presented-cases.json'), true);
    $canaries = [];
    foreach ($dp['defaults']['canaries'] as $c) {
        T::eq($c['sha256'], DecoyGuard::canarySha256($c['value']), 'the listed value');
        $canaries[] = ['decoyId' => $c['decoyId'], 'sha256' => $c['sha256']];
    }
    foreach ($dp['guard'] as $c) {
        $o = ['canaries' => $canaries];
        if (array_key_exists('credentialHeaders', $c)) {
            $o['credentialHeaders'] = $c['credentialHeaders'];
        }
        $got = (new DecoyGuard($o))->inspect(['method' => 'GET', 'url' => '/app', 'headers' => $c['headers'], 'ip' => '203.0.113.9']);
        if ($c['hit'] === null) {
            T::eq(null, $got, $c['id']);
            continue;
        }
        T::eq($c['hit'], ['decoyId' => $got['decoyId'] ?? null, 'header' => $got['header'] ?? null, 'scheme' => $got['scheme'] ?? null], $c['id']);
        T::eq('canary', $got['kind'], $c['id']);
        T::eq(['decoyId', 'kind', 'header', 'scheme'], array_slice(array_keys($got), 0, 4), $c['id'] . ': key order');
    }
});

// conformance/decoy-route-canary-cases.json (W13C row 79, list 58): a route hit's fields are unchanged, canaryOf() names
// the canary the same request presents, and a live guard with a console reporter reports both touches, in order
T::test('W13C decoy: a route + canary request is reported as both; the live guard reports decoy hits (decoy-route-canary-cases.json)', static function (): void {
    $rc = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/decoy-route-canary-cases.json'), true);
    $canaries = array_map(static fn ($c) => ['decoyId' => $c['decoyId'], 'sha256' => $c['sha256']], $rc['defaults']['canaries']);
    $console = new class implements \XDefend\Reporter {
        public function attach(\XDefend\Sink $sink): void {}
        public function event(string $ruleId, string $action, array $info): void {}
        public function trap(string $kind, array $info): void {}
        public function tick(): void {}
        public function pull(): void {}
        public function drain(float $seconds): bool { return true; }
    };
    $mk = static fn () => new class {
        public array $trips = [];
        public function trip(?string $id, array $req = []): void { $this->trips[] = [$id, $req['presentedHeader'] ?? null, $req['presentedScheme'] ?? null]; }
    };
    foreach ($rc['cases'] as $c) {
        $info = ['method' => 'GET', 'url' => $c['path'], 'headers' => $c['headers'], 'ip' => '203.0.113.9'];
        $dg = new DecoyGuard(['routes' => $rc['defaults']['routes'], 'canaries' => $canaries]);
        $got = $dg->inspect($info);
        if ($c['hit'] === null) {
            T::eq(null, $got, $c['id']);
        } elseif ($c['hit']['kind'] === 'route') {
            T::eq($c['hit'], $got, $c['id'] . ': a route hit is unchanged');
            $also = $dg->canaryOf($info);
            T::eq($c['canary'], $also === null ? null : ['decoyId' => $also['decoyId'], 'header' => $also['header'], 'scheme' => $also['scheme']], $c['id'] . ': canary');
        } else {
            T::eq($c['hit'], ['decoyId' => $got['decoyId'], 'kind' => $got['kind']], $c['id']);
        }
        $rep = $mk();
        $g = \XDefend\XDefend::create(['reporter' => $console, 'hints' => false, 'rateLimit' => false, 'mode' => 'block',
            'decoys' => new DecoyGuard(['routes' => $rc['defaults']['routes'], 'canaries' => $canaries, 'reporter' => $rep])]);
        $d = $g->decide($info);
        T::eq($c['trips'], $rep->trips, $c['id'] . ': trips');
        if ($c['hit'] !== null && $c['hit']['kind'] === 'route') {
            T::eq(404, $d['respond']['status'], $c['id'] . ': the route answer');
        }
        $rep2 = $mk();
        \XDefend\XDefend::create(['hints' => false, 'rateLimit' => false,
            'decoys' => new DecoyGuard(['routes' => $rc['defaults']['routes'], 'canaries' => $canaries, 'reporter' => $rep2])])->decide($info);
        T::eq([], $rep2->trips, $c['id'] . ': local-only reports nothing');
    }
    // the raw console options still belong to the console package; a reporter needs trip; a throwing one reaches onError
    foreach ([['reportUrl' => 'https://x'], ['reporter' => new \stdClass()]] as $bad) {
        $threw = false;
        try { new DecoyGuard($bad); } catch (\InvalidArgumentException $e) { $threw = true; }
        T::ok($threw, json_encode(array_keys($bad)));
    }
    $errs = [];
    $boom = new class { public function trip(?string $id, array $req = []): void { throw new \RuntimeException('boom'); } };
    $dg = new DecoyGuard(['blockSeconds' => 60, 'reporter' => $boom, 'onError' => static function ($e) use (&$errs): void { $errs[] = $e->getMessage(); }]);
    T::eq(0, $dg->report('d', ['ip' => '203.0.113.7']));
    T::eq(['boom'], $errs);
    T::ok($dg->isBlocked('203.0.113.7'), 'the local block holds');
});

// W13C-F (REVIEW-XD-PR124 MEDIUM 1): a canary check that throws never suppresses the confirmed route report
function w13cfConsole(): \XDefend\Reporter
{
    return new class implements \XDefend\Reporter {
        public function attach(\XDefend\Sink $sink): void {}
        public function event(string $ruleId, string $action, array $info): void {}
        public function trap(string $kind, array $info): void {}
        public function tick(): void {}
        public function pull(): void {}
        public function drain(float $seconds): bool { return true; }
    };
}

function w13cfTrips(): object
{
    return new class {
        public array $trips = [];
        public function trip(?string $id, array $req = []): void { $this->trips[] = [$id, $req['presentedHeader'] ?? null, $req['presentedScheme'] ?? null]; }
    };
}

T::test('W13C-F decoy: a throwing canaryOf still reports the route hit first (onError is told)', static function (): void {
    $rep = w13cfTrips();
    $dg = new DecoyGuard(['routes' => [['decoyId' => 'rc-route', 'path' => '/admin-old']],
        'canaries' => [['decoyId' => 'rc-key', 'sha256' => DecoyGuard::canarySha256('canary-value-w13cf-0001')]], 'reporter' => $rep]);
    // the real canaryOf throws: a credential header name whose string form throws (as a parse error on hostile headers)
    $p = new \ReflectionProperty(DecoyGuard::class, 'credHeaders');
    $p->setValue($dg, [new class { public function __toString(): string { throw new \RuntimeException('canary boom'); } }]);
    $errs = [];
    $g = \XDefend\XDefend::create(['reporter' => w13cfConsole(), 'hints' => false, 'rateLimit' => false, 'mode' => 'block', 'decoys' => $dg,
        'onError' => static function ($e) use (&$errs): void { $errs[] = $e->getMessage(); }]);
    $d = $g->decide(['method' => 'GET', 'url' => '/admin-old', 'headers' => ['authorization' => 'Bearer x'], 'ip' => '203.0.113.9']);
    T::eq(404, $d['respond']['status'], 'the route answer');
    T::eq([['rc-route', null, null]], $rep->trips, 'the route trip still arrives');
    T::ok(in_array('canary boom', $errs, true), 'onError is told: ' . json_encode($errs));
});

// W13C-F (REVIEW-XD-PR124 MEDIUM 2): honeyRead reports the honey-record touch with a console reporter, nothing local-only
T::test('W13C-F decoy: honeyRead reports the record touch with a console reporter; local-only reports nothing', static function (): void {
    $info = ['method' => 'GET', 'url' => '/orders/7', 'headers' => [], 'ip' => '203.0.113.9'];
    $rep = w13cfTrips();
    $g = \XDefend\XDefend::create(['reporter' => w13cfConsole(), 'hints' => false, 'rateLimit' => false, 'mode' => 'block',
        'decoys' => new DecoyGuard(['records' => [['ref' => 'r1', 'decoyId' => 'honey-1']], 'reporter' => $rep])]);
    T::eq(['decoyId' => 'honey-1'], $g->honeyRead('r1', $info));
    T::eq([['honey-1', null, null]], $rep->trips, 'exactly one record trip');
    T::eq(null, $g->honeyRead('not-a-record', $info));
    T::eq(1, count($rep->trips), 'a non-record reports nothing');
    $rep2 = w13cfTrips();
    $g2 = \XDefend\XDefend::create(['hints' => false, 'rateLimit' => false,
        'decoys' => new DecoyGuard(['records' => [['ref' => 'r1', 'decoyId' => 'honey-1']], 'reporter' => $rep2])]);
    T::eq(['decoyId' => 'honey-1'], $g2->honeyRead('r1', $info));
    T::eq([], $rep2->trips, 'local-only reports nothing');
});
