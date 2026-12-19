<?php

declare(strict_types=1);

// onEvent (the local event sink) and the pure feed formatters (src/Feeds.php), ported from test/defend-feeds.test.js.
// Proves: onEvent is OFF by default (no sink = no behaviour change, no event built on the match path); it fires with the
// same minimal, PII-light fields on a rule match and a decoy hit (block and observe), path without query, no body/secret
// leak; a throwing onEvent never breaks the request (onError is told); and feedSeverity / describeFeedEvent / toOcsf /
// toEcs / toSiemEvent produce shapes IDENTICAL to feeds.js (checked byte-for-byte against a node-generated golden).
//
// Not 1:1 with the JS tests (local-only PHP port, documented): there is no reporter and no slam/reporter-queue in the
// PHP guard, so the JS reporter-mode and slam cases do not port (the slam_blocked FORMATTER is still proven via the
// golden); the JS guard returns a `tasks` array (Worker waitUntil) while the PHP guard calls onEvent inline, so the
// task-counting assertions do not port; JS test "a throwing clock inside the event builder" does not apply because the
// PHP guard's now() swallows a clock error and returns the last finite reading (same reason the Python port skips it);
// and PHP arrays are value types, so there is no frozen-event assertion.

use XDefend\Feeds;
use XDefend\Identity;
use XDefend\XDefend;
use XDefend\DecoyGuard;

const FEEDS_EVENT_KEYS = ['action', 'asn', 'country', 'ip', 'method', 'path', 'ref', 'ruleId', 'timestamp', 'type', 'userAgent'];
const FEEDS_JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;

function feeds_req(string $ip, string $url = '/', string $method = 'GET'): array
{
    return ['method' => $method, 'url' => $url, 'headers' => ['user-agent' => 'ua/1'], 'ip' => $ip];
}

/** the opts array feeds.js's test passes as the formatter's second argument (product / productVersion / repoId). */
function feeds_opts(\stdClass $o): array
{
    $r = [];
    if (isset($o->product)) {
        $r['product'] = json_decode(json_encode($o->product), true);
    }
    if (isset($o->productVersion)) {
        $r['productVersion'] = $o->productVersion;
    }
    if (isset($o->repoId)) {
        $r['repoId'] = $o->repoId;
    }
    return $r;
}

// ---- formatters: byte-for-byte against the node reference ------------------------------------------------------------
T::test('feeds: toOcsf / toEcs / toSiemEvent are byte-identical to feeds.js (node golden), ip-less cases included', static function (): void {
    // decode with assoc=FALSE (objects) then re-encode BOTH sides with the same flags, so an empty object {} vs an empty
    // array [] difference is VISIBLE (T::norm / assoc-decode would hide it). The golden has ip-less cases, so the
    // empty-object `source` ({}) and the url+http_request-only OCSF evidence are both exercised.
    $g = json_decode((string) file_get_contents(XDEFEND_REPO . '/php/tests/fixtures/feeds_golden.json'), false);
    T::ok($g !== null, 'golden fixture loads');
    T::eq(Feeds::SIEM_COLUMNS, $g->columns, 'SIEM columns match the golden');
    foreach ($g->cases as $name => $c) {
        $ev = json_decode(json_encode($c->ev), true);
        $opts = feeds_opts($c->opts);
        T::eq($c->severity, Feeds::feedSeverity($ev), "severity: $name");
        T::eq($c->describe, Feeds::describeFeedEvent($ev), "describe: $name");
        foreach (['ocsf' => 'toOcsf', 'ecs' => 'toEcs', 'siem' => 'toSiemEvent'] as $k => $fn) {
            $want = json_encode($c->$k, FEEDS_JSON_FLAGS);
            $got = json_encode(Feeds::$fn($ev, $opts), FEEDS_JSON_FLAGS);
            T::eq($want, $got, "$fn (order-sensitive JSON): $name");
        }
        T::ok(strpos(json_encode($c->ocsf), 'proven') === false, 'XDefend never claims proven');
    }
    // the HMAC golden vector: Identity::hashIdentity equals node's createHmac(...).digest('hex')
    T::eq($g->hmac->token, Identity::hashIdentity($g->hmac->secret, $g->hmac->value), 'HMAC-SHA-256 golden vector');
});

T::test('feeds: feedSeverity — observe low, block medium, decoy/slam high', static function (): void {
    T::eq('low', Feeds::feedSeverity(['type' => 'rule_match', 'action' => 'observed']));
    T::eq('medium', Feeds::feedSeverity(['type' => 'rule_match', 'action' => 'blocked']));
    T::eq('high', Feeds::feedSeverity(['type' => 'decoy_hit', 'action' => 'blocked']));
    T::eq('high', Feeds::feedSeverity(['type' => 'slam_blocked', 'action' => 'blocked']));
});

T::test('feeds: toOcsf is a Detection Finding with the XWatch product envelope and request details', static function (): void {
    $sample = ['type' => 'rule_match', 'action' => 'blocked', 'ruleId' => 'sql.union', 'ref' => null, 'method' => 'POST',
        'path' => '/api/pay', 'ip' => '203.0.113.9', 'asn' => 64500, 'country' => 'US', 'userAgent' => 'ua/9', 'timestamp' => 1700000000000];
    $o = Feeds::toOcsf($sample, ['productVersion' => '0.1.4', 'repoId' => 'my-app']);
    foreach (['activity_id', 'category_uid', 'class_uid', 'finding_info', 'metadata', 'severity_id', 'time', 'type_uid'] as $k) {
        T::ok(array_key_exists($k, $o), "OCSF missing required $k");
    }
    T::eq(2004, $o['class_uid']);
    T::eq(2, $o['category_uid']);
    T::eq(200401, $o['type_uid']);
    T::eq(1700000000000, $o['time']);
    T::eq(3, $o['severity_id'], 'a block is Medium');
    T::eq('Medium', $o['severity']);
    T::eq(true, $o['is_alert']);
    T::eq('XDefend', $o['metadata']['product']['name']);
    T::eq('Xtarwall', $o['metadata']['product']['vendor_name']);
    T::eq('0.1.4', $o['metadata']['product']['version']);
    T::eq('sql.union', $o['finding_info']['analytic']['name']);
    T::eq('POST', $o['evidences'][0]['http_request']['http_method']);
    T::eq('/api/pay', $o['evidences'][0]['http_request']['url']['path']);
    T::eq('203.0.113.9', $o['evidences'][0]['src_endpoint']['ip']);
    T::eq(64500, $o['evidences'][0]['src_endpoint']['autonomous_system']['number']);
    T::ok(strpos(json_encode($o), 'proven') === false, 'XDefend never claims proven');
});

T::test('feeds: toOcsf uses only schema-defined keys (additionalProperties:false) for every event type', static function (): void {
    $schema = json_decode((string) file_get_contents(XDEFEND_REPO . '/test/fixtures/ocsf-1.10.0-detection_finding.json'), true);
    $top = $schema['properties'];
    $evDef = $schema['$defs']['evidences']['properties'];
    foreach ([
        ['type' => 'rule_match', 'action' => 'observed', 'ruleId' => 'x.y', 'ref' => null, 'method' => 'GET', 'path' => '/a', 'ip' => '203.0.113.1', 'asn' => 1, 'country' => 'US', 'userAgent' => 'u', 'timestamp' => 1],
        ['type' => 'decoy_hit', 'action' => 'blocked', 'ruleId' => null, 'ref' => 'd1', 'method' => 'GET', 'path' => '/a', 'timestamp' => 2],
        ['type' => 'slam_blocked', 'action' => 'blocked', 'ruleId' => 'x.y', 'ref' => 'id', 'method' => 'POST', 'path' => '/b', 'ip' => '203.0.113.2', 'timestamp' => 3],
    ] as $ev) {
        $o = Feeds::toOcsf($ev);
        foreach (array_keys($o) as $k) {
            T::ok(array_key_exists($k, $top), "OCSF top-level key not in schema: $k");
        }
        foreach (array_keys($o['evidences'][0]) as $k) {
            T::ok(array_key_exists($k, $evDef), "OCSF evidence key not in schema: $k");
        }
    }
});

T::test('feeds: toOcsf evidences[0] satisfies the Evidence Artifact anyOf, including for ip-less events', static function (): void {
    $schema = json_decode((string) file_get_contents(XDEFEND_REPO . '/test/fixtures/ocsf-1.10.0-detection_finding.json'), true);
    $anyOf = $schema['$defs']['evidences']['anyOf'];
    $satisfies = static function (array $e) use ($anyOf): bool {
        foreach ($anyOf as $b) {
            $all = true;
            foreach ($b['required'] as $k) {
                if (!array_key_exists($k, $e)) {
                    $all = false;
                    break;
                }
            }
            if ($all) {
                return true;
            }
        }
        return false;
    };
    $sample = ['type' => 'rule_match', 'action' => 'blocked', 'ruleId' => 'sql.union', 'ref' => null, 'method' => 'POST', 'path' => '/api/pay', 'ip' => '203.0.113.9', 'asn' => 64500, 'country' => 'US', 'userAgent' => 'ua/9', 'timestamp' => 1];
    T::ok($satisfies(Feeds::toOcsf($sample)['evidences'][0]), 'with ip: src_endpoint satisfies the anyOf');
    foreach ([
        ['type' => 'decoy_hit', 'action' => 'blocked', 'ruleId' => null, 'ref' => 'd1', 'method' => 'GET', 'path' => '/admin-old', 'timestamp' => 1],
        ['type' => 'rule_match', 'action' => 'observed', 'ruleId' => 'x.y', 'ref' => null, 'method' => 'GET', 'path' => '/a', 'timestamp' => 2],
    ] as $ev) {
        $e = Feeds::toOcsf($ev)['evidences'][0];
        T::ok($satisfies($e), "ip-less {$ev['type']}: evidence needs an anyOf branch key, not only http_request");
    }
});

T::test('feeds: toOcsf with no productVersion has no version field (nothing hard-coded)', static function (): void {
    $o = Feeds::toOcsf(['type' => 'rule_match', 'action' => 'blocked', 'method' => 'GET', 'path' => '/a', 'timestamp' => 1]);
    T::ok(!array_key_exists('version', $o['metadata']['product']), 'no version when none given');
});

T::test('feeds: toEcs is an ECS document; observe = event/unknown/allowed, ip-less source is an empty object', static function (): void {
    $sample = ['type' => 'rule_match', 'action' => 'blocked', 'ruleId' => 'sql.union', 'ref' => null, 'method' => 'POST', 'path' => '/api/pay', 'ip' => '203.0.113.9', 'asn' => 64500, 'country' => 'US', 'userAgent' => 'ua/9', 'timestamp' => 1700000000000];
    $e = Feeds::toEcs($sample, ['productVersion' => '0.1.4']);
    T::eq('alert', $e['event']['kind']);
    T::eq(['denied'], $e['event']['type']);
    T::eq('xdefend', $e['event']['module']);
    T::eq('sql.union', $e['rule']['id']);
    T::eq('203.0.113.9', $e['source']['ip']);
    T::eq(64500, $e['source']['as']['number']);
    T::eq('US', $e['source']['geo']['country_iso_code']);
    T::eq('POST', $e['http']['request']['method']);
    T::eq('/api/pay', $e['url']['path']);
    T::eq('ua/9', $e['user_agent']['original']);
    T::eq('XDefend', $e['observer']['product']);
    T::eq('waf', $e['observer']['type']);
    $obs = Feeds::toEcs(array_merge($sample, ['action' => 'observed']));
    T::eq('event', $obs['event']['kind']);
    T::eq('unknown', $obs['event']['outcome']);
    T::eq(['allowed'], $obs['event']['type']);
    // ip-less: source must json_encode as {} (object), never []
    $ipless = Feeds::toEcs(['type' => 'decoy_hit', 'action' => 'blocked', 'ruleId' => null, 'ref' => 'd1', 'method' => 'GET', 'path' => '/x', 'timestamp' => 1]);
    T::eq('{}', json_encode($ipless['source']), 'ip-less ECS source is an empty object');
});

T::test('feeds: toSiemEvent is a flat row with the stable columns and the Sentinel severity', static function (): void {
    $sample = ['type' => 'rule_match', 'action' => 'blocked', 'ruleId' => 'sql.union', 'ref' => null, 'method' => 'POST', 'path' => '/api/pay', 'ip' => '203.0.113.9', 'asn' => 64500, 'country' => 'US', 'userAgent' => 'ua/9', 'timestamp' => 1700000000000];
    $row = Feeds::toSiemEvent($sample, ['productVersion' => '0.1.4']);
    $k1 = array_keys($row);
    $k2 = Feeds::SIEM_COLUMNS;
    sort($k1);
    sort($k2);
    T::eq($k2, $k1, 'the row has exactly the SIEM columns');
    T::eq('XDefend', $row['Tool']);
    T::eq('0.1.4', $row['ToolVersion']);
    T::eq('sql.union', $row['RuleId']);
    T::eq('Medium', $row['Severity']);
    T::eq('POST', $row['Method']);
    T::eq('/api/pay', $row['Path']);
    T::eq('203.0.113.9', $row['SourceIp']);
    T::eq(64500, $row['Asn']);
    T::eq('US', $row['Country']);
});

// ---- onEvent wired into the guard -----------------------------------------------------------------------------------
T::test('feeds/onEvent: off by default — no sink = no behaviour change', static function (): void {
    $g = XDefend::create(['now' => static fn () => 1000]);
    $d = $g->decide(feeds_req('203.0.113.1', '/.env'));
    T::ok($d['rule'] !== null, 'the request still matches a rule');
    T::eq(null, $d['respond'], 'observe mode: still lets it through');
});

T::test('feeds/onEvent: fires on a rule match with the minimal fields; path has no query; no body or secret leaks', static function (): void {
    $events = [];
    $g = XDefend::create(['now' => static fn () => 2000, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $d = $g->decide(['method' => 'POST', 'url' => '/.env?token=SECRETQS', 'headers' => ['user-agent' => 'ua/2'], 'ip' => '203.0.113.2', 'body' => ['note' => 'BODYSECRET']]);
    T::eq(1, count($events));
    $ev = $events[0];
    $keys = array_keys($ev);
    sort($keys);
    $want = FEEDS_EVENT_KEYS;
    sort($want);
    T::eq($want, $keys, 'exactly the minimal fields');
    T::eq('rule_match', $ev['type']);
    T::eq('observed', $ev['action']);
    T::ok(is_string($ev['ruleId']), 'ruleId is a string');
    T::eq(null, $ev['ref']);
    T::eq('POST', $ev['method']);
    T::eq('/.env', $ev['path'], 'path carries no query string');
    T::eq('203.0.113.2', $ev['ip']);
    T::eq('ua/2', $ev['userAgent']);
    T::eq(2000, $ev['timestamp'], 'the guard\'s own clock');
    $json = json_encode($ev);
    T::ok(strpos($json, 'SECRETQS') === false, 'no query string');
    T::ok(strpos($json, 'BODYSECRET') === false, 'no request body');
});

T::test('feeds/onEvent: fires in block mode with action blocked', static function (): void {
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'now' => static fn () => 3000, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $d = $g->decide(feeds_req('203.0.113.3', '/.env'));
    T::eq(403, $d['respond']['status']);
    T::eq(1, count($events));
    T::eq('blocked', $events[0]['action']);
    T::eq('rule_match', $events[0]['type']);
});

T::test('feeds/onEvent: fires on a decoy hit — ref is the decoy id, ruleId null, path without query', static function (): void {
    $events = [];
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]]);
    $g = XDefend::create(['decoys' => $decoys, 'mode' => 'block', 'now' => static fn () => 4000, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $d = $g->decide(feeds_req('203.0.113.4', '/admin-old?x=1'));
    T::eq(404, $d['respond']['status']);
    T::eq(1, count($events));
    T::eq('decoy_hit', $events[0]['type']);
    T::eq('blocked', $events[0]['action']);
    T::eq('d1', $events[0]['ref']);
    T::eq(null, $events[0]['ruleId']);
    T::eq('/admin-old', $events[0]['path']);
});

T::test('feeds/onEvent: a throwing onEvent never breaks the request and reaches onError', static function (): void {
    $errs = [];
    $g = XDefend::create(['mode' => 'block', 'now' => static fn () => 6000,
        'onError' => static function ($e) use (&$errs) { $errs[] = $e; },
        'onEvent' => static function () { throw new \RuntimeException('sync boom'); }]);
    $d = $g->decide(feeds_req('203.0.113.6', '/.env'));
    T::eq(403, $d['respond']['status'], 'the request is still answered');
    T::eq(1, count($errs));
    T::ok(isset($errs[0]) && $errs[0] instanceof \Throwable, 'onError got a Throwable');
    T::ok(strpos((string) $errs[0]->getMessage(), 'sync boom') !== false, 'onError was told');
});

T::test('feeds/onEvent: refuses a non-callable onEvent', static function (): void {
    $threw = false;
    try {
        XDefend::create(['onEvent' => 42]);
    } catch (\InvalidArgumentException $e) {
        $threw = strpos($e->getMessage(), 'onEvent must be a function') !== false;
    }
    T::ok($threw, 'a non-callable onEvent is refused at construction');
});

T::test('feeds/onEvent: unset — the event is never built on the match path (now() is not reached)', static function (): void {
    $n = 0;
    $g = XDefend::create(['mode' => 'block', 'rateLimit' => false, 'hints' => false, 'now' => static function () use (&$n) { $n++; return 1000; }]);
    $d = $g->decide(feeds_req('203.0.113.8', '/.env'));
    T::eq(403, $d['respond']['status'], 'still blocks');
    T::eq(0, $n, 'no onEvent: the event timestamp\'s now() is never reached, so no event is built');
});
