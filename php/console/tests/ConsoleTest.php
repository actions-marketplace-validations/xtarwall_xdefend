<?php

declare(strict_types=1);

use XDefend\Console\DecoyReporter;
use XDefend\Console\Reporter;
use XDefend\Console\Transport;
use XDefend\Console\Wire;
use XDefend\XDefend;

final class FakeNet implements Transport
{
    /** @var list<array> every call, decoded */
    public array $calls = [];
    /** @var callable(array $call): array [status, headers, body] */
    public $answer;

    public function __construct(?callable $answer = null)
    {
        $this->answer = $answer ?? static fn () => [200, [], ''];
    }

    public function send(array $calls, float $timeoutS, int $slots, float $budgetS): array
    {
        $out = [];
        foreach ($calls as $i => $c) {
            $c['json'] = json_decode($c['body'], true);
            $c['slots'] = $slots;
            $this->calls[] = $c;
            $out[$i] = ($this->answer)($c);
        }
        return $out;
    }

    public function urls(): array
    {
        return array_map(static fn ($c) => substr($c['url'], strpos($c['url'], '/api/') ?: 0), $this->calls);
    }
}

final class CT
{
    public const ORG = '11111111-2222-4333-8444-555555555555';
    public static float $now = 1767000000000.0;
    public static array $errors = [];

    public static function trip(): string
    {
        return rtrim(strtr(base64_encode(str_repeat("\x07", 32)), '+/', '-_'), '=');
    }

    public static function k(): string
    {
        return hash_hmac('sha256', Wire::DEFEND_KEY_CONTEXT, str_repeat("\x07", 32), true);
    }

    public static function rep(FakeNet $net, array $o = []): Reporter
    {
        self::$errors = [];
        return new Reporter($o + ['consoleUrl' => 'https://console.example', 'orgId' => self::ORG, 'tripKey' => self::trip(),
            'transport' => $net, 'now' => static fn () => self::$now, 'onError' => static function (\Throwable $e): void {
                self::$errors[] = $e->getMessage();
            }, 'sharedState' => false]);
    }

    /** a signed answer as the console sends it */
    public static function answer(array $j, ?int $t = null, ?string $org = null): array
    {
        $b = json_encode($j + ['orgId' => $org ?? self::ORG]);
        $t ??= (int) floor(self::$now / 1000);
        return [200, ['x-xtarwall-defend-signature' => 't=' . $t . ',v1=' . hash_hmac('sha256', $t . '.' . $b, self::k())], $b];
    }

    public static function info(string $ip = '203.0.113.9'): array
    {
        return ['ip' => $ip, 'asn' => 64500, 'country' => 'NL', 'userAgent' => str_repeat('u', 600), 'method' => 'GET', 'path' => '/x'];
    }

    public static function dir(callable $fn): void
    {
        $dir = sys_get_temp_dir() . '/xdc-' . bin2hex(random_bytes(4));
        mkdir($dir, 0700);
        try {
            $fn(['backend' => 'file', 'dir' => $dir]);
        } finally {
            array_map('unlink', glob($dir . '/*') ?: []);
            @rmdir($dir);
        }
    }
}

T::test('console: options refused (unknown, plain http off loopback, user@host, org, short key, transport type)', static function (): void {
    $base = ['consoleUrl' => 'https://c.example', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'sharedState' => false];
    foreach ([['nope' => 1], ['consoleUrl' => 'http://c.example'], ['consoleUrl' => 'https://u:p@c.example'], ['consoleUrl' => 'ftp://c.example'],
        ['orgId' => 'x'], ['tripKey' => 'c2hvcnQ'], ['transport' => new \stdClass()]] as $bad) {
        $threw = false;
        try {
            new Reporter($bad + $base);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, json_encode(array_keys($bad)));
    }
    new Reporter(['consoleUrl' => 'http://127.0.0.1:9'] + $base);
    T::eq(gmdate('Y-m-d\\TH:i:s', 1767000000) . '.123Z', Wire::iso(1767000000123.0));
    T::eq('1970-01-01T00:00:00.000Z', Wire::iso(0.0));
});

T::test('console: repeats in one request ride as one signed event with a count; only the minimal fields, cut to their caps', static function (): void {
    $net = new FakeNet();
    $r = CT::rep($net);
    for ($i = 0; $i < 3; $i++) {
        $r->event('sqli.union-select', 'observed', CT::info() + ['body' => 'secret', 'query' => 'q=1']);
    }
    T::ok($r->drain(1));
    T::eq(['/api/defend/event'], $net->urls());
    $c = $net->calls[0];
    $j = $c['json'];
    T::eq(['v', 'orgId', 'eventId', 'ruleId', 'action', 'count', 'observedAt', 'source'], array_keys($j));
    T::eq(3, $j['count']);
    T::eq(['ip', 'asn', 'country', 'userAgent', 'method', 'path'], array_keys($j['source']));
    T::eq(512, strlen($j['source']['userAgent']));
    T::ok(preg_match('/^t=(\d+),v1=([0-9a-f]{64})$/', $c['headers']['x-xtarwall-defend-signature'], $m) === 1);
    T::eq(hash_hmac('sha256', $m[1] . '.' . $c['body'], CT::k()), $m[2], 'HMAC(K) over the exact body bytes');
});

T::test('console: the send gate holds across requests (FPM): a repeat inside the window is counted in the store, sent once after it', static function (): void {
    CT::dir(static function (array $st): void {
        $net = new FakeNet();
        $a = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
        $a->event('xss.script', 'blocked', CT::info());
        $a->drain(1);
        T::eq(1, count($net->calls));
        CT::$now += 1000;
        for ($i = 0; $i < 4; $i++) { // four more requests inside the window: no POST
            $b = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
            $b->event('xss.script', 'blocked', CT::info());
            $b->drain(0.01);
        }
        T::eq(1, count($net->calls), 'no POST per request inside the window');
        CT::$now += 5000;
        $c = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
        $c->tick();
        $c->drain(0.01);
        T::eq(2, count($net->calls));
        T::eq(4, $net->calls[1]['json']['count'], 'the repeats as one batch');
        T::ok($net->calls[0]['json']['eventId'] !== $net->calls[1]['json']['eventId']);
        CT::$now -= 6000;
    });
});

T::test('console: 312 sources per /24 and 500 per /16 waiting; drops told at most once a second with a count', static function (): void {
    $net = new FakeNet();
    $r = CT::rep($net, ['pullSeconds' => 0]);
    for ($i = 0; $i < 320; $i++) {
        $r->event('xss.script', 'observed', CT::info('198.51.100.' . ($i % 256)) + ['ip' => sprintf('198.51.%d.%d', 100, $i % 256)]);
        $r->event('r' . $i, 'observed', CT::info('198.51.100.1'));
    }
    $r->drain(1);
    T::eq(312, count($net->calls));
    T::eq(1, count(CT::$errors), implode(' | ', CT::$errors));
    T::ok(str_contains(CT::$errors[0], 'one network; ') && str_contains(CT::$errors[0], '264 events dropped'), CT::$errors[0]);
    $net2 = new FakeNet();
    $r2 = CT::rep($net2, ['pullSeconds' => 0]);
    for ($i = 0; $i < 520; $i++) {
        $r2->event('xss.script', 'observed', CT::info(sprintf('10.9.%d.1', $i)));
    }
    $r2->drain(1);
    T::eq(500, count($net2->calls));
    T::ok(str_contains(CT::$errors[0] ?? '', 'one wide network; 20'), CT::$errors[0] ?? '');
});

T::test('console: one pull per pullSeconds for all workers sharing the store; pull() forces one', static function (): void {
    CT::dir(static function (array $st): void {
        $net = new FakeNet();
        for ($i = 0; $i < 5; $i++) {
            $r = CT::rep($net, ['sharedState' => $st]);
            $r->tick();
            $r->drain(0.01);
            CT::$now += 1000;
        }
        T::eq(['/api/defend/pull'], $net->urls());
        T::eq(['v' => 1, 'orgId' => CT::ORG, 'kind' => 'pull'], $net->calls[0]['json']);
        $r = CT::rep($net, ['sharedState' => $st]);
        $r->pull();
        $r->drain(0.01);
        T::eq(2, count($net->calls));
        CT::$now += 30000;
        $r = CT::rep($net, ['sharedState' => $st]);
        $r->tick();
        $r->drain(0.01);
        T::eq(3, count($net->calls), 'due again after pullSeconds');
        CT::$now -= 35000;
    });
});

T::test('console: answers verified (signature, window, size, org) and applied to the guard; per-field watermarks; one early re-pull', static function (): void {
    CT::dir(static function (array $st): void {
        $queue = [];
        $net = new FakeNet(static function () use (&$queue) {
            return array_shift($queue) ?? [200, [], ''];
        });
        $mk = static function () use ($net, $st): array {
            $r = CT::rep($net, ['sharedState' => $st]);
            $g = XDefend::create(['reporter' => $r, 'hints' => false, 'sharedState' => $st, 'trap' => ['slam' => true]]);
            return [$r, $g];
        };
        $t = (int) floor(CT::$now / 1000);
        [$bad1, $bad2, $bad3] = [CT::answer(['mode' => 'block'], $t - 301), CT::answer(['mode' => 'block'], null, '99999999-2222-4333-8444-555555555555'),
            CT::answer(['mode' => 'block'])];
        $bad3[2] .= ' '; // body changed after signing
        $big = CT::answer(['mode' => 'block']);
        $big[1]['content-length'] = '1000001';
        foreach ([$bad1, $bad2, $bad3, $big] as $a) {
            [$r, $g] = $mk();
            $queue = [$a];
            $r->pull();
            $r->drain(0.01);
            T::eq('observe', $g->mode(), 'refused answer');
        }
        [$r, $g] = $mk();
        $queue = [CT::answer(['mode' => 'block', 'disable' => ['money.negative-amount']], $t)];
        $r->pull();
        $r->drain(0.01);
        T::eq('block', $g->mode());
        [$r2, $g2] = $mk();
        T::eq('block', $g2->mode(), 'the next request sees it (the core console record)');
        // an older answer (t - 10) for mode is stale: not applied; its pull asks for one early re-pull 1 s later
        $queue = [CT::answer(['mode' => 'observe'], $t - 10)];
        $r2->pull();
        $r2->drain(0.01);
        [$r3, $g3] = $mk();
        T::eq('block', $g3->mode(), 'a stale field never rolls back');
        $n = count($net->calls);
        CT::$now += 999;
        $r3->tick();
        $r3->drain(0.01);
        T::eq($n, count($net->calls), 'not before 1 s');
        CT::$now += 2;
        $queue = [CT::answer(['mode' => 'observe'], $t - 10)];
        [$r4] = $mk();
        $r4->tick();
        $r4->drain(0.01);
        T::eq($n + 1, count($net->calls), 'the early re-pull');
        CT::$now += 1001;
        [$r5] = $mk();
        $r5->tick();
        $r5->drain(0.01);
        T::eq($n + 1, count($net->calls), 'never chained');
        CT::$now -= 2003;
    });
});

T::test('console: a 503 is retried with the SAME event id from a later request (2, 4, 8 s), then dropped to onError', static function (): void {
    CT::dir(static function (array $st): void {
        $net = new FakeNet(static fn () => [503, [], null]);
        $r = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
        $r->event('xss.script', 'observed', CT::info());
        $r->trap('slam_blocked', CT::info() + ['ref' => 'not-a-uuid', 'count' => 2]);
        $r->drain(0.01);
        T::eq(2, count($net->calls));
        $ids = [$net->calls[0]['json']['eventId'], $net->calls[1]['json']['eventId']];
        T::eq(null, $net->calls[1]['json']['ref']);
        T::ok(array_key_exists('ref', $net->calls[1]['json']), 'trap ref is an explicit null');
        foreach ([8000, 8000, 8000] as $step) {
            CT::$now += $step;
            $x = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
            $x->tick();
            $x->drain(0.01);
        }
        T::eq(8, count($net->calls));
        foreach (array_slice($net->calls, 2) as $c) {
            T::ok(in_array($c['json']['eventId'], $ids, true), 'same event id on every retry');
        }
        T::eq(2, count(array_filter(CT::$errors, static fn ($m) => str_contains($m, 'not accepted (status 503)'))), implode(' | ', CT::$errors));
        CT::$now -= 24000;
    });
});

T::test('console: the guard hands rule matches to the reporter; nothing is sent on the request path', static function (): void {
    $net = new FakeNet();
    $r = CT::rep($net, ['pullSeconds' => 0]);
    $g = XDefend::create(['reporter' => $r, 'hints' => false, 'rateLimit' => false]);
    $g->decide(['method' => 'GET', 'url' => '/x;jsessionid=9?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', 'headers' => ['user-agent' => 'ua'], 'ip' => '203.0.113.5']);
    T::eq(0, count($net->calls), 'queued only');
    T::ok($g->drain(1.0));
    T::ok(count($net->calls) >= 1);
    T::eq('/x', $net->calls[0]['json']['source']['path']);
});

T::test('console decoy: signed with the raw trip key; a repeat inside the window is not sent again across requests; retries keep the trip id', static function (): void {
    CT::dir(static function (array $st): void {
        $status = 200;
        $net = new FakeNet(static function () use (&$status) {
            return [$status, [], null];
        });
        $mk = static fn () => new DecoyReporter(['reportUrl' => 'https://c.example/api/decoy', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net,
            'now' => static fn () => CT::$now, 'sharedState' => $st, 'onError' => static function (\Throwable $e): void {
                CT::$errors[] = $e->getMessage();
            }]);
        $req = ['ip' => '203.0.113.7', 'headers' => ['user-agent' => 'bot'], 'method' => 'GET', 'url' => '/wp-admin;jsessionid=1?x=1'];
        $d = $mk();
        $d->trip('d1', $req);
        $d->drain(0.01);
        T::eq(1, count($net->calls));
        $c = $net->calls[0];
        T::eq('/wp-admin', $c['json']['source']['path']);
        T::ok(preg_match('/^t=(\d+),v1=([0-9a-f]{64})$/', $c['headers']['x-xtarwall-signature'], $m) === 1);
        T::eq(hash_hmac('sha256', $m[1] . '.' . $c['body'], str_repeat("\x07", 32)), $m[2]);
        $d2 = $mk();
        $d2->trip('d1', $req);
        $d2->drain(0.01);
        T::eq(1, count($net->calls), 'repeat inside the window (another request)');
        $status = 503;
        $d3 = $mk();
        $d3->trip('d2', $req);
        $d3->drain(0.01);
        CT::$now += 9000;
        $d4 = $mk();
        $d4->drain(0.01);
        T::eq(3, count($net->calls));
        T::eq($net->calls[1]['json']['tripId'], $net->calls[2]['json']['tripId'], 'same trip id');
        CT::$now -= 9000;
    });
});

T::test('console decoy: 16 outstanding per /24; past 312 windows per /24 a touch is rate-bounded (burst 4) instead', static function (): void {
    $net = new FakeNet(static fn () => [503, [], null]);
    CT::$errors = [];
    $d = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net, 'maxRetries' => 4,
        'now' => static fn () => CT::$now, 'sharedState' => false, 'onError' => static function (\Throwable $e): void {
            CT::$errors[] = $e->getMessage();
        }]);
    for ($i = 0; $i < 20; $i++) {
        $d->trip('d' . $i, ['ip' => '198.51.100.' . $i]);
    }
    $d->drain(0.01);
    T::eq(16, count($net->calls), 'outstanding per network (503: the retries stay outstanding)');
    CT::$now += 1000;
    $d->drain(0.01);
    T::ok(str_contains(implode(' | ', CT::$errors), 'outstanding from one network; 4 dropped'), implode(' | ', CT::$errors));
    $ok = new FakeNet();
    $e = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $ok,
        'now' => static fn () => CT::$now, 'sharedState' => false]);
    for ($i = 0; $i < 320; $i++) {
        $e->trip('d' . $i, ['ip' => '192.0.2.' . ($i % 200)]);
        if ($i % 15 === 14) {
            $e->drain(0.01);
        }
    }
    $e->drain(0.01);
    T::eq(312 + 4, count($ok->calls), 'windows per network, then the uncoalesced burst');
    CT::$now -= 1000;
});

// XD039C (the fix round on PR #98): each test fails on 0a0b316 and passes after
function xdcRecord(array $st, string $rid): ?array
{
    $f = (glob($st['dir'] . '/*r-' . $rid . '.json') ?: [''])[0];
    return is_file($f) ? json_decode((string) file_get_contents($f), true) : null;
}

T::test('XD039C M2: the decoy record never passes its byte cap (console down, fat touches from many /16s); decoyId capped', static function (): void {
    CT::dir(static function (array $st): void {
        $net = new FakeNet(static fn () => [503, [], null]);
        CT::$errors = [];
        $prev = 0;
        for ($i = 0; $i < 90; $i++) {
            $d = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net,
                'now' => static fn () => CT::$now, 'sharedState' => $st, 'onError' => static function (\Throwable $e): void {
                    CT::$errors[] = $e->getMessage();
                }]);
            $d->trip(str_repeat('d', 3000) . $i, ['ip' => sprintf('10.%d.1.1', $i), 'headers' => ['user-agent' => str_repeat("\u{20ac}", 600)],
                'method' => 'GET', 'url' => '/' . str_repeat('p', 900)]);
            $d->drain(0.01);
            $f = (glob($st['dir'] . '/*r-xddc.json') ?: [''])[0];
            T::ok(filesize($f) <= 200000 + 4096, "record within its budget at round $i (" . filesize($f) . ')');
            $q = count((array) (xdcRecord($st, 'xddc')['q'] ?? []));
            T::ok($q >= $prev || $q >= 1 && $prev - $q <= 1, "the queue never resets ($prev -> $q at round $i)");
            $prev = max($prev, $q);
        }
        T::ok($prev > 10, 'retries were queued');
        T::eq(DecoyReporter::DECOY_ID_MAX, strlen($net->calls[0]['json']['decoyId']), 'decoyId capped');
    });
});

T::test('XD039C M3: one /48 sending fat events never fills the event record; another network is still sent', static function (): void {
    CT::dir(static function (array $st): void {
        $net = new FakeNet();
        for ($i = 0; $i < 120; $i++) {
            $r = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
            $r->event('xss.script', 'observed', ['userAgent' => str_repeat("\u{20ac}", 600)] + CT::info(sprintf('2001:db8:1:%x::1', $i)));
            $r->drain(0.01);
        }
        $r = CT::rep($net, ['sharedState' => $st, 'pullSeconds' => 0]);
        $r->event('xss.script', 'observed', CT::info('192.0.2.5'));
        $r->drain(0.01);
        $ips = array_map(static fn ($c) => $c['json']['source']['ip'] ?? ($c['json']['events'][0]['source']['ip'] ?? null), $net->calls);
        T::ok(in_array('192.0.2.5', $ips, true), 'the other network\'s event was sent');
        T::ok(count($net->calls) < 60, 'the /48 is held to its byte share (' . count($net->calls) . ' sent)');
    });
});

T::test('XD039C M4: an unreadable pull record never lets an older answer apply, and never means a pull per request; a failed store neither pulls nor applies', static function (): void {
    CT::dir(static function (array $st): void {
        $queue = [];
        $net = new FakeNet(static function () use (&$queue) {
            return array_shift($queue) ?? [200, [], ''];
        });
        $mk = static function () use ($net, $st): array {
            $r = CT::rep($net, ['sharedState' => $st]);
            return [$r, XDefend::create(['reporter' => $r, 'hints' => false, 'sharedState' => $st])];
        };
        $t = (int) floor(CT::$now / 1000);
        [$r, $g] = $mk();
        $queue = [CT::answer(['mode' => 'block'], $t)];
        $r->pull();
        $r->drain(0.01);
        T::eq('block', $g->mode());
        CT::$now += 60000;
        $pf = (glob($st['dir'] . '/*r-xdcp.json') ?: [''])[0];
        T::ok($pf !== '', 'the pull record exists');
        file_put_contents($pf, '{not json');
        $n = count($net->calls);
        $queue = [CT::answer(['mode' => 'observe'], $t - 60)];
        for ($i = 0; $i < 5; $i++) {
            [$r] = $mk();
            $r->tick();
            $r->drain(0.01);
        }
        T::eq($n + 1, count($net->calls), 'one pull for five requests');
        [, $g2] = $mk();
        T::eq('block', $g2->mode(), 'the older answer was not applied');
        CT::$now += 31000;
        $queue = [CT::answer(['mode' => 'observe'], $t + 91)];
        [$r] = $mk();
        $r->tick();
        $r->drain(0.01);
        [, $g3] = $mk();
        T::eq('observe', $g3->mode(), 'a newer answer applies once the record is readable again');
        // a store that fails (the pull record is not a plain file): no pull at all, no apply
        unlink($pf);
        mkdir($pf);
        try {
            CT::$now += 31000;
            $n = count($net->calls);
            for ($i = 0; $i < 3; $i++) {
                [$r] = $mk();
                $r->tick();
                $r->drain(0.01);
            }
            T::eq($n, count($net->calls), 'no pull while the store cannot hold the watermarks');
        } finally {
            rmdir($pf);
        }
    });
});

T::test('W12B item 26: an answer is applied only after its watermark write succeeded (a write failing after the closure applies nothing)', static function (): void {
    CT::dir(static function (array $st): void {
        $queue = [];
        $break = false;
        $net = new FakeNet(static function () use (&$queue, &$break, $st) {
            if ($break) {
                chmod($st['dir'], 0500); // the store's next write (the answer's watermark) fails; reads and the lock still work
            }
            return array_shift($queue) ?? [200, [], ''];
        });
        $applied = [];
        $t = (int) floor(CT::$now / 1000);
        $r = CT::rep($net, ['sharedState' => $st]);
        $r->attach(new \XDefend\Sink(static function ($a) use (&$applied): void {
            $applied[] = $a;
        }, static function (\Throwable $e): void {
        }));
        $queue = [CT::answer(['mode' => 'block'], $t)];
        $r->pull();
        $r->drain(0.01);
        T::eq([['mode' => 'block']], $applied, 'a healthy store: applied after the write');
        CT::$now += 60000;
        $break = true;
        $queue = [CT::answer(['mode' => 'observe'], $t + 60)];
        try {
            $r->pull();
            $r->drain(0.01);
        } finally {
            chmod($st['dir'], 0700);
        }
        T::eq([['mode' => 'block']], $applied, 'the answer whose watermark was not written is not applied');
        T::ok((bool) array_filter(CT::$errors, static fn ($m) => str_contains($m, 'not applied')), 'told: ' . implode(' | ', CT::$errors));
    });
});

T::test('W12B item 26: a failed shared store is tried again after RETRY_S (a long-lived worker backs off, never stops)', static function (): void {
    CT::dir(static function (array $st): void {
        $tell = [];
        $store = new \XDefend\Console\Store(\XDefend\SharedState::fromOption($st), static function (\Throwable $e) use (&$tell): void {
            $tell[] = $e->getMessage();
        });
        T::ok($store->update('xdct', static fn (?array $c) => ['n' => 1]), 'healthy write');
        chmod($st['dir'], 0500);
        try {
            T::eq(false, $store->update('xdct', static fn (?array $c) => ['n' => 2]), 'the write fails after the closure ran');
        } finally {
            chmod($st['dir'], 0700);
        }
        T::ok($store->degraded(), 'degraded');
        T::eq(1, count($tell), 'told once');
        T::ok($store->update('xdct', static fn (?array $c) => ['n' => 3]), 'in memory while degraded');
        T::ok($store->degraded(), 'still degraded inside RETRY_S');
        $p = new ReflectionProperty(\XDefend\Console\Store::class, 'retryAt');
        $p->setValue($store, microtime(true) - 1); // RETRY_S has passed
        T::ok(!$store->degraded(), 'the shared store is tried again');
        T::eq(1, $store->read('xdct')['n'] ?? null, 'reads the shared record again (the in-memory one was this process only)');
    });
});

T::test('W12B-2 (AUTO-SEC-W12B 1): two reporters interleaved between the watermark write and the apply never leave an older answer applied after a newer one', static function (): void {
    CT::dir(static function (array $st): void {
        $t = (int) floor(CT::$now / 1000);
        $qa = [];
        $qb = [];
        $netA = new FakeNet(static function () use (&$qa) {
            return array_shift($qa) ?? [200, [], ''];
        });
        $netB = new FakeNet(static function () use (&$qb) {
            return array_shift($qb) ?? [200, [], ''];
        });
        $b = CT::rep($netB, ['sharedState' => $st]);
        $a = CT::rep($netA, ['sharedState' => $st]);
        $applied = []; // [mode, signed time] in the order the guard got them
        $when = ['block' => $t, 'observe' => $t + 60];
        $b->attach(new \XDefend\Sink(static function ($x) use (&$applied, $when): void {
            $applied[] = [$x['mode'], $when[$x['mode']]];
        }, static function (\Throwable $e): void {
        }));
        $inA = false;
        $a->attach(new \XDefend\Sink(static function ($x) use (&$applied, &$inA, $b, $when): void {
            if (!$inA) {
                // worker B, holding a NEWER verified answer, runs its whole pull between A's watermark write and A's apply
                $inA = true;
                $b->pull();
                $b->drain(0.05);
            }
            $applied[] = [$x['mode'], $when[$x['mode']]];
        }, static function (\Throwable $e): void {
        }));
        CT::$now += 60000;
        $qa = [CT::answer(['mode' => 'block'], $t)];
        $qb = [CT::answer(['mode' => 'observe'], $t + 60)];
        $a->pull();
        $a->drain(0.05);
        T::ok($inA, 'A applied its answer');
        for ($i = 1; $i < count($applied); $i++) {
            T::ok($applied[$i][1] >= $applied[$i - 1][1], 'an older answer applied after a newer one: ' . json_encode($applied));
        }
        // the newer answer comes back on B's next pull and is the one left in force
        $qb = [CT::answer(['mode' => 'observe'], $t + 60)];
        $b->pull();
        $b->drain(0.05);
        T::eq('observe', end($applied)[0] ?? null, 'the newer policy is the one left applied: ' . json_encode($applied));
        foreach ($applied as $i => $x) {
            if ($i > 0) {
                T::ok($x[1] >= $applied[$i - 1][1], 'ordered: ' . json_encode($applied));
            }
        }
    });
});

// conformance/decoy-uncoalesced-cases.json (W12A item 54; JS: console/test/console-queue.test.js, Python:
// test_w11b3_decoy_paced_wide_network_quiet_limit): a paced wide network takes at most ~1 quiet-reserve touch a second
T::test('W12A decoy: a paced wide network takes at most ~1 quiet-reserve touch a second (decoy-uncoalesced-cases.json)', static function (): void {
    $du = json_decode((string) file_get_contents(__DIR__ . '/../../../conformance/decoy-uncoalesced-cases.json'), true);
    foreach ($du['cases'] as $c) {
        $t = 1000000.0;
        $net = new FakeNet();
        $d = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net,
            'now' => static function () use (&$t): float {
                return $t;
            }, 'sharedState' => false, 'coalesceMs' => $du['defaults']['coalesceMs']]);
        // the window table filled first (10 /16s x two /24s x 250), sent every 10 touches (each answered before the next,
        // as the JS replay awaits each; never past the 16-per-/24 outstanding share)
        $n = 0;
        for ($w = 0; $w < 10; $w++) {
            for ($i = 0; $i < 500; $i++) {
                $d->trip('d', ['ip' => sprintf('10.%d.%d.%d', $w, $i < 250 ? 0 : 1, $i % 250), 'url' => '/x']);
                if (++$n % 10 === 0) {
                    T::ok($d->drain(0.5), 'drained');
                }
            }
        }
        T::ok($d->drain(0.5), 'drained');
        T::eq(5000, count($net->calls), 'the window table');
        $k = 0;
        $flood = static function (int $m) use ($d, &$k): void {
            for ($j = 0; $j < $m; $j++, $k++) {
                $d->trip('d', ['ip' => sprintf('10.%d.%d.1', $k % 10, 2 + intdiv($k, 10)), 'url' => '/x']);
            }
            T::ok($d->drain(0.5), 'drained');
        };
        $flood($c['setupFlood']);
        $sent = [];
        for ($i = 0; $i < $c['touches']; $i++) {
            $t += $c['everyMs'];
            $flood($c['perStepFlood']);
            $ip = str_replace(['{i}', '{x}'], [(string) $i, dechex($i)], $c['attacker']);
            $before = count($net->calls);
            $d->trip('d', ['ip' => $ip, 'url' => '/x']);
            T::ok($d->drain(0.5), 'drained');
            if (count($net->calls) - $before === 1) {
                $sent[] = $i;
            }
        }
        T::eq($c['sent'], $sent, $c['id']);
    }
});

// conformance/decoy-presented-cases.json meta[]: the trip body's request object exactly (console.js requestMeta), or no
// request key at all; request comes right after source
T::test('W12A decoy: the trip body request object (decoy-presented-cases.json meta)', static function (): void {
    $dp = json_decode((string) file_get_contents(__DIR__ . '/../../../conformance/decoy-presented-cases.json'), true);
    foreach ($dp['meta'] as $c) {
        $net = new FakeNet();
        $d = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net,
            'now' => static fn () => CT::$now, 'sharedState' => false, 'coalesceMs' => 0]);
        $req = ['ip' => '203.0.113.9', 'headers' => $c['headers'], 'method' => 'GET', 'url' => '/x'];
        foreach (['presentedHeader', 'presentedScheme'] as $f) {
            if (array_key_exists($f, $c)) {
                $req[$f] = $c[$f];
            }
        }
        $d->trip('d', $req);
        T::ok($d->drain(0.5), 'drained');
        $raw = $net->calls[0]['body'];
        $b = json_decode($raw, true);
        if ($c['request'] === null) {
            T::ok(!array_key_exists('request', $b), $c['id'] . ': no request key');
            T::eq(['v', 'orgId', 'decoyId', 'tripId', 'observedAt', 'source'], array_keys($b), $c['id']);
        } else {
            T::eq($c['request'], $b['request'], $c['id']);
            T::eq(array_keys($c['request']), array_keys($b['request']), $c['id'] . ': key order');
            T::eq(['v', 'orgId', 'decoyId', 'tripId', 'observedAt', 'source', 'request'], array_keys($b), $c['id']);
            T::ok(str_contains($raw, '"request":{'), $c['id'] . ': a JSON object');
        }
    }
});

// forwarding (W12A presentedScheme): the PHP decoy guard is local-only and the live guard never reports a decoy hit, so
// a wrapper does inspect() -> DecoyGuard::presented() -> DecoyReporter::trip(); the reporter then sends the header + scheme
// that presented the canary. A route hit carries none.
T::test('W12A decoy: a canary hit forwarded with DecoyGuard::presented() carries presentedHeader / presentedScheme', static function (): void {
    $value = 'ck_fwd_canary_value_12345';
    $g = new \XDefend\DecoyGuard(['routes' => [['decoyId' => 'r1', 'path' => '/admin-old']],
        'canaries' => [['decoyId' => 'c1', 'sha256' => \XDefend\DecoyGuard::canarySha256($value)]], 'credentialHeaders' => ['Cookie', 'X-Api-Key']]);
    $net = new FakeNet();
    $d = new DecoyReporter(['reportUrl' => 'https://c.example/d', 'orgId' => CT::ORG, 'tripKey' => CT::trip(), 'transport' => $net,
        'now' => static fn () => CT::$now, 'sharedState' => false, 'coalesceMs' => 0]);
    $info = ['ip' => '203.0.113.9', 'method' => 'GET', 'url' => '/app', 'headers' => ['cookie' => $value, 'x-api-key' => $value, 'sec-fetch-site' => 'cross-site']];
    $hit = $g->inspect($info);
    T::eq(['decoyId' => 'c1', 'kind' => 'canary', 'header' => 'x-api-key', 'scheme' => 'plain'], $hit);
    $d->trip($hit['decoyId'], \XDefend\DecoyGuard::presented($info, $hit));
    $route = ['ip' => '203.0.113.10', 'method' => 'GET', 'url' => '/admin-old', 'headers' => []];
    $rhit = $g->inspect($route);
    T::eq($route, \XDefend\DecoyGuard::presented($route, $rhit), 'a route hit: info unchanged');
    $d->trip($rhit['decoyId'], \XDefend\DecoyGuard::presented($route, $rhit));
    T::ok($d->drain(0.5), 'drained');
    $by = [];
    foreach ($net->calls as $call) {
        $by[$call['json']['decoyId']] = $call['json'];
    }
    T::eq(['fetchSite' => 'cross-site', 'presentedHeader' => 'x-api-key', 'presentedScheme' => 'plain'], $by['c1']['request']);
    T::ok(!array_key_exists('request', $by['r1']), 'a route hit: no request key');
});
