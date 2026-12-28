<?php

declare(strict_types=1);

// The console side of the core package (Reporter.php / Sink.php / Slam.php): the reporter interface, verified answers
// applied and bounded again, slam (conformance/slam-cases.json replayed whole), trap events coalesced, reported paths
// without ;params, the observe-mode body refusals under a slammed body rule, and the core holding no network code.

use XDefend\Reporter;
use XDefend\Sink;
use XDefend\Rules;
use XDefend\Slam;
use XDefend\XDefend;

final class FakeReporter implements Reporter
{
    public ?Sink $sink = null;
    public array $events = [];
    public array $traps = [];
    public int $ticks = 0;
    public int $pulls = 0;

    public function attach(Sink $sink): void
    {
        if ($this->sink !== null) {
            throw new \RuntimeException('attached twice');
        }
        $this->sink = $sink;
    }

    public function event(string $ruleId, string $action, array $info): void
    {
        $this->events[] = [$ruleId, $action, $info];
    }

    public function trap(string $kind, array $info): void
    {
        $this->traps[] = [$kind, $info];
    }

    public function tick(): void
    {
        $this->ticks++;
    }

    public function pull(): void
    {
        $this->pulls++;
    }

    public function drain(float $seconds): bool
    {
        return true;
    }

    public function apply($answer): void
    {
        $this->sink->apply($answer);
    }
}

final class RT
{
    public const SLAM_ID = '6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b';

    /** @return array{0:XDefend,1:FakeReporter} */
    public static function guard(array $o = [], ?FakeReporter $rep = null): array
    {
        $rep ??= new FakeReporter();
        $trap = ['slam' => ($o['slam'] ?? true) !== false, 'caseSensitivePaths' => ($o['caseSensitivePaths'] ?? false) === true];
        unset($o['slam'], $o['caseSensitivePaths']);
        $g = XDefend::create($o + ['reporter' => $rep, 'trap' => $trap, 'hints' => false, 'rateLimit' => false]);
        return [$g, $rep];
    }

    public static function req(string $method, string $url, array $extra = []): array
    {
        return $extra + ['method' => $method, 'url' => $url, 'headers' => ['user-agent' => 'slam-conformance/1'], 'ip' => '203.0.113.9'];
    }

    public static function slam(?string $path = null, ?string $rule = null, string $method = 'GET', $seconds = 3600, string $id = self::SLAM_ID): array
    {
        $s = ['id' => $id, 'seconds' => $seconds, 'method' => $method];
        if ($path !== null) {
            $s['path'] = $path;
        }
        if ($rule !== null) {
            $s['ruleId'] = $rule;
        }
        return $s;
    }

    public static function status(array $d): int
    {
        return $d['respond'] ? (int) $d['respond']['status'] : 200;
    }

    public static function shape(string $name)
    {
        if ($name === 'cycle') {
            $o = new \stdClass();
            $o->amount = 5;
            $o->self = $o;
            return $o;
        }
        $o = ['amount' => -5];
        for ($i = 0; $i < 20000; $i++) {
            $o = ['a' => $o];
        }
        return $o;
    }
}

T::test('reporter: conformance/slam-cases.json replayed whole (slamPath and decisions)', static function (): void {
    $c = json_decode((string) file_get_contents(XDEFEND_REPO . '/conformance/slam-cases.json'), true);
    T::eq('xdefend-slam-conformance', $c['format']);
    T::ok(count($c['slamPath']) >= 50 && count($c['decisions']) >= 30, 'case counts');
    $bad = [];
    foreach ($c['slamPath'] as $k) {
        $got = Slam::slamPath($k['input'], $k['caseSensitive']);
        if ($got !== $k['expect']) {
            $bad[] = 'slamPath(' . json_encode($k['input'], JSON_UNESCAPED_UNICODE) . ', ' . var_export($k['caseSensitive'], true) . ') = ' . json_encode($got, JSON_UNESCAPED_UNICODE) . ', want ' . json_encode($k['expect'], JSON_UNESCAPED_UNICODE);
        }
    }
    foreach ($c['decisions'] as $k) {
        $o = $k['options'];
        [$g, $rep] = RT::guard(['slam' => ($o['slam'] ?? null) !== false, 'caseSensitivePaths' => ($o['caseSensitivePaths'] ?? null) === true,
            'allowBlock' => ($o['allowBlock'] ?? null) !== false, 'strictUploads' => ($o['strictUploads'] ?? null) === true,
            'failClosedUnknownLength' => ($o['failClosedUnknownLength'] ?? null) === true]);
        $rep->apply(['slam' => $k['slams']]);
        $r = $k['request'];
        $info = RT::req($r['method'], $r['url']);
        if (is_array($r['headers'] ?? null)) {
            $info['headers'] = $r['headers'] + $info['headers']; // request.headers (ul-* vectors)
        }
        if (array_key_exists('body', $r)) {
            $info['body'] = $r['body'];
        }
        if (isset($r['bodyShape'])) {
            $info['body'] = RT::shape($r['bodyShape']);
        }
        if (!empty($r['unscanned'])) {
            $info['unread'] = 'unscanned'; // the adapter's mark for a part it could not read
        }
        $d = $g->decide($info);
        $want = $k['expect'];
        if (RT::status($d) !== $want['status'] || $d['rule'] !== $want['rule']) {
            $bad[] = "{$k['id']}: got " . RT::status($d) . ' ' . json_encode($d['rule']) . ", want {$want['status']} " . json_encode($want['rule']);
        }
    }
    T::ok(!$bad, implode("\n", $bad));
});

T::test('reporter: folds equal guard.js slamFolds on hard strings (İ, final sigma, ß, ſ, K-sign, ᾀ, ﬀ, ǅ, 𐐀)', static function (): void {
    // expected values computed with Node: [p.toLowerCase(), foldLowerEach(p), foldUpperLowerEach(p)] (guard.js)
    $cases = [
        '/ΑΣ' => ['/ας', '/ασ', '/ασ'],
        '/ΑΣΑ' => ['/ασα', '/ασα', '/ασα'],
        '/Σ' => ['/σ', '/σ', '/σ'],
        '/İX' => ["/i\u{307}x", '/ix', '/ix'],
        '/ſ' => ['/ſ', '/ſ', '/s'],
        "/\u{212a}" => ['/k', '/k', '/k'],
        '/ß' => ['/ß', '/ß', '/ß'],
        '/ᾀ' => ['/ᾀ', '/ᾀ', '/ᾀ'],
        '/ﬀ' => ['/ﬀ', '/ﬀ', '/ﬀ'],
        '/ǅ' => ['/ǆ', '/ǆ', '/ǆ'],
        '/𐐀' => ['/𐐨', '/𐐨', '/𐐨'],
        '/ϑ' => ['/ϑ', '/ϑ', '/θ'],
        '/ı' => ['/ı', '/ı', '/i'],
        "/A\u{0301}Σ." => ["/a\u{0301}ς.", "/a\u{0301}σ.", "/a\u{0301}σ."],
    ];
    foreach ($cases as $p => $want) {
        T::eq($want, Slam::folds($p, false), 'folds ' . $p);
    }
    T::eq(['/ΑΣ'], Slam::folds('/ΑΣ', true));
});

T::test('reporter: an answer sets mode, toggles and blocks, bounded again; events carry only the minimal fields', static function (): void {
    $errors = [];
    [$g, $rep] = RT::guard(['onError' => static function ($e) use (&$errors) { $errors[] = $e; }]);
    T::ok(!$g->local());
    T::eq('observe', $g->mode());
    T::eq('probe.secret-file', $g->decide(RT::req('GET', '/.env'))['rule']);
    $rep->apply(json_decode('{"mode":"block","disable":["money.negative-amount","probe.secret-file",3],"block":["198.51.100.7",5,"nope"],"blockSeconds":60}'));
    T::eq('block', $g->mode());
    T::eq(['money.negative-amount'], $g->consoleDisabled());
    T::eq(403, RT::status($g->decide(RT::req('GET', '/.env'))));
    T::ok($g->isBlocked('198.51.100.7'), 'console block applied');
    T::ok($g->decide(RT::req('GET', '/pay?amount=-5'))['rule'] !== 'money.negative-amount', 'console toggle off');
    $rep->apply(['mode' => 'weird']);
    T::eq('block', $g->mode());
    T::eq([['probe.secret-file', 'observed'], ['probe.secret-file', 'blocked']], array_map(static fn ($e) => [$e[0], $e[1]], array_slice($rep->events, 0, 2)));
    T::eq(['ip' => '203.0.113.9', 'asn' => null, 'country' => null, 'userAgent' => 'slam-conformance/1', 'method' => 'GET', 'path' => '/.env'], $rep->events[0][2]);
    T::ok($rep->ticks >= 3, 'tick on every request');
    $g->pull();
    T::eq(1, $rep->pulls);
    T::ok($g->drain(1.0));
    [$g2, $rep2] = RT::guard(['allowBlock' => false]);
    $rep2->apply(['mode' => 'block']);
    T::eq('observe', $g2->mode(), 'allowBlock false: the console never turns blocking on');
    T::eq([], $errors);
});

T::test('reporter: refused options, a reporter of the wrong type, a second guard, trap slam without a reporter', static function (): void {
    foreach (['consoleUrl' => 'https://x', 'orgId' => 'x', 'tripKey' => 'x', 'fetch' => 'x'] as $k => $v) {
        $threw = false;
        try {
            XDefend::create([$k => $v]);
        } catch (\InvalidArgumentException $e) {
            $threw = str_contains($e->getMessage(), 'xdefend-console');
        }
        T::ok($threw, "$k refused, pointing at the console package");
    }
    $threw = false;
    try {
        XDefend::create(['reporter' => new \stdClass()]);
    } catch (\InvalidArgumentException $e) {
        $threw = true;
    }
    T::ok($threw, 'not a Reporter');
    $rep = new FakeReporter();
    XDefend::create(['reporter' => $rep]);
    $threw = false;
    try {
        XDefend::create(['reporter' => $rep]);
    } catch (\InvalidArgumentException $e) {
        $threw = str_contains($e->getMessage(), 'attached twice');
    }
    T::ok($threw, 'one reporter per guard');
    $g = XDefend::create(['trap' => ['slam' => true], 'hints' => false]);
    T::ok($g->local() && $g->slam()['slams'] === [] && $g->drain() === true, 'local-only: no slams, drain true');
});

T::test('reporter: slam parse bounds (uuid, 1 s..1 day, known rule, broad paths refused, one method, HEAD as GET, 100 max)', static function (): void {
    [$g, $rep] = RT::guard();
    $list = [RT::slam('/'), RT::slam('/a*'), RT::slam('/x?y'), RT::slam('/ok', null, 'get'), RT::slam(null, 'nope.rule'),
        RT::slam('/ok', null, 'GET', 0), RT::slam('/ok', null, 'GET', 3600, 'not-a-uuid'), ['id' => RT::SLAM_ID, 'path' => '/a', 'method' => 'GET'],
        RT::slam('/Admin', null, 'HEAD', [90])];
    $rep->apply(['slam' => $list]);
    $s = $g->slam();
    T::ok($s['on']);
    T::eq(1, count($s['slams']));
    T::eq(['/admin', 'GET', null], [$s['slams'][0]['path'], $s['slams'][0]['method'], $s['slams'][0]['ruleId']]);
    T::eq(403, RT::status($g->decide(RT::req('HEAD', '/ADMIN/'))));
    T::eq(200, RT::status($g->decide(RT::req('POST', '/admin'))), 'another method passes');
    $many = [];
    for ($i = 0; $i < 150; $i++) {
        $many[] = RT::slam('/p' . $i, null, 'GET', 60, sprintf('6f1c2a7e-3b4d-4e5f-8a9b-%012x', $i));
    }
    $rep->apply(['slam' => $many]);
    T::eq(100, count($g->slam()['slams']));
    $rep->apply(['slam' => []]);
    T::eq(0, count($g->slam()['slams']), '[] clears');
    [$g2, $rep2] = RT::guard(['slam' => false]);
    $rep2->apply(['slam' => [RT::slam('/admin')]]);
    T::eq(200, RT::status($g2->decide(RT::req('GET', '/admin'))), 'trap slam off: ignored');
});

T::test('reporter: trap events: rule_slammed once per id, slam_blocked coalesced per source a minute with a count', static function (): void {
    $t = 1000000.0;
    [$g, $rep] = RT::guard(['now' => static function () use (&$t) { return $t; }]);
    $rep->apply(['slam' => [RT::slam('/admin')]]);
    $rep->apply(['slam' => [RT::slam('/admin')]]);
    T::eq(1, count($rep->traps));
    T::eq('rule_slammed', $rep->traps[0][0]);
    T::eq(['ip' => null, 'asn' => null, 'country' => null, 'userAgent' => null, 'method' => null, 'path' => '/admin', 'ref' => RT::SLAM_ID, 'count' => 1], $rep->traps[0][1]);
    for ($i = 0; $i < 3; $i++) {
        T::eq(403, RT::status($g->decide(RT::req('GET', '/admin;jsessionid=S3CR3T?q=1'))));
    }
    T::eq(2, count($rep->traps));
    T::eq('slam_blocked', $rep->traps[1][0]);
    T::eq('/admin', $rep->traps[1][1]['path'], 'reported path without ;params or query');
    $t += 60001;
    $g->decide(RT::req('GET', '/admin'));
    T::eq(3, count($rep->traps));
    T::eq(3, $rep->traps[2][1]['count'], 'the two coalesced repeats ride along');
});

T::test('reporter: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam (W11C item 18)', static function (): void {
    [$g, $rep] = RT::guard(['now' => static function () { return 1e12; }, 'onError' => static function ($e): void {}]);
    $one = RT::slam('/admin', null, 'GET', 600);
    $rep->apply(['slam' => [$one]]);
    for ($i = 0; $i < XDefend::TRAP_SOURCES + 10; $i++) {
        $g->decide(['method' => 'GET', 'url' => '/admin', 'headers' => ['user-agent' => 't'], 'ip' => '10.' . (($i >> 8) & 255) . '.' . ($i & 255) . '.1']);
    }
    $blocked = static function () use ($rep): int {
        return count(array_filter($rep->traps, static function ($x) { return $x[0] === 'slam_blocked'; }));
    };
    T::eq(XDefend::TRAP_SOURCES - 1, $blocked(), 'the table is full: the first rule_slammed holds one slot');
    $id2 = '7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d';
    $rep->apply(['slam' => [$one, RT::slam('/export', null, 'GET', 600, $id2)]]);
    $refs = [];
    foreach ($rep->traps as $x) {
        if ($x[0] === 'rule_slammed') {
            $refs[] = $x[1]['ref'];
        }
    }
    T::eq([RT::SLAM_ID, $id2], $refs, "the new slam's notice is sent");
    T::eq(403, RT::status($g->decide(RT::req('GET', '/admin', ['ip' => '10.200.0.1']))), 'blocking is unaffected');
    T::eq(XDefend::TRAP_SOURCES - 1, $blocked(), 'a new attacker source is still capped');
});

T::test('reporter: reported paths are built from the raw target with ;params cut (raw and encoded), never decoded across', static function (): void {
    T::eq('/a/.env', Slam::reportPath('/a;token=x%2FS3CR3T/.env?x=1'));
    T::eq('/admin', Slam::reportPath('/admin%3Bjsessionid=abc'));
    T::eq('/a/b', Slam::reportPath('http://h/a/b;x'));
    T::eq('/a', Slam::reportPath('/a;x/S3CR3T', true));
    [$g, $rep] = RT::guard();
    $g->decide(RT::req('GET', '/x;sid=S3CR3T/.env'));
    T::eq('/x/.env', $rep->events[0][2]['path']);
});

T::test('reporter: observe-mode body refusals under a slammed body rule (too-large 413, encoding 415, cut / deep / unread 403)', static function (): void {
    $mk = static function (array $o = []): XDefend {
        [$g, $rep] = RT::guard($o);
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        return $g;
    };
    $post = static fn (array $x) => RT::req('POST', '/pay', $x);
    T::eq([413, 'body.too-large'], [RT::status($d = $mk()->decide($post(['unread' => 'too-large']))), $d['rule']]);
    T::eq([415, 'body.encoding'], [RT::status($d = $mk()->decide($post(['unread' => 'encoding']))), $d['rule']]);
    T::eq([403, 'body.unscanned'], [RT::status($d = $mk()->decide($post(['body' => str_repeat('a', 20000)]))), $d['rule']], 'cut at maxBody');
    T::eq([403, 'body.unscanned'], [RT::status($d = $mk()->decide($post(['bodyUnread' => true]))), $d['rule']], 'opaque / short / no input');
    T::eq([403, 'body.unscanned'], [RT::status($d = $mk(['disable' => ['body.too-large']])->decide($post(['unread' => 'too-large']))), $d['rule']], 'toggle dropped');
    T::eq([403, 'body.unscanned'], [RT::status($d = $mk(['disable' => ['body.uninspectable']])->decide($post(['uninspectable' => true]))), $d['rule']]);
    T::eq([403, 'body.uninspectable'], [RT::status($d = $mk()->decide($post(['uninspectable' => true]))), $d['rule']]);
    T::eq(403, RT::status($mk()->decide($post(['body' => '{"amount":-5}']))), 'the slammed rule itself blocks in observe');
    // another rule matched observe-only: the refusal stands, that rule kept
    $d = $mk()->decide(RT::req('POST', '/.env', ['unread' => 'too-large']));
    T::eq([413, 'probe.secret-file'], [RT::status($d), $d['rule']]);
    // no slam: unchanged (observe passes)
    [$g] = RT::guard();
    T::eq(200, RT::status($g->decide($post(['bodyUnread' => true, 'body' => str_repeat('a', 20000)]))));
    // body inspection off: one warning per slam, never a refusal
    $errs = [];
    [$g, $rep] = RT::guard(['inspectBody' => false, 'onError' => static function ($e) use (&$errs) { $errs[] = $e->getMessage(); }]);
    $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
    $h = ['user-agent' => 'x', 'content-length' => '20'];
    T::eq(200, RT::status($g->decide($post(['headers' => $h, 'body' => '{"amount":-5}']))));
    $g->decide($post(['headers' => $h]));
    T::eq(1, count(array_filter($errs, static fn ($m) => str_starts_with($m, 'slam_ineffective'))));
});

T::test('reporter: an engine error or an unreadable request under a slammed rule is a 403 whatever the toggles and mode', static function (): void {
    foreach ([['mode' => 'observe'], ['mode' => 'observe', 'disable' => ['body.uninspectable']], ['mode' => 'block', 'disable' => ['body.uninspectable']]] as $o) {
        [$g, $rep] = RT::guard($o);
        $rep->apply(['slam' => [RT::slam(null, 'probe.secret-file')]]);
        // a raw invalid UTF-8 byte in the target: the /u rule patterns fail on it (an engine error, RegexError)
        T::eq([403, 'body.uninspectable'], [RT::status($d = $g->decide(RT::req('GET', "/x\xff"))), $d['rule']], 'engine error ' . json_encode($o));
        [$g, $rep] = RT::guard($o);
        $rep->apply(['slam' => [RT::slam(null, 'probe.secret-file')]]);
        T::eq(403, RT::status($g->decide(RT::req('GET', '/x', ['uninspectable' => true, 'requestUnread' => true]))), 'unbuilt request ' . json_encode($o));
        if ($o['mode'] === 'observe') {
            T::eq(200, RT::status($g->decide(RT::req('GET', '/x', ['uninspectable' => true]))), 'an unread body under a slammed rule that reads no body: not refused');
        }
        T::eq(403, RT::status($g->decide(RT::req('GET', '/x?' . str_repeat('a', 9000)))), 'query past the cap');
    }
    // no slam: an engine error in observe mode with the toggle off passes, as before
    [$g] = RT::guard(['disable' => ['body.uninspectable']]);
    T::eq(200, RT::status($g->decide(RT::req('GET', "/x\xff"))));
});

// REVIEW-XD-PR113 MEDIUM 2 + LOW 1: an engine error under a slammed rule is refused in any mode AND, in block mode, counts
// toward the rate limit like any refused match (as Ruby), so repeated errors reach 429; it reaches onError only, never the
// reporter (as Ruby). A raw invalid UTF-8 byte in the target makes the /u rule patterns fail (RegexError in matchInfo).
T::test('reporter: an engine error under a slammed rule counts toward the rate limit in block mode, never reported', static function (): void {
    $rl = ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 60];
    foreach ([['block', [403, 403, 429]], ['observe', [403, 403, 403]]] as [$mode, $want]) {
        [$g, $rep] = RT::guard(['mode' => $mode, 'rateLimit' => $rl, 'disable' => ['body.uninspectable'], 'onError' => static function ($e): void {}]);
        $rep->apply(['slam' => [RT::slam(null, 'probe.secret-file')]]);
        $got = [];
        for ($i = 0; $i < 3; $i++) {
            $got[] = RT::status($g->decide(RT::req('GET', "/x\xff")));
        }
        T::eq($want, $got, $mode . ': repeated engine errors under a slam');
        T::eq([], array_values(array_filter($rep->events, static fn ($e) => $e[0] === 'body.uninspectable')), $mode . ': never reported');
    }
});

// REVIEW-XD-PR113 LOW 1: failClosed (an error outside the rule matching, here a PCRE backtrack-limit error in the slam
// stage's request context) counts toward the rate limit in block mode too, under a slam and without one
T::test('reporter: failClosed counts toward the rate limit in block mode (slam stage PCRE error; plain failClosed)', static function (): void {
    $rl = ['matches' => 2, 'perSeconds' => 60, 'holdSeconds' => 60];
    $saved = [Rules::$P['overlong'], ini_get('pcre.jit')];
    Rules::$P['overlong'] = '~(a+)+$~'; // backtracks past pcre.backtrack_limit on a run of a's ending in another byte
    ini_set('pcre.jit', '0');
    try {
        $url = '/' . str_repeat('a', 40) . '!';
        foreach ([['block', [403, 403, 429]], ['observe', [403, 403, 403]]] as [$mode, $want]) {
            $errs = [];
            [$g, $rep] = RT::guard(['mode' => $mode, 'rateLimit' => $rl, 'disable' => ['body.uninspectable'],
                'onError' => static function ($e) use (&$errs): void { $errs[] = $e; }]);
            $rep->apply(['slam' => [RT::slam(null, 'probe.secret-file')]]);
            $got = [];
            for ($i = 0; $i < 3; $i++) {
                $got[] = RT::status($g->decide(RT::req('GET', $url)));
            }
            T::eq($want, $got, $mode . ': repeated slam-stage engine errors');
            T::ok($errs && $errs[0] instanceof \XDefend\RegexError, $mode . ': the engine error reached onError');
        }
    } finally {
        Rules::$P['overlong'] = $saved[0];
        ini_set('pcre.jit', (string) $saved[1]);
    }
    // no slam: failClosed's 403 in block mode (body.uninspectable on) counts as well
    [$g] = RT::guard(['mode' => 'block', 'rateLimit' => $rl]);
    $fc = new \ReflectionMethod($g, 'failClosed');
    $info = RT::req('GET', '/x');
    T::eq([403, 403], [RT::status($fc->invoke($g, '203.0.113.9', $info)), RT::status($fc->invoke($g, '203.0.113.9', $info))]);
    T::eq(429, RT::status($g->decide($info)), 'two failClosed refusals reach the limit');
});

T::test('reporter: the method limits a slam; a path slam denies in block and observe; unreadable targets refused', static function (): void {
    [$g, $rep] = RT::guard(['mode' => 'block']);
    $rep->apply(['slam' => [RT::slam('/admin', null, 'POST')]]);
    T::eq(200, RT::status($g->decide(RT::req('GET', '/admin'))));
    T::eq(403, RT::status($g->decide(RT::req('POST', '/a/../ADMIN;x'))));
    T::eq(403, RT::status($g->decide(RT::req('GET', '/other#frag'))), 'a raw # while a slam is active');
    T::eq(403, RT::status($g->decide(RT::req('GET', '/' . str_repeat('a', 5000)))), 'a path past the cap');
});

T::test('reporter: a response tripwire hit reaches the reporter (rule response.tripwire, path from the raw target)', static function (): void {
    [$g, $rep] = RT::guard();
    $g->tripEvent('blocked', RT::req('GET', '/r;s=1/x?q'), '1');
    $g->tripEvent('not_scannable', RT::req('GET', '/r'), null, 'too-large');
    T::eq(1, count($rep->events));
    T::eq(['response.tripwire', 'blocked', '/r/x'], [$rep->events[0][0], $rep->events[0][1], $rep->events[0][2]['path']]);
});

T::test('reporter: the core never references the console package or a network function', static function (): void {
    foreach (glob(__DIR__ . '/../src/{,*/}*.php', GLOB_BRACE) as $f) {
        $src = (string) file_get_contents($f);
        T::ok(!preg_match('/\\buse\\s+\\\\?XDefend\\\\Console|\\bnew\\s+\\\\?XDefend\\\\Console|XDefend\\\\Console\\\\\\w+::/', $src), basename($f) . ' uses the console package');
        T::ok(!preg_match('/\b(curl_\w+|fsockopen|pfsockopen|stream_socket_\w+|socket_\w+|stream_context_create)\s*\(/i', $src), basename($f) . ' has a network call');
        T::ok(!preg_match('/file_get_contents\s*\(\s*[\'"]https?:/i', $src), basename($f) . ' reads a URL');
    }
});

T::test('reporter: the adapter marks an opaque binary body and a short body unread (403 under a slammed body rule only)', static function (): void {
    $open = static function (string $bytes): callable {
        return static function () use ($bytes) {
            $fh = fopen('php://memory', 'w+');
            fwrite($fh, $bytes);
            rewind($fh);
            return $fh;
        };
    };
    $cases = [
        'opaque' => [['content-type' => 'application/octet-stream', 'content-length' => '6'], "\x00\x01\x02\xff\xfe\x00"],
        'short' => [['content-type' => 'application/json', 'content-length' => '100'], '{"a":1}'],
    ];
    foreach ($cases as $name => [$h, $bytes]) {
        [$g, $rep] = RT::guard();
        $info = \XDefend\Globals::build($g, 'POST', '/pay', $h + ['user-agent' => 'x'], '203.0.113.9', null, [], $open($bytes), null);
        T::ok(($info['bodyUnread'] ?? null) === true, "$name marked unread");
        T::eq(200, RT::status($g->decide($info)), "$name: no slam, unchanged");
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        T::eq([403, 'body.unscanned'], [RT::status($d = $g->decide($info)), $d['rule']], "$name under the slam");
    }
    [$g] = RT::guard();
    $info = \XDefend\Globals::build($g, 'POST', '/pay', ['content-type' => 'application/json', 'content-length' => '7'], null, null, [], $open('{"a":1}'), null);
    T::ok(!isset($info['bodyUnread']), 'a whole JSON body is not unread');
});

T::test('reporter: console state reaches the next request through the shared store (no second rule_slammed)', static function (): void {
    $dir = sys_get_temp_dir() . '/xd-console-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    try {
        $o = ['sharedState' => ['backend' => 'file', 'dir' => $dir]];
        [$g, $rep] = RT::guard($o);
        $rep->apply(['mode' => 'block', 'disable' => ['money.negative-amount'], 'block' => ['198.51.100.7'], 'slam' => [RT::slam('/admin')]]);
        T::eq(1, count($rep->traps));
        [$g2, $rep2] = RT::guard($o); // the next request: a fresh guard
        T::eq('block', $g2->mode());
        T::eq(['money.negative-amount'], $g2->consoleDisabled());
        T::eq(403, RT::status($g2->decide(RT::req('GET', '/ADMIN'))));
        T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '198.51.100.7']))), 'console block carried over');
        T::eq([], array_values(array_filter($rep2->traps, static fn ($t) => $t[0] === 'rule_slammed')));
        $rep2->apply(['slam' => []]);
        [$g3] = RT::guard($o);
        T::eq(0, count($g3->slam()['slams']), 'a cleared list is cleared for later requests too');
    } finally {
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    }
});

// AUTO-SEC-XD039 items 1, 3, 4, 5(+5b), 6 (scanner on the XD039 WIP commits), each with the probe that showed it
function xdConsoleDir(callable $fn): void
{
    $dir = sys_get_temp_dir() . '/xd-console-' . bin2hex(random_bytes(4));
    mkdir($dir, 0700);
    try {
        $fn(['sharedState' => ['backend' => 'file', 'dir' => $dir]], $dir);
    } finally {
        array_map('unlink', glob($dir . '/*') ?: []);
        @rmdir($dir);
    }
}

T::test('reporter: a console block survives the shared-store record loads of later decisions (AUTO-SEC-XD039 item 1)', static function (): void {
    xdConsoleDir(static function (array $o): void {
        [$g, $rep] = RT::guard($o + ['mode' => 'block']);
        $rep->apply(['block' => ['198.51.100.7', '10.1.2.3']]);
        foreach (['198.51.100.7', '10.1.2.3'] as $ip) {
            T::eq(403, RT::status($g->decide(RT::req('GET', '/', ['ip' => $ip]))), "same guard $ip");
            T::eq(403, RT::status($g->decide(RT::req('GET', '/', ['ip' => $ip]))), "same guard again $ip (after a record import)");
            [$g2] = RT::guard($o + ['mode' => 'block']);
            T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => $ip]))), "next request $ip");
        }
        T::eq(200, RT::status($g->decide(RT::req('GET', '/', ['ip' => '198.51.100.8']))));
    });
});

T::test('reporter: a path slam on /admin also holds for the front controller /index.php/admin (AUTO-SEC-XD039 item 3)', static function (): void {
    [$g, $rep] = RT::guard();
    $rep->apply(['slam' => [RT::slam('/admin')]]);
    foreach (['/admin', '/index.php/admin', '/INDEX.PHP/Admin', '/sub/index.php/admin', '/index.php/admin?x=1'] as $p) {
        T::eq(403, RT::status($g->decide(RT::req('GET', $p))), $p);
    }
    foreach (['/index.php', '/index.php/other', '/adminx', '/index.phpx/admin'] as $p) {
        T::eq(200, RT::status($g->decide(RT::req('GET', $p))), $p);
    }
});

T::test('reporter: the shared console record has a lifetime (7 days), also in real APCu (AUTO-SEC-XD039 item 4)', static function (): void {
    xdConsoleDir(static function (array $o, string $dir): void {
        [, $rep] = RT::guard($o);
        $rep->apply(['mode' => 'block']);
        $f = glob($dir . '/*console*.json') ?: [];
        T::eq(1, count($f));
        T::eq(7 * 86400, json_decode((string) file_get_contents($f[0]), true)['x'] ?? null);
    });
    if (!xdApcuReal()) {
        return; // the php-apcu CI job runs this with the real extension
    }
    $ns = 'xd-console-ttl-' . bin2hex(random_bytes(4));
    [, $rep] = RT::guard(['sharedState' => ['backend' => 'apcu', 'namespace' => $ns]]);
    $rep->apply(['mode' => 'block']);
    $hit = null;
    foreach (new \APCUIterator('/:r:console$/', APC_ITER_KEY) as $k => $e) {
        $i = apcu_key_info($k);
        if (is_array($i) && (int) $i['ttl'] >= 6 * 86400) {
            $hit = (int) $i['ttl'];
        }
    }
    T::ok($hit !== null, 'an APCu console record lives for days, not the store default of 60 s');
});

T::test('reporter: a slam path round-trips through the shared store unchanged (AUTO-SEC-XD039 item 5 / 5b)', static function (): void {
    foreach (['/a%3Fb' => '/a?b', '/a%23b' => '/a#b', '/a%2541' => '/a%41', '/a%253Bb' => '/a%3bb', '/Caf%C3%A9' => null] as $raw => $want) {
        xdConsoleDir(static function (array $o) use ($raw, $want): void {
            [$g, $rep] = RT::guard($o);
            $rep->apply(['slam' => [RT::slam($raw)]]);
            $p = $g->slam()['slams'][0]['path'] ?? null;
            T::ok($p !== null, "$raw applied");
            if ($want !== null) {
                T::eq($want, $p, $raw);
            }
            [$g2] = RT::guard($o);
            T::eq($p, $g2->slam()['slams'][0]['path'] ?? null, "$raw reloaded");
            T::eq(403, RT::status($g2->decide(RT::req('GET', $raw))), "$raw denied in the next request");
        });
    }
});

T::test('reporter: two workers applying answers to different fields both reach the store (AUTO-SEC-XD039 item 6)', static function (): void {
    xdConsoleDir(static function (array $o): void {
        [$g1, $r1] = RT::guard($o);
        [$g2, $r2] = RT::guard($o); // both loaded the (empty) record before either saved
        $r1->apply(['mode' => 'block', 'block' => ['198.51.100.7']]);
        $r2->apply(['slam' => [RT::slam('/admin')], 'block' => ['198.51.100.9']]);
        [$g3] = RT::guard($o);
        T::eq('block', $g3->mode(), 'worker 1 mode kept');
        T::eq(1, count($g3->slam()['slams']), 'worker 2 slam kept');
        T::eq(403, RT::status($g3->decide(RT::req('GET', '/', ['ip' => '198.51.100.7']))));
        T::eq(403, RT::status($g3->decide(RT::req('GET', '/', ['ip' => '198.51.100.9']))));
    });
});

T::test('reporter: console blocks stay in the console record, never copied into another source\'s record (XD039B review)', static function (): void {
    xdConsoleDir(static function (array $o, string $dir): void {
        [$g, $rep] = RT::guard($o + ['mode' => 'block', 'rateLimit' => true]);
        $rep->apply(['block' => array_map(static fn ($i) => '198.51.' . intdiv($i, 200) . '.' . ($i % 200), range(0, 299))]);
        $g->decide(RT::req('GET', '/x?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', ['ip' => '203.0.113.50'])); // a repeat-match persist
        $other = 0;
        foreach (glob($dir . '/*.json') ?: [] as $f) {
            if (strpos($f, 'console') === false) {
                $other += count((array) (json_decode((string) file_get_contents($f), true)['b'] ?? []));
            }
        }
        T::ok(count(glob($dir . '/*.json') ?: []) >= 2, 'the source record was written');
        T::eq(0, $other, 'no console block in a source record');
        [$g2] = RT::guard($o + ['mode' => 'block']);
        T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '198.51.0.0']))), 'the first console block of a /24 carried (blockIp caps per network apply as before)');
    });
});

// XD039C (the fix round on PR #98): each test fails on 0a0b316 and passes after
function xdDecoyOpts(array $o): array
{
    return $o + ['mode' => 'block', 'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]]];
}

T::test('XD039C H1: 300 console blocks with the shared store on all take effect, many in one /16 and one /24 included', static function (): void {
    xdConsoleDir(static function (array $o): void {
        $ips = [];
        for ($i = 1; $i <= 100; $i++) {
            $ips[] = $i . '.20.30.' . (40 + $i % 50);          // 100 different /8s
            $ips[] = '198.51.' . intdiv($i, 4) . '.' . ($i % 250); // one /16
            $ips[] = '203.0.113.' . $i;                          // one /24
        }
        [$g, $rep] = RT::guard($o + ['mode' => 'block']);
        $rep->apply(['block' => $ips]);
        [$g2] = RT::guard($o + ['mode' => 'block']);
        $n = 0;
        $m = 0;
        foreach ($ips as $ip) {
            $n += RT::status($g->decide(RT::req('GET', '/', ['ip' => $ip]))) === 403 ? 1 : 0;
            $m += RT::status($g2->decide(RT::req('GET', '/', ['ip' => $ip]))) === 403 ? 1 : 0;
        }
        T::eq(300, $n, 'every console block holds in the guard that applied it');
        T::eq(300, $m, 'every console block holds in a fresh guard on the shared store');
        T::eq(200, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '192.0.2.200']))), 'others pass');
    });
});

T::test('XD039C H2: console blocks never use the decoy-block capacity (40 console blocks, then a decoy toucher is blocked next request)', static function (): void {
    xdConsoleDir(static function (array $o): void {
        [$g, $rep] = RT::guard(xdDecoyOpts($o));
        $rep->apply(['block' => array_map(static fn ($i) => (10 + $i) . '.1.2.3', range(0, 39))]);
        [$g1] = RT::guard(xdDecoyOpts($o));
        T::eq(404, RT::status($g1->decide(RT::req('GET', '/admin-old', ['ip' => '192.0.2.77']))), 'decoy 404');
        [$g2] = RT::guard(xdDecoyOpts($o));
        T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '192.0.2.77']))), 'the decoy toucher is blocked in the next request');
        T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '10.1.2.3']))), 'console block still holds');
    });
});

T::test('XD039C L1: a local decoy block is never dropped on export when the same source also holds a console block', static function (): void {
    xdConsoleDir(static function (array $o, string $dir): void {
        \XDefend\SharedState::$forceRecordForTests = 'zz';
        try {
            [$g, $rep] = RT::guard(xdDecoyOpts($o));
            $g->decide(RT::req('GET', '/admin-old', ['ip' => '192.0.2.10'])); // a local block (decoy)
            $rep->apply(['block' => ['192.0.2.10'], 'blockSeconds' => 86400]); // and a longer console block
            $g->decide(RT::req('GET', '/admin-old', ['ip' => '192.0.2.20'])); // this guard rewrites the same record
            [$gy] = RT::guard(xdDecoyOpts($o));
            $gy->decide(RT::req('GET', '/admin-old', ['ip' => '192.0.2.30'])); // and another source does too
            foreach (glob($dir . '/*console*') ?: [] as $f) {
                unlink($f); // the console record lost (trimmed, failed save, evicted)
            }
            [$g2] = RT::guard(xdDecoyOpts($o));
            T::eq(403, RT::status($g2->decide(RT::req('GET', '/', ['ip' => '192.0.2.10']))), 'the local block is still in the record');
        } finally {
            \XDefend\SharedState::$forceRecordForTests = null;
        }
    });
});

T::test('XD039C M1: a path slam on /admin holds for every front-controller form (dot segments, a second *.php)', static function (): void {
    [$g, $rep] = RT::guard();
    $rep->apply(['slam' => [RT::slam('/admin')]]);
    foreach (['/a.php/../index.php/admin', '/a.php/%2e%2e/index.php/admin', '/x.php/index.php/admin', '/x.php/y.php/admin',
        '/a.php/%2E%2E/index.php/admin;x=1', '/index.php/./admin', '/index.php;p=1/admin', '/.php/admin'] as $p) {
        T::eq(403, RT::status($g->decide(RT::req('GET', $p))), $p);
    }
    foreach (['/x.php/index.php', '/x.php/index.php/other', '/x.phpy/admin', '/a.php/../index.php'] as $p) {
        T::eq(200, RT::status($g->decide(RT::req('GET', $p))), $p);
    }
});

T::test('AUTO-SEC-XD039C 1: the front-controller split is bounded; more *.php segments than it reads are refused under a slam', static function (): void {
    $many = str_repeat('/a.php', \XDefend\Slam::PHP_SPLIT_MAX + 1) . '/admin';
    T::eq(\XDefend\Slam::PHP_SPLIT_MAX, count(\XDefend\Slam::afterPhp($many)), 'at most PHP_SPLIT_MAX readings');
    [$g, $rep] = RT::guard();
    $rep->apply(['slam' => [RT::slam('/admin')]]);
    T::eq(403, RT::status($g->decide(RT::req('GET', $many))), 'too many *.php segments: unreadable, refused');
    T::eq(403, RT::status($g->decide(RT::req('GET', str_repeat('/a.php', 3) . '/admin'))), 'a few: read, slammed');
    foreach (['/a.php;x', '/a.php%3bx', '/a.php%5c', '/A.PHP'] as $seg) {
        $p = str_repeat($seg, \XDefend\Slam::PHP_SPLIT_MAX + 1) . '/index.php/admin';
        T::eq(403, RT::status($g->decide(RT::req('GET', $p))), 'overflow counted on the canonical reading: ' . $seg);
    }
    [$g2] = RT::guard();
    T::eq(200, RT::status($g2->decide(RT::req('GET', $many))), 'no slam: unchanged');
});

T::test('XD039C M2: the shared store refuses a record over its byte cap instead of storing one that reads back empty', static function (): void {
    xdConsoleDir(static function (array $o, string $dir): void {
        $st = \XDefend\SharedState::fromOption(['backend' => 'file', 'dir' => $dir]);
        $st->update('big', static fn () => ['k' => 'small']);
        $threw = null;
        try {
            $st->update('big', static fn () => ['k' => str_repeat('a', \XDefend\SharedState::MAX_BYTES)]);
        } catch (\RuntimeException $e) {
            $threw = $e->getMessage();
        }
        T::eq(\XDefend\SharedState::OVERSIZE, $threw);
        T::eq('small', $st->read('big')['k'] ?? null, 'the old record stays');
    });
});

T::test('XD039C L4: reportPath works in a fresh process where no guard was built (a decoy page or canary script)', static function (): void {
    $code = 'error_reporting(E_ALL); ini_set("display_errors", "1"); require ' . var_export(realpath(__DIR__ . '/../src/autoload.php'), true)
        . '; echo XDefend\Slam::reportPath("/wp-admin/setup.php;jsessionid=1?x=1");';
    $out = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' -n -r ' . escapeshellarg($code) . ' 2>&1');
    T::eq('/wp-admin/setup.php', $out);
});

T::test('reporter W11D-4: a body drained before the guard with no length headers is unknown under failClosedUnknownLength only (AUTO-SEC-W11D2 3, 5)', static function (): void {
    $open = static function (string $bytes): callable {
        return static function () use ($bytes) {
            $fh = fopen('php://memory', 'w+');
            fwrite($fh, $bytes);
            rewind($fh);
            return $fh;
        };
    };
    foreach ([true, false] as $on) {
        foreach (['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=xb'] as $ct) {
            [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
            $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
            $info = \XDefend\Globals::build($g, 'POST', '/pay', ['content-type' => $ct, 'user-agent' => 'x'], '203.0.113.9', null, [], $open(''), null);
            T::eq($on ? 403 : 200, RT::status($g->decide($info)), "$ct drained, option " . var_export($on, true));
            $info = \XDefend\Globals::build($g, 'POST', '/pay', ['content-type' => $ct, 'user-agent' => 'x'], '203.0.113.9', null, [], null, null);
            T::eq($on ? 403 : 200, RT::status($g->decide($info)), "$ct no input, option " . var_export($on, true));
        }
        // no Content-Type, nothing read: a request without a body is never refused
        [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        $info = \XDefend\Globals::build($g, 'POST', '/pay', ['user-agent' => 'x'], '203.0.113.9', null, [], $open(''), null);
        T::eq(200, RT::status($g->decide($info)), 'no evidence');
    }
});

T::test('reporter W11D-4: the length comes only from CONTENT_LENGTH, never a client HTTP_CONTENT_LENGTH (AUTO-SEC-W11D2 4)', static function (): void {
    [$h] = \XDefend\Globals::serverHeaders(['CONTENT_TYPE' => 'application/json', 'HTTP_CONTENT_LENGTH' => '12', 'HTTP_CONTENT_TYPE' => 'text/plain', 'HTTP_USER_AGENT' => 'x']);
    T::ok(!isset($h['content-length']), 'serverHeaders drops the alias length');
    T::eq('application/json', $h['content-type'] ?? null, 'serverHeaders keeps the real type');
    [$h] = \XDefend\Globals::serverHeaders(['CONTENT_LENGTH' => '12', 'HTTP_CONTENT_LENGTH' => '12']);
    T::eq('12', $h['content-length'] ?? null, 'the real length is kept');
    T::ok(!isset(\XDefend\Globals::dropAliasLength(['content-length' => '12'], ['HTTP_CONTENT_LENGTH' => '12'])['content-length']), 'framework bag: forged alias dropped');
    T::eq('12', \XDefend\Globals::dropAliasLength(['content-length' => '12'], ['HTTP_CONTENT_LENGTH' => '12', 'CONTENT_LENGTH' => '12'])['content-length'] ?? null, 'framework bag: real length kept');
    T::eq('12', \XDefend\Globals::dropAliasLength(['content-length' => '12'], [])['content-length'] ?? null, 'framework bag: no server params (ReactPHP, RoadRunner) kept');
    $body = '{"amount":5}';
    foreach ([[['CONTENT_TYPE' => 'application/json', 'HTTP_CONTENT_LENGTH' => (string) strlen($body)], 403], [['CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => (string) strlen($body)], 200]] as [$server, $want]) {
        [$g, $rep] = RT::guard(['failClosedUnknownLength' => true]);
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        [$h] = \XDefend\Globals::serverHeaders($server);
        $info = \XDefend\Globals::build($g, 'POST', '/pay', $h, '203.0.113.9', null, [], static function () use ($body) {
            $fh = fopen('php://memory', 'w+');
            fwrite($fh, $body);
            rewind($fh);
            return $fh;
        }, null);
        T::eq($want, RT::status($g->decide($info)), json_encode(array_keys($server)));
    }
});

T::test('reporter W11D-5: with HTTP_CONTENT_LENGTH present the framework bag length comes only from the real CONTENT_LENGTH, whatever the values and the $_SERVER order (AUTO-SEC-W11D2 6)', static function (): void {
    // the bag value is whichever key the framework folded last: the guard must never keep the forged one
    T::eq('12', \XDefend\Globals::dropAliasLength(['content-length' => '0'], ['HTTP_CONTENT_LENGTH' => '0', 'CONTENT_LENGTH' => '12'])['content-length'] ?? null, 'forged 0, real 12');
    T::eq('0', \XDefend\Globals::dropAliasLength(['content-length' => '12'], ['CONTENT_LENGTH' => '0', 'HTTP_CONTENT_LENGTH' => '12'])['content-length'] ?? null, 'forged 12, real 0');
    T::eq('12', \XDefend\Globals::dropAliasLength(['content-length' => '0'], ['HTTP_CONTENT_LENGTH' => '0', 'CONTENT_LENGTH' => 12])['content-length'] ?? null, 'real length as an int');
    T::ok(!isset(\XDefend\Globals::dropAliasLength(['content-length' => '0'], ['HTTP_CONTENT_LENGTH' => '0', 'CONTENT_LENGTH' => ''])['content-length']), 'empty real length: dropped');
    $orders = static fn (string $real, string $forged): array => [
        ['REMOTE_ADDR' => '203.0.113.9', 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => $real, 'HTTP_CONTENT_LENGTH' => $forged],
        ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_CONTENT_LENGTH' => $forged, 'CONTENT_TYPE' => 'application/json', 'CONTENT_LENGTH' => $real],
    ];
    // Symfony: ServerBag folds both keys into one content-length, the later key wins
    if (fw_need('Symfony\\Component\\HttpFoundation\\Request')) {
        foreach ([true, false] as $on) {
            // real 12, forged 0, the body drained upstream: a declared body that never arrived is unread (by default)
            foreach ($orders('12', '0') as $i => $server) {
                [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
                $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
                $r = new \Symfony\Component\HttpFoundation\Request([], [], [], [], [], $server + ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay'], '');
                $info = \XDefend\Symfony\RequestInfo::build($g, $r);
                T::eq('12', $info['headers']['content-length'] ?? null, "symfony real 12 forged 0 order $i");
                T::eq(403, RT::status($g->decide($info)), "symfony drained, real 12 forged 0, order $i, option " . var_export($on, true));
            }
            // real 0, forged 12: the bag says 0 whatever the order
            foreach ($orders('0', '12') as $i => $server) {
                [$g] = RT::guard(['failClosedUnknownLength' => $on]);
                $r = new \Symfony\Component\HttpFoundation\Request([], [], [], [], [], $server + ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay'], '');
                T::eq('0', \XDefend\Symfony\RequestInfo::build($g, $r)['headers']['content-length'] ?? null, "symfony real 0 forged 12 order $i");
            }
        }
    }
    // PSR-15: a PSR-7 request made from globals carries one folded Content-Length; the stream was drained upstream
    if (fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') && fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $h = new class($f) implements \Psr\Http\Server\RequestHandlerInterface {
            private $f;

            public function __construct($f)
            {
                $this->f = $f;
            }

            public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
            {
                return $this->f->createResponse(200);
            }
        };
        foreach ([true, false] as $on) {
            foreach ($orders('12', '0') as $i => $server) {
                [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
                $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
                $mw = new \XDefend\Psr15\Middleware($g, $f, $f);
                $req = $f->createServerRequest('POST', 'http://127.0.0.1/pay', $server)
                    ->withHeader('Content-Type', 'application/json')->withHeader('Content-Length', '0')->withBody(fr_gen_stream(0));
                T::eq(403, $mw->process($req, $h)->getStatusCode(), "psr-15 drained, real 12 forged 0, order $i, option " . var_export($on, true));
            }
            // real 0, forged 12, nothing to read: a bodyless request is never refused
            foreach ($orders('0', '12') as $i => $server) {
                [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
                $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
                $mw = new \XDefend\Psr15\Middleware($g, $f, $f);
                $req = $f->createServerRequest('POST', 'http://127.0.0.1/pay', $server)
                    ->withHeader('Content-Type', 'application/json')->withHeader('Content-Length', '12')->withBody(fr_gen_stream(0));
                T::eq(200, $mw->process($req, $h)->getStatusCode(), "psr-15 real 0 forged 12, order $i, option " . var_export($on, true));
            }
        }
    }
});

T::test('reporter W11D-4: PSR-15 a drained non-seekable body with no length headers is unknown under failClosedUnknownLength only (AUTO-SEC-W11D2 5)', static function (): void {
    if (!fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') || !fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        return;
    }
    $f = new \Nyholm\Psr7\Factory\Psr17Factory();
    $h = new class($f) implements \Psr\Http\Server\RequestHandlerInterface {
        private $f;

        public function __construct($f)
        {
            $this->f = $f;
        }

        public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
        {
            return $this->f->createResponse(200);
        }
    };
    foreach ([true, false] as $on) {
        [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        $mw = new \XDefend\Psr15\Middleware($g, $f, $f);
        // HTTP/2 (no Content-Length), the stream already drained by an earlier reader: no bytes reach the guard
        $req = $f->createServerRequest('POST', 'http://127.0.0.1/pay', ['REMOTE_ADDR' => '203.0.113.9'])
            ->withHeader('Content-Type', 'application/json')->withBody(fr_gen_stream(0));
        T::eq($on ? 403 : 200, $mw->process($req, $h)->getStatusCode(), 'drained, option ' . var_export($on, true));
        // a forged Content_Length alias folded into the PSR-7 headers (no real CONTENT_LENGTH) never makes it known
        $req = $f->createServerRequest('POST', 'http://127.0.0.1/pay', ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_CONTENT_LENGTH' => '12'])
            ->withHeader('Content-Type', 'application/json')->withHeader('Content-Length', '12')->withBody($f->createStream('{"amount":5}'));
        T::eq($on ? 403 : 200, $mw->process($req, $h)->getStatusCode(), 'alias length, option ' . var_export($on, true));
    }
});

T::test('reporter row 78: a trustworthy "no body" signal replaces the Content-Type heuristic under failClosedUnknownLength (HTTP/1.x SERVER_PROTOCOL, a seekable PSR-7 body); no signal keeps it', static function (): void {
    $open = static function (string $bytes): callable {
        return static function () use ($bytes) {
            $fh = fopen('php://memory', 'w+');
            fwrite($fh, $bytes);
            rewind($fh);
            return $fh;
        };
    };
    $guard = static function (bool $on): array {
        [$g, $rep] = RT::guard(['failClosedUnknownLength' => $on]);
        $rep->apply(['slam' => [RT::slam(null, 'money.negative-amount', 'POST')]]);
        return [$g, $rep];
    };
    T::ok(\XDefend\Globals::h1('HTTP/1.1') && \XDefend\Globals::h1('HTTP/1.0'), 'h1: exact HTTP/1.x');
    foreach (['HTTP/2.0', 'HTTP/2', 'HTTP/3', 'http/1.1', 'HTTP/1.1 ', '1.1', '', null, 1.1] as $p) {
        T::ok(!\XDefend\Globals::h1($p), 'h1: no signal for ' . var_export($p, true));
    }
    // the php -S captures (tests/fixtures/eof/php-s.json), replayed through Globals::info ($_SERVER; php://input is empty
    // in the CLI, as it was for every no-body capture) and, for the ones with a body, through build with the captured bytes
    $fx = json_decode((string) file_get_contents(__DIR__ . '/fixtures/eof/php-s.json'), true);
    // [option on, option off]; before row 78 the two no-length POSTs with a Content-Type were [403, 200]
    $want = ['h1-get-nobody' => [200, 200], 'h1-post-ct-nolength' => [200, 200], 'h10-post-ct-nolength' => [200, 200],
        'h1-post-cl0' => [200, 200], 'h1-post-cl' => [403, 403], 'h1-post-chunked' => [403, 403]];
    $saved = $_SERVER;
    try {
        foreach ($fx['cases'] as $name => $c) {
            $what = explode('--', $name)[1];
            foreach ([true, false] as $i => $on) {
                [$g] = $guard($on);
                if ($c['input'] === '') {
                    $_SERVER = $c['server'] + ['REMOTE_ADDR' => '203.0.113.78'];
                    $info = \XDefend\Globals::info($g);
                } else {
                    [$h] = \XDefend\Globals::serverHeaders($c['server']);
                    $info = \XDefend\Globals::build($g, $c['server']['REQUEST_METHOD'], $c['server']['REQUEST_URI'], $h, '203.0.113.78', [], [],
                        $open($c['input']), null, \XDefend\Globals::h1($c['server']['SERVER_PROTOCOL'] ?? null));
                }
                T::eq($want[$what][$i], RT::status($g->decide($info)), "$name option " . var_export($on, true));
            }
        }
        // no signal (HTTP/2.0 behind nginx, a missing or odd SERVER_PROTOCOL): the heuristic stays
        foreach (['HTTP/2.0', null, 'http/1.1'] as $p) {
            foreach ([true, false] as $on) {
                [$g] = $guard($on);
                $_SERVER = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '203.0.113.78'];
                if ($p !== null) {
                    $_SERVER['SERVER_PROTOCOL'] = $p;
                }
                T::eq($on ? 403 : 200, RT::status($g->decide(\XDefend\Globals::info($g))), 'globals ' . var_export($p, true) . ' option ' . var_export($on, true));
            }
        }
    } finally {
        $_SERVER = $saved;
    }
    // build: the signal never overrides a declared length or a Transfer-Encoding
    foreach ([['content-length' => '15'], ['transfer-encoding' => 'chunked']] as $extra) {
        [$g] = $guard(true);
        $info = \XDefend\Globals::build($g, 'POST', '/pay', ['content-type' => 'application/json'] + $extra, '203.0.113.78', null, [], $open(''), null, true);
        T::ok(RT::status($g->decide($info)) !== 200, 'declared ' . json_encode($extra));
    }
    // Symfony / Laravel: SERVER_PROTOCOL from the server bag
    if (fw_need('Symfony\\Component\\HttpFoundation\\Request')) {
        foreach ([['HTTP/1.1', 200], ['HTTP/1.0', 200], ['HTTP/2.0', 403], [null, 403]] as [$p, $want]) {
            [$g] = $guard(true);
            $server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/pay', 'CONTENT_TYPE' => 'application/json', 'REMOTE_ADDR' => '203.0.113.78'];
            if ($p !== null) {
                $server['SERVER_PROTOCOL'] = $p;
            }
            $r = new \Symfony\Component\HttpFoundation\Request([], [], [], [], [], $server, '');
            T::eq($want, RT::status($g->decide(\XDefend\Symfony\RequestInfo::build($g, $r))), 'symfony ' . var_export($p, true));
        }
    }
    // PSR-15: a seekable body is read from offset 0 (empty = no body); SERVER_PROTOCOL from the server params, never
    // getProtocolVersion(); a non-seekable stream's getSize() 0 is no signal (a pipe reports 0 with bytes in it)
    if (fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') && fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $h = new class($f) implements \Psr\Http\Server\RequestHandlerInterface {
            private $f;

            public function __construct($f)
            {
                $this->f = $f;
            }

            public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
            {
                return $this->f->createResponse(200);
            }
        };
        $pipe = static function () use ($f) {
            $s = $f->createStreamFromResource(popen('printf x', 'r'));
            $s->getContents(); // drained by an earlier reader
            return $s;
        };
        $rows = [
            ['seekable empty', [], static fn () => $f->createStream(''), '1.1', [200, 200]],
            ['seekable empty, protocol 2', [], static fn () => $f->createStream(''), '2', [200, 200]],
            ['non-seekable drained, HTTP/1.1', ['SERVER_PROTOCOL' => 'HTTP/1.1'], static fn () => fr_gen_stream(0), '1.1', [200, 200]],
            ['non-seekable drained, HTTP/2.0', ['SERVER_PROTOCOL' => 'HTTP/2.0'], static fn () => fr_gen_stream(0), '2', [403, 200]],
            ['non-seekable drained, getProtocolVersion 1.1 only', [], static fn () => fr_gen_stream(0), '1.1', [403, 200]],
            ['drained pipe, getSize 0', [], $pipe, '1.1', [403, 200]],
        ];
        foreach ($rows as [$label, $server, $body, $pv, $want]) {
            foreach ([true, false] as $i => $on) {
                [$g] = $guard($on);
                $mw = new \XDefend\Psr15\Middleware($g, $f, $f);
                $req = $f->createServerRequest('POST', 'http://127.0.0.1/pay', $server + ['REMOTE_ADDR' => '203.0.113.78'])
                    ->withProtocolVersion($pv)->withHeader('Content-Type', 'application/json')->withBody($body());
                T::eq($want[$i], $mw->process($req, $h)->getStatusCode(), "psr-15 $label option " . var_export($on, true));
            }
        }
    }
});
