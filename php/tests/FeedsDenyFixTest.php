<?php

declare(strict_types=1);

// Fix round on PR #32 (REVIEW-PHP-FEEDS.md, 18 Dec 2026): every onEvent string is valid UTF-8 so the SIEM feed's
// json_encode never drops an attacker; the HMAC secret never reaches a stack trace (#[\SensitiveParameter]) or a debug
// dump (__debugInfo); an oversized form POST is still body.too-large when body.encoding is disabled; and the test gaps
// the review listed (disable + deny-list, a throwing onEvent on the decoy and identity paths, throw-then-deny).

use XDefend\DecoyGuard;
use XDefend\Feeds;
use XDefend\Globals;
use XDefend\Identity;
use XDefend\XDefend;

const FDF_SECRET = 'TOPSECRET-hmac-key-0123456789';
const FDF_SQLI = "/x?q=1'%20OR%201=1--";

/** json_encode every formatter output with JSON_THROW_ON_ERROR (T::eq / T::norm substitute invalid UTF-8, so they
 *  would hide the bug); returns how many encodes succeeded. */
function fdf_encode_all(array $ev): int
{
    $n = 0;
    foreach ([$ev, Feeds::toOcsf($ev), Feeds::toEcs($ev), Feeds::toSiemEvent($ev), Feeds::describeFeedEvent($ev)] as $x) {
        json_encode($x, JSON_THROW_ON_ERROR);
        $n++;
    }
    return $n;
}

/** the args recorded for the first trace frame whose function is $fn, or null when no such frame exists */
function fdf_frame_args(\Throwable $e, string $fn): ?array
{
    foreach ($e->getTrace() as $f) {
        if (($f['function'] ?? '') === $fn) {
            return $f['args'] ?? [];
        }
    }
    return null;
}

T::test('fix: an invalid-UTF-8 User-Agent on a SQLi request still blocks (403) AND every feed formatter json-encodes', static function (): void {
    foreach (['block' => 403, 'observe' => null] as $mode => $status) {
        $events = [];
        $g = XDefend::create(['mode' => $mode, 'hints' => false, 'now' => static fn () => 1,
            'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
        $d = $g->decide(['method' => 'GET', 'url' => FDF_SQLI, 'headers' => ['user-agent' => "bad\xff\xfe ua"], 'ip' => '203.0.113.200']);
        T::eq('sqli.tautology', $d['rule'], $mode . ': the decision is unchanged');
        T::eq($status, $d['respond']['status'] ?? null, $mode . ': status');
        T::eq(1, count($events), $mode . ': one event');
        T::ok(isset($events[0]), 'event 0 present');
        T::eq(1, preg_match('//u', $events[0]['userAgent']), 'the event userAgent is valid UTF-8');
        T::eq(5, fdf_encode_all($events[0]), 'every formatter output encodes');
    }
    // a UA that is ONLY invalid bytes, and one long enough to be truncated mid-sequence
    foreach (["\xff\xfe", str_repeat('a', 511) . "\xe2\x82\xac" . str_repeat("\xff", 40)] as $ua) {
        $events = [];
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
        T::eq(403, $g->decide(['method' => 'GET', 'url' => FDF_SQLI, 'headers' => ['user-agent' => $ua], 'ip' => '203.0.113.201'])['respond']['status'] ?? null);
        T::ok(isset($events[0]), 'event 0 present');
        T::ok(strlen($events[0]['userAgent']) <= 512 * 3, 'still bounded');
        T::eq(5, fdf_encode_all($events[0]));
    }
    // a valid UTF-8 UA passes through byte-for-byte (the goldens depend on it)
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    $g->decide(['method' => 'GET', 'url' => FDF_SQLI, 'headers' => ['user-agent' => "Mozilla/5.0 \u{00e9}\u{1f600}"], 'ip' => '203.0.113.202']);
    T::ok(isset($events[0]), 'event 0 present');
    T::eq("Mozilla/5.0 \u{00e9}\u{1f600}", $events[0]['userAgent'], 'valid UTF-8 is unchanged');
});

T::test('fix: the fallback event path (hostile url) cleans the UA and method too; decoy and identity_denied events encode', static function (): void {
    $bad = 'tok-deny';
    $events = [];
    $badUrl = new class implements \Stringable {
        public function __toString(): string
        {
            throw new \RuntimeException('bad url');
        }
    };
    $g = XDefend::create(['hints' => false, 'now' => static fn () => 5, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; },
        'denyList' => [$bad], 'identityOf' => static fn ($info) => $bad]);
    $g->decide(['method' => "p\xffst", 'url' => $badUrl, 'headers' => ['user-agent' => "\xff\xfe"], 'ip' => "203.0.113.\xff"]);
    $ids = array_values(array_filter($events, static fn ($e) => $e['type'] === 'identity_denied'));
    T::eq(1, count($ids), 'the identity_denied event is emitted');
    T::ok(isset($ids[0]), 'event 0 present');
    T::eq('/', $ids[0]['path']);
    T::eq(5, fdf_encode_all($ids[0]), 'the fallback-branch event encodes');
    foreach ($events as $e) {
        T::eq(5, fdf_encode_all($e), 'every event encodes');
    }
    $events = [];
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd9', 'path' => '/admin-old']]]);
    $g2 = XDefend::create(['decoys' => $decoys, 'mode' => 'block', 'hints' => false, 'onEvent' => static function ($e) use (&$events) { $events[] = $e; }]);
    T::eq(404, $g2->decide(['method' => 'GET', 'url' => '/admin-old', 'headers' => ['user-agent' => "x\xc3"], 'ip' => '203.0.113.203'])['respond']['status'] ?? null);
    T::ok(isset($events[0]), 'event 0 present');
    T::eq('decoy_hit', $events[0]['type']);
    T::eq(5, fdf_encode_all($events[0]), 'the decoy event encodes');
});

T::test('fix: the HMAC secret never appears in a trace (hashIdentity + create carry #[\\SensitiveParameter])', static function (): void {
    $prev = ini_get('zend.exception_ignore_args');
    ini_set('zend.exception_ignore_args', '0'); // record frame args, as php.ini-development / no php.ini do
    try {
        // direct call
        $caught = null;
        try {
            Identity::hashIdentity(FDF_SECRET, '');
        } catch (\InvalidArgumentException $e) {
            $caught = $e;
        }
        T::ok($caught instanceof \Throwable, 'hashIdentity threw on an empty value');
        $args = fdf_frame_args($caught, 'hashIdentity');
        T::ok($args !== null && isset($args[0]), 'the hashIdentity frame and its args are recorded');
        T::ok($args[0] instanceof \SensitiveParameterValue, 'the secret arg is redacted');
        T::ok(strpos($caught->getTraceAsString(), substr(FDF_SECRET, 0, 10)) === false, 'getTraceAsString has no secret');
        // through the guard: the README pattern with an identityOf that throws, the Throwable handed to onError
        $errs = [];
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [Identity::hashIdentity(FDF_SECRET, 'revoked')],
            'onError' => static function ($e) use (&$errs) { $errs[] = $e; },
            'identityOf' => static fn (array $info) => Identity::hashIdentity(FDF_SECRET, (string) ($info['headers']['x-session'] ?? ''))]);
        T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => ['x-session' => ''], 'ip' => '203.0.113.210'])['respond'], 'fails open');
        T::eq(1, count($errs));
        T::ok(isset($errs[0]) && $errs[0] instanceof \Throwable, 'onError got the Throwable');
        $a2 = fdf_frame_args($errs[0], 'hashIdentity');
        T::ok($a2 !== null && isset($a2[0]) && $a2[0] instanceof \SensitiveParameterValue, 'redacted through the guard too');
        T::ok(strpos(print_r($errs[0]->getTrace(), true), FDF_SECRET) === false, 'no frame holds the secret');
        // create()/__construct() options: a bad denyList with an identityOf closure that captures the secret
        $c = null;
        try {
            $secret = FDF_SECRET;
            XDefend::create(['denyList' => [1, 2], 'identityOf' => static fn () => $secret]);
        } catch (\InvalidArgumentException $e) {
            $c = $e;
        }
        T::ok($c instanceof \Throwable, 'a bad denyList throws');
        foreach (['create', '__construct'] as $fn) {
            $a = fdf_frame_args($c, $fn);
            T::ok($a === null || (isset($a[0]) && $a[0] instanceof \SensitiveParameterValue), $fn . ': options are redacted');
        }
    } finally {
        ini_set('zend.exception_ignore_args', (string) $prev);
    }
});

T::test('fix: print_r / var_dump of a guard never show the secret, the callables or the deny tokens (__debugInfo)', static function (): void {
    $secret = FDF_SECRET;
    $tok = Identity::hashIdentity($secret, 'revoked-session');
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'denyList' => [$tok], 'onError' => static function () use ($secret) {},
        'onEvent' => static function () use ($secret) {}, 'ipOf' => static fn () => $secret,
        'identityOf' => static fn ($info) => Identity::hashIdentity($secret, 'x')]);
    $p = print_r($g, true);
    ob_start();
    var_dump($g);
    $v = (string) ob_get_clean();
    foreach (['print_r' => $p, 'var_dump' => $v] as $how => $out) {
        T::ok(strpos($out, $secret) === false, $how . ': no secret');
        T::ok(strpos($out, $tok) === false, $how . ': no deny token');
        T::ok(strpos($out, 'Closure') === false, $how . ': no closure dumped');
        T::ok(strpos($out, 'denyList') !== false, $how . ': still shows a deny-list summary');
    }
    T::eq(403, $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '203.0.113.211'])['respond']['status'] ?? null, 'the guard still works after a dump');
});

T::test('fix: with body.encoding disabled an oversized form POST is still body.too-large (413), not passed', static function (): void {
    $saved = [$_SERVER, $_POST, $_FILES];
    $server = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/form', 'REMOTE_ADDR' => '198.51.100.20',
        'CONTENT_TYPE' => 'application/x-www-form-urlencoded', 'HTTP_CONTENT_ENCODING' => 'br'];
    ob_start(); // Globals::guard writes the block answer's body even with $exit = false
    try {
        $_FILES = [];
        $_POST = ['note' => str_repeat('a', 200)];
        $_SERVER = $server;
        $off = XDefend::create(['mode' => 'block', 'hints' => false, 'maxRead' => 32, 'disable' => ['body.encoding']]);
        $d = Globals::guard($off, false);
        T::eq('body.too-large', $d['rule'], 'encoding off: the oversized $_POST is too-large');
        T::eq(413, $d['respond']['status'] ?? null);
        $_SERVER = $server;
        $on = XDefend::create(['mode' => 'block', 'hints' => false, 'maxRead' => 32]);
        T::eq('body.encoding', Globals::guard($on, false)['rule'], 'encoding on: unchanged, the encoding answer stands');
        $_SERVER = $server;
        $_POST = ['note' => 'short'];
        $off2 = XDefend::create(['mode' => 'block', 'hints' => false, 'maxRead' => 32, 'disable' => ['body.encoding']]);
        T::eq(null, Globals::guard($off2, false)['respond'], 'encoding off + a small clean POST still passes');
        $_SERVER = $server;
        $_POST = ['u' => 'http://169.254.169.254/latest/meta-data/'];
        $off3 = XDefend::create(['mode' => 'block', 'hints' => false, 'disable' => ['body.encoding']]);
        T::eq('ssrf.metadata-host', Globals::guard($off3, false)['rule'], 'encoding off: the $_POST fields are still inspected');
    } finally {
        ob_end_clean();
        [$_SERVER, $_POST, $_FILES] = $saved;
    }
});

T::test('gap: disabling an ordinary rule leaves the deny-list at 403; a disabled rule never emits', static function (): void {
    $events = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'disable' => ['sqli.tautology', 'probe.secret-file'],
        'onEvent' => static function ($e) use (&$events) { $events[] = $e; }, 'denyList' => ['bad-tok'],
        'identityOf' => static fn ($info) => $info['headers']['x-tok'] ?? null]);
    $d = $g->decide(['method' => 'GET', 'url' => FDF_SQLI, 'headers' => ['x-tok' => 'bad-tok'], 'ip' => '203.0.113.220']);
    T::eq(403, $d['respond']['status'] ?? null);
    T::eq('identity.denied', $d['rule']);
    T::eq(1, count($events));
    T::ok(isset($events[0]), 'event 0 present');
    T::eq('identity_denied', $events[0]['type']);
    $events = [];
    $d2 = $g->decide(['method' => 'GET', 'url' => '/.env', 'headers' => [], 'ip' => '203.0.113.221']);
    T::eq(null, $d2['respond'], 'a disabled rule does not block');
    T::eq(0, count($events), 'and does not emit');
});

T::test('gap: a throwing onEvent on the decoy and identity-deny paths never changes the answer; onError is told', static function (): void {
    $errs = [];
    $throw = static function () { throw new \RuntimeException('sink boom'); };
    $onErr = static function ($e) use (&$errs) { $errs[] = $e; };
    $decoys = new DecoyGuard(['routes' => [['decoyId' => 'd2', 'path' => '/admin-old']]]);
    $g = XDefend::create(['decoys' => $decoys, 'mode' => 'block', 'hints' => false, 'onEvent' => $throw, 'onError' => $onErr]);
    T::eq(404, $g->decide(['method' => 'GET', 'url' => '/admin-old', 'headers' => [], 'ip' => '203.0.113.230'])['respond']['status'] ?? null, 'the decoy still answers');
    T::eq(1, count($errs));
    $g2 = XDefend::create(['mode' => 'block', 'hints' => false, 'onEvent' => $throw, 'onError' => $onErr,
        'denyList' => ['bad-tok'], 'identityOf' => static fn () => 'bad-tok']);
    $d = $g2->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '203.0.113.231']);
    T::eq(403, $d['respond']['status'] ?? null, 'the identity 403 stands');
    T::eq('identity.denied', $d['rule']);
    T::eq(2, count($errs));
    foreach ($errs as $e) {
        T::ok($e instanceof \Throwable && strpos($e->getMessage(), 'sink boom') !== false, 'onError was told');
    }
});

T::test('gap: throw-then-deny — identityOf throws once (fails open), the next request with a denied token is still 403', static function (): void {
    $n = 0;
    $errs = [];
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function ($e) use (&$errs) { $errs[] = $e; },
        'denyList' => ['bad-tok'], 'identityOf' => static function () use (&$n) {
            if ($n++ === 0) {
                throw new \RuntimeException('first call fails');
            }
            return 'bad-tok';
        }]);
    T::eq(null, $g->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '203.0.113.240'])['respond'], 'first: fails open');
    T::eq(1, count($errs));
    $d = $g->decide(['method' => 'GET', 'url' => '/', 'headers' => [], 'ip' => '203.0.113.241']);
    T::eq(403, $d['respond']['status'] ?? null, 'second: the denied token is blocked (no fail-open state kept)');
    T::eq('identity.denied', $d['rule']);
});
