<?php

declare(strict_types=1);

// REVIEW-PHP fix round (17 Dec 2026): keys PHP objects cannot hold, fail-closed info building, per-request decisions,
// Authorization from every $_SERVER source, bounded PSR-15 copies, decoy values that are not UTF-8, strict view dedupe.
use XDefend\Body;
use XDefend\Globals;
use XDefend\Js;
use XDefend\XDefend;

require_once __DIR__ . '/Server.php';

const FR_SSRF = 'http://169.254.169.254/latest/meta-data/';

function fr_prepend(): array
{
    $prepend = realpath(__DIR__ . '/../prepend.php');
    $doc = __DIR__ . '/http';
    return [
        Server::start('prepend-block', ['XDEFEND_MODE' => 'block', 'XDEFEND_HINTS' => '0'], [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]]),
        Server::start('prepend-observe', ['XDEFEND_HINTS' => '0'], [['-d', 'auto_prepend_file=' . $prepend], ['-t', $doc]]),
    ];
}

function fr_send(int $port, string $method, string $target, string $ct, string $body): array
{
    $h = [['Host', 'h.test'], ['Content-Type', $ct], ['Content-Length', (string) strlen($body)], ['Connection', 'close']];
    return Server::send($port, Server::raw($method, $target, $h, $body)[0]);
}

T::test('fix #1: a "\0"-prefixed key never makes the guard pass (prepend: POST and PUT form, PUT multipart)', static function (): void {
    [$b, $o] = fr_prepend();
    $form = '%00a=x&u=' . FR_SSRF;
    foreach (['POST', 'PUT'] as $m) {
        T::eq(403, fr_send($b, $m, '/app.php', 'application/x-www-form-urlencoded', $form)[0], "$m form");
        T::eq(200, fr_send($b, $m, '/app.php', 'application/x-www-form-urlencoded', '%00a=x&u=https://example.com/')[0], "$m benign form");
    }
    [, $h] = fr_send($o, 'POST', '/app.php', 'application/x-www-form-urlencoded', $form);
    T::eq('ssrf.metadata-host', $h['x-xdefend-rule'] ?? null, 'observe names the rule');
    $mp = "--XyZ\r\nContent-Disposition: form-data; name=\"\0a\"\r\n\r\nx\r\n--XyZ\r\nContent-Disposition: form-data; name=\"u\"\r\n\r\n" . FR_SSRF . "\r\n--XyZ--\r\n";
    T::eq(403, fr_send($b, 'PUT', '/app.php', 'multipart/form-data; boundary=XyZ', $mp)[0], 'PUT multipart');
    // views with the escaped keys: one to one, so a literal \0a key never overwrites the "\0a" one
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $info = Globals::build($g, 'POST', '/f', ['content-type' => 'application/x-www-form-urlencoded'], null, ["\0a" => FR_SSRF, '\\0a' => 'x'], [], null, null);
    T::eq('ssrf.metadata-host', $g->decide($info)['rule'], 'parsed body, colliding keys');
    // a raw JSON body with a "\0"-prefixed key: JS parses it, PHP objects cannot hold it: uninspectable, never "not JSON"
    $open = static function () {
        $f = fopen('php://temp', 'w+b');
        fwrite($f, '{"\u0000":1,"u":"https://example.com/"}');
        rewind($f);
        return $f;
    };
    $info = Globals::build($g, 'POST', '/j', ['content-type' => 'application/json'], null, null, [], $open, null);
    T::eq('body.uninspectable', $g->decide($info)['rule'], 'raw JSON with a NUL key');
    T::eq(['\\0a', '\\\\0a', 'b'], [Js::propKey("\0a"), Js::propKey('\\0a'), Js::propKey('b')]);
});

T::test('fix #1: a throw while building request info is body.uninspectable (prepend-style Globals::build)', static function (): void {
    $seen = 0;
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function () use (&$seen): void {
        $seen++;
    }]);
    $boom = static function () {
        throw new \Error('broken stream');
    };
    $info = Globals::build($g, 'POST', '/x', ['content-type' => 'application/json', 'content-length' => '2'], null, null, [], $boom, null);
    T::ok(!empty($info['uninspectable']));
    T::eq(['respond' => ['status' => 403, 'text' => 'Forbidden'], 'rule' => 'body.uninspectable'], $g->decide($info));
    T::eq(1, $seen);
});

T::test('fix #1: Laravel JSON and PSR-15 parsed bodies with a "\0" key; Symfony form body; a throwing request is 403', static function (): void {
    if (!fw_need('Illuminate\\Http\\Request') || !fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') || !fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        return;
    }
    $g = XDefend::create(['mode' => 'block', 'hints' => false]);
    $next = static fn ($r) => new \Illuminate\Http\Response('app');
    $mw = new \XDefend\Laravel\Middleware($g);
    $L = \Illuminate\Http\Request::class;
    $json = static fn (string $b) => $L::create('/j', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], $b);
    T::eq(403, $mw->handle($json('{"\u0000":1,"u":"' . FR_SSRF . '"}'), $next)->getStatusCode(), 'laravel \u0000 key');
    T::eq(403, $mw->handle($json('{"\u0000a":1,"item":{"amount":-5}}'), $next)->getStatusCode(), 'laravel structure rule');
    T::eq(200, $mw->handle($json('{"a":1,"u":"https://example.com/"}'), $next)->getStatusCode(), 'laravel benign');
    T::eq(403, $mw->handle($json('{"\u0000":1,"u":"https://example.com/"}'), $next)->getStatusCode(), 'laravel: raw JSON with a NUL key is uninspectable (fails closed)');

    $f = new \Nyholm\Psr7\Factory\Psr17Factory();
    $p = new \XDefend\Psr15\Middleware($g, $f, $f);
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
    $req = static fn (array $parsed) => $f->createServerRequest('POST', '/j')->withHeader('Content-Type', 'application/json')->withParsedBody($parsed);
    T::eq(403, $p->process($req(["\0" => 1, 'u' => FR_SSRF]), $h)->getStatusCode(), 'psr-15 "\0" key');
    T::eq(200, $p->process($req(["\0" => 1, 'u' => 'https://example.com/']), $h)->getStatusCode(), 'psr-15 benign');

    $S = \Symfony\Component\HttpFoundation\Request::class;
    $form = $S::create('/', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], '%00a=x&u=' . FR_SSRF);
    T::eq('ssrf.metadata-host', $g->decide(\XDefend\Symfony\RequestInfo::build($g, $form))['rule'], 'symfony form content');
    $bad = new class() extends \Symfony\Component\HttpFoundation\Request {
        public function getRealMethod(): string
        {
            throw new \Error('boom');
        }
    };
    $bad->server->set('REQUEST_URI', '/x');
    $kernel = new class() implements \Symfony\Component\HttpKernel\HttpKernelInterface {
        public function handle(\Symfony\Component\HttpFoundation\Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): \Symfony\Component\HttpFoundation\Response
        {
            return new \Symfony\Component\HttpFoundation\Response('app');
        }
    };
    $ev = new \Symfony\Component\HttpKernel\Event\RequestEvent($kernel, $bad, \Symfony\Component\HttpKernel\HttpKernelInterface::MAIN_REQUEST);
    (new \XDefend\Symfony\RequestSubscriber($g))->onKernelRequest($ev);
    T::eq(403, $ev->getResponse() ? $ev->getResponse()->getStatusCode() : 200, 'symfony: a throwing request');
    T::eq('body.uninspectable', $bad->attributes->get('xdefend')['rule'] ?? null);
    $lbad = new class() extends \Illuminate\Http\Request {
        public function getRealMethod(): string
        {
            throw new \Error('boom');
        }
    };
    T::eq(403, $mw->handle($lbad, $next)->getStatusCode(), 'laravel: a throwing request');
    T::eq('body.uninspectable', $lbad->attributes->get('xdefend')['rule'] ?? null);
});

T::test('fix #3: Globals::guard keeps no decision across requests (worker runtimes), only within one request', static function (): void {
    $saved = [$_SERVER, $_POST, $_FILES];
    $opts = ['hints' => false];
    $req = static fn (string $uri) => ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $uri, 'REMOTE_ADDR' => '198.51.100.9'];
    try {
        $_POST = [];
        $_FILES = [];
        $_SERVER = $req('/?u=' . FR_SSRF);
        T::eq('ssrf.metadata-host', Globals::guard($opts, false)['rule']);
        T::eq('ssrf.metadata-host', Globals::guard($opts, false)['rule'], 'a second call in the same request (prepend + index.php)');
        $_SERVER = $req('/hello');
        T::eq(null, Globals::guard($opts, false)['rule'], 'the next request is decided afresh (no stale block)');
        $_SERVER = $req('/?u=' . FR_SSRF);
        T::eq('ssrf.metadata-host', Globals::guard($opts, false)['rule'], 'and an attack after a clean request is seen (no stale pass)');
        $_SERVER = $req('/?u=' . FR_SSRF) + [Globals::DECISION_KEY => '{"respond":null,"rule":null}'];
        T::eq('ssrf.metadata-host', Globals::guard($opts, false)['rule'], 'a string in $_SERVER (the environment) is never taken as a decision');
    } finally {
        [$_SERVER, $_POST, $_FILES] = $saved;
    }
});

T::test('fix #4: Authorization from REDIRECT_HTTP_AUTHORIZATION, PHP_AUTH_USER/PW and PHP_AUTH_DIGEST (zero-code path)', static function (): void {
    $saved = [$_SERVER, $_POST, $_FILES];
    $jwt = 'Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.';
    $canary = 'ck_live_decoy_7f3a9';
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'decoys' => ['canaries' => [['sha256' => hash('sha256', $canary), 'decoyId' => 'd1']]]]);
    $base = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/api', 'REMOTE_ADDR' => '198.51.100.10'];
    try {
        $_POST = [];
        $_FILES = [];
        foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
            $_SERVER = $base + [$k => $jwt];
            T::eq('authz.jwt-alg-none', $g->decide(Globals::info($g))['rule'], $k);
        }
        $_SERVER = $base + ['PHP_AUTH_USER' => 'svc', 'PHP_AUTH_PW' => $canary];
        T::eq(['status' => 401, 'text' => 'Unauthorized'], $g->decide(Globals::info($g))['respond'], 'decoy canary via PHP_AUTH_PW');
        $_SERVER = ['REMOTE_ADDR' => '198.51.100.11'] + $base + ['HTTP_AUTHORIZATION' => 'Bearer harmless', 'PHP_AUTH_USER' => 'svc', 'PHP_AUTH_PW' => $canary];
        T::eq(401, $g->decide(Globals::info($g))['respond']['status'] ?? null, 'the canary in the losing source is still checked');
        $_SERVER = $base + ['PHP_AUTH_DIGEST' => 'Digest username="a", response="b"', 'CONTENT_MD5' => 'x'];
        [$h] = Globals::serverHeaders($_SERVER);
        T::eq('Digest username="a", response="b"', $h['authorization'] ?? null);
        T::eq('x', $h['content-md5'] ?? null);
    } finally {
        [$_SERVER, $_POST, $_FILES] = $saved;
    }
});

/** a non-seekable stream of $n bytes made on the fly (never held whole in memory) */
function fr_gen_stream(int $n, string $byte = 'a'): \Psr\Http\Message\StreamInterface
{
    return new class($n, $byte) implements \Psr\Http\Message\StreamInterface {
        private int $left;
        private string $byte;
        public int $reads = 0;

        public function __construct(int $n, string $byte)
        {
            $this->left = $n;
            $this->byte = $byte;
        }

        public function __toString(): string
        {
            return $this->getContents();
        }

        public function close(): void
        {
        }

        public function detach()
        {
            return null;
        }

        public function getSize(): ?int
        {
            return null;
        }

        public function tell(): int
        {
            return 0;
        }

        public function eof(): bool
        {
            return $this->left <= 0;
        }

        public function isSeekable(): bool
        {
            return false;
        }

        public function seek($offset, $whence = SEEK_SET): void
        {
            throw new \RuntimeException('no');
        }

        public function rewind(): void
        {
            throw new \RuntimeException('no');
        }

        public function isWritable(): bool
        {
            return false;
        }

        public function write($string): int
        {
            throw new \RuntimeException('no');
        }

        public function isReadable(): bool
        {
            return true;
        }

        public function read($length): string
        {
            $this->reads++;
            $k = min((int) $length, $this->left);
            $this->left -= $k;
            return str_repeat($this->byte, $k);
        }

        public function getContents(): string
        {
            $s = '';
            while (!$this->eof()) {
                $s .= $this->read(65536);
            }
            return $s;
        }

        public function getMetadata($key = null)
        {
            return null;
        }
    };
}

T::test('fix #5: PSR-15 copies at most the cap of a non-seekable body (64 MiB: bounded memory, 413; observe hands the app every byte)', static function (): void {
    if (!fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') || !fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        return;
    }
    $f = new \Nyholm\Psr7\Factory\Psr17Factory();
    $h = new class($f) implements \Psr\Http\Server\RequestHandlerInterface {
        private $f;
        public int $len = -1;

        public function __construct($f)
        {
            $this->f = $f;
        }

        public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
        {
            $b = $r->getBody();
            $this->len = 0;
            while (!$b->eof()) {
                $c = $b->read(65536);
                if ($c === '') {
                    break;
                }
                $this->len += strlen($c);
            }
            return $this->f->createResponse(200);
        }
    };
    $mib = 1048576;
    $block = new \XDefend\Psr15\Middleware(XDefend::create(['mode' => 'block', 'hints' => false, 'maxRead' => $mib, 'maxUpload' => $mib]), $f, $f);
    $big = fr_gen_stream(64 * $mib);
    $req = $f->createServerRequest('POST', '/j')->withHeader('Content-Type', 'application/json')->withBody($big);
    gc_collect_cycles();
    memory_reset_peak_usage();
    $before = memory_get_usage();
    $res = $block->process($req, $h);
    $peak = memory_get_peak_usage() - $before;
    T::eq(413, $res->getStatusCode());
    T::eq(-1, $h->len, 'the app never ran');
    T::ok($peak < 16 * $mib, "peak memory grew by $peak bytes for a 64 MiB body (the rules read the 1 MiB prefix)");
    T::ok($big->reads <= 20, 'read only the first MiB (' . $big->reads . ' reads)');
    $cl = fr_gen_stream(64 * $mib);
    T::eq(413, $block->process($req->withBody($cl)->withHeader('Content-Length', (string) (64 * $mib)), $h)->getStatusCode());
    T::eq(0, $cl->reads, 'a Content-Length past the cap is never read');
    $observe = new \XDefend\Psr15\Middleware(XDefend::create(['hints' => false, 'maxRead' => $mib]), $f, $f);
    $three = fr_gen_stream(3 * $mib);
    T::eq(200, $observe->process($req->withBody($three), $h)->getStatusCode());
    T::eq(3 * $mib, $h->len, 'observe: the app reads the copied prefix and the unread rest');
    $small = $f->createServerRequest('POST', '/j')->withHeader('Content-Type', 'application/json')->withBody(fr_gen_stream(1000));
    T::eq(200, $block->process($small, $h)->getStatusCode());
    T::eq(1000, $h->len, 'a small non-seekable body: the app reads the copy from its first byte');
});

T::test('fix #6: decoy values that are not UTF-8 are read as Latin-1 (never a regex error that skips the canaries)', static function (): void {
    $canary = 'ck_live_decoy_7f3a9';
    $errors = 0;
    $g = XDefend::create(['mode' => 'block', 'hints' => false, 'onError' => static function () use (&$errors): void {
        $errors++;
    }, 'decoys' => ['canaries' => [['sha256' => hash('sha256', $canary), 'decoyId' => 'd1']]]]);
    $base = ['method' => 'GET', 'url' => '/', 'ip' => null];
    $d = $g->decide($base + ['headers' => ['authorization' => "Bearer \xff"], 'rawHeaders' => ['authorization' => ["Bearer \xff", "Bearer $canary"]]]);
    T::eq(401, $d['respond']['status'] ?? null, 'a bad value beside the canary');
    T::eq(401, $g->decide($base + ['headers' => ['authorization' => "Bearer $canary\xa0"]])['respond']['status'] ?? null, 'NBSP (0xA0) trimmed as JS does');
    T::eq(0, $errors);
    $dg = new \XDefend\DecoyGuard(['canaries' => [['sha256' => hash('sha256', $canary), 'decoyId' => 'd1']]]);
    T::eq(null, $dg->inspect($base + ['headers' => ['authorization' => "Bearer \xff$canary"]]), 'not the canary, and no throw');
    $threw = false;
    try {
        Js::trim("\xff ");
    } catch (\XDefend\RegexError $e) {
        $threw = true;
    }
    T::ok($threw, 'Js::trim never returns a silent empty string on invalid UTF-8');
});

T::test('fix #9 / #10: views dedupe strictly; a part after the close delimiter reaches $_POST and is inspected', static function (): void {
    $v = [];
    $a = new \stdClass();
    $a->a = '1e3';
    $b = new \stdClass();
    $b->a = '1000';
    Body::add($v, $a);
    Body::add($v, $b);
    Body::add($v, clone $a);
    T::eq(2, count($v), '"1e3" and "1000" are two views');
    $r = __DIR__ . '/http/router.php';
    $blk = Server::start('router-block', ['XDEFEND_TEST_MODE' => 'block'], [[], [$r]]);
    $dump = Server::start('dump', ['XDEFEND_TEST_DUMP' => '1'], [[], [$r]]);
    $body = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--XyZ--\r\n--XyZ\r\nContent-Disposition: form-data; name=\"u\"\r\n\r\n" . FR_SSRF . "\r\n--XyZ--\r\n";
    [, , $reads] = Server::post($dump, '/f', 'multipart/form-data; boundary=XyZ', $body);
    $p = strpos($reads, '{"post"');
    T::eq(FR_SSRF, json_decode(substr($reads, (int) $p), true)['post']['u'] ?? null, 'PHP parses the part after the close');
    T::eq(403, Server::post($blk, '/f', 'multipart/form-data; boundary=XyZ', $body)[0], 'and the guard blocks it');
});

T::test('fix #7 (documented): with the prepend, PHP >= 8.4 request_parse_body() returns [] for PUT; the body is still inspected', static function (): void {
    if (!function_exists('request_parse_body')) {
        echo "     (skipped: PHP < 8.4 has no request_parse_body)\n";
        return;
    }
    [$b, $o] = fr_prepend();
    [$st, , $txt] = fr_send($o, 'PUT', '/rpb.php', 'application/x-www-form-urlencoded', 'u=1&a=2');
    T::eq(200, $st);
    T::eq(['input' => 'u=1&a=2', 'rpb' => []], json_decode($txt, true), 'php://input still has the body; request_parse_body() is empty after the guard read it');
    T::eq(403, fr_send($b, 'PUT', '/rpb.php', 'application/x-www-form-urlencoded', 'u=' . FR_SSRF)[0], 'and the PUT body is inspected');
});

T::test('F5 raw multipart PUT: an over-budget field on the raw path is NOT released (FIX 2: $tooLarge is accumulated, not overwritten)', static function (): void {
    // raw path: PUT (or PSR-7 stream / enable_post_data_reading=Off) leaves $_POST and $_FILES empty, so the only
    // over-budget signal is $tooLarge set from the raw multipart scan. A plain `$tooLarge = $tl || $tooLargePost`
    // (both false here) discarded it and released the body (413 -> 200). Default config, strict OFF: must be 413.
    $over = str_repeat('x', 110000); // past maxRead (102400), under maxUpload (25 MiB)
    $body = "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n$over\r\n--XyZ--\r\n";
    $open = static function () use ($body) {
        $f = fopen('php://temp', 'w+b');
        fwrite($f, $body);
        rewind($f);
        return $f;
    };
    $headers = ['content-type' => 'multipart/form-data; boundary=XyZ', 'content-length' => (string) strlen($body)];
    $g = XDefend::create(['mode' => 'block', 'hints' => false]); // default: strictUploads off, no rules disabled
    $info = Globals::build($g, 'PUT', '/up', $headers, null, [], [], $open, null);
    T::eq('too-large', $info['unread'] ?? null, 'the raw over-budget field is marked too-large, not released');
    T::eq(['status' => 413, 'text' => 'Payload Too Large'], $g->decide($info)['respond'], 'and the guard answers 413');
    // the same under strict uploads: still fails closed (as body.unscanned, 403)
    $gs = XDefend::create(['mode' => 'block', 'hints' => false, 'strictUploads' => true]);
    $open2 = static function () use ($body) {
        $f = fopen('php://temp', 'w+b');
        fwrite($f, $body);
        rewind($f);
        return $f;
    };
    $infoS = Globals::build($gs, 'PUT', '/up', $headers, null, [], [], $open2, null);
    T::eq(403, $gs->decide($infoS)['respond']['status'] ?? null, 'strict: the raw over-budget field fails closed (403)');
});

// REVIEW-XD-PR113 LOW 3: probe.secret-file's path split goes through Rules::split, so a PCRE error throws RegexError (the
// guard answers body.uninspectable) instead of a silent no-match (preg_split false: no segment checked). A fresh process:
// this one has the split pattern cached JIT-compiled already, and a JIT-compiled pattern ignores pcre.jit=0 set later.
T::test('fix W11C-3: a PCRE error in the secret-file path split throws RegexError, never a silent no-match', static function (): void {
    $code = 'error_reporting(E_ALL); require ' . var_export(realpath(__DIR__ . '/../src/autoload.php'), true) . ';'
        . ' $m = new ReflectionMethod(XDefend\Rules::class, "secretPath");'
        . ' try { $r = $m->invoke(null, "/a/.env"); echo "returned:", var_export($r, true); }'
        . ' catch (Throwable $e) { echo get_class($e), "|", str_contains($e->getTraceAsString(), "Rules::split") ? "split" : "other"; }';
    $out = (string) shell_exec(escapeshellarg(PHP_BINARY) . ' -n -d pcre.jit=0 -d pcre.backtrack_limit=0 -r ' . escapeshellarg($code) . ' 2>&1');
    T::eq('XDefend\RegexError|split', $out, 'every match runs out at once: the split throws');
});
