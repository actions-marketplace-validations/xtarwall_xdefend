<?php

declare(strict_types=1);

// PSR-15 (nyholm/psr7), Symfony (a real HttpKernel + EventDispatcher) and Laravel (illuminate/http requests through
// the middleware). They need `composer update` (dev dependencies); CI sets XDEFEND_REQUIRE_FRAMEWORKS=1 so a missing
// package is a failure there, never a silent skip.
use XDefend\XDefend;

function fw_need(string $class): bool
{
    if (class_exists($class) || interface_exists($class)) {
        return true;
    }
    if (getenv('XDEFEND_REQUIRE_FRAMEWORKS')) {
        throw new \RuntimeException("$class is missing: run composer update in php/");
    }
    echo "     (skipped: $class not installed)\n";
    return false;
}

T::test('psr-15: Middleware blocks a JSON SSRF body, a multipart text field and a query; the handler runs otherwise', static function (): void {
    if (!fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory') || !fw_need('Psr\\Http\\Server\\MiddlewareInterface')) {
        return;
    }
    $f = new \Nyholm\Psr7\Factory\Psr17Factory();
    $mw = new \XDefend\Psr15\Middleware(XDefend::create(['mode' => 'block', 'hints' => false]), $f, $f);
    $handler = new class($f) implements \Psr\Http\Server\RequestHandlerInterface {
        public int $calls = 0;
        private $f;

        public function __construct($f)
        {
            $this->f = $f;
        }

        public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
        {
            $this->calls++;
            return $this->f->createResponse(200);
        }
    };
    $json = $f->createServerRequest('POST', '/fetch', ['REMOTE_ADDR' => '198.51.100.3'])->withHeader('Content-Type', 'application/json')
        ->withBody($f->createStream('{"u":"http://169.254.169.254/latest/meta-data/"}'));
    $res = $mw->process($json, $handler);
    T::eq(403, $res->getStatusCode());
    T::eq('Forbidden', (string) $res->getBody());
    T::eq(0, $handler->calls);
    $form = $f->createServerRequest('POST', '/f')->withHeader('Content-Type', 'multipart/form-data; boundary=XyZ')
        ->withParsedBody(['item' => ['amount' => '-5']]);
    T::eq(403, $mw->process($form, $handler)->getStatusCode(), 'the parsed body (what the app reads)');
    $raw = $f->createServerRequest('PUT', '/f')->withHeader('Content-Type', 'multipart/form-data; boundary=XyZ')
        ->withBody($f->createStream("--XyZ\r\nContent-Disposition: form-data; name=\"u\"\r\n\r\nhttp://169.254.169.254/\r\n--XyZ--\r\n"));
    T::eq(403, $mw->process($raw, $handler)->getStatusCode(), 'raw multipart bytes in the stream: the strict scanner');
    $upload = $f->createServerRequest('POST', '/up')->withHeader('Content-Type', 'multipart/form-data; boundary=XyZ')
        ->withUploadedFiles(['f' => $f->createUploadedFile($f->createStream('see http://169.254.169.254/'), 27, UPLOAD_ERR_OK, 'a.txt', 'text/plain')]);
    T::eq(403, $mw->process($upload, $handler)->getStatusCode(), 'an uploaded text file');
    $ok = $f->createServerRequest('POST', '/fetch')->withHeader('Content-Type', 'application/json')->withBody($f->createStream('{"u":"https://example.com/"}'));
    T::eq(200, $mw->process($ok, $handler)->getStatusCode());
    T::eq(1, $handler->calls);
    T::eq('{"u":"https://example.com/"}', (string) $ok->getBody(), 'the app still reads the body');
    $obs = new \XDefend\Psr15\Middleware(XDefend::create(['hints' => false]), $f);
    $seen = null;
    $h2 = new class($f, $seen) implements \Psr\Http\Server\RequestHandlerInterface {
        public $d;
        private $f;

        public function __construct($f, &$seen)
        {
            $this->f = $f;
        }

        public function handle(\Psr\Http\Message\ServerRequestInterface $r): \Psr\Http\Message\ResponseInterface
        {
            $this->d = $r->getAttribute('xdefend');
            return $this->f->createResponse(200);
        }
    };
    T::eq(200, $obs->process($f->createServerRequest('GET', '/.env'), $h2)->getStatusCode());
    T::eq('probe.secret-file', $h2->d['rule'], 'observe mode: the decision is a request attribute');
});

T::test('symfony: RequestSubscriber in a real HttpKernel answers 403 before the controller', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpKernel\\HttpKernel') || !fw_need('Symfony\\Component\\EventDispatcher\\EventDispatcher')) {
        return;
    }
    $calls = 0;
    $dispatcher = new \Symfony\Component\EventDispatcher\EventDispatcher();
    $dispatcher->addSubscriber(new \XDefend\Symfony\RequestSubscriber(XDefend::create(['mode' => 'block', 'hints' => false])));
    $resolver = new class($calls) implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
        private $calls;

        public function __construct(&$calls)
        {
            $this->calls = &$calls;
        }

        public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
        {
            $c = &$this->calls;
            return static function () use (&$c) {
                $c++;
                return new \Symfony\Component\HttpFoundation\Response('app');
            };
        }
    };
    $kernel = new \Symfony\Component\HttpKernel\HttpKernel($dispatcher, $resolver, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
    $Req = \Symfony\Component\HttpFoundation\Request::class;
    T::eq(403, $kernel->handle($Req::create("/search?q=1' OR 1=1--"))->getStatusCode());
    T::eq(403, $kernel->handle($Req::create('/f', 'POST', ['item' => ['amount' => '-5']]))->getStatusCode(), 'the parsed form');
    T::eq(403, $kernel->handle($Req::create('/j', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"u":"http://169.254.169.254/"}'))->getStatusCode(), 'raw JSON content');
    T::eq(0, $calls);
    $ok = $Req::create('/j', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"u":"https://example.com/"}');
    $res = $kernel->handle($ok);
    T::eq(200, $res->getStatusCode());
    T::eq('app', $res->getContent());
    T::eq('{"u":"https://example.com/"}', $ok->getContent(), 'the app still reads the content');
    T::eq(1, $calls);
});

T::test('laravel: Middleware with illuminate/http requests (query, JSON, form, uploaded file)', static function (): void {
    if (!fw_need('Illuminate\\Http\\Request')) {
        return;
    }
    $mw = new \XDefend\Laravel\Middleware(XDefend::create(['mode' => 'block', 'hints' => false]));
    $next = static fn ($r) => new \Illuminate\Http\Response('app');
    $Req = \Illuminate\Http\Request::class;
    T::eq(403, $mw->handle($Req::create('/x?q=1%20UNION%20SELECT%20NULL,NULL--'), $next)->getStatusCode());
    T::eq(403, $mw->handle($Req::create('/j', 'POST', [], [], [], ['CONTENT_TYPE' => 'application/json'], '{"user":{"url":"http://169.254.169.254/"}}'), $next)->getStatusCode());
    T::eq(403, $mw->handle($Req::create('/f', 'POST', ['amount' => '-5']), $next)->getStatusCode());
    $tmp = tempnam(sys_get_temp_dir(), 'xd');
    file_put_contents($tmp, 'see http://169.254.169.254/latest/');
    $file = new \Illuminate\Http\UploadedFile($tmp, 'a.txt', 'text/plain', null, true);
    T::eq(403, $mw->handle($Req::create('/up', 'POST', [], [], ['f' => $file]), $next)->getStatusCode(), 'an uploaded text file');
    @unlink($tmp);
    $res = $mw->handle($Req::create('/ok?q=shoes'), $next);
    T::eq(200, $res->getStatusCode());
    T::eq('app', $res->getContent());
});

// the trusted-proxy keying (proxyHops 0, no ipOf): explicit trusted proxies key on getClientIp(); catch-all ones
// persist only when getClientIp() is the peer itself
function fw_trust(array $proxies, callable $body): void
{
    $Sym = \Symfony\Component\HttpFoundation\Request::class;
    $prev = [$Sym::getTrustedProxies(), $Sym::getTrustedHeaderSet()];
    $Sym::setTrustedProxies($proxies, $Sym::HEADER_X_FORWARDED_FOR);
    $dir = sys_get_temp_dir() . '/xdefend-fw-' . bin2hex(random_bytes(6));
    \XDefend\SharedState::resetToldForTests();
    try {
        $errs = [];
        $mk = static function (string $ns) use ($dir, &$errs) {
            return XDefend::create(['mode' => 'block', 'hints' => false,
                'decoys' => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],
                'sharedState' => ['dir' => $dir, 'namespace' => $ns],
                'onError' => static function (\Throwable $e) use (&$errs): void {
                    $errs[] = $e->getMessage();
                }]);
        };
        $body($mk, $errs);
    } finally {
        $Sym::setTrustedProxies($prev[0], $prev[1]);
        \XDefend\SharedState::resetToldForTests();
        exec('rm -rf ' . escapeshellarg($dir));
    }
}

function fw_srv(?string $xff, string $peer = '198.51.100.95'): array
{
    return ['REMOTE_ADDR' => $peer] + ($xff === null ? [] : ['HTTP_X_FORWARDED_FOR' => $xff]);
}

T::test('symfony / laravel: two clients behind one EXPLICITLY trusted public proxy: A blocked, B 200 (keyed on getClientIp())', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpFoundation\\Request') || !fw_need('Illuminate\\Http\\Request')) {
        return;
    }
    foreach ([['198.51.100.0/24'], ['203.0.113.7', '198.51.100.95/32']] as $list) {
        fw_trust($list, static function (callable $mk, array &$errs) use ($list): void {
            $Sym = \Symfony\Component\HttpFoundation\Request::class;
            $at = ' (' . implode(',', $list) . ')';
            $sym = static fn (string $ns, string $url, ?string $xff, string $peer = '198.51.100.95') => ($g = $mk($ns))->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create($url, 'GET', [], [], [], fw_srv($xff, $peer))))['respond']['status'] ?? 200;
            T::eq(404, $sym('sym', '/admin-old', '192.0.2.1'), 'symfony: A touches the decoy' . $at);
            T::eq(403, $sym('sym', '/', '192.0.2.1'), 'symfony: A blocked on the next request' . $at);
            T::eq(200, $sym('sym', '/', '192.0.2.2'), 'symfony: B behind the same proxy is not blocked' . $at);
            $next = static fn ($r) => new \Illuminate\Http\Response('app');
            $L = \Illuminate\Http\Request::class;
            $lar = static fn (string $url, ?string $xff) => (new \XDefend\Laravel\Middleware($mk('lar')))->handle($L::create($url, 'GET', [], [], [], fw_srv($xff)), $next)->getStatusCode();
            T::eq(404, $lar('/admin-old', '192.0.2.3'), 'laravel: A touches the decoy' . $at);
            T::eq(403, $lar('/', '192.0.2.3'), 'laravel: A blocked' . $at);
            T::eq(200, $lar('/', '192.0.2.4'), 'laravel: B not blocked' . $at);
            T::ok(!in_array(XDefend::MSG_FORWARDED, $errs, true) && !in_array(XDefend::MSG_PEER_DIFFERS, $errs, true), 'no forwarding / differs report for a named proxy' . $at);
            // the proxy itself (no X-Forwarded-For: getClientIp() is the proxy's own address) never holds a block
            T::eq(404, $sym('own', '/admin-old', null), 'the proxy without a client: decoy 404' . $at);
            T::eq(200, $sym('own', '/', null), 'the proxy address is not blocked' . $at);
            T::eq(200, $sym('own', '/', '192.0.2.5'), 'nor anyone behind it' . $at);
            T::ok(in_array(XDefend::MSG_TRUSTED_NO_FWD, $errs, true), 'trusted proxy with no client reported' . $at);
        });
    }
    // an explicitly trusted private load balancer: shared by its clients' addresses, not skipped as ambiguous
    fw_trust(['10.0.0.0/8'], static function (callable $mk, array &$errs): void {
        $Sym = \Symfony\Component\HttpFoundation\Request::class;
        $g = $mk('lb');
        T::eq(404, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create('/admin-old', 'GET', [], [], [], fw_srv('192.0.2.8', '10.0.0.5'))))['respond']['status'] ?? null);
        $g = $mk('lb');
        T::eq(403, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create('/', 'GET', [], [], [], fw_srv('192.0.2.8', '10.0.0.6'))))['respond']['status'] ?? null, 'private named LB: A blocked through the store');
        $g = $mk('lb');
        T::eq(null, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create('/', 'GET', [], [], [], fw_srv('192.0.2.9', '10.0.0.5'))))['respond'], 'private named LB: B not blocked');
    });
});

T::test('symfony / laravel: CATCH-ALL trusted proxies + a forged X-Forwarded-For: no shared block, no cross-user block', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpFoundation\\Request') || !fw_need('Illuminate\\Http\\Request')) {
        return;
    }
    T::ok(\XDefend\Symfony\RequestInfo::catchAll(['10.0.0.0/8', '0.0.0.0/0'], '198.51.100.95'), '/0 is catch-all');
    T::ok(\XDefend\Symfony\RequestInfo::catchAll(['::/0'], '2001:db8::1'), '::/0 is catch-all');
    T::ok(\XDefend\Symfony\RequestInfo::catchAll(['10.0.0.1', '198.51.100.95'], '198.51.100.95'), "Laravel '*' / a REMOTE_ADDR entry (the caller's own address) is catch-all");
    T::ok(!\XDefend\Symfony\RequestInfo::catchAll(['198.51.100.0/24', '198.51.100.95/32', '10.0.0.0/8'], '198.51.100.95'), 'named ranges are explicit');
    // 0.0.0.0/0 + ::/0, then Laravel '*' as it is at request time (the caller's own address)
    foreach ([['0.0.0.0/0', '::/0'], ['198.51.100.95']] as $list) {
        fw_trust($list, static function (callable $mk, array &$errs) use ($list): void {
            $Sym = \Symfony\Component\HttpFoundation\Request::class;
            $at = ' (' . implode(',', $list) . ')';
            $req = static fn (string $url, ?string $xff) => $Sym::create($url, 'GET', [], [], [], fw_srv($xff));
            $sym = static fn (string $ns, string $url, ?string $xff) => ($g = $mk($ns))->decide(\XDefend\Symfony\RequestInfo::build($g, $req($url, $xff)))['respond']['status'] ?? 200;
            T::eq('192.0.2.1', $req('/', '192.0.2.1')->getClientIp(), 'catch-all: getClientIp() follows the forged header' . $at);
            T::eq(404, $sym('sym', '/admin-old', '192.0.2.1'), 'symfony decoy 404' . $at);
            T::eq(200, $sym('sym', '/', '192.0.2.2'), 'symfony: no shared block on the peer (every client of a proxy)' . $at);
            T::eq(200, $sym('sym', '/', '192.0.2.1'), 'symfony: nor on the forged address (a victim)' . $at);
            T::ok(in_array(XDefend::MSG_CATCH_ALL, $errs, true), 'catch-all reported' . $at);
            // one long-lived guard (RoadRunner / Swoole): no carry-over in memory either
            $g = $mk('mem');
            $one = static fn (string $url, ?string $xff) => $g->decide(\XDefend\Symfony\RequestInfo::build($g, $req($url, $xff)))['respond']['status'] ?? 200;
            T::eq(404, $one('/admin-old', '192.0.2.1'), 'long-lived: A decoy' . $at);
            T::eq(200, $one('/', '192.0.2.2'), 'long-lived: B 200' . $at);
            T::eq(200, $one('/', '192.0.2.1'), 'long-lived: B forging A 200' . $at);
            // X-Forwarded-For set to the proxy's own address: getClientIp() equals the peer, still never kept
            T::eq(404, $one('/admin-old', '198.51.100.95'), 'long-lived: forged XFF = peer, decoy' . $at);
            T::eq(200, $one('/', '192.0.2.2'), 'long-lived: B after a forged XFF = peer: 200' . $at);
            T::eq(200, $one('/', null), 'long-lived: the peer itself after a forged XFF = peer: 200' . $at);
            T::eq(404, $sym('eq', '/admin-old', '198.51.100.95'), 'forged XFF = peer: decoy' . $at);
            T::eq(200, $sym('eq', '/', '192.0.2.2'), 'forged XFF = peer: B not blocked through the store' . $at);
            T::eq(200, $sym('eq', '/', null), 'forged XFF = peer: the peer not blocked through the store' . $at);
            // a direct caller (getClientIp() == the peer) is still persisted on the peer and cannot dodge with a header
            T::eq(404, $sym('dir', '/admin-old', null), 'direct caller decoy' . $at);
            T::eq(403, $sym('dir', '/', null), 'direct caller blocked next request' . $at);
            T::eq(403, $sym('dir', '/', '192.0.2.77'), 'direct caller adding X-Forwarded-For is still blocked' . $at);
            $next = static fn ($r) => new \Illuminate\Http\Response('app');
            $L = \Illuminate\Http\Request::class;
            $lar = static fn (string $url, ?string $xff) => (new \XDefend\Laravel\Middleware($mk('lar')))->handle($L::create($url, 'GET', [], [], [], fw_srv($xff)), $next)->getStatusCode();
            T::eq(404, $lar('/admin-old', '192.0.2.3'), 'laravel decoy 404' . $at);
            T::eq(200, $lar('/', '192.0.2.4'), 'laravel: no shared block' . $at);
            T::eq(200, $lar('/', '192.0.2.3'), 'laravel: no cross-user block' . $at);
            T::eq(404, $lar('/admin-old', '198.51.100.95'), 'laravel: forged XFF = peer, decoy' . $at);
            T::eq(200, $lar('/', '192.0.2.4'), 'laravel: forged XFF = peer, B not blocked' . $at);
        });
    }
});
