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

T::test('symfony / laravel: CATCH-ALL trust + ANY client-address header (XFF "<peer>, <attacker>", Forwarded for=, X-Real-IP): never persisted; reported once on the first request; X-Forwarded-Host / -Proto alone persist on the peer', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpFoundation\\Request') || !fw_need('Illuminate\\Http\\Request')) {
        return;
    }
    $cases = [
        'xff peer, attacker' => static fn (string $c) => ['HTTP_X_FORWARDED_FOR' => '198.51.100.95, ' . $c],
        'forwarded' => static fn (string $c) => ['HTTP_FORWARDED' => 'for=' . $c],
        'x-real-ip' => static fn (string $c) => ['HTTP_X_REAL_IP' => $c],
    ];
    foreach ($cases as $name => $hdr) {
        fw_trust(['0.0.0.0/0', '::/0'], static function (callable $mk, array &$errs) use ($name, $hdr): void {
            $Sym = \Symfony\Component\HttpFoundation\Request::class;
            $Sym::setTrustedProxies(['0.0.0.0/0', '::/0'], $Sym::HEADER_X_FORWARDED_FOR | $Sym::HEADER_FORWARDED | $Sym::HEADER_X_FORWARDED_HOST);
            $at = ' (' . $name . ')';
            $req = static fn (string $url, array $h) => $Sym::create($url, 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.95'] + $h);
            $sym = static fn (string $ns, string $url, array $h) => ($g = $mk($ns))->decide(\XDefend\Symfony\RequestInfo::build($g, $req($url, $h)))['respond']['status'] ?? 200;
            // reported on the FIRST request with a header (no decoy, no match needed)
            T::eq(200, $sym('first', '/', $hdr('192.0.2.50')), 'a plain request' . $at);
            T::ok(in_array(XDefend::MSG_CATCH_ALL, $errs, true), 'catch-all + header reported on the first request' . $at);
            T::eq(1, count(array_keys($errs, XDefend::MSG_CATCH_ALL, true)), 'reported once' . $at);
            T::eq(404, $sym('s', '/admin-old', $hdr('192.0.2.1')), 'A touches the decoy' . $at);
            T::eq(200, $sym('s', '/', $hdr('192.0.2.2')), 'B behind the same peer is not blocked' . $at);
            T::eq(200, $sym('s', '/', []), 'the peer itself is not blocked' . $at);
            T::eq(1, count(array_keys($errs, XDefend::MSG_CATCH_ALL, true)), 'still reported once' . $at);
        });
    }
    // FIX-LIST 19 (reverses 18 for carry-over): X-Forwarded-Host / -Proto / -Port or Forwarded without for= carry no
    // client address, but they still mean a proxy is in front (the peer is the load balancer): not kept, told once
    foreach (['x-forwarded-host' => ['HTTP_X_FORWARDED_HOST' => 'shop.example'], 'x-forwarded-proto' => ['HTTP_X_FORWARDED_PROTO' => 'https'],
        'forwarded proto=' => ['HTTP_FORWARDED' => 'proto=https;host=shop.example']] as $name => $h) {
        fw_trust(['0.0.0.0/0', '::/0'], static function (callable $mk, array &$errs) use ($name, $h): void {
            $Sym = \Symfony\Component\HttpFoundation\Request::class;
            $Sym::setTrustedProxies(['0.0.0.0/0', '::/0'], $Sym::HEADER_X_FORWARDED_FOR | $Sym::HEADER_FORWARDED | $Sym::HEADER_X_FORWARDED_HOST | $Sym::HEADER_X_FORWARDED_PROTO);
            $at = ' (' . $name . ')';
            $sym = static fn (string $url, array $hh) => ($g = $mk('h'))->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create($url, 'GET', [], [], [], ['REMOTE_ADDR' => '198.51.100.95'] + $hh)))['respond']['status'] ?? 200;
            T::eq(404, $sym('/admin-old', $h), 'a caller behind the load balancer touches the decoy' . $at);
            T::eq(200, $sym('/', $h), 'not kept: the next request through the same load balancer passes' . $at);
            T::eq(200, $sym('/', []), 'and the load balancer itself is not blocked' . $at);
            T::eq(1, count(array_keys($errs, XDefend::MSG_CATCH_ALL, true)), 'catch-all reported once' . $at);
        });
    }
    T::ok(strpos(XDefend::MSG_CATCH_ALL, 'cross-request blocking off') !== false, 'the message says cross-request blocking is off');
});

T::test('symfony: an EXPLICITLY trusted proxy whose resolved client is a shared address (CDN edge, CGNAT, private): kept nowhere', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpFoundation\\Request')) {
        return;
    }
    fw_trust(['10.0.0.0/8'], static function (callable $mk, array &$errs): void {
        $Sym = \Symfony\Component\HttpFoundation\Request::class;
        $req = static fn (string $url, string $xff) => $Sym::create($url, 'GET', [], [], [], fw_srv($xff, '10.0.0.5'));
        T::eq('172.64.1.1', $req('/', '198.51.100.7, 172.64.1.1')->getClientIp(), 'the edge is the resolved client');
        foreach (['edge' => ['198.51.100.7, 172.64.1.1', '198.51.100.8, 172.64.1.1'], 'cgnat' => ['100.64.1.2', '100.64.1.2'],
            'private' => ['192.168.1.9', '192.168.1.9']] as $name => [$a, $b]) {
            $g = $mk('x' . $name);
            T::eq(404, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $req('/admin-old', $a)))['respond']['status'] ?? null, "$name: decoy 404");
            $g = $mk('x' . $name);
            T::eq(null, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $req('/', $b)))['respond'], "$name: the next visitor on that address is not blocked through the store");
            $one = $mk('m' . $name);
            $one->decide(\XDefend\Symfony\RequestInfo::build($one, $req('/admin-old', $a)));
            T::eq(null, $one->decide(\XDefend\Symfony\RequestInfo::build($one, $req('/', $b)))['respond'], "$name: nor in one long-lived guard");
        }
        T::ok(in_array(XDefend::MSG_TRUSTED_SHARED, $errs, true), 'reported');
    });
});

// a minimal Laravel TrustProxies naming the private load balancer (no config() lookup: $proxies is set)
if (class_exists('Illuminate\\Http\\Middleware\\TrustProxies')) {
    final class FwTrustLb extends \Illuminate\Http\Middleware\TrustProxies
    {
        protected $proxies = ['10.0.0.0/8'];
    }
}

// Laravel's TrustProxies with '*': it trusts the caller's own address (REMOTE_ADDR) at request time
if (class_exists('Illuminate\\Http\\Middleware\\TrustProxies')) {
    final class FwTrustAll extends \Illuminate\Http\Middleware\TrustProxies
    {
        protected $proxies = '*';
    }
}

T::test('octane / long-lived worker (0.1.8 item 4): a trusted-proxy list set DURING request 1 never applies to request 2; a boot list still does', static function (): void {
    if (!fw_need('Illuminate\\Http\\Request') || !fw_need('Illuminate\\Http\\Middleware\\TrustProxies') || !fw_need('Symfony\\Component\\HttpKernel\\HttpKernel')) {
        return;
    }
    $Sym = \Symfony\Component\HttpFoundation\Request::class;
    $L = \Illuminate\Http\Request::class;
    $app = static fn ($r) => new \Illuminate\Http\Response('app');
    // ONE process, no reset between requests (as Octane): XDefend registered before TrustProxies('*')
    fw_trust([], static function (callable $mk, array &$errs) use ($Sym, $L, $app): void {
        \XDefend\Symfony\TrustScope::resetForTests();
        $g = $mk('octane'); // the container singleton: one guard for the worker's life
        $req = static function (string $url, ?string $xff, string $peer) use ($g, $L, $app): int {
            $xd = new \XDefend\Laravel\Middleware($g);
            return $xd->handle($L::create($url, 'GET', [], [], [], fw_srv($xff, $peer)), static fn ($r) => (new FwTrustAll())->handle($r, $app))->getStatusCode();
        };
        T::eq(200, $req('/', null, '198.51.100.70'), 'request 1: a public caller, clean (TrustProxies then trusts its address)');
        T::eq(['198.51.100.70'], $Sym::getTrustedProxies(), 'request 1 left its caller in the static list (what Octane carries over)');
        T::eq(404, $req('/admin-old', '192.0.2.70', '198.51.100.70'), 'request 2: the same caller touches the decoy with a forged X-Forwarded-For');
        T::eq(['198.51.100.70'], $Sym::getTrustedProxies(), 'the app\'s own list is put back once XDefend judged request 2 (XDefend never leaves a list it chose)');
        T::eq(403, $req('/', null, '198.51.100.70'), 'request 3: blocked (request 2 was judged on the boot list, as under FPM, not on request 1\'s list)');
        T::eq(403, $req('/', '192.0.2.72', '198.51.100.70'), 'request 4: and with a forged header');
        T::eq(200, $req('/', null, '198.51.100.71'), 'another caller untouched');
        T::ok(!in_array(XDefend::MSG_CATCH_ALL, $errs, true), 'no catch-all report from a list the previous request left');
    });
    // a list set at boot (Symfony framework.trusted_proxies, RoadRunner): kept for every request in the worker
    fw_trust(['198.51.100.0/24'], static function (callable $mk, array &$errs) use ($Sym, $L, $app): void {
        \XDefend\Symfony\TrustScope::resetForTests();
        $g = $mk('boot');
        $lar = static fn (string $url, string $xff) => (new \XDefend\Laravel\Middleware($g))->handle($L::create($url, 'GET', [], [], [], fw_srv($xff)), $app)->getStatusCode();
        T::eq(404, $lar('/admin-old', '192.0.2.80'), 'boot list: A touches the decoy');
        T::eq(403, $lar('/', '192.0.2.80'), 'boot list: A blocked on request 2 (keyed on the client behind the boot-trusted proxy)');
        T::eq(200, $lar('/', '192.0.2.81'), 'boot list: B behind the same proxy not blocked');
        T::eq(['198.51.100.0/24'], $Sym::getTrustedProxies(), 'boot list untouched');
        // Symfony's kernel: a listener after XDefend's (priority 256) that sets a list per request does not carry over
        \XDefend\Symfony\TrustScope::resetForTests();
        $d = new \Symfony\Component\EventDispatcher\EventDispatcher();
        $d->addSubscriber(new \XDefend\Symfony\RequestSubscriber($mk('symboot')));
        $d->addListener(\Symfony\Component\HttpKernel\KernelEvents::REQUEST, static function ($e) use ($Sym): void {
            $Sym::setTrustedProxies([$e->getRequest()->server->get('REMOTE_ADDR')], $Sym::HEADER_X_FORWARDED_FOR);
        }, 0);
        $k = new \Symfony\Component\HttpKernel\HttpKernel($d, new class() implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
            public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
            {
                return static fn () => new \Symfony\Component\HttpFoundation\Response('app');
            }
        }, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
        $sym = static fn (string $url, ?string $xff, string $peer) => $k->handle($Sym::create($url, 'GET', [], [], [], fw_srv($xff, $peer)))->getStatusCode();
        $Sym::setTrustedProxies([], -1);
        T::eq(200, $sym('/', null, '203.0.113.70'), 'symfony request 1: clean (a later listener then trusts the caller)');
        T::eq(404, $sym('/admin-old', '192.0.2.71', '203.0.113.70'), 'symfony request 2: decoy with a forged X-Forwarded-For');
        T::eq(403, $sym('/', null, '203.0.113.70'), 'symfony request 3: blocked');
    });
});

T::test('octane / long-lived worker (REVIEW-AUTO-XD024 2): request 1 throws without a response; request 2 does not inherit request 1\'s trusted-proxy list (Laravel + Symfony)', static function (): void {
    if (!fw_need('Illuminate\\Http\\Request') || !fw_need('Illuminate\\Http\\Middleware\\TrustProxies') || !fw_need('Symfony\\Component\\HttpKernel\\HttpKernel')) {
        return;
    }
    $Sym = \Symfony\Component\HttpFoundation\Request::class;
    $L = \Illuminate\Http\Request::class;
    // Laravel: TrustProxies('*') after XDefend trusts the caller, then the app throws (no response)
    fw_trust([], static function (callable $mk, array &$errs) use ($Sym, $L): void {
        \XDefend\Symfony\TrustScope::resetForTests();
        $g = $mk('octane-throw');
        $req = static function (string $url, ?string $xff, string $peer, bool $throw = false) use ($g, $L): ?int {
            $xd = new \XDefend\Laravel\Middleware($g);
            $app = static function ($r) use ($throw) {
                if ($throw) {
                    throw new \TypeError('app failed');
                }
                return new \Illuminate\Http\Response('app');
            };
            try {
                return $xd->handle($L::create($url, 'GET', [], [], [], fw_srv($xff, $peer)), static fn ($r) => (new FwTrustAll())->handle($r, $app))->getStatusCode();
            } catch (\Throwable $e) {
                return null;
            }
        };
        T::eq(null, $req('/', null, '198.51.100.75', true), 'laravel request 1: the app throws, no response');
        T::eq(['198.51.100.75'], $Sym::getTrustedProxies(), 'request 1 left its caller in the static list');
        T::eq(404, $req('/admin-old', '192.0.2.75', '198.51.100.75'), 'laravel request 2: the same caller touches the decoy with a forged X-Forwarded-For');
        T::eq(403, $req('/', null, '198.51.100.75'), 'laravel request 3: blocked (request 2 judged on the boot list, not request 1\'s)');
    });
    // Symfony's kernel: a listener after XDefend's sets the list per request; the controller throws, no exception listener
    foreach (['RuntimeException (kernel.finish_request fires)' => \RuntimeException::class, 'TypeError (rethrown before finish_request: the open scope)' => \TypeError::class] as $what => $cls) {
        fw_trust([], static function (callable $mk, array &$errs) use ($Sym, $what, $cls): void {
            \XDefend\Symfony\TrustScope::resetForTests();
            $d = new \Symfony\Component\EventDispatcher\EventDispatcher();
            $d->addSubscriber(new \XDefend\Symfony\RequestSubscriber($mk('symthrow')));
            $d->addListener(\Symfony\Component\HttpKernel\KernelEvents::REQUEST, static function ($e) use ($Sym): void {
                $Sym::setTrustedProxies([$e->getRequest()->server->get('REMOTE_ADDR')], $Sym::HEADER_X_FORWARDED_FOR);
            }, 0);
            $k = new \Symfony\Component\HttpKernel\HttpKernel($d, new class($cls) implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
                public function __construct(private string $cls)
                {
                }

                public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
                {
                    $cls = $this->cls;
                    return static function () use ($request, $cls) {
                        if ($request->query->has('throw')) {
                            throw new $cls('controller failed');
                        }
                        return new \Symfony\Component\HttpFoundation\Response('app');
                    };
                }
            }, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
            $sym = static function (string $url, ?string $xff, string $peer) use ($k, $Sym): ?int {
                try {
                    return $k->handle($Sym::create($url, 'GET', [], [], [], fw_srv($xff, $peer)))->getStatusCode();
                } catch (\Throwable $e) {
                    return null;
                }
            };
            $Sym::setTrustedProxies([], -1);
            T::eq(null, $sym('/?throw=1', null, '203.0.113.75'), "symfony $what: request 1 throws, no response");
            T::eq(['203.0.113.75'], $Sym::getTrustedProxies(), "symfony $what: request 1 left its caller in the static list");
            T::eq(404, $sym('/admin-old', '192.0.2.76', '203.0.113.75'), "symfony $what: request 2 decoy with a forged X-Forwarded-For");
            T::eq(403, $sym('/', null, '203.0.113.75'), "symfony $what: request 3 blocked (request 2 not judged on request 1's list)");
            T::eq(403, $sym('/', '192.0.2.77', '203.0.113.75'), "symfony $what: request 4, same caller with a forged X-Forwarded-For: still blocked (the leaked list never becomes the baseline)");
            T::eq(200, $sym('/', null, '203.0.113.78'), "symfony $what: another caller in between: 200");
            T::eq(403, $sym('/', '192.0.2.79', '203.0.113.75'), "symfony $what: the first caller forged again: still blocked");
        });
    }
});

T::test('octane / long-lived worker (REVIEW-AUTO-XD024 4): a listener BEFORE XDefend sets the list per proxy; a TypeError via proxy A; later requests via proxy B are judged on B\'s list, not A\'s (Symfony)', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpKernel\\HttpKernel')) {
        return;
    }
    $Sym = \Symfony\Component\HttpFoundation\Request::class;
    fw_trust([], static function (callable $mk, array &$errs) use ($Sym): void {
        \XDefend\Symfony\TrustScope::resetForTests();
        $d = new \Symfony\Component\EventDispatcher\EventDispatcher();
        $d->addSubscriber(new \XDefend\Symfony\RequestSubscriber($mk('sympre')));
        // the app trusts the proxy it is reached through, per request, BEFORE XDefend (priority 512 > 256), named as a
        // /32 range (an explicit list; a bare peer address reads as catch-all, see RequestInfo::catchAll())
        $d->addListener(\Symfony\Component\HttpKernel\KernelEvents::REQUEST, static function ($e) use ($Sym): void {
            $Sym::setTrustedProxies([$e->getRequest()->server->get('REMOTE_ADDR') . '/32'], $Sym::HEADER_X_FORWARDED_FOR);
        }, 512);
        $k = new \Symfony\Component\HttpKernel\HttpKernel($d, new class() implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
            public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
            {
                return static function () use ($request) {
                    if ($request->query->has('throw')) {
                        throw new \TypeError('controller failed'); // rethrown before kernel.finish_request: the scope stays open
                    }
                    return new \Symfony\Component\HttpFoundation\Response('app');
                };
            }
        }, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
        $sym = static function (string $url, ?string $xff, string $peer) use ($k, $Sym): ?int {
            try {
                return $k->handle($Sym::create($url, 'GET', [], [], [], fw_srv($xff, $peer)))->getStatusCode();
            } catch (\Throwable $e) {
                return null;
            }
        };
        $Sym::setTrustedProxies([], -1);
        T::eq(null, $sym('/?throw=1', '203.0.113.85', '198.51.100.85'), 'request 1 via proxy A: TypeError, no response (scope left open)');
        T::eq(404, $sym('/admin-old', '203.0.113.86', '198.51.100.86'), 'request 2 via proxy B: client C touches the decoy');
        T::eq(403, $sym('/', '203.0.113.86', '198.51.100.86'), 'request 3 via proxy B: client C blocked (keyed on the client behind B)');
        T::eq(200, $sym('/', '203.0.113.87', '198.51.100.86'), 'request 4 via proxy B: client D is not blocked (proxy B itself was never keyed: A\'s list never judged B)');
        T::eq(200, $sym('/', '203.0.113.88', '198.51.100.86'), 'request 5 via proxy B: client E 200');
        T::eq(403, $sym('/', '203.0.113.86', '198.51.100.86'), 'request 6 via proxy B: client C still blocked');
        T::eq(['198.51.100.86/32'], $Sym::getTrustedProxies(), 'the app\'s own list is left as it set it');
    });
});

T::test('laravel: XDefend registered AFTER TrustProxies keys on the client behind the LB; BEFORE it (FPM: nothing trusted yet) is reported once', static function (): void {
    if (!fw_need('Illuminate\\Http\\Request') || !fw_need('Illuminate\\Http\\Middleware\\TrustProxies')) {
        return;
    }
    fw_trust([], static function (callable $mk, array &$errs): void {
        $Sym = \Symfony\Component\HttpFoundation\Request::class;
        $L = \Illuminate\Http\Request::class;
        $app = static fn ($r) => new \Illuminate\Http\Response('app');
        // each request is a fresh FPM process: nothing is trusted until TrustProxies runs
        $after = static function (string $url, string $xff) use ($mk, $L, $Sym, $app): int {
            $Sym::setTrustedProxies([], -1);
            $xd = new \XDefend\Laravel\Middleware($mk('after'));
            return (new FwTrustLb())->handle($L::create($url, 'GET', [], [], [], fw_srv($xff, '10.0.0.5')), static fn ($r) => $xd->handle($r, $app))->getStatusCode();
        };
        T::eq(404, $after('/admin-old', '192.0.2.1'), 'after: A touches the decoy');
        T::eq(403, $after('/', '192.0.2.1'), 'after: A blocked on the next request');
        T::eq(200, $after('/', '192.0.2.2'), 'after: B behind the same LB is not blocked');
        T::ok(!in_array(XDefend::MSG_AFTER_TRUST_PROXIES, $errs, true), 'after: no order report');
        $before = static function (string $url, string $xff, string $peer = '10.0.0.5') use ($mk, $L, $Sym, $app): int {
            $Sym::setTrustedProxies([], -1);
            $xd = new \XDefend\Laravel\Middleware($mk('before'));
            return $xd->handle($L::create($url, 'GET', [], [], [], fw_srv($xff, $peer)), static fn ($r) => (new FwTrustLb())->handle($r, $app))->getStatusCode();
        };
        T::eq(200, $before('/', '192.0.2.3'), 'before: a plain request');
        T::ok(in_array(XDefend::MSG_AFTER_TRUST_PROXIES, $errs, true), 'before: reported (private peer, forwarding header, nothing trusted)');
        $before('/', '192.0.2.4');
        T::eq(1, count(array_keys($errs, XDefend::MSG_AFTER_TRUST_PROXIES, true)), 'reported once');
    });
    // a public peer with forwarding headers and nothing trusted is not an order problem (no report)
    fw_trust([], static function (callable $mk, array &$errs): void {
        $L = \Illuminate\Http\Request::class;
        (new \XDefend\Laravel\Middleware($mk('pub')))->handle($L::create('/', 'GET', [], [], [], fw_srv('192.0.2.5', '198.51.100.95')), static fn ($r) => new \Illuminate\Http\Response('app'));
        T::ok(!in_array(XDefend::MSG_AFTER_TRUST_PROXIES, $errs, true), 'public peer: no order report');
        // a CDN edge peer is
        (new \XDefend\Laravel\Middleware($mk('edge')))->handle($L::create('/', 'GET', [], [], [], fw_srv('192.0.2.6', '172.64.1.1')), static fn ($r) => new \Illuminate\Http\Response('app'));
        T::ok(in_array(XDefend::MSG_AFTER_TRUST_PROXIES, $errs, true), 'edge peer: reported');
    });
});

T::test('contain: Symfony kernel.terminate, Laravel terminate() and PSR-15 run the hooks after the response; identify gets the framework request', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpKernel\\HttpKernel') || !fw_need('Illuminate\\Http\\Request') || !fw_need('Nyholm\\Psr7\\Factory\\Psr17Factory')) {
        return;
    }
    $calls = [];
    $mk = static function () use (&$calls): XDefend {
        return XDefend::create(['mode' => 'block', 'contain' => true, 'hints' => false, 'rateLimit' => false, 'sharedState' => false,
            'decoys' => ['routes' => [['decoyId' => 'd-route', 'path' => '/admin/backup.zip']]],
            'trap' => ['identify' => static fn ($r) => ['userId' => is_object($r) ? get_class($r) : null],
                'onEvict' => static function ($who) use (&$calls): void {
                    $calls[] = $who['userId'];
                }]]);
    };
    $same = ['HTTP_SEC_FETCH_SITE' => 'same-origin', 'HTTP_SEC_FETCH_MODE' => 'cors', 'HTTP_SEC_FETCH_DEST' => 'empty'];
    \XDefend\Contain::$scheduler = static function (): void {
    }; // the shutdown fallback never runs here: only the adapters' own after-response calls
    try {
        $g = $mk();
        $dispatcher = new \Symfony\Component\EventDispatcher\EventDispatcher();
        $dispatcher->addSubscriber(new \XDefend\Symfony\RequestSubscriber($g));
        $resolver = new class() implements \Symfony\Component\HttpKernel\Controller\ControllerResolverInterface {
            public function getController(\Symfony\Component\HttpFoundation\Request $request): callable|false
            {
                return static fn () => new \Symfony\Component\HttpFoundation\Response('app');
            }
        };
        $kernel = new \Symfony\Component\HttpKernel\HttpKernel($dispatcher, $resolver, null, new \Symfony\Component\HttpKernel\Controller\ArgumentResolver());
        $req = \Symfony\Component\HttpFoundation\Request::create('/admin/backup.zip', 'GET', [], [], [], $same);
        $res = $kernel->handle($req);
        T::eq(404, $res->getStatusCode());
        T::eq([], $calls, 'not before the response');
        $kernel->terminate($req, $res);
        T::eq([\Symfony\Component\HttpFoundation\Request::class], $calls);

        $calls = [];
        $mw = new \XDefend\Laravel\Middleware($mk());
        $lreq = \Illuminate\Http\Request::create('/admin/backup.zip', 'GET', [], [], [], $same);
        $lres = $mw->handle($lreq, static fn ($r) => new \Illuminate\Http\Response('app'));
        T::eq(404, $lres->getStatusCode());
        T::eq([], $calls);
        $mw->terminate($lreq, $lres);
        T::eq([\Illuminate\Http\Request::class], $calls);

        $calls = [];
        $pg = $mk();
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $pm = new \XDefend\Psr15\Middleware($pg, $f, $f);
        $preq = $f->createServerRequest('GET', '/admin/backup.zip', ['REMOTE_ADDR' => '203.0.113.9'])
            ->withHeader('Sec-Fetch-Site', 'same-origin')->withHeader('Sec-Fetch-Mode', 'cors')->withHeader('Sec-Fetch-Dest', 'empty');
        $h = new class() implements \Psr\Http\Server\RequestHandlerInterface {
            public function handle(\Psr\Http\Message\ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                return (new \Nyholm\Psr7\Factory\Psr17Factory())->createResponse(200);
            }
        };
        T::eq(404, $pm->process($preq, $h)->getStatusCode());
        T::eq(1, $pg->runContain(), 'a long-running PSR-15 app calls runContain() after sending');
        T::eq(1, count($calls));
        T::ok(strpos($calls[0], 'ServerRequest') !== false, 'identify got the PSR-7 request');
    } finally {
        \XDefend\Contain::$scheduler = null;
    }
});
