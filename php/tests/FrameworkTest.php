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

T::test('symfony / laravel: trust-all proxies + a forged X-Forwarded-For per request: the shared block is keyed on REMOTE_ADDR', static function (): void {
    if (!fw_need('Symfony\\Component\\HttpFoundation\\Request') || !fw_need('Illuminate\\Http\\Request')) {
        return;
    }
    $Sym = \Symfony\Component\HttpFoundation\Request::class;
    $prev = [$Sym::getTrustedProxies(), $Sym::getTrustedHeaderSet()];
    $Sym::setTrustedProxies(['0.0.0.0/0', '::/0'], $Sym::HEADER_X_FORWARDED_FOR);
    $dir = sys_get_temp_dir() . '/xdefend-fw-' . bin2hex(random_bytes(6));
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
        $srv = static fn (int $n, string $peer = '198.51.100.95') => ['REMOTE_ADDR' => $peer, 'HTTP_X_FORWARDED_FOR' => "192.0.2.$n"];
        // Symfony: each request is a fresh guard (as under FPM), so the block can only come through the store
        $r1 = $Sym::create('/admin-old', 'GET', [], [], [], $srv(1));
        T::eq('192.0.2.1', $r1->getClientIp(), 'trust-all: getClientIp() follows the forged header');
        $g = $mk('sym');
        T::eq(404, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $r1))['respond']['status'] ?? null, 'symfony decoy 404');
        $g = $mk('sym');
        T::eq(403, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create('/', 'GET', [], [], [], $srv(2))))['respond']['status'] ?? null,
            'symfony: a new forged client ip is still blocked');
        $g = $mk('sym');
        T::eq(null, $g->decide(\XDefend\Symfony\RequestInfo::build($g, $Sym::create('/', 'GET', [], [], [], $srv(1, '198.51.100.96'))))['respond'],
            'symfony: another peer forging the first client ip is not blocked');
        // Laravel: through the middleware
        $next = static fn ($r) => new \Illuminate\Http\Response('app');
        $L = \Illuminate\Http\Request::class;
        T::eq(404, (new \XDefend\Laravel\Middleware($mk('lar')))->handle($L::create('/admin-old', 'GET', [], [], [], $srv(3)), $next)->getStatusCode(), 'laravel decoy 404');
        T::eq(403, (new \XDefend\Laravel\Middleware($mk('lar')))->handle($L::create('/', 'GET', [], [], [], $srv(4)), $next)->getStatusCode(), 'laravel: a new forged client ip is still blocked');
        T::eq(200, (new \XDefend\Laravel\Middleware($mk('lar')))->handle($L::create('/', 'GET', [], [], [], $srv(3, '198.51.100.97')), $next)->getStatusCode(), 'laravel: another peer not blocked');
        T::ok(in_array('xdefend: getClientIp() differs from REMOTE_ADDR; the shared block is keyed on REMOTE_ADDR: set proxyHops or ipOf', $errs, true), 'differing pair reported');
    } finally {
        $Sym::setTrustedProxies($prev[0], $prev[1]);
        exec('rm -rf ' . escapeshellarg($dir));
    }
});
