<?php

declare(strict_types=1);

namespace XDefend\Psr15;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\UploadedFileInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use XDefend\Body;
use XDefend\Globals;
use XDefend\Js;
use XDefend\Rules;
use XDefend\XDefend;

/**
 * PSR-15 middleware (Slim, Mezzio, any PSR-15 pipeline): $app->add(new Middleware($guard, $responseFactory)).
 * Inspects what the app reads: the parsed body, the uploaded files' names, types and text content, and the raw body
 * stream (read and rewound when seekable; a non-seekable body is copied to a new stream when a StreamFactory is given,
 * else it is uninspectable). Requires psr/http-server-middleware (Composer "suggest").
 */
final class Middleware implements MiddlewareInterface
{
    private XDefend $guard;
    private ResponseFactoryInterface $responses;
    private ?StreamFactoryInterface $streams;

    public function __construct(XDefend $guard, ResponseFactoryInterface $responses, ?StreamFactoryInterface $streams = null)
    {
        $this->guard = $guard;
        $this->responses = $responses;
        $this->streams = $streams;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $g = $this->guard;
        try {
            [$info, $request] = $this->info($request);
            $d = $g->decide($info);
        } catch (\Throwable $e) {
            $g->onError($e);
            $d = ['respond' => null, 'rule' => null];
        }
        $request = $request->withAttribute('xdefend', $d);
        if (!$d['respond']) {
            return $handler->handle($request);
        }
        $r = $d['respond'];
        $res = $this->responses->createResponse((int) $r['status'])->withHeader('Content-Type', Rules::$SPEC['guard']['responses']['contentType']);
        foreach ($r['headers'] ?? [] as $k => $v) {
            $res = $res->withHeader($k, (string) $v);
        }
        $res->getBody()->write($r['text']);
        return $res;
    }

    /** [info, the request the app gets (its body replaced only when it was copied)] */
    private function info(ServerRequestInterface $request): array
    {
        $g = $this->guard;
        $server = $request->getServerParams();
        $uri = $server['REQUEST_URI'] ?? null;
        if (!is_string($uri) || $uri === '') {
            $uri = $request->getRequestTarget();
        }
        $headers = Globals::nodeHeaders($request->getHeaders());
        $raw = [];
        foreach ($request->getHeaders() as $n => $vals) {
            $raw[Js::lower((string) $n)] = array_map(static fn ($v) => Js::latin1((string) $v), $vals);
        }
        $ip = Globals::ip($g, $request, $server['REMOTE_ADDR'] ?? null, $headers['x-forwarded-for'] ?? null);
        $body = $request->getBody();
        $uninspectable = false;
        if (!$body->isSeekable() && $g->inspectBody) {
            if ($this->streams) {
                $copy = $this->streams->createStream((string) $body);
                $request = $request->withBody($copy);
                $body = $copy;
            } else {
                $uninspectable = true; // reading it would take it from the app
            }
        }
        $open = $uninspectable ? null : static function () use ($body) {
            $body->rewind();
            $fh = fopen('php://temp', 'w+b');
            while (!$body->eof()) {
                $c = $body->read(65536);
                if ($c === '') {
                    break;
                }
                fwrite($fh, $c);
            }
            $body->rewind();
            rewind($fh);
            return $fh;
        };
        $files = [];
        self::flatFiles($request->getUploadedFiles(), '', $files);
        $info = Globals::build($g, $request->getMethod(), Js::latin1($uri), $headers, $ip, $request->getParsedBody(), $files, $open, $raw);
        if ($uninspectable) {
            $info['uninspectable'] = true;
        }
        return [$info, $request];
    }

    private static function flatFiles(array $files, string $prefix, array &$out): void
    {
        foreach ($files as $k => $f) {
            $field = $prefix === '' ? (string) $k : $prefix . '[' . $k . ']';
            if (is_array($f)) {
                self::flatFiles($f, $field, $out);
            } elseif ($f instanceof UploadedFileInterface) {
                $read = static function (int $max) use ($f): ?string {
                    try {
                        $s = $f->getStream();
                        $s->rewind();
                        $d = '';
                        while (strlen($d) < $max && !$s->eof()) {
                            $c = $s->read(min(65536, $max - strlen($d)));
                            if ($c === '') {
                                break;
                            }
                            $d .= $c;
                        }
                        $s->rewind();
                        return $d;
                    } catch (\Throwable $e) {
                        return null; // moved already, or no stream
                    }
                };
                $out[] = [$field, (string) $f->getClientFilename(), (string) $f->getClientMediaType(), null, $read, $f->getError()];
            }
        }
    }
}
