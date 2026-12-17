<?php

declare(strict_types=1);

namespace XDefend\Psr15;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\StreamInterface;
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
 * stream. At most the read cap plus one byte is ever copied (maxRead, or maxUpload for multipart), in 64 KiB chunks,
 * to php://temp: a seekable body is read and rewound; a non-seekable one is replaced (a StreamFactory is needed, else it
 * is uninspectable) by the copy, or past the cap by the copied prefix joined to the unread rest (observe mode; block
 * mode answers 413). A Content-Length past the cap is too-large without reading. Requires psr/http-server-middleware.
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
        } catch (\Throwable $e) {
            // reading the request threw: uninspectable (403 in block mode), never a pass
            $g->onError($e);
            $m = null;
            $u = null;
            try {
                $m = $request->getMethod();
                $u = $request->getServerParams()['REQUEST_URI'] ?? null;
            } catch (\Throwable $e2) {
                // the request line stays '/'
            }
            $info = Globals::failInfo($m, $u);
        }
        $d = $g->decide($info);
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
        $over = false;
        $open = null;
        $temp = null;
        [$kind] = Body::plan($g, $headers);
        if ($kind !== null) {
            $cap = ($kind === 'multipart' ? $g->maxUpload : $g->maxRead) + 1;
            $cl = Body::contentLength($headers['content-length'] ?? null);
            if ($cl !== null && $cl >= $cap) {
                $over = true; // never read: the app reads it uninspected (413 in block mode)
            } elseif ($body->isSeekable()) {
                $open = static function () use ($body, $cap) {
                    $body->rewind();
                    [$fh] = self::copy($body, $cap);
                    $body->rewind();
                    return $fh;
                };
            } elseif ($this->streams) {
                [$temp, $over] = self::copy($body, $cap);
                $request = $request->withBody($over ? new JoinedStream($temp, $body) : $this->streams->createStreamFromResource($temp));
                $open = static function () use ($temp) {
                    rewind($temp);
                    return $temp;
                };
            } else {
                $uninspectable = true; // reading it would take it from the app
            }
        }
        $files = [];
        self::flatFiles($request->getUploadedFiles(), '', $files);
        $info = Globals::build($g, $request->getMethod(), Js::latin1($uri), $headers, $ip, $request->getParsedBody(), $files, $open, $raw);
        if ($temp !== null) {
            rewind($temp); // the app reads the copy from its first byte
        }
        if ($uninspectable) {
            $info['uninspectable'] = true;
        }
        if ($over && empty($info['uninspectable'])) {
            $info['unread'] = 'too-large';
        }
        return [$info, $request];
    }

    /** [a php://temp copy of at most $cap bytes of $s (from where it stands), rewound; true when it held $cap or more] */
    private static function copy(StreamInterface $s, int $cap): array
    {
        $fh = fopen('php://temp', 'w+b');
        $n = 0;
        while ($n < $cap && !$s->eof()) {
            $c = $s->read(min(65536, $cap - $n));
            if ($c === '') {
                break;
            }
            fwrite($fh, $c);
            $n += strlen($c);
        }
        rewind($fh);
        return [$fh, $n >= $cap];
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
