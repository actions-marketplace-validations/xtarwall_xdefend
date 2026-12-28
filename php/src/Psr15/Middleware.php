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
use XDefend\Tripwire;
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
    /** block mode: a body read() that returns '' before eof is retried this many times, PAUSE_US apart (<= 50 ms) */
    private const PAUSE_WAITS = 10;
    private const PAUSE_US = 5000;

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
        $info['request'] = $request; // CONTAIN: what trap.identify gets
        $d = $g->decide($info);
        unset($info['request']);
        $request = $request->withAttribute('xdefend', $d);
        if (!$d['respond']) {
            $trip = $g->tripwire();
            if ($trip === null) {
                return $handler->handle($request);
            }
            $block = $g->mode() === 'block';
            if ($block) {
                foreach (Tripwire::STRIP as $h) {
                    $request = $request->withoutHeader($h);
                }
                $request = $request->withHeader('Accept-Encoding', 'identity');
                $acc = $request->getHeaderLine('Accept');
                if (stripos($acc, 'charset') !== false) {
                    $request = $request->withHeader('Accept', Tripwire::stripAcceptCharset($acc));
                }
            }
            return $this->tripwire($trip, $info, $handler->handle($request), $block);
        }
        if (!empty($d['tarpit'])) {
            $g->tarpit(); // CONTAIN tarpit: one bounded wait before this answer
        }
        $r = $d['respond'];
        $res = $this->responses->createResponse((int) $r['status'])->withHeader('Content-Type', Rules::$SPEC['guard']['responses']['contentType']);
        foreach ($r['headers'] ?? [] as $k => $v) {
            $res = $res->withHeader($k, (string) $v);
        }
        $res->getBody()->write($r['text']);
        return $res;
    }

    /**
     * RESPONSE TRIPWIRE (opt-in): the handler's response is whole here, so its body's first maxScan bytes are read
     * (a seekable body is rewound; a non-seekable one is replaced by the read prefix joined to the unread rest) and
     * scanned; no StreamFactory is needed for that. Block mode answers a hit with a fresh 403 (none of the app's
     * headers); observe mode records it. A Content-Encoding body is delivered unscanned with a not_scannable event (a
     * clean body in a charset PHP cannot decode is scanned as UTF-8 and flagged). A text/event-stream is never held in
     * block mode: a seekable one is counted and delivered, a non-seekable one (it may never end) goes live and its first
     * maxScan bytes are counted as the emitter reads them (CountingStream); either way a delivered marker is "observed".
     * A body whose stream pauses (read() returns '' before eof) is waited on briefly in block mode (at most 50 ms); one
     * still paused is decided on the head read so far with a not_scannable event (reason "stream") in block mode, and the
     * rest of the window is counted the same way. A non-readable body, or one whose read throws, is delivered with a
     * not_scannable event (reason "stream"; a seekable body is rewound and read once more first); a read that throws
     * after a marker was read is refused in block mode (observe mode records not_scannable and observed). An exception the handler throws is not a response: mount your error middleware INSIDE
     * this one so error pages are scanned. Fails open.
     */
    private function tripwire(Tripwire $trip, array $info, ResponseInterface $res, bool $block): ResponseInterface
    {
        try {
            $enc = Tripwire::encoding($res->getHeaderLine('Content-Encoding') ?: null);
            if ($enc !== null) {
                $trip->notScannable($info, 'encoding', $enc . '-encoded');
                return $res;
            }
            $ct = $res->getHeaderLine('Content-Type') ?: null;
            [$cs, $bad] = Tripwire::scanCharset(Tripwire::charset($ct));
            $sse = Tripwire::eventStream($ct);
            $body = $res->getBody();
            $hdrs = [];
            foreach (Tripwire::OFFLOAD as $o) {
                $hdrs[$o] = $res->getHeaderLine($o);
            }
            $offload = Tripwire::offloaded($hdrs);
            $partial = Tripwire::partial($res->getStatusCode(), $res->getHeaderLine('Content-Range') ?: null);
            // what a window seen while the emitter reads records: guard.js order (offload first, then observed), else the
            // clean-scan flags
            $settle = static function (string $window, int $floor = 0) use ($trip, $info, $cs, $bad, $offload, $partial): void {
                try {
                    $c = max($floor, $trip->count($window, $cs));
                    if ($offload) {
                        $trip->notScannable($info, 'offload', 'an offloaded file');
                    }
                    if ($c > 0) {
                        $trip->event($info, 'observed', $c);
                    } elseif (!$offload) {
                        $trip->cleanScan($info, $window, $bad, $partial);
                    }
                } catch (\Throwable $e) {
                    $trip->guard()->onError($e);
                }
            };
            if (!$body->isReadable()) {
                $trip->notScannable($info, 'stream', 'a non-readable body');
                return $res;
            }
            $seekable = $body->isSeekable();
            if (!$seekable && $sse) {
                // a non-seekable event stream may never end, so it is never held: it goes live (block mode too, as every
                // other port does) and its first maxScan bytes are counted as the emitter reads them
                return $res->withBody(new CountingStream($body, '', $trip->maxScan(), $settle));
            }
            if ($seekable) {
                $body->rewind();
            }
            $head = '';
            $short = false;
            $held = $block && !$sse; // block mode holds this body until it is decided
            $seen = 0; // markers a failed attempt read before its retry rewound the body
            // a seekable body whose read throws is rewound and read once more (a transient error); a second failure, or
            // a non-seekable body, is handled below (PR #79 review item 5)
            for ($attempt = 1; ; $attempt++) {
                try {
                    if ($attempt > 1) {
                        $body->rewind();
                        $head = '';
                        $short = false;
                    }
                    $waits = 0;
                    while (strlen($head) < $trip->maxScan() && !$body->eof()) {
                        $piece = $body->read($trip->maxScan() - strlen($head));
                        if ($piece === '') {
                            // nothing now, not at eof. Block mode waits a little (bounded, PAUSE_WAITS x PAUSE_US) so a
                            // stream that only paused is still held and decided whole (PR #79 review item 4)
                            if ($held && $waits < self::PAUSE_WAITS) {
                                $waits++;
                                usleep(self::PAUSE_US);
                                continue;
                            }
                            $short = true; // the rest of the window is counted as it is read
                            break;
                        }
                        $head .= $piece;
                    }
                    $readError = null;
                    break;
                } catch (\Throwable $e) {
                    $this->guard->onError($e);
                    $readError = $e;
                    if (!$seekable || $attempt >= 2) {
                        break;
                    }
                    // the retry starts from offset 0 and would discard this head: scan it first, so a marker it holds is
                    // refused at once in block mode and never lost if the retry reads less (automatic review on XD022C,
                    // item 1); the decision below uses the larger of both counts
                    try {
                        $seen = max($seen, $trip->count($head, $cs));
                    } catch (\Throwable $e2) {
                        $this->guard->onError($e2);
                    }
                    if ($seen > 0 && $held) {
                        return $this->refuse($trip, $info, $seen);
                    }
                }
            }
            if ($readError !== null) {
                // the body could not be read to the window: the head read so far is scanned first, so a marker it holds
                // is refused in block mode (the same 403 as below); else delivered as it stands, never silently
                $n = $seen;
                try {
                    $n = max($n, $trip->count($head, $cs));
                } catch (\Throwable $e2) {
                    $this->guard->onError($e2);
                }
                if ($n > 0 && $block && !$sse) {
                    return $this->refuse($trip, $info, $n);
                }
                $trip->notScannable($info, 'stream', 'the body could not be read');
                if ($n > 0) {
                    $trip->event($info, 'observed', $n);
                }
                if ($seekable) {
                    try {
                        $body->rewind(); // an emitter that does not rewind still sends the body from its start
                    } catch (\Throwable $e) {
                        $this->guard->onError($e);
                    }
                    return $res;
                }
                return $res->withBody(self::joined($head, $body));
            }
            $n = max($seen, $trip->count($head, $cs));
            if ($short && !($n > 0 && $held)) {
                // a body whose stream paused before maxScan: the head is decided now, the rest of the window is counted
                // while the emitter reads it and recorded once (a later marker = "observed"). Block mode says it could
                // not hold the body to the window (never live unheld silently, PR #79 review item 4)
                if ($held) {
                    $trip->notScannable($info, 'stream', 'the body paused before maxScan');
                }
                if ($n > 0) {
                    $settle($head, $seen);
                    return $res->withBody(self::joined($head, $body));
                }
                return $res->withBody(self::joined($head, new CountingStream($body, $head, $trip->maxScan(), $settle)));
            }
            if ($seekable) {
                $body->rewind();
            } elseif (!($n > 0 && $block && !$sse)) {
                // a non-seekable body (no StreamFactory needed): the read head joined to the unread rest
                $res = $res->withBody(self::joined($head, $body));
            }
            if ($n === 0) {
                if ($offload) {
                    $trip->notScannable($info, 'offload', 'an offloaded file');
                } else {
                    $trip->cleanScan($info, $head, $bad, $partial);
                }
                return $res;
            }
            if ($block && !$sse) {
                return $this->refuse($trip, $info, $n);
            }
            // guard.js order: a delivered offloaded response's not_scannable event first, then the observed one
            if ($offload) {
                $trip->notScannable($info, 'offload', 'an offloaded file');
            }
            $trip->event($info, 'observed', $n);
            return $res;
        } catch (\Throwable $e) {
            $this->guard->onError($e);
            return $res;
        }
    }

    /** a tripwire hit in block mode: one blocked event and a fresh 403 (none of the app's headers) */
    private function refuse(Tripwire $trip, array $info, int $n): ResponseInterface
    {
        $trip->event($info, 'blocked', $n);
        $out = $this->responses->createResponse(Tripwire::refusalStatus())->withHeader('Content-Type', Tripwire::contentType());
        $out->getBody()->write(Tripwire::refusalText());
        return $out;
    }

    /** what the app wrote, from its first byte: the head the guard read (in php://temp) joined to the unread rest */
    private static function joined(string $head, StreamInterface $rest): JoinedStream
    {
        $tmp = fopen('php://temp', 'w+b');
        fwrite($tmp, $head);
        rewind($tmp);
        return new JoinedStream($tmp, $rest);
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
        $headers = Globals::dropAliasLength(Globals::nodeHeaders($request->getHeaders()), $server);
        $raw = [];
        foreach ($request->getHeaders() as $n => $vals) {
            $raw[Js::lower((string) $n)] = array_map(static fn ($v) => Js::latin1((string) $v), $vals);
        }
        [$ip, $ipSource] = Globals::ipAndSource($g, $request, $server['REMOTE_ADDR'] ?? null, $headers['x-forwarded-for'] ?? null);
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
        // row 78: a trustworthy "no body" signal for a request with no length headers: SERVER_PROTOCOL HTTP/1.x from the
        // server params (never getProtocolVersion(), which PSR-7 factories default to '1.1'), or a seekable body, which
        // the guard read from offset 0 (whatever an earlier reader took, it saw every byte). getSize() === 0 alone is no
        // signal: a non-seekable pipe-backed stream reports 0 with bytes in it, and after it was drained
        $info = Globals::build($g, $request->getMethod(), Js::latin1($uri), $headers, $ip, $request->getParsedBody(), $files, $open, $raw,
            Globals::h1($server['SERVER_PROTOCOL'] ?? null) || ($open !== null && $body->isSeekable()));
        $info['ipSource'] = $ipSource;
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
