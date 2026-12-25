<?php

declare(strict_types=1);

// XD022: the response tripwire's remaining PHP paths. Plain PHP: what an app writes through php://output, and through
// its own ob_start callback nested inside the guard's buffer, is held and scanned (hit, clean twin, over-budget). PSR-15:
// a non-seekable body is scanned with no StreamFactory; a non-seekable text/event-stream goes live and is counted as the
// emitter reads it; a stream that pauses before maxScan has the rest of its window counted; a non-readable body or one
// whose read throws is not_scannable "stream" (never silent).
require_once __DIR__ . '/Server.php';

use XDefend\XDefend;

T::test('tripwire XD022: php://output is held and scanned in plain PHP (hit, observe, clean twin, over-budget)', static function (): void {
    $mark = 'CANARY_7f3a9b2c4d';
    [$s, , $b, $e] = trip_get('x-phpout');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-phpout-observe');
    T::eq([200, "rows secret $mark end", ['observed']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-phpout-clean');
    T::eq([200, 'rows nothing here', []], [$s, $b, array_column($e, 'action')]);
    // past maxScan (256): only the window is scanned, as documented; the body is delivered whole
    [$s, , $b, $e] = trip_get('x-phpout-over');
    T::eq([200, str_repeat('x', 300) . " $mark", []], [$s, $b, array_column($e, 'action')]);
});

T::test('tripwire XD022: an app\'s own ob_start callback inside the guard: the guard scans what it hands on', static function (): void {
    $mark = 'CANARY_7f3a9b2c4d';
    [$s, , $b, $e] = trip_get('x-obcb');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-obcb-observe');
    T::eq([200, "value: $mark", ['observed']], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-obcb-clean');
    T::eq([200, 'value: none', []], [$s, $b, array_column($e, 'action')]);
    [$s, , $b, $e] = trip_get('x-obcb-over');
    T::eq([200, str_repeat('x', 300) . "value: $mark", []], [$s, $b, array_column($e, 'action')]);
    // the app ends its own buffer (ob_end_flush on ITS level): not a removal of the guard's, still refused
    [$s, , $b, $e] = trip_get('x-obcb-flush');
    T::eq([403, 'Forbidden', ['blocked']], [$s, $b, array_column($e, 'action')]);
    Server::stopAll();
    @unlink(trip_events_file());
});

if (class_exists(\Nyholm\Psr7\Factory\Psr17Factory::class) && interface_exists(\Psr\Http\Server\MiddlewareInterface::class)) {
    /** a non-seekable body: chunks in order; null = one read() that returns '' before eof (a pause); 'THROW' = read() throws */
    final class Xd022Stream implements \Psr\Http\Message\StreamInterface
    {
        public int $reads = 0;

        public function __construct(private array $chunks, private bool $readable = true)
        {
        }

        public function __toString(): string
        {
            return $this->getContents();
        }

        public function close(): void
        {
            $this->chunks = [];
        }

        public function detach()
        {
            $this->chunks = [];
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
            return $this->chunks === [];
        }

        public function isSeekable(): bool
        {
            return false;
        }

        public function seek($offset, $whence = SEEK_SET): void
        {
            throw new \RuntimeException('not seekable');
        }

        public function rewind(): void
        {
            throw new \RuntimeException('not seekable');
        }

        public function isWritable(): bool
        {
            return false;
        }

        public function write($string): int
        {
            throw new \RuntimeException('not writable');
        }

        public function isReadable(): bool
        {
            return $this->readable;
        }

        public function read($length): string
        {
            $this->reads++;
            if ($this->chunks === []) {
                return '';
            }
            $c = array_shift($this->chunks);
            if ($c === 'THROW') {
                throw new \RuntimeException('socket reset');
            }
            if ($c === null) {
                return '';
            }
            if (strlen($c) > $length) {
                array_unshift($this->chunks, substr($c, $length));
                $c = substr($c, 0, $length);
            }
            return $c;
        }

        public function getContents(): string
        {
            $o = '';
            while (!$this->eof()) {
                $o .= $this->read(8192);
            }
            return $o;
        }

        public function getMetadata($key = null)
        {
            return $key === null ? [] : null;
        }
    }

    /**
     * one response through the PSR-15 middleware built WITHOUT a StreamFactory: [status, body as an emitter reads it,
     * events before the emitter read, events after]
     */
    function xd022_psr(string $mode, array $headers, \Psr\Http\Message\StreamInterface $body, int $maxScan = 65536): array
    {
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $events = [];
        $g = XDefend::create(['mode' => $mode, 'hints' => false, 'responseTripwire' => ['markers' => ['CANARY_7f3a9b2c4d'], 'maxScan' => $maxScan],
            'onEvent' => static function (array $e) use (&$events): void {
                $events[] = $e;
            }, 'onError' => static function (): void {
            }]);
        $handler = new class ($f, $headers, $body) implements \Psr\Http\Server\RequestHandlerInterface {
            public function __construct(private $f, private array $h, private $b)
            {
            }

            public function handle(\Psr\Http\Message\ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
            {
                $r = $this->f->createResponse(200);
                foreach ($this->h as $k => $v) {
                    $r = $r->withHeader($k, $v);
                }
                return $r->withBody($this->b);
            }
        };
        $req = $f->createServerRequest('GET', 'http://127.0.0.1/export', ['REMOTE_ADDR' => '127.0.0.1']);
        $res = (new \XDefend\Psr15\Middleware($g, $f))->process($req, $handler);
        $before = array_map(static fn ($e) => $e['action'] . (isset($e['reason']) ? ':' . $e['reason'] : ''), $events);
        // an emitter (Slim / Laminas): read until eof, a '' read just loops
        $out = '';
        $s = $res->getBody();
        if ($s->isSeekable()) {
            $s->rewind();
        }
        for ($i = 0; $i < 10000 && !$s->eof(); $i++) {
            $out .= $s->read(4096);
        }
        $after = array_map(static fn ($e) => $e['action'] . (isset($e['reason']) ? ':' . $e['reason'] : ''), $events);
        return [$res->getStatusCode(), $out, $before, $after];
    }

    T::test('tripwire XD022: PSR-15 non-seekable body, no StreamFactory: scanned (hit, observe, clean twin, over-budget)', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/plain'];
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd022Stream(['a ', "b $m", ' c'])));
        T::eq([200, "a b $m c", ['observed'], ['observed']], xd022_psr('observe', $t, new Xd022Stream(['a ', "b $m", ' c'])));
        T::eq([200, 'a b c', [], []], xd022_psr('block', $t, new Xd022Stream(['a ', 'b', ' c'])));
        // past maxScan (256): not seen, delivered whole (the scan is bounded, as documented)
        $big = str_repeat('x', 300);
        T::eq([200, "$big $m", [], []], xd022_psr('block', $t, new Xd022Stream([$big, " $m"]), 256));
    });

    T::test('tripwire XD022: PSR-15 non-seekable event stream goes live and is counted as the emitter reads (block and observe)', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/event-stream'];
        foreach (['block', 'observe'] as $mode) {
            // nothing is recorded before the emitter reads; a delivered marker is "observed" (never not_scannable now)
            T::eq([200, "data: 1\n\ndata: $m\n\n", [], ['observed']], xd022_psr($mode, $t, new Xd022Stream(["data: 1\n\n", "data: $m\n\n"])), $mode);
            T::eq([200, "data: 1\n\n", [], []], xd022_psr($mode, $t, new Xd022Stream(["data: 1\n\n"])), "$mode clean");
            $big = str_repeat('x', 300);
            T::eq([200, "$big data: $m", [], []], xd022_psr($mode, $t, new Xd022Stream([$big, " data: $m"]), 256), "$mode over");
        }
        // a client that stops reading: the window is recorded when the stream is destroyed
        $f = new \Nyholm\Psr7\Factory\Psr17Factory();
        $events = [];
        $g = XDefend::create(['mode' => 'block', 'hints' => false, 'responseTripwire' => ['markers' => [$m]],
            'onEvent' => static function (array $e) use (&$events): void {
                $events[] = $e['action'];
            }]);
        $res = (new \XDefend\Psr15\Middleware($g, $f))->process($f->createServerRequest('GET', 'http://127.0.0.1/s', ['REMOTE_ADDR' => '127.0.0.1']),
            new class ($f, $m) implements \Psr\Http\Server\RequestHandlerInterface {
                public function __construct(private $f, private string $m)
                {
                }

                public function handle(\Psr\Http\Message\ServerRequestInterface $request): \Psr\Http\Message\ResponseInterface
                {
                    return $this->f->createResponse(200)->withHeader('Content-Type', 'text/event-stream')
                        ->withBody(new Xd022Stream(["data: {$this->m}\n\n", "data: more\n\n"]));
                }
            });
        $res->getBody()->read(64);
        T::eq([], $events, 'the window is not full and not at eof yet');
        unset($res);
        T::eq(['observed'], $events, 'recorded when the stream is destroyed');
    });

    T::test('tripwire XD022: PSR-15 stream that pauses before maxScan: head decided, the rest of the window counted', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/plain'];
        // marker before the pause: refused in block mode
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd022Stream(["a $m", null, ' b'])));
        // SUPERSEDED (PR #79 review item 4): these two block-mode lines asserted that a marker after a pause is delivered
        // and only "observed", and that a clean paused body has no event at all (block mode silently live, unheld):
        //   T::eq([200, "a  b $m", [], ['observed']], xd022_psr('block', $t, new Xd022Stream(['a ', null, " b $m"])));
        //   T::eq([200, 'a  b', [], []], xd022_psr('block', $t, new Xd022Stream(['a ', null, ' b'])));
        // Block mode now waits briefly (bounded) on a pause, so a short pause is held and decided whole:
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd022Stream(['a ', null, " b $m"])));
        T::eq([200, 'a  b', [], []], xd022_psr('block', $t, new Xd022Stream(['a ', null, ' b'])));
        // ...and a stream still paused after the wait says so: not_scannable "stream" at decision time, the rest of the
        // window counted (a later marker = "observed")
        $stuck = static fn (string $tail): Xd022Stream => new Xd022Stream(array_merge(['a '], array_fill(0, 40, null), [$tail]));
        T::eq([200, "a  b $m", ['not_scannable:stream'], ['not_scannable:stream', 'observed']], xd022_psr('block', $t, $stuck(" b $m")));
        T::eq([200, 'a  b', ['not_scannable:stream'], ['not_scannable:stream']], xd022_psr('block', $t, $stuck(' b')));
        $t0 = microtime(true);
        xd022_psr('block', $t, $stuck(' b'));
        T::ok(microtime(true) - $t0 < 1.0, 'the wait is bounded');
        // observe mode never holds: no wait, counted as before
        T::eq([200, "a $m b", ['observed'], ['observed']], xd022_psr('observe', $t, new Xd022Stream(["a $m", null, ' b'])));
        T::eq([200, "a  b $m", [], ['observed']], xd022_psr('observe', $t, new Xd022Stream(['a ', null, " b $m"])));
    });

    /** a seekable in-memory body whose read() throws $fails times once $after bytes were read (a transient error) */
    final class Xd079SeekStream implements \Psr\Http\Message\StreamInterface
    {
        private int $pos = 0;

        /** $againAt0: after the first failure every later failure comes at once, from offset 0 (the retry reads nothing) */
        public function __construct(private string $data, private int $after, private int $fails, private bool $againAt0 = false)
        {
        }

        public function __toString(): string
        {
            $this->rewind();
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
            return strlen($this->data);
        }

        public function tell(): int
        {
            return $this->pos;
        }

        public function eof(): bool
        {
            return $this->pos >= strlen($this->data);
        }

        public function isSeekable(): bool
        {
            return true;
        }

        public function seek($offset, $whence = SEEK_SET): void
        {
            $this->pos = (int) $offset;
        }

        public function rewind(): void
        {
            $this->pos = 0;
        }

        public function isWritable(): bool
        {
            return false;
        }

        public function write($string): int
        {
            throw new \RuntimeException('not writable');
        }

        public function isReadable(): bool
        {
            return true;
        }

        public function read($length): string
        {
            if ($this->fails > 0 && $this->pos >= $this->after) {
                $this->fails--;
                if ($this->againAt0) {
                    $this->after = 0;
                }
                throw new \RuntimeException('transient read error');
            }
            $c = substr($this->data, $this->pos, min((int) $length, max(1, $this->after)));
            $this->pos += strlen($c);
            return $c;
        }

        public function getContents(): string
        {
            $o = '';
            while (!$this->eof()) {
                $o .= $this->read(8192);
            }
            return $o;
        }

        public function getMetadata($key = null)
        {
            return $key === null ? [] : null;
        }
    }

    T::test('tripwire XD022C: PSR-15 seekable body whose read throws once: rewound and read again (PR #79 review item 5)', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/plain'];
        // a transient error: the retry reads the whole window, so a marker after the failed point is refused in block mode
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd079SeekStream("a $m b", 2, 1)));
        T::eq([200, 'a clean b', [], []], xd022_psr('block', $t, new Xd079SeekStream('a clean b', 2, 1)));
        T::eq([200, "a $m b", ['observed'], ['observed']], xd022_psr('observe', $t, new Xd079SeekStream("a $m b", 2, 1)));
        // a second failure keeps the existing behaviour: not_scannable "stream", delivered (rewound)
        T::eq([200, "a $m b", ['not_scannable:stream'], ['not_scannable:stream']], xd022_psr('block', $t, new Xd079SeekStream("a $m b", 2, 2)));
    });

    T::test('tripwire XD022D: PSR-15 retry: a marker the first attempt read is never discarded (automatic review on XD022C, item 1)', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/plain'];
        $first = strlen("a $m"); // the first read yields the marker, the next read throws, the retry throws at offset 0
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd079SeekStream("a $m b", $first, 2, true)));
        // observe mode: delivered whole (rewound), the unread rest not_scannable and the marker seen recorded as observed
        T::eq([200, "a $m b", ['not_scannable:stream', 'observed'], ['not_scannable:stream', 'observed']],
            xd022_psr('observe', $t, new Xd079SeekStream("a $m b", $first, 2, true)));
        // the clean twin keeps the existing behaviour: not_scannable "stream", delivered
        T::eq([200, 'a clean b', ['not_scannable:stream'], ['not_scannable:stream']],
            xd022_psr('block', $t, new Xd079SeekStream('a clean b', strlen('a clean'), 2, true)));
    });

    T::test('tripwire XD022: PSR-15 non-readable body or a read that throws: not_scannable "stream", delivered', static function (): void {
        $t = ['Content-Type' => 'text/plain'];
        [$s, , $before] = xd022_psr('block', $t, new Xd022Stream([], false));
        T::eq([200, ['not_scannable:stream']], [$s, $before]);
        [$s, $b, $before] = xd022_psr('block', $t, new Xd022Stream(['head ', 'THROW', 'tail']));
        T::eq([200, 'head tail', ['not_scannable:stream']], [$s, $b, $before]);
    });

    T::test('tripwire XD022B: PSR-15 a read that throws after a marker chunk: the partial head is scanned first', static function (): void {
        $m = 'CANARY_7f3a9b2c4d';
        $t = ['Content-Type' => 'text/plain'];
        // block mode: the marker already read is refused with the same 403 as the normal path (never delivered unscanned)
        T::eq([403, 'Forbidden', ['blocked'], ['blocked']], xd022_psr('block', $t, new Xd022Stream(["a $m", 'THROW', ' b'])));
        // observe mode: delivered, not_scannable for the unread rest and the marker seen recorded as observed
        T::eq([200, "a $m b", ['not_scannable:stream', 'observed'], ['not_scannable:stream', 'observed']],
            xd022_psr('observe', $t, new Xd022Stream(["a $m", 'THROW', ' b'])));
        // a clean partial head: not_scannable only, delivered whole (the existing twin)
        T::eq([200, 'a b', ['not_scannable:stream'], ['not_scannable:stream']], xd022_psr('block', $t, new Xd022Stream(['a ', 'THROW', 'b'])));
    });
}
