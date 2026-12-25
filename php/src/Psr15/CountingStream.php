<?php

declare(strict_types=1);

namespace XDefend\Psr15;

use Psr\Http\Message\StreamInterface;

/**
 * The response tripwire's view of a PSR-15 body it cannot hold: a non-seekable text/event-stream (it may never end), or
 * the rest of a body whose stream returned nothing before eof while the guard read its head. Every byte the emitter
 * reads passes through unchanged; the first maxScan bytes (counting the head the guard already read) are kept, and
 * $done is called with them exactly once: when the window is full, at eof, on close / detach, or when the stream is
 * destroyed (a client that stops reading cannot skip the event). Read-only, not seekable. Parameters are untyped and
 * return types declared, so it implements psr/http-message 1.x and 2.x alike.
 */
final class CountingStream implements StreamInterface
{
    private ?StreamInterface $inner;
    private string $window;
    private int $max;
    /** @var (\Closure(string): void)|null */
    private ?\Closure $done;
    private int $pos = 0;

    /** @param \Closure(string): void $done */
    public function __construct(StreamInterface $inner, string $head, int $max, \Closure $done)
    {
        $this->inner = $inner;
        $this->window = strlen($head) > $max ? substr($head, 0, $max) : $head;
        $this->max = $max;
        $this->done = $done;
    }

    public function __destruct()
    {
        $this->settle();
    }

    /** calls $done once with the window */
    private function settle(): void
    {
        $d = $this->done;
        if ($d === null) {
            return;
        }
        $this->done = null;
        $d($this->window);
    }

    public function __toString(): string
    {
        try {
            return $this->getContents();
        } catch (\Throwable $e) {
            return '';
        }
    }

    public function close(): void
    {
        if ($this->inner) {
            $this->inner->close();
        }
        $this->inner = null;
        $this->settle();
    }

    public function detach()
    {
        $this->close();
        return null;
    }

    public function getSize(): ?int
    {
        return null;
    }

    public function tell(): int
    {
        return $this->pos;
    }

    public function eof(): bool
    {
        $e = !$this->inner || $this->inner->eof();
        if ($e) {
            $this->settle();
        }
        return $e;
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
        return true;
    }

    public function read($length): string
    {
        if (!$this->inner) {
            return '';
        }
        $c = $this->inner->read($length);
        $this->pos += strlen($c);
        $room = $this->max - strlen($this->window);
        if ($room > 0 && $c !== '') {
            $this->window .= strlen($c) > $room ? substr($c, 0, $room) : $c;
        }
        if (strlen($this->window) >= $this->max || $this->inner->eof()) {
            $this->settle();
        }
        return $c;
    }

    public function getContents(): string
    {
        $out = '';
        while (!$this->eof()) {
            $c = $this->read(65536);
            if ($c === '') {
                break;
            }
            $out .= $c;
        }
        return $out;
    }

    public function getMetadata($key = null)
    {
        return $key === null ? [] : null;
    }
}
