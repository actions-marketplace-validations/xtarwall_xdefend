<?php

declare(strict_types=1);

namespace XDefend\Psr15;

use Psr\Http\Message\StreamInterface;

/**
 * What the app reads when the guard copied only the first bytes of a non-seekable body (observe mode, a body past the
 * read cap): the copied prefix, then the rest of the original stream, unread by the guard. Read-only, not seekable.
 * Parameters are untyped and return types declared, so it implements psr/http-message 1.x and 2.x alike.
 */
final class JoinedStream implements StreamInterface
{
    /** @var resource|null */
    private $head;
    private ?StreamInterface $rest;
    private bool $headDone = false;
    private int $pos = 0;

    /** @param resource $head the copied prefix (read from where it stands) */
    public function __construct($head, StreamInterface $rest)
    {
        $this->head = $head;
        $this->rest = $rest;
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
        if (is_resource($this->head)) {
            fclose($this->head);
        }
        $this->head = null;
        if ($this->rest) {
            $this->rest->close();
        }
        $this->rest = null;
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
        return $this->headDone && (!$this->rest || $this->rest->eof());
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
        $length = (int) $length;
        if ($length < 1) {
            return '';
        }
        if (!$this->headDone) {
            $c = is_resource($this->head) ? fread($this->head, $length) : false;
            if (is_string($c) && $c !== '') {
                $this->pos += strlen($c);
                return $c;
            }
            $this->headDone = true;
        }
        if (!$this->rest) {
            return '';
        }
        $c = $this->rest->read($length);
        $this->pos += strlen($c);
        return $c;
    }

    public function getContents(): string
    {
        $out = '';
        while (!$this->eof()) {
            $c = $this->read(65536);
            if ($c === '') {
                if ($this->headDone) {
                    break;
                }
                continue;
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
