<?php

declare(strict_types=1);

namespace XDefend\Console;

/**
 * One exporter built by Exporters::otlp() or Exporters::syslog(): the bounded queue and the flush, shared by both kinds.
 * PHP has no background thread, so push() ONLY queues (never a network call, never blocks, never throws). Sending
 * happens in flush(), close(), or at shutdown (registered on the first push; after the response where
 * fastcgi_finish_request exists, unless finishRequest is false). One flush runs under ONE total deadline (timeoutMs)
 * over every connect, TLS handshake, write and close in it; a failed batch is dropped (counted, never retried) and ends
 * that flush, so a dead collector costs one deadline, not one per batch. close() and the shutdown flush drop whatever the
 * deadline left (counted as failed).
 *
 * Fork safety: the queue belongs to the process that filled it. After a fork the child drops the inherited queue the
 * first time it touches the exporter (the parent sends those events) and the inherited shutdown flush sends only what the
 * child queued itself. No socket outlives a flush, so a child never inherits one (closing an inherited TLS stream would
 * write close_notify onto the parent's connection).
 */
final class Exporter
{
    /** @internal marks an error message written by the exporters (host only, never a header, token or event) */
    public const OWN = 0x5d1f;

    private array $q = [];
    private array $stats = ['queued' => 0, 'sent' => 0, 'dropped' => 0, 'failed' => 0];
    private bool $closed = false;
    private bool $flushing = false;
    private bool $hooked = false;
    private float $dropTold = -INF;
    private int $pid;
    private $pidFn;

    /**
     * @param \Closure $send (array $batch, int $stopNs, &$conn): void, throws on failure; $conn lives for one flush
     * @param \Closure $done (&$conn): void, releases what $send opened (bounded, never blocks)
     */
    public function __construct(
        public readonly string $kind,
        private string $name,
        private array $o,
        private \Closure $send,
        private \Closure $done,
        private int $maxQueue,
        private int $batchSize,
        private int $timeoutMs,
    ) {
        $this->pidFn = isset($o['getPid']) && is_callable($o['getPid']) ? $o['getPid'] : static fn (): int => (int) getmypid();
        $this->pid = (int) ($this->pidFn)();
    }

    /** queue one guard event; false = dropped (queue full, closed, not an array, or a formatter threw). Never throws. */
    public function push($ev): bool
    {
        try {
            if ($this->closed || !is_array($ev)) {
                return false;
            }
            $this->owner();
            if (count($this->q) >= $this->maxQueue) {
                $this->stats['dropped']++;
                $t = microtime(true);
                if ($t - $this->dropTold >= 1.0) {
                    $this->dropTold = $t;
                    $this->tell($this->name . ': queue full (' . $this->maxQueue . '); events dropped (' . $this->stats['dropped'] . ' so far)');
                }
                return false;
            }
            // formatters (default and yours) see the path cut from the RAW target (reportPath), never the raw path
            $safe = isset($ev['reportPath']) && is_string($ev['reportPath']) ? ['path' => $ev['reportPath']] + $ev : $ev;
            try {
                $sev = strtolower(Exporters::str(isset($this->o['severity']) && is_callable($this->o['severity']) ? ($this->o['severity'])($safe) : Exporters::defaultSeverity($safe)));
                $f = isset($this->o['fields']) && is_callable($this->o['fields']) ? ($this->o['fields'])($safe) : Exporters::defaultFields($safe);
                $msg = Exporters::str(isset($this->o['describe']) && is_callable($this->o['describe']) ? ($this->o['describe'])($safe) : Exporters::defaultDescribe($safe));
            } catch (\Throwable $e) {
                $this->stats['dropped']++;
                $this->tell($this->name . ': formatter threw; event dropped');
                return false;
            }
            $ts = $ev['timestamp'] ?? null;
            if (!(is_int($ts) || (is_float($ts) && is_finite($ts))) || abs((float) $ts) > 8.64e15) {
                $ts = (int) floor(microtime(true) * 1000);
            }
            $this->q[] = ['ts' => $ts, 'sev' => isset(Exporters::SEV[$sev]) ? $sev : 'low', 'fields' => is_array($f) ? $f : [], 'msg' => Exporters::inert($msg, 2048)];
            $this->stats['queued'] = count($this->q);
            if (!$this->hooked) {
                $this->hooked = true;
                register_shutdown_function([$this, 'shutdown']);
            }
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /** send what is queued, batch by batch, under ONE deadline (timeoutMs). Never throws. */
    public function flush(): void
    {
        if ($this->flushing || !$this->owner() || !$this->q) {
            return;
        }
        $this->flushing = true;
        $stop = hrtime(true) + $this->timeoutMs * 1000000;
        $conn = null;
        try {
            while ($this->q && hrtime(true) < $stop) {
                $batch = array_splice($this->q, 0, $this->batchSize);
                try {
                    ($this->send)($batch, $stop, $conn);
                    $this->stats['sent'] += count($batch);
                } catch (\Throwable $e) {
                    $this->stats['failed'] += count($batch);
                    $why = $e->getCode() === self::OWN ? Exporters::inert($e->getMessage(), 200) : 'error';
                    $this->tell($this->name . ': send failed, ' . count($batch) . ' event(s) dropped (' . $why . ')');
                    break;
                }
            }
        } finally {
            try {
                ($this->done)($conn);
            } catch (\Throwable $e) {
                // releasing a connection never breaks the caller
            }
            $this->flushing = false;
            $this->stats['queued'] = count($this->q);
        }
    }

    /** stop taking events, send what is queued within one deadline, drop (count) the rest */
    public function close(): void
    {
        $this->closed = true;
        $this->flush();
        if ($this->q && $this->owner()) {
            $n = count($this->q);
            $this->q = [];
            $this->stats['failed'] += $n;
            $this->stats['queued'] = 0;
            $this->tell($this->name . ': ' . $n . ' event(s) not sent before the deadline; dropped');
        }
    }

    /** @internal the shutdown flush (registered on the first push) */
    public function shutdown(): void
    {
        if (!$this->owner() || !$this->q) {
            return;
        }
        if (($this->o['finishRequest'] ?? true) !== false && PHP_SAPI === 'fpm-fcgi' && function_exists('fastcgi_finish_request')) {
            @fastcgi_finish_request();
        }
        $this->close();
    }

    /** ['queued', 'sent', 'dropped', 'failed'] */
    public function stats(): array
    {
        return $this->stats;
    }

    /** true when this process filled the queue; after a fork the child drops the parent's queue and takes it over empty */
    private function owner(): bool
    {
        $pid = (int) ($this->pidFn)();
        if ($pid !== $this->pid) {
            $this->pid = $pid;
            $this->q = [];
            $this->stats = ['queued' => 0, 'sent' => 0, 'dropped' => 0, 'failed' => 0];
            $this->flushing = false;
        }
        return true;
    }

    private function tell(string $msg): void
    {
        $cb = $this->o['onError'] ?? null;
        if (is_callable($cb)) {
            try {
                $cb(new \RuntimeException($msg));
            } catch (\Throwable $e) {
                // never break the caller
            }
        }
    }
}
