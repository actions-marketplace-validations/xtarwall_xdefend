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
 * Collector down: a failed flush marks that destination down for every worker (APCu when it is enabled, else a 0600
 * file in the temp dir named by a hash of kind + host:port), so the next requests drop their events at once instead of
 * each holding its worker for timeoutMs (an outage, or a collector an attacker can blackhole, would otherwise cap the
 * app). backoffMs (default 30000, 0 = off) doubles per failure up to 5 minutes; when it ends one worker claims the retry
 * and the others keep skipping; a send that works clears it. Unreadable, foreign or far-future state means "send".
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
    private $nowFn;
    private int $backoffMs;
    private string $stateKey;
    private bool $wasDown = false;

    /** 5 minutes: the longest backoff, and any stored "down until" later than this from now is ignored */
    public const BACKOFF_MAX_MS = 300000;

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
        private string $where = '',
    ) {
        $this->pidFn = isset($o['getPid']) && is_callable($o['getPid']) ? $o['getPid'] : static fn (): int => (int) getmypid();
        $this->pid = (int) ($this->pidFn)();
        // @internal tests: nowMs (fn (): int|float, wall-clock ms; wall clock because the state outlives a reboot)
        $this->nowFn = isset($o['nowMs']) && is_callable($o['nowMs']) ? $o['nowMs'] : static fn (): float => microtime(true) * 1000;
        $b = $o['backoffMs'] ?? 30000;
        $this->backoffMs = is_int($b) || (is_float($b) && is_finite($b)) ? (int) max(0, min(self::BACKOFF_MAX_MS, $b)) : 30000;
        $this->stateKey = substr(hash('sha256', $kind . '|' . $where), 0, 32);
    }

    /** queue one guard event; false = dropped (queue full, closed, not an array, or a formatter threw). Never throws. */
    public function push($ev): bool
    {
        try {
            if ($this->closed) {
                // after close or the shutdown flush (a 'response' event from PHP's final output flush on SAPIs other than
                // FPM lands here): counted as dropped and told, never lost silently
                $this->stats['dropped']++;
                $t = microtime(true);
                if ($t - $this->dropTold >= 1.0) {
                    $this->dropTold = $t;
                    $this->tell($this->name . ': event arrived after close (or the shutdown flush); dropped (' . $this->stats['dropped'] . ' so far)');
                }
                return false;
            }
            if (!is_array($ev)) {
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
        $wait = $this->gate();
        if ($wait > 0) {
            $n = count($this->q);
            $this->q = [];
            $this->stats['failed'] += $n;
            $this->stats['queued'] = 0;
            $this->tell($this->name . ': ' . $this->where . ' is marked down after a failed send; ' . $n . ' event(s) dropped without connecting (next try in about ' . (int) ceil($wait / 1000) . ' s)');
            return;
        }
        $this->flushing = true;
        $stop = hrtime(true) + $this->timeoutMs * 1000000;
        $conn = null;
        $failed = false;
        $sent = false;
        try {
            while ($this->q && hrtime(true) < $stop) {
                $batch = array_splice($this->q, 0, $this->batchSize);
                try {
                    ($this->send)($batch, $stop, $conn);
                    $this->stats['sent'] += count($batch);
                    $sent = true;
                } catch (\Throwable $e) {
                    $failed = true;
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
            try {
                if ($failed) {
                    $this->markDown();
                } elseif ($sent && $this->wasDown) {
                    $this->state(null);
                }
            } catch (\Throwable $e) {
                // the backoff is best effort: it never breaks the caller
            }
            $this->wasDown = false;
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
            $this->closed = true; // a later push (PHP's final output flush) is counted as dropped
            return;
        }
        if (($this->o['finishRequest'] ?? true) !== false) {
            // other SAPIs (mod_php, the CLI server) hold the response until this flush ends: up to timeoutMs
            if (PHP_SAPI === 'fpm-fcgi' && function_exists('fastcgi_finish_request')) {
                @fastcgi_finish_request();
            } elseif (PHP_SAPI === 'litespeed' && function_exists('litespeed_finish_request')) {
                @litespeed_finish_request();
            }
        }
        $this->close();
    }

    /**
     * PHP runs destructors after the shutdown functions and BEFORE its final output flush: from here on a push (a
     * 'response' event raised by that flush, even with no earlier push to register the shutdown flush) is counted as
     * dropped and told. Anything still queued here is counted as failed (quietly: the shutdown flush already told).
     */
    public function __destruct()
    {
        try {
            $this->owner();
            $this->closed = true;
            if ($this->q) {
                $this->stats['failed'] += count($this->q);
                $this->q = [];
                $this->stats['queued'] = 0;
            }
        } catch (\Throwable $e) {
            // never break the request's shutdown
        }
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

    /** 0 = send now (nothing stored, expired and this worker claimed the retry, or off); else ms left in the backoff */
    private function gate(): int
    {
        try {
            if ($this->backoffMs === 0) {
                return 0;
            }
            $now = (float) ($this->nowFn)();
            $st = $this->state();
            if ($st === null || $st[0] > $now + self::BACKOFF_MAX_MS + 1000) {
                return 0; // nothing stored, or a far-future value (tampered or a clock jump): send
            }
            if ($now < $st[0]) {
                return (int) max(1, $st[0] - $now);
            }
            // the backoff ended: claim the retry so the other workers keep skipping while this one tries
            $claim = (int) ($now + $this->timeoutMs + 1000);
            if (!$this->claim($st[0], $claim, $st[1])) {
                return (int) max(1, $claim - $now);
            }
            $this->wasDown = true;
            return 0;
        } catch (\Throwable $e) {
            return 0;
        }
    }

    private function markDown(): void
    {
        if ($this->backoffMs === 0) {
            return;
        }
        $st = $this->state();
        $fails = min(20, ($st[1] ?? 0) + 1);
        $wait = min(self::BACKOFF_MAX_MS, $this->backoffMs * (2 ** min(10, $fails - 1)));
        $this->state([(int) (($this->nowFn)() + $wait), $fails]);
    }

    private static function apcu(): bool
    {
        return Exporters::$stateDir === null && function_exists('apcu_enabled') && apcu_enabled();
    }

    private function path(): string
    {
        return rtrim(Exporters::$stateDir ?? sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'xdefend-exporter-' . $this->stateKey . '.state';
    }

    /** read (no argument): [untilMs, failures] or null; write [untilMs, failures]; clear: state(null) */
    private function state(?array $set = []): ?array
    {
        $apcu = self::apcu();
        if ($set === null) {
            $apcu ? apcu_delete('xdefend.exporter.' . $this->stateKey) : @unlink($this->path());
            return null;
        }
        if ($set !== []) {
            $v = $set[0] . ' ' . $set[1];
            if ($apcu) {
                apcu_store('xdefend.exporter.' . $this->stateKey, $v, 600);
                return null;
            }
            // a fresh 0600 file (O_EXCL, random name) renamed over the old one: never follows a planted link
            $p = $this->path();
            $tmp = $p . '.' . bin2hex(random_bytes(6));
            $old = umask(0077);
            try {
                $h = @fopen($tmp, 'x');
            } finally {
                umask($old);
            }
            if ($h === false) {
                return null;
            }
            fwrite($h, $v);
            fclose($h);
            if (!@rename($tmp, $p)) {
                @unlink($tmp);
            }
            return null;
        }
        if ($apcu) {
            $v = apcu_fetch('xdefend.exporter.' . $this->stateKey);
        } else {
            $p = $this->path();
            clearstatcache(true, $p);
            if (!is_file($p) || is_link($p)) {
                return null;
            }
            $s = @stat($p);
            // only a file this process user wrote, readable by nobody else: anyone else could silence the exporter
            if ($s === false || ($s['mode'] & 0077) !== 0 || (function_exists('posix_geteuid') && $s['uid'] !== posix_geteuid())) {
                return null;
            }
            $v = @file_get_contents($p, false, null, 0, 64);
        }
        if (!is_string($v) || preg_match('/^(\d{1,16}) (\d{1,2})$/D', $v, $m) !== 1) {
            return null;
        }
        return [(float) $m[1], (int) $m[2]];
    }

    /** take the retry after a backoff ended; false when another worker took it first */
    private function claim(float $was, int $until, int $fails): bool
    {
        if (self::apcu()) {
            if (!apcu_add('xdefend.exporter.' . $this->stateKey . '.retry.' . (int) $was, 1, (int) ceil($this->timeoutMs / 1000) + 2)) {
                return false;
            }
        }
        // files: best effort (two workers reading in the same instant may both retry once)
        $this->state([$until, $fails]);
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
