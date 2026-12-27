<?php

declare(strict_types=1);

namespace XDefend\Console;

use XDefend\SharedState;

/**
 * The reporters' shared state: the core's shared store (APCu or a folder, the same one the guard uses) under PHP-FPM /
 * mod_php / CGI, where each request builds a fresh reporter, so that the pull gate, the answer watermarks, the
 * coalescing windows, the retry queue and the decoy caps hold across requests and workers (read-modify-write of one
 * record under its exclusive lock; never any network call inside the lock). Without a store (CLI, long-running servers)
 * the same records live in this object. A store that fails turns into the in-memory records (told once).
 */
final class Store
{
    public const BUDGET_NS = SharedState::DECOY_LOCK_BUDGET_NS;
    private ?SharedState $shared;
    private \Closure $tell;
    private array $mem = [];
    private bool $degraded = false;
    private ?SharedState $orig;
    private float $retryAt = 0.0;
    /** seconds a failed shared store is left alone before this (long-lived) process tries it again */
    public const RETRY_S = 30.0;

    public function __construct(?SharedState $shared, \Closure $tell)
    {
        $this->shared = $shared;
        $this->orig = $shared;
        $this->tell = $tell;
    }

    public function shared(): bool
    {
        return $this->shared !== null;
    }

    /** a shared store was configured and failed in this process: the records it holds are not readable here */
    public function degraded(): bool
    {
        $this->revive();
        return $this->degraded;
    }

    /** a failed store is tried again after RETRY_S (a long-lived worker backs off, it never stops for good) */
    private function revive(): void
    {
        if ($this->degraded && $this->orig !== null && microtime(true) >= $this->retryAt) {
            $this->shared = $this->orig;
            $this->degraded = false;
        }
    }

    public function read(string $rid): ?array
    {
        $this->revive();
        if ($this->shared === null) {
            return $this->mem[$rid] ?? null;
        }
        try {
            return $this->shared->read($rid);
        } catch (\Throwable $e) {
            $this->failed($e);
            return $this->mem[$rid] ?? null;
        }
    }

    /**
     * $fn(?array $record, bool $unusable): ?array under the record's lock (null = unchanged; $unusable: the stored
     * record could not be read and reads as empty). False when the lock was busy past the budget (nothing ran: the
     * caller keeps its work for a later request), and when the store failed AFTER $fn ran (XD039C M4: a closure is
     * never run twice, so a side effect inside it never happens again on empty memory).
     */
    public function update(string $rid, callable $fn): bool
    {
        $this->revive();
        if ($this->shared !== null) {
            $ran = false;
            $st = $this->shared;
            try {
                $st->clearUnusable();
                $st->update($rid, static function (?array $c) use ($fn, $st, &$ran): ?array {
                    $ran = true;
                    return $fn($c, $st->unusableSeen());
                }, self::BUDGET_NS);
                return true;
            } catch (\Throwable $e) {
                if ($e->getMessage() === SharedState::BUSY && !$ran) {
                    return false;
                }
                $this->failed($e);
                if ($ran) {
                    return false;
                }
            }
        }
        $out = $fn($this->mem[$rid] ?? null, false);
        if ($out !== null) {
            $this->mem[$rid] = $out;
        }
        return true;
    }

    private function failed(\Throwable $e): void
    {
        $this->shared = null;
        $this->degraded = true;
        $this->retryAt = microtime(true) + self::RETRY_S;
        ($this->tell)(new \RuntimeException('xdefend console: shared store not usable (' . $e->getMessage() . '); state kept in this process only'));
    }
}
