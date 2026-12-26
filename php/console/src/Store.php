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

    public function __construct(?SharedState $shared, \Closure $tell)
    {
        $this->shared = $shared;
        $this->tell = $tell;
    }

    public function shared(): bool
    {
        return $this->shared !== null;
    }

    public function read(string $rid): ?array
    {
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
     * $fn(?array): ?array under the record's lock (null = unchanged). False when the lock was busy past the budget
     * (nothing ran: the caller keeps its work for a later request).
     */
    public function update(string $rid, callable $fn): bool
    {
        if ($this->shared !== null) {
            try {
                $this->shared->update($rid, $fn, self::BUDGET_NS);
                return true;
            } catch (\Throwable $e) {
                if ($e->getMessage() === SharedState::BUSY) {
                    return false;
                }
                $this->failed($e);
            }
        }
        $out = $fn($this->mem[$rid] ?? null);
        if ($out !== null) {
            $this->mem[$rid] = $out;
        }
        return true;
    }

    private function failed(\Throwable $e): void
    {
        $this->shared = null;
        ($this->tell)(new \RuntimeException('xdefend console: shared store not usable (' . $e->getMessage() . '); state kept in this process only'));
    }
}
