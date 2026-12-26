<?php

declare(strict_types=1);

namespace XDefend;

/**
 * What a guard hands its reporter, once: apply() is the ONLY way a console answer reaches the guard, and only after the
 * reporter verified it (signature, time window, org); the guard bounds every field again. onError() is the guard's
 * onError. Neither throws.
 */
final class Sink
{
    /** @var \Closure(mixed): void */
    private \Closure $apply;
    /** @var \Closure(\Throwable): void */
    private \Closure $onError;

    public function __construct(\Closure $apply, \Closure $onError)
    {
        $this->apply = $apply;
        $this->onError = $onError;
    }

    /** a verified answer (a decoded JSON object: an array or \stdClass) */
    public function apply($answer): void
    {
        ($this->apply)($answer);
    }

    public function onError(\Throwable $e): void
    {
        ($this->onError)($e);
    }

    public function __debugInfo(): array
    {
        return [];
    }
}
