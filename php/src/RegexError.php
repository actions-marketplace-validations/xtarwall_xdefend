<?php

declare(strict_types=1);

namespace XDefend;

/**
 * A PCRE engine error (backtrack or JIT stack limit, bad UTF-8) on request input. Never a silent "no match": the guard
 * answers it as the rule body.uninspectable (403 in block mode, reported in observe mode).
 */
final class RegexError extends \RuntimeException
{
}
