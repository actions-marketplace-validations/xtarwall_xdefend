<?php

declare(strict_types=1);

namespace XDefend\Console;

/**
 * How the reporters POST. send() runs a set of calls and returns one result per call, same keys:
 * [status (0 = unreachable / timed out / cut by the budget, -1 = never started), headers (lower-case names), body (string
 * for a 200 within 1 MB, else null), optionally seconds from the start until it ended]. A call is ['url', 'headers' => [name => value], 'body' => bytes, 'reserved' => bool].
 * Reserved calls (the pull) start at once, outside the $slots shared by the other calls (FIFO): a stalled event POST never
 * delays them. Each call has ONE deadline of $timeoutS over the whole exchange; nothing runs past $budgetS in all.
 */
interface Transport
{
    /** @param array<int,array{url:string,headers:array<string,string>,body:string,reserved?:bool}> $calls */
    public function send(array $calls, float $timeoutS, int $slots, float $budgetS): array;
}
