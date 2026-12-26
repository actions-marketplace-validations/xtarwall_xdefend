<?php

declare(strict_types=1);

namespace XDefend;

/**
 * What the guard hands rule matches to, ported from guard.js / the Go Reporter interface. The core package has NO
 * network code: the one implementation that talks to the network is XDefend\Console\Reporter in the separate Composer
 * package xtarwall/xdefend-console. Every method must return at once (they run on the request path and may only queue
 * work; the console package sends at shutdown, after the response).
 *
 * $info (event / trap) = ['ip', 'asn', 'country', 'userAgent' (<= 512), 'method', 'path' (raw target, ;params cut)]:
 * never a body, a query string, a cookie, a session or any other header. A trap's info also has 'ref' (slam id or null)
 * and 'count'.
 */
interface Reporter
{
    /** called once by the guard's constructor; throw to refuse a second guard */
    public function attach(Sink $sink): void;

    /** one rule match; $action "observed" / "blocked" */
    public function event(string $ruleId, string $action, array $info): void;

    /** "rule_slammed" / "slam_blocked" (coalesced by the guard: one per kind, source and slam a minute, with a count) */
    public function trap(string $kind, array $info): void;

    /** called on every request: note that a pull is due (never send it here) */
    public function tick(): void;

    /** ask the console for its answer (queued; sent off the request path) */
    public function pull(): void;

    /** send everything queued now, at most $seconds; true when nothing is left */
    public function drain(float $seconds): bool;
}
