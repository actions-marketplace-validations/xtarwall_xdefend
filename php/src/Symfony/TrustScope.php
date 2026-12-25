<?php

declare(strict_types=1);

namespace XDefend\Symfony;

use Symfony\Component\HttpFoundation\Request;

/**
 * Long-lived workers (Laravel Octane, Swoole, RoadRunner, FrankenPHP worker mode; XDefend 0.1.8 item 4): Symfony keeps
 * the trusted-proxy list in a process static (Request::setTrustedProxies), so a list set DURING one request (Laravel's
 * TrustProxies running after the XDefend middleware; with '*' it is that caller's own address) is still there when the
 * next request reaches XDefend. Under PHP-FPM every request starts with the list the app set at boot.
 *
 * enter() / leave() bracket the adapter's own request: when the list at enter() is exactly the one the previous request
 * left behind, and that request changed it after XDefend saw it, XDefend judges this request with the list it saw then
 * (the boot list, as a fresh FPM request has), and restore() puts the app's list back before the app runs, so the app
 * never sees a list XDefend chose. A list the app sets at boot (Symfony's framework.trusted_proxies) or that
 * TrustProxies sets BEFORE XDefend on every request is never touched.
 *
 * A request that never reached leave() (REVIEW-AUTO-XD024 2: an error that skipped the adapter's exit, e.g. a TypeError
 * from a controller, which Symfony's kernel rethrows without kernel.response or kernel.finish_request) leaves its scope
 * OPEN: the list it left behind is unknown, so the next enter() judges with the list XDefend saw when that request
 * entered (restore() puts the app's list back as usual). The Symfony subscriber calls leave() on kernel.response and
 * kernel.finish_request (main request; finish_request also fires when the kernel rethrows an exception); the Laravel
 * middleware calls it in a finally.
 *
 * A list that a listener BEFORE XDefend sets per request (it differs per caller, e.g. the proxy's own address) is the
 * app's list for that request, never a leftover (REVIEW-AUTO-XD024 4): the Symfony subscriber marks the list at the very
 * start of kernel.request (mark(), priority PHP_INT_MAX) and, when it changed before XDefend's own listener ran, enter()
 * takes it as this request's baseline and resets nothing, so an open-scope recovery never substitutes an earlier
 * caller's list, not for this request and not as the baseline of the next ones. A value cannot show WHO set it: a
 * listener that sets the same list again as the one left behind looks unchanged, and the open-scope recovery then
 * applies (judged with the list XDefend saw when the failed request entered). Limit: a list changed AFTER leave()
 * (kernel.terminate, a response listener below -1024, Laravel's terminate()) is not seen and still carries over.
 */
final class TrustScope
{
    /** @var array{0:array,1:int}|null the list when XDefend saw the previous request */
    private static ?array $before = null;
    /** @var array{0:array,1:int}|null the list when that request left XDefend */
    private static ?array $after = null;
    /** enter() ran and leave() has not since (the previous request may have left any list behind) */
    private static bool $open = false;
    /** @var array{0:array,1:int}|null the list at the very start of this request (mark()); null = not marked (Laravel) */
    private static ?array $marked = null;

    private static function now(): array
    {
        return [Request::getTrustedProxies(), Request::getTrustedHeaderSet()];
    }

    /**
     * call first thing for each request: when the previous request set the list after XDefend saw it, XDefend's own
     * reading of this request uses the list it saw then (the boot list); returns the list to put back with restore()
     * once the request is judged (null = nothing changed), so the app itself keeps whatever list it has
     */
    public static function enter(): ?array
    {
        $now = self::now();
        $restore = null;
        $prev = self::$before;
        // a listener before XDefend set this request's list (it changed since mark()): the app's own, never a leftover
        $setBefore = self::$marked !== null && $now !== self::$marked;
        self::$marked = null;
        $reset = !$setBefore && $prev !== null && $now !== $prev && (
            self::$open // the previous request never left: whatever it set is unknown, so not trusted
            || (self::$after !== null && self::$after !== $prev && $now === self::$after)
        );
        if ($reset) {
            Request::setTrustedProxies($prev[0], $prev[1]);
            $restore = $now;
            $now = $prev;
        }
        self::$before = $now;
        self::$after = null;
        self::$open = true;
        return $restore;
    }

    /**
     * call at the very start of each main request, before any listener of the app (the Symfony subscriber does, at
     * kernel.request priority PHP_INT_MAX): what enter() compares with to see a list set before XDefend in this request
     */
    public static function mark(): void
    {
        self::$marked = self::now();
    }

    /** after XDefend judged the request: the app's own list back (what enter() returned) */
    public static function restore(?array $list): void
    {
        if ($list !== null) {
            Request::setTrustedProxies($list[0], $list[1]);
        }
    }

    /** call when the request leaves the adapter (after the app ran); may run more than once (the latest list wins) */
    public static function leave(): void
    {
        if (self::$before !== null) {
            self::$after = self::now();
        }
        self::$open = false;
    }

    /** tests only */
    public static function resetForTests(): void
    {
        self::$before = null;
        self::$after = null;
        self::$open = false;
        self::$marked = null;
    }
}
