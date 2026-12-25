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
 */
final class TrustScope
{
    /** @var array{0:array,1:int}|null the list when XDefend saw the previous request */
    private static ?array $before = null;
    /** @var array{0:array,1:int}|null the list when that request left XDefend */
    private static ?array $after = null;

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
        if (self::$before !== null && self::$after !== null && self::$after !== self::$before && $now === self::$after) {
            Request::setTrustedProxies(self::$before[0], self::$before[1]);
            $restore = $now;
            $now = self::$before;
        }
        self::$before = $now;
        self::$after = null;
        return $restore;
    }

    /** after XDefend judged the request: the app's own list back (what enter() returned) */
    public static function restore(?array $list): void
    {
        if ($list !== null) {
            Request::setTrustedProxies($list[0], $list[1]);
        }
    }

    /** call when the request leaves the adapter (after the app ran) */
    public static function leave(): void
    {
        if (self::$before !== null) {
            self::$after = self::now();
        }
    }

    /** tests only */
    public static function resetForTests(): void
    {
        self::$before = null;
        self::$after = null;
    }
}
