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
 * left behind, and that request changed it after XDefend saw it, the list is put back to what XDefend saw then (the
 * boot list, as a fresh FPM request has) before this request is judged. A list the app sets at boot (Symfony's
 * framework.trusted_proxies) or that TrustProxies sets BEFORE XDefend on every request is never touched.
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

    /** call first thing for each request: undoes a list the previous request set after XDefend saw it */
    public static function enter(): void
    {
        $now = self::now();
        if (self::$before !== null && self::$after !== null && self::$after !== self::$before && $now === self::$after) {
            Request::setTrustedProxies(self::$before[0], self::$before[1]);
            $now = self::$before;
        }
        self::$before = $now;
        self::$after = null;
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
