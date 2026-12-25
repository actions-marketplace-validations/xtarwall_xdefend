<?php

declare(strict_types=1);

namespace XDefend\Laravel;

use Symfony\Component\HttpFoundation\Response;
use XDefend\Rules;
use XDefend\Symfony\RequestInfo;
use XDefend\Symfony\TrustScope;
use XDefend\Tripwire;
use XDefend\XDefend;

/**
 * Laravel middleware: register it globally AFTER TrustProxies (Laravel 11+: bootstrap/app.php ->withMiddleware(fn ($m) =>
 * $m->append(\XDefend\Laravel\Middleware::class)); Laravel 10: app/Http/Kernel.php $middleware, listed after
 * \App\Http\Middleware\TrustProxies::class) and bind the guard in a service provider:
 * $this->app->singleton(\XDefend\XDefend::class, fn () => \XDefend\XDefend::create(['mode' => 'block'])).
 * Before TrustProxies (prepend) nothing is trusted yet under FPM, so a request through a private or CDN edge proxy is
 * judged on the proxy's address: that is reported once (XDefend::MSG_AFTER_TRUST_PROXIES).
 * Without a binding the container builds an observe-mode guard. The decision is kept in the request attribute `xdefend`.
 */
final class Middleware
{
    private XDefend $guard;

    public function __construct(XDefend $guard)
    {
        $this->guard = $guard;
    }

    /** @param \Illuminate\Http\Request $request */
    public function handle($request, \Closure $next)
    {
        // a long-lived worker (Octane, Swoole, RoadRunner): a trusted-proxy list set during the previous request (by
        // TrustProxies running after this middleware) is put back to the boot list first (XDefend 0.1.8 item 4)
        $restore = TrustScope::enter();
        try {
            return $this->guarded($request, $next, $restore);
        } finally {
            TrustScope::restore($restore); // no-op when guarded() already did it
            TrustScope::leave();
        }
    }

    /** @param \Illuminate\Http\Request $request */
    private function guarded($request, \Closure $next, ?array &$restore)
    {
        try {
            $info = RequestInfo::build($this->guard, $request);
        } catch (\Throwable $e) {
            // reading the request threw: uninspectable (403 in block mode), never a pass
            $this->guard->onError($e);
            $info = RequestInfo::failInfo($request);
        }
        try {
            $this->checkOrder($info); // a report only: never changes the answer
        } catch (\Throwable $e) {
            // the decision below still stands
        }
        $info['request'] = $request; // CONTAIN: what trap.identify gets
        $d = $this->guard->decide($info);
        unset($info['request']);
        TrustScope::restore($restore); // judged: the app's own trusted-proxy list back before the app runs
        $restore = null;
        $request->attributes->set('xdefend', $d);
        if (!$d['respond']) {
            $trip = $this->guard->tripwire();
            if ($trip === null) {
                return $next($request);
            }
            // RESPONSE TRIPWIRE (opt-in): the response is checked before it is sent (Tripwire::refuseHttpFoundation);
            // a StreamedResponse is not_scannable (its body is produced while sending: a residual).
            $block = $this->guard->mode() === 'block';
            if ($block) {
                Tripwire::stripHttpFoundation($request);
            }
            $response = $next($request);
            if ($trip->refuseHttpFoundation($info, $response, $block)) {
                return new Response(Tripwire::refusalText(), Tripwire::refusalStatus(), ['Content-Type' => Tripwire::contentType()]);
            }
            return $response;
        }
        if (!empty($d['tarpit'])) {
            $this->guard->tarpit(); // CONTAIN tarpit: one bounded wait before this answer
        }
        $headers = ['Content-Type' => Rules::$SPEC['guard']['responses']['contentType']] + ($d['respond']['headers'] ?? []);
        return new Response($d['respond']['text'], (int) $d['respond']['status'], $headers);
    }

    /** CONTAIN: Laravel calls this after the response is sent (terminable middleware): the queued hooks run here */
    public function terminate($request, $response): void
    {
        $this->guard->runContain();
    }

    /**
     * proxyHops 0 and no ipOf: forwarding headers from a private / CGNAT / CDN edge peer while no proxy is trusted yet
     * means this middleware runs before TrustProxies (or no proxy is configured): reported once
     */
    private function checkOrder(array $info): void
    {
        if ($this->guard->ipOf !== null || $this->guard->proxyHops > 0 || !array_key_exists('peer', $info)) {
            return;
        }
        if (\Symfony\Component\HttpFoundation\Request::getTrustedProxies() === [] && XDefend::proxied($info)
            && XDefend::sharedAddress($info['peer'])) {
            $this->guard->reportOnce(XDefend::MSG_AFTER_TRUST_PROXIES);
        }
    }
}
