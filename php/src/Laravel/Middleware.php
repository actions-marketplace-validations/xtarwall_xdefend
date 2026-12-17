<?php

declare(strict_types=1);

namespace XDefend\Laravel;

use Symfony\Component\HttpFoundation\Response;
use XDefend\Rules;
use XDefend\Symfony\RequestInfo;
use XDefend\XDefend;

/**
 * Laravel middleware: register it globally (Laravel 11+: bootstrap/app.php ->withMiddleware(fn ($m) =>
 * $m->prepend(\XDefend\Laravel\Middleware::class)); Laravel 10: app/Http/Kernel.php $middleware) and bind the guard in a
 * service provider: $this->app->singleton(\XDefend\XDefend::class, fn () => \XDefend\XDefend::create(['mode' => 'block'])).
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
        try {
            $info = RequestInfo::build($this->guard, $request);
        } catch (\Throwable $e) {
            // reading the request threw: uninspectable (403 in block mode), never a pass
            $this->guard->onError($e);
            $info = RequestInfo::failInfo($request);
        }
        $d = $this->guard->decide($info);
        $request->attributes->set('xdefend', $d);
        if (!$d['respond']) {
            return $next($request);
        }
        $headers = ['Content-Type' => Rules::$SPEC['guard']['responses']['contentType']] + ($d['respond']['headers'] ?? []);
        return new Response($d['respond']['text'], (int) $d['respond']['status'], $headers);
    }
}
