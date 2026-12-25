<?php

declare(strict_types=1);

namespace XDefend\Symfony;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\FinishRequestEvent;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use XDefend\Rules;
use XDefend\Tripwire;
use XDefend\XDefend;

/**
 * Symfony: a kernel.request subscriber at priority 256 (before the router at 32 and the firewall at 8), so a blocked
 * request never reaches routing, security or a controller. Register it as a service tagged kernel.event_subscriber
 * (autoconfigure does it) with an XDefend service as its argument. The decision is kept in the request attribute
 * `xdefend`.
 */
final class RequestSubscriber implements EventSubscriberInterface
{
    private XDefend $guard;

    public function __construct(XDefend $guard)
    {
        $this->guard = $guard;
    }

    public static function getSubscribedEvents(): array
    {
        return [
            KernelEvents::REQUEST => [['onKernelRequestStart', PHP_INT_MAX], ['onKernelRequest', 256]],
            KernelEvents::RESPONSE => ['onKernelResponse', -1024],
            KernelEvents::FINISH_REQUEST => ['onKernelFinishRequest', -1024],
            KernelEvents::TERMINATE => ['onKernelTerminate', -1024],
        ];
    }

    /**
     * first listener of the main request: notes the trusted-proxy list before any app listener runs, so a list set per
     * request by a listener before XDefend is told apart from one the previous request left (REVIEW-AUTO-XD024 4)
     */
    public function onKernelRequestStart(RequestEvent $event): void
    {
        if (method_exists($event, 'isMainRequest') ? !$event->isMainRequest() : !$event->isMasterRequest()) {
            return;
        }
        TrustScope::mark();
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (method_exists($event, 'isMainRequest') ? !$event->isMainRequest() : !$event->isMasterRequest()) {
            return;
        }
        // long-lived workers: a trusted-proxy list set during the previous request after this subscriber ran is not used
        // to judge this one (0.1.8 item 4); the app's list is put back once judged
        $restore = TrustScope::enter();
        $r = $event->getRequest();
        try {
            $info = RequestInfo::build($this->guard, $r);
        } catch (\Throwable $e) {
            // reading the request threw: uninspectable (403 in block mode), never a pass
            $this->guard->onError($e);
            $info = RequestInfo::failInfo($r);
        }
        $info['request'] = $r; // CONTAIN: what trap.identify gets
        try {
            $d = $this->guard->decide($info);
        } finally {
            unset($info['request']);
            TrustScope::restore($restore);
        }
        $r->attributes->set('xdefend', $d);
        if ($d['respond']) {
            if (!empty($d['tarpit'])) {
                $this->guard->tarpit(); // CONTAIN tarpit: one bounded wait before this answer
            }
            $headers = ['Content-Type' => Rules::$SPEC['guard']['responses']['contentType']] + ($d['respond']['headers'] ?? []);
            $event->setResponse(new Response($d['respond']['text'], (int) $d['respond']['status'], $headers));
        } elseif ($this->guard->tripwire() !== null) {
            $r->attributes->set('_xdefend_trip', $info); // for onKernelResponse (never in a response)
            if ($this->guard->mode() === 'block') {
                Tripwire::stripHttpFoundation($r);
            }
        }
    }

    /** CONTAIN: the queued hooks run after the response is sent (kernel.terminate) */
    public function onKernelTerminate($event): void
    {
        $this->guard->runContain(); // CONTAIN: after the response is sent (kernel.terminate)
    }

    /**
     * the main request is done, with or without a response (the kernel dispatches it before rethrowing an exception that
     * no kernel.exception listener answered): the trusted-proxy scope closes here too (REVIEW-AUTO-XD024 2)
     */
    public function onKernelFinishRequest(FinishRequestEvent $event): void
    {
        if (method_exists($event, 'isMainRequest') ? !$event->isMainRequest() : !$event->isMasterRequest()) {
            return;
        }
        TrustScope::leave();
    }

    /**
     * RESPONSE TRIPWIRE (opt-in): the main response is checked last (priority -1024, after other listeners changed it,
     * error pages from kernel.exception included) before it is sent (Tripwire::refuseHttpFoundation). A StreamedResponse
     * is not_scannable (its body is produced while sending: a residual).
     */
    public function onKernelResponse(ResponseEvent $event): void
    {
        if (method_exists($event, 'isMainRequest') ? !$event->isMainRequest() : !$event->isMasterRequest()) {
            return;
        }
        TrustScope::leave();
        $trip = $this->guard->tripwire();
        $info = $event->getRequest()->attributes->get('_xdefend_trip');
        if ($trip === null || !is_array($info)) {
            return;
        }
        $event->getRequest()->attributes->remove('_xdefend_trip');
        if ($trip->refuseHttpFoundation($info, $event->getResponse(), $this->guard->mode() === 'block')) {
            $event->setResponse(new Response(Tripwire::refusalText(), Tripwire::refusalStatus(), ['Content-Type' => Tripwire::contentType()]));
        }
    }
}
