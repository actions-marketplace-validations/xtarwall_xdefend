<?php

declare(strict_types=1);

namespace XDefend\Symfony;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use XDefend\Rules;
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
        return [KernelEvents::REQUEST => ['onKernelRequest', 256]];
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (method_exists($event, 'isMainRequest') ? !$event->isMainRequest() : !$event->isMasterRequest()) {
            return;
        }
        $r = $event->getRequest();
        try {
            $info = RequestInfo::build($this->guard, $r);
        } catch (\Throwable $e) {
            // reading the request threw: uninspectable (403 in block mode), never a pass
            $this->guard->onError($e);
            $info = RequestInfo::failInfo($r);
        }
        $d = $this->guard->decide($info);
        $r->attributes->set('xdefend', $d);
        if ($d['respond']) {
            $headers = ['Content-Type' => Rules::$SPEC['guard']['responses']['contentType']] + ($d['respond']['headers'] ?? []);
            $event->setResponse(new Response($d['respond']['text'], (int) $d['respond']['status'], $headers));
        }
    }
}
