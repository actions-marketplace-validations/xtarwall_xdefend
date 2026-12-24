"""Django middleware: add "xdefend.django.XDefendMiddleware" near the top of MIDDLEWARE, and set the guard's options
in settings.XDEFEND (a dict, e.g. {"mode": "block"}). Django is imported only when the middleware is created.

With the response tripwire on, any compression middleware (django.middleware.gzip.GZipMiddleware) must be listed
ABOVE (before) XDefendMiddleware in MIDDLEWARE: Django runs the response through MIDDLEWARE bottom-up, so GZip then
compresses AFTER the tripwire scanned the plaintext body. Listed below it, every response would reach the tripwire
already compressed and pass unscanned, so the middleware refuses to start (ImproperlyConfigured)."""

import re

from .adapters import fallback_info, info_from_environ, spool_stream
from .guard import create_guard
from .rules import SPEC


def _forbidden():
    from django.http import HttpResponse
    R = SPEC["guard"]["responses"]
    return HttpResponse(R["blocked"]["text"], status=R["blocked"]["status"], content_type=R["contentType"])


_COMPRESSION = re.compile(r"(GZip|Brotli|Zstd|Compression)Middleware$", re.I)


def _check_order(middleware):
    """the response tripwire needs every compression middleware ABOVE XDefendMiddleware (see the module docstring)."""
    names = [m if isinstance(m, str) else getattr(m, "__name__", "") for m in (middleware or ())]
    mine = [i for i, m in enumerate(names) if m.rsplit(".", 1)[-1] == "XDefendMiddleware"]
    if not mine:
        return
    late = [m for m in names[mine[0] + 1:] if _COMPRESSION.search(m)]
    if late:
        from django.core.exceptions import ImproperlyConfigured
        raise ImproperlyConfigured(
            "XDefend response tripwire: %s is listed BELOW xdefend.django.XDefendMiddleware in MIDDLEWARE, so every "
            "response would reach the tripwire compressed and pass unscanned. List it ABOVE (before) "
            "XDefendMiddleware: it then compresses after the scan." % late[0])


class XDefendMiddleware(object):
    _refusal = staticmethod(_forbidden)

    sync_capable = True
    async_capable = False

    def __init__(self, get_response):
        from django.conf import settings  # lazy: the package never needs Django to import
        self.get_response = get_response
        self.guard = create_guard(**dict(getattr(settings, "XDEFEND", None) or {}))
        if self.guard._trip is not None:
            _check_order(getattr(settings, "MIDDLEWARE", None))

    def __call__(self, request):
        info = None   # bound before decide(): a decide() that raises still gets the response tripwire (fail open on
        try:          # the guard, never on the tripwire), as the ASGI / WSGI adapters do
            def read_body(cap):
                # request.body: Django reads (and keeps) the whole body, chunked under ASGI too, so the app still gets
                # it. A body declared past cap is never pulled into memory here (a multipart upload streams to the
                # app): it is reported "too-large" unread (block mode skips the read and answers 413 before this).
                # Over DATA_UPLOAD_MAX_MEMORY_SIZE Django refuses request.body: too-large as well. POST already read
                # by an earlier middleware (RawPostDataException): reported to on_error and not inspected.
                try:
                    cl = int(request.META.get("CONTENT_LENGTH") or "")
                except ValueError:
                    cl = None
                if cl is not None and cl > cap:
                    return b"", False
                try:
                    b = request.body
                except Exception as e:
                    self.guard._on_error(e)
                    return None if type(e).__name__ == "RawPostDataException" else (b"", False)
                return b[:cap + 1], len(b) <= cap
            def read_all(scan):
                # multipart: every byte goes through the strict parser and is spooled; Django then parses the spooled
                # copy (request._stream, the stream request.read() and its multipart parser read; under ASGI Django
                # has already spooled the body itself)
                try:
                    cl = int(request.META.get("CONTENT_LENGTH") or "")
                except ValueError:
                    cl = None
                request._stream = spool_stream(request._stream, cl, scan)
                return True
            info = info_from_environ(self.guard, request.META, read_body, read_all)
            d = self.guard.decide(info)
        except Exception as e:  # fail open
            self.guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            trip = self.guard._trip is not None   # gated only on the tripwire: a failed info gets the minimal one
            if trip and info is None:
                m = getattr(request, "META", None) or {}
                info = fallback_info(m.get("REQUEST_METHOD"), m.get("PATH_INFO"), m.get("REMOTE_ADDR"))
            token = None
            if trip and self.guard.mode() == "block":
                # block mode: the view sees no Range / If-Range / Accept-Charset and Accept-Encoding identity, so the
                # body it returns is whole and scannable; request.META is shared, so it is restored after the view
                # (an outer GZipMiddleware still reads the client's own Accept-Encoding)
                try:
                    from .tripwire import django_block_request
                    token = django_block_request(request)
                except Exception as e:  # fail open: the view gets the request unchanged
                    self.guard._on_error(e)
            try:
                response = self.get_response(request)
            finally:
                if token is not None:
                    try:
                        from .tripwire import django_restore_request
                        django_restore_request(request, token)
                    except Exception as e:
                        self.guard._on_error(e)
            if trip:
                # RESPONSE TRIPWIRE (opt-in): scan the view's response; GZipMiddleware sits ABOVE this middleware in
                # MIDDLEWARE (checked at start-up), so it compresses after the scan
                from .tripwire import django_response
                return django_response(self.guard, info, response, self._refusal)
            return response
        from django.http import HttpResponse
        r = d["respond"]
        resp = HttpResponse(r["text"], status=r["status"], content_type=SPEC["guard"]["responses"]["contentType"])
        for k, v in (r.get("headers") or {}).items():
            resp[k] = str(v)
        return resp
