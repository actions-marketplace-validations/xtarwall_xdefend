"""Django middleware: add "xdefend.django.XDefendMiddleware" near the top of MIDDLEWARE, and set the guard's options
in settings.XDEFEND (a dict, e.g. {"mode": "block"}). Django is imported only when the middleware is created.

With the response tripwire on, any compression middleware (django.middleware.gzip.GZipMiddleware) must be listed
ABOVE (before) XDefendMiddleware in MIDDLEWARE: Django runs the response through MIDDLEWARE bottom-up, so GZip then
compresses AFTER the tripwire scanned the plaintext body. Listed below it, every response would reach the tripwire
already compressed and pass unscanned, so the middleware refuses to start (ImproperlyConfigured).

The middleware is sync and async capable: under ASGI it runs async, so the response tripwire also holds an async
StreamingHttpResponse in block mode (up to max_scan bytes) and counts it in observe mode. Under WSGI (or a sync chain)
an async streaming response in block mode cannot be held: it is delivered with a not_scannable event (reason async)."""

import re
import sys

from .adapters import fallback_info_environ, info_from_environ, spool_stream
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


def _loaded(name, attr):
    """an attribute of a module that is already loaded (Django imports asgiref and inspect itself); this package
    imports neither (no-network import allowlist)."""
    m = sys.modules.get(name)
    return getattr(m, attr, None) if m is not None else None


def _is_async(fn):
    """Django's own test (asgiref.sync.iscoroutinefunction) when loaded, else an async def or a marked callable."""
    test = _loaded("asgiref.sync", "iscoroutinefunction") or _loaded("inspect", "iscoroutinefunction")
    if test is not None:
        try:
            return bool(test(fn))
        except Exception:
            pass
    code = getattr(fn, "__code__", None)
    return bool(code is not None and code.co_flags & 0x80)   # CO_COROUTINE


def _mark_async(obj):
    """mark the middleware instance as a coroutine function, as Django's own async-capable middleware does."""
    for mod in ("asgiref.sync", "inspect"):   # inspect.markcoroutinefunction: Python 3.12+
        mark = _loaded(mod, "markcoroutinefunction")
        if mark is not None:
            try:
                mark(obj)
                return
            except Exception:
                pass


def _sync_runner():
    """asgiref's sync_to_async(fn, thread_sensitive=True) (Django's own way to run sync code from async), or a plain
    awaitable call when asgiref is not loaded (never the case under Django's ASGI handler)."""
    s2a = _loaded("asgiref.sync", "sync_to_async")
    if s2a is not None:
        return lambda fn: s2a(fn, thread_sensitive=True)

    def run(fn):
        async def call(*a, **k):
            return fn(*a, **k)
        return call
    return run


class XDefendMiddleware(object):
    _refusal = staticmethod(_forbidden)

    sync_capable = True
    async_capable = True

    def __init__(self, get_response):
        from django.conf import settings  # lazy: the package never needs Django to import
        self.get_response = get_response
        self._async = _is_async(get_response)
        if self._async:
            _mark_async(self)
        self.guard = create_guard(**dict(getattr(settings, "XDEFEND", None) or {}))
        if self.guard._trip is not None:
            _check_order(getattr(settings, "MIDDLEWARE", None))

    def _before(self, request):
        """the request half: (None, (info, trip, token)) to call the view, or (the guard's answer, None)."""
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
                if hasattr(request, "_body"):
                    # an earlier middleware read request.body: Django kept every byte and reset the stream to them,
                    # so those bytes are scanned (and the view's own parse reads the same copy)
                    import io
                    request._stream = spool_stream(io.BytesIO(request._body), len(request._body), scan)
                    return True
                if getattr(request, "_read_started", False) or hasattr(request, "_post") or hasattr(request, "_files"):
                    # an earlier middleware read request.POST / FILES (or the raw stream): the view gets that cached
                    # parse and the stream is spent, so the body was never scanned (unscanned under a slammed body rule)
                    return False
                request._stream = spool_stream(request._stream, cl, scan)
                return True
            info = info_from_environ(self.guard, request.META, read_body, read_all)
            info["request"] = request  # handed only to a contain trap's identify()
            d = self.guard.decide(info)
        except Exception as e:  # fail open
            self.guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            trip = self.guard._trip is not None   # gated only on the tripwire: a failed info gets the minimal one
            if trip and info is None:
                info = fallback_info_environ(getattr(request, "META", None) or {})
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
            return None, (info, trip, token)
        return self._answer(d, info), None

    def _restore(self, request, token):
        if token is not None:
            try:
                from .tripwire import django_restore_request
                django_restore_request(request, token)
            except Exception as e:
                self.guard._on_error(e)

    def __call__(self, request):
        if self._async:
            return self._acall(request)
        answer, go = self._before(request)
        if go is None:
            tp = getattr(answer, "_xdefend_tarpit", None)
            if tp:
                # TARPIT (contain on): one bounded wait before the 404 / 403; it holds a worker, so none on a
                # single-threaded server, one per source, and 1 at once unless max_concurrent is set
                self.guard.tarpit(None, tp[0], tp[1])
            return answer
        info, trip, token = go
        try:
            response = self.get_response(request)
        finally:
            self._restore(request, token)
        if trip:
            # RESPONSE TRIPWIRE (opt-in): scan the view's response; GZipMiddleware sits ABOVE this middleware in
            # MIDDLEWARE (checked at start-up), so it compresses after the scan
            from .tripwire import django_response
            return django_response(self.guard, info, response, self._refusal)
        return response

    async def _acall(self, request):
        # the sync work (decide(), a sync identity_of, holding a sync StreamingHttpResponse whose generator may run
        # ORM queries) runs where Django ran this middleware before it was async capable: in sync_to_async's thread,
        # never on the event loop. Only the hold of an async stream runs on the loop.
        run_sync = _sync_runner()
        answer, go = await run_sync(self._before)(request)
        if go is None:
            tp = getattr(answer, "_xdefend_tarpit", None)
            if tp:
                await self.guard.tarpit_async(None, tp[0])  # TARPIT: asyncio.sleep on the loop, one per source
            return answer
        info, trip, token = go
        try:
            response = await self.get_response(request)
        finally:
            self._restore(request, token)
        if trip:
            from .tripwire import django_response_async
            return await django_response_async(self.guard, info, response, self._refusal, run_sync)
        return response

    def _answer(self, d, info=None):
        from django.http import HttpResponse
        r = d["respond"]
        resp = HttpResponse(r["text"], status=r["status"], content_type=SPEC["guard"]["responses"]["contentType"])
        for k, v in (r.get("headers") or {}).items():
            resp[k] = str(v)
        if d.get("tarpit"):
            # (source, multithread) for the sync wait; wsgi.multithread absent or False = no sync wait (PEP 3333 sets it)
            info = info if isinstance(info, dict) else {}
            meta = getattr(info.get("request"), "META", None) or {}
            resp._xdefend_tarpit = (info.get("ip"), bool(meta.get("wsgi.multithread")))
        return resp
