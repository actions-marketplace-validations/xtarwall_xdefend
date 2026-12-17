"""Django middleware: add "xdefend.django.XDefendMiddleware" near the top of MIDDLEWARE, and set the guard's options
in settings.XDEFEND (a dict, e.g. {"mode": "block"}). Django is imported only when the middleware is created."""

from .adapters import info_from_environ, spool_stream
from .guard import create_guard
from .rules import SPEC


class XDefendMiddleware(object):
    sync_capable = True
    async_capable = False

    def __init__(self, get_response):
        from django.conf import settings  # lazy: the package never needs Django to import
        self.get_response = get_response
        self.guard = create_guard(**dict(getattr(settings, "XDEFEND", None) or {}))

    def __call__(self, request):
        try:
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
            d = self.guard.decide(info_from_environ(self.guard, request.META, read_body, read_all))
        except Exception as e:  # fail open
            self.guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            return self.get_response(request)
        from django.http import HttpResponse
        r = d["respond"]
        resp = HttpResponse(r["text"], status=r["status"], content_type=SPEC["guard"]["responses"]["contentType"])
        for k, v in (r.get("headers") or {}).items():
            resp[k] = str(v)
        return resp
