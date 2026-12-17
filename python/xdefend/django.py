"""Django middleware: add "xdefend.django.XDefendMiddleware" near the top of MIDDLEWARE, and set the guard's options
in settings.XDEFEND (a dict, e.g. {"mode": "block"}). Django is imported only when the middleware is created."""

from .adapters import info_from_environ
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
                # it. Over DATA_UPLOAD_MAX_MEMORY_SIZE Django refuses it (RequestDataTooBig), for the app as well: the
                # body is then not inspected. Only JSON and urlencoded bodies get here, never multipart uploads.
                try:
                    b = request.body
                except Exception as e:
                    self.guard._on_error(e)
                    return None
                return b[:cap + 1], len(b) <= cap
            d = self.guard.decide(info_from_environ(self.guard, request.META, read_body))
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
