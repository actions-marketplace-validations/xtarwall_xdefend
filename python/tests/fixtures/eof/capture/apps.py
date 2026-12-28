"""capture apps: dump what a real server hands a WSGI / ASGI app (environ / scope + the body messages) to OUT dir."""
import json
import os
import time

OUT = os.environ["CAP_OUT"]
KEEP = ("REQUEST_METHOD", "PATH_INFO", "SCRIPT_NAME", "QUERY_STRING", "SERVER_PROTOCOL", "CONTENT_TYPE", "CONTENT_LENGTH",
        "wsgi.input_terminated", "wsgi.multithread", "wsgi.url_scheme", "RAW_URI", "REQUEST_URI")


def _case(h):
    return h.get("x-cap-case") or "unknown"


def _dump(case, data):
    with open(os.path.join(OUT, case + ".json"), "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)


def wsgi(environ, start_response):
    env = {k: v for k, v in environ.items() if (k.startswith("HTTP_") or k in KEEP) and isinstance(v, (str, bool, int))}
    case = environ.get("HTTP_X_CAP_CASE", "unknown")
    stream = environ["wsgi.input"]
    cl = environ.get("CONTENT_LENGTH")
    if cl:
        body = stream.read(int(cl))
    elif environ.get("wsgi.input_terminated"):
        body = stream.read()
    else:
        body = None  # PEP 3333: never read with no length and no input_terminated
    _dump(case, {"kind": "wsgi", "environ": env, "body": None if body is None else body.decode("latin-1"),
                 "input_type": type(stream).__module__ + "." + type(stream).__name__})
    start_response("200 OK", [("content-type", "text/plain")])
    return [b"ok"]


def _scope_json(scope):
    return {"type": scope["type"], "http_version": scope.get("http_version"), "method": scope.get("method"),
            "path": scope.get("path"), "raw_path": (scope.get("raw_path") or b"").decode("latin-1"),
            "query_string": (scope.get("query_string") or b"").decode("latin-1"),
            "headers": [[k.decode("latin-1"), v.decode("latin-1")] for k, v in scope.get("headers") or []]}


async def asgi(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            m = await receive()
            if m["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif m["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    h = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
    msgs = []
    while True:
        m = await receive()
        msgs.append({k: (v.decode("latin-1") if isinstance(v, bytes) else v) for k, v in m.items()})
        if m["type"] != "http.request" or not m.get("more_body"):
            break
    _dump(_case(h), {"kind": "asgi", "scope": _scope_json(scope), "messages": msgs})
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"ok"})


# the drained case: a Starlette BaseHTTPMiddleware that streams the body to the end before the inner app runs
def _starlette():
    from starlette.middleware.base import BaseHTTPMiddleware

    class Drain(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            async for _ in request.stream():
                pass
            return await call_next(request)

    return Drain(asgi)


try:
    drained = _starlette()
except Exception:  # starlette not installed
    drained = None
