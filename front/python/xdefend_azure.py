"""XDefend for Azure Functions in Python (HTTP trigger; v1 function.json and v2 decorator models; sync or async).

    pip install xdefend azure-functions            # copy xdefend_azure.py and _xdefend_front.py next to function_app.py
    import azure.functions as func
    from xdefend_azure import with_xdefend

    app = func.FunctionApp()
    @app.route(route="hello")
    @with_xdefend(mode="block")                    # or XDEFEND_MODE in the app settings; put it right under @route
    def hello(req: func.HttpRequest) -> func.HttpResponse:
        return func.HttpResponse("hello")

A match in block mode gets a func.HttpResponse (403 / 404 / 401 / 429 / 413 / 415) and your function never runs. The
HTTP request is found among the arguments by type (the worker passes it by its binding name), read through the
xdefend package's own WSGI middleware (the same body rules as every Python adapter) and handed on with the same body.
Client IP: Azure's front end appends the caller to X-Forwarded-For as "ip:port"; the RIGHT-most entry is read and the
port dropped (pass ip_of=... to read it another way). Your function gets the request with every client forwarding
header removed (X-Forwarded-Proto kept) and X-Forwarded-For / X-Real-IP set to that IP.
"""
import functools
import inspect
import io
import re
from urllib.parse import unquote, urlsplit

from _xdefend_front import CLIENT_FORWARDING, build_guard, env_key, run

_V4_PORT = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")
_V6_PORT = re.compile(r"^\[([0-9A-Fa-f:.]+)\](?::\d+)?$")


def azure_ip(xff):
    """the right-most X-Forwarded-For entry without its port, or None"""
    parts = [p.strip() for p in (xff or "").split(",") if p.strip()]
    if not parts:
        return None
    last = parts[-1]
    m = _V4_PORT.match(last) or _V6_PORT.match(last)
    return m.group(1) if m else last


def _is_request(x):
    return hasattr(x, "get_body") and hasattr(x, "method") and hasattr(x, "url") and hasattr(x, "headers")


def _environ(req):
    u = urlsplit(req.url or "/")
    raw = (u.path or "/") + ("?" + u.query if u.query else "")
    body = req.get_body() or b""
    env = {"REQUEST_METHOD": (req.method or "GET").upper(), "SCRIPT_NAME": "", "PATH_INFO": unquote(u.path or "/"), "QUERY_STRING": u.query,
           "RAW_URI": raw, "REQUEST_URI": raw, "SERVER_PROTOCOL": "HTTP/1.1", "REMOTE_ADDR": "", "wsgi.url_scheme": u.scheme or "https",
           "wsgi.input": io.BytesIO(body), "wsgi.multithread": True, "CONTENT_LENGTH": str(len(body))}
    for k, v in dict(req.headers or {}).items():
        n = k.lower()
        if n == "content-type":
            env["CONTENT_TYPE"] = v
        elif n != "content-length":
            env[env_key(n)] = v
    return env


def _rebuilt(req, ip):
    import azure.functions as func  # only when a request passes

    headers = {k: v for k, v in dict(req.headers or {}).items() if k.lower() not in CLIENT_FORWARDING or k.lower() == "x-forwarded-proto"}
    if ip:
        headers["x-forwarded-for"] = ip
        headers["x-real-ip"] = ip
    return func.HttpRequest(method=req.method, url=req.url, headers=headers, params=dict(req.params or {}),
                            route_params=dict(getattr(req, "route_params", None) or {}), body=req.get_body() or b"")


def _answer(status, headers, text):
    import azure.functions as func

    return func.HttpResponse(text, status_code=status, headers={k: v for k, v in headers})


def with_xdefend(fn=None, guard=None, mode=None, env=None, ip_of=None, **guard_options):
    """wrap an HTTP-trigger function; usable as @with_xdefend or @with_xdefend(...). guard_options go to
    xdefend.create_guard (decoys=, rate_limit=, inspect_body=, ...)."""
    if fn is None:
        return lambda f: with_xdefend(f, guard=guard, mode=mode, env=env, ip_of=ip_of, **guard_options)
    pick_ip = ip_of or (lambda environ: azure_ip(environ.get("HTTP_X_FORWARDED_FOR")))
    opts = dict(guard_options)
    opts.setdefault("ip_of", pick_ip)
    g = build_guard(guard, mode, env, opts)

    def check(args, kwargs):
        """(answer or None, args, kwargs): the request argument checked and, when it passes, replaced"""
        slot = next((("a", i) for i, a in enumerate(args) if _is_request(a)), None) or next((("k", k) for k, v in kwargs.items() if _is_request(v)), None)
        if slot is None:
            return None, args, kwargs  # no HTTP request among the arguments: nothing to check
        req = args[slot[1]] if slot[0] == "a" else kwargs[slot[1]]
        try:
            environ = _environ(req)
        except Exception:  # fail open
            return None, args, kwargs
        passed, status, headers, text = run(g, environ)
        if not passed:
            return _answer(status, headers, text), args, kwargs
        try:
            new = _rebuilt(req, pick_ip(environ))
        except Exception:  # fail open: the original request
            return None, args, kwargs
        if slot[0] == "a":
            args = args[:slot[1]] + (new,) + args[slot[1] + 1:]
        else:
            kwargs = dict(kwargs)
            kwargs[slot[1]] = new
        return None, args, kwargs

    if inspect.iscoroutinefunction(fn):
        @functools.wraps(fn)
        async def wrapped_async(*args, **kwargs):
            answer, args, kwargs = check(args, kwargs)
            return answer if answer is not None else await fn(*args, **kwargs)

        wrapped_async.guard = g
        return wrapped_async

    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        answer, args, kwargs = check(args, kwargs)
        return answer if answer is not None else fn(*args, **kwargs)

    wrapped.guard = g
    return wrapped
