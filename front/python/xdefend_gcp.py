"""XDefend for Google Cloud Functions / Cloud Run functions in Python (the Functions Framework, Flask requests).

    pip install xdefend functions-framework       # copy xdefend_gcp.py and _xdefend_front.py next to main.py
    import functions_framework
    from xdefend_gcp import with_xdefend

    @functions_framework.http
    @with_xdefend(mode="block")                    # or XDEFEND_MODE in the environment; put it right under @http
    def hello(request):
        return "hello"

A match in block mode is answered (403 / 404 / 401 / 429 / 413 / 415) and your function never runs. The body is read
through the xdefend package's own WSGI middleware and put back, so request.get_data() still returns every byte; wrap
the function before anything reads request.stream. Client IP: the RIGHT-most X-Forwarded-For entry (Google's front end
appends the caller), trust_proxy=2 behind an external Application Load Balancer, 0 = the socket peer (or
XDEFEND_TRUST_PROXY). Your function gets the request with every client forwarding header removed (X-Forwarded-Proto
kept) and X-Forwarded-For / X-Real-IP set to that IP. Blocks and holds live in memory per instance.
"""
import functools
import os

from _xdefend_front import build_guard, rewrite_forwarding, run


def _hops(trust_proxy, env):
    v = trust_proxy if trust_proxy is not None else env.get("XDEFEND_TRUST_PROXY")
    if v is None or v == "":
        return 1
    try:
        return min(max(int(v), 0), 10)
    except (TypeError, ValueError):
        return 0


def with_xdefend(fn=None, guard=None, mode=None, trust_proxy=None, env=None, **guard_options):
    """wrap a Functions Framework HTTP function (request) -> response; usable as @with_xdefend or @with_xdefend(...).
    guard_options go to xdefend.create_guard (decoys=, rate_limit=, inspect_body=, max_read=, ...)."""
    if fn is None:
        return lambda f: with_xdefend(f, guard=guard, mode=mode, trust_proxy=trust_proxy, env=env, **guard_options)
    e = os.environ if env is None else env
    opts = dict(guard_options)
    opts.setdefault("proxy_hops", _hops(trust_proxy, e))
    g = build_guard(guard, mode, e, opts)

    @functools.wraps(fn)
    def wrapped(request, *args, **kwargs):
        environ = request.environ
        passed, status, headers, text = run(g, environ)
        if not passed:
            return (text, status, headers)
        try:
            rewrite_forwarding(environ, g.ip_from(environ.get("REMOTE_ADDR"), environ.get("HTTP_X_FORWARDED_FOR", "")))
        except Exception:  # fail open
            pass
        return fn(request, *args, **kwargs)

    wrapped.guard = g
    return wrapped
