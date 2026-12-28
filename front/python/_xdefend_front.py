"""Shared by xdefend_gcp.py and xdefend_azure.py (copy this file next to the one you use). Runs the xdefend package's
own WSGI middleware on the request's WSGI environ (the same body policy, rules and decoys as every Python adapter) and
reports whether it passed; never raises (fails open, as every XDefend guard does)."""
import os
import sys

from xdefend import create_guard

# client-written forwarding headers, as WSGI keys: removed before your function runs (front/shared.js CLIENT_FORWARDING)
CLIENT_FORWARDING = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-ssl",
                     "x-forwarded-scheme", "x-forwarded-server", "x-forwarded-prefix", "x-forwarded-uri", "x-original-forwarded-for", "x-real-ip",
                     "x-client-ip", "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip",
                     "x-azure-clientip", "x-azure-socketip", "x-original-host", "x-host", "x-original-url", "x-rewrite-url", "front-end-https",
                     "x-url-scheme"]


def env_key(name):
    return "HTTP_" + name.upper().replace("-", "_")


def build_guard(guard, mode, env, guard_options):
    """the guard: yours, or one from XDEFEND_MODE / XDEFEND_DISABLE (hints off: a function has no console)"""
    for name in ("response_tripwire", "responseTripwire"):
        if guard_options.get(name) not in (None, False):
            raise ValueError("xdefend: the function wrappers refuse %s: they never see the response as it is sent "
                             "(run the proxy container for the tripwire)" % name)
    if guard is not None:
        return guard
    env = os.environ if env is None else env
    m = (mode or env.get("XDEFEND_MODE") or "observe").strip().lower()
    if m not in ("observe", "block"):
        sys.stderr.write('xdefend: XDEFEND_MODE must be observe or block (got "%s"): observing\n' % m)
        m = "observe"
    opts = {"disable": [s.strip() for s in (env.get("XDEFEND_DISABLE") or "").split(",") if s.strip()], "hints": False}
    opts.update(guard_options)
    return create_guard(mode=m, **opts)


def run(guard, environ):
    """(passed, status, headers, text): the guard's WSGI middleware on environ. The body it reads is put back
    (environ["wsgi.input"]), so the function still reads every byte."""
    seen = {}

    def inner(_environ, _start_response):
        seen["passed"] = True
        return []

    def start_response(status, headers, exc_info=None):
        seen["status"], seen["headers"] = status, headers

    try:
        out = guard.wsgi(inner)(environ, start_response)
        if seen.get("passed") or "status" not in seen:
            return True, None, None, None
        return False, int(seen["status"].split(" ", 1)[0]), list(seen["headers"]), b"".join(out).decode("utf-8")
    except Exception:  # fail open
        return True, None, None, None


def rewrite_forwarding(environ, ip, keep=("x-forwarded-proto",)):
    """every client forwarding header removed (the platform's X-Forwarded-Proto kept); X-Forwarded-For and X-Real-IP set
    to the IP the guard used, so the function agrees with it"""
    for n in CLIENT_FORWARDING:
        if n not in keep:
            environ.pop(env_key(n), None)
    if ip:
        environ["HTTP_X_FORWARDED_FOR"] = ip
        environ["HTTP_X_REAL_IP"] = ip
