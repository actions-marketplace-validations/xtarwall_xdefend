"""Ready-made ASGI and WSGI middleware for the XDefend guard. The guard reads the RAW path and query (never a path
the server already decoded, which would decode twice), the headers, the source IP and, for a JSON body within
max_body, the body text (buffered and handed on unchanged to your app)."""

import io

from .rules import utf8_text

_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/")


def encode_path(b):
    """percent-encode a decoded path's bytes back into a raw path ('%' included, so it is never decoded twice)."""
    return "".join(chr(x) if x in _SAFE else "%%%02X" % x for x in b)


def _json_body_wanted(guard, headers):
    if not guard._inspect_body:
        return 0
    ct = headers.get("content-type", "").lower()
    if not ct.startswith("application/json"):
        return 0
    try:
        n = int(headers.get("content-length", ""))
    except ValueError:
        return 0
    limit = guard._max_body if isinstance(guard._max_body, int) and guard._max_body > 0 else 16384
    return n if 0 < n <= min(limit, 65536) else 0


def _headers_from_asgi(scope):
    h = {}
    for k, v in scope.get("headers") or []:
        name = k.decode("latin-1").lower()
        val = v.decode("latin-1")
        if name in h:
            if name == "x-forwarded-for":
                h[name] = h[name] + ", " + val
            continue
        h[name] = val
    return h


def asgi_middleware(guard, app):
    async def middleware(scope, receive, send):
        if scope.get("type") != "http":
            await app(scope, receive, send)
            return
        pending = []
        try:
            headers = _headers_from_asgi(scope)
            raw = scope.get("raw_path")
            path = raw.decode("latin-1") if raw else encode_path((scope.get("root_path", "") + scope.get("path", "/")).encode("utf-8", "surrogatepass"))
            qs = (scope.get("query_string") or b"").decode("latin-1")
            info = {"method": scope.get("method", "GET"), "url": path + ("?" + qs if qs else ""), "headers": headers}
            peer = (scope.get("client") or [None])[0]
            info["ip"] = guard._ip_of(scope) if guard._ip_of else guard.ip_from(peer, headers.get("x-forwarded-for"))
            want = _json_body_wanted(guard, headers)
            if want:
                body, more = b"", True
                while more:
                    msg = await receive()
                    pending.append(msg)
                    if msg.get("type") != "http.request":
                        break
                    body += msg.get("body", b"")
                    more = msg.get("more_body", False) and len(body) <= want
                info["body"] = utf8_text(body)
            d = guard.decide(info)
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None

        async def replay():
            if pending:
                return pending.pop(0)
            return await receive()

        if not d or not d["respond"]:
            await app(scope, replay if pending else receive, send)
            return
        r = d["respond"]
        hs = [(b"content-type", b"text/plain")] + [(k.encode("latin-1"), str(v).encode("latin-1")) for k, v in (r.get("headers") or {}).items()]
        await send({"type": "http.response.start", "status": r["status"], "headers": hs})
        await send({"type": "http.response.body", "body": r["text"].encode("utf-8")})

    return middleware


def _headers_from_environ(env):
    h = {}
    for k, v in env.items():
        if k.startswith("HTTP_"):
            h[k[5:].replace("_", "-").lower()] = v
    if env.get("CONTENT_TYPE"):
        h["content-type"] = env["CONTENT_TYPE"]
    if env.get("CONTENT_LENGTH"):
        h["content-length"] = env["CONTENT_LENGTH"]
    return h


def info_from_environ(guard, env, read_body=None):
    """the request info from a WSGI environ (Django's request.META is one too)."""
    headers = _headers_from_environ(env)
    raw = env.get("RAW_URI") or env.get("REQUEST_URI")
    if not raw:
        p = (env.get("SCRIPT_NAME", "") + env.get("PATH_INFO", "")) or "/"
        qs = env.get("QUERY_STRING", "")
        raw = encode_path(p.encode("latin-1", "replace")) + ("?" + qs if qs else "")
    info = {"method": env.get("REQUEST_METHOD", "GET"), "url": raw, "headers": headers}
    peer = env.get("REMOTE_ADDR")
    info["ip"] = guard._ip_of(env) if guard._ip_of else guard.ip_from(peer, headers.get("x-forwarded-for"))
    want = _json_body_wanted(guard, headers)
    if want:
        data = read_body(want) if read_body else b""
        info["body"] = utf8_text(data)
    return info


def wsgi_middleware(guard, app):
    def middleware(environ, start_response):
        try:
            def read_body(n):
                stream = environ.get("wsgi.input")
                data = stream.read(n) if stream is not None else b""
                environ["wsgi.input"] = io.BytesIO(data)
                return data
            d = guard.decide(info_from_environ(guard, environ, read_body))
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            return app(environ, start_response)
        r = d["respond"]
        start_response("%d %s" % (r["status"], r["text"]), [("content-type", "text/plain")] + [(k, str(v)) for k, v in (r.get("headers") or {}).items()])
        return [r["text"].encode("utf-8")]

    return middleware
