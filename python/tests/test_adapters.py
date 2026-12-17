"""The ready-made adapters, run in process with tiny apps (no server, no network)."""
import asyncio
import io
import json
import sys
import types

from xdefend import create_decoy_guard, create_guard


# ---- ASGI ---------------------------------------------------------------------------------------------------------
def run_asgi(app, path=b"/", qs=b"", method="GET", headers=(), body=b"", client=("203.0.113.5", 5000), chunks=None):
    sent, seen = [], {}
    msgs = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1} for i, c in enumerate(chunks)] if chunks else [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "method": method, "path": path.decode("latin-1"), "raw_path": path, "query_string": qs,
             "headers": [(k.encode(), v.encode()) for k, v in headers], "client": client}
    asyncio.run(app(scope, receive, send))
    return sent


async def echo_app(scope, receive, send):
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            break
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"ok:" + body})


def test_asgi_observe_passes_and_block_answers():
    obs = create_guard(hints=False).asgi(echo_app)
    assert run_asgi(obs, b"/.env")[0]["status"] == 200
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    out = run_asgi(blk, b"/.env")
    assert out[0]["status"] == 403 and out[1]["body"] == b"Forbidden"
    assert run_asgi(blk, b"/pricing")[0]["status"] == 200
    assert run_asgi(blk, b"/item", b"id=1%27+or+1%3D1")[0]["status"] == 403


def test_asgi_reads_the_raw_path_once():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    # %2527 decodes once to %27, never to a quote: an ordinary request must not fire
    assert run_asgi(blk, b"/a%2527%20or%201%3D1")[0]["status"] == 200
    assert run_asgi(blk, b"/%2Eenv")[0]["status"] == 403


def test_asgi_json_body_is_inspected_and_handed_on():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    bad = json.dumps({"url": "http://169.254.169.254/latest/"}).encode()
    hs = [("content-type", "application/json"), ("content-length", str(len(bad)))]
    assert run_asgi(blk, b"/api/hooks", method="POST", headers=hs, body=bad)[0]["status"] == 403
    ok = json.dumps({"url": "https://example.com/"}).encode()
    out = run_asgi(blk, b"/api/hooks", method="POST", headers=[("content-type", "application/json"), ("content-length", str(len(ok)))], chunks=[ok[:5], ok[5:]])
    assert out[0]["status"] == 200 and out[1]["body"] == b"ok:" + ok


def test_asgi_rate_limit_and_proxy_hops():
    g = create_guard(mode="block", hints=False, proxy_hops=1, rate_limit={"matches": 2, "per_seconds": 60, "hold_seconds": 30}).asgi(echo_app)
    xff = [("x-forwarded-for", "1.1.1.1, 198.51.100.9")]
    for _ in range(2):
        assert run_asgi(g, b"/.env", headers=xff, client=("10.0.0.1", 1))[0]["status"] == 403
    out = run_asgi(g, b"/", headers=xff, client=("10.0.0.1", 1))
    assert out[0]["status"] == 429 and (b"retry-after", b"30") in out[0]["headers"]
    assert run_asgi(g, b"/", headers=[("x-forwarded-for", "198.51.100.10")], client=("10.0.0.1", 1))[0]["status"] == 200


def test_asgi_decoys_and_non_http_scopes():
    d = create_decoy_guard(routes=[{"decoyId": "d1", "path": "/admin-old"}])
    g = create_guard(mode="block", hints=False, decoys=d).asgi(echo_app)
    assert run_asgi(g, b"/admin-old")[0]["status"] == 404
    assert run_asgi(g, b"/")[0]["status"] == 403, "the source that touched a decoy is blocked"
    called = []

    async def ws_app(scope, receive, send):
        called.append(scope["type"])

    asyncio.run(create_guard(mode="block").asgi(ws_app)({"type": "websocket"}, None, None))
    assert called == ["websocket"]


# ---- WSGI ---------------------------------------------------------------------------------------------------------
def wsgi_app(environ, start_response):
    body = environ["wsgi.input"].read()
    start_response("200 OK", [("content-type", "text/plain")])
    return [b"ok:" + body]


def run_wsgi(app, path="/", qs="", method="GET", headers=None, body=b"", raw_uri=None, remote="203.0.113.5"):
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": qs, "REMOTE_ADDR": remote, "wsgi.input": io.BytesIO(body), "SCRIPT_NAME": ""}
    if raw_uri:
        env["RAW_URI"] = raw_uri
    for k, v in (headers or {}).items():
        k2 = k.upper().replace("-", "_")
        env[k2 if k2 in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + k2] = v
    status = []
    out = b"".join(app(env, lambda s, h: status.append((s, h))))
    return status[0][0], dict(status[0][1]), out


def test_wsgi_observe_block_and_body():
    assert run_wsgi(create_guard(hints=False).wsgi(wsgi_app), "/.env")[0] == "200 OK"
    blk = create_guard(mode="block", hints=False).wsgi(wsgi_app)
    s, h, b = run_wsgi(blk, "/.env")
    assert s == "403 Forbidden" and b == b"Forbidden" and h["content-type"] == "text/plain"
    # PATH_INFO is already decoded: it is re-encoded ('%' too) so it is never decoded twice
    assert run_wsgi(blk, "/a%27 or 1=1")[0] == "200 OK"
    assert run_wsgi(blk, "/x", raw_uri="/x?id=1%27+or+1%3D1")[0] == "403 Forbidden"
    body = json.dumps({"items": [{"sku": "A", "quantity": -3}]}).encode()
    hs = {"content-type": "application/json", "content-length": str(len(body))}
    assert run_wsgi(blk, "/api/cart", method="POST", headers=hs, body=body)[0] == "403 Forbidden"
    ok = json.dumps({"items": [{"sku": "A", "quantity": 3}]}).encode()
    s, _, b = run_wsgi(blk, "/api/cart", method="POST", headers={"content-type": "application/json", "content-length": str(len(ok))}, body=ok)
    assert s == "200 OK" and b == b"ok:" + ok


# ---- Django (a stub module stands in for Django: the package never depends on it) --------------------------------
def test_django_middleware_with_a_stub():
    class HttpResponse(dict):
        def __init__(self, text, status=200, content_type=None):
            super().__init__()
            self.text, self.status_code, self.content_type = text, status, content_type

    django = types.ModuleType("django")
    conf = types.ModuleType("django.conf")
    http = types.ModuleType("django.http")
    conf.settings = types.SimpleNamespace(XDEFEND={"mode": "block", "hints": False})
    http.HttpResponse = HttpResponse
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})
    try:
        from xdefend.django import XDefendMiddleware
        mw = XDefendMiddleware(lambda req: "view")
        req = types.SimpleNamespace(META={"REQUEST_METHOD": "GET", "PATH_INFO": "/.env", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.5"}, body=b"")
        r = mw(req)
        assert r.status_code == 403 and r.text == "Forbidden" and r.content_type == "text/plain"
        req.META["PATH_INFO"] = "/pricing"
        assert mw(req) == "view"
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
