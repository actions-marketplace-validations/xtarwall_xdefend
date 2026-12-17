"""Body parity, second round: max_upload (multipart spool cap), the view caps, the file-name rule, canaries in repeated
headers (ASGI) and Django's multipart (read_all) path."""
import asyncio
import io
import sys
import types

from xdefend import create_decoy_guard, create_guard
from xdefend.adapters import MAX_CHARSETS, UNINSPECTABLE, body_views, info_from_environ, start_multipart
from xdefend.decoys import canary_sha256

MP = "multipart/form-data; boundary=XyZ"
SSRF = b"see http://169.254.169.254/latest/meta-data/"


def mp(*parts):
    out = b""
    for name, v in parts:
        out += b'--XyZ\r\nContent-Disposition: form-data; name="' + name + b'"\r\n\r\n' + v + b"\r\n"
    return out + b"--XyZ--\r\n"


def asgi(g, body, headers, chunk=256):
    """(status, the bytes the app read) with the body sent in chunk-byte messages."""
    msgs = [{"type": "http.request", "body": body[i:i + chunk], "more_body": i + chunk < len(body)} for i in range(0, max(len(body), 1), chunk)]
    sent, got = [], []

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    async def app(scope, rcv, snd):
        while True:
            m = await rcv()
            got.append(m.get("body", b""))
            if not m.get("more_body"):
                break
        await snd({"type": "http.response.start", "status": 200, "headers": []})
        await snd({"type": "http.response.body", "body": b"ok"})
    scope = {"type": "http", "method": "POST", "path": "/up", "raw_path": b"/up", "query_string": b"", "client": ("203.0.113.9", 1),
             "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers]}
    asyncio.run(g.asgi(app)(scope, receive, send))
    return sent[0]["status"], b"".join(got)


class Trickle(io.BytesIO):
    """a socket-like stream: at most 300 bytes per sized read (read() still means everything, as wsgi.input)."""

    def read(self, n=-1):
        return super().read(-1 if n is None or n < 0 else min(n, 300))


def wsgi(g, body, ct, with_length=True):
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/up", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.9", "CONTENT_TYPE": ct, "wsgi.input": Trickle(body)}
    if with_length:
        env["CONTENT_LENGTH"] = str(len(body))
    else:
        env["wsgi.input_terminated"] = True
    got, status = [], []

    def app(environ, start_response):
        got.append(environ["wsgi.input"].read())
        start_response("200 OK", [])
        return [b"ok"]
    b"".join(g.wsgi(app)(env, lambda s, h: status.append(s)))
    return int(status[0][:3]), b"".join(got)


def guard(mode, seen=None, **o):
    g = create_guard(mode=mode, hints=False, **o)
    if seen is not None:
        real = g.decide
        g.decide = lambda info, *a, **k: seen.append(real(info, *a, **k)) or seen[-1]
    return g


BIG = mp((b"a", b"1"), (b"b", b"z" * 4000), (b"c", SSRF))  # ~4.2 KB; the attack sits past max_upload=1000


def test_max_upload_block_413_and_observe_passes_every_byte_on():
    for name, run in (("asgi", lambda g: asgi(g, BIG, [("Content-Type", MP)])),
                      ("asgi-cl", lambda g: asgi(g, BIG, [("Content-Type", MP), ("Content-Length", str(len(BIG)))])),
                      ("wsgi-cl", lambda g: wsgi(g, BIG, MP)),
                      ("wsgi-terminated", lambda g: wsgi(g, BIG, MP, with_length=False))):
        assert run(guard("block", max_upload=1000))[0] == 413, name
        seen = []
        status, got = run(guard("observe", seen, max_upload=1000))
        assert status == 200 and got == BIG, name  # byte-identical: the spool, then the live rest
        assert seen[0]["rule"] == "body.too-large", (name, seen)
        # the default (25 MB) reads it whole and finds the attack
        assert run(guard("block"))[0] == 403, name
        # too-large switched off: block mode passes it on whole, uninspected past the cap
        status, got = run(guard("block", max_upload=1000, disable=["body.too-large"]))
        assert status == 200 and got == BIG, name


def test_max_upload_is_an_option_with_a_25_mb_default():
    assert create_guard()._max_upload == 25 * 1024 * 1024
    assert create_guard(maxUpload=5000)._max_upload == 5000


def test_budget_counts_a_decoded_part_and_its_raw_form():
    # a base64 field: 60,000 decoded bytes + 80,000 raw bytes kept for views > max_read 102,400
    import base64
    raw = base64.b64encode(b"q" * 60000)
    body = b'--XyZ\r\nContent-Disposition: form-data; name="a"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + raw + b"\r\n--XyZ--\r\n"
    scan = start_multipart(MP, 102400)
    scan.feed(body, True)
    views, unread = scan.result()
    assert unread == "too-large"
    kept = sum(len(str(v)) for v in views)
    assert len(views) <= 6 and kept <= 6 * 102400 + 1000


def test_charset_parameters_are_capped_and_deduplicated():
    ct = "text/plain" + "".join("; charset=%s" % c for c in ("latin-1", "iso-8859-1", "l1", "latin1"))  # one codec
    assert body_views("any", b"hello", True, ct) != UNINSPECTABLE
    many = "text/plain" + "".join("; charset=%s" % c for c in ("latin-1", "cp1252", "utf-16", "cp437", "koi8-r", "cp850"))
    assert MAX_CHARSETS < 6 and body_views("any", b"hello", True, many) is UNINSPECTABLE
    assert asgi(guard("block"), b"hello", [("Content-Type", many)])[0] == 403  # fail closed, never a silent drop


def test_asgi_canary_in_any_one_of_repeated_x_api_key_headers():
    d = create_decoy_guard(canaries=[{"decoyId": "k1", "sha256": canary_sha256("xk_live_canary_123")}])
    for order in (("xk_live_canary_123", "x"), ("x", "xk_live_canary_123")):
        g = create_guard(mode="block", hints=False, decoys=d)
        hs = [("X-Api-Key", order[0]), ("X-Api-Key", order[1])]
        assert asgi(g, b"", hs)[0] == 401, order
    # the joined (Node-style) form still counts for a single header
    assert asgi(create_guard(mode="block", hints=False, decoys=d), b"", [("X-Api-Key", "xk_live_canary_123")])[0] == 401


def test_info_from_environ_read_all_hands_the_scan_its_limit():
    g = create_guard(mode="block", hints=False, max_upload=1000)
    fed = []

    def read_all(scan):
        fed.append(scan.limit)
        scan.feed(BIG, True)
        return True
    info = info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/up", "CONTENT_TYPE": MP}, None, read_all)
    assert fed == [1000] and info.get("unread") == "too-large" and "views" not in info


def _django(settings, run):
    class HttpResponse(dict):
        def __init__(self, text, status=200, content_type=None):
            super().__init__()
            self.text, self.status_code = text, status

    django, conf, http = (types.ModuleType(n) for n in ("django", "django.conf", "django.http"))
    conf.settings = types.SimpleNamespace(XDEFEND=settings)
    http.HttpResponse = HttpResponse
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})
    try:
        from xdefend.django import XDefendMiddleware
        return run(XDefendMiddleware)
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_django_multipart_read_all_path():
    def run(Mw):
        out = []
        for body, settings in ((mp((b"a", b"1"), (b"b", SSRF)), {"mode": "block", "hints": False}),
                               (mp((b"a", b"1"), (b"b", b"hello")), {"mode": "block", "hints": False}),
                               (BIG, {"mode": "block", "hints": False, "max_upload": 1000}),
                               (BIG, {"mode": "observe", "hints": False, "max_upload": 1000})):
            got = []
            sys.modules["django.conf"].settings = types.SimpleNamespace(XDEFEND=settings)

            def view(req):
                got.append(req._stream.read())  # Django's multipart parser reads request._stream
                return "view"
            req = types.SimpleNamespace(META={"REQUEST_METHOD": "POST", "PATH_INFO": "/up", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.5",
                                              "CONTENT_TYPE": MP, "CONTENT_LENGTH": str(len(body))}, _stream=Trickle(body))
            r = Mw(view)(req)
            out.append((r if r == "view" else r.status_code, got == [body] if got else None))
        return out
    assert _django(None, run) == [(403, None), ("view", True), (413, None), ("view", True)]
