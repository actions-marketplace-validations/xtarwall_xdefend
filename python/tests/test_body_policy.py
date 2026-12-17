"""The body policy shared with the Go port and the front door (17 Dec 2026, after the Go review): every non-binary body
is read whatever its Content-Type (Python apps json.loads it anyway), multipart text fields are read, gzip / deflate
are inflated, and in block mode a body the guard could not read whole is answered 413 / 415."""
import base64
import gzip
import json
import zlib

from xdefend import create_guard
from xdefend.adapters import UNINSPECTABLE, body_for_guard
from test_adapters import echo_app, run_asgi
from test_hardening import _call, _wsgi_env, body_echo

SSRF = {"u": "http://169.254.169.254/latest/meta-data/"}
RAW = json.dumps(SSRF).encode()
# the SQLi rules read only the URL (as in guard.js); body rules are SSRF, XSS-in-JSON and negative money
ATTACK2 = json.dumps({"target": "http://169.254.169.254/latest/meta-data/iam/"}).encode()
BLK = dict(mode="block", hints=False)


def post(guard, body, headers=(), chunks=None):
    out = run_asgi(guard.asgi(echo_app), b"/fetch", method="POST", headers=list(headers), body=body, chunks=chunks)
    return out[0]["status"], out[1].get("body") if len(out) > 1 else None


def wsgi_post(guard, body, headers, terminated=False):
    return _call(guard.wsgi(body_echo), _wsgi_env(body, headers, terminated))


def test_text_plain_and_untyped_json_are_inspected():
    g = create_guard(**BLK)
    assert post(g, ATTACK2, [("content-type", "text/plain")])[0] == 403
    assert post(g, RAW, [("content-type", "text/plain; charset=utf-8")])[0] == 403
    assert post(g, RAW)[0] == 403  # no Content-Type at all
    assert post(g, RAW, [("content-type", "application/xml")])[0] == 403
    assert wsgi_post(g, ATTACK2, {"content-type": "text/plain", "content-length": str(len(ATTACK2))})[0] == "403 Forbidden"
    assert wsgi_post(g, RAW, {"content-length": str(len(RAW))})[0] == "403 Forbidden"
    # UTF-16 JSON under text/plain: decoded as json.loads(bytes) decodes it
    assert post(g, RAW.decode().encode("utf-16"), [("content-type", "text/plain")])[0] == 403


def test_formish_text_is_read_as_a_form_and_prose_is_not():
    enc = b"u=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F"
    assert post(create_guard(**BLK), enc, [("content-type", "text/plain")])[0] == 403
    assert body_for_guard("any", b"hello there, a = b", True, "text/plain") == ["hello there, a = b"]
    assert {"a": "1", "b": "2"} in body_for_guard("any", b"a=1&b=2", True, None)
    status, body = post(create_guard(**BLK), b"just a note", [("content-type", "text/plain")])
    assert status == 200 and body == b"ok:just a note"


def _multipart(parts, boundary="XyZ"):
    out = b""
    for headers, value in parts:
        out += b"--" + boundary.encode() + b"\r\n" + headers.encode() + b"\r\n\r\n" + value + b"\r\n"
    return out + b"--" + boundary.encode() + b"--\r\n", "multipart/form-data; boundary=" + boundary


def test_multipart_text_fields_are_inspected_uploads_are_not():
    g = create_guard(**BLK)
    body, ct = _multipart([('Content-Disposition: form-data; name="note"', b"hi"),
                           ('Content-Disposition: form-data; name="u"', SSRF["u"].encode())])
    assert {"note": "hi", "u": SSRF["u"]} in body_for_guard("multipart", body, True, ct)
    assert post(g, body, [("content-type", ct)])[0] == 403
    assert wsgi_post(g, body, {"content-type": ct, "content-length": str(len(body))})[0] == "403 Forbidden"
    up, ct = _multipart([('Content-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png', b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 600)])
    status, got = post(g, up, [("content-type", ct)])
    assert status == 200 and got == b"ok:" + up  # a real binary upload (past max_read too) is never inspected
    up, ct = _multipart([('Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain', RAW)])
    assert post(g, up, [("content-type", ct)])[0] == 403  # a text-looking upload is inspected
    b64, ct = _multipart([('Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: base64', base64.b64encode(SSRF["u"].encode()))])
    assert post(g, b64, [("content-type", ct)])[0] == 403
    qp, ct = _multipart([('Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: quoted-printable', b"x=3D1")])
    assert {"u": ["x=1", "x=3D1"]} in body_for_guard("multipart", qp, True, ct)  # decoded and raw
    qp, ct = _multipart([('Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: quoted-printable', SSRF["u"].replace(":", "=3A").encode())])
    assert post(g, qp, [("content-type", ct)])[0] == 403
    xx, ct = _multipart([('Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: x-uuencode', b"1")])
    assert body_for_guard("multipart", xx, True, ct) is UNINSPECTABLE


def test_wsgi_multipart_is_handed_on_byte_for_byte_to_readline_then_read():
    body, ct = _multipart([('Content-Disposition: form-data; name="note"', b"hello"),
                           ('Content-Disposition: form-data; name="f"; filename="x.bin"', bytes(range(256)) * 50)])
    seen = []

    def app(environ, start_response):
        s = environ["wsgi.input"]
        seen.append(s.readline() + s.readline() + s.read())
        start_response("200 OK", [])
        return [b"ok"]

    env = _wsgi_env(body, {"content-type": ct, "content-length": str(len(body))})
    status = []
    b"".join(create_guard(**BLK).wsgi(app)(env, lambda s, h: status.append(s)))
    assert status == ["200 OK"] and seen == [body]


def test_block_413_past_max_read_and_observe_reports():
    big = b"x" * 120000
    g = create_guard(**BLK)
    assert post(g, big, [("content-type", "text/plain")], chunks=[big[:60000], big[60000:]])[0] == 413
    assert wsgi_post(g, big, {"content-type": "text/plain"}, terminated=True)[0] == "413 Payload Too Large"
    status, got = post(create_guard(hints=False), big, [("content-type", "text/plain")], chunks=[big[:60000], big[60000:]])
    assert status == 200 and got == b"ok:" + big
    info = {"method": "POST", "url": "/x", "headers": {}, "ip": "203.0.113.5", "unread": "too-large"}
    assert create_guard(hints=False).decide(dict(info)) == {"respond": None, "rule": "body.too-large"}
    assert create_guard(**BLK).decide(dict(info)) == {"respond": {"status": 413, "text": "Payload Too Large"}, "rule": "body.too-large"}
    assert create_guard(disable=["body.too-large"], **BLK).decide(dict(info))["respond"] is None
    # an attack in the first max_read bytes still wins with 403, and a 413 never counts toward the rate limit
    assert post(g, RAW + b" " * 120000, [("content-type", "application/json")])[0] == 403
    for _ in range(30):
        assert create_guard(maxRead=10, **BLK).decide(dict(info))["respond"]["status"] == 413
    assert post(create_guard(maxRead=10, **BLK), b"a" * 11, [("content-type", "text/plain")])[0] == 413


def test_content_encoding_gzip_inflated_unknown_is_415():
    g = create_guard(**BLK)
    gz = gzip.compress(ATTACK2)
    assert post(g, gz, [("content-type", "application/json"), ("content-encoding", "gzip")])[0] == 403
    assert post(g, zlib.compress(RAW), [("content-type", "text/plain"), ("content-encoding", "deflate")])[0] == 403
    ok = gzip.compress(b'{"a": 1}')
    status, got = post(g, ok, [("content-type", "application/json"), ("content-encoding", "gzip")])
    assert status == 200 and got == b"ok:" + ok  # the app gets the compressed bytes unchanged
    assert post(g, RAW, [("content-type", "application/json"), ("content-encoding", "br")])[0] == 415
    assert post(g, ok + gzip.compress(ATTACK2), [("content-type", "application/json"), ("content-encoding", "gzip")])[0] == 415
    assert post(g, b"not gzip", [("content-type", "application/json"), ("content-encoding", "gzip")])[0] == 415
    bomb = gzip.compress(b"{" + b" " * 5000000 + b"}")
    assert post(g, bomb, [("content-type", "application/json"), ("content-encoding", "gzip")])[0] == 413
    assert wsgi_post(g, RAW, {"content-type": "application/json", "content-length": str(len(RAW)), "content-encoding": "br"})[0].startswith("415")
    for opt in (create_guard(hints=False), create_guard(disable=["body.encoding"], **BLK)):
        status, got = post(opt, RAW, [("content-type", "application/json"), ("content-encoding", "br")])
        assert status == 200 and got == b"ok:" + RAW


def test_binary_types_pass_untouched_unless_json_loads_would_read_them():
    g = create_guard(**BLK)
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 600  # past max_read: never 413 for a binary type
    status, got = post(g, png, [("content-type", "image/png")])
    assert status == 200 and got == b"ok:" + png
    assert wsgi_post(g, png, {"content-type": "application/octet-stream", "content-length": str(len(png))})[0] == "200 OK"
    assert post(g, RAW, [("content-type", "image/png")])[0] == 403  # a spoofed type: json.loads still reads it
    assert post(g, png, [("content-type", "image/png"), ("content-encoding", "br")])[0] == 415  # unknown coding, any type


def test_max_read_option():
    assert create_guard(max_read="x")._max_read == 102400
    assert create_guard(max_read=10 ** 12)._max_read == 64 * 1024 * 1024
    assert create_guard(maxRead=5)._max_read == 5


def test_multipart_parser_tricks_are_not_skipped():
    g = create_guard(**BLK)
    # a quoted name holding ";filename=" is a text field for Django, Starlette and Werkzeug
    body, ct = _multipart([('Content-Disposition: form-data; name="x;filename=y"', SSRF["u"].encode())])
    assert {"x;filename=y": SSRF["u"]} in body_for_guard("multipart", body, True, ct)
    assert post(g, body, [("content-type", ct)])[0] == 403
    # a delimiter in the middle of a line: Starlette reads one text field, Django two parts
    hidden = b"abc--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\n" + SSRF["u"].encode()
    body, ct = _multipart([('Content-Disposition: form-data; name="note"', hidden)])
    assert body_for_guard("multipart", body, True, ct) is UNINSPECTABLE
    assert post(g, body, [("content-type", ct)])[0] == 403
    # an unbalanced quote
    body, ct = _multipart([('Content-Disposition: form-data; name="x', b"1")])
    assert body_for_guard("multipart", body, True, ct) is UNINSPECTABLE


def test_multipart_views_stay_a_handful_and_share_one_budget():
    from xdefend.adapters import body_for_guard as bfg
    many, ct = _multipart([('Content-Disposition: form-data; name="f%d"; filename="a%d.txt"\r\nContent-Type: text/plain' % (i, i), b'{"n": %d}' % i) for i in range(200)])
    views = bfg("multipart", many, True, ct)
    assert len(views) <= 4 and {"n": 199} in views[-1]
    big, ct = _multipart([('Content-Disposition: form-data; name="f%d"' % i, b"z" * 3000) for i in range(40)])
    assert post(create_guard(**BLK), big, [("content-type", ct)])[0] == 413


def test_filename_star_rfc2231_rule_matches_go():
    from xdefend.adapters import _disposition
    for bad in ("x.txt", "iso-8859-15''x.txt", "utf-8''%ZZ.txt", "utf-8''%FF.txt", "us-ascii''%C3%A9"):
        assert _disposition('form-data; name="a"; filename*=' + bad) is None, bad
    assert _disposition("form-data; name=\"a\"; filename*=UTF-8'en'a%20b.txt") == ("a", True)
    assert _disposition("form-data;name=\"a\";filename*=utf-8''%E2%82%AC.txt") == ("a", True)
