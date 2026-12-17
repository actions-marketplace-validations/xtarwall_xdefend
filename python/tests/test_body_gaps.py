"""Bodies the app reads differently from a plain UTF-8 read (UTF-16/32 JSON, declared charsets) and repeated form keys."""
import codecs
import json

import pytest

from xdefend import create_guard
from xdefend.adapters import UNINSPECTABLE, body_for_guard
from test_adapters import echo_app, run_asgi, run_wsgi, wsgi_app

ATTACK = '{"u":"http://169.254.169.254/latest/meta-data/"}'
ENCODINGS = [
    ("utf-16-le", b""), ("utf-16-be", b""), ("utf-32-le", b""), ("utf-32-be", b""),
    ("utf-16-le", codecs.BOM_UTF16_LE), ("utf-16-be", codecs.BOM_UTF16_BE),
    ("utf-32-le", codecs.BOM_UTF32_LE), ("utf-32-be", codecs.BOM_UTF32_BE),
]


def _status(sent):
    return sent[0]["status"]


@pytest.mark.parametrize("enc,bom", ENCODINGS)
def test_wide_json_is_what_json_loads_reads(enc, bom):
    raw = bom + ATTACK.encode(enc)
    assert json.loads(raw) == json.loads(ATTACK)  # the app reads the attack
    # no declared charset: decoded exactly as json.loads(bytes) would, then inspected like any JSON body
    assert json.loads(ATTACK) in body_for_guard("json", raw, True, "application/json")
    blocked = run_asgi(create_guard(mode="block", hints=False).asgi(echo_app), path=b"/fetch", method="POST",
                       headers=[("content-type", "application/json")], body=raw)
    assert _status(blocked) == 403
    d = create_guard(hints=False).decide({"method": "POST", "url": "/fetch", "headers": {}, "ip": "203.0.113.5",
                                          "views": body_for_guard("json", raw, True, "application/json")})
    assert d["respond"] is None and d["rule"] and d["rule"] != "body.uninspectable"


@pytest.mark.parametrize("enc,bom", ENCODINGS)
def test_wide_json_declared_utf8_is_uninspectable(enc, bom):
    # the declared charset (utf-8) and json.loads (wide) read different text: both are views, each checked whole
    raw = bom + ATTACK.encode(enc)
    ct = "application/json; charset=utf-8"
    assert json.loads(ATTACK) in body_for_guard("json", raw, True, ct)
    blocked = run_asgi(create_guard(mode="block", hints=False).asgi(echo_app), path=b"/fetch", method="POST",
                       headers=[("content-type", ct)], body=raw)
    assert _status(blocked) == 403
    status, out = run_wsgi(create_guard(mode="block", hints=False).wsgi(wsgi_app), path="/fetch", method="POST",
                           headers={"CONTENT_TYPE": ct, "CONTENT_LENGTH": str(len(raw))}, body=raw)[:2]
    assert status.startswith("403")
    g = create_guard(hints=False)
    d = g.decide({"method": "POST", "url": "/fetch", "headers": {}, "ip": "203.0.113.5", "body": UNINSPECTABLE})
    assert d == {"respond": None, "rule": "body.uninspectable"}


def test_uninspectable_honours_disable_and_inspect_body():
    info = {"method": "POST", "url": "/x", "headers": {}, "ip": "203.0.113.5", "body": UNINSPECTABLE}
    assert create_guard(mode="block", hints=False).decide(dict(info))["respond"]["status"] == 403
    assert create_guard(mode="block", hints=False, disable=["body.uninspectable"]).decide(dict(info))["respond"] is None
    assert create_guard(mode="block", hints=False, inspect_body=False).decide(dict(info))["respond"] is None


def test_declared_charsets():
    ok = b'{"a":"hello"}'
    assert body_for_guard("json", ok, True, "application/json; charset=UTF-8") == [ok.decode(), {"a": "hello"}]
    assert body_for_guard("json", ok, True, "application/json; charset=iso-8859-1") == [ok.decode(), {"a": "hello"}]  # same text
    two = body_for_guard("json", "{\"a\":\"é\"}".encode("utf-8"), True, "application/json; charset=latin-1")
    assert {"a": "é"} in two and {"a": "Ã©"} in two  # each charset's reading is its own view
    assert body_for_guard("json", ok, True, "application/json; charset=x-unknown-9") is UNINSPECTABLE
    wide = ATTACK.encode("utf-16-le")
    assert json.loads(ATTACK) in body_for_guard("json", wide, True, "application/json; charset=utf-16le")
    assert body_for_guard("json", wide[:-1], True, "application/json") is UNINSPECTABLE  # odd byte count: no decode
    # a cut (over-cap) wide body is still read as wide text, never as UTF-8 garbage
    assert any("169.254.169.254" in v for v in body_for_guard("json", wide[:-1], False, "application/json"))
    # forms: the declared charset; a high-byte escape under a non-UTF-8 charset decodes two ways
    assert {"a": "1", "b": "x"} in body_for_guard("form", b"a=1&b=x", True, "application/x-www-form-urlencoded; charset=iso-8859-1")
    assert body_for_guard("form", b"a=%A0", True, "application/x-www-form-urlencoded; charset=iso-8859-1") is UNINSPECTABLE
    assert body_for_guard("form", "u=http://169.254.169.254/".encode("utf-16-le"), True,
                          "application/x-www-form-urlencoded; charset=utf-16") is not UNINSPECTABLE
    # a repeated charset parameter (Django keeps the last one): every reading is a view
    ebc = ATTACK.encode("cp037")
    ct2 = "application/json; charset=utf-8; charset=cp037"
    assert json.loads(ATTACK) in body_for_guard("json", ebc, True, ct2)
    blocked = run_asgi(create_guard(mode="block", hints=False).asgi(echo_app), path=b"/fetch", method="POST",
                       headers=[("content-type", ct2)], body=ebc)
    assert _status(blocked) == 403
    assert "q=1'" in body_for_guard("form", b"q=1+ACc-", True, "application/x-www-form-urlencoded; charset=utf-8; charset=utf-7")
    assert {"a": "hello"} in body_for_guard("json", ok, True, "application/json; charset=utf-8; charset=UTF-8")
    # plain UTF-8 bodies are unchanged
    assert {"a": 1} in body_for_guard("json", b'\xef\xbb\xbf{"a":1}', True, "application/json")
    assert {"a": "é"} in body_for_guard("form", b"a=%C3%A9", True, "application/x-www-form-urlencoded")


@pytest.mark.parametrize("body,ct", [
    (b"amount=10&amount=-5", "application/x-www-form-urlencoded"),
    (b"amount=%5D&amount=-5", "application/x-www-form-urlencoded"),
    (b'{"amount":["10","-5"]}', "application/json"),
    (b'{"amount":[10, -5]}', "application/json"),
])
def test_repeated_keys_negative_amount(body, ct):
    blocked = run_asgi(create_guard(mode="block", hints=False).asgi(echo_app), path=b"/api/pay", method="POST",
                       headers=[("content-type", ct)], body=body)
    assert _status(blocked) == 403
    d = create_guard(hints=False).decide({"method": "POST", "url": "/api/pay", "headers": {}, "ip": "203.0.113.5",
                                          "views": body_for_guard("form" if "form" in ct else "json", body, True, ct)})
    assert d["rule"] == "money.negative-amount"


def test_repeated_keys_positive_amount_passes():
    for body in (b"amount=10&amount=5", b"amount=x-5&amount=3"):
        d = create_guard(hints=False).decide({"method": "POST", "url": "/api/pay", "headers": {}, "ip": "203.0.113.5",
                                              "views": body_for_guard("form", body, True, "application/x-www-form-urlencoded")})
        assert d["rule"] is None
