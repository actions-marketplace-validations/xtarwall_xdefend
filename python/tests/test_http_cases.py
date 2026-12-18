"""conformance/http-cases.json: whole HTTP requests through the ASGI and WSGI adapters (every case, express- and
policy-defined) give the shared answers: block = the status the client gets, observe = whether a rule is reported."""
import asyncio
import base64
import io
import json
import os

import pytest

from xdefend import create_guard
from conftest import REPO

PATH = os.path.join(REPO, "conformance", "http-cases.json")
pytestmark = pytest.mark.skipif(not os.path.exists(PATH), reason="conformance/http-cases.json is in the repo, not the package")


def _cases():
    if not os.path.exists(PATH):
        return []
    with open(PATH, encoding="utf-8") as f:
        return json.load(f)["cases"]


# the capabilities this port's adapter advertises; a case requiring one it does not is skipped (see conformance/README.md).
# disableRules: this runner builds a fresh guard per case, so a case's options (including `disable`) reach the guard.
CAPS = {"strictUploads", "disableRules"}


def _guard(mode, opts=None):
    g = create_guard(mode=mode, hints=False, **(opts or {}))
    seen = []
    real = g.decide

    def spy(info, *a, **k):
        d = real(info, *a, **k)
        seen.append(d)
        return d
    g.decide = spy
    return g, seen


def _split(target):
    path, _, qs = target.partition("?")
    return path, qs


def run_asgi(g, c, body):
    sent = []
    msgs = [{"type": "http.request", "body": body[i:i + 65536], "more_body": i + 65536 < len(body)} for i in range(0, max(len(body), 1), 65536)]
    got = []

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

    path, qs = _split(c["target"])
    scope = {"type": "http", "method": c["method"], "path": path, "raw_path": path.encode("latin-1"), "query_string": qs.encode("latin-1"),
             "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in c["headers"]], "client": ("203.0.113.9", 5000)}
    asyncio.run(g.asgi(app)(scope, receive, send))
    status = sent[0]["status"]
    if status == 200:
        assert b"".join(got) == body, c["id"] + ": the app got the body unchanged"
    return status


def run_wsgi(g, c, body):
    env = {"REQUEST_METHOD": c["method"], "RAW_URI": c["target"], "REMOTE_ADDR": "203.0.113.9", "SCRIPT_NAME": "", "wsgi.input": io.BytesIO(body)}
    if c.get("chunked"):
        env["wsgi.input_terminated"] = True  # the server unchunked it (gunicorn, waitress)
    env["PATH_INFO"], env["QUERY_STRING"] = _split(c["target"])
    for k, v in c["headers"]:
        k2 = k.upper().replace("-", "_")
        key = k2 if k2 in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + k2
        env[key] = env[key] + "," + v if key in env and key.startswith("HTTP_") else v
    got = []

    def app(environ, start_response):
        got.append(environ["wsgi.input"].read())
        start_response("200 OK", [])
        return [b"ok"]
    status = []
    b"".join(g.wsgi(app)(env, lambda s, h: status.append(s)))
    if status[0].startswith("200"):
        assert got == [body], c["id"] + ": the app got the body unchanged"
    return int(status[0][:3])


@pytest.mark.parametrize("server", ["asgi", "wsgi"])
@pytest.mark.parametrize("c", _cases(), ids=lambda c: c["id"])
def test_http_case(c, server):
    req = c.get("requires") or []
    missing = [r for r in req if r not in CAPS]
    if missing:
        pytest.skip("requires capability not advertised: " + ", ".join(missing))
    opts = c.get("options") or {}
    body = base64.b64decode(c.get("body64", ""))
    run = run_asgi if server == "asgi" else run_wsgi
    g, _ = _guard("block", opts)
    assert run(g, c, body) == c["block"], "%s block (%s)" % (c["id"], c["about"])
    g, seen = _guard("observe", opts)
    assert run(g, c, body) == 200
    assert bool(seen and seen[0]["rule"]) == c["observe"], "%s observe (%s): %r" % (c["id"], c["about"], seen)
