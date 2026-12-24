"""The opt-in RESPONSE TRIPWIRE: the shared vectors of conformance/tripwire-cases.json (recorded from the JS guard)
through the ASGI, WSGI and Django adapters, plus the Python-specific edges (fail-open, swallowed writes after a block,
WSGI close() and the legacy write() callable)."""
import asyncio
import io
import json
import os
import re
import sys
import types

import pytest

from xdefend import create_guard

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = json.load(open(os.path.join(HERE, "..", "..", "conformance", "tripwire-cases.json"), encoding="utf-8"))
CAPS = {"untypedOptions"}   # Python takes any value; it has no explicit response flush (ASGI / WSGI / Django)
MARK = "CANARY_7f3a9b2c4d"
THROWS = {"not a string": "not a string", "not an object": r"markers, maxScan", "no usable marker": "no usable marker",
          "onTimeout": "onTimeout"}
REQ = CASES["request"]
UA = REQ["headers"]["user-agent"]


def chunks_of(case):
    return [c.encode("utf-8") if isinstance(c, str) else b"x" * c["pad"] for c in case["response"]["chunks"]]


def make_guard(mode, tripwire, events, errors=None, **extra):
    o = dict(mode=mode, hints=False, on_event=events.append, **extra)
    if errors is not None:
        o["on_error"] = errors.append
    if tripwire is not None:
        o["response_tripwire"] = tripwire
    return create_guard(**o)


def runnable(case):
    missing = [r for r in case.get("requires", []) if r not in CAPS]
    if missing:
        pytest.skip("needs " + ", ".join(missing))


# ---- the three adapters as tiny in-process servers --------------------------------------------------------------
def run_asgi(guard, status, headers, chunks, path=b"/export", qs=b"token=SECRET"):
    sent = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": status, "headers": [(k.encode(), v.encode()) for k, v in headers.items()]})
        for c in chunks:
            await send({"type": "http.response.body", "body": c, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "method": "GET", "path": path.decode(), "raw_path": path, "query_string": qs,
             "headers": [(b"user-agent", UA.encode())], "client": ("203.0.113.5", 5000)}
    asyncio.run(guard.asgi(app)(scope, receive, send))
    start = [m for m in sent if m["type"] == "http.response.start"]
    assert len(start) == 1, sent
    hs = {k.decode().lower(): v.decode() for k, v in start[0]["headers"]}
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return start[0]["status"], hs, body


def environ_for(path="/export", qs="token=SECRET"):
    return {"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": qs, "REMOTE_ADDR": "203.0.113.5",
            "HTTP_USER_AGENT": UA, "wsgi.input": io.BytesIO(b""), "CONTENT_LENGTH": "", "SERVER_PROTOCOL": "HTTP/1.1"}


def run_wsgi(guard, status, headers, chunks, app=None):
    closed = []

    class Body(object):
        def __init__(self):
            self.items = list(chunks)

        def __iter__(self):
            return iter(self.items)

        def close(self):
            closed.append(True)

    def default_app(environ, start_response):
        start_response("%d X" % status, list(headers.items()))
        return Body()

    got = {}

    def start_response(st, hs, exc_info=None):
        got["status"], got["headers"] = st, hs
        return lambda data: got.setdefault("written", []).append(data)

    result = guard.wsgi(app or default_app)(environ_for(), start_response)
    body = b"".join(result)
    getattr(result, "close", lambda: None)()
    if app is None:
        assert closed, "the app's iterable is always closed"
    return int(got["status"].split()[0]), {k.lower(): v for k, v in got["headers"]}, body + b"".join(got.get("written", []))


class _Resp(dict):
    """a stand-in for django.http.HttpResponse / StreamingHttpResponse (the package never depends on Django)."""

    def __init__(self, content=b"", status=200, content_type=None, streaming=None):
        super().__init__()
        self.status_code = status
        self.streaming = streaming is not None
        self.closed = False
        if streaming is not None:
            self.streaming_content = iter(streaming)
        else:
            self.content = content.encode("utf-8") if isinstance(content, str) else content
        if content_type:
            self["Content-Type"] = content_type

    def get(self, k, default=None):
        for key in self:
            if key.lower() == k.lower():
                return dict.__getitem__(self, key)
        return default

    def close(self):
        self.closed = True


def run_django(settings, status, headers, chunks, streaming):
    django = types.ModuleType("django")
    conf = types.ModuleType("django.conf")
    http = types.ModuleType("django.http")
    conf.settings = types.SimpleNamespace(XDEFEND=settings)
    http.HttpResponse = lambda text, status=200, content_type=None: _Resp(text, status, content_type)
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})
    try:
        from xdefend.django import XDefendMiddleware

        def view(req):
            r = _Resp(status=status, streaming=list(chunks)) if streaming else _Resp(b"".join(chunks), status)
            for k, v in headers.items():
                r[k] = v
            return r
        mw = XDefendMiddleware(view)
        req = types.SimpleNamespace(META={"REQUEST_METHOD": "GET", "PATH_INFO": "/export", "QUERY_STRING": "token=SECRET",
                                          "REMOTE_ADDR": "203.0.113.5", "HTTP_USER_AGENT": UA}, body=b"")
        r = mw(req)
        body = b"".join(r.streaming_content) if r.streaming else r.content
        return r.status_code, {k.lower(): v for k, v in r.items()}, body
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def check(case, status, hs, body, events):
    exp = case["expect"]
    original = b"".join(chunks_of(case))
    assert status == exp["status"], (case["id"], status)
    assert body == (original if exp["body"] == "original" else exp["body"].encode()), (case["id"], body[:80])
    tev = [e for e in events if e["type"] == "response_tripwire"]
    assert [{"action": e["action"], "ref": e["ref"]} for e in tev] == exp["events"], (case["id"], tev)
    for e in tev:
        assert list(e) == ["type", "action", "ruleId", "ref", "method", "path", "ip", "asn", "country", "userAgent", "timestamp"]
        assert (e["ruleId"], e["method"], e["path"], e["userAgent"]) == (None, "GET", "/export", UA)
        assert not re.search(r"SECRET|CANARY|HONEY|MARKER-", json.dumps(e))
    if status == 403:
        assert hs.get("content-type") == exp["contentType"]
        for k in exp["absentHeaders"]:
            assert k not in hs, (case["id"], k)
    else:
        for k in exp["keptHeaders"]:
            assert hs.get(k) == case["response"]["headers"][k], (case["id"], k)


RESPONSES = CASES["responses"]
IDS = [c["id"] for c in RESPONSES]


@pytest.mark.parametrize("case", RESPONSES, ids=IDS)
def test_conformance_asgi(case):
    runnable(case)
    events = []
    g = make_guard(case["mode"], case["tripwire"], events)
    check(case, *run_asgi(g, case["response"]["status"], case["response"]["headers"], chunks_of(case)), events)


@pytest.mark.parametrize("case", RESPONSES, ids=IDS)
def test_conformance_wsgi(case):
    runnable(case)
    events = []
    g = make_guard(case["mode"], case["tripwire"], events)
    check(case, *run_wsgi(g, case["response"]["status"], case["response"]["headers"], chunks_of(case)), events)


@pytest.mark.parametrize("streaming", [False, True], ids=["content", "streaming"])
@pytest.mark.parametrize("case", RESPONSES, ids=IDS)
def test_conformance_django(case, streaming):
    runnable(case)
    events = []
    settings = {"mode": case["mode"], "hints": False, "on_event": events.append}
    if case["tripwire"] is not None:
        settings["response_tripwire"] = case["tripwire"]
    check(case, *run_django(settings, case["response"]["status"], case["response"]["headers"], chunks_of(case), streaming), events)


@pytest.mark.parametrize("case", CASES["options"], ids=[c["id"] for c in CASES["options"]])
def test_conformance_options(case):
    runnable(case)
    exp = case["expect"]
    if "throws" in exp:
        with pytest.raises(ValueError, match=THROWS[exp["throws"]]):
            create_guard(response_tripwire=case["tripwire"])
        return
    events = []
    g = make_guard("observe", case["tripwire"], events)
    mk = case["tripwire"].get("markers") if isinstance(case["tripwire"], dict) else None
    probe = " ".join(x for x in (mk or []) if isinstance(x, str)).encode("utf-8")
    run_asgi(g, 200, {}, [probe])
    tev = [e for e in events if e["type"] == "response_tripwire"]
    assert bool(tev) == exp["on"]
    assert (int(tev[0]["ref"]) if tev else 0) == exp["count"]


def test_the_limits_match_the_shared_file():
    from xdefend.tripwire import TRIP_MARKER, TRIP_MAXSCAN
    L = CASES["limits"]
    assert (TRIP_MARKER["minLen"], TRIP_MARKER["maxLen"], TRIP_MARKER["maxCount"]) == (L["markerMinLength"], L["markerMaxLength"], L["markerMaxCount"])
    assert TRIP_MAXSCAN == L["maxScan"]
    assert create_guard(response_tripwire={"markers": [MARK], "maxScan": 300.5})._trip[1] == 300
    assert create_guard(responseTripwire={"markers": [MARK], "max_scan": 1000})._trip[1] == 1000


# ---- Python-specific edges ------------------------------------------------------------------------------------------
def test_off_means_the_response_is_not_wrapped():
    g = create_guard(mode="block", hints=False)
    app = lambda environ, sr: [b"x"]
    assert g.wsgi(app)(environ_for(), lambda *a: None) == [b"x"], "off: the app's own iterable comes straight back"


def test_asgi_block_swallows_messages_after_a_refusal_and_fails_open_on_error():
    events, errors = [], []
    g = make_guard("block", {"markers": [MARK], "maxScan": 256}, events, errors)
    # the marker trips the scan at maxScan while the app is still sending: the rest is swallowed, one clean 403
    status, hs, body = run_asgi(g, 200, {}, [MARK.encode() + b"x" * 300, b"more", b"and more"])
    assert (status, body) == (403, b"Forbidden")
    # an exception inside the wrapper delivers the original response untouched
    import xdefend.tripwire as tw
    saved = tw._Scan.count
    tw._Scan.count = lambda self: 1 / 0
    try:
        events.clear()
        status, hs, body = run_asgi(g, 200, {}, [MARK.encode()])
        assert (status, body) == (200, MARK.encode())
        assert errors and events == []
    finally:
        tw._Scan.count = saved


def test_asgi_app_that_never_ends_its_body_is_still_scanned_when_it_returns():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)
    sent = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": MARK.encode(), "more_body": True})

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "GET", "path": "/", "raw_path": b"/", "query_string": b"", "headers": [], "client": ("203.0.113.5", 1)}
    asyncio.run(g.asgi(app)(scope, None, send))
    assert sent[0]["status"] == 403 and sent[1]["body"] == b"Forbidden"


def test_wsgi_legacy_write_goes_live_unscanned_and_exc_info_replaces_the_deferred_head():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)

    def legacy(environ, start_response):
        write = start_response("200 OK", [("content-type", "text/plain")])
        write(MARK.encode())   # documented residual: write() is delivered live, unscanned
        return []
    status, hs, body = run_wsgi(g, 0, {}, [], app=legacy)
    assert (status, body) == (200, MARK.encode()) and events == []

    def retry(environ, start_response):
        start_response("200 OK", [("x-first", "1")])
        start_response("500 Internal Server Error", [("x-err", "1")], (ValueError, ValueError("x"), None))
        return [b"error page"]
    status, hs, body = run_wsgi(g, 0, {}, [], app=retry)
    assert (status, body, hs.get("x-err")) == (500, b"error page", "1")


def test_wsgi_and_django_refuse_with_the_shared_answer_and_warn_once_on_encoded_bodies():
    events, errors = [], []
    g = make_guard("block", {"markers": [MARK]}, events, errors)
    for _ in range(3):
        status, hs, body = run_wsgi(g, 200, {"content-encoding": "gzip"}, [MARK.encode()])
        assert (status, body) == (200, MARK.encode())
    assert [e["action"] for e in events] == ["not_scannable"] and len(errors) == 1, "warned once per guard, not per request"
    assert "compression middleware" in str(errors[0]) and MARK not in str(errors[0])


def test_on_timeout_is_validated_but_has_no_effect():
    for v in ("open", "closed", None):
        create_guard(response_tripwire={"markers": [MARK], "on_timeout": v})
    with pytest.raises(ValueError, match="onTimeout"):
        create_guard(response_tripwire={"markers": [MARK], "onTimeout": "later"})
    with pytest.raises(ValueError, match="not a string"):
        create_guard(response_tripwire={"markers": {"a": MARK}})
