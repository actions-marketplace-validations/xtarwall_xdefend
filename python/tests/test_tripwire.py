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
CAPS = {"untypedOptions", "charset", "partial", "bom", "offload"}   # bom: a leading BOM wins over the declared charset; offload: X-Accel-Redirect & co (RF-2 tests); Python takes any value; it has no explicit response flush (ASGI / WSGI / Django)
# Python runs the STRICT (never silent) answers where a case has them: a block-mode event stream is still counted
MARK = "CANARY_7f3a9b2c4d"
THROWS = {"not a string": "not a string", "not an object": r"markers, maxScan", "no usable marker": "no usable marker",
          "onTimeout": "onTimeout"}
REQ = CASES["request"]
UA = REQ["headers"]["user-agent"]


def chunks_of(case):
    return [c.encode("utf-8") if isinstance(c, str) else bytes.fromhex(c["hex"]) if "hex" in c else b"x" * c["pad"]
            for c in case["response"]["chunks"]]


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


class ImproperlyConfigured(Exception):
    pass


class fake_django(object):
    """sys.modules stand-ins for django.conf / django.http / django.core.exceptions."""

    def __init__(self, settings, middleware=None):
        self.settings, self.middleware = settings, middleware

    def __enter__(self):
        django = types.ModuleType("django")
        conf = types.ModuleType("django.conf")
        http = types.ModuleType("django.http")
        core = types.ModuleType("django.core")
        exc = types.ModuleType("django.core.exceptions")
        conf.settings = types.SimpleNamespace(XDEFEND=self.settings)
        if self.middleware is not None:
            conf.settings.MIDDLEWARE = self.middleware
        http.HttpResponse = lambda text, status=200, content_type=None: _Resp(text, status, content_type)
        exc.ImproperlyConfigured = ImproperlyConfigured
        mods = {"django": django, "django.conf": conf, "django.http": http, "django.core": core, "django.core.exceptions": exc}
        self.saved = {k: sys.modules.get(k) for k in mods}
        sys.modules.update(mods)
        from xdefend.django import XDefendMiddleware
        return XDefendMiddleware

    def __exit__(self, *a):
        for k, v in self.saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def django_request(**meta):
    m = {"REQUEST_METHOD": "GET", "PATH_INFO": "/export", "QUERY_STRING": "token=SECRET", "REMOTE_ADDR": "203.0.113.5",
         "HTTP_USER_AGENT": UA}
    m.update(meta)
    return types.SimpleNamespace(META=m, body=b"")


def run_django(settings, status, headers, chunks, streaming):
    with fake_django(settings) as XDefendMiddleware:
        def view(req):
            r = _Resp(status=status, streaming=list(chunks)) if streaming else _Resp(b"".join(chunks), status)
            for k, v in headers.items():
                r[k] = v
            return r
        mw = XDefendMiddleware(view)
        r = mw(django_request())
        body = b"".join(r.streaming_content) if r.streaming else r.content
        return r.status_code, {k.lower(): v for k, v in r.items()}, body


def check(case, status, hs, body, events):
    exp = case.get("expectStrict", case["expect"])
    original = b"".join(chunks_of(case))
    assert status == exp["status"], (case["id"], status)
    assert body == (original if exp["body"] == "original" else exp["body"].encode()), (case["id"], body[:80])
    tev = [e for e in events if e["type"] == "response_tripwire"]
    assert [{"action": e["action"], "ref": e["ref"]} for e in tev] == exp["events"], (case["id"], tev)
    for e in tev:
        reason = ["reason"] if e["action"] == "not_scannable" else []   # as guard.js: only a not_scannable event has it
        assert list(e) == ["type", "action", "ruleId", "ref"] + reason + ["method", "path", "ip", "asn", "country", "userAgent", "timestamp"]
        assert e.get("reason") in ((None,) if not reason else ("encoding", "charset", "partial", "offload")), (case["id"], e)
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


def test_wsgi_legacy_write_is_held_and_scanned_and_exc_info_replaces_the_deferred_head():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)

    def legacy(environ, start_response):
        write = start_response("200 OK", [("content-type", "text/plain")])
        write(MARK.encode())   # held and scanned like the iterable (PEP 3333 lets write() buffer)
        write(b"more")         # after the refusal is decided: swallowed
        return []
    status, hs, body = run_wsgi(g, 0, {}, [], app=legacy)
    assert (status, body) == (403, b"Forbidden") and [e["action"] for e in events] == ["blocked"]

    events.clear()

    def clean(environ, start_response):
        write = start_response("200 OK", [("content-type", "text/plain")])
        write(b"hello ")
        return [b"world"]
    assert run_wsgi(g, 0, {}, [], app=clean)[::2] == (200, b"hello world") and events == []

    big = make_guard("block", {"markers": [MARK], "maxScan": 256}, events)

    def past_cap(environ, start_response):   # a write that fills the window goes live; later writes stream
        write = start_response("200 OK", [])
        write(b"x" * 300)
        write(MARK.encode())
        return [b"!"]
    # (run_wsgi returns the iterable's bytes, then what went through the real write())
    assert run_wsgi(big, 0, {}, [], app=past_cap)[::2] == (200, b"!" + b"x" * 300 + MARK.encode())

    def retry(environ, start_response):
        start_response("200 OK", [("x-first", "1")])
        start_response("500 Internal Server Error", [("x-err", "1")], (ValueError, ValueError("x"), None))
        return [b"error page"]
    status, hs, body = run_wsgi(g, 0, {}, [], app=retry)
    assert (status, body, hs.get("x-err")) == (500, b"error page", "1")


def test_not_scannable_is_an_event_every_time_and_on_error_is_warned_once():
    events, errors = [], []
    g = make_guard("block", {"markers": [MARK]}, events, errors)
    for _ in range(3):
        status, hs, body = run_wsgi(g, 200, {"content-encoding": "gzip"}, [MARK.encode()])
        assert (status, body) == (200, MARK.encode())
    assert [e["action"] for e in events] == ["not_scannable"] * 3 and len(errors) == 1, "every response, one warning"
    assert "compression middleware" in str(errors[0]) and MARK not in str(errors[0])
    for e in events:
        assert e["ref"] is None and e["path"] == "/export"


# ---- observe mode: a client that goes away early cannot skip the event (items 2, 6) --------------------------------
def test_observe_records_at_a_full_window_before_the_body_ends():
    for adapter in ("asgi", "wsgi"):
        events = []
        g = make_guard("observe", {"markers": [MARK], "maxScan": 256}, events)
        seen_at = []
        chunks = [MARK.encode() + b"x" * 300, b"tail"]

        if adapter == "asgi":
            async def app(scope, receive, send):
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": chunks[0], "more_body": True})
                seen_at.append(len(events))
                raise ConnectionResetError("client went away")

            async def send(m):
                pass
            scope = {"type": "http", "method": "GET", "path": "/export", "raw_path": b"/export", "query_string": b"",
                     "headers": [], "client": ("203.0.113.5", 1)}
            with pytest.raises(ConnectionResetError):
                asyncio.run(g.asgi(app)(scope, _no_body, send))
        else:
            def app(environ, start_response):
                start_response("200 OK", [])
                return iter(chunks)
            it = iter(g.wsgi(app)(environ_for(), lambda *a: None))
            next(it)
            seen_at.append(len(events))
        assert seen_at == [1] and [e["action"] for e in events] == ["observed"], adapter


def test_observe_records_when_the_server_closes_early_or_the_app_returns_without_ending():
    events = []
    g = make_guard("observe", {"markers": [MARK]}, events)

    def app(environ, start_response):
        start_response("200 OK", [])
        return iter([MARK.encode(), b"rest"])
    result = g.wsgi(app)(environ_for(), lambda *a: None)
    assert next(iter(result)) == MARK.encode()
    result.close()   # the client went away after the first chunk: close() records what was delivered
    assert [e["action"] for e in events] == ["observed"]
    events.clear()
    g.wsgi(app)(environ_for(), lambda *a: None).close()   # closed before a byte was delivered: nothing leaked
    assert events == []

    events.clear()
    sent = []

    async def asgi_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": MARK.encode(), "more_body": True})

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "GET", "path": "/", "raw_path": b"/", "query_string": b"", "headers": [],
             "client": ("203.0.113.5", 1)}
    asyncio.run(g.asgi(asgi_app)(scope, _no_body, send))
    assert [e["action"] for e in events] == ["observed"] and sent[1]["body"] == MARK.encode()

    events.clear()
    gen_closed = []

    def view(req):
        def stream():
            yield MARK.encode()
            yield b"rest"
        r = _Resp(streaming=stream())
        return r
    with fake_django({"mode": "observe", "hints": False, "on_event": events.append, "response_tripwire": {"markers": [MARK]}}) as M:
        r = M(view)(django_request())
        it = r.streaming_content
        next(it)
        it.close()   # Django closes the response on a disconnect
    assert [e["action"] for e in events] == ["observed"]


# ---- ASGI: pathsend / zerocopysend, informational messages (item 3) ------------------------------------------------
async def _no_body():
    return {"type": "http.request", "body": b"", "more_body": False}


def _asgi(g, app, headers=(), extensions=None):
    sent = []

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "GET", "path": "/export", "raw_path": b"/export", "query_string": b"",
             "headers": list(headers), "client": ("203.0.113.5", 1)}
    if extensions is not None:
        scope["extensions"] = extensions
    asyncio.run(g.asgi(app)(scope, _no_body, send))
    return scope, sent


def test_asgi_app_gets_a_scope_without_pathsend_and_zerocopysend():
    seen = {}

    async def app(scope, receive, send):
        seen["ext"] = scope.get("extensions")
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})
    ext = {"http.response.pathsend": {}, "http.response.zerocopysend": {}, "http.response.trailers": {}}
    for mode in ("block", "observe"):
        scope, sent = _asgi(make_guard(mode, {"markers": [MARK]}, []), app, extensions=ext)
        assert seen["ext"] == {"http.response.trailers": {}}, mode
        assert scope["extensions"] is ext and "http.response.pathsend" in ext, "the server's own scope is untouched"


def test_asgi_pathsend_after_the_head_is_decided_first_then_not_scannable():
    for mode in ("block", "observe"):
        events, errors = [], []
        g = make_guard(mode, {"markers": [MARK]}, events, errors)

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.pathsend", "path": "/srv/file"})
        scope, sent = _asgi(g, app)
        assert [m["type"] for m in sent] == ["http.response.start", "http.response.pathsend"], mode
        assert [e["action"] for e in events] == ["not_scannable"] and "pathsend" in str(errors[0]), mode

    events = []
    g = make_guard("block", {"markers": [MARK]}, events)

    async def leaky(scope, receive, send):   # held bytes carry the marker: refused before the file goes out
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": MARK.encode(), "more_body": True})
        await send({"type": "http.response.pathsend", "path": "/srv/file"})
    scope, sent = _asgi(g, leaky)
    assert sent[0]["status"] == 403 and len(sent) == 2 and [e["action"] for e in events] == ["blocked"]


def test_asgi_informational_message_before_the_head_is_forwarded_and_the_body_still_held():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)

    async def app(scope, receive, send):
        await send({"type": "http.response.early_hint", "links": [b"</a.css>; rel=preload"]})
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": MARK.encode()})
    scope, sent = _asgi(g, app)
    assert sent[0]["type"] == "http.response.early_hint" and sent[1]["status"] == 403
    assert [e["action"] for e in events] == ["blocked"]


# ---- block mode: the request the app sees (items 4, 5; lesson 12) -------------------------------------------------
HOSTILE = {"range": "bytes=5-", "if-range": '"etag"', "accept-encoding": "gzip, br", "accept-charset": "utf-16",
           "accept": "text/html;charset=utf-16, */*"}


def test_block_mode_app_sees_no_range_and_identity_encoding_observe_sees_the_request_unchanged():
    for mode in ("block", "observe"):
        seen = {}

        async def app(scope, receive, send):
            seen["asgi"] = {k.decode(): v.decode() for k, v in scope["headers"]}
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
        scope, _ = _asgi(make_guard(mode, {"markers": [MARK]}, []), app,
                         headers=[(k.encode(), v.encode()) for k, v in HOSTILE.items()])
        assert {k.decode(): v.decode() for k, v in scope["headers"]} == HOSTILE, "the server's scope is untouched"

        def wapp(environ, start_response):
            seen["wsgi"] = {k: environ.get(k) for k in ("HTTP_RANGE", "HTTP_IF_RANGE", "HTTP_ACCEPT_ENCODING",
                                                        "HTTP_ACCEPT_CHARSET", "HTTP_ACCEPT")}
            start_response("200 OK", [])
            return [b"ok"]
        env = environ_for()
        env.update({"HTTP_" + k.upper().replace("-", "_"): v for k, v in HOSTILE.items()})
        b"".join(make_guard(mode, {"markers": [MARK]}, []).wsgi(wapp)(env, lambda *a: None))
        assert env["HTTP_RANGE"] == "bytes=5-" and env["HTTP_ACCEPT_ENCODING"] == "gzip, br"
        if mode == "block":
            assert seen["asgi"] == {"accept": "text/html, */*", "accept-encoding": "identity"}
            assert seen["wsgi"] == {"HTTP_RANGE": None, "HTTP_IF_RANGE": None, "HTTP_ACCEPT_ENCODING": "identity",
                                    "HTTP_ACCEPT_CHARSET": None, "HTTP_ACCEPT": "text/html, */*"}
        else:
            assert seen["asgi"] == HOSTILE
            assert seen["wsgi"]["HTTP_RANGE"] == "bytes=5-" and seen["wsgi"]["HTTP_ACCEPT_ENCODING"] == "gzip, br"


def test_django_block_mode_view_sees_stripped_meta_and_meta_is_restored_after():
    seen = {}

    def view(req):
        seen["meta"] = {k: req.META.get(k) for k in ("HTTP_RANGE", "HTTP_IF_RANGE", "HTTP_ACCEPT_ENCODING", "HTTP_ACCEPT_CHARSET")}
        seen["headers_cached"] = "headers" in req.__dict__
        return _Resp(b"ok")
    meta = {"HTTP_" + k.upper().replace("-", "_"): v for k, v in HOSTILE.items()}
    req = django_request(**meta)
    req.headers = {"Range": "bytes=5-"}   # an earlier middleware read request.headers (Django caches it)
    with fake_django({"mode": "block", "hints": False, "response_tripwire": {"markers": [MARK]}}) as M:
        M(view)(req)
    assert seen["meta"] == {"HTTP_RANGE": None, "HTTP_IF_RANGE": None, "HTTP_ACCEPT_ENCODING": "identity", "HTTP_ACCEPT_CHARSET": None}
    assert seen["headers_cached"] is False, "the view re-reads headers from the changed META"
    for k, v in meta.items():
        assert req.META[k] == v, k
    assert req.headers == {"Range": "bytes=5-"}
    req2 = django_request()
    with fake_django({"mode": "block", "hints": False, "response_tripwire": {"markers": [MARK]}}) as M:
        M(view)(req2)
    assert "HTTP_ACCEPT_ENCODING" not in req2.META, "a header that was absent is absent again"


# ---- Django middleware order (item 1) ------------------------------------------------------------------------------
def test_django_refuses_to_start_when_gzip_sits_below_xdefend():
    on = {"mode": "block", "hints": False, "response_tripwire": {"markers": [MARK]}}
    bad = ["django.middleware.security.SecurityMiddleware", "xdefend.django.XDefendMiddleware",
           "django.middleware.gzip.GZipMiddleware"]
    good = ["django.middleware.gzip.GZipMiddleware", "xdefend.django.XDefendMiddleware",
            "django.middleware.common.CommonMiddleware"]
    with fake_django(on, bad) as M:
        with pytest.raises(ImproperlyConfigured, match="GZipMiddleware is listed BELOW"):
            M(lambda r: None)
    with fake_django(on, good) as M:
        M(lambda r: None)
    with fake_django({"mode": "block"}, bad) as M:   # the tripwire off: the order does not matter to it
        M(lambda r: None)


# ---- non-UTF-8 response charsets (lesson 12) -----------------------------------------------------------------------
def test_a_marker_in_a_utf16_response_is_found_in_every_adapter():
    body = ("data " + MARK).encode("utf-16")
    ct = {"content-type": "text/plain; charset=UTF-16"}
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)
    assert run_asgi(g, 200, ct, [body])[0] == 403
    assert run_wsgi(g, 200, ct, [body])[0] == 403
    for streaming in (False, True):
        assert run_django({"mode": "block", "hints": False, "on_event": events.append,
                           "response_tripwire": {"markers": [MARK]}}, 200, ct, [body], streaming)[0] == 403
    assert [e["action"] for e in events] == ["blocked"] * 4
    latin = ("x MARK-\u00e9-0001").encode("latin-1")
    events.clear()
    g2 = make_guard("observe", {"markers": ["MARK-\u00e9-0001"]}, events)
    run_asgi(g2, 200, {"content-type": 'text/plain; charset="iso-8859-1"'}, [latin])
    assert [(e["action"], e["ref"]) for e in events] == [("observed", "1")], "the union of both decodes, counted once"


def test_an_undecodable_charset_is_scanned_as_utf8_and_reported_not_scannable():
    events, errors = [], []
    g = make_guard("block", {"markers": [MARK]}, events, errors)
    for cs in ("x-no-such-charset", "rot13"):
        events.clear()
        status, hs, body = run_wsgi(g, 200, {"content-type": "text/plain; charset=" + cs}, [b"clean"])
        assert status == 200 and [e["action"] for e in events] == ["not_scannable"], cs
        events.clear()
        assert run_wsgi(g, 200, {"content-type": "text/plain; charset=" + cs}, [MARK.encode()])[0] == 403, cs
        assert [e["action"] for e in events] == ["blocked"], cs
    assert len([e for e in errors if "charset" in str(e)]) == 1


def test_django_block_streaming_view_that_raises_after_the_marker_is_still_refused():
    events = []

    def view(req):
        def stream():
            yield MARK.encode()
            raise RuntimeError("database timeout mid-export")
        return _Resp(streaming=stream())
    with fake_django({"mode": "block", "hints": False, "on_event": events.append, "response_tripwire": {"markers": [MARK]}}) as M:
        r = M(view)(django_request())
    assert (r.status_code, r.content) == (403, b"Forbidden") and [e["action"] for e in events] == ["blocked"]


def test_asgi_block_body_after_an_unknown_message_is_still_counted():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"clean ", "more_body": True})
        await send({"type": "http.response.x-extension"})
        await send({"type": "http.response.body", "body": MARK.encode()})
    scope, sent = _asgi(g, app)
    assert sent[0]["status"] == 200 and [(e["action"], e["ref"]) for e in events] == [("observed", "1")]


def test_bomless_big_endian_utf16_is_scanned():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)
    assert run_wsgi(g, 200, {"content-type": "text/plain; charset=utf-16"}, [("x " + MARK).encode("utf-16-be")])[0] == 403


def test_django_async_streaming_and_block_sse_are_never_silent():
    events = []

    def view(req):
        r = _Resp(streaming=[MARK.encode()])
        r.is_async = True
        return r
    with fake_django({"mode": "block", "hints": False, "on_event": events.append, "response_tripwire": {"markers": [MARK]}}) as M:
        M(view)(django_request())
    assert [e["action"] for e in events] == ["not_scannable"]


def test_on_timeout_is_validated_but_has_no_effect():
    for v in ("open", "closed", None):
        create_guard(response_tripwire={"markers": [MARK], "on_timeout": v})
    with pytest.raises(ValueError, match="onTimeout"):
        create_guard(response_tripwire={"markers": [MARK], "onTimeout": "later"})
    with pytest.raises(ValueError, match="not a string"):
        create_guard(response_tripwire={"markers": {"a": MARK}})


# ---- FIN-D (FIX-LIST-XDB 17): a 206 / Content-Range body is a partial reading ---------------------------------------
def _trip(events):
    return [(e["action"], e["ref"], e.get("reason")) for e in events if e["type"] == "response_tripwire"]


@pytest.mark.parametrize("mode", ["block", "observe"])
def test_partial_206_or_content_range_is_flagged_once_in_every_adapter(mode):
    cases = [(206, {}), (200, {"content-range": "bytes 0-9/100"}), (206, {"content-range": "bytes 0-9/100"})]
    for status, headers in cases:
        for adapter in ("asgi", "wsgi", "django-content", "django-streaming"):
            events, errors = [], []
            chunks = [b"01234", b"56789"]
            if adapter.startswith("django"):
                settings = {"mode": mode, "hints": False, "on_event": events.append, "on_error": errors.append,
                            "response_tripwire": {"markers": [MARK]}}
                got = run_django(settings, status, headers, chunks, adapter.endswith("streaming"))
            else:
                g = make_guard(mode, {"markers": [MARK]}, events, errors)
                got = (run_asgi if adapter == "asgi" else run_wsgi)(g, status, headers, chunks)
            assert got[0] == status and got[2] == b"0123456789", (adapter, status, headers)
            assert _trip(events) == [("not_scannable", None, "partial")], (adapter, status, headers, events)
            assert len(errors) == 1 and "partial" in str(errors[0]) and MARK not in str(errors[0])


@pytest.mark.parametrize("mode", ["block", "observe"])
def test_partial_hit_still_decides_and_charset_wins_and_empty_says_nothing(mode):
    events = []
    g = make_guard(mode, {"markers": [MARK]}, events)
    # a marker in the range: a normal hit (refused / observed), never a partial event
    status, hs, body = run_wsgi(g, 206, {"content-range": "bytes 0-16/100"}, [MARK.encode()])
    assert _trip(events) == [("blocked" if mode == "block" else "observed", "1", None)]
    assert status == (403 if mode == "block" else 206)
    # an undecodable charset on a 206 wins over partial (as guard.js): one event, reason charset
    events.clear()
    run_asgi(g, 206, {"content-type": "text/plain; charset=x-no-such-charset"}, [b"plain bytes"])
    assert _trip(events) == [("not_scannable", None, "charset")]
    # an empty 206 body: nothing was read, nothing to say
    events.clear()
    run_asgi(g, 206, {"content-range": "bytes */100"}, [])
    assert events == []
    # every such response gets its own event; on_error stays once per guard per reason
    events.clear()
    for _ in range(3):
        run_asgi(g, 206, {}, [b"abc"])
    assert _trip(events) == [("not_scannable", None, "partial")] * 3


def test_python_only_not_scannable_reasons_are_named():
    events = []
    g = make_guard("block", {"markers": [MARK]}, events)
    run_wsgi(g, 200, {"content-encoding": "br"}, [b"x"])
    assert _trip(events) == [("not_scannable", None, "encoding")]
    events.clear()

    def view(req):
        r = _Resp(streaming=[b"x"])
        r.is_async = True
        return r
    # block mode under a SYNC chain (WSGI): an async stream cannot be held (XD021: the async chain holds it)
    with fake_django({"mode": "block", "hints": False, "on_event": events.append, "response_tripwire": {"markers": [MARK]}}) as M:
        M(view)(django_request())
    assert _trip(events) == [("not_scannable", None, "async")]


# ---- RF-2 (REVIEW-XD-PR47): BOM sniff, offload headers, Django decide() failure -------------------------------------
def _every_adapter(settings_mode, status, headers, chunks, events, errors=None):
    """(adapter, (status, headers, body)) for ASGI, WSGI, Django content and Django streaming."""
    out = []
    for adapter in ("asgi", "wsgi", "django-content", "django-streaming"):
        del events[:]
        if errors is not None:
            del errors[:]
        if adapter.startswith("django"):
            settings = {"mode": settings_mode, "hints": False, "on_event": events.append,
                        "response_tripwire": {"markers": [MARK]}}
            if errors is not None:
                settings["on_error"] = errors.append
            got = run_django(settings, status, headers, chunks, adapter.endswith("streaming"))
        else:
            g = make_guard(settings_mode, {"markers": [MARK]}, events, errors)
            got = (run_asgi if adapter == "asgi" else run_wsgi)(g, status, headers, list(chunks))
        out.append((adapter, got, list(events)))
    return out


BOM_BODIES = [
    ("utf-16le", b"\xff\xfe" + ("<p>" + MARK + "</p>").encode("utf-16-le")),
    ("utf-16be", b"\xfe\xff" + ("<p>" + MARK + "</p>").encode("utf-16-be")),
    ("utf-32le", b"\xff\xfe\x00\x00" + ("<p>" + MARK + "</p>").encode("utf-32-le")),
    ("utf-32be", b"\x00\x00\xfe\xff" + ("<p>" + MARK + "</p>").encode("utf-32-be")),
]


@pytest.mark.parametrize("label", ["text/html; charset=utf-8", "text/html", "text/html; charset=iso-8859-1"])
@pytest.mark.parametrize("name,body", BOM_BODIES)
def test_a_bom_overrides_the_declared_charset_in_every_adapter(label, name, body):
    events = []
    for adapter, (status, hs, got), evs in _every_adapter("block", 200, {"content-type": label}, [body], events):
        assert status == 403 and MARK.encode() not in got, (adapter, name, label)
        assert _trip(evs) == [("blocked", "1", None)], (adapter, name, label, evs)
    for adapter, (status, hs, got), evs in _every_adapter("observe", 200, {"content-type": label}, [body], events):
        assert status == 200 and got == body, (adapter, name)
        assert _trip(evs) == [("observed", "1", None)], (adapter, name, label, evs)


def test_bom_sniff_is_only_a_leading_bom_and_clean_bom_bodies_pass():
    from xdefend.tripwire import scan_count
    assert scan_count(b"\xff\xfe" + "clean page".encode("utf-16-le"), 4096, [MARK], None) == 0
    assert scan_count(b"x\xff\xfe" + MARK.encode("utf-16-le"), 4096, [MARK], None) == 0   # not at the start: no BOM
    assert scan_count(b"\xef\xbb\xbf" + MARK.encode(), 4096, [MARK], None) == 1           # UTF-8 BOM: the UTF-8 reading
    events = []
    clean = b"\xff\xfe" + "<p>nothing here</p>".encode("utf-16-le")
    for adapter, (status, hs, got), evs in _every_adapter("block", 200, {"content-type": "text/html"}, [clean], events):
        assert status == 200 and got == clean and _trip(evs) == [], (adapter, evs)


@pytest.mark.parametrize("header", ["X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File"])
@pytest.mark.parametrize("mode", ["block", "observe"])
def test_an_offload_header_is_not_scannable_offload_every_time(header, mode):
    events, errors = [], []
    for _ in range(2):
        for adapter, (status, hs, got), evs in _every_adapter(mode, 200, {header: "/protected/report.pdf"}, [], events, errors):
            assert status == 200 and got == b"", (adapter, header)
            assert _trip(evs) == [("not_scannable", None, "offload")], (adapter, header, evs)
            assert len(errors) == 1 and header.lower() in str(errors[0]).lower(), (adapter, errors)
            assert "/protected" not in str(errors[0])


@pytest.mark.parametrize("mode", ["block", "observe"])
def test_an_offload_response_with_a_marked_body_is_still_scanned(mode):
    events = []
    for adapter, (status, hs, got), evs in _every_adapter(mode, 200, {"x-sendfile": "/f"}, [b"x " + MARK.encode()], events):
        if mode == "block":   # refused: never reaches the front server, only the blocked event (as guard.js)
            assert status == 403 and _trip(evs) == [("blocked", "1", None)], (adapter, evs)
        else:
            assert status == 200 and sorted(_trip(evs), key=str) == sorted(
                [("not_scannable", None, "offload"), ("observed", "1", None)], key=str), (adapter, evs)
    # an empty offload header value is not an offload
    for adapter, (status, hs, got), evs in _every_adapter(mode, 200, {"x-accel-redirect": "  "}, [b"ok"], events):
        assert _trip(evs) == [], (adapter, evs)


def test_django_still_scans_the_response_when_decide_raises():
    events, errors = [], []

    def view(req):
        return _Resp(b"leak " + MARK.encode())
    with fake_django({"mode": "block", "hints": False, "on_event": events.append, "on_error": errors.append,
                      "response_tripwire": {"markers": [MARK]}}) as M:
        mw = M(view)

        def boom(info):
            raise RuntimeError("decide failed")
        mw.guard.decide = boom
        r = mw(django_request())
    assert r.status_code == 403, "fail open on the guard, never on the tripwire"
    assert _trip(events) == [("blocked", "1", None)]
    assert any("decide failed" in str(e) for e in errors)


# ---- FIX-LIST-XDB #19: a failed body read never skips the response tripwire ---------------------------------------
class _Broken(object):
    def read(self, *a):
        raise OSError("client reset mid-body")

    def readline(self, *a):
        raise OSError("client reset mid-body")


_MP_HEAD = {"CONTENT_TYPE": "multipart/form-data; boundary=xx", "CONTENT_LENGTH": "120"}


def test_a_read_all_that_raises_still_runs_the_tripwire_in_wsgi_and_django():
    for mode, want in (("block", 403), ("observe", 200)):
        events, errors = [], []
        g = make_guard(mode, {"markers": [MARK]}, events, errors)

        def app(environ, start_response):
            start_response("200 OK", [("content-type", "text/plain")])
            return [b"leak " + MARK.encode()]
        env = environ_for()
        env.update(_MP_HEAD, REQUEST_METHOD="POST", **{"wsgi.input": _Broken()})
        got = {}
        body = b"".join(g.wsgi(app)(env, lambda st, hs, exc_info=None: got.setdefault("st", st)))
        assert int(got["st"].split()[0]) == want, (mode, got, body)
        assert _trip(events) == [("blocked" if mode == "block" else "observed", "1", None)], (mode, events)
        assert any("client reset" in str(e) for e in errors), errors

        events.clear()
        errors.clear()
        with fake_django({"mode": mode, "hints": False, "on_event": events.append, "on_error": errors.append,
                          "response_tripwire": {"markers": [MARK]}}) as M:
            req = django_request(REQUEST_METHOD="POST", **_MP_HEAD)
            req._stream = _Broken()
            r = M(lambda req: _Resp(b"leak " + MARK.encode()))(req)
        assert r.status_code == want, (mode, r.status_code)
        assert _trip(events) == [("blocked" if mode == "block" else "observed", "1", None)], (mode, events)
        assert any("client reset" in str(e) for e in errors), errors


def test_a_read_all_that_raises_marks_the_body_unscanned_for_strict_uploads():
    from xdefend.adapters import info_from_environ
    errors = []
    g = make_guard("block", None, [], errors, strict_uploads=True)

    def read_all(scan):
        raise OSError("boom")
    env = dict(environ_for(), REQUEST_METHOD="POST", **_MP_HEAD)
    info = info_from_environ(g, env, None, read_all)
    assert info["method"] == "POST" and info["ip"] == "203.0.113.5" and info.get("unread") == "unscanned"
    assert g.decide(info)["respond"]["status"] == 403
    assert any("boom" in str(e) for e in errors)
    # a plain body whose read_body raises: reported, left uninspected (fail open), the info kept
    del errors[:]
    env = dict(environ_for(), REQUEST_METHOD="POST", CONTENT_TYPE="application/json", CONTENT_LENGTH="10")
    info = info_from_environ(g, env, lambda cap: (_ for _ in ()).throw(OSError("boom2")), None)
    assert info["method"] == "POST" and "unread" not in info and not g.decide(info)["respond"]
    assert any("boom2" in str(e) for e in errors)


def test_the_tripwire_runs_with_a_fallback_info_when_request_info_fails(monkeypatch):
    import xdefend.adapters as A

    def boom(*a, **k):
        raise RuntimeError("info failed")
    monkeypatch.setattr(A, "source_ip", boom)
    for adapter, (status, hs, got), evs in _every_adapter("block", 200, {"content-type": "text/plain"}, [MARK.encode()], []):
        assert status == 403, adapter
        assert _trip(evs) == [("blocked", "1", None)], (adapter, evs)
        ev = [e for e in evs if e["type"] == "response_tripwire"][0]
        assert ev["method"] == "GET" and ev["path"] == "/export" and "SECRET" not in json.dumps(ev), (adapter, ev)
        # WSGI / Django: the fallback info's peer IP; ASGI keeps its partly built info (the IP step failed: no IP)
        assert ev["ip"] in ("203.0.113.5", None) and ev["userAgent"] == UA, (adapter, ev)


# ---- FIX-LIST-XDB #24: an alternate charset that fails to decode keeps the UTF-8 reading ---------------------------
def _picky_codec(name):
    import codecs

    def search(n):
        if n != name:
            return None

        def decode(data, errors="strict"):
            if len(data) > 2:
                raise RuntimeError("picky codec cannot decode this")
            return bytes(data).decode("latin-1"), len(data)
        return codecs.CodecInfo(lambda s, errors="strict": (s.encode("latin-1"), len(s)), decode, name=name)
    codecs.register(search)


def test_response_charset_validates_with_the_scans_own_call():
    import codecs
    from xdefend.tripwire import response_charset

    def search(n):
        if n != "xdf_rejects_data":
            return None

        def decode(data, errors="strict"):
            if data:
                raise RuntimeError("no")
            return "", 0
        return codecs.CodecInfo(lambda s, errors="strict": (b"", 0), decode, name="xdf_rejects_data")
    codecs.register(search)
    assert response_charset("text/plain; charset=xdf_rejects_data") == (None, "xdf_rejects_data")


def test_an_alt_charset_that_raises_on_the_body_keeps_the_utf8_hit_and_flags_charset():
    from xdefend.tripwire import scan_count, response_charset
    _picky_codec("xdf_picky")
    assert response_charset("text/plain; charset=xdf_picky") == ("xdf_picky", "")
    assert scan_count(b"leak " + MARK.encode(), 4096, [MARK], "xdf_picky") == 1, "the UTF-8 hit is kept"
    events, errors = [], []
    g = make_guard("block", {"markers": [MARK]}, events, errors)
    status, hs, body = run_wsgi(g, 200, {"content-type": "text/plain; charset=xdf_picky"}, [b"leak " + MARK.encode()])
    assert status == 403 and _trip(events) == [("blocked", "1", None)]
    events.clear()
    status, hs, body = run_wsgi(g, 200, {"content-type": "text/plain; charset=xdf_picky"}, [b"a clean page"])
    assert status == 200 and _trip(events) == [("not_scannable", None, "charset")], events


# ---- XD021: Django async (ASGI) streaming responses are held / counted, never passed unscanned ----------------------
async def _agen(chunks, fail=None):
    for c in chunks:
        yield c
    if fail is not None:
        raise fail


def _async_stream_resp(chunks, content_type="text/plain", fail=None):
    r = _Resp(streaming=[])
    r.streaming_content = _agen(chunks, fail)
    r.is_async = True
    if content_type:
        r["Content-Type"] = content_type
    return r


def _run_async_django(settings, make_resp):
    """the middleware under an ASYNC chain (as Django runs it under ASGI): (status, body, response)."""
    async def view(req):
        return make_resp()

    async def go(M):
        mw = M(view)
        assert mw._async, "an async get_response must put the middleware in async mode"
        r = await mw(django_request())
        if r.streaming:
            body = b""
            async for c in r.streaming_content:
                body += c
        else:
            body = r.content
        return r.status_code, body, r
    with fake_django(settings) as M:
        return asyncio.run(go(M))


def _settings(mode, events, max_scan=None):
    rt = {"markers": [MARK]}
    if max_scan:
        rt["max_scan"] = max_scan
    return {"mode": mode, "hints": False, "on_event": events.append, "response_tripwire": rt}


def test_django_async_stream_block_positive_quiet_and_over_budget():
    events = []
    # positive: the marker split across chunks is held and refused (403, the stream closed)
    status, body, _ = _run_async_django(_settings("block", events), lambda: _async_stream_resp([b"row 1, CANARY", MARK[6:].encode(), b" row 3"]))
    assert (status, body) == (403, b"Forbidden") and _trip(events) == [("blocked", "1", None)]
    # quiet twin: a clean async stream is delivered whole, no event
    events.clear()
    status, body, _ = _run_async_django(_settings("block", events), lambda: _async_stream_resp([b"row 1, ", b"row 2"]))
    assert (status, body) == (200, b"row 1, row 2") and _trip(events) == []
    # over budget: only max_scan bytes are held; a marker past them streams through (never buffered past the budget)
    events.clear()
    status, body, _ = _run_async_django(_settings("block", events, 256), lambda: _async_stream_resp([b"a" * 300, MARK.encode()]))
    assert status == 200 and body == b"a" * 300 + MARK.encode() and _trip(events) == []


def test_django_async_stream_observe_and_block_sse_record_a_delivered_marker():
    events = []
    status, body, _ = _run_async_django(_settings("observe", events), lambda: _async_stream_resp([b"x ", MARK.encode()]))
    assert status == 200 and MARK.encode() in body and _trip(events) == [("observed", "1", None)]
    events.clear()
    status, body, _ = _run_async_django(_settings("block", events), lambda: _async_stream_resp([b"data: " + MARK.encode() + b"\n\n"], "text/event-stream"))
    assert status == 200 and MARK.encode() in body and _trip(events) == [("observed", "1", None)]
    events.clear()
    status, body, _ = _run_async_django(_settings("observe", events), lambda: _async_stream_resp([b"clean"]))
    assert (status, body) == (200, b"clean") and _trip(events) == []


def test_django_async_stream_that_raises_after_the_marker_is_still_refused_and_clean_error_is_delivered():
    events = []
    status, body, _ = _run_async_django(_settings("block", events), lambda: _async_stream_resp([MARK.encode()], fail=RuntimeError("db timeout")))
    assert (status, body) == (403, b"Forbidden") and _trip(events) == [("blocked", "1", None)]
    events.clear()
    with pytest.raises(RuntimeError):
        _run_async_django(_settings("block", events), lambda: _async_stream_resp([b"clean"], fail=RuntimeError("db timeout")))
    assert _trip(events) == []


def test_django_async_chain_keeps_the_other_responses_and_reasons():
    events = []
    # a plain (non-streaming) response under the async chain: the sync rules, unchanged
    status, body, _ = _run_async_django(_settings("block", events), lambda: _Resp("dump " + MARK, content_type="text/plain"))
    assert (status, body) == (403, b"Forbidden") and _trip(events) == [("blocked", "1", None)]
    events.clear()

    def enc():
        r = _async_stream_resp([MARK.encode()])
        r["Content-Encoding"] = "gzip"
        return r
    status, body, _ = _run_async_django(_settings("block", events), enc)
    assert status == 200 and _trip(events) == [("not_scannable", None, "encoding")]
    events.clear()

    def partial():
        r = _async_stream_resp([b"01234"])
        r.status_code = 206
        return r
    status, body, _ = _run_async_django(_settings("block", events), partial)
    assert (status, body) == (206, b"01234") and _trip(events) == [("not_scannable", None, "partial")]
    events.clear()

    def offload():
        r = _async_stream_resp([b"x"])
        r["X-Accel-Redirect"] = "/protected/file"
        return r
    status, body, _ = _run_async_django(_settings("block", events), offload)
    assert status == 200 and _trip(events) == [("not_scannable", None, "offload")]


# ---- XD021B (REVIEW-AUTO-XD021 items 4-5): under ASGI the sync work never runs on the event loop -------------------
class _FakeAsgiref(object):
    """asgiref.sync as Django loads it: sync_to_async(fn, thread_sensitive=True) runs fn in one worker thread."""

    def __init__(self):
        import concurrent.futures
        self.pool = concurrent.futures.ThreadPoolExecutor(1)
        self.flags = []

    def sync_to_async(self, fn, thread_sensitive=True):
        self.flags.append(thread_sensitive)

        async def call(*a, **k):
            import functools
            return await asyncio.get_running_loop().run_in_executor(self.pool, functools.partial(fn, *a, **k))
        return call


def test_django_async_runs_the_request_spool_and_the_sync_stream_scan_off_the_event_loop(monkeypatch):
    import threading
    fake = _FakeAsgiref()
    monkeypatch.setitem(sys.modules, "asgiref.sync", types.SimpleNamespace(sync_to_async=fake.sync_to_async))
    seen = {"body": [], "gen": []}

    class Req(object):
        META = {"REQUEST_METHOD": "POST", "PATH_INFO": "/export", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.5",
                "HTTP_USER_AGENT": UA, "CONTENT_TYPE": "text/plain", "CONTENT_LENGTH": "11"}

        @property
        def body(self):   # item 5: the request half (request.body, the multipart spool, decide()) runs in _before
            seen["body"].append(threading.get_ident())
            return b"hello world"

    def gen(chunks):      # item 4: a SYNC StreamingHttpResponse whose generator may run ORM queries
        for c in chunks:
            seen["gen"].append(threading.get_ident())
            yield c

    def go(settings, chunks):
        async def view(req):
            return _Resp(streaming=gen(chunks), content_type="text/plain")

        async def run(M):
            mw = M(view)
            assert mw._async
            r = await mw(Req())
            return threading.get_ident(), r
        with fake_django(settings) as M:
            loop_thread, r = asyncio.run(run(M))
        body = b"".join(r.streaming_content) if r.streaming else r.content
        return loop_thread, r.status_code, body

    events = []
    loop_thread, status, body = go(_settings("block", events), [b"row 1, ", MARK.encode(), b" row 3"])
    assert (status, body) == (403, b"Forbidden") and _trip(events) == [("blocked", "1", None)]
    assert seen["body"] and loop_thread not in seen["body"], "request.body was read on the event loop"
    assert seen["gen"] and loop_thread not in seen["gen"], "the sync stream was scanned on the event loop"
    assert fake.flags and all(fake.flags), "thread_sensitive=True (Django's own thread for ORM work)"
    # quiet twin: the clean stream is delivered whole; the held head was still pulled off the loop
    events.clear()
    seen["body"].clear()
    seen["gen"].clear()
    loop_thread, status, body = go(_settings("block", events), [b"row 1, ", b"row 2"])
    assert (status, body) == (200, b"row 1, row 2") and _trip(events) == []
    assert loop_thread not in seen["body"] and loop_thread not in seen["gen"]
