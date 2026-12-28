"""Row 78 (list 57): a trustworthy "no body" signal for fail_closed_unknown_length, replayed from what real servers hand
the app (tests/fixtures/eof/servers.json, captured once from gunicorn, uvicorn and hypercorn; never re-captured in CI).

On HTTP/1.0 and 1.1 a request with neither Content-Length nor Transfer-Encoding has no body (RFC 9112 section 6.3), so
the Content-Type heuristic goes there: a genuinely empty POST with a Content-Type passes under the option. HTTP/2 has no
such rule and no trustworthy end-of-body signal (the hypercorn-starlette-drained fixtures: a body streamed by an outer
middleware reaches the app exactly like a truly empty request), so there the heuristic stays."""
import asyncio
import io
import json
import os

import pytest

from test_adapters import echo_app, wsgi_app
from test_console import _SLAM_NEG, _slam_guard

_FX = json.load(open(os.path.join(os.path.dirname(__file__), "fixtures", "eof", "servers.json")))
CASES = _FX["cases"]


def _status(case, on):
    """the status the guard gives the captured request, option on or off, money.negative-amount slammed on POST"""
    g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
    if case["kind"] == "wsgi":
        env = dict(case["environ"], REMOTE_ADDR="203.0.113.78")
        env["wsgi.input"] = io.BytesIO((case["body"] or "").encode("latin-1"))
        out = {}
        list(g.wsgi(wsgi_app)(env, lambda status, headers, exc_info=None: out.update(status=status)))
        return int(out["status"][:3])
    s = case["scope"]
    scope = {"type": "http", "http_version": s["http_version"], "method": s["method"], "path": s["path"],
             "raw_path": s["raw_path"].encode("latin-1"), "query_string": s["query_string"].encode("latin-1"),
             "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in s["headers"]], "client": ("203.0.113.78", 5000)}
    msgs = [dict(m, body=m["body"].encode("latin-1")) if "body" in m else dict(m) for m in case["messages"]]
    sent = []

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    asyncio.run(g.asgi(echo_app)(scope, receive, send))
    return sent[0]["status"]


# (option on, option off) for every captured request, money.negative-amount slammed on POST /pay. Before row 78 every row
# was the same except the HTTP/1.0 and 1.1 empty POSTs with a Content-Type (WAS_403), which the heuristic refused under
# the option. The option off is unchanged everywhere. h2-post-nothing-data over hypercorn WSGI passes: a body with no
# Content-Type and no length that the guard may not read (PEP 3333), a known limit row 78 does not change.
EXPECT = {
    "gunicorn--h1-get-nobody": (200, 200),
    "gunicorn--h1-post-chunked": (403, 403),
    "gunicorn--h1-post-cl": (403, 403),
    "gunicorn--h1-post-cl0": (200, 200),
    "gunicorn--h1-post-ct-nolength": (200, 200),
    "gunicorn--h10-post-ct-nolength": (200, 200),
    "hypercorn-asgi--h1-get-nobody": (200, 200),
    "hypercorn-asgi--h1-post-chunked": (403, 403),
    "hypercorn-asgi--h1-post-cl": (403, 403),
    "hypercorn-asgi--h1-post-cl0": (200, 200),
    "hypercorn-asgi--h1-post-ct-nolength": (200, 200),
    "hypercorn-asgi--h10-post-ct-nolength": (200, 200),
    "hypercorn-asgi--h2-get-nobody": (200, 200),
    "hypercorn-asgi--h2-post-cl": (403, 403),
    "hypercorn-asgi--h2-post-ct-data-nolength": (403, 403),
    "hypercorn-asgi--h2-post-ct-endstream": (403, 200),
    "hypercorn-asgi--h2-post-nothing-data": (403, 403),
    "hypercorn-starlette-drained--h1-get-nobody": (200, 200),
    "hypercorn-starlette-drained--h1-post-chunked": (403, 403),
    "hypercorn-starlette-drained--h1-post-cl": (403, 403),
    "hypercorn-starlette-drained--h1-post-cl0": (200, 200),
    "hypercorn-starlette-drained--h1-post-ct-nolength": (200, 200),
    "hypercorn-starlette-drained--h10-post-ct-nolength": (200, 200),
    "hypercorn-starlette-drained--h2-get-nobody": (200, 200),
    "hypercorn-starlette-drained--h2-post-cl": (403, 403),
    "hypercorn-starlette-drained--h2-post-ct-data-nolength": (403, 200),
    "hypercorn-starlette-drained--h2-post-ct-endstream": (403, 200),
    "hypercorn-starlette-drained--h2-post-nothing-data": (200, 200),
    "hypercorn-wsgi--h1-get-nobody": (200, 200),
    "hypercorn-wsgi--h1-post-chunked": (403, 403),
    "hypercorn-wsgi--h1-post-cl": (403, 403),
    "hypercorn-wsgi--h1-post-cl0": (200, 200),
    "hypercorn-wsgi--h1-post-ct-nolength": (200, 200),
    "hypercorn-wsgi--h10-post-ct-nolength": (200, 200),
    "hypercorn-wsgi--h2-get-nobody": (200, 200),
    "hypercorn-wsgi--h2-post-cl": (403, 403),
    "hypercorn-wsgi--h2-post-ct-data-nolength": (403, 200),
    "hypercorn-wsgi--h2-post-ct-endstream": (403, 200),
    "hypercorn-wsgi--h2-post-nothing-data": (200, 200),
    "uvicorn--h1-get-nobody": (200, 200),
    "uvicorn--h1-post-chunked": (403, 403),
    "uvicorn--h1-post-cl": (403, 403),
    "uvicorn--h1-post-cl0": (200, 200),
    "uvicorn--h1-post-ct-nolength": (200, 200),
    "uvicorn--h10-post-ct-nolength": (200, 200),
    # adversarial: 15 body bytes after the headers with no length header; every server handed the app 0 bytes (RFC 9112 6.3)
    "gunicorn--h1-post-ct-nolength-trailing-bytes": (200, 200),
    "gunicorn--h10-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-asgi--h1-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-asgi--h10-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-starlette-drained--h1-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-starlette-drained--h10-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-wsgi--h1-post-ct-nolength-trailing-bytes": (200, 200),
    "hypercorn-wsgi--h10-post-ct-nolength-trailing-bytes": (200, 200),
    "uvicorn--h1-post-ct-nolength-trailing-bytes": (200, 200),
    "uvicorn--h10-post-ct-nolength-trailing-bytes": (200, 200),
}
WAS_403 = ("h1-post-ct-nolength", "h10-post-ct-nolength")


def test_eof_signal_trailing_bytes_never_reach_the_app():
    """the adversarial h1 / h1.0 captures: bytes after the blank line with no length header are not a body; every server
    hands the app nothing (WSGI body empty or unread, ASGI one empty final message), so the trusted signal is safe"""
    names = [n for n in CASES if n.endswith("-post-ct-nolength-trailing-bytes")]
    assert len(names) == 10
    for n in names:
        c = CASES[n]
        if c["kind"] == "wsgi":
            assert c["body"] in ("", None), n
        else:
            assert c["messages"] == [{"type": "http.request", "body": "", "more_body": False}], n
            assert c["scope"]["http_version"] in ("1.0", "1.1"), n


@pytest.mark.parametrize("name", sorted(CASES))
def test_eof_signal_replays_real_server_captures(name):
    assert (_status(CASES[name], True), _status(CASES[name], False)) == EXPECT[name], name


def test_eof_signal_head_vs_main_drained_and_genuine_h2_are_one_message():
    """why the first ASGI receive is no signal: a 15-byte h2 body streamed by a Starlette middleware and a truly empty
    h2 POST reach the inner app as the same scope framing and the same single empty final message"""
    a = CASES["hypercorn-asgi--h2-post-ct-endstream"]
    b = CASES["hypercorn-starlette-drained--h2-post-ct-data-nolength"]
    assert a["messages"] == b["messages"] == [{"type": "http.request", "body": "", "more_body": False}]
    assert a["scope"]["http_version"] == b["scope"]["http_version"] == "2"
    strip = lambda s: sorted(h for h in s["headers"] if h[0] != "x-cap-case")
    assert strip(a["scope"]) == strip(b["scope"])
    assert _status(a, True) == _status(b, True) == 403


def test_eof_signal_head_vs_main_h1_rows_changed():
    """the rows row 78 changes, each server: before it, the Content-Type heuristic refused them (no bytes, no length)"""
    from xdefend.adapters import _mark_length_unknown
    for name, case in CASES.items():
        server, what = name.split("--")
        if what not in WAS_403:
            continue
        h = {k.lower(): v for k, v in (case["scope"]["headers"] if case["kind"] == "asgi" else
                                        [("content-type", case["environ"].get("CONTENT_TYPE", ""))])}
        old = {}
        _mark_length_unknown(old, h, None)  # no protocol signal = the old rule
        assert old == {"length_unknown": True}, name
        assert _status(case, True) == 200, name


@pytest.mark.parametrize("proto,signal", [("HTTP/1.1", True), ("HTTP/1.0", True), ("HTTP/2", False), ("HTTP/2.0", False),
                                          ("HTTP/3", False), ("http/1.1", False), ("HTTP/1.1 ", False), ("", False), (None, False)])
def test_eof_signal_wsgi_server_protocol_exact(proto, signal):
    """only the exact HTTP/1.0 / HTTP/1.1 a server reports is a signal; anything else keeps the heuristic"""
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "SCRIPT_NAME": "", "REMOTE_ADDR": "203.0.113.78",
           "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(b""), "wsgi.input_terminated": True}
    if proto is not None:
        env["SERVER_PROTOCOL"] = proto
    for on in (True, False):
        g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
        out = {}
        list(g.wsgi(wsgi_app)(dict(env, **{"wsgi.input": io.BytesIO(b"")}), lambda status, headers, exc_info=None: out.update(status=status)))
        assert out["status"][:3] == ("200" if signal or not on else "403"), (proto, on)
    # a declared length or a Transfer-Encoding is never overridden by the signal
    g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=True)
    # 413: a declared 15-byte body that gave 0 bytes was not read whole; 403: a Transfer-Encoding is an unknown length
    for extra, want in (({"CONTENT_LENGTH": "15"}, "413"), ({"HTTP_TRANSFER_ENCODING": "chunked"}, "403")):
        out = {}
        list(g.wsgi(wsgi_app)(dict(env, **extra, **{"wsgi.input": io.BytesIO(b"")}), lambda status, headers, exc_info=None: out.update(status=status)))
        assert out["status"][:3] == want, (proto, extra)


@pytest.mark.parametrize("ver,signal", [("1.1", True), ("1.0", True), ("2", False), ("3", False), ("HTTP/1.1", False),
                                        ("", False), (None, False), (1.1, False)])
def test_eof_signal_asgi_http_version_exact(ver, signal):
    """the ASGI spec's "assume 1.1 when missing" is NOT followed: a missing http_version is no signal"""
    for on in (True, False):
        g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
        scope = {"type": "http", "method": "POST", "path": "/pay", "raw_path": b"/pay", "query_string": b"",
                 "headers": [(b"content-type", b"application/json")], "client": ("203.0.113.78", 5000)}
        if ver is not None:
            scope["http_version"] = ver
        msgs = [{"type": "http.request", "body": b"", "more_body": False}]
        sent = []

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)

        asyncio.run(g.asgi(echo_app)(scope, receive, send))
        assert sent[0]["status"] == (200 if signal or not on else 403), (ver, on)


# event translators make up http_version "1.1" (checked in source: Mangum 0.22.0 API Gateway v1/v2, ALB and Lambda@Edge
# handlers put "aws.event" / "aws.context" in the scope; azure-functions 2.4.0 _http_asgi.py puts "azure_functions.*"),
# so the version did not come from an HTTP/1 parser and a drained h2 body would pass as "no body": no signal there
@pytest.mark.parametrize("marker,on,want", [
    ({"aws.event": {"version": "2.0", "headers": {"content-type": "application/json"}}, "aws.context": object()}, True, 403),
    ({"aws.event": {"version": "2.0", "headers": {"content-type": "application/json"}}, "aws.context": object()}, False, 200),
    ({"azure_functions.invocation_id": "inv-1", "azure_functions.function_name": "pay"}, True, 403),
    ({"azure_functions.invocation_id": "inv-1", "azure_functions.function_name": "pay"}, False, 200),
    ({}, True, 200),  # control: the same scope from a real server's parser keeps the signal
])
def test_eof_signal_asgi_event_translator_gives_no_signal(marker, on, want):
    g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
    scope = dict({"type": "http", "http_version": "1.1", "method": "POST", "path": "/pay", "raw_path": b"/pay",
                  "query_string": b"", "headers": [(b"content-type", b"application/json")], "client": ("203.0.113.78", 5000)},
                 **marker)
    msgs = [{"type": "http.request", "body": b"", "more_body": False}]
    sent = []

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)

    asyncio.run(g.asgi(echo_app)(scope, receive, send))
    assert sent[0]["status"] == want, (marker, on)
