"""The fixes of the 17 Dec 2026 review: invisible host characters (H1), threads (H2), bodies as Express's parsers
hand them over (H3), a raising ip_of (H4), repeated headers (M1) and option values read as JS Number() reads them (L4).
Each body case has its JS twin in conformance/cases.json (the parsed body Express gives the JS guard)."""
import io
import json
import sys
import threading

from xdefend import create_decoy_guard, create_guard, match_rules, request_context
from xdefend.adapters import PrefixedInput, _headers_from_asgi, parse_form
from xdefend.guard import _clamp
from xdefend.rules import SPEC

from test_adapters import echo_app, run_asgi, run_wsgi, wsgi_app


# ---- H1 -----------------------------------------------------------------------------------------------------------
def test_every_host_ignored_code_point_is_stripped_from_a_metadata_host():
    for a, b in SPEC["constants"]["hostIgnored"]:
        for cp in range(a, b + 1):
            c = chr(cp)
            for u in ("http://169.254.1.1%s/" % c, "http://instance-data%s/" % c, "http://169.%s254.169.254/" % c, "http://metadata%s/x" % c):
                ctx = request_context({"method": "GET", "url": "/f", "headers": {}, "body": {"u": u}}, True)
                r = match_rules(ctx)
                assert r is not None and r.id == "ssrf.metadata-host", (hex(cp), u)
    # the joiners are NOT ignored (a host with one fails, in JS too): no false block of an ordinary name
    ctx = request_context({"method": "GET", "url": "/f", "headers": {}, "body": {"u": "http://a‍b.example/"}}, True)
    assert match_rules(ctx) is None


# ---- H2 -----------------------------------------------------------------------------------------------------------
def test_threads_never_let_an_attack_through_in_block_mode():
    g = create_guard(mode="block", hints=False, max_sources=100, rate_limit={"matches": 3, "per_seconds": 60, "hold_seconds": 1})
    let_through, errors = [], []
    old = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)

    def worker(n):
        for i in range(2500):
            ip = "10.%d.%d.%d" % (n, (i * 7) % 250, i % 250)  # many /24s and /16s: evictions and network caps race
            d = g.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": ip})
            if not d["respond"]:
                let_through.append((ip, d))
    g._user_on_error = errors.append
    try:
        ts = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    finally:
        sys.setswitchinterval(old)
    assert let_through == [], "%d attack requests let through; first errors: %r" % (len(let_through), errors[:3])
    assert errors == []
    s = g.sources()
    assert s["counting"] + s["held"] <= 100


def test_a_bookkeeping_error_after_a_match_still_answers_403():
    g = create_guard(mode="block", hints=False)
    seen = []
    g._user_on_error = seen.append

    def boom(ip):
        raise KeyError("x")
    g._note_match = boom
    d = g.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.9"})
    assert d["respond"]["status"] == 403 and d["rule"] == "probe.secret-file" and len(seen) == 1


def test_decoy_guard_is_thread_safe():
    dg = create_decoy_guard(routes=[{"decoyId": "d", "path": "/admin-old"}], block_seconds=60)
    errs = []

    def worker(n):
        try:
            for i in range(3000):
                ip = "10.0.%d.%d" % (n, i % 250)
                dg.report("d", {"ip": ip})
                dg.is_blocked(ip)
        except Exception as e:
            errs.append(e)
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert errs == []


# ---- H3: chunked, padded and form bodies (ASGI and WSGI), the app still gets every byte ---------------------------
NEG = {"amount": -5}


def test_asgi_chunked_json_without_content_length_is_inspected():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    raw = json.dumps(NEG).encode()
    hs = [("content-type", "application/json"), ("transfer-encoding", "chunked")]
    assert run_asgi(blk, b"/api/pay", method="POST", headers=hs, chunks=[raw[:4], raw[4:]])[0]["status"] == 403
    ok = json.dumps({"amount": 5}).encode()
    out = run_asgi(blk, b"/api/pay", method="POST", headers=hs, chunks=[ok[:3], ok[3:]])
    assert out[0]["status"] == 200 and out[1]["body"] == b"ok:" + ok


def test_asgi_json_padded_past_max_body_is_read_compactly():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    raw = b"{" + b" " * 20000 + b'"amount": -5}'
    hs = [("content-type", "application/json; charset=utf-8"), ("content-length", str(len(raw)))]
    assert run_asgi(blk, b"/api/pay", method="POST", headers=hs, body=raw)[0]["status"] == 403
    ssrf = b'{"pad": "' + b"x" * 30000 + b'", "u": "http://169.254.169.254/"}'
    hs2 = [("content-type", "application/vnd.api+json")]
    assert run_asgi(blk, b"/api/hooks", method="POST", headers=hs2, chunks=[ssrf[:9000], ssrf[9000:]])[0]["status"] == 403


def test_asgi_form_body_is_inspected():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    hs = [("content-type", "application/x-www-form-urlencoded")]
    assert run_asgi(blk, b"/api/pay", method="POST", headers=hs, body=b"note=x&amount=-5")[0]["status"] == 403
    assert run_asgi(blk, b"/api/hooks", method="POST", headers=hs, body=b"u=http%3A%2F%2F169.254.169.254%2F")[0]["status"] == 403
    out = run_asgi(blk, b"/api/pay", method="POST", headers=hs, body=b"note=x&amount=5")
    assert out[0]["status"] == 200 and out[1]["body"] == b"ok:note=x&amount=5"


def test_asgi_jsonp_and_other_types_are_read_too():
    # since 17 Dec 2026 (the Go review): Python apps json.loads a body whatever its type, so every non-binary body is read
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    raw = json.dumps(NEG).encode()
    assert run_asgi(blk, b"/api/pay", method="POST", headers=[("content-type", "application/jsonp")], body=raw)[0]["status"] == 403
    assert run_asgi(blk, b"/api/pay", method="POST", headers=[("content-type", "text/plain")], body=raw)[0]["status"] == 403


def test_asgi_body_past_the_read_cap_is_read_as_its_raw_prefix_and_handed_on_whole():
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    big = b'{"amount": -5, "pad": "' + b"x" * 200000 + b'"}'
    hs = [("content-type", "application/json")]
    assert run_asgi(blk, b"/api/pay", method="POST", headers=hs, chunks=[big[i:i + 65536] for i in range(0, len(big), 65536)])[0]["status"] == 403
    ok = big.replace(b"-5", b"05")
    chunks = [ok[i:i + 65536] for i in range(0, len(ok), 65536)]
    # block mode: a body past max_read is refused (413), as Express's body parser refuses it
    assert run_asgi(blk, b"/api/pay", method="POST", headers=hs, chunks=chunks)[0]["status"] == 413
    # observe mode, a raised max_read, or the opt-out: handed on whole
    for g in (create_guard(hints=False), create_guard(mode="block", hints=False, max_read=300000),
              create_guard(mode="block", hints=False, disable=["body.too-large"])):
        out = run_asgi(g.asgi(echo_app), b"/api/pay", method="POST", headers=hs, chunks=chunks)
        assert out[0]["status"] == 200 and out[1]["body"] == b"ok:" + ok


def _wsgi_env(body, headers, terminated=False):
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/api/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.5", "SCRIPT_NAME": "",
           "wsgi.input": io.BytesIO(body)}
    if terminated:
        env["wsgi.input_terminated"] = True
    for k, v in headers.items():
        k2 = k.upper().replace("-", "_")
        env[k2 if k2 in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + k2] = v
    return env


def _call(app, env):
    status = []
    out = b"".join(app(env, lambda s, h: status.append(s)))
    return status[0], out


def body_echo(environ, start_response):
    data = environ["wsgi.input"].read()
    start_response("200 OK", [("content-type", "text/plain")])
    return [b"ok:" + data]


def test_wsgi_padded_form_and_chunked_bodies():
    blk = create_guard(mode="block", hints=False).wsgi(body_echo)
    padded = b"{" + b" " * 20000 + b'"amount": -5}'
    assert _call(blk, _wsgi_env(padded, {"content-type": "application/json", "content-length": str(len(padded))}))[0] == "403 Forbidden"
    form = b"amount=-5"
    assert _call(blk, _wsgi_env(form, {"content-type": "application/x-www-form-urlencoded", "content-length": str(len(form))}))[0] == "403 Forbidden"
    chunked = json.dumps(NEG).encode()
    assert _call(blk, _wsgi_env(chunked, {"content-type": "application/json"}, terminated=True))[0] == "403 Forbidden"
    # no content-length and no wsgi.input_terminated: the app cannot read the body either (PEP 3333); it is left alone
    s, out = _call(blk, _wsgi_env(chunked, {"content-type": "application/json"}))
    assert s == "200 OK" and out == b"ok:" + chunked
    # past max_read: 413 in block mode (answered from the content-length, unread); observe mode hands it on whole
    big = b'{"amount": 5, "pad": "' + b"x" * 150000 + b'"}'
    env = {"content-type": "application/json", "content-length": str(len(big))}
    assert _call(blk, _wsgi_env(big, env))[0] == "413 Payload Too Large"
    s, out = _call(create_guard(hints=False).wsgi(body_echo), _wsgi_env(big, env))
    assert s == "200 OK" and out == b"ok:" + big
    s, out = _call(create_guard(mode="block", hints=False, max_read=200000).wsgi(body_echo), _wsgi_env(big, env))
    assert s == "200 OK" and out == b"ok:" + big


def test_prefixed_input_never_reads_past_the_content_length():
    class Sock(object):
        def __init__(self, data):
            self.b = io.BytesIO(data)

        def read(self, n=-1):
            assert n is not None and n >= 0, "unbounded read on a socket"
            return self.b.read(n)

        def readline(self, n=-1):
            assert n is not None and n >= 0, "unbounded readline on a socket"
            return self.b.readline(n)
    s = Sock(b"line2\nrest-of-body" + b"NEXT-REQUEST")
    p = PrefixedInput(b"head\nline1-", s, len(b"line2\nrest-of-body"))
    assert p.readline() == b"head\n" and p.readline() == b"line1-line2\n" and p.read() == b"rest-of-body" and p.read(5) == b""
    assert list(PrefixedInput(b"a\nb", io.BytesIO(b"c\nd"), 3)) == [b"a\n", b"bc\n", b"d"]


def test_parse_form_matches_node_querystring():
    # node -e 'console.log(JSON.stringify(require("querystring").parse("a=1&&a=-5&b&=x&c=%zz+y&amount=%2D5")))'
    assert parse_form("a=1&&a=-5&b&=x&c=%zz+y&amount=%2D5") == {"a": ["1", "-5"], "b": "", "": "x", "c": "%zz y", "amount": "-5"}


# ---- H4 -----------------------------------------------------------------------------------------------------------
def test_a_raising_ip_of_still_runs_every_rule():
    seen = []

    def bad_ip_of(x):
        raise IndexError("attacker-shaped header")
    g = create_guard(mode="block", hints=False, ip_of=bad_ip_of, on_error=seen.append)
    assert run_wsgi(g.wsgi(wsgi_app), "/.env")[0] == "403 Forbidden"
    assert run_asgi(g.asgi(echo_app), b"/.env")[0]["status"] == 403
    assert run_wsgi(g.wsgi(wsgi_app), "/pricing")[0] == "200 OK"
    assert len(seen) == 3 and all(isinstance(e, IndexError) for e in seen)


# ---- M1 -----------------------------------------------------------------------------------------------------------
def test_repeated_asgi_headers_follow_node():
    raw = [(b"x-api-key", b"a"), (b"X-Api-Key", b"b"), (b"cookie", b"c=1"), (b"cookie", b"d=2"), (b"user-agent", b"u1"), (b"user-agent", b"u2"),
           (b"authorization", b"Bearer 1"), (b"authorization", b"Bearer 2"), (b"set-cookie", b"s=1"), (b"set-cookie", b"s=2"), (b"x-forwarded-for", b"1.1.1.1"), (b"x-forwarded-for", b"2.2.2.2")]
    h = _headers_from_asgi({"headers": raw})
    # the same as node's IncomingMessage on these lines (checked with node 24 _addHeaderLines)
    assert h == {"x-api-key": "a, b", "cookie": "c=1; d=2", "user-agent": "u1", "authorization": "Bearer 1", "set-cookie": ["s=1", "s=2"], "x-forwarded-for": "1.1.1.1, 2.2.2.2"}


# ---- L4 -----------------------------------------------------------------------------------------------------------
def test_option_values_are_read_as_js_number():
    spec = {"default": 600, "min": 0, "max": 86400}
    # Number(""), Number(" 12 "), Number("0x10"), Number("1e3"), Number("1_0"), Number("Infinity"), Number(true)
    assert [_clamp(v, spec) for v in ("", " 12 ", "0x10", "1e3", "1_0", "Infinity", True, "abc", None, float("nan"))] == [0, 12, 16, 1000, 600, 600, 1, 600, 600, 600]


def test_a_deeply_nested_json_body_is_still_read():
    d = {"amount": -5}
    for _ in range(1500):  # 3,000 containers: JSON.stringify writes it and the amount is inside maxBody in JS (16,013
        d = {"a": [d]}       # characters at 2,000); the old recursive Python writer failed at 500 and read nothing
    raw = json.dumps(d).encode()
    blk = create_guard(mode="block", hints=False).asgi(echo_app)
    assert run_asgi(blk, b"/api/pay", method="POST", headers=[("content-type", "application/json")], body=raw)[0]["status"] == 403
    g = create_guard(mode="block", hints=False)
    assert g.decide({"method": "POST", "url": "/api/pay", "headers": {}, "ip": "203.0.113.5", "body": d})["rule"] == "money.negative-amount"
    # shared (not cyclic) values are fine; a cycle is refused as JSON.stringify refuses it
    from xdefend.rules import js_stringify
    shared = [1]
    assert js_stringify({"x": shared, "y": [shared, {"1": True, "0": None, "b": 1.5}]}) == '{"x":[1],"y":[[1],{"0":null,"1":true,"b":1.5}]}'
    cyc = {"a": []}
    cyc["a"].append(cyc)
    try:
        js_stringify(cyc)
        assert False, "a cycle must raise"
    except ValueError:
        pass


# ---- XD028C: a lock held across os.fork (gunicorn / uwsgi preload) never stays held in the child ---------------------
def test_forked_child_gets_a_fresh_guard_lock_and_decoy_lock():
    import os
    import time
    import pytest
    if not hasattr(os, "fork"):
        pytest.skip("no os.fork here")
    d = create_decoy_guard(routes=[{"decoyId": "d1", "path": "/admin-old"}])
    g = create_guard("block", decoys=d, hints=False)
    held, release = threading.Event(), threading.Event()

    def hold():  # as the reporter's worker applying a block list: it holds the guard's lock while the parent forks
        with g._lock, d._lock:
            held.set()
            release.wait(10)
    threading.Thread(target=hold, daemon=True).start()
    assert held.wait(5)
    rd, wr = os.pipe()
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads running (3.12+)
        pid = os.fork()
    if pid == 0:  # child
        code = 1
        try:
            a = g.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.5"})
            b = g.decide({"method": "GET", "url": "/admin-old", "headers": {}, "ip": "203.0.113.6"})
            c = g.decide({"method": "GET", "url": "/ok", "headers": {}, "ip": "203.0.113.6"})
            os.write(wr, json.dumps([a["respond"]["status"], b["respond"]["status"], c["respond"]["status"]]).encode())
            code = 0
        finally:
            os._exit(code)
    os.close(wr)
    deadline = time.monotonic() + 15
    status = None
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        time.sleep(0.05)
    else:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        release.set()
        pytest.fail("the forked child hung on a guard or decoy lock held at the fork")
    release.set()
    out = json.loads(os.read(rd, 65536).decode() or "null")
    os.close(rd)
    assert status == 0 and out == [403, 404, 403], out  # the decoy toucher stays blocked (403) in the child too
