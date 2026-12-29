"""The console plug-in (python/console, dist xdefend-console) with the guard, against a FAKE console (an in-process
transport that checks every signature; no socket), plus one loopback server for the real urllib timeout. Ported from
console/test/defend-guard.test.js and defend-slam.test.js; the slam decisions replay conformance/slam-cases.json."""
import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import sys
import threading
import types
import time

import pytest

import xdefend_console
from xdefend import create_decoy_guard, create_guard
from xdefend.guard import slam_path
from xdefend_console import (DECOY_SIGNATURE_HEADER, DEFEND_KEY_CONTEXT, DEFEND_SIGNATURE_HEADER, create_console_reporter,
                             create_decoy_reporter)

from conftest import REPO

ORG = "0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e"
TRIP = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
KEY = hmac.new(bytes(range(32)), DEFEND_KEY_CONTEXT.encode(), hashlib.sha256).digest()
SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"


@pytest.fixture(autouse=True)
def fast_retries(monkeypatch):
    monkeypatch.setattr(xdefend_console, "_DELAY_SCALE", 0.001)


def sign(body, t=None, key=KEY):
    t = int(time.time()) if t is None else t
    return "t=%d,v1=%s" % (t, hmac.new(key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest())


class FakeConsole(object):
    """records every request after checking its signature; answers with `answer` (signed unless told otherwise)."""

    def __init__(self, answer=None, statuses=None, sleep=0.0, tamper=None, key=KEY, header=DEFEND_SIGNATURE_HEADER):
        self.calls, self.bad = [], []
        self.answer, self.statuses, self.sleep, self.tamper, self.key, self.header = answer, list(statuses or []), sleep, tamper, key, header
        self.lock = threading.Lock()

    def __call__(self, url, headers, body, timeout_s):
        if self.sleep:
            time.sleep(self.sleep)
        sig = headers.get(self.header, "")
        t, mac = sig[2:].split(",v1=") if sig.startswith("t=") else ("0", "")
        ok = hmac.compare_digest(hmac.new(self.key, t.encode() + b"." + body, hashlib.sha256).hexdigest(), mac)
        with self.lock:
            (self.calls if ok else self.bad).append((url, json.loads(body.decode())))
            status = self.statuses.pop(0) if self.statuses else 200
        if status != 200 or self.answer is None:
            return status, {}, b""
        out = json.dumps(self.answer).encode()
        h = {DEFEND_SIGNATURE_HEADER: sign(out)}
        if self.tamper:
            h, out = self.tamper(h, out)
        return 200, h, out

    def paths(self):
        return [u.rsplit("/api/defend/", 1)[-1] for u, _ in self.calls]


def reporter(fake, **kw):
    kw.setdefault("pull_seconds", 0)
    kw.setdefault("coalesce_ms", 0)
    return create_console_reporter(console_url="https://console.example", org_id=ORG, trip_key=TRIP, transport=fake, **kw)


REQ = {"method": "GET", "url": "/.env?token=SECRET", "headers": {"user-agent": "ua/1", "cookie": "s=1"}, "ip": "203.0.113.5"}


# ---- construction ----------------------------------------------------------------------------------------------
def test_reporter_options_refused():
    ok = dict(console_url="https://c.example", org_id=ORG, trip_key=TRIP)
    for bad, msg in [({"console_url": "http://c.example"}, "https://"), ({"console_url": "https://u:p@c.example"}, "user name"),
                     ({"console_url": "ftp://c.example"}, "https://"), ({"org_id": "x"}, "UUID"), ({"trip_key": "c2hvcnQ"}, "32 bytes"),
                     ({"trip_key": None}, "32 bytes")]:
        with pytest.raises(ValueError, match=msg):
            create_console_reporter(**dict(ok, **bad))
    for url in ("http://localhost:8787", "http://127.0.0.1/x", "http://[::1]:9/"):
        create_console_reporter(**dict(ok, console_url=url))
    create_console_reporter(consoleUrl="https://c.example", orgId=ORG, tripKey=TRIP)  # camelCase too
    with pytest.raises(TypeError):
        create_console_reporter(**dict(ok, nope=1))
    with pytest.raises(ValueError, match="https://"):
        create_decoy_reporter(report_url="http://c.example/r", org_id=ORG, trip_key=TRIP)
    r = reporter(FakeConsole())
    create_guard(reporter=r)
    with pytest.raises(RuntimeError, match="already attached"):
        create_guard(reporter=r)


# ---- events ----------------------------------------------------------------------------------------------------
def test_event_is_signed_and_minimal():
    fake = FakeConsole()
    g = create_guard(reporter=reporter(fake), hints=False)
    d = g.decide(dict(REQ, asn=64500, country="NL"))
    assert d["rule"] == "probe.secret-file" and d["respond"] is None  # observe
    g.drain()
    assert not fake.bad and fake.paths() == ["event"]
    ev = fake.calls[0][1]
    assert set(ev) == {"v", "orgId", "eventId", "ruleId", "action", "count", "observedAt", "source"}
    assert ev["orgId"] == ORG and ev["ruleId"] == "probe.secret-file" and ev["action"] == "observed" and ev["count"] == 1
    assert ev["source"] == {"ip": "203.0.113.5", "asn": 64500, "country": "NL", "userAgent": "ua/1", "method": "GET", "path": "/.env"}
    assert len(ev["observedAt"]) == 24 and ev["observedAt"].endswith("Z") and ev["observedAt"][19] == "."
    assert "SECRET" not in json.dumps(fake.calls) and "s=1" not in json.dumps(fake.calls)


def test_repeats_coalesce_into_a_count():
    fake = FakeConsole()
    g = create_guard(reporter=reporter(fake, coalesce_ms=150), hints=False)
    for _ in range(4):
        g.decide(REQ)
    g.drain()
    counts = [c[1]["count"] for c in fake.calls]
    assert counts == [1, 3], counts


def test_event_retried_then_dropped():
    fake = FakeConsole(statuses=[503, 503, 200])
    errs = []
    g = create_guard(reporter=reporter(fake, on_error=errs.append), hints=False)
    g.decide(REQ)
    g.drain()
    assert len(fake.calls) == 3 and fake.calls[-1][1]["count"] == 1 and not errs
    fake2 = FakeConsole(statuses=[500] * 10)
    g2 = create_guard(reporter=reporter(fake2, on_error=errs.append), hints=False)
    g2.decide(REQ)
    g2.drain()
    assert len(fake2.calls) == 4 and any("dropped" in str(e) for e in errs)


def test_identity_deny_never_reaches_the_reporter():
    fake = FakeConsole()
    g = create_guard(reporter=reporter(fake), mode="block", identity_of=lambda i: "tok", deny_list=["tok"], hints=False)
    assert g.decide({"method": "GET", "url": "/ok", "headers": {}, "ip": "203.0.113.5"})["rule"] == "identity.denied"
    g.drain()
    assert fake.calls == []


# ---- answers: only a verified one is applied ---------------------------------------------------------------------
def pulled(answer, tamper=None, now=None):
    fake = FakeConsole(answer=answer, tamper=tamper)
    kw = {"now": now} if now else {}
    g = create_guard(reporter=reporter(fake, pull_seconds=3600, **kw), hints=False, rate_limit=False)
    g.pull()
    g.drain()
    assert fake.paths() == ["pull"] and fake.calls[0][1] == {"v": 1, "orgId": ORG, "kind": "pull"}
    return g


def test_signed_answer_switches_mode_and_blocks():
    g = pulled({"orgId": ORG, "mode": "block", "block": ["198.51.100.7"], "blockSeconds": 60})
    assert g.mode() == "block"
    assert g.decide(REQ)["respond"]["status"] == 403
    assert g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "198.51.100.7"})["respond"]["status"] == 403
    assert g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "198.51.100.8"})["respond"] is None


@pytest.mark.parametrize("name,tamper", [
    ("unsigned", lambda h, b: ({}, b)),
    ("tampered-body", lambda h, b: (h, b.replace(b"block", b"block "))),
    ("wrong-key", lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b, key=b"k" * 32)}, b)),
    ("replayed-old", lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b, t=int(time.time()) - 301)}, b)),
    ("future", lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b, t=int(time.time()) + 301)}, b)),
    ("uppercase-hex", lambda h, b: ({DEFEND_SIGNATURE_HEADER: h[DEFEND_SIGNATURE_HEADER].upper().replace("T=", "t=").replace("V1=", "v1=")}, b)),
    ("declared-too-big", lambda h, b: (dict(h, **{"content-length": "1000001"}), b)),
    ("too-big", lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b + b" " * 1000001)}, b + b" " * 1000001)),
])
def test_unverified_answer_ignored(name, tamper):
    g = pulled({"orgId": ORG, "mode": "block"}, tamper)
    assert g.mode() == "observe", name


def test_answer_for_another_org_ignored():
    assert pulled({"orgId": "11111111-2222-4333-8444-555555555555", "mode": "block"}).mode() == "observe"


def test_allow_block_false_and_bounds():
    fake = FakeConsole(answer={"orgId": ORG, "mode": "block", "disable": ["probe.secret-file", "money.negative-amount"]})
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), allow_block=False, hints=False)
    g.pull()
    g.drain()
    assert g.mode() == "observe" and g.console_disabled() == ["money.negative-amount"]


def test_pull_every_pull_seconds_from_tick():
    fake = FakeConsole()
    clock = [1_000_000.0]
    g = create_guard(reporter=reporter(fake, pull_seconds=30, now=lambda: clock[0]), hints=False)
    for _ in range(5):
        g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.5"})
    g.drain()
    clock[0] += 31_000
    g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.5"})
    g.drain()
    assert fake.paths() == ["pull", "pull"]


# ---- the console never sits in the request path ---------------------------------------------------------------------
def test_slow_console_never_delays_a_request():
    fake = FakeConsole(sleep=0.5)
    g = create_guard(reporter=reporter(fake, pull_seconds=1), hints=False)
    t0 = time.monotonic()
    for i in range(50):
        g.decide(dict(REQ, ip="203.0.113.%d" % i))
    assert time.monotonic() - t0 < 0.5
    assert g.drain(10.0)  # 50 sends of 0.5 s on at most 16 senders


def test_real_transport_times_out_on_a_hanging_loopback_console():
    stop = threading.Event()

    class Hang(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            stop.wait(5)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hang)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    errs = []
    try:
        r = create_console_reporter(console_url="http://127.0.0.1:%d" % srv.server_port, org_id=ORG, trip_key=TRIP, timeout_ms=200,
                                    pull_seconds=0, coalesce_ms=0, on_error=errs.append)
        g = create_guard(reporter=r, hints=False)
        t0 = time.monotonic()
        g.decide(REQ)
        assert time.monotonic() - t0 < 0.1
        assert g.drain(10.0)
        assert errs and any("dropped" in str(e) for e in errs)
    finally:
        stop.set()
        srv.shutdown()
        srv.server_close()


# ---- slam ------------------------------------------------------------------------------------------------------------
def slam_guard(slams, **kw):
    fake = FakeConsole(answer={"orgId": ORG, "slam": slams})
    trap = kw.pop("trap", {"slam": True})
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), trap=trap, hints=False, rate_limit=False, **kw)
    g.pull()
    g.drain()
    return g, fake


def test_slam_from_a_verified_answer_blocks_the_exact_path_and_reports():
    g, fake = slam_guard([{"id": SLAM_ID, "path": "/admin", "method": "GET", "seconds": 600}])
    assert [s["path"] for s in g.trap()["slams"]] == ["/admin"] and g.trap()["slam"] is True
    assert g.decide({"method": "GET", "url": "/admin?x=1", "headers": {"user-agent": "ua"}, "ip": "203.0.113.5"})["respond"]["status"] == 403
    assert g.decide({"method": "HEAD", "url": "/Admin/", "headers": {}, "ip": "203.0.113.5"})["respond"]["status"] == 403
    assert g.decide({"method": "GET", "url": "/admin/x", "headers": {}, "ip": "203.0.113.5"})["respond"] is None
    assert g.decide({"method": "POST", "url": "/admin", "headers": {}, "ip": "203.0.113.5"})["respond"] is None
    g.drain()
    traps = [c[1] for c in fake.calls if c[0].endswith("/trap")]
    kinds = [t["kind"] for t in traps]
    assert kinds == ["rule_slammed", "slam_blocked"], kinds  # the second block from the same source rides along a minute
    assert traps[0]["ref"] == SLAM_ID and traps[0]["source"] == {"path": "/admin"}
    assert traps[1]["source"] == {"ip": "203.0.113.5", "userAgent": "ua", "method": "GET", "path": "/admin"}


def test_slam_refused_without_opt_in_or_with_allow_block_false():
    s = [{"id": SLAM_ID, "path": "/admin", "method": "GET", "seconds": 600}]
    for kw in ({"trap": {}}, {"allow_block": False}):
        g, fake = slam_guard(s, **kw)
        assert g.trap()["slams"] == []
        assert g.decide({"method": "GET", "url": "/admin", "headers": {}, "ip": "203.0.113.5"})["respond"] is None


def test_empty_slam_list_clears():
    fake = FakeConsole(answer={"orgId": ORG, "slam": [{"id": SLAM_ID, "path": "/admin", "method": "GET", "seconds": 600}]})
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), trap={"slam": True}, hints=False)
    g.pull()
    g.drain()
    assert len(g.trap()["slams"]) == 1
    fake.answer = {"orgId": ORG, "slam": []}
    g.pull()
    g.drain()
    assert g.trap()["slams"] == []


def test_forged_slam_never_applies():
    fake = FakeConsole(answer={"orgId": ORG, "slam": [{"id": SLAM_ID, "path": "/admin", "method": "GET", "seconds": 600}]},
                       tamper=lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b, key=b"x" * 32)}, b))
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), trap={"slam": True}, hints=False)
    g.pull()
    g.drain()
    assert g.trap()["slams"] == []


def test_slam_trap_event_retried_with_the_same_event_id():
    fake = FakeConsole(answer={"orgId": ORG, "slam": [{"id": SLAM_ID, "path": "/admin", "method": "GET", "seconds": 600}]})
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), trap={"slam": True}, hints=False)
    fake.statuses = [200, 503, 503]  # the pull answers, then the rule_slammed trap fails twice
    g.pull()
    g.drain()
    traps = [c[1] for c in fake.calls if c[0].endswith("/trap")]
    assert len(traps) == 3 and len({t["eventId"] for t in traps}) == 1


CASES = json.load(open(os.path.join(REPO, "conformance", "slam-cases.json"), encoding="utf-8"))


@pytest.mark.parametrize("c", CASES["slamPath"], ids=lambda c: "%r-%s" % (c["input"][:24], c["caseSensitive"]))
def test_slam_path_conformance(c):
    assert slam_path(c["input"], c["caseSensitive"]) == c["expect"]


class _Sink(object):
    def __init__(self):
        self.sink = None

    def attach(self, s):
        self.sink = s

    def event(self, *a):
        pass

    def tick(self):
        pass

    def pull(self):
        pass

    def drain(self, *a):
        pass


def _body_of_shape(shape):
    """request.bodyShape: "cycle" = {amount: 5, self: <itself>}; "deep" = {a: {a: ... {amount: -5}}}, 20000 levels"""
    if shape == "cycle":
        o = {"amount": 5}
        o["self"] = o
        return o
    o = {"amount": -5}
    for _ in range(20000):
        o = {"a": o}
    return o


@pytest.mark.parametrize("c", CASES["decisions"], ids=lambda c: c["id"])
def test_slam_decision_conformance(c):
    o = c["options"]
    rep = _Sink()
    trap = {} if o.get("slam") is False else dict({"slam": True}, **({"case_sensitive_paths": True} if o.get("caseSensitivePaths") else {}))
    g = create_guard(reporter=rep, trap=trap, hints=False, rate_limit=False, allow_block=o.get("allowBlock") is not False,
                     strict_uploads=o.get("strictUploads") is True, fail_closed_unknown_length=o.get("failClosedUnknownLength") is True)
    rep.sink["apply"]({"slam": c["slams"]})
    req = c["request"]
    info = {"method": req["method"], "url": req["url"], "headers": dict({"user-agent": "slam-conformance/1"}, **req.get("headers", {})), "ip": CASES["defaults"]["ip"]}
    if "body" in req:
        info["body"] = req["body"]  # a string = raw text, an object = a parsed body (cut at max_body)
    if req.get("bodyShape"):
        info["body"] = _body_of_shape(req["bodyShape"])  # a parsed body JSON cannot hold (gen-slam-cases.mjs bodyOfShape)
    if req.get("unscanned"):
        info["unread"] = "unscanned"  # a body the adapter could not fully inspect (strict uploads)
    d = g.decide(info)
    assert {"status": d["respond"]["status"] if d["respond"] else 200, "rule": d["rule"]} == c["expect"]


# ---- XD031: slam deny superset, body refusals under a slammed body-reading rule -------------------------------
def _slam_guard(slams, **kw):
    rep = _Sink()
    g = create_guard(reporter=rep, trap={"slam": True}, hints=False, rate_limit=False, **kw)
    rep.sink["apply"]({"slam": [dict({"id": SLAM_ID, "seconds": 3600}, **s) for s in slams]})
    return g


@pytest.mark.parametrize("rule,unread,body,status", [
    ("ssrf.metadata-host", "too-large", None, 413), ("money.negative-amount", "encoding", None, 415),
    ("ssrf.metadata-host", None, "UNINSPECTABLE", 403), ("probe.secret-file", "too-large", None, None)])
def test_slammed_body_rule_applies_block_mode_body_refusals_in_observe_mode(rule, unread, body, status):
    from xdefend.adapters import UNINSPECTABLE
    g = _slam_guard([{"ruleId": rule, "method": "POST"}])
    info = {"method": "POST", "url": "/upload", "headers": {"user-agent": "t"}, "ip": "203.0.113.30"}
    if unread:
        info["unread"] = unread
    if body:
        info["body"] = UNINSPECTABLE
    d = g.decide(info)
    assert (d["respond"]["status"] if d["respond"] else None) == status
    d2 = g.decide(dict(info, method="PUT"))  # the slam's one method only
    assert d2["respond"] is None


def test_slam_body_rules_are_the_rules_that_read_the_body():
    import re
    from xdefend.guard import SLAM_BODY_RULES
    spec = json.load(open(os.path.join(REPO, "rules", "rules.json"), encoding="utf-8"))
    assert sorted(SLAM_BODY_RULES) == sorted(r["id"] for r in spec["rules"] if re.search(r"\bbody\b", r["procedure"]))


def test_slam_public_state_hides_folds_and_cut_target_has_no_ref():
    traps = []
    rep = _Sink()
    rep.trap = lambda kind, info: traps.append((kind, info.get("ref")))
    g = create_guard(reporter=rep, trap={"slam": True}, hints=False, rate_limit=False)
    rep.sink["apply"]({"slam": [{"id": SLAM_ID, "seconds": 3600, "path": "/admin", "method": "GET"}]})
    assert g.trap()["slams"][0].keys() == {"id", "path", "method", "ruleId", "until"}
    assert g.decide({"method": "GET", "url": "/x#/../admin", "headers": {}, "ip": "203.0.113.31"})["respond"]["status"] == 403
    assert traps[-1] == ("slam_blocked", None)


# ---- decoy reporter ----------------------------------------------------------------------------------------------
def test_decoy_touch_is_signed_with_the_trip_key_and_retried():
    fake = FakeConsole(statuses=[503, 200], key=bytes(range(32)), header=DECOY_SIGNATURE_HEADER)
    rep = create_decoy_reporter(report_url="https://console.example/api/trip", org_id=ORG, trip_key=TRIP, transport=fake)
    decoys = create_decoy_guard(routes=[{"decoyId": "d-1", "path": "/admin-old"}], reporter=rep)
    g = create_guard(decoys=decoys, reporter=reporter(FakeConsole()), hints=False)
    t0 = time.monotonic()
    d = g.decide({"method": "GET", "url": "/admin-old?q=SECRET", "headers": {"user-agent": "ua/2"}, "ip": "203.0.113.9"})
    assert d["respond"]["status"] == 404 and time.monotonic() - t0 < 0.1
    assert rep.drain(5.0)
    assert not fake.bad and len(fake.calls) == 2
    a, b = fake.calls[0][1], fake.calls[1][1]
    assert a == b and a["tripId"] and a["decoyId"] == "d-1"
    assert a["source"] == {"ip": "203.0.113.9", "userAgent": "ua/2", "method": "GET", "path": "/admin-old"}


def test_decoy_touch_not_reported_in_local_only_mode():
    fake = FakeConsole(key=bytes(range(32)), header=DECOY_SIGNATURE_HEADER)
    rep = create_decoy_reporter(report_url="https://console.example/api/trip", org_id=ORG, trip_key=TRIP, transport=fake)
    g = create_guard(decoys=create_decoy_guard(routes=[{"decoyId": "d-1", "path": "/admin-old"}], reporter=rep), hints=False)
    g.decide({"method": "GET", "url": "/admin-old", "headers": {}, "ip": "203.0.113.9"})
    assert rep.drain(2.0) and fake.calls == []


def test_response_tripwire_event_reaches_the_reporter():
    import io
    fake = FakeConsole()
    g = create_guard(reporter=reporter(fake), mode="block", response_tripwire={"markers": ["CANARY_7f3a9b2c4d"]}, hints=False)

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"row: CANARY_7f3a9b2c4d"]
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/export", "QUERY_STRING": "token=SECRET", "REMOTE_ADDR": "203.0.113.5",
           "HTTP_USER_AGENT": "ua/3", "wsgi.input": io.BytesIO(b""), "CONTENT_LENGTH": "", "SERVER_PROTOCOL": "HTTP/1.1"}
    seen = []
    body = b"".join(g.wsgi(app)(env, lambda s, h, e=None: seen.append(s)))
    assert seen and seen[-1].startswith("403") and b"CANARY" not in body
    g.drain()
    evs = [c[1] for c in fake.calls if c[0].endswith("/event")]
    assert [(e["ruleId"], e["action"]) for e in evs] == [("response.tripwire", "blocked")]
    assert evs[0]["source"] == {"ip": "203.0.113.5", "userAgent": "ua/3", "method": "GET", "path": "/export"}
    assert "CANARY" not in json.dumps(fake.calls) and "SECRET" not in json.dumps(fake.calls)


# ---- XD028 fix round: outstanding cap, source caps, coalescing by source key, fork, newest answer only ---------------
def test_decoy_outstanding_reports_are_capped():
    release = threading.Event()
    calls = []

    def stuck(url, headers, body, timeout_s):
        calls.append(1)
        release.wait(5)
        return 200, {}, b""
    errs = []
    rep = create_decoy_reporter(report_url="https://console.example/api/trip", org_id=ORG, trip_key=TRIP, transport=stuck,
                                on_error=errs.append)
    for i in range(xdefend_console.MAX_DECOY_OUTSTANDING + 5):  # XD035: many networks (one /16 holds 25 outstanding)
        rep.trip("d-1", {"ip": "10.%d.%d.1" % (i % 250, i // 8), "method": "GET", "path": "/x"})
    assert errs == []  # never told on the caller's (request) thread
    assert rep._open == xdefend_console.MAX_DECOY_OUTSTANDING
    release.set()
    assert rep.drain(10.0)
    assert rep._open == 0 and len(calls) == xdefend_console.MAX_DECOY_OUTSTANDING
    deadline = time.monotonic() + 5
    while not errs and time.monotonic() < deadline:
        time.sleep(0.02)
    assert [str(e) for e in errs] == ["decoy reporter: too many reports outstanding; 5 dropped"]


def test_source_strings_capped_before_serialising():
    big = "A" * 10000
    fake = FakeConsole(key=bytes(range(32)), header=DECOY_SIGNATURE_HEADER)
    rep = create_decoy_reporter(report_url="https://console.example/api/trip", org_id=ORG, trip_key=TRIP, transport=fake)
    rep.trip("d-1", {"ip": "1" * 200, "country": "NLNLNLNLNLNL", "method": "GETGETGETGETGETGETGET", "path": "/" + big,
                     "headers": {"user-agent": big}})
    assert rep.drain(5.0)
    src = fake.calls[0][1]["source"]
    assert [len(src[k]) for k in ("ip", "country", "userAgent", "method", "path")] == [64, 8, 512, 16, 512]
    fake2 = FakeConsole()
    r = reporter(fake2)
    r.event("probe.secret-file", "observed", {"ip": "2" * 200, "country": "X" * 50, "userAgent": big, "method": "M" * 50, "path": "/" + big})
    assert r.drain(5.0)
    src = fake2.calls[0][1]["source"]
    assert [len(src[k]) for k in ("ip", "country", "userAgent", "method", "path")] == [64, 8, 512, 16, 512]


@pytest.mark.parametrize("ips", [
    ["2001:db8:1:2::1", "2001:db8:1:2::ffff", "2001:db8:1:2:aaaa:bbbb:cccc:dddd"],  # one /64
    ["203.0.113.5", "::ffff:203.0.113.5", "::ffff:cb00:7105"],  # IPv4-mapped IPv6 is the IPv4 source
])
def test_coalescing_keys_on_the_guard_source_key(ips):
    fake = FakeConsole()
    r = reporter(fake, coalesce_ms=150)
    for ip in ips:
        r.event("probe.secret-file", "observed", {"ip": ip, "method": "GET", "path": "/.env"})
    assert r.drain(5.0)
    assert [c[1]["count"] for c in fake.calls] == [1, 2]


def test_one_network_cannot_fill_the_coalescing_table():
    fake = FakeConsole()
    errs = []
    r = reporter(fake, coalesce_ms=60000, on_error=errs.append)
    share = xdefend_console._NET_SHARE
    for i in range(share + 10):  # distinct /64s, all in 2001:db8:7::/48
        r.event("probe.secret-file", "observed", {"ip": "2001:db8:7:%x::1" % i})
    assert not errs  # never told on the request thread: counted, then once a second with the count
    r.event("probe.secret-file", "observed", {"ip": "2001:db8:8::1"})  # another network still gets in
    r.event("probe.secret-file", "observed", {"ip": "198.51.100.9"})
    assert len(r._entries) == share + 2
    end = time.monotonic() + 5
    while not errs and time.monotonic() < end:
        time.sleep(0.02)
    assert [str(e) for e in errs] == ["console reporter: too many sources waiting from one network; 10 events dropped"]


def _answer_at(t):
    return lambda h, b: ({DEFEND_SIGNATURE_HEADER: sign(b, t=t)}, b)


def test_older_verified_answer_after_a_newer_one_is_ignored():
    now = int(time.time())
    fake = FakeConsole(answer={"orgId": ORG, "mode": "block"}, tamper=_answer_at(now))
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), hints=False, rate_limit=False)
    g.pull()
    g.drain()
    assert g.mode() == "block"
    fake.answer, fake.tamper = {"orgId": ORG, "mode": "observe"}, _answer_at(now - 10)  # valid, in the window, but older
    g.pull()
    g.drain()
    assert g.mode() == "block"
    fake.tamper = _answer_at(now)  # the same signed second re-applies (idempotent re-send)
    g.pull()
    g.drain()
    assert g.mode() == "observe"
    fake.answer, fake.tamper = {"orgId": ORG, "mode": "block"}, _answer_at(now + 1)
    g.pull()
    g.drain()
    assert g.mode() == "block"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no os.fork here")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_forked_child_gets_fresh_locks_and_empty_queues():
    fake = FakeConsole()
    r = reporter(fake, coalesce_ms=60000, pull_seconds=3600)
    g = create_guard(reporter=r, hints=False, rate_limit=False)
    g.decide(REQ)
    g.decide(REQ)  # an entry waiting on its (parent-thread) timer at the fork
    time.sleep(0.2)
    assert r._entries
    held, release = threading.Event(), threading.Event()

    def hold():  # a parent thread holds both locks across the fork: in the child they would stay held forever
        with r._lock, r._sender._lock:
            held.set()
            release.wait(10)
    threading.Thread(target=hold, daemon=True).start()
    assert held.wait(5)
    r._pulling, r._in_flight = True, r._max_in_flight
    rd, wr = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        code = 1
        try:
            del fake.calls[:]
            g.decide(REQ)  # the same source: sent at once (a stale entry would only count it, forever)
            g.pull()
            end = time.monotonic() + 5
            while time.monotonic() < end and len(fake.calls) < 2:
                time.sleep(0.01)
            os.write(wr, json.dumps({"paths": sorted(fake.paths()), "bad": len(fake.bad),
                                     "waited": round(5 - (end - time.monotonic()), 2)}).encode())
            code = 0
        except BaseException as e:  # the cause reaches the parent's assert message (a flake seen once in a full run)
            os.write(wr, json.dumps({"error": repr(e)[:300]}).encode())
        finally:
            os._exit(code)
    os.close(wr)
    release.set()
    r._pulling, r._in_flight = False, 0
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
        pytest.fail("the forked child hung (a lock or a queue copied from the parent)")
    out = json.loads(os.read(rd, 65536).decode() or "{}")
    os.close(rd)
    assert status == 0 and out.get("paths") == ["event", "pull"], (status, out)


# ---- XD028C fix round: whole-call deadline, first-send backoff, a failed worker start ----------------------------------
def test_real_transport_deadline_covers_a_dripping_answer():
    stop = threading.Event()

    class Drip(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # a byte every 0.1 s: each read is fast, the whole answer is not (JS: AbortSignal.timeout)
            self.rfile.read(int(self.headers["content-length"]))
            self.send_response(200)
            self.send_header("content-length", "100")
            self.end_headers()
            for _ in range(100):
                if stop.is_set():
                    return
                try:
                    self.wfile.write(b"x")
                    self.wfile.flush()
                except Exception:
                    return
                time.sleep(0.1)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Drip)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        t0 = time.monotonic()
        with pytest.raises(OSError):  # TimeoutError
            xdefend_console._urllib_transport("http://127.0.0.1:%d/api/defend/pull" % srv.server_port, {}, b"{}", 0.5)
        assert time.monotonic() - t0 < 2.0
    finally:
        stop.set()
        srv.shutdown()
        srv.server_close()


def test_a_failed_first_send_keeps_its_backoff(monkeypatch):
    monkeypatch.setattr(xdefend_console, "_DELAY_SCALE", 0.1)  # backoff 2 s -> 0.2 s
    fake = FakeConsole(statuses=[500])
    at = []

    def timed(*a):
        at.append(time.monotonic())
        return fake(*a)
    g = create_guard(reporter=reporter(timed), hints=False, rate_limit=False)
    g.decide(REQ)
    assert g.drain(10.0)
    assert len(at) == 2 and at[1] - at[0] >= 0.15, at  # JS: a new entry has no timer, so its retry waits 2 s


def test_a_worker_that_cannot_start_never_stops_the_sender(monkeypatch):
    real, errs, failed = threading.Thread, [], []

    class Flaky(real):
        def start(self):
            if self.name == "xdefend-console-send" and not failed:
                failed.append(1)
                raise RuntimeError("can't start new thread")
            return real.start(self)
    monkeypatch.setattr(xdefend_console.threading, "Thread", Flaky)
    fake = FakeConsole()
    g = create_guard(reporter=reporter(fake, on_error=errs.append), hints=False, rate_limit=False)
    g.decide(REQ)
    assert g.drain(10.0)
    assert failed and any("start new thread" in str(e) for e in errs) and fake.paths() == ["event"]


def test_forced_body_refusal_applies_when_another_rule_matched():
    """XD031 fix round (HIGH): observe mode, a slammed body-reading rule, a body read the wrong way (unknown charset ->
    UNINSPECTABLE), a path that hits another rule observe-only: 403, the matched rule kept and reported as observed."""
    from xdefend.adapters import UNINSPECTABLE
    for rule, status in (("money.negative-amount", 403), ("ssrf.metadata-host", 403), ("probe.scanner-ua", None)):
        events = []
        g = _slam_guard([{"ruleId": rule, "method": "POST"}], on_event=events.append)
        d = g.decide({"method": "POST", "url": "/.env?x=1", "headers": {"user-agent": "t"}, "ip": "203.0.113.31", "body": UNINSPECTABLE})
        assert (d["respond"]["status"] if d["respond"] else None) == status, rule
        assert d["rule"] == "probe.secret-file"
        assert [(e["ruleId"], e["action"]) for e in events if e["type"] == "rule_match"] == [("probe.secret-file", "observed")]
    # a too-large body under the slammed body rule, another rule matched: 413 as block mode answers it
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}])
    d = g.decide({"method": "POST", "url": "/.env", "headers": {"user-agent": "t"}, "ip": "203.0.113.32", "unread": "too-large"})
    assert d["respond"]["status"] == 413 and d["rule"] == "probe.secret-file"


# ---- XD031C: a body the guard cannot read as text counts as unread under a slammed body-reading rule ------------------
def test_xd031c_unread_bodies_refused_under_slammed_body_rule():
    from xdefend.rules import js_number
    assert js_number(10 ** 400) == "null" and js_number(-(10 ** 400)) == "null" and js_number(10 ** 21) == "1e+21"
    for rule in ("money.negative-amount", "ssrf.metadata-host"):
        for name, body in (("bytes", b'{"amount":-5}'), ("bytearray", bytearray(b"x")), ("memoryview", memoryview(b"x")),
                           ("cycle", _body_of_shape("cycle")),
                           ("deep", _body_of_shape("deep"))):
            g = _slam_guard([{"ruleId": rule, "method": "POST"}])
            d = g.decide({"method": "POST", "url": "/pay", "headers": {}, "ip": "203.0.113.30", "body": body})
            assert d["respond"] and d["respond"]["status"] == 403, (rule, name)
            assert d["rule"] == "body.unscanned", (rule, name)
            # an adapter's views (read whole): an unread view is refused as well, even after another view (a deep view
            # is written whole by the iterative js_stringify: read, not unread)
            if name == "deep":
                continue
            g = _slam_guard([{"ruleId": rule, "method": "POST"}])
            d = g.decide({"method": "POST", "url": "/pay", "headers": {}, "ip": "203.0.113.31", "body": "x", "views": ["x", body]})
            assert d["respond"] and d["respond"]["status"] == 403, ("views", rule, name)
    # an observe-only match of another rule on the first view never skips an unread later view
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}])
    d = g.decide({"method": "POST", "url": "/.env", "headers": {}, "ip": "203.0.113.32", "body": "x", "views": ["x", _body_of_shape("cycle")]})
    assert d["respond"]["status"] == 403 and d["rule"] == "probe.secret-file"
    # a huge integer the guard can write (as null, like JS) is read: a clean body goes on
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}])
    assert g.decide({"method": "POST", "url": "/pay", "headers": {}, "ip": "203.0.113.33", "body": {"n": 10 ** 400, "amount": 5}})["respond"] is None
    # no slam: nothing refused
    g = _slam_guard([])
    assert g.decide({"method": "POST", "url": "/pay", "headers": {}, "ip": "203.0.113.34", "body": _body_of_shape("cycle")})["respond"] is None


# ---- XD031D (REVIEW-XD-PR89): an unread body under a slammed body rule, whatever the disable toggles say -------------
@pytest.mark.parametrize("unread,disable", [("too-large", "body.too-large"), ("encoding", "body.encoding"),
                                            ("UNINSPECTABLE", "body.uninspectable")])
def test_xd031d_unread_body_refused_under_slam_with_its_toggle_off(unread, disable):
    from xdefend.adapters import UNINSPECTABLE
    info = {"method": "POST", "url": "/pay", "headers": {"user-agent": "t"}, "ip": "203.0.113.50"}
    if unread == "UNINSPECTABLE":
        info["body"] = UNINSPECTABLE
    else:
        info["unread"] = unread
    for mode in ("observe", "block"):
        g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], disable=[disable], mode=mode)
        d = g.decide(dict(info))
        assert d["respond"] and d["respond"]["status"] == 403, (mode, unread)
        assert d["rule"] == "body.unscanned"
        g = _slam_guard([], disable=[disable], mode=mode)  # no slam: the toggle keeps the request going
        assert g.decide(dict(info))["respond"] is None, (mode, unread)


def test_xd031d_wsgi_padded_body_past_max_read_refused_with_too_large_off():
    from test_adapters import run_wsgi, wsgi_app
    body = json.dumps({"pad": "a" * 4096, "amount": -5}).encode()
    hdr = {"CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(body))}
    for disable in ([], ["body.too-large"]):
        g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], max_read=1024, disable=disable)
        status = run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers=hdr, body=body)[0]
        assert status[:3] in ("403", "413"), (disable, status)
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], max_read=1024, disable=["body.too-large"])
    assert run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers=hdr, body=body)[0].startswith("403")
    g = _slam_guard([], max_read=1024, disable=["body.too-large"])
    assert run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers=hdr, body=body)[0].startswith("200")


def test_xd031d_slam_ineffective_warned_once_per_slam_when_inspection_off():
    errs = []
    rep = _Sink()
    g = create_guard(reporter=rep, trap={"slam": True}, hints=False, rate_limit=False, inspect_body=False, on_error=lambda e: errs.append(str(e)))
    sid = "0b6f5a8e-8c1d-4f7e-9a2b-3c4d5e6f7a8b"
    rep.sink["apply"]({"slam": [{"id": sid, "ruleId": "money.negative-amount", "method": "POST", "seconds": 3600}]})
    info = {"method": "POST", "url": "/pay", "headers": {"content-length": "13"}, "ip": "203.0.113.51", "body": {"amount": -5}}
    assert g.decide(dict(info))["respond"] is None  # never refused: the body is not inspected
    g.decide(dict(info))
    assert g.decide(dict(info, url="/pay?amount=-5"))["respond"]["status"] == 403  # the query half still enforces
    assert len([e for e in errs if e.startswith("slam_ineffective: body inspection off")]) == 1, errs
    rep.sink["apply"]({"slam": [{"id": sid, "ruleId": "money.negative-amount", "method": "POST", "seconds": 3600}]})
    g.decide(dict(info))
    assert len([e for e in errs if e.startswith("slam_ineffective")]) == 1
    g.decide(dict(info, headers={}))  # no body: never warned
    assert len([e for e in errs if e.startswith("slam_ineffective")]) == 1
    # through WSGI with inspect_body off (the review's probe): 200, warned once
    from test_adapters import run_wsgi, wsgi_app
    errs3 = []
    rep3 = _Sink()
    g3 = create_guard(reporter=rep3, trap={"slam": True}, hints=False, rate_limit=False, inspect_body=False, on_error=lambda e: errs3.append(str(e)))
    rep3.sink["apply"]({"slam": [{"id": sid, "ruleId": "money.negative-amount", "method": "POST", "seconds": 3600}]})
    body = b'{"amount":-5}'
    for _ in range(2):
        assert run_wsgi(g3.wsgi(wsgi_app), path="/pay", method="POST", headers={"CONTENT_TYPE": "application/json", "CONTENT_LENGTH": str(len(body))}, body=body)[0].startswith("200")
    assert len([e for e in errs3 if e.startswith("slam_ineffective: body inspection off")]) == 1, errs3
    # inspection on: no warning
    errs2 = []
    g2 = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], on_error=lambda e: errs2.append(str(e)))
    g2.decide(dict(info, body={"amount": 5}))
    assert errs2 == []


# ---- XD032: FIFO hand-off, pull priority, two-tier share, event retry id, drops once a second --------------------------
class Gate(object):
    """a console that holds every POST until released; records paths in arrival order and the peak in flight."""

    def __init__(self):
        self.release, self.lock, self.cur, self.peak, self.order = threading.Event(), threading.Lock(), 0, 0, []

    def __call__(self, url, headers, body, timeout_s):
        with self.lock:
            self.cur += 1
            self.peak = max(self.peak, self.cur)
            self.order.append(url.rsplit("/api/defend/", 1)[-1])
        self.release.wait(20)
        with self.lock:
            self.cur -= 1
        return 200, {}, b""


def test_slow_console_with_coalesce_zero_and_a_full_cap_never_busy_loops():
    gate, reads = Gate(), [0]

    def clock():
        reads[0] += 1
        return time.time() * 1000
    r = reporter(gate, max_in_flight=1, now=clock)
    for i in range(200):
        r.event("probe.secret-file", "observed", {"ip": "10.%d.0.1" % i, "path": "/.env"})
    time.sleep(0.3)
    reads[0] = 0
    time.sleep(1.0)
    assert reads[0] < 2000, reads[0]  # parity with console.js (whose old timer re-arm read the clock without pause); main's Python passes this too
    assert len(r._waitq) == 199 and gate.peak == 1
    gate.release.set()
    assert r.drain(20.0)
    assert gate.order.count("event") == 200


def test_pull_never_waits_behind_queued_events_or_traps():
    gate = Gate()
    r = reporter(gate, max_in_flight=4, pull_seconds=30)
    for i in range(200):
        r.event("probe.secret-file", "observed", {"ip": "10.%d.0.1" % i, "path": "/.env"})
    for i in range(20):
        r.trap("slam_blocked", {"ip": "203.0.113.%d" % i})
    time.sleep(0.3)
    assert len(r._waitq) > 100 and gate.peak == 3  # events + traps hold max_in_flight - 1
    r.pull()
    end = time.monotonic() + 2
    while "pull" not in gate.order and time.monotonic() < end:
        time.sleep(0.01)
    assert "pull" in gate.order and gate.peak <= 4
    gate.release.set()
    assert r.drain(20.0)


def test_pull_takes_the_head_of_the_queue_with_one_slot():
    order = []

    def slow(url, headers, body, timeout_s):
        order.append(url.rsplit("/api/defend/", 1)[-1])
        time.sleep(0.05)
        return 200, {}, b""
    r = reporter(slow, max_in_flight=1, pull_seconds=30)
    for i in range(10):
        r.event("probe.secret-file", "observed", {"ip": "10.%d.0.1" % i, "path": "/.env"})
    time.sleep(0.02)
    r.pull()
    assert r.drain(10.0)
    assert len(order) == 11 and order[1] == "pull", order


def test_many_48s_of_one_32_stop_at_the_wide_share():
    r = reporter(Gate(), coalesce_ms=60000, on_error=lambda e: None)
    for j in range(18):
        for i in range(30):
            r.event("probe.secret-file", "observed", {"ip": "2001:db8:%x:%x::1" % (j, i), "path": "/.env"})
    assert r._wides["2001:db8::/32"] == 500 and len(r._entries) == 500
    assert r._drops == {"too many sources waiting from one wide network": 40}
    assert max(r._nets.values()) == 30


def test_event_retry_keeps_its_event_id_and_an_answer_resets_the_retries():
    fake = FakeConsole(statuses=[503, 200, 503, 503, 503, 200])
    errs = []
    r = reporter(fake, on_error=errs.append)
    info = {"ip": "203.0.113.9", "path": "/.env"}
    r.event("probe.secret-file", "observed", info)
    assert r.drain(5.0)
    r.event("probe.secret-file", "observed", info)
    assert r.drain(5.0)
    ids = [c[1]["eventId"] for c in fake.calls]
    assert len(ids) == 6 and not errs  # the second batch's 3 retries need the reset after the first one landed
    assert ids[0] == ids[1] and ids[2] == ids[3] == ids[4] == ids[5] and ids[1] != ids[2]


def test_trap_drops_told_once_a_second_with_a_count():
    gate, errs = Gate(), []
    r = reporter(gate, on_error=errs.append)
    for i in range(300):
        r.trap("slam_blocked", {"ip": "203.0.113.9"})
    assert not errs
    end = time.monotonic() + 5
    while not errs and time.monotonic() < end:
        time.sleep(0.02)
    assert [str(e) for e in errs] == ["console reporter: too many trap events waiting; 44 events dropped"]
    gate.release.set()
    assert r.drain(20.0)


def test_guard_trap_source_drops_told_once_a_second():
    import xdefend.guard as gmod
    errs = []

    class Rep(object):
        def attach(self, s):
            pass

        def event(self, *a):
            pass

        def tick(self):
            pass

        def pull(self):
            pass

        def drain(self, t=5.0):
            return True

        def trap(self, kind, info):
            pass
    g = create_guard(reporter=Rep(), hints=False, on_error=errs.append)
    for i in range(gmod.TRAP_SOURCES + 50):
        g._trap_event("slam_blocked", {"ip": "10.%d.%d.1" % (i // 250, i % 250)}, "/x", None)
    assert len(errs) == 1 and "1 trap events dropped" in str(errs[0])  # the first drop is told; the next 49 wait a second
    g._trap_drop_at -= 1000
    g._trap_event("slam_blocked", {"ip": "10.99.0.1"}, "/x", None)
    assert len(errs) == 2 and "50 trap events dropped" in str(errs[1])


# ---- XD032 E (REVIEW-AUTO-XD031 item 14): an unscanned multipart part under a slammed body rule, whatever the toggles --
_BIN = b"\x00\x01\x02\x03\xff\xfe binary {\"amount\":-5}"
_ONLY = (b"--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
         + _BIN + b"\r\n--XB--\r\n")
_WITH_FIELD = b"--XB\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n" + _ONLY


@pytest.mark.parametrize("body", [_ONLY, _WITH_FIELD], ids=["binary-only", "with-field"])
@pytest.mark.parametrize("opts", [{}, {"strict_uploads": True, "disable": ["body.unscanned"]}, {"disable": ["body.unscanned"]}],
                         ids=["strict-off", "strict-unscanned-off", "unscanned-off"])
def test_xd032_unscanned_part_refused_under_slam_whatever_the_toggles(body, opts):
    from test_adapters import run_wsgi, wsgi_app
    hdr = {"CONTENT_TYPE": "multipart/form-data; boundary=XB", "CONTENT_LENGTH": str(len(body))}
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], **opts)
    assert run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers=hdr, body=body)[0].startswith("403")
    g = _slam_guard([], **opts)  # no slam: the toggles keep the upload going
    assert run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers=hdr, body=body)[0].startswith("200")


@pytest.mark.parametrize("opts", [{}, {"strict_uploads": True, "disable": ["body.unscanned"]}], ids=["strict-off", "strict-unscanned-off"])
def test_xd032_asgi_unscanned_part_refused_under_slam(opts):
    from test_adapters import run_asgi, echo_app
    hdr = [("content-type", "multipart/form-data; boundary=XB"), ("content-length", str(len(_ONLY)))]
    for slams, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], 403), ([], 200)):
        g = _slam_guard(slams, **opts)
        sent = run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", headers=hdr, body=_ONLY)
        assert sent[0]["status"] == want, (slams, sent[0])


# ---- XD032B: one batch of an entry in flight, freshness per field, one early re-pull --------------------------------


def test_xd032b_one_batch_of_an_entry_in_flight_failed_batches_never_overwrite(monkeypatch):
    monkeypatch.setattr(xdefend_console, "_DELAY_SCALE", 0.01)  # backoff 2/4 s -> 20/40 ms
    lock, ok, state, errs = threading.Lock(), {}, {"n": 0, "cur": 0, "peak": 0}, []

    def slow(url, headers, body, timeout_s):
        with lock:
            state["n"] += 1
            n = state["n"]
            state["cur"] += 1
            state["peak"] = max(state["peak"], state["cur"])
        time.sleep(0.1)
        b = json.loads(body.decode())
        with lock:
            state["cur"] -= 1
            if n in (2, 3):  # on 5be0003 these two overlap
                return 503, {}, b""
            ok[b["eventId"]] = b["count"]
        return 200, {}, b""
    r = reporter(slow, max_in_flight=4, on_error=errs.append)
    calls, end = 0, time.monotonic() + 0.3
    while time.monotonic() < end:
        r.event("probe.secret-file", "observed", {"ip": "203.0.113.77", "path": "/.env"})
        calls += 1
        time.sleep(0.005)
    assert r.drain(20.0)
    assert not errs, errs
    assert sum(ok.values()) == calls  # every match counted once by an answered event
    assert state["peak"] == 1  # one POST of the entry at a time


def _signed_at(j, t):
    out = json.dumps(dict(j, orgId=ORG)).encode()
    return 200, {DEFEND_SIGNATURE_HEADER: sign(out, t=t)}, out


def test_xd032b_freshness_per_field_an_older_pull_still_applies_fields_no_newer_answer_carried():
    now, applied, gate = int(time.time()), [], threading.Event()

    def console(url, headers, body, timeout_s):
        if url.endswith("/pull"):
            gate.wait(5)  # lands after the event answer
            return _signed_at({"mode": "block", "slam": [], "block": ["198.51.100.2"]}, now - 10)
        out = _signed_at({"block": ["198.51.100.1"], "blockSeconds": 60}, now)
        return out
    r = reporter(console, max_in_flight=4, pull_seconds=30)
    r.attach({"apply": applied.append})
    r.pull()
    r.event("probe.secret-file", "observed", {"ip": "203.0.113.1", "path": "/.env"})
    end = time.monotonic() + 5
    while not applied and time.monotonic() < end:
        time.sleep(0.01)
    gate.set()
    assert r.drain(5.0)
    # W13U-x5: a pull answer without `rising` carries rising: [] (no rules); no newer answer carried it, so it applies
    assert applied == [{"block": ["198.51.100.1"], "blockSeconds": 60}, {"mode": "block", "slam": [], "rising": []}]


def test_xd032b_a_stale_pull_answer_asks_for_one_early_re_pull_never_a_chain():
    T = 1700000000
    clock, paths = [T * 1000.0], []

    def console(url, headers, body, timeout_s):
        p = url.rsplit("/api/defend/", 1)[-1]
        paths.append(p)
        return _signed_at({"mode": "block"}, T) if p == "event" else _signed_at({"mode": "observe"}, T - 5)
    r = reporter(console, pull_seconds=30, now=lambda: clock[0])
    r.attach({"apply": lambda a: None})
    r.event("probe.secret-file", "observed", {"ip": "203.0.113.1", "path": "/.env"})
    assert r.drain(5.0)
    r.pull()
    assert r.drain(5.0)
    clock[0] += 1000
    r.tick()  # the early re-pull
    assert r.drain(5.0)
    for _ in range(10):
        clock[0] += 1000
        r.tick()  # its stale answer asks for none
        assert r.drain(5.0)
    assert paths == ["event", "pull", "pull"]
    clock[0] += 30000
    r.tick()
    assert r.drain(5.0)
    assert paths == ["event", "pull", "pull", "pull"]  # the regular cycle goes on


# ---- XD035: raw ;params in slams and reported paths, opaque plain bodies, decoy coalescing and shares ---------------
def test_xd035_slam_reads_the_raw_params_path():
    g = _slam_guard([{"path": "/admin", "method": "GET"}])
    for url in ("/admin;%2Fx", "/admin%3B%2Fx", "/admin%3b%2Fx", "/admin%253B%2Fx", "/admin;jsessionid=1", "http://h.example/admin;%2Fx?q=1"):
        assert (g.decide({"method": "GET", "url": url, "headers": {}, "ip": "203.0.113.40"})["respond"] or {}).get("status") == 403, url
    for url in ("/admin%2Fx", "/adminx", "/other;%2Fadmin", "/x;y/admin%2Fz"):
        assert g.decide({"method": "GET", "url": url, "headers": {}, "ip": "203.0.113.41"})["respond"] is None, url


def test_xd035_report_path_cuts_raw_and_encoded_params_before_decoding():
    from xdefend.guard import report_path
    for u in ("/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%3btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1",
              "https://h.example/a;jsessionid=S3CR3T/.env#f"):
        assert report_path(u) == "/a/.env", u
    assert report_path("") == "/" and report_path("/caf%C3%A9/x") == "/caf/x"


def test_xd035_reporter_and_trap_paths_drop_params_on_event_unchanged():
    events, local, traps = [], [], []

    class Rep(_Sink):
        def event(self, rule_id, action, info):
            events.append(info["path"])

        def trap(self, kind, info):
            traps.append((kind, info["path"]))
    rep = Rep()
    g = create_guard(reporter=rep, trap={"slam": True}, hints=False, rate_limit=False, on_event=lambda e: local.append(e["path"]))
    for i, u in enumerate(("/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env?x=1")):
        g.decide({"method": "GET", "url": u, "headers": {}, "ip": "203.0.113.%d" % (50 + i)})
    g.drain()
    assert events and all(p == "/a/.env" for p in events), events
    assert any("S3CR3T" in p for p in local)  # the local feed keeps the decoded request path
    rep.sink["apply"]({"slam": [{"id": SLAM_ID, "seconds": 3600, "path": "/admin", "method": "GET"}]})
    g.decide({"method": "GET", "url": "/admin;s=S3CR3T%2Fx", "headers": {}, "ip": "203.0.113.60"})
    g.drain()
    assert ("slam_blocked", "/admin") in traps, traps


@pytest.mark.parametrize("server", ["wsgi", "asgi"])
def test_xd035_opaque_plain_body_unread_under_slammed_body_rule(server):
    from test_adapters import run_wsgi, wsgi_app, run_asgi, echo_app
    body = b"\x00\x01\x02 {\"amount\":-5}"
    for slams, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], 403), ([], 200)):
        g = _slam_guard(slams)
        if server == "wsgi":
            st = run_wsgi(g.wsgi(wsgi_app), path="/pay", method="POST", headers={"CONTENT_TYPE": "application/octet-stream", "CONTENT_LENGTH": str(len(body))}, body=body)[0]
            assert st.startswith(str(want)), (slams, st)
        else:
            sent = run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", headers=[("content-type", "application/octet-stream"), ("content-length", str(len(body)))], body=body)
            assert sent[0]["status"] == want, (slams, sent[0])


def _decoy(transport, **kw):
    errs = []
    return create_decoy_reporter(report_url="https://console.example/api/trip", org_id=ORG, trip_key=TRIP, transport=transport,
                                 on_error=errs.append, **kw), errs


def _dropped(errs):
    out = {}
    for e in errs:
        m = re.match(r"^decoy reporter: (.*); (\d+) dropped$", str(e))
        assert m, str(e)
        out[m.group(1)] = out.get(m.group(1), 0) + int(m.group(2))
    return out


def test_xd035_decoy_coalesces_per_decoy_and_source_key():
    t = [1000000.0]
    calls = []

    def ok(url, headers, body, timeout_s):
        calls.append(json.loads(body.decode()))
        return 200, {}, b""
    rep, errs = _decoy(ok, now=lambda: t[0])
    for d, ip in (("d1", "203.0.113.7"), ("d1", "203.0.113.7"), ("d1", "::ffff:203.0.113.7"), ("d2", "203.0.113.7"), ("d1", "203.0.113.8"),
                  ("d1", None), ("d1", "not-an-ip")):
        rep.trip(d, {"ip": ip, "url": "/admin"})
    assert rep.drain(5) and len(calls) == 5  # repeats coalesced; another decoy, another source and every non-IP touch sent
    t[0] += 5000
    rep.trip("d1", {"ip": "203.0.113.7", "url": "/admin"})
    assert rep.drain(5) and len(calls) == 6
    z, _ = _decoy(ok, coalesce_ms=0)
    for _ in range(3):
        z.trip("d1", {"ip": "203.0.113.7", "url": "/admin"})
    assert z.drain(5) and len(calls) == 9
    f, _ = _decoy(lambda *a: (503, {}, b""), max_retries=0)
    f.trip("d1", {"ip": "203.0.113.7", "url": "/a"})
    assert f.drain(5)
    f.trip("d1", {"ip": "203.0.113.7", "url": "/a"})
    assert f.drain(5) and f._open == 0 and not f._wins  # a report that got no answer frees its pair
    assert errs == []


def test_xd035_decoy_network_shares_and_drops_once_a_second():
    t = 1000000.0
    sent = []
    rep, errs = _decoy(lambda *a: (sent.append(1), (200, {}, b""))[1], now=lambda: t)
    for i in range(320):  # answered in tens (under the outstanding shares, tested below)
        rep.trip("d%d" % i, {"ip": "198.51.100.9", "url": "/x"})
        if i % 10 == 9:
            rep.drain(5)
    assert len(rep._wins) == 312  # one /24 holds at most 312 pairs
    assert len(sent) == 316  # past the share a touch is sent without coalescing (XD035C), 4 at once per network (XD035D)
    for c in range(1, 10):
        for i in range(100):
            rep.trip("d", {"ip": "198.51.%d.%d" % (100 + c, i), "url": "/x"})
            if i % 10 == 9:
                rep.drain(5)
    assert len(rep._wins) == 500  # one /16 holds at most 500
    # past the /16's 500 pairs: uncoalesced, 4 at once per /24 and 20 at once per /16 (4 spent above; W11B item 22)
    assert len(sent) == 316 + 100 + 88 + 4 + 3 * 4
    time.sleep(1.1)
    # the /24 that spends the /16's last token loses the rest of its touches to the /16 bucket (checked first)
    assert _dropped(errs) == {"too many uncoalesced reports from one network": 4 + 8 + 2 * 96,
                              "too many uncoalesced reports from one wide network": 96 + 4 * 100}
    release = threading.Event()

    def stuck(*a):
        release.wait(5)
        return 200, {}, b""
    o, oerrs = _decoy(stuck, coalesce_ms=0)
    for i in range(20):
        o.trip("d", {"ip": "192.0.2.1", "url": "/x"})
    for i in range(20):
        o.trip("d", {"ip": "192.0.%d.1" % (3 + i % 2), "url": "/x"})
    assert oerrs == [] and o._open == 16 + 9
    release.set()
    assert o.drain(10)
    deadline = time.monotonic() + 5
    while len(oerrs) < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert sorted(str(e) for e in oerrs) == ["decoy reporter: too many reports outstanding from one network; 4 dropped",
                                             "decoy reporter: too many reports outstanding from one wide network; 11 dropped"]


def test_xd035c_decoy_full_window_table_sends_a_new_source_uncoalesced():
    from xdefend_console import MAX_SOURCES
    t = 1000000.0
    sent = []
    rep, errs = _decoy(lambda url, h, body, to: (sent.append(json.loads(body.decode())["source"]["ip"]), (200, {}, b""))[1], now=lambda: t)
    n = 0
    for w in range(10):  # 10 /16s x 500 sources (two /24s of 250), under the 312 / 500 shares: 5,000 pairs held
        for i in range(500):
            rep.trip("d", {"ip": "10.%d.%d.%d" % (w, 0 if i < 250 else 1, i % 250), "url": "/x"})
            n += 1
            if n % 10 == 0:
                rep.drain(5)
    assert rep.drain(5) and len(rep._wins) == MAX_SOURCES and len(sent) == MAX_SOURCES
    for _ in range(2):  # a different real source's first touch (and the next: no window held) is sent
        rep.trip("d", {"ip": "203.0.113.50", "url": "/x"})
        assert rep.drain(5)
    rep.trip("d", {"ip": "10.0.0.1", "url": "/x"})  # a pair already held still coalesces
    assert rep.drain(5)
    assert sent[MAX_SOURCES:] == ["203.0.113.50", "203.0.113.50"]
    time.sleep(1.1)
    assert errs == []


def _full_table(rep):
    n = 0
    for w in range(10):  # 10 /16s x two /24s of 250 sources: 5,000 pairs held
        for i in range(500):
            rep.trip("d", {"ip": "10.%d.%d.%d" % (w, 0 if i < 250 else 1, i % 250), "url": "/x"})
            n += 1
            if n % 10 == 0:
                rep.drain(5)
    assert rep.drain(5)


def test_xd035d_decoy_windowless_touches_are_rate_bounded():
    from xdefend_console import MAX_SOURCES
    t = [1000000.0]
    sent = []
    rep, errs = _decoy(lambda url, h, body, to: (sent.append(1), (200, {}, b""))[1], now=lambda: t[0])
    _full_table(rep)
    assert len(rep._wins) == MAX_SOURCES and len(sent) == MAX_SOURCES

    def flood():
        for r in range(10):  # new /32s inside the 20 flooding /24s (each holds windows)
            for w in range(10):
                for v in (0, 1):
                    rep.trip("d", {"ip": "10.%d.%d.%d" % (w, v, 250 + r % 5), "url": "/x"})
            assert rep.drain(5)
    flood()
    assert len(sent) == 5050  # the global bucket bounds the windowless flood
    rep.trip("d", {"ip": "203.0.113.50", "url": "/x"})  # a quiet network's first touch goes (the quiet reserve)
    rep.trip("d", {"ip": "203.0.113.51", "url": "/x"})  # its next is no longer quiet: the global bucket is empty
    assert rep.drain(5) and len(sent) == 5051
    for i in range(20):
        rep.trip("d", {"ip": "100.%d.0.1" % (64 + i), "url": "/x"})
    assert rep.drain(5) and len(sent) == 5051 + 9  # the quiet reserve holds 10 first touches (each its own quiet /16)
    t[0] += 1000  # one second: 50 more in all, 2 more per network, 10 more quiet first touches
    before = len(sent)
    flood()
    assert len(sent) - before == 50
    for i in range(20):
        rep.trip("d", {"ip": "100.%d.0.1" % (84 + i), "url": "/x"})
    assert rep.drain(5) and len(sent) - before == 60  # at most 60 windowless touches a second
    t[0] += 2000
    b2 = len(sent)
    for i in range(10):
        rep.trip("d", {"ip": "192.0.2.%d" % i, "url": "/x"})
    assert rep.drain(5) and len(sent) - b2 == 4  # one /24: a burst of 4
    deadline = time.monotonic() + 5
    while sum(_dropped(errs).values()) < 328 and time.monotonic() < deadline:
        time.sleep(0.02)
    # second flood: the first 10 /24s had 1 token left (+2), spend 3 in the global 50 and are then empty for 7 rounds (70)
    assert _dropped(errs) == {"too many uncoalesced reports": 150 + 1 + 11 + 80 + 10, "too many uncoalesced reports from one network": 70 + 6}


def test_xd035d_decoy_last_outstanding_slots_kept_for_quiet_networks():
    release = threading.Event()
    calls = []

    def stuck(url, headers, body, timeout_s):
        calls.append(1)
        release.wait(5)
        return 200, {}, b""
    rep, errs = _decoy(stuck)
    for w in range(10):  # 10 /16s x two /24s x 12 sources: 240 outstanding, every network with some open
        for v in (0, 1):
            for i in range(12):
                rep.trip("d", {"ip": "10.%d.%d.%d" % (w, v, i), "url": "/x"})
    rep.trip("d", {"ip": "10.0.0.200", "url": "/x"})
    rep.trip("d", {"ip": "10.9.1.200", "url": "/x"})
    for i in range(17):  # quiet networks: one touch each from 3 /24s
        rep.trip("d", {"ip": "203.0.%d.%d" % (113 + i % 3, i), "url": "/x"})
    assert rep._open == 240 + 3
    for i in range(20):
        rep.trip("d", {"ip": "198.18.%d.1" % i, "url": "/x"})
    assert rep._open == xdefend_console.MAX_DECOY_OUTSTANDING  # the reserve fills with quiet first touches, then the cap
    release.set()
    assert rep.drain(10) and len(calls) == 256
    deadline = time.monotonic() + 5
    while not errs and time.monotonic() < deadline:
        time.sleep(0.02)
    assert [str(e) for e in errs] == ["decoy reporter: too many reports outstanding; 23 dropped"]


def test_xd035_decoy_touch_path_from_the_raw_target():
    calls = []

    def ok(url, headers, body, timeout_s):
        calls.append(json.loads(body.decode())["source"]["path"])
        return 200, {}, b""
    rep, _ = _decoy(ok, coalesce_ms=0)
    for u in ("/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env?q=1", "/a%3btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env",
              "https://h.example/a;jsessionid=S3CR3T/.env#f"):
        rep.trip("d", {"ip": "203.0.113.9", "url": u})
        assert rep.drain(5)
    rep.trip("d", {"ip": "203.0.113.9", "path": "/a;token=x/S3CR3T/.env"})
    assert rep.drain(5)
    assert calls == ["/a/.env"] * 5 + ["/a"]


# ---- XD035B: rebuilt (already-decoded) targets, the literal-';' slam reading, unread plain bodies --------------------
class _EvRep(_Sink):
    def __init__(self):
        super().__init__()
        self.paths = []

    def event(self, rule_id, action, info):
        self.paths.append(info["path"])


def test_xd035b_report_path_on_a_decoded_url_cuts_from_the_first_semicolon():
    from xdefend.guard import report_path
    assert report_path("/a;token=x/S3CR3T/.env", True) == "/a"
    assert report_path("/a;token=x/S3CR3T/.env?q=1", True) == "/a"
    assert report_path("/a/.env", True) == "/a/.env"
    assert report_path("/a;token=x%2FS3CR3T/.env") == "/a/.env"  # a raw target keeps the per-segment cut


def test_xd035b_wsgi_without_raw_uri_reports_no_param_tail():
    from test_adapters import run_wsgi, wsgi_app
    rep = _EvRep()
    g = create_guard(reporter=rep, hints=False, rate_limit=False)
    run_wsgi(g.wsgi(wsgi_app), path="/a;token=x/S3CR3T/.env")  # no RAW_URI / REQUEST_URI: url rebuilt from PATH_INFO
    g.drain()
    assert rep.paths and all("S3CR3T" not in p and p == "/a" for p in rep.paths), rep.paths
    from xdefend.adapters import info_from_environ, fallback_info_environ
    env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/a;t=x/S3CR3T/.env", "SCRIPT_NAME": "", "QUERY_STRING": ""}
    assert info_from_environ(g, env).get("url_decoded") is True
    assert fallback_info_environ(env).get("url_decoded") is True
    assert info_from_environ(g, dict(env, RAW_URI="/a;t=x%2FS3CR3T/.env")).get("url_decoded") is None


def test_xd035b_asgi_without_raw_path_reports_no_param_tail():
    import asyncio
    from test_adapters import echo_app
    rep = _EvRep()
    g = create_guard(reporter=rep, hints=False, rate_limit=False)
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        sent.append(m)
    scope = {"type": "http", "method": "GET", "path": "/a;token=x/S3CR3T/.env", "query_string": b"", "headers": [],
             "client": ("203.0.113.70", 5000)}  # no raw_path
    asyncio.run(g.asgi(echo_app)(scope, receive, send))
    g.drain()
    assert rep.paths and all(p == "/a" for p in rep.paths), rep.paths


def test_xd035b_django_without_raw_uri_reports_no_param_tail():
    class HttpResponse(dict):
        def __init__(self, text, status=200, content_type=None):
            super().__init__()
            self.text, self.status_code, self.content_type = text, status, content_type
    rep = _EvRep()
    django, conf, http = types.ModuleType("django"), types.ModuleType("django.conf"), types.ModuleType("django.http")
    conf.settings = types.SimpleNamespace(XDEFEND={"mode": "observe", "hints": False, "rate_limit": False, "reporter": rep})
    http.HttpResponse = HttpResponse
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})
    try:
        from xdefend.django import XDefendMiddleware
        mw = XDefendMiddleware(lambda req: "view")
        req = types.SimpleNamespace(META={"REQUEST_METHOD": "GET", "PATH_INFO": "/a;token=x/S3CR3T/.env", "QUERY_STRING": "",
                                          "REMOTE_ADDR": "203.0.113.71"}, body=b"")
        assert mw(req) == "view"
        mw.guard.drain()
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    assert rep.paths and all(p == "/a" for p in rep.paths), rep.paths


def test_xd035b_decoy_touch_on_a_decoded_url_cuts_from_the_first_semicolon():
    calls = []

    def ok(url, headers, body, timeout_s):
        calls.append(json.loads(body.decode())["source"]["path"])
        return 200, {}, b""
    rep, _ = _decoy(ok, coalesce_ms=0)
    rep.trip("d", {"ip": "203.0.113.9", "url": "/a;token=x/S3CR3T/.env?q=1", "url_decoded": True})
    assert rep.drain(5)
    rep.trip("d", {"ip": "203.0.113.9", "url": "/a;token=x%2FS3CR3T/.env"})
    assert rep.drain(5)
    assert calls == ["/a", "/a/.env"]


def test_xd035b_slam_literal_semicolon_reading():
    from xdefend.guard import slam_literal_reading
    assert slam_literal_reading("/api/x/..%3B/../../admin;%2Fx") == "/api/x/..;/../../admin"
    assert slam_literal_reading("/a%3Bb%2F..%2Fadmin;%2Fx?q") == "/a;b/../admin"
    assert slam_literal_reading("/admin%3B%2Fx") is None
    g = _slam_guard([{"path": "/api/admin", "method": "GET"}])
    assert (g.decide({"method": "GET", "url": "/api/x/..%3B/../../admin;%2Fx", "headers": {}, "ip": "203.0.113.72"})["respond"] or {}).get("status") == 403
    g = _slam_guard([{"path": "/admin", "method": "GET"}])
    assert (g.decide({"method": "GET", "url": "/a%3Bb%2F..%2Fadmin;%2Fx", "headers": {}, "ip": "203.0.113.73"})["respond"] or {}).get("status") == 403


class _Boom(object):
    def read(self, *a):
        raise IOError("reset by peer")


@pytest.mark.parametrize("case", ["raises", "chunked-unterminated"])
def test_xd035b_plain_body_read_failure_unread_under_slammed_body_rule(case):
    from test_adapters import wsgi_app
    import io
    for slams, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], "403"), ([], "200")):
        g = _slam_guard(slams, on_error=lambda e: None)
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.74", "SCRIPT_NAME": "",
               "CONTENT_TYPE": "application/json"}
        if case == "raises":
            env.update({"CONTENT_LENGTH": "15", "wsgi.input": _Boom()})
        else:  # chunked, the server never says the stream ends (no wsgi.input_terminated): the body cannot be read
            env.update({"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input": io.BytesIO(b'{"amount":-5}')})
        out = {}

        def sr(status, headers, exc_info=None):
            out["status"] = status
        try:
            list(g.wsgi(wsgi_app)(env, sr))
        except IOError:
            pass  # the app reads the broken stream itself
        if want == "403":
            assert out.get("status", "").startswith("403"), (case, out)
        else:
            assert not out.get("status", "").startswith("403"), (case, out)
    from xdefend.adapters import info_from_environ
    g = _slam_guard([])
    assert info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "CONTENT_TYPE": "application/json",
                                 "CONTENT_LENGTH": "4"}, lambda cap: None).get("body_unscanned") is True
    assert info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "CONTENT_TYPE": "application/json"},
                             lambda cap: None).get("body_unscanned") is None
    assert info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "CONTENT_TYPE": "multipart/form-data; boundary=x",
                                 "CONTENT_LENGTH": "40"}, None, lambda scan: False).get("body_unscanned") is True


# ---- XD035C: a declared multipart body that yields no bytes (stream already consumed) is unscanned ----------------
_MP_CT = "multipart/form-data; boundary=xb"


def _mp(amount):
    return ('--xb\r\nContent-Disposition: form-data; name="amount"\r\n\r\n%s\r\n--xb--\r\n' % amount).encode()


@pytest.mark.parametrize("drained", [False, True])
def test_xd035c_wsgi_consumed_multipart_input_unread_under_slammed_body_rule(drained):
    from test_adapters import wsgi_app
    import io
    for slams, amount, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], "-5", "403"),
                                ([{"ruleId": "money.negative-amount", "method": "POST"}], "5", "403" if drained else "200"),
                                ([], "-5", "200")):
        g = _slam_guard(slams, on_error=lambda e: None)
        body = _mp(amount)
        stream = io.BytesIO(body)
        if drained:
            stream.read()  # an earlier WSGI layer already read the whole body
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.75", "SCRIPT_NAME": "",
               "CONTENT_TYPE": _MP_CT, "CONTENT_LENGTH": str(len(body)), "wsgi.input": stream}
        out = {}

        def sr(status, headers, exc_info=None):
            out["status"] = status
        list(g.wsgi(wsgi_app)(env, sr))
        assert out.get("status", "")[:3] == want, (drained, slams, amount, out)
    from xdefend.adapters import info_from_environ
    g = _slam_guard([])
    # no declared body (no length, no transfer-encoding): nothing to scan, nothing marked
    assert info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "CONTENT_TYPE": _MP_CT}, None,
                             lambda scan: True).get("body_unscanned") is None
    assert info_from_environ(g, {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "CONTENT_TYPE": _MP_CT, "CONTENT_LENGTH": "40"},
                             None, lambda scan: True).get("body_unscanned") is True


def test_xd035d_wsgi_multipart_shorter_than_its_length_unread_under_slammed_body_rule():
    """an earlier WSGI layer read the first form (the bytes the app may act on) and left a trailing benign form: the
    stream ends before CONTENT_LENGTH, the guard saw only the rest, so a slammed body rule refuses it (Go shortOfLength)."""
    from test_adapters import wsgi_app
    import io
    first = _mp("-5")
    body = first + _mp("5")
    for slams, short, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], True, "403"),
                               ([{"ruleId": "money.negative-amount", "method": "POST"}], False, "403"),
                               ([], True, "200")):
        g = _slam_guard(slams, on_error=lambda e: None)
        stream = io.BytesIO(body)
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.77", "SCRIPT_NAME": "",
               "CONTENT_TYPE": _MP_CT, "CONTENT_LENGTH": str(len(body)), "wsgi.input": stream}
        if short:
            stream.read(len(first))  # the earlier layer's read: the benign trailing form is all the guard gets
        else:
            env["wsgi.input"] = io.BytesIO(first)  # the whole body (the bad form) reaches the guard: scanned, 403
            env["CONTENT_LENGTH"] = str(len(first))
        out = {}

        def sr(status, headers, exc_info=None):
            out["status"] = status
        list(g.wsgi(wsgi_app)(env, sr))
        assert out.get("status", "")[:3] == want, (slams, short, out)
    # a benign whole body under the slam still passes (only the short read is unscanned)
    g = _slam_guard([{"ruleId": "money.negative-amount", "method": "POST"}], on_error=lambda e: None)
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.78", "SCRIPT_NAME": "",
           "CONTENT_TYPE": _MP_CT, "CONTENT_LENGTH": str(len(_mp("5"))), "wsgi.input": io.BytesIO(_mp("5"))}
    out = {}
    list(g.wsgi(wsgi_app)(env, lambda status, headers, exc_info=None: out.update(status=status)))
    assert out["status"][:3] == "200", out


def _django_status(slams, req_attrs):
    import io

    class HttpResponse(dict):
        def __init__(self, text="", status=200, content_type=None):
            super().__init__()
            self.text, self.status_code, self.content_type = text, status, content_type
    rep = _Sink()
    django, conf, http = types.ModuleType("django"), types.ModuleType("django.conf"), types.ModuleType("django.http")
    conf.settings = types.SimpleNamespace(XDEFEND={"hints": False, "rate_limit": False, "reporter": rep, "trap": {"slam": True},
                                                   "on_error": lambda e: None})
    http.HttpResponse = HttpResponse
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})
    try:
        from xdefend.django import XDefendMiddleware
        mw = XDefendMiddleware(lambda req: HttpResponse("view"))
        rep.sink["apply"]({"slam": [dict({"id": SLAM_ID, "seconds": 3600}, **s) for s in slams]})
        body = req_attrs.pop("raw")
        cl = req_attrs.pop("cl", len(body))
        attrs = dict({"_stream": io.BytesIO(body), "_read_started": False}, **req_attrs)
        req = types.SimpleNamespace(META={"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.76",
                                          "CONTENT_TYPE": _MP_CT, "CONTENT_LENGTH": str(cl)}, **attrs)
        return mw(req).status_code
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_xd035c_django_post_already_read_by_an_earlier_middleware_is_unread_under_slammed_body_rule():
    slam = [{"ruleId": "money.negative-amount", "method": "POST"}]
    # fresh stream: scanned, the slammed rule refuses the negative amount
    assert _django_status(slam, {"raw": _mp("-5")}) == 403
    # an earlier middleware read request.POST: the stream is at EOF and _post/_files are cached -> never scanned -> 403
    b, ok = _mp("-5"), _mp("5")
    assert _django_status(slam, {"raw": b"", "cl": len(b), "_post": {"amount": "-5"}, "_files": {}, "_read_started": True}) == 403
    # partly read (some bytes left) with POST cached: still not scanned whole -> 403, even with a harmless tail
    assert _django_status(slam, {"raw": ok[10:], "cl": len(ok), "_read_started": True}) == 403
    # an earlier middleware read request.body: Django keeps the bytes (request._body) and resets the stream to them,
    # so they are scanned, not refused blind
    assert _django_status(slam, {"raw": ok, "_body": ok, "_read_started": True}) == 200
    assert _django_status(slam, {"raw": b"", "cl": len(b), "_body": b, "_read_started": True}) == 403
    # no slam: nothing changes
    assert _django_status([], {"raw": b"", "cl": len(b), "_post": {"amount": "-5"}, "_files": {}, "_read_started": True}) == 200


@pytest.mark.parametrize("ct", [_MP_CT, "application/json"])
def test_xd035c_asgi_consumed_body_unread_under_slammed_body_rule(ct):
    # an outer ASGI middleware already took the body and hands on an empty final message while content-length > 0
    from test_adapters import run_asgi, echo_app
    for slams, body, want in (([{"ruleId": "money.negative-amount", "method": "POST"}], b"", 403),
                              ([{"ruleId": "money.negative-amount", "method": "POST"}], _mp("5") if ct == _MP_CT else b'{"amount":5}', 200),
                              ([], b"", 200)):
        g = _slam_guard(slams, on_error=lambda e: None)
        n = len(_mp("-5"))
        sent = run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", body=body,
                           headers=[("content-type", ct), ("content-length", str(len(body) or n))])
        assert sent[0]["status"] == want, (ct, slams, body, sent[0])


# ---- W11D-4 (AUTO-SEC-W11D2 3, 4): a body consumed before the guard with no length headers; a folded length alias ----
_SLAM_NEG = [{"ruleId": "money.negative-amount", "method": "POST"}]


@pytest.mark.parametrize("ct", [_MP_CT, "application/json", "application/x-www-form-urlencoded"])
def test_w11d4_wsgi_consumed_body_without_length_is_unknown_under_the_option(ct):
    from test_adapters import wsgi_app
    import io
    for on in (True, False):
        for terminated in (True, False):
            g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
            env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.79", "SCRIPT_NAME": "",
                   "CONTENT_TYPE": ct, "wsgi.input": io.BytesIO(b"")}
            if terminated:
                env["wsgi.input_terminated"] = True  # the server says the stream ends; an earlier layer already read it
            out = {}
            list(g.wsgi(wsgi_app)(env, lambda status, headers, exc_info=None: out.update(status=status)))
            assert out["status"][:3] == ("403" if on else "200"), (ct, on, terminated, out)
    # no Content-Type, no length: a request without a body is never refused
    g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=True)
    env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.79", "SCRIPT_NAME": "",
           "wsgi.input": io.BytesIO(b""), "wsgi.input_terminated": True}
    out = {}
    list(g.wsgi(wsgi_app)(env, lambda status, headers, exc_info=None: out.update(status=status)))
    assert out["status"][:3] == "200", out


@pytest.mark.parametrize("ct", [_MP_CT, "application/json"])
def test_w11d4_asgi_consumed_body_without_length_is_unknown_under_the_option(ct):
    # HTTP/2: no content-length; an outer ASGI middleware took the body and hands on an empty final message
    from test_adapters import run_asgi, echo_app
    for on in (True, False):
        g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=on)
        sent = run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", body=b"", headers=[("content-type", ct)])
        assert sent[0]["status"] == (403 if on else 200), (ct, on, sent[0])
    g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=True)
    assert run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", body=b"")[0]["status"] == 200  # no evidence


def test_w11d4_wsgi_length_comes_only_from_content_length():
    """a client header "Content_Length" arrives as HTTP_CONTENT_LENGTH: it never makes a body of unknown length known"""
    from test_adapters import wsgi_app
    from xdefend.adapters import info_from_environ
    import io
    body = b'{"amount":5}'
    for alias, want in ((True, "403"), (False, "200")):
        g = _slam_guard(_SLAM_NEG, on_error=lambda e: None, fail_closed_unknown_length=True)
        env = {"REQUEST_METHOD": "POST", "PATH_INFO": "/pay", "QUERY_STRING": "", "REMOTE_ADDR": "203.0.113.80", "SCRIPT_NAME": "",
               "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(body)}
        if alias:
            env.update({"wsgi.input_terminated": True, "HTTP_CONTENT_LENGTH": str(len(body))})
        else:
            env["CONTENT_LENGTH"] = str(len(body))
        out = {}
        list(g.wsgi(wsgi_app)(env, lambda status, headers, exc_info=None: out.update(status=status)))
        assert out["status"][:3] == want, (alias, out)
    h = info_from_environ(_slam_guard([]), {"REQUEST_METHOD": "POST", "PATH_INFO": "/", "CONTENT_TYPE": "application/json",
                                            "HTTP_CONTENT_LENGTH": "0", "HTTP_CONTENT_TYPE": "text/plain"})["headers"]
    assert "content-length" not in h and h["content-type"] == "application/json"


# ---- W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam -------
def test_w11c_trap_source_cap_never_drops_rule_slammed():
    import xdefend.guard as gmod
    traps = []

    class Rep(_Sink):
        def trap(self, kind, info):
            traps.append((kind, info["ref"]))

    rep = Rep()
    g = create_guard(reporter=rep, trap={"slam": True}, hints=False, rate_limit=False, now=lambda: 1e12,
                     on_error=lambda e: None)
    one = {"id": SLAM_ID, "seconds": 600, "path": "/admin", "method": "GET"}
    rep.sink["apply"]({"slam": [one]})
    for i in range(gmod.TRAP_SOURCES + 10):
        g.decide({"method": "GET", "url": "/admin", "headers": {}, "ip": "10.%d.%d.1" % (i >> 8 & 255, i & 255)})
    blocked = lambda: len([t for t in traps if t[0] == "slam_blocked"])  # noqa: E731
    assert blocked() == gmod.TRAP_SOURCES - 1  # the table is full: the first rule_slammed holds one slot
    id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
    rep.sink["apply"]({"slam": [one, {"id": id2, "seconds": 600, "path": "/export", "method": "GET"}]})
    assert [r for k, r in traps if k == "rule_slammed"] == [SLAM_ID, id2]  # the new slam's notice is sent
    d = g.decide({"method": "GET", "url": "/admin", "headers": {}, "ip": "10.200.0.1"})
    assert d["respond"] and d["respond"]["status"] == 403  # blocking is unaffected
    assert blocked() == gmod.TRAP_SOURCES - 1  # a new attacker source is still capped


def test_w11b_item22_decoy_windowless_wide_bucket_and_wide_aware_quiet():
    # JS twin: console-queue.test.js "W11B item 22 decoy"
    t = [1000000.0]
    sent = []
    rep, errs = _decoy(lambda url, h, body, to: (sent.append(1), (200, {}, b""))[1], now=lambda: t[0])
    _full_table(rep)
    for i in range(50):  # drain the global bucket with first touches from 50 quiet /16s
        rep.trip("d", {"ip": "100.%d.0.1" % (64 + i), "url": "/x"})
    assert rep.drain(5) and len(sent) == 5050
    # rotating /48s inside one /32 (and /24s inside one /16): only the first is quiet; the rest cannot drain the reserve
    for i in range(20):
        rep.trip("d", {"ip": "2001:db8:%x::1" % i, "url": "/x"})
    for i in range(20):
        rep.trip("d", {"ip": "198.18.%d.1" % i, "url": "/x"})
    assert rep.drain(5) and len(sent) == 5052  # one quiet first touch per wide network
    rep.trip("d", {"ip": "203.0.113.50", "url": "/x"})
    assert rep.drain(5) and len(sent) == 5053  # a really quiet network's first touch still goes
    t[0] += 2000  # inside the table's 5 s windows: still windowless
    b = len(sent)
    for i in range(40):
        rep.trip("d", {"ip": "2001:db8:%x::2" % i, "url": "/x"})
    assert rep.drain(5) and len(sent) - b == 20  # one /32: a burst of 20 across 40 /48s
    deadline = time.monotonic() + 5
    while sum(_dropped(errs).values()) < 58 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert _dropped(errs) == {"too many uncoalesced reports": 19 + 19, "too many uncoalesced reports from one wide network": 20}


DU = json.load(open(os.path.join(REPO, "conformance", "decoy-uncoalesced-cases.json"), encoding="utf-8"))


@pytest.mark.parametrize("case", DU["cases"], ids=[c["id"] for c in DU["cases"]])
def test_w11b3_decoy_paced_wide_network_quiet_limit(case):
    """a paced wide network (a touch every 110 ms, each from a fresh /24 | /48) stays quiet but takes at most ~1
    quiet-reserve touch a second (conformance/decoy-uncoalesced-cases.json; JS twin: console-queue.test.js "W11B-3 decoy")"""
    t = [1000000.0]
    ips = []
    rep, _ = _decoy(lambda url, h, body, to: (ips.append(json.loads(body.decode())["source"]["ip"]), (200, {}, b""))[1],
                    now=lambda: t[0], coalesce_ms=DU["defaults"]["coalesceMs"])
    _full_table(rep)
    k = [0]

    def flood(n):
        for _ in range(n):
            rep.trip("d", {"ip": "10.%d.%d.1" % (k[0] % 10, 2 + k[0] // 10), "url": "/x"})
            k[0] += 1
        assert rep.drain(5)

    flood(case["setupFlood"])
    sent = []
    for i in range(case["touches"]):
        t[0] += case["everyMs"]
        flood(case["perStepFlood"])
        ip = case["attacker"].replace("{i}", str(i)).replace("{x}", "%x" % i)
        before = len(ips)
        rep.trip("d", {"ip": ip, "url": "/x"})
        assert rep.drain(5)
        if ips[before:] == [ip]:
            sent.append(i)
        else:
            assert ips[before:] == []
    assert sent == case["sent"]


@pytest.mark.parametrize("kind", ["multipart", "json"])
def test_w11b_item22_asgi_body_shorter_than_its_length_unscanned_under_slammed_body_rule(kind):
    """an outer ASGI middleware consumed the first bytes (the bad form or JSON): the stream ends before Content-Length and
    the guard saw only a benign rest, so a slammed body rule refuses it (WSGI and Go already do; W11B item 22)."""
    from test_adapters import run_asgi, echo_app
    if kind == "multipart":
        first, rest, ct = _mp("-5"), _mp("5"), _MP_CT
    else:
        first, rest, ct = b'{"amount": -5}', b'{"amount": 5}', "application/json"
    slam = [{"ruleId": "money.negative-amount", "method": "POST"}]
    for slams, body, length, want in ((slam, rest, len(first) + len(rest), 403),  # short: only the rest reached the guard
                                      (slam, rest, len(rest), 200),  # whole benign body under the slam: scanned, passes
                                      ([], rest, len(first) + len(rest), 200)):  # no slam: nothing changes
        g = _slam_guard(slams, on_error=lambda e: None)
        hdr = [("content-type", ct), ("content-length", str(length))]
        sent = run_asgi(g.asgi(echo_app), path=b"/pay", method="POST", headers=hdr, body=body)
        assert sent[0]["status"] == want, (kind, slams, length, sent[0])


def test_w11b_item13_hung_dns_lookup_is_inside_the_whole_call_deadline(monkeypatch):
    """getaddrinfo takes no timeout: a hung system resolver must not hold the call past timeout_s (W11B item 13)."""
    from xdefend_console import _urllib_transport
    import socket as _socket
    real, release = _socket.getaddrinfo, threading.Event()

    def hung(host, *a, **k):
        if host == "hung.invalid":
            release.wait(3)
            raise _socket.gaierror("hung")
        return real(host, *a, **k)
    monkeypatch.setattr(_socket, "getaddrinfo", hung)
    try:
        for url in ("http://hung.invalid:9/api/defend", "https://hung.invalid:9/api/defend"):
            start = time.monotonic()
            with pytest.raises(Exception):
                _urllib_transport(url, {"content-type": "application/json"}, b"{}", 0.3)
            assert time.monotonic() - start < 1.5, url
    finally:
        release.set()



def test_w11b2_slow_healthy_resolver_16_events_and_a_pull_all_get_through(monkeypatch):
    """AUTO-SEC-W11B 1: a slow but healthy resolver and a burst of 16 reports must not take every DNS lookup slot so the
    policy pull fails at once: calls to the same (host, port) share one in-flight lookup and wait up to their deadline."""
    from xdefend_console import _urllib_transport
    import socket as _socket

    class Ok(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", "0") or 0))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    class Srv(http.server.ThreadingHTTPServer):
        request_queue_size = 64  # 17 connects at once: the default backlog (5) drops some on macOS (EINVAL / reset)
    srv = Srv(("127.0.0.1", 0), Ok)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    real, lookups = _socket.getaddrinfo, []

    def slow(host, *a, **k):
        if host == "slow.test":
            lookups.append(host)
            time.sleep(0.4)
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)
    monkeypatch.setattr(_socket, "getaddrinfo", slow)
    results, lock = {}, threading.Lock()

    def call(name, path):
        try:
            st = _urllib_transport("http://slow.test:%d%s" % (port, path), {"content-type": "application/json"}, b"{}", 3.0)[0]
        except Exception as e:  # noqa: BLE001 - recorded for the assertion
            st = repr(e)
        with lock:
            results[name] = st
    try:
        events = [threading.Thread(target=call, args=("event%d" % i, "/api/defend/events")) for i in range(16)]
        for t in events:
            t.start()
        time.sleep(0.1)  # the burst holds its lookups when the pull starts
        pull = threading.Thread(target=call, args=("pull", "/api/defend/pull"))
        pull.start()
        for t in events + [pull]:
            t.join(10)
        assert results.get("pull") == 200, results.get("pull")
        assert all(results.get("event%d" % i) == 200 for i in range(16)), results
        assert len(lookups) <= 2, len(lookups)  # one shared lookup per (host, port), not one per call
    finally:
        srv.shutdown()
        srv.server_close()


def test_w11b2_a_hung_name_cannot_take_the_slots_the_console_pull_needs(monkeypatch):
    """AUTO-SEC-W11B 1: past _DNS_JOIN_S a call starts a fresh lookup, but one (host, port) the resolver hangs on (a decoy
    report_url, say) holds at most _DNS_PER_KEY slots, so a pull to the console's own (healthy) host still resolves."""
    import xdefend_console as xc
    import socket as _socket

    class Ok(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", "0") or 0))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    real, release, hung = _socket.getaddrinfo, threading.Event(), []

    def resolver(host, *a, **k):
        if host == "hung.test":
            hung.append(host)
            release.wait(20)
            raise _socket.gaierror(8, "hung")
        if host == "console.test":
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)
    monkeypatch.setattr(_socket, "getaddrinfo", resolver)
    monkeypatch.setattr(xc, "_DNS_JOIN_S", 0.0)  # every lookup is stale at once: each call would start a fresh one
    try:
        for _ in range(8):  # a burst of decoy reports to the hung name, each giving up quickly
            try:
                xc._urllib_transport("http://hung.test:%d/r" % port, {}, b"{}", 0.15)
            except Exception:  # noqa: BLE001 - unreachable (status 0) is the expected outcome
                pass
        assert len(hung) <= getattr(xc, "_DNS_PER_KEY", 2), len(hung)
        st = xc._urllib_transport("http://console.test:%d/api/defend/pull" % port, {"content-type": "application/json"}, b"{}", 2.0)[0]
        assert st == 200, st
    finally:
        release.set()
        srv.shutdown()
        srv.server_close()


def test_w11b2_two_hung_names_fill_the_shared_slots_and_the_pull_still_resolves(monkeypatch):
    """AUTO-SEC-W11B 1: two names the resolver hangs on hold 2 shared slots each (all 4); the policy pull has a reserved
    slot of its own, so a pull to the console's healthy host still resolves and answers."""
    import xdefend_console as xc
    import socket as _socket

    class Ok(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("content-length", "0") or 0))
            self.send_response(200)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    real, release, hung = _socket.getaddrinfo, threading.Event(), []

    def resolver(host, *a, **k):
        if host in ("hung1.test", "hung2.test"):
            hung.append(host)
            release.wait(20)
            raise _socket.gaierror(8, "hung")
        if host == "console.test":
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)
    monkeypatch.setattr(_socket, "getaddrinfo", resolver)
    monkeypatch.setattr(xc, "_DNS_JOIN_S", 0.0)
    end = time.monotonic() + 5
    while getattr(xc, "_DNS_HELD", None) and time.monotonic() < end:  # an earlier test's released lookups still ending
        time.sleep(0.01)
    try:
        for name in ("hung1.test", "hung2.test"):
            for _ in range(4):
                try:
                    xc._urllib_transport("http://%s:%d/r" % (name, port), {}, b"{}", 0.15)
                except Exception:  # noqa: BLE001 - unreachable (status 0) is the expected outcome
                    pass
        assert len(hung) == 4, (hung, xc._DNS_HELD)  # every shared slot is held by a hung lookup
        st = xc._urllib_transport("http://console.test:%d/api/defend/pull" % port, {"content-type": "application/json"}, b"{}", 2.0)[0]
        assert st == 200, st
    finally:
        release.set()
    try:
        end = time.monotonic() + 5  # every slot comes back once the hung lookups end (the pull took none twice)
        while (xc._DNS_HELD or xc._DNS_SLOTS._value != xc._DNS_THREADS) and time.monotonic() < end:
            time.sleep(0.01)
        assert xc._DNS_SLOTS._value == xc._DNS_THREADS and xc._DNS_PULL_SLOT._value == 1, (xc._DNS_SLOTS._value, xc._DNS_HELD)
        st = xc._urllib_transport("http://console.test:%d/api/defend/pull" % port, {}, b"{}", 2.0)
        assert st[0] == 200  # a pull while a shared slot is free uses (and gives back) only that one
        time.sleep(0.05)
        assert xc._DNS_SLOTS._value == xc._DNS_THREADS, xc._DNS_SLOTS._value
    finally:
        srv.shutdown()
        srv.server_close()


# ---- W12A: the header + scheme that presented a canary, and the trip's request verdict ------------------------------
DP = json.load(open(os.path.join(REPO, "conformance", "decoy-presented-cases.json"), encoding="utf-8"))
_DP_CANARIES = [{"decoyId": c["decoyId"], "sha256": c["sha256"]} for c in DP["defaults"]["canaries"]]


@pytest.mark.parametrize("case", DP["guard"], ids=lambda c: c["id"])
def test_w12a_decoy_hit_names_header_and_scheme(case):
    """conformance/decoy-presented-cases.json guard[] (JS twin: test/decoy-presented.test.js): the strongest match wins"""
    kw = {"credential_headers": case["credentialHeaders"]} if "credentialHeaders" in case else {}
    hit = create_decoy_guard(canaries=_DP_CANARIES, **kw).inspect({"method": "GET", "url": "/app", "headers": dict(case["headers"])})
    assert ({"decoyId": hit["decoyId"], "header": hit.get("header"), "scheme": hit.get("scheme")} if hit else None) == case["hit"]


@pytest.mark.parametrize("case", DP["meta"], ids=lambda c: c["id"])
def test_w12a_decoy_trip_request_meta(case):
    """conformance/decoy-presented-cases.json meta[] (JS twin: console/test/decoy-presented.test.js)"""
    bodies = []
    rep, _ = _decoy(lambda url, h, body, to: (bodies.append(json.loads(body.decode())), (200, {}, b""))[1], coalesce_ms=0)
    req = {"ip": "203.0.113.9", "method": "GET", "url": "/app", "headers": dict(case["headers"])}
    for k in ("presentedHeader", "presentedScheme"):
        if k in case:
            req[k] = case[k]
    rep.trip("d", req)
    assert rep.drain(5)
    assert len(bodies) == 1
    if case["request"] is None:
        assert "request" not in bodies[0]
    else:
        assert bodies[0]["request"] == case["request"]


def test_w12a_live_guard_hands_presented_header_and_scheme_to_the_reporter():
    """a canary hit's presentedHeader / presentedScheme reach the decoy reporter; a route hit carries none"""
    trips = []

    class Rep:
        def trip(self, decoy_id, req):
            trips.append((decoy_id, req.get("presentedHeader"), req.get("presentedScheme")))
            return None

    class Live:
        def attach(self, a): pass
        def event(self, *a, **k): pass
        def tick(self, *a, **k): pass
        def pull(self, *a, **k): pass
        def drain(self, *a, **k): return True

    decoys = create_decoy_guard(canaries=_DP_CANARIES, routes=[{"decoyId": "r1", "path": "/old-admin"}], reporter=Rep())
    g = create_guard(mode="block", hints=False, decoys=decoys, reporter=Live())
    v = DP["defaults"]["canaries"]
    g.decide({"method": "GET", "url": "/app", "ip": "203.0.113.5", "headers": {"authorization": "Bearer " + v[0]["value"], "x-api-key": v[1]["value"]}})
    g.decide({"method": "GET", "url": "/old-admin", "ip": "203.0.113.6", "headers": {}})
    for _ in range(100):
        if len(trips) >= 2:
            break
        time.sleep(0.01)
    assert trips == [("dp-a", "authorization", "bearer"), ("r1", None, None)]
