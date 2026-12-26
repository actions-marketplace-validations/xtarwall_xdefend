"""The console plug-in (python/console, dist xdefend-console) with the guard, against a FAKE console (an in-process
transport that checks every signature; no socket), plus one loopback server for the real urllib timeout. Ported from
console/test/defend-guard.test.js and defend-slam.test.js; the slam decisions replay conformance/slam-cases.json."""
import base64
import hashlib
import hmac
import http.server
import json
import os
import threading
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
                     strict_uploads=o.get("strictUploads") is True)
    rep.sink["apply"]({"slam": c["slams"]})
    req = c["request"]
    info = {"method": req["method"], "url": req["url"], "headers": {"user-agent": "slam-conformance/1"}, "ip": CASES["defaults"]["ip"]}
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
    for i in range(xdefend_console.MAX_DECOY_OUTSTANDING + 5):
        rep.trip("d-1", {"ip": "203.0.113.%d" % (i % 250), "method": "GET", "path": "/x"})
    assert len([e for e in errs if "outstanding" in str(e)]) == 5
    assert rep._open == xdefend_console.MAX_DECOY_OUTSTANDING
    release.set()
    assert rep.drain(10.0)
    assert rep._open == 0 and len(calls) == xdefend_console.MAX_DECOY_OUTSTANDING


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
    assert len([e for e in errs if "one network" in str(e)]) == 10
    r.event("probe.secret-file", "observed", {"ip": "2001:db8:8::1"})  # another network still gets in
    r.event("probe.secret-file", "observed", {"ip": "198.51.100.9"})
    assert len(errs) == 10 and len(r._entries) == share + 2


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
            os.write(wr, json.dumps({"paths": sorted(fake.paths())}).encode())
            code = 0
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
    assert status == 0 and out == {"paths": ["event", "pull"]}, out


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
