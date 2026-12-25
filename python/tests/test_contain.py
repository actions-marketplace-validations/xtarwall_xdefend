# Contain hooks + tarpit (opt-in, off by default), mirroring test/defend-contain.test.js: off by default; every switch
# needed; each hook gets the right identity / key reference / component and nothing else; order rotate, isolate, evict;
# hook errors never touch the request; per-hook dedupe and per-minute caps; rotate once per process; no hook on a later
# request from the blocked source; the tarpit is bounded (delay and concurrency), fails open, and a cancel frees the slot.
import asyncio
import threading
import time

import pytest

from xdefend import canary_sha256, create_decoy_guard, create_guard

CANARY = "sk_live_canary_0123456789"
SAME = {"sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"}
WHO = dict({"x-user": "u1", "x-session": "s1"}, **SAME)


def decoys():
    return create_decoy_guard(routes=[{"decoyId": "d-route", "path": "/admin/backup.zip"}],
                              canaries=[{"decoyId": "d-canary", "sha256": canary_sha256(CANARY)}],
                              records=[{"decoyId": "d-record", "ref": "cust_9999"}])


def req(ip, url="/", headers=None):
    h = {"user-agent": "t"}
    h.update(headers or {})
    return {"method": "GET", "url": url, "headers": h, "ip": ip}


class Rec(object):
    def __init__(self):
        self.calls, self.lock = [], threading.Lock()

    def add(self, *c):
        with self.lock:
            self.calls.append(c)

    def trap(self, **over):
        t = {"identify": lambda info: {"user_id": info["headers"].get("x-user"), "session_id": info["headers"].get("x-session")},
             "on_evict": lambda who, ctx: self.add("evict", dict(who), ctx),
             "on_rotate": lambda ref, ctx: self.add("rotate", ref, ctx),
             "on_isolate": lambda comp, ctx: self.add("isolate", comp, ctx),
             "keys": {"d-canary": "stripe-live"}, "components": {"d-route": "backups", "d-record": "customers-api"},
             "isolate_on_route": ["d-route"]}
        t.update(over)
        return t

    def plain(self):
        with self.lock:
            return [(c[0], c[1]) for c in self.calls]


def guard(rec=None, errors=None, **o):
    base = dict(mode="block", contain=True, decoys=decoys(), rate_limit=False, hints=False,
                on_error=(errors.append if errors is not None else (lambda e: None)))
    if rec is not None:
        base["trap"] = rec.trap()
    base.update(o)
    return create_guard(**base)


def settle(g):
    assert g._contain is None or g._contain.drain(5)


def test_off_by_default_no_hook_no_tarpit():
    rec, errs = Rec(), []
    g = create_guard(mode="block", decoys=decoys(), trap=rec.trap(tarpit={"delay_ms": 50}), on_error=errs.append, hints=False)
    d = g.decide(req("203.0.113.1", "/admin/backup.zip", WHO))
    assert d["respond"]["status"] == 404 and "tarpit" not in d
    assert g.decide(req("203.0.113.1", "/", WHO)).get("tarpit") is None
    assert rec.plain() == [] and g.contain() == {"on": False, "tarpit": None, "hooks": None}
    assert any("configured but off" in str(e) for e in errs)


def test_needs_all_three_switches():
    for o in ({"mode": "observe"}, {"contain": "yes"}, {"allow_block": False}):
        rec = Rec()
        g = guard(rec, **o)
        g.decide(req("203.0.113.2", "/", dict(WHO, authorization="Bearer " + CANARY)))
        g.decide(req("203.0.113.3", "/admin/backup.zip", WHO))
        settle(g)
        assert rec.plain() == [], o
    rec = Rec()
    g = guard(rec, trap={"keys": {"d-canary": "k"}})  # contain on, no hook supplied: nothing to call
    g.decide(req("203.0.113.4", "/", {"authorization": "Bearer " + CANARY}))
    assert g.contain()["hooks"]["called"] == 0


def test_a_hook_that_is_not_callable_is_refused():
    with pytest.raises(ValueError, match="trap.on_evict must be a function"):
        create_guard(trap={"on_evict": "destroy"})
    with pytest.raises(ValueError, match="trap.identify must be a function"):
        create_guard(trap={"identify": 1})


def test_decoy_route_isolate_then_evict_with_a_frozen_minimal_ctx():
    rec = Rec()
    g = guard(rec)
    d = g.decide(req("203.0.113.5", "/admin/backup.zip?x=secret", WHO))
    assert d["respond"]["status"] == 404
    settle(g)
    assert rec.plain() == [("isolate", "backups"), ("evict", {"user_id": "u1", "session_id": "s1"})]
    ctx = rec.calls[0][2]
    assert dict(ctx) == {"reason": "decoy_route", "decoy_id": "d-route", "source": "203.0.113.5", "method": "GET",
                         "path": "/admin/backup.zip", "at": ctx["at"]}
    with pytest.raises(TypeError):
        ctx["path"] = "/x"


def test_canary_rotate_first_never_the_value_then_isolate_and_evict():
    rec = Rec()
    g = guard(rec, trap=rec.trap(components={"d-canary": "payments"}))
    d = g.decide(req("203.0.113.6", "/", {"authorization": "Bearer " + CANARY, "x-user": "u2", "x-session": "s2"}))
    assert d["respond"]["status"] == 401 and "tarpit" not in d
    settle(g)
    assert rec.plain() == [("rotate", "stripe-live"), ("isolate", "payments"), ("evict", {"user_id": "u2", "session_id": "s2"})]
    assert CANARY not in repr(rec.calls)
    assert rec.calls[0][2]["reason"] == "canary_key"


def test_honey_read_isolate_and_evict_not_a_record_is_none():
    rec = Rec()
    g = guard(rec)
    assert g.honey_read("cust_1", req("203.0.113.7", "/api/c/1", WHO)) is None
    r = g.honey_read("cust_9999", req("203.0.113.7", "/api/c/cust_9999?q=1", WHO), ip="198.51.100.77")
    assert r == {"decoyId": "d-record"}
    settle(g)
    assert rec.plain() == [("isolate", "customers-api"), ("evict", {"user_id": "u1", "session_id": "s1"})]
    assert rec.calls[0][2]["source"] == "198.51.100.77" and rec.calls[0][2]["path"] == "/api/c/cust_9999"
    assert g.is_blocked("198.51.100.77")


def test_identify_gets_the_framework_request_when_an_adapter_sets_it():
    seen = []
    g = guard(trap={"identify": lambda r: seen.append(r) or {"session_id": "s"}, "on_evict": lambda *a: None})
    info = dict(req("203.0.113.8", "/admin/backup.zip", SAME), request="FRAMEWORK")
    g.decide(info)
    assert seen == ["FRAMEWORK"]


def test_cross_site_route_and_anonymous_curl_never_evict_or_isolate():
    rec = Rec()
    g = guard(rec)
    ident = {"x-user": "u1", "x-session": "s1"}
    cross = [{}, {"sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document"},
             {"sec-fetch-site": "same-origin", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image"},
             {"origin": "https://evil.example", "host": "app.example"}, {"origin": "null", "host": "app.example"}]
    for i, h in enumerate(cross):
        g.decide(req("203.0.113.%d" % (10 + i), "/admin/backup.zip", dict(ident, **h)))
    g.decide(req("203.0.113.20", "/admin/backup.zip", SAME))  # same-origin, no identity: no isolate either
    settle(g)
    assert rec.plain() == []
    g.decide(req("203.0.113.21", "/admin/backup.zip", dict(ident, origin="https://app.example", host="app.example")))
    settle(g)
    assert [c[0] for c in rec.plain()] == ["isolate", "evict"]
    rec2 = Rec()
    g2 = guard(rec2, trap=rec2.trap(isolate_on_route=[]))
    g2.decide(req("203.0.113.22", "/admin/backup.zip", WHO))
    settle(g2)
    assert rec2.plain() == [("evict", {"user_id": "u1", "session_id": "s1"})], "a route isolates only when listed"


def test_no_identity_no_evict_and_identify_raise_is_logged():
    rec, errs = Rec(), []
    g = guard(rec, errs, trap=rec.trap(identify=lambda r: (_ for _ in ()).throw(RuntimeError("boom")), components={}))
    d = g.decide(req("203.0.113.23", "/admin/backup.zip", WHO))
    settle(g)
    assert d["respond"]["status"] == 404 and rec.plain() == [] and any("boom" in str(e) for e in errs)

    async def aid(r):
        return {"session_id": "s"}
    errs2 = []
    g2 = guard(Rec(), errs2, trap={"identify": aid, "on_evict": lambda *a: None})
    g2.decide(req("203.0.113.24", "/admin/backup.zip", SAME))
    g2.decide(req("203.0.113.25", "/admin/backup.zip", SAME))
    assert g2.contain()["hooks"]["called"] == 0
    assert sum("synchronously" in str(e) for e in errs2) == 1


def test_hook_errors_never_break_the_request_and_later_hooks_still_run():
    rec, errs = Rec(), []

    def bad(*a):
        raise RuntimeError("isolate failed")

    async def bad_async(*a):
        raise RuntimeError("rotate failed")
    g = guard(rec, errs, trap=rec.trap(on_isolate=bad, on_rotate=bad_async, components={"d-canary": "payments"}))
    d = g.decide(req("203.0.113.26", "/", dict(WHO, authorization="Bearer " + CANARY)))
    assert d["respond"]["status"] == 401
    settle(g)
    assert rec.plain() == [("evict", {"user_id": "u1", "session_id": "s1"})]
    assert {"isolate failed", "rotate failed"} <= {str(e) for e in errs}
    assert g.contain()["hooks"]["failed"] == 2


def test_no_hook_on_a_later_request_from_the_blocked_source():
    rec = Rec()
    g = guard(rec, block_seconds=600)
    g.decide(req("203.0.113.27", "/admin/backup.zip", WHO))
    settle(g)
    n = len(rec.plain())
    assert g.decide(req("203.0.113.27", "/", dict(WHO, authorization="Bearer " + CANARY)))["respond"]["status"] == 403
    settle(g)
    assert len(rec.plain()) == n


def test_dedupe_per_identity_and_a_per_minute_cap_per_hook():
    clock = [1000000.0]
    rec, errs = Rec(), []
    g = guard(rec, errs, now=lambda: clock[0], trap=rec.trap(components={}, max_per_minute=3, dedupe_seconds=10))
    hit = lambda ip, s: g.decide(req(ip, "/admin/backup.zip", dict(SAME, **{"x-session": s})))
    hit("203.0.113.30", "same"); hit("203.0.113.31", "same"); hit("203.0.113.32", "same")
    settle(g)
    assert len(rec.plain()) == 1, "one evict per identity per dedupe_seconds"
    for i in range(4):
        hit("203.0.113.%d" % (40 + i), "s%d" % i)
    settle(g)
    assert len(rec.plain()) == 3 and any("cap (3 a minute)" in str(e) for e in errs)
    clock[0] += 60000
    hit("203.0.113.50", "same")
    settle(g)
    assert len(rec.plain()) == 4, "dedupe and the minute window both passed"


def test_a_canary_rotates_once_per_process_and_a_failed_rotate_retries():
    clock = [0.0]
    rec = Rec()
    g = guard(rec, now=lambda: clock[0], trap=rec.trap(identify=None, on_evict=None, dedupe_seconds=10))
    for i in range(3):
        clock[0] += 60000
        g.decide(req("203.0.113.%d" % (60 + i), "/", {"authorization": "Bearer " + CANARY}))
        settle(g)
    assert rec.plain() == [("rotate", "stripe-live")]
    state = {"n": 0}

    def flaky(ref, ctx):
        state["n"] += 1
        if state["n"] == 1:
            raise RuntimeError("down")
    g2 = guard(now=lambda: clock[0], trap={"on_rotate": flaky, "keys": {"d-canary": "k"}, "dedupe_seconds": 10})
    for i in range(3):
        clock[0] += 11000
        g2.decide(req("203.0.113.%d" % (70 + i), "/", {"authorization": "Bearer " + CANARY}))
        settle(g2)
    assert state["n"] == 2, "failed, retried after dedupe_seconds, then never again"


def test_two_concurrent_hits_run_one_rotate():
    started, release, n = threading.Event(), threading.Event(), [0]

    def slow(ref, ctx):
        n[0] += 1
        started.set()
        release.wait(5)
    clock = [0.0]
    g = guard(now=lambda: clock[0], trap={"on_rotate": slow, "keys": {"d-canary": "k"}, "dedupe_seconds": 10})
    g.decide(req("203.0.113.80", "/", {"authorization": "Bearer " + CANARY}))
    assert started.wait(5)
    clock[0] += 20000  # past dedupe: only the in-flight mark stops the second
    g.decide(req("203.0.113.81", "/", {"authorization": "Bearer " + CANARY}))
    release.set()
    settle(g)
    assert n[0] == 1


def test_hooks_on_a_running_loop_run_as_a_task_in_order():
    rec = Rec()

    async def aevict(who, ctx):
        await asyncio.sleep(0)
        rec.add("evict", dict(who), ctx)

    async def main():
        g = guard(rec, trap=rec.trap(on_evict=aevict))
        g.decide(req("203.0.113.82", "/admin/backup.zip", WHO))
        await g._contain.drain_async(5)
        return rec.plain()
    assert asyncio.run(main()) == [("isolate", "backups"), ("evict", {"user_id": "u1", "session_id": "s1"})]


def test_tarpit_bounds_targets_cap_and_cancel():
    big = guard(trap={"tarpit": {"delay_ms": 10 ** 9, "max_concurrent": 10 ** 9}})
    assert big.contain()["tarpit"]["delay_ms"] == 30000 and big.contain()["tarpit"]["max_concurrent"] == 1024
    assert guard(trap={"tarpit": True}).contain()["tarpit"]["delay_ms"] == 5000
    g = guard(block_seconds=600, trap={"tarpit": {"delay_ms": 200, "max_concurrent": 2}})
    assert g.decide(req("203.0.113.90", "/admin/backup.zip")).get("tarpit") is True, "decoy route"
    assert g.decide(req("203.0.113.90", "/")).get("tarpit") is True, "already-blocked source"
    assert g.decide(req("198.51.100.2", "/")).get("tarpit") is None, "an ordinary request"
    assert g.decide(req("198.51.100.3", "/?q=' OR 1=1 --")).get("tarpit") is None, "an ordinary rule match"
    assert g.decide(req("198.51.100.4", "/", {"authorization": "Bearer " + CANARY})).get("tarpit") is None, "a canary's 401"
    out, t0 = [], time.monotonic()
    ths = [threading.Thread(target=lambda: out.append(g.tarpit())) for _ in range(2)]
    for th in ths:
        th.start()
    time.sleep(0.05)
    t1 = time.monotonic()
    assert g.tarpit() is False, "no free slot = no wait"
    assert time.monotonic() - t1 < 0.05
    for th in ths:
        th.join()
    assert out == [True, True] and 0.19 <= time.monotonic() - t0 < 2.0
    ev = threading.Event()
    threading.Timer(0.02, ev.set).start()
    t2 = time.monotonic()
    assert g.tarpit(ev) is True and time.monotonic() - t2 < 0.15, "a cancel frees the slot at once"
    assert g.contain()["tarpit"]["active"] == 0


def test_tarpit_async_disconnect_and_cancel_free_the_slot():
    g = guard(trap={"tarpit": {"delay_ms": 3000, "max_concurrent": 1}})

    async def main():
        t0 = time.monotonic()

        async def gone():
            await asyncio.sleep(0.03)
        assert await g.tarpit_async(gone()) is True
        assert time.monotonic() - t0 < 0.5
        task = asyncio.ensure_future(g.tarpit_async())
        await asyncio.sleep(0.02)
        assert g.contain()["tarpit"]["active"] == 1
        assert await g.tarpit_async() is False, "cap reached: no wait"
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return g.contain()["tarpit"]["active"]
    assert asyncio.run(main()) == 0


def _asgi_call(app, path, ip, disconnect_after=None):
    sent = []

    async def main():
        msgs = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            if msgs:
                return msgs.pop(0)
            if disconnect_after is None:
                await asyncio.sleep(3600)
            await asyncio.sleep(disconnect_after)
            return {"type": "http.disconnect"}

        async def send(m):
            sent.append(m)
        scope = {"type": "http", "method": "GET", "path": path, "raw_path": path.encode(), "query_string": b"",
                 "headers": [], "client": (ip, 1234)}
        await app(scope, receive, send)
    t0 = time.monotonic()
    asyncio.run(main())
    return sent, time.monotonic() - t0


def test_asgi_and_wsgi_adapters_hold_the_decoy_404():
    g = guard(trap={"tarpit": {"delay_ms": 150}})

    async def inner(scope, receive, send):
        raise AssertionError("never reached")
    sent, took = _asgi_call(g.asgi(inner), "/admin/backup.zip", "203.0.113.95")
    assert sent[0]["status"] == 404 and took >= 0.14
    g2 = guard(trap={"tarpit": {"delay_ms": 3000}})
    sent, took = _asgi_call(g2.asgi(inner), "/admin/backup.zip", "203.0.113.96", disconnect_after=0.03)
    assert took < 1.0 and g2.contain()["tarpit"]["active"] == 0, "a hang-up ends the wait"
    g3 = guard(trap={"tarpit": {"delay_ms": 150}})
    status = []
    app = g3.wsgi(lambda env, sr: [b"never"])
    t0 = time.monotonic()
    body = app({"REQUEST_METHOD": "GET", "PATH_INFO": "/admin/backup.zip", "REMOTE_ADDR": "203.0.113.97",
                "wsgi.input": None, "QUERY_STRING": ""}, lambda s, h: status.append(s))
    assert status[0].startswith("404") and time.monotonic() - t0 >= 0.14 and body
