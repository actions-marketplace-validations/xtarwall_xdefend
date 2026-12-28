# Contain hooks + tarpit (opt-in, off by default), mirroring test/defend-contain.test.js: off by default; every switch
# needed; each hook gets the right identity / key reference / component and nothing else; order rotate, isolate, evict;
# hook errors never touch the request; per-hook dedupe and per-minute caps; rotate once per process; no hook on a later
# request from the blocked source; the tarpit is bounded (delay and concurrency), fails open, and a cancel frees the slot.
import asyncio
import os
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


def anyorder(calls):
    """hooks run independently (XD025B item 5): compare without order."""
    return sorted(calls, key=repr)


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
    assert anyorder(rec.plain()) == anyorder([("isolate", "backups"), ("evict", {"user_id": "u1", "session_id": "s1"})])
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
    assert anyorder(rec.plain()) == anyorder([("rotate", "stripe-live"), ("isolate", "payments"), ("evict", {"user_id": "u2", "session_id": "s2"})])
    assert CANARY not in repr(rec.calls)
    assert rec.calls[0][2]["reason"] == "canary_key"


def test_honey_read_isolate_and_evict_not_a_record_is_none():
    rec = Rec()
    g = guard(rec)
    assert g.honey_read("cust_1", req("203.0.113.7", "/api/c/1", WHO)) is None
    r = g.honey_read("cust_9999", req("203.0.113.7", "/api/c/cust_9999?q=1", WHO), ip="198.51.100.77")
    assert r == {"decoyId": "d-record"}
    settle(g)
    assert anyorder(rec.plain()) == anyorder([("isolate", "customers-api"), ("evict", {"user_id": "u1", "session_id": "s1"})])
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
    assert sorted(c[0] for c in rec.plain()) == ["evict", "isolate"]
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


def test_hooks_on_a_running_loop_run_as_tasks():
    rec = Rec()

    async def aevict(who, ctx):
        await asyncio.sleep(0)
        rec.add("evict", dict(who), ctx)

    async def main():
        g = guard(rec, trap=rec.trap(on_evict=aevict))
        g.decide(req("203.0.113.82", "/admin/backup.zip", WHO))
        await g._contain.drain_async(5)
        return rec.plain()
    assert anyorder(asyncio.run(main())) == anyorder([("isolate", "backups"), ("evict", {"user_id": "u1", "session_id": "s1"})])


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
                "wsgi.input": None, "QUERY_STRING": "", "wsgi.multithread": True}, lambda s, h: status.append(s))
    assert status[0].startswith("404") and time.monotonic() - t0 >= 0.14 and body


# ---- XD025B fix round (REVIEW-AUTO-XD025 items 1-5) ------------------------------------------------------------------
def _wsgi_env(ip, multithread=True):
    return {"REQUEST_METHOD": "GET", "PATH_INFO": "/admin/backup.zip", "REMOTE_ADDR": ip, "wsgi.input": None,
            "QUERY_STRING": "", "wsgi.multithread": multithread}


def _parallel(fn, n):
    ths = [threading.Thread(target=fn, args=(i,)) for i in range(n)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()


def test_item1_wsgi_one_blocked_source_never_holds_more_than_one_worker():
    g = guard(block_seconds=600, trap={"tarpit": {"delay_ms": 300}})  # no max_concurrent: sync default 1
    assert g.contain()["tarpit"]["max_sync"] == 1 and g.contain()["tarpit"]["max_concurrent"] == 32
    app = g.wsgi(lambda env, sr: [b"never"])
    _parallel(lambda i: app(_wsgi_env("203.0.113.120"), lambda s, h: None), 8)
    st = g.contain()["tarpit"]
    assert st["peak"] == 1 and st["applied"] == 1 and st["skipped"] == 7, st
    # the low default bounds every source together: two blocked sources still hold one worker
    _parallel(lambda i: app(_wsgi_env("203.0.113.%d" % (121 + i)), lambda s, h: None), 4)
    assert g.contain()["tarpit"]["peak"] == 1


def test_item1_explicit_max_concurrent_still_one_wait_per_source():
    g = guard(block_seconds=600, trap={"tarpit": {"delay_ms": 300, "max_concurrent": 4}})
    assert g.contain()["tarpit"]["max_sync"] == 4
    app = g.wsgi(lambda env, sr: [b"never"])
    _parallel(lambda i: app(_wsgi_env("203.0.113.130"), lambda s, h: None), 6)
    assert g.contain()["tarpit"]["peak"] == 1
    _parallel(lambda i: app(_wsgi_env("203.0.113.%d" % (131 + i)), lambda s, h: None), 4)
    assert g.contain()["tarpit"]["peak"] == 4


def test_item1_single_threaded_wsgi_server_never_waits():
    g = guard(trap={"tarpit": {"delay_ms": 3000, "max_concurrent": 8}})
    app, status = g.wsgi(lambda env, sr: [b"never"]), []
    t0 = time.monotonic()
    app(_wsgi_env("203.0.113.140", multithread=False), lambda s, h: status.append(s))
    assert status[0].startswith("404") and time.monotonic() - t0 < 0.5
    assert g.contain()["tarpit"]["applied"] == 0


def test_item1_async_one_wait_per_source():
    g = guard(trap={"tarpit": {"delay_ms": 3000}})

    async def main():
        t = asyncio.ensure_future(g.tarpit_async(None, "203.0.113.150"))
        await asyncio.sleep(0.02)
        assert await g.tarpit_async(None, "203.0.113.150") is False, "same source: no second wait"
        other = asyncio.ensure_future(g.tarpit_async(None, "203.0.113.151"))
        await asyncio.sleep(0.02)
        assert g.contain()["tarpit"]["active"] == 2, "another source still waits (ASGI keeps max_concurrent)"
        for x in (t, other):
            x.cancel()
        await asyncio.gather(t, other, return_exceptions=True)
        return g.contain()["tarpit"]["active"]
    assert asyncio.run(main()) == 0


def test_item2_thread_start_failure_marks_failed_frees_dedupe_and_retries(monkeypatch):
    rec, errs = Rec(), []
    clock = [1000000.0]
    g = guard(rec, errs, now=lambda: clock[0], trap=rec.trap(components={}, dedupe_seconds=300))
    real = threading.Thread.start

    def boom(self):
        if self.name == "xdefend-contain":
            raise RuntimeError("can't start new thread")
        return real(self)
    monkeypatch.setattr(threading.Thread, "start", boom)
    d = g.decide(req("203.0.113.160", "/admin/backup.zip", WHO))
    assert d["respond"]["status"] == 404
    assert any("can't start new thread" in str(e) for e in errs)
    assert g.contain()["hooks"]["failed"] == 1 and len(g._contain._live) == 0
    monkeypatch.setattr(threading.Thread, "start", real)
    clock[0] += 1000  # well inside dedupe_seconds: the failed call left no dedupe entry, so it is retried
    g.decide(req("203.0.113.161", "/admin/backup.zip", WHO))
    settle(g)
    assert rec.plain() == [("evict", {"user_id": "u1", "session_id": "s1"})]


def test_item2_create_task_failure_marks_failed_and_clears_the_rotating_mark():
    errs, n = [], [0]

    async def rot(ref, ctx):
        n[0] += 1

    async def main():
        g = guard(errors=errs, trap={"on_rotate": rot, "keys": {"d-canary": "k"}})
        loop = asyncio.get_running_loop()
        real = loop.create_task

        def boom(coro, **k):
            raise RuntimeError("loop is closing")
        loop.create_task = boom
        try:
            g.decide(req("203.0.113.170", "/", {"authorization": "Bearer " + CANARY}))
        finally:
            loop.create_task = real
        assert g.contain()["hooks"]["failed"] == 1 and not g._contain._inflight and not g._contain._live
        g.decide(req("203.0.113.171", "/", {"authorization": "Bearer " + CANARY}))
        await g._contain.drain_async(5)
        return n[0]
    assert asyncio.run(main()) == 1, "retried at once: neither the in-flight mark nor dedupe was left behind"
    assert any("loop is closing" in str(e) for e in errs)


def test_item3_cross_site_canary_rotates_but_never_evicts_or_isolates():
    canary = {"authorization": "Bearer " + CANARY, "x-user": "victim", "x-session": "victim-s"}
    cross = [{"sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document"},
             {"sec-fetch-site": "cross-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"},
             {"sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"},
             {"sec-fetch-mode": "no-cors"},
             {"origin": "https://evil.example", "host": "app.example"}, {"origin": "null", "host": "app.example"}]
    for i, h in enumerate(cross):
        rec = Rec()
        g = guard(rec, trap=rec.trap(components={"d-canary": "payments"}))
        g.decide(req("203.0.113.%d" % (180 + i), "/", dict(canary, **h)))
        settle(g)
        assert rec.plain() == [("rotate", "stripe-live")], h
    for h in (SAME, {"origin": "https://app.example", "host": "app.example"}, {}):
        rec = Rec()
        g = guard(rec, trap=rec.trap(components={"d-canary": "payments"}))
        g.decide(req("203.0.113.190", "/", dict(canary, **h)))
        settle(g)
        assert sorted(c[0] for c in rec.plain()) == ["evict", "isolate", "rotate"], h


def test_item4_identifiers_reach_evict_whole_and_never_collide():
    rec, errs = Rec(), []
    g = guard(rec, errs, trap=rec.trap(components={}))
    long1, long2 = "s" * 300 + "-one", "s" * 300 + "-two"
    for i, (sid, uid) in enumerate([(long1, None), (long2, None), ("a|b", None), ("a", "b")]):
        h = dict(SAME, **{"x-session": sid})
        if uid is not None:
            h["x-user"] = uid
        g.decide(req("203.0.113.%d" % (200 + i), "/admin/backup.zip", h))
    settle(g)
    got = sorted((c[1]["session_id"], c[1]["user_id"]) for c in rec.plain())
    assert got == sorted([(long1, None), (long2, None), ("a|b", None), ("a", "b")]), "whole values, no shared key"
    rec2, errs2 = Rec(), []
    g2 = guard(rec2, errs2, trap=rec2.trap(components={"d-route": "backups"}))
    g2.decide(req("203.0.113.210", "/admin/backup.zip", dict(SAME, **{"x-session": "x" * 5000})))
    settle(g2)
    assert rec2.plain() == [] and any("over 4096 bytes" in str(e) for e in errs2), "refused, never cut short"


def test_item5_a_stalled_hook_never_holds_back_a_later_one():
    release, evicted = threading.Event(), threading.Event()
    g = guard(trap={"identify": lambda r: {"session_id": "s"}, "on_rotate": lambda ref, ctx: release.wait(5),
                    "on_evict": lambda who, ctx: evicted.set(), "keys": {"d-canary": "k"}})
    g.decide(req("203.0.113.220", "/", {"authorization": "Bearer " + CANARY}))
    try:
        assert evicted.wait(2), "evict ran while rotate was still stalled"
    finally:
        release.set()
    settle(g)


def test_item5_a_stalled_sync_hook_on_a_loop_never_holds_back_a_later_one():
    release = threading.Event()

    async def main():
        evicted = asyncio.Event()
        loop = asyncio.get_running_loop()
        g = guard(trap={"identify": lambda r: {"session_id": "s"}, "on_rotate": lambda ref, ctx: release.wait(5),
                        "on_evict": lambda who, ctx: loop.call_soon_threadsafe(evicted.set), "keys": {"d-canary": "k"}})
        g.decide(req("203.0.113.221", "/", {"authorization": "Bearer " + CANARY}))
        try:
            await asyncio.wait_for(evicted.wait(), 2)
        finally:
            release.set()
        await g._contain.drain_async(5)
    asyncio.run(main())


def _django_stub(settings):
    import sys
    import types

    class HttpResponse(dict):
        def __init__(self, text, status=200, content_type=None):
            super().__init__()
            self.text, self.status_code, self.content_type = text, status, content_type
    django, conf, http = (types.ModuleType(n) for n in ("django", "django.conf", "django.http"))
    conf.settings = types.SimpleNamespace(XDEFEND=settings)
    http.HttpResponse = HttpResponse
    saved = {k: sys.modules.get(k) for k in ("django", "django.conf", "django.http")}
    sys.modules.update({"django": django, "django.conf": conf, "django.http": http})

    def restore():
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
    return restore


def test_django_middleware_holds_the_decoy_404_sync_and_async():
    import types
    restore = _django_stub({"mode": "block", "hints": False, "rate_limit": False, "contain": True, "decoys": decoys(),
                            "trap": {"tarpit": {"delay_ms": 150}}})
    try:
        from xdefend.django import XDefendMiddleware

        def meta(ip, mt):
            return {"REQUEST_METHOD": "GET", "PATH_INFO": "/admin/backup.zip", "QUERY_STRING": "", "REMOTE_ADDR": ip,
                    "wsgi.multithread": mt}
        mw = XDefendMiddleware(lambda r: "view")
        t0 = time.monotonic()
        r = mw(types.SimpleNamespace(META=meta("203.0.113.230", True), body=b""))
        assert r.status_code == 404 and time.monotonic() - t0 >= 0.14, "sync: held"
        t0 = time.monotonic()
        r = mw(types.SimpleNamespace(META=meta("203.0.113.231", False), body=b""))
        assert r.status_code == 404 and time.monotonic() - t0 < 0.1, "single-threaded server: no wait"
        _parallel(lambda i: mw(types.SimpleNamespace(META=meta("203.0.113.232", True), body=b"")), 4)
        assert mw.guard.contain()["tarpit"]["peak"] == 1

        async def view(r):
            return "view"
        amw = XDefendMiddleware(view)
        assert amw._async

        async def go():
            t0 = time.monotonic()
            r = await amw(types.SimpleNamespace(META=meta("203.0.113.233", False), body=b""))
            return r.status_code, time.monotonic() - t0
        status, took = asyncio.run(go())
        assert status == 404 and took >= 0.14, "async: asyncio.sleep on the loop (no worker held)"
    finally:
        restore()


# ---- XD025C: second fix round (REVIEW-AUTO-XD025.md items 6-9) -------------------------------------------------------
def test_item6_one_wait_per_source_key_not_per_raw_address():
    g = guard(trap={"tarpit": {"delay_ms": 3000, "max_concurrent": 8}})

    async def main():
        out = []
        for first, second in (("2001:db8:1:2::10", "2001:db8:1:2::20"), ("203.0.113.5", "::ffff:203.0.113.5"),
                              ("unix-socket", "unix-socket")):
            t = asyncio.ensure_future(g.tarpit_async(None, first))
            await asyncio.sleep(0.02)
            out.append(await g.tarpit_async(None, second))
            t.cancel()
            await asyncio.gather(t, return_exceptions=True)
        # unparsable sources keep their raw value: two different ones each get a wait
        a = asyncio.ensure_future(g.tarpit_async(None, "sock-a"))
        b = asyncio.ensure_future(g.tarpit_async(None, "sock-b"))
        await asyncio.sleep(0.02)
        out.append(g.contain()["tarpit"]["active"])
        for x in (a, b):
            x.cancel()
        await asyncio.gather(a, b, return_exceptions=True)
        return out
    assert asyncio.run(main()) == [False, False, False, 2]
    # sync (WSGI) with an explicit max_concurrent: same /64 = one worker
    g2 = guard(block_seconds=600, trap={"tarpit": {"delay_ms": 300, "max_concurrent": 4}})
    _parallel(lambda i: g2.tarpit(None, "2001:db8:9:9::%x" % (i + 1)), 4)
    assert g2.contain()["tarpit"]["peak"] == 1


def test_item7_unmarked_canary_with_ambient_browser_creds_rotates_only():
    who = {"x-user": "victim", "x-session": "victim-s"}
    basic = __import__("base64").b64encode(("user:" + CANARY).encode()).decode()
    ambient = [dict(who, authorization="Basic " + basic),
               dict(who, authorization="Bearer " + CANARY, cookie="sid=victim-s"),
               dict(who, authorization="Bearer " + CANARY, referer="https://evil.example/x", host="app.example"),
               dict(who, authorization="Bearer " + CANARY, **{"upgrade-insecure-requests": "1"}),
               dict(who, authorization="Bearer " + CANARY, referer="not a url", host="app.example")]
    for i, h in enumerate(ambient):
        rec = Rec()
        g = guard(rec, trap=rec.trap(components={"d-canary": "payments"}))
        g.decide(req("203.0.113.%d" % (230 + i), "/", h))
        settle(g)
        assert rec.plain() == [("rotate", "stripe-live")], h
    # a same-origin Referer is not a browser mark; a same-origin script may evict even with Basic or a Cookie
    for h in (dict(who, authorization="Bearer " + CANARY, referer="https://app.example/p", host="app.example"),
              dict(who, authorization="Basic " + basic, **SAME), dict(who, authorization="Bearer " + CANARY, cookie="sid=1", **SAME)):
        rec = Rec()
        g = guard(rec, trap=rec.trap(components={"d-canary": "payments"}))
        g.decide(req("203.0.113.240", "/", h))
        settle(g)
        assert sorted(c[0] for c in rec.plain()) == ["evict", "isolate", "rotate"], h


def test_item8_async_hook_cancelled_before_it_starts_frees_its_marks():
    n, errs = [0], []

    async def rot(ref, ctx):
        n[0] += 1

    async def main():
        g = guard(errors=errs, trap={"on_rotate": rot, "keys": {"d-canary": "k"}})
        g.decide(req("203.0.113.250", "/", {"authorization": "Bearer " + CANARY}))
        for t in list(g._contain._live):
            t.cancel()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        c = g._contain
        assert c.stats()["failed"] == 1 and not c._inflight and not c._live and "k" not in c._per["rotate"]["seen"]
        g.decide(req("203.0.113.251", "/", {"authorization": "Bearer " + CANARY}))
        await c.drain_async(5)
        return n[0]
    assert asyncio.run(main()) == 1


def test_item9_stalled_evicts_never_block_rotate(monkeypatch):
    from xdefend import contain as cm
    monkeypatch.setattr(cm, "LIVE_MAX", 2)
    release, rotated, errs = threading.Event(), threading.Event(), []
    g = guard(errors=errs, trap={"identify": lambda r: {"session_id": r["headers"].get("x-session")},
                                 "on_evict": lambda who, ctx: release.wait(5), "on_rotate": lambda ref, ctx: rotated.set(),
                                 "keys": {"d-canary": "k"}})
    try:
        for i in range(3):
            g.decide(req("203.0.113.%d" % (10 + i), "/admin/backup.zip", dict(SAME, **{"x-session": "s%d" % i})))
        assert any("evict hook not started" in str(e) for e in errs), "the third evict hits the evict cap"
        g.decide(req("203.0.113.20", "/", {"authorization": "Bearer " + CANARY}))
        assert rotated.wait(2), "rotate still runs while evicts are stalled"
    finally:
        release.set()
    settle(g)


def test_item9_async_hooks_have_a_time_limit(monkeypatch):
    from xdefend import contain as cm
    monkeypatch.setattr(cm, "HOOK_TIMEOUT_S", 0.1)
    n, errs = [0], []

    async def rot(ref, ctx):
        n[0] += 1
        if n[0] == 1:
            await asyncio.sleep(60)

    async def main():
        clock = [1000000.0]
        g = guard(errors=errs, now=lambda: clock[0], trap={"on_rotate": rot, "keys": {"d-canary": "k"}})
        g.decide(req("203.0.113.30", "/", {"authorization": "Bearer " + CANARY}))
        await g._contain.drain_async(5)
        c = g._contain
        assert c.stats()["failed"] == 1 and not c._inflight and not c._live
        clock[0] += 301000  # a timed-out rotate is a failed one: retried after the dedupe window, like a raise
        g.decide(req("203.0.113.31", "/", {"authorization": "Bearer " + CANARY}))
        await c.drain_async(5)
    asyncio.run(main())
    assert n[0] == 2 and any("timed out" in str(e) for e in errs)


def test_review_non_string_ids_are_reported_not_silently_dropped():
    import uuid
    errs, evicted = [], []
    g = guard(errors=errs, trap={"identify": lambda r: {"user_id": uuid.uuid4(), "session_id": None},
                                 "on_evict": lambda who, ctx: evicted.append(who)})
    for i in range(2):
        g.decide(req("203.0.113.%d" % (40 + i), "/admin/backup.zip", SAME))
    settle(g)
    assert evicted == [] and sum("not a string or number" in str(e) for e in errs) == 1


def test_review_async_hook_systemexit_never_leaves_the_loop():
    errs = []

    async def rot(ref, ctx):
        raise SystemExit(3)

    async def main():
        g = guard(errors=errs, trap={"on_rotate": rot, "keys": {"d-canary": "k"}})
        g.decide(req("203.0.113.50", "/", {"authorization": "Bearer " + CANARY}))
        await g._contain.drain_async(5)
        await asyncio.sleep(0)
        return g.contain()["hooks"]["failed"]
    assert asyncio.run(main()) == 1 and any("SystemExit" in str(e) for e in errs)


class _NotAnException(BaseException):
    pass


def test_xd026b_identify_raising_a_base_exception_still_rotates_and_frees_rotating():
    """REVIEW-AUTO-XD026 item 2: the rotate is reserved before identify runs app code; a BaseException there (not an
    Exception) must neither skip the rotate nor leave the key marked rotating forever."""
    rec = Rec()

    def bad(_info):
        raise _NotAnException("not an Exception")

    g = guard(rec, trap=rec.trap(identify=bad, dedupe_seconds=10))
    with pytest.raises(_NotAnException):
        g.decide(req("198.51.100.40", "/x", {"authorization": "Bearer " + CANARY}))
    settle(g)
    assert rec.plain() == [("rotate", "stripe-live")]
    assert not g._contain._inflight


def test_xd026c_m2_a_rotate_thread_that_never_returns_holds_its_key_600_s_at_most():
    clock, errors, n = [0.0], [], [0]
    gates, started = [threading.Event(), threading.Event()], threading.Semaphore(0)
    fail_first = [False]

    def stuck(ref, ctx):
        i = n[0]
        n[0] += 1
        started.release()
        gates[i].wait(10)
        if i == 0 and fail_first[0]:
            raise RuntimeError("late no")
    g = guard(errors=errors, now=lambda: clock[0], trap={"on_rotate": stuck, "keys": {"d-canary": "k"}, "dedupe_seconds": 10})

    def hit(ip):
        g.decide(req(ip, "/", {"authorization": "Bearer " + CANARY}))
    hit("198.51.100.130")
    assert started.acquire(timeout=5)
    clock[0] = 300000.0
    hit("198.51.100.131")
    assert n[0] == 1, "still held inside the bound"
    clock[0] = 700000.0
    hit("198.51.100.132")
    assert started.acquire(timeout=5)
    assert n[0] == 2, "re-armed after 600 s"
    assert any("has not returned after" in str(e) and "started again" in str(e) for e in errors)
    fail_first[0] = True
    gates[0].set()  # the FIRST call fails late: it must not free the second call's hold
    time.sleep(0.05)
    clock[0] = 720000.0
    hit("198.51.100.133")
    assert n[0] == 2, "the second call (still running) keeps the key"
    gates[1].set()
    settle(g)
    clock[0] = 2000000.0
    hit("198.51.100.134")
    assert n[0] == 2, "rotated once it returned: never again"


# ---- XDefend 0.1.10 item 12: Tarpit / Contain locks and in-flight counts are fresh in a forked child -----------------
def test_forked_child_gets_fresh_tarpit_and_contain_locks():
    import json
    import os
    import warnings
    from xdefend.contain import Contain, Tarpit
    if not hasattr(os, "fork"):
        pytest.skip("no os.fork here")
    tp = Tarpit({"delay_ms": 20000})
    c = Contain({"on_rotate": lambda ref, ctx: None}, lambda e: None, lambda: time.time() * 1000)
    waiting, stop = threading.Event(), threading.Event()
    held, release = threading.Event(), threading.Event()

    def wait_in_tarpit():  # a sync tarpit wait in progress at the fork: its thread does not exist in the child
        waiting.set()
        tp.hold(cancel=stop, source="198.51.100.1")

    def hold_locks():  # a hook / request thread holding both locks while the parent forks (gunicorn / uwsgi preload)
        with tp._lock, c._lock:
            c._live_n["rotate"] += 1  # as a running hook counts itself
            held.set()
            release.wait(20)
            c._live_n["rotate"] -= 1
    threading.Thread(target=wait_in_tarpit, daemon=True).start()
    assert waiting.wait(5)
    deadline = time.monotonic() + 5
    while tp.active != 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert tp.active == 1
    threading.Thread(target=hold_locks, daemon=True).start()
    assert held.wait(5)
    rd, wr = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork() with threads running (3.12+)
        pid = os.fork()
    if pid == 0:  # child
        code = 1
        try:
            out = [tp._lock.acquire(timeout=3), c._lock.acquire(timeout=3)]
            for lk, got in ((tp._lock, out[0]), (c._lock, out[1])):
                if got:
                    lk.release()
            out.append(tp.stats()["active"])
            out.append(sorted(c._live_n.values()))
            out.append(tp._take("198.51.100.1", True))  # the parent's wait (same source, the one sync slot) is gone here
            os.write(wr, json.dumps(out).encode())
            code = 0
        finally:
            os._exit(code)
    os.close(wr)
    deadline = time.monotonic() + 20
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
        stop.set()
        pytest.fail("the forked child hung on a contain / tarpit lock held at the fork")
    release.set()
    stop.set()
    out = json.loads(os.read(rd, 65536).decode() or "null")
    os.close(rd)
    assert status == 0 and out == [True, True, 0, [0, 0, 0], True], out
    deadline = time.monotonic() + 5
    while tp.active and time.monotonic() < deadline:
        time.sleep(0.01)
    assert tp.stats()["active"] == 0  # the parent's own wait ended and freed its slot


def test_w11a_item2_5_an_evict_still_running_is_not_started_again_and_a_stale_hold_rearms():
    """W11A items 2 + 5: evict / isolate take the in-flight hold rotate had; a hold older than 600 s re-arms
    (onError told, stats()["rearmed"] counted, the same counter in every port)."""
    clock, errors, n = [0.0], [], [0]
    gate, started = threading.Event(), threading.Semaphore(0)

    def stuck(who, ctx):
        n[0] += 1
        started.release()
        gate.wait(10)
    g = guard(errors=errors, now=lambda: clock[0], trap={
        "identify": lambda info: {"user_id": "u", "session_id": "s"}, "on_evict": stuck, "dedupe_seconds": 10})

    def hit(ip):
        g.decide(req(ip, "/admin/backup.zip", SAME))
    hit("203.0.113.140")
    assert started.acquire(timeout=5)
    clock[0] = 60000.0  # past dedupe_seconds, the first evict still running
    hit("203.0.113.141")
    assert n[0] == 1, "no second evict of the same identity while the first is still running"
    assert g.contain()["hooks"]["rearmed"] == 0
    clock[0] = 700000.0
    hit("203.0.113.142")
    assert started.acquire(timeout=5)
    assert n[0] == 2 and g.contain()["hooks"]["rearmed"] == 1
    assert any("contain evict" in str(e) and "has not returned after 700 s; started again" in str(e) for e in errors)
    gate.set()
    settle(g)


def test_w11a2_stalled_hooks_free_their_slots_after_600s(monkeypatch):
    """AUTO-SEC-W11A item 1: hooks that never return must not stop containment for good; a late return never frees a
    slot twice"""
    from xdefend import contain as cm
    monkeypatch.setattr(cm, "LIVE_MAX", 2)
    clock, release, ran, errs = [1000000.0], threading.Event(), [], []

    def evict(who, ctx):
        ran.append(who["session_id"])
        release.wait(10)

    g = guard(errors=errs, now=lambda: clock[0], trap={"identify": lambda r: {"session_id": r["headers"].get("x-session")},
                                                      "on_evict": evict})
    hit = lambda n, s: g.decide(req("198.18.0.%d" % n, "/admin/backup.zip", dict(SAME, **{"x-session": s})))
    try:
        hit(1, "s1")
        hit(2, "s2")
        hit(3, "refused")
        assert any("evict hook not started" in str(e) for e in errs), "2 stalled hooks hold both slots"
        clock[0] += 600001.0
        hit(4, "fresh")
        deadline = time.time() + 2
        while "fresh" not in ran and time.time() < deadline:
            time.sleep(0.01)
        assert "fresh" in ran, "600 s later the stalled calls' slots are freed: a new containment runs"
        # W11A-3 (c): told once per start, with the count (was one on_error per slot)
        assert sum("2 contain evict hook call(s) have not returned after 600 s; their running slots are freed" in str(e) for e in errs) == 1
    finally:
        release.set()
    settle(g)
    c = g._contain
    assert c._live_n["evict"] == 0 and not c._slots, "the late returns freed nothing twice"
    release.clear()
    hit(5, "n1")
    hit(6, "n2")
    before = sum("evict hook not started" in str(e) for e in errs)
    hit(7, "over")
    try:
        assert sum("evict hook not started" in str(e) for e in errs) == before + 1, "the cap still holds"
    finally:
        release.set()
    settle(g)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_w11a2_identity_slots_are_free_in_a_forked_child():
    """item 15 (REVIEW-XD-PR91): identity slots held by the parent's threads must not stay taken in a forked child"""
    from xdefend import guard as gm
    g = guard()
    g._identity_slots = threading.BoundedSemaphore(gm.IDENTITY_THREAD_SLOTS)
    while g._identity_slots.acquire(False):
        pass
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child
        os._exit(0 if g._identity_slots.acquire(False) else 1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, "the child got the parent's taken identity slots"


def test_w11a3_b_alive_ceiling_refuses_the_hook_but_the_block_applies(monkeypatch):
    """AUTO-SEC-W11A item 5: a reclaimed slot's thread is still alive; at ALIVE_FACTOR * LIVE_MAX alive a hook is not
    started (reported) while the block for a NEW source still applies; late returns never decrement twice"""
    from xdefend import contain as cm
    monkeypatch.setattr(cm, "LIVE_MAX", 2)
    clock, release, ran, errs, n = [1000000.0], threading.Event(), [], [], [0]

    def evict(who, ctx):
        ran.append(who["session_id"])
        release.wait(10)

    g = guard(errors=errs, now=lambda: clock[0], trap={"identify": lambda r: {"session_id": r["headers"].get("x-session")},
                                                      "on_evict": evict, "max_per_minute": 1000})

    def hit(s):
        n[0] += 1
        ip = "198.18.%d.%d" % (n[0] >> 8, n[0] & 255)
        g.decide(req(ip, "/admin/backup.zip", dict(SAME, **{"x-session": s})))
        return ip

    def fill(tag):
        for r in range(4):
            hit("%s%d-0" % (tag, r))
            hit("%s%d-1" % (tag, r))
            clock[0] += 600001.0

    try:
        fill("a")
        deadline = time.time() + 3
        while len(ran) < 8 and time.time() < deadline:
            time.sleep(0.01)
        assert len(ran) == 8
        # W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
        assert g.contain()["hooks"]["alive"] == {"evict": 8, "rotate": 0, "isolate": 0}
        assert g.contain()["hooks"]["saturated"] is True
        ip = hit("over")
        time.sleep(0.1)
        assert "over" not in ran, "8 threads still alive: the hook is not started"
        assert any("8 contain evict hook calls still alive (stalled ones included); evict hook not started" in str(e) for e in errs)
        assert g.decide(req(ip, "/"))["respond"]["status"] == 403, "the block for that NEW source still applies"
    finally:
        release.set()
    settle(g)
    c = g._contain
    assert c._alive_n["evict"] == 0 and c._live_n["evict"] == 0 and not c._live, "late returns decremented once each"
    assert g.contain()["hooks"]["alive"] == {"evict": 0, "rotate": 0, "isolate": 0}, "the returns cleared alive"
    assert g.contain()["hooks"]["saturated"] is False


def test_w11a3_d_slot_age_is_monotonic(monkeypatch):
    """a wall-clock step forward never frees running slots (no injected clock: slot age is time.monotonic)"""
    from xdefend import contain as cm
    monkeypatch.setattr(cm, "LIVE_MAX", 2)
    release, ran, errs = threading.Event(), [], []

    def evict(who, ctx):
        ran.append(who["session_id"])
        release.wait(10)

    g = guard(errors=errs, trap={"identify": lambda r: {"session_id": r["headers"].get("x-session")}, "on_evict": evict})
    hit = lambda n, s: g.decide(req("198.18.0.%d" % n, "/admin/backup.zip", dict(SAME, **{"x-session": s})))
    try:
        hit(1, "s1")
        hit(2, "s2")
        real = time.time
        monkeypatch.setattr(time, "time", lambda: real() + 700.0)
        hit(3, "after-step")
        time.sleep(0.1)
        assert "after-step" not in ran, "the wall clock jumped 700 s but no slot is 600 s old on the monotonic clock"
    finally:
        monkeypatch.setattr(time, "time", real)
        release.set()
    settle(g)
