"""The opt-in identity deny-list (default OFF) and the hash_identity helper, ported from test/defend-identity.test.js.

The guard does no crypto and never sees a raw identity: identity_of returns opaque token(s), the deny-list holds opaque
tokens, a match answers 403 in block mode / records in observe mode, it is never rate-limit-counted, and a throwing /
timing-out identity_of fails OPEN. hash_identity (identity.py, not imported by guard.py) is HMAC-SHA-256; here it is
checked byte-for-byte against the stdlib hmac. The F3-hardened behaviours are preserved: the examined-count bound, the
truncation-bypass fix, fail-loud on a bad deny-list, and identity_denied delivered via on_event ONLY (no network path
is ever taken for it: the reporter is never called on an identity deny; tests/test_console.py proves it).

Not 1:1 with the JS tests (documented): the JS reporter-mode assertions become "nothing is logged" (capsys) here and
"never reported" in tests/test_console.py; JS awaits identity_of with a single-loop timeout race, while the Python
port -- asyncio is not importable here -- drives a coroutine on a bounded worker thread, so the async "hung"/"slow"
cases block inside the coroutine body with a threading.Event instead of asyncio.sleep.
"""
import hashlib
import hmac
import json
import threading

import pytest

from xdefend import create_guard, hash_identity

SECRET = "s3cr3t-key"


def token(v):
    return hmac.new(SECRET.encode("utf-8"), v.encode("utf-8"), hashlib.sha256).hexdigest()


def req(ip, url="/", method="GET"):
    return {"method": method, "url": url, "headers": {"user-agent": "ua/1"}, "ip": ip}


def test_default_off_identity_of_never_called():
    calls = [0]

    def spy(_info):
        calls[0] += 1
        return "x"

    g1 = create_guard(mode="block", identity_of=spy)                 # no deny_list
    g2 = create_guard(mode="block", identity_of=spy, deny_list=[])    # empty deny_list
    g3 = create_guard(mode="block", deny_list=["x"])                  # no identity_of
    assert g1.decide(req("203.0.113.1"))["respond"] is None
    assert g2.decide(req("203.0.113.2"))["respond"] is None
    assert g3.decide(req("203.0.113.3"))["respond"] is None
    assert calls[0] == 0


def test_block_mode_denied_token_403_others_pass():
    bad = token("sess-leaked")
    g = create_guard(mode="block", deny_list=[bad], identity_of=lambda info: token(info["headers"]["x-sess"]) if info["headers"].get("x-sess") else None)
    d1 = g.decide({"method": "GET", "url": "/", "headers": {"x-sess": "sess-leaked"}, "ip": "203.0.113.4"})
    assert d1["respond"]["status"] == 403
    assert d1["rule"] == "identity.denied"
    assert g.decide({"method": "GET", "url": "/", "headers": {"x-sess": "sess-ok"}, "ip": "203.0.113.5"})["respond"] is None
    assert g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.6"})["respond"] is None


def test_observe_mode_recorded_via_on_event_only_never_blocked(capsys):
    bad = token("user-42")
    events = []
    g = create_guard(now=lambda: 9000, on_event=events.append, deny_list=[bad], identity_of=lambda info: {"user": bad}, hints=False)
    d = g.decide({"method": "POST", "url": "/account?token=QSSECRET", "headers": {"user-agent": "ua/9"}, "ip": "203.0.113.7"})
    assert d["respond"] is None  # observe mode never blocks
    ids = [e for e in events if e["type"] == "identity_denied"]
    assert len(ids) == 1
    ev = ids[0]
    assert sorted(ev.keys()) == ["action", "asn", "country", "ip", "method", "path", "ref", "ruleId", "timestamp", "type", "userAgent"]
    assert ev["action"] == "observed"
    assert ev["ruleId"] is None and ev["ref"] is None
    assert ev["method"] == "POST"
    assert ev["path"] == "/account"  # no query string
    assert ev["ip"] == "203.0.113.7"
    assert ev["userAgent"] == "ua/9"
    assert ev["timestamp"] == 9000
    # local only: nothing identity-related is logged to stderr, and the query secret never appears
    assert capsys.readouterr().err == ""
    assert "QSSECRET" not in json.dumps(events)


def test_raw_identity_and_token_never_leak():
    raw = "super-secret-session-id"
    bad = token(raw)
    events = []
    g = create_guard(mode="block", on_event=events.append, deny_list=[bad], identity_of=lambda info: token(raw))
    g.decide(req("203.0.113.8", "/x"))
    blob = json.dumps(events)
    assert raw not in blob
    assert bad not in blob


def test_async_identity_of_resolved_hit_blocks():
    bad = token("async-user")

    async def aident(_info):
        return hash_identity(SECRET, "async-user")

    g = create_guard(mode="block", deny_list=[bad], identity_of=aident)
    assert g.decide(req("203.0.113.9"))["respond"]["status"] == 403


def test_throwing_identity_of_fails_open():
    errs = []

    def boom(_info):
        raise RuntimeError("boom")

    g = create_guard(mode="block", on_error=errs.append, deny_list=["anything"], identity_of=boom, hints=False)
    d1 = g.decide(req("203.0.113.10", "/.env"))
    assert d1["respond"]["status"] == 403  # the rule still fires
    assert d1["rule"] is not None and d1["rule"] != "identity.denied"
    assert g.decide(req("203.0.113.11", "/"))["respond"] is None
    assert len(errs) >= 1


def test_rejecting_async_identity_of_fails_open():
    errs = []

    async def arej(_info):
        raise RuntimeError("async boom")

    g = create_guard(mode="block", on_error=errs.append, deny_list=["anything"], identity_of=arej)
    assert g.decide(req("203.0.113.12"))["respond"] is None
    assert len(errs) >= 1


def test_hung_identity_of_bounded_by_timeout_fails_open():
    errs = []
    release = threading.Event()

    async def hung(_info):
        release.wait(5)  # blocks; released at the end so no daemon thread outlives the test
        return None

    try:
        g = create_guard(mode="block", identity_timeout_ms=20, on_error=errs.append, deny_list=["anything"], identity_of=hung)
        d = g.decide(req("203.0.113.60", "/"))
        assert d["respond"] is None, "a never-settling identity_of does not stall or block the request"
        assert any("timed out" in str(e).lower() for e in errs), "on_error was told identity_of timed out"
        d2 = g.decide(req("203.0.113.61", "/.env"))
        assert d2["respond"]["status"] == 403  # the ordinary rules still run
        assert d2["rule"] != "identity.denied"
    finally:
        release.set()


def test_slow_identity_of_resolving_after_timeout_does_not_block():
    bad = token("slow-bad")
    errs = []
    release = threading.Event()

    async def slow(_info):
        release.wait(5)
        return bad

    try:
        g = create_guard(mode="block", identity_timeout_ms=10, on_error=errs.append, deny_list=[bad], identity_of=slow)
        d = g.decide(req("203.0.113.62", "/"))
        assert d["respond"] is None, "the deny arrives too late; identity never flips the response shut"
        assert any("timed out" in str(e).lower() for e in errs)
    finally:
        release.set()


def test_fast_sync_identity_of_not_routed_through_timeout():
    bad = token("fast-bad")
    g = create_guard(mode="block", identity_timeout_ms=-5, deny_list=[bad], identity_of=lambda info: bad)  # clamped min, sync
    assert g.decide(req("203.0.113.64"))["respond"]["status"] == 403


def test_fix3_denied_token_past_position_32_in_a_bulk_array_still_caught():
    bad = token("buried-key")
    bulk = [token("noise-%d" % i) for i in range(40)] + [bad] + [token("more-%d" % i) for i in range(60)]
    g = create_guard(mode="block", deny_list=[bad], identity_of=lambda info: bulk)
    assert g.decide(req("203.0.113.70"))["respond"]["status"] == 403


def test_fix3_denied_token_as_40th_object_value_still_caught():
    bad = token("buried-user")
    obj = {}
    for i in range(40):
        obj["k%d" % i] = token("noise-%d" % i)
    obj["real"] = bad
    g = create_guard(mode="block", deny_list=[bad], identity_of=lambda info: obj)
    assert g.decide(req("203.0.113.71"))["respond"]["status"] == 403


def test_fix4_deny_list_fails_loud_on_no_valid_token_but_not_when_absent_or_empty():
    with pytest.raises(ValueError, match="deny_list must be"):
        create_guard(deny_list=[1, 2])
    with pytest.raises(ValueError, match="deny_list must be"):
        create_guard(deny_list=b"ab")  # iterates to ints, no valid string token
    with pytest.raises(ValueError, match="deny_list must be"):
        create_guard(deny_list=[""])  # empty strings are not valid tokens
    # the legitimate default-OFF states do NOT raise
    create_guard()
    create_guard(deny_list=[])
    create_guard(deny_list=set())
    create_guard(deny_list=["ok"], identity_of=lambda info: None)


def test_identity_deny_never_rate_limit_counted_or_blocks_the_ip():
    bad = token("spammer")
    g = create_guard(mode="block", rate_limit={"matches": 2, "per_seconds": 60, "hold_seconds": 60},
                     deny_list=[bad], identity_of=lambda info: bad if info["headers"].get("x-id") == "bad" else None)
    for _ in range(5):
        d = g.decide({"method": "GET", "url": "/", "headers": {"x-id": "bad"}, "ip": "203.0.113.20"})
        assert d["respond"]["status"] == 403  # always 403 from identity, never 429
    s = g.sources()
    assert s["counting"] == 0
    assert s["held"] == 0
    assert s["blocked"] == 0
    assert g.is_blocked("203.0.113.20") is False
    assert g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.20"})["respond"] is None


def test_identity_of_receives_info_not_a_raw_req():
    seen = {}

    def ident(info):
        seen.update(info)
        return None

    g = create_guard(mode="block", deny_list=["z"], identity_of=ident)
    g.decide({"method": "DELETE", "url": "/a/b?q=1", "headers": {"user-agent": "ua/x"}, "ip": "203.0.113.30"})
    assert seen["method"] == "DELETE"
    assert seen["url"] == "/a/b?q=1"
    assert seen["headers"]["user-agent"] == "ua/x"


def test_identity_of_may_return_several_tokens_or_an_array():
    bad_key = token("revoked-key")
    g_obj = create_guard(mode="block", deny_list=[bad_key], identity_of=lambda info: {"session": token("ok"), "user": token("ok2"), "key": bad_key})
    assert g_obj.decide(req("203.0.113.40"))["respond"]["status"] == 403
    bad_arr = token("arr-bad")
    g_arr = create_guard(mode="block", deny_list=[bad_arr], identity_of=lambda info: [token("a"), bad_arr, token("c")])
    assert g_arr.decide(req("203.0.113.41"))["respond"]["status"] == 403


def test_construction_identity_of_callable_and_deny_list_non_string_iterable():
    with pytest.raises(ValueError, match="identity_of must be callable"):
        create_guard(identity_of="no")
    with pytest.raises(ValueError, match="deny_list must be"):
        create_guard(deny_list="abc")  # a string iterates per character
    with pytest.raises(ValueError, match="deny_list must be"):
        create_guard(deny_list=123)  # not iterable
    create_guard(identity_of=lambda info: None, deny_list={"a"})


def test_hash_identity_hmac_sha256():
    a = hash_identity(SECRET, "alice@example.com")
    assert a == hash_identity(SECRET, "alice@example.com")  # stable
    assert a == hmac.new(SECRET.encode("utf-8"), b"alice@example.com", hashlib.sha256).hexdigest()  # equals stdlib hmac
    assert a != hash_identity("different-secret", "alice@example.com")  # differs by secret
    assert len(a) == 64
    with pytest.raises(ValueError, match="secret"):
        hash_identity("", "x")
    with pytest.raises(ValueError, match="value"):
        hash_identity(SECRET, "")
    with pytest.raises(ValueError, match="secret"):
        hash_identity(123, "x")


def test_slot_leak_on_thread_start_failure_does_not_permanently_fail_open(monkeypatch):
    """A thread-start failure (OS thread exhaustion) on the async identity_of path must fail OPEN for that request
    AND release the slot it took -- otherwise the BoundedSemaphore drains and the deny-list fails open forever."""
    import xdefend.guard as gmod
    monkeypatch.setattr(gmod, "IDENTITY_THREAD_SLOTS", 1)
    bad = token("alice-sess")

    async def aident(info):
        return bad

    errs = []
    g = create_guard(mode="block", deny_list=[bad], identity_of=aident, on_error=errs.append, hints=False)
    assert g.decide(req("203.0.113.70"))["respond"]["status"] == 403  # baseline async deny works

    real_start = threading.Thread.start
    calls = {"n": 0}

    def flaky_start(self):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", flaky_start)
    assert g.decide(req("203.0.113.71"))["respond"] is None, "a thread-start failure must fail OPEN, not block"
    assert errs, "on_error must be told of the start failure"

    monkeypatch.setattr(threading.Thread, "start", real_start)
    assert g.decide(req("203.0.113.72"))["respond"]["status"] == 403, "deny-list permanently failed open: slot leaked"
    assert g._identity_slots._value == 1, "the thread slot was not released after the start failure"
