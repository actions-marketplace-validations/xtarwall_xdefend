"""Row 55 + AVAD L2/L3 in the Python port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and
avad.js) replayed on xdefend.identity_list and xdefend.avad, then the guard wiring: the shared list refused across
guards, quarantine (own hook, own block mode, browser checks, honey read, real expiry), response events only after a
hook succeeded, the local restart cache, fork safety."""

import hashlib
import hmac
import json
import os
import time

import pytest

from xdefend import create_decoy_guard, create_guard, canary_sha256, create_identity_list, is_identity_token, to_avad

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = json.load(open(os.path.join(REPO, "conformance", "avad-l2-l3-cases.json"), encoding="utf-8"))


def _replay(c, extra=None):
    clock = {"t": CASES["startMs"]}
    opts = dict(c["options"])
    opts.update(extra or {})
    lst = create_identity_list(opts, now=lambda: clock["t"])
    for i, s in enumerate(c["steps"]):
        clock["t"] = CASES["startMs"] + s["at"]
        op, args = s["op"], s.get("args", [])
        if op == "add":
            got = lst.add(*args)
        elif op == "has":
            got = lst.has(*args)
        elif op == "remove":
            got = lst.remove(*args)
        elif op == "size":
            got = lst.size
        elif op == "snapshot":
            got = lst.snapshot()
        elif op == "expiresAt":
            got = lst.expires_at(*args)
        elif op == "load":
            try:
                got = lst.load(*args)
            except ValueError:
                got = "throws"
        elif op == "loadJson":  # raw JSON text: an int too large for a double stays a Python int here
            try:
                got = lst.load(json.loads(s["json"]))
            except ValueError:
                got = "throws"
        elif op == "order":
            got = lst.apply_signed_order(s["body"], s["header"])
        else:
            raise AssertionError("unknown op " + op)
        assert got == s["expect"], "%s step %d (%s)" % (c["id"], i, op)


def test_tokens():
    for t in CASES["tokens"]:
        assert is_identity_token(t["token"]) is t["accepted"], repr(t["token"])


@pytest.mark.parametrize("c", CASES["sequences"], ids=lambda c: c["id"])
def test_sequences(c):
    _replay(c)


@pytest.mark.parametrize("c", CASES["orders"], ids=lambda c: c["id"])
def test_orders(c):
    _replay(c)


@pytest.mark.parametrize("c", CASES["responses"], ids=lambda c: c["id"])
def test_responses(c):
    assert to_avad(c["event"], c["opts"]) == c["avad"]


def test_json_traps_match_javascript():
    key, org = "test-order-key-not-a-secret-0001", "org-1"
    lst = create_identity_list(org_id=org, order_key=key)
    ts = int(time.time())
    for body in ('{"orgId":"org-1","issuedAt":%d,"identities":[],"x":NaN}' % ts, '{"orgId":"org-1","issuedAt":%d,"identities":[],"x":Infinity}' % ts):
        sig = hmac.new(key.encode(), ("%d.%s" % (ts, body)).encode(), hashlib.sha256).hexdigest()
        assert lst.apply_signed_order(body, "t=%d,v1=%s" % (ts, sig)) == {"ok": False, "reason": "bad_body"}


# ---- guard wiring ----
KEY = b"id-key-for-tests"
SCRIPT = {"sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty"}


def h(v):
    return hmac.new(KEY, v.encode(), hashlib.sha256).hexdigest()


def sess(info):
    s = (info.get("headers") or {}).get("x-session")
    return {"kind": "session", "hash": h(s), "hash_key_id": "k1"} if s else None


def identity_of(info):
    s = (info.get("headers") or {}).get("x-session")
    return h(s) if s else None


def _route_guard(**kw):
    decoys = create_decoy_guard(routes=[{"decoyId": "old-admin", "path": "/admin-old"}], records=[{"decoyId": "honey-user", "ref": "user:9999"}])
    o = {"mode": "block", "decoys": decoys, "hints": False}
    o.update(kw)
    return create_guard(**o)


def test_off_by_default_and_misconfiguration_refused():
    lst = create_identity_list()
    with pytest.raises(ValueError, match="identity_list"):
        create_guard(identity_list={})
    with pytest.raises(ValueError, match="identity_list"):
        create_guard(quarantine=True)
    with pytest.raises(ValueError, match="quarantine_identity"):
        create_guard(quarantine=True, identity_list=lst)
    with pytest.raises(ValueError, match="quarantine_identity"):
        create_guard(quarantine=True, identity_list=lst, event_identity=sess)  # event_identity never quarantines
    g = _route_guard(identity_list=lst, identity_of=identity_of)
    g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "A"}), "ip": "198.51.100.1"})
    assert lst.size == 0, "no quarantine without quarantine=True"


def test_cross_guard_refusal_snapshot_and_release():
    lst = create_identity_list(origin_id="app")
    events = []
    app = _route_guard(identity_list=lst, identity_of=identity_of, quarantine={"seconds": 600}, quarantine_identity=sess, on_event=events.append)
    d = app.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "A"}), "ip": "198.51.100.2"})
    assert d["respond"]["status"] == 404 or d["respond"]["status"] >= 400
    assert lst.has(h("A"))
    q = [e for e in events if e["type"] == "response" and e["action"] == "identity_quarantine"]
    assert len(q) == 1 and q[0]["identity"]["hash"] == h("A") and q[0]["expires"] == lst.expires_at(h("A"))
    assert to_avad(q[0])["class"] == "response"
    other = create_guard(mode="block", identity_list=lst, identity_of=identity_of, hints=False)
    req = lambda s, ip="198.51.100.3": {"method": "GET", "url": "/account", "headers": {"x-session": s}, "ip": ip}
    assert other.decide(req("A"))["rule"] == "identity.denied"
    assert other.decide(req("B")) is None or other.decide(req("B")).get("rule") != "identity.denied"
    obs = create_guard(mode="observe", identity_list=lst, identity_of=identity_of, hints=False)
    assert obs.decide(req("A")) is None or obs.decide(req("A")).get("respond") is None
    # another process: its own list, fed only by the console's signed orders (a peer snapshot is refused)
    org, okey = "org-cross", "order-key-for-cross-guard-test"
    sign = lambda ts, body: "t=%d,v1=%s" % (ts, hmac.new(okey.encode(), ("%d.%s" % (ts, body)).encode(), hashlib.sha256).hexdigest())
    far = create_identity_list(origin_id="far", org_id=org, order_key=okey)
    with pytest.raises(ValueError, match="own snapshot"):
        far.load(json.loads(json.dumps(lst.snapshot())))
    s0 = int(time.time())
    list_a = json.dumps({"orgId": org, "issuedAt": s0 - 1, "identities": [{"token": h("A"), "ttlSeconds": 600}]})
    assert far.apply_signed_order(list_a, sign(s0 - 1, list_a)) == {"ok": True, "applied": 1}
    g2 = create_guard(mode="block", identity_list=far, identity_of=identity_of, hints=False)
    assert g2.decide(req("A"))["rule"] == "identity.denied"
    empty = json.dumps({"orgId": org, "issuedAt": s0, "identities": []})
    assert far.apply_signed_order(empty, sign(s0, empty)) == {"ok": True, "applied": 0}
    assert not far.has(h("A"))
    assert far.apply_signed_order(list_a, sign(s0 - 1, list_a)) == {"ok": False, "reason": "replay"}
    assert not far.has(h("A")), "an older order never undoes a newer one"
    # the same worker after a restart restores its own cache (same origin_id), the release included
    lst.add(h("C"))
    lst.remove(h("A"))
    saved = json.loads(json.dumps(lst.snapshot()))
    back = create_identity_list(origin_id="app")
    assert back.load(saved) == 1 and back.has(h("C")) and not back.has(h("A"))
    with pytest.raises(ValueError, match="not newer"):
        back.load(saved)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this platform")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")  # 3.12+: fork with a thread alive is exactly the case tested
def test_fork_gives_a_new_lock_and_origin():
    import threading
    lst = create_identity_list()
    named = create_identity_list(origin_id="worker-1")
    held, release = threading.Event(), threading.Event()

    def hold():
        with lst._lock:
            held.set()
            release.wait(5)

    th = threading.Thread(target=hold)
    th.start()
    held.wait(5)
    parent = lst.origin
    pid = os.fork()
    if pid == 0:  # child: the parent's holder thread does not exist here
        ok = lst._lock.acquire(timeout=1)
        code = 0 if ok and lst.add("a" * 64) and lst.origin != parent and named.origin == "worker-1" else 1
        os._exit(code)
    release.set()
    th.join()
    _, status = os.waitpid(pid, 0)
    assert os.WEXITSTATUS(status) == 0, "the forked child must get a usable lock and a fresh origin"


def test_quarantine_needs_local_block_mode():
    errs = []
    lst = create_identity_list()
    g = _route_guard(mode="observe", identity_list=lst, quarantine=True, quarantine_identity=sess, on_error=errs.append)
    assert any("quarantine is configured but off" in str(e) for e in errs)
    g._apply_safely({"mode": "block"}) if hasattr(g, "_apply_safely") else None
    g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "A"}), "ip": "198.51.100.4"})
    assert lst.size == 0
    e2 = []
    _route_guard(allow_block=False, identity_list=lst, quarantine=True, quarantine_identity=sess, on_error=e2.append)
    assert any("quarantine is configured but off" in str(e) for e in e2)


def test_quarantine_uses_its_own_hook_and_browser_checks():
    lst = create_identity_list()
    named = lambda info: {"kind": "user", "hash": h("user:" + info["headers"]["x-user"]), "hash_key_id": "k1"}
    verified = lambda info: {"kind": "session", "hash": h("sess:" + info["headers"]["x-session"]), "hash_key_id": "k1"}
    g = _route_guard(identity_list=lst, event_identity=named, quarantine=True, quarantine_identity=verified)
    g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-user": "victim", "x-session": "attacker"}), "ip": "198.51.100.5"})
    assert not lst.has(h("user:victim")) and lst.has(h("sess:attacker"))
    # a cross-site navigation (no same-origin script marks) never quarantines
    lst2 = create_identity_list()
    g2 = _route_guard(identity_list=lst2, quarantine=True, quarantine_identity=sess)
    g2.decide({"method": "GET", "url": "/admin-old", "headers": {"x-session": "V", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate"}, "ip": "198.51.100.6"})
    assert lst2.size == 0
    # a malformed answer quarantines nothing (on_error told)
    errs = []
    g3 = _route_guard(identity_list=lst2, quarantine=True, quarantine_identity=lambda i: h("x"), on_error=errs.append)
    g3.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT), "ip": "198.51.100.7"})
    assert lst2.size == 0 and any("quarantine_identity must return" in str(e) for e in errs)


def test_honey_read_quarantines_in_block_mode_only():
    lst = create_identity_list()
    g = _route_guard(identity_list=lst, quarantine=True, quarantine_identity=sess)
    assert g.honey_read("user:9999", {"method": "GET", "url": "/api/users/9999", "headers": dict(SCRIPT, **{"x-session": "reader"})}, ip="198.51.100.8")["decoyId"] == "honey-user"
    assert lst.has(h("reader"))
    lst2 = create_identity_list()
    o = _route_guard(mode="observe", identity_list=lst2, quarantine=True, quarantine_identity=sess, on_error=lambda e: None)
    o.honey_read("user:9999", {"method": "GET", "url": "/api/users/9999", "headers": dict(SCRIPT, **{"x-session": "reader"})}, ip="198.51.100.8")
    assert lst2.size == 0


def test_quarantine_expires_is_capped_by_the_list():
    lst = create_identity_list(max_ttl_seconds=600)
    events = []
    g = _route_guard(identity_list=lst, quarantine={"seconds": 86_400}, quarantine_identity=sess, on_event=events.append)
    t0 = time.time() * 1000
    g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "A"}), "ip": "198.51.100.9"})
    q = [e for e in events if e.get("action") == "identity_quarantine"][0]
    assert t0 + 599_000 <= q["expires"] <= time.time() * 1000 + 600_000


@pytest.mark.parametrize("label", ["ok", "raises"])
def test_response_event_only_after_hook_succeeded(label):
    canary = "ck_test_canary_value_789"
    decoys = create_decoy_guard(canaries=[{"decoyId": "key", "sha256": canary_sha256(canary)}])
    events = []

    def rotate(ref, ctx):
        if label == "raises":
            raise RuntimeError("rotate down")
    g = create_guard(mode="block", contain=True, decoys=decoys, on_event=events.append, on_error=lambda e: None, hints=False,
                     trap={"keys": {"key": "stripe-live"}, "on_rotate": rotate})
    g.decide({"method": "GET", "url": "/v1/x", "headers": {"authorization": "Bearer " + canary}, "ip": "198.51.100.20"})
    g._contain.drain(5.0)
    resp = [e for e in events if e["type"] == "response"]
    if label == "ok":
        assert [e["action"] for e in resp] == ["key_rotate"]
        assert to_avad(resp[0])["signal"] == "response.key_rotate"
    else:
        assert resp == []


def test_local_flood_never_evicts_a_console_order():
    # W13M-3d: dispatcher decision 29 Dec 07:16 (AUTO-SEC-W13M 15)
    key, org = "order-key-for-eviction-test-0001", "org-evict"
    lst = create_identity_list(max_entries=2, org_id=org, order_key=key)
    ts = int(time.time())
    body = json.dumps({"orgId": org, "issuedAt": ts, "identities": [{"token": h("c1"), "ttlSeconds": 600}, {"token": h("c2"), "ttlSeconds": 600}]})
    sig = "t=%d,v1=%s" % (ts, hmac.new(key.encode(), ("%d.%s" % (ts, body)).encode(), hashlib.sha256).hexdigest())
    assert lst.apply_signed_order(body, sig) == {"ok": True, "applied": 2}
    errs = []
    g = _route_guard(identity_list=lst, quarantine=True, quarantine_identity=sess, on_error=errs.append)
    for i in range(20):
        g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "flood-%d" % i}), "ip": "198.51.100.30"})
    assert lst.has(h("c1")) and lst.has(h("c2")) and lst.size == 2
    assert any("full of console-ordered" in str(e) for e in errs)


def test_response_events_carry_only_the_verified_identity_the_action_used():
    """AUTO-SEC-W13M 22 (as guard.js): rotate, isolate and evict used no keyed identity, so their response events carry
    none; identity_quarantine names quarantine_identity's token; event_identity's telemetry hash never rides a response."""
    lst = create_identity_list()
    events, isolated, evicted = [], [], []

    def named(info):
        return {"kind": "user", "hash": "e" * 64, "hash_key_id": "k1"}  # telemetry, client-nameable

    def verified(info):
        return {"kind": "session", "hash": "f" * 64, "hash_key_id": "k1"}

    g = _route_guard(contain=True, identity_list=lst, event_identity=named, quarantine=True, quarantine_identity=verified,
                     on_event=events.append, on_error=lambda e: None,
                     trap={"components": {"old-admin": "admin-panel"}, "isolate_on_route": ["old-admin"],
                           "identify": lambda r: {"userId": None, "sessionId": (r.get("headers") or {}).get("x-session")},
                           "on_isolate": lambda c, ctx: isolated.append(c), "on_evict": lambda i, ctx: evicted.append(i)})
    g.decide({"method": "GET", "url": "/admin-old", "headers": dict(SCRIPT, **{"x-session": "s-B"}), "ip": "198.51.100.13"})
    g._contain.drain(5.0)
    assert isolated == ["admin-panel"] and len(evicted) == 1
    resp = [e for e in events if e["type"] == "response"]
    assert sorted(e["action"] for e in resp) == ["component_isolate", "identity_quarantine", "session_kill"]
    for e in resp:
        if e["action"] == "identity_quarantine":
            assert e["identity"]["hash"] == "f" * 64
        else:
            assert "identity" not in e, e["action"]
    assert [e for e in events if e["type"] == "decoy_hit"][0]["identity"]["hash"] == "e" * 64
