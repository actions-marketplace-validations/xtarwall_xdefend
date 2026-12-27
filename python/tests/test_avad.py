"""AVAD 0.2 (open agent-defence spec) level 1 in the Python port: conformance/avad-cases.json (generated from avad.js)
replayed whole, and the spec's section 8 L1 buyer test through the real guard: touch the decoy route and present the
canary, see two events with the right fields, a keyed hash and no secret."""

import hashlib
import hmac
import json
import os
import re

import pytest

from xdefend import AVAD_SPEC, avad_identity, avad_inert, canary_sha256, create_decoy_guard, create_guard, hash_identity, to_avad

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = json.load(open(os.path.join(REPO, "conformance", "avad-cases.json"), encoding="utf-8"))


@pytest.mark.parametrize("name", sorted(CASES["events"]))
def test_avad_vector(name):
    c = CASES["events"][name]
    assert to_avad(c["ev"], c["opts"]) == c["avad"]


def test_avad_inert_identity_and_random_id():
    for v in CASES["inert"]:
        assert avad_inert(v["input"], v["cap"]) == v["out"], v["input"]
    i = CASES["identity"]
    assert avad_identity(i["kind"], i["value"], i["secret"], i["keyId"]) == i["out"]
    r = CASES["randomId"]
    a, b = to_avad(r["ev"], r["opts"]), to_avad(r["ev"], r["opts"])
    assert re.match(r["idPattern"], a["id"]) and a["id"] != b["id"]
    assert CASES["spec"] == AVAD_SPEC


def test_l1_buyer_test_two_events_keyed_hash_no_secret():
    canary, secret, session = "sk_live_CANARYSECRET123456", "org-hmac-secret", "sess_ALICE_RAW_TOKEN"
    decoys = create_decoy_guard(routes=[{"decoyId": "d-route", "path": "/admin/backup.zip"}],
                                canaries=[{"decoyId": "d-canary", "sha256": canary_sha256(canary)}])
    events = []
    g = create_guard(decoys=decoys, now=lambda: 1766800000000, on_event=events.append,
                     event_identity=lambda info: {"kind": "session", "hash": hmac.new(secret.encode(), info["headers"]["x-session"].encode(), hashlib.sha256).hexdigest(), "hash_key_id": "k2026-12"})
    h = {"user-agent": "agent/1", "x-session": session, "cookie": "sid=COOKIESECRET"}
    d1 = g.decide({"method": "GET", "url": "/admin/backup.zip?token=QSSECRET", "headers": dict(h), "ip": "203.0.113.50"})
    d2 = g.decide({"method": "POST", "url": "/api/charge", "headers": dict(h, authorization="Bearer " + canary), "ip": "203.0.113.51", "body": {"card": "BODYSECRET"}})
    assert d1["respond"]["status"] == 404 and d2["respond"]["status"] == 401
    out = [to_avad(e) for e in events]
    assert [a["signal"] for a in out] == ["decoy.route_touched", "decoy.canary_used"]
    assert out[0]["decoy"] == {"kind": "route", "id": "d-route"} and out[1]["decoy"] == {"kind": "canary", "id": "d-canary"}
    for a in out:
        assert a["spec"] == "avad/0.2" and a["class"] == "near_certain" and a["time"] == "2025-12-27T01:46:40.000Z"
        assert a["identity"] == {"kind": "session", "hash": hash_identity(secret, session), "hash_key_id": "k2026-12"}
        wire = json.dumps(a)
        for s in (canary, secret, session, "QSSECRET", "COOKIESECRET", "BODYSECRET", "token=", "sid="):
            assert s not in wire


def test_event_identity_off_by_default_and_bad_shapes_dropped():
    decoys = create_decoy_guard(routes=[{"decoyId": "d", "path": "/old"}])

    def run(fn):
        events, errors = [], []
        kw = {"event_identity": fn} if fn else {}
        g = create_guard(decoys=decoys, on_event=events.append, on_error=errors.append, **kw)
        assert g.decide({"method": "GET", "url": "/old", "headers": {}, "ip": "203.0.113.60"})["respond"]["status"] == 404
        return events[0], errors

    assert "identity" not in run(None)[0]
    def boom(_):
        raise RuntimeError("boom")
    for bad in (lambda _: {"kind": "user", "hash": "alice@example.com", "hash_key_id": "k"}, lambda _: {"kind": "user", "hash": "A" * 64, "hash_key_id": "k"},
                lambda _: {"kind": "user", "hash": "a" * 64}, boom):
        ev, errors = run(bad)
        assert "identity" not in ev and len(errors) == 1
    ev, errors = run(lambda _: None)
    assert "identity" not in ev and errors == []
    with pytest.raises(ValueError):
        create_guard(event_identity="x")


def test_path_parameters_never_reach_the_avad_wire():
    """';jsessionid=', '%3Btoken=' and ';token=x%2F...' in the raw target: the event gets reportPath (cut from the raw
    target) and to_avad exports that, never the decoded path (REVIEW-XD-PR100 MEDIUM)."""
    events = []
    g = create_guard(on_event=events.append, on_error=lambda e: None)
    urls = ["/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd"]
    for i, url in enumerate(urls):
        g.decide({"method": "GET", "url": url, "headers": {"user-agent": "agent/1"}, "ip": "203.0.113.%d" % (70 + i)})
    assert len(events) >= len(urls)
    for ev in events:
        assert isinstance(ev.get("reportPath"), str)
        wire = json.dumps(to_avad(ev))
        assert not re.search(r"SECRET|;|jsessionid|token=", wire, re.I), wire
    plain = []
    g2 = create_guard(on_event=plain.append, on_error=lambda e: None)
    g2.decide({"method": "GET", "url": "/x/../etc/passwd?q=1", "headers": {}, "ip": "203.0.113.80"})
    assert plain and "reportPath" not in plain[0]
