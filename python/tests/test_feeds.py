"""The on_event local sink and the pure feed formatters (feeds.py), ported from test/defend-feeds.test.js.

Proves: on_event is OFF by default (no sink = no behaviour change, decide's return keys unchanged); it fires with the
same minimal, PII-light fields on a rule match and a decoy hit (block and observe), path without query, no body/secret
leak; a throwing on_event never breaks the request (on_error is told); and feed_severity / describe_feed_event / to_ocsf
/ to_ecs / to_siem_event produce shapes IDENTICAL to feeds.js (checked byte-for-byte against a node-generated golden).

Not 1:1 with the JS tests: the reporter-mode and slam cases live in tests/test_console.py (the separate xdefend-console
plug-in) rather than here; JS returns a `tasks` array (Worker waitUntil) while Python calls on_event
inline, so the task-counting assertions do not port; JS test 134 (a clock that throws inside the event builder) does
not apply because the Python guard's _now() swallows a clock error and returns the last finite reading.
"""
import json
import os

import pytest

from xdefend import (SIEM_COLUMNS, create_decoy_guard, create_guard, describe_feed_event, feed_severity, guard as guard_mod,
                     to_ecs, to_ocsf, to_siem_event)

from conftest import REPO

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "feeds_golden.json")
OCSF_SCHEMA_PATH = os.path.join(REPO, "test", "fixtures", "ocsf-1.10.0-detection_finding.json")
EVENT_KEYS = ["action", "asn", "country", "ip", "method", "path", "ref", "ruleId", "timestamp", "type", "userAgent"]

SAMPLE = {"type": "rule_match", "action": "blocked", "ruleId": "sql.union", "ref": None, "method": "POST",
          "path": "/api/pay", "ip": "203.0.113.9", "asn": 64500, "country": "US", "userAgent": "ua/9", "timestamp": 1700000000000}


def _opts(o):
    return {"product": o.get("product"), "product_version": o.get("productVersion"), "repo_id": o.get("repoId")}


# ---- formatters: byte-for-byte against the node reference ----------------------------------------------------------
def test_formatters_match_node_golden_byte_for_byte():
    g = json.load(open(FIX, encoding="utf-8"))
    assert tuple(g["columns"]) == SIEM_COLUMNS
    for name, c in g["cases"].items():
        ev, opts = c["ev"], _opts(c["opts"])
        assert feed_severity(ev) == c["severity"], name
        assert describe_feed_event(ev) == c["describe"], name
        # order-sensitive JSON equality (json.dumps emits dict insertion order): proves the keys AND their order match
        assert json.dumps(to_ocsf(ev, **opts)) == json.dumps(c["ocsf"]), "to_ocsf: " + name
        assert json.dumps(to_ecs(ev, **opts)) == json.dumps(c["ecs"]), "to_ecs: " + name
        assert json.dumps(to_siem_event(ev, **opts)) == json.dumps(c["siem"]), "to_siem_event: " + name
        assert "proven" not in json.dumps(c["ocsf"]), "XDefend never claims proven"


def test_feed_severity_levels():
    assert feed_severity({"type": "rule_match", "action": "observed"}) == "low"
    assert feed_severity({"type": "rule_match", "action": "blocked"}) == "medium"
    assert feed_severity({"type": "decoy_hit", "action": "blocked"}) == "high"
    assert feed_severity({"type": "slam_blocked", "action": "blocked"}) == "high"


@pytest.mark.skipif(not os.path.exists(OCSF_SCHEMA_PATH), reason="the OCSF schema is in the repo, not the package")
def test_ocsf_only_schema_defined_keys_for_every_event_type():
    schema = json.load(open(OCSF_SCHEMA_PATH, encoding="utf-8"))
    top = set(schema["properties"])
    ev_def = set(schema["$defs"]["evidences"]["properties"])
    for ev in [
        {"type": "rule_match", "action": "observed", "ruleId": "x.y", "ref": None, "method": "GET", "path": "/a", "ip": "203.0.113.1", "asn": 1, "country": "US", "userAgent": "u", "timestamp": 1},
        {"type": "decoy_hit", "action": "blocked", "ruleId": None, "ref": "d1", "method": "GET", "path": "/a", "timestamp": 2},
        {"type": "slam_blocked", "action": "blocked", "ruleId": "x.y", "ref": "id", "method": "POST", "path": "/b", "ip": "203.0.113.2", "timestamp": 3},
    ]:
        o = to_ocsf(ev)
        for k in o:
            assert k in top, "OCSF top-level key not in schema: " + k
        for k in o["evidences"][0]:
            assert k in ev_def, "OCSF evidence key not in schema: " + k


@pytest.mark.skipif(not os.path.exists(OCSF_SCHEMA_PATH), reason="the OCSF schema is in the repo, not the package")
def test_ocsf_evidence_anyof_even_for_ipless_events():
    schema = json.load(open(OCSF_SCHEMA_PATH, encoding="utf-8"))
    anyof = schema["$defs"]["evidences"]["anyOf"]

    def satisfies(e):
        return any(all(k in e for k in b["required"]) for b in anyof)

    assert satisfies(to_ocsf(SAMPLE)["evidences"][0])
    for ev in [
        {"type": "decoy_hit", "action": "blocked", "ruleId": None, "ref": "d1", "method": "GET", "path": "/admin-old", "timestamp": 1},
        {"type": "rule_match", "action": "observed", "ruleId": "x.y", "ref": None, "method": "GET", "path": "/a", "timestamp": 2},
    ]:
        assert satisfies(to_ocsf(ev)["evidences"][0]), "ip-less %s needs an anyOf branch key" % ev["type"]


def test_hmac_golden_vector():
    from xdefend import hash_identity
    g = json.load(open(FIX, encoding="utf-8"))
    h = g["hmac"]
    assert hash_identity(h["secret"], h["value"]) == h["token"]


# ---- on_event wired into the guard --------------------------------------------------------------------------------
def test_on_event_off_by_default_no_behaviour_change():
    g = create_guard(now=lambda: 1000)
    d = g.decide({"method": "GET", "url": "/.env", "headers": {"user-agent": "ua/1"}, "ip": "203.0.113.1"})
    assert d["rule"] is not None
    assert d["respond"] is None
    assert set(d) == {"respond", "rule"}  # no extra keys (no `tasks`): conformance compares the dict exactly


def test_on_event_fires_on_a_rule_match_minimal_fields_no_query_no_body():
    events = []
    g = create_guard(now=lambda: 2000, on_event=events.append)
    g.decide({"method": "POST", "url": "/.env?token=SECRETQS", "headers": {"user-agent": "ua/2"}, "ip": "203.0.113.2", "body": {"note": "BODYSECRET"}})
    assert len(events) == 1
    ev = events[0]
    assert sorted(ev.keys()) == EVENT_KEYS
    assert ev["type"] == "rule_match"
    assert ev["action"] == "observed"
    assert isinstance(ev["ruleId"], str)
    assert ev["ref"] is None
    assert ev["method"] == "POST"
    assert ev["path"] == "/.env"  # no query string
    assert ev["ip"] == "203.0.113.2"
    assert ev["userAgent"] == "ua/2"
    assert ev["timestamp"] == 2000
    blob = json.dumps(ev)
    assert "SECRETQS" not in blob  # no query string
    assert "BODYSECRET" not in blob  # no request body


def test_on_event_fires_in_block_mode_action_blocked():
    events = []
    g = create_guard(mode="block", now=lambda: 3000, on_event=events.append, hints=False)
    d = g.decide({"method": "GET", "url": "/.env", "headers": {"user-agent": "ua/1"}, "ip": "203.0.113.3"})
    assert d["respond"]["status"] == 403
    assert len(events) == 1
    assert events[0]["action"] == "blocked"
    assert events[0]["type"] == "rule_match"


def test_on_event_fires_on_a_decoy_hit():
    events = []
    decoys = create_decoy_guard(routes=[{"decoyId": "d1", "path": "/admin-old"}])
    g = create_guard(decoys=decoys, now=lambda: 4000, on_event=events.append)
    d = g.decide({"method": "GET", "url": "/admin-old?x=1", "headers": {"user-agent": "ua/1"}, "ip": "203.0.113.4"})
    assert d["respond"]["status"] == 404
    assert len(events) == 1
    assert sorted(events[0].keys()) == sorted(EVENT_KEYS + ["decoyKind"])
    assert events[0]["decoyKind"] == "route"
    assert events[0]["type"] == "decoy_hit"
    assert events[0]["action"] == "blocked"
    assert events[0]["ref"] == "d1"
    assert events[0]["ruleId"] is None
    assert events[0]["path"] == "/admin-old"


def test_a_throwing_on_event_never_breaks_the_request_and_reaches_on_error():
    errs = []

    def boom(_ev):
        raise RuntimeError("sync boom")

    g = create_guard(mode="block", now=lambda: 6000, on_error=errs.append, on_event=boom, hints=False)
    d = g.decide({"method": "GET", "url": "/.env", "headers": {"user-agent": "ua/1"}, "ip": "203.0.113.6"})
    assert d["respond"]["status"] == 403
    assert len(errs) == 1
    assert "sync boom" in str(errs[0])


def test_create_guard_refuses_a_non_callable_on_event():
    with pytest.raises(ValueError, match="on_event must be callable"):
        create_guard(on_event=42)


def test_on_event_unset_the_event_is_never_built_on_the_match_path():
    n = [0]

    def clock():
        n[0] += 1
        return 1000

    g = create_guard(mode="block", rate_limit=False, hints=False, now=clock)
    d = g.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.8"})
    assert d["respond"]["status"] == 403
    assert n[0] == 0, "no on_event: the event timestamp's clock is never reached, so no event is built"


def test_an_on_event_returning_a_coroutine_is_refused_and_closed(capsys):
    errs = []

    async def nope(_ev):
        return None

    g = create_guard(now=lambda: 1, on_error=errs.append, on_event=nope)
    guard_mod._reset_hint_for_tests()
    g.decide({"method": "GET", "url": "/.env", "headers": {}, "ip": "203.0.113.9", "hints": False})
    assert any("coroutine" in str(e) for e in errs)
    # no "coroutine was never awaited" RuntimeWarning leaks to stderr (the coroutine was closed)
    assert "never awaited" not in capsys.readouterr().err


def test_response_tripwire_events_match_node_golden_byte_for_byte():
    # severity + description + every formatter for response_tripwire events (observed / blocked / not_scannable and the
    # JS Worker's scan_timeout reason), generated from feeds.js itself (python/tests/fixtures/tripwire_feed_golden.json)
    rows = json.load(open(os.path.join(os.path.dirname(FIX), "tripwire_feed_golden.json"), encoding="utf-8"))
    assert len(rows) >= 9
    for i, r in enumerate(rows):
        ev = r["ev"]
        assert feed_severity(ev) == r["severity"], i
        assert describe_feed_event(ev) == r["message"], i
        assert json.dumps(to_ocsf(ev)) == json.dumps(r["ocsf"]), i
        assert json.dumps(to_ecs(ev)) == json.dumps(r["ecs"]), i
        assert json.dumps(to_siem_event(ev)) == json.dumps(r["siem"]), i


def test_response_events_match_node_golden_byte_for_byte():
    # AUTO-SEC-W13M 11: the guard's "response" events (an action it took) in every formatter: High, an alert (OCSF
    # is_alert, ECS kind alert / type denied), the action named, expiry and keyed hash where the format has room
    rows = json.load(open(os.path.join(os.path.dirname(FIX), "response_feed_golden.json"), encoding="utf-8"))
    assert len(rows) >= 8
    for i, r in enumerate(rows):
        ev = r["ev"]
        assert feed_severity(ev) == r["severity"] == "high", i
        assert describe_feed_event(ev) == r["message"], i
        assert json.dumps(to_ocsf(ev)) == json.dumps(r["ocsf"]), i
        assert json.dumps(to_ecs(ev)) == json.dumps(r["ecs"]), i
        assert json.dumps(to_siem_event(ev)) == json.dumps(r["siem"]), i
        assert r["ocsf"]["is_alert"] is True and r["ecs"]["event"]["kind"] == "alert" and r["ecs"]["event"]["type"] != ["allowed"]
