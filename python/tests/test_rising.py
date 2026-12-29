"""W13U-x5: the guard applies the `rising` field of a VERIFIED console pull answer, replaying the shared vectors
conformance/rising-cases.json through the real console plug-in (signature checked first) against a fake console."""
import json
import os

from xdefend import create_guard
from xdefend.guard import RISING_ID_RE, RISING_MAX, RISING_TAGS_MAX, parse_rising

from conftest import REPO
from test_console import ORG, FakeConsole, reporter, sign  # noqa: F401  (the same fake console and signing)

V = json.load(open(os.path.join(REPO, "conformance", "rising-cases.json")))


def guard_with(answer, **kw):
    fake = FakeConsole(answer=answer)
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), hints=False, rate_limit=False, **kw)
    g.pull()
    g.drain()
    return g, fake


def events(fake):
    return sorted((c[1]["ruleId"], c[1]["action"]) for c in fake.calls if c[0].endswith("/event"))


def req(r):
    return {"method": r["method"], "url": r["url"], "headers": {"user-agent": V["defaults"]["userAgent"]}, "ip": V["defaults"]["ip"]}


def test_limits_match():
    assert V["limits"]["maxTagsPerRequest"] == RISING_TAGS_MAX
    assert V["limits"]["maxRules"] == RISING_MAX and V["limits"]["idPattern"] == RISING_ID_RE.pattern


def test_parse_vectors():
    for c in V["parse"]:
        got = [{"id": r["id"], "match": list(r["match"]), "action": r["action"]} for r in parse_rising(c["input"])]
        assert got == c["expect"], c["name"]


def test_decide_vectors():
    for c in V["decide"]:
        o = c.get("options", {})
        kw = {}
        if o.get("mode"):
            kw["mode"] = o["mode"]
        if o.get("allowBlock") is False:
            kw["allow_block"] = False
        ans = {"orgId": ORG, "rising": c["rising"]}
        if "disable" in c:
            ans["disable"] = c["disable"]
        g, fake = guard_with(ans, **kw)
        d = g.decide(req(c["request"]))
        g.drain()
        e = c["expect"]
        assert (d["respond"]["status"] if d["respond"] else 200) == e["status"], c["name"]
        assert d["rule"] == e["rule"], c["name"]
        want = [] if e["rule"] is None else sorted([(e["rule"], e["action"])] + [(t, e["action"]) for t in e["tags"]])
        assert events(fake) == want, c["name"]


def test_pull_without_rising_clears_and_event_answers_keep():
    g, fake = guard_with({"orgId": ORG, "rising": [{"id": "g2.v1.a", "match": ["sqli.tautology"], "action": "block"}]})
    assert g.rising() == [{"id": "g2.v1.a", "match": ["sqli.tautology"], "action": "block"}]
    g.decide(req({"method": "GET", "url": V["decide"][0]["request"]["url"]}))
    g.drain()  # the event answers (the same rising-less body) never clear the list
    assert len(g.rising()) == 1
    fake.answer = {"orgId": ORG, "mode": "observe"}
    import time
    time.sleep(1.05)  # a later signed second (older answers are dropped)
    g.pull()
    g.drain()
    assert g.rising() == [], "a verified pull answer without `rising` = no rules"


def test_forged_answer_never_applies():
    def tamper(h, out):
        return {k: sign(out, key=b"x" * 32) for k in h}, out
    fake = FakeConsole(answer={"orgId": ORG, "rising": [{"id": "g2.v1.a", "match": ["sqli.tautology"], "action": "block"}]}, tamper=tamper)
    g = create_guard(reporter=reporter(fake, pull_seconds=3600), hints=False, rate_limit=False)
    g.pull()
    g.drain()
    assert g.rising() == []


def test_hostile_value_never_keeps_old_list_or_stops_mode():
    errs = []
    g = create_guard(hints=False, rate_limit=False, on_error=errs.append)
    g._apply_console({"rising": [{"id": "g2.v1.a", "match": ["sqli.tautology"], "action": "block"}]})

    class Boom(dict):
        def get(self, *a):
            raise RuntimeError("boom")
    g._apply_console({"mode": "block", "rising": [Boom()]})
    assert g.mode() == "block" and g.rising() == [] and len(errs) == 1
