"""Canary locations (docs/CANARY-LOCATIONS.md) in the Python port: config-time validation, the hit / event / AVAD field,
the mint helper, and the replay of ../conformance/canary-location-cases.json (one shared file, no per-port copy), gated
on the capability "canaryLocation" this port advertises."""

import json
import os
import re

import pytest

from xdefend import CANARY_LOCATIONS, canary_sha256, create_decoy_guard, create_guard, mint_canaries, to_avad
from xdefend.avad import AVAD_PLACEMENTS
from xdefend.decoys import VENDOR_KEY_PREFIXES
from xdefend.guard import CANARY_LOCATIONS_GUARD

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CASES = json.load(open(os.path.join(REPO, "conformance", "canary-location-cases.json"), encoding="utf-8"))
CAPS = {"canaryLocation"}
NOW = 1766800000000


def _gate():
    missing = [r for r in CASES.get("requires", []) if r not in CAPS]
    if missing:
        pytest.skip("requires capability not advertised: " + ", ".join(missing))


def cfg(lst):
    return [{k: v for k, v in c.items() if k != "value"} for c in lst]


def as_json(ev):
    # JS JSON drops undefined fields (asn, country unset); a None decoyLocation would be a bug, checked separately
    return {k: v for k, v in ev.items() if v is not None or k in ("ruleId", "ref")}


def test_one_list_everywhere():
    _gate()
    assert list(CANARY_LOCATIONS) == list(CANARY_LOCATIONS_GUARD) == list(AVAD_PLACEMENTS) == CASES["locations"]
    js = open(os.path.join(REPO, "client.js"), encoding="utf-8").read()
    vendor = re.search(r"const VENDOR_KEY_PREFIXES = Object\.freeze\(\[([^\]]+)\]\)", js).group(1)
    assert [v.strip().strip('"') for v in vendor.split(",")] == list(VENDOR_KEY_PREFIXES)
    assert re.search(r'const B62 = "([^"]+)"', js).group(1) == "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


@pytest.mark.parametrize("c", CASES["config"], ids=lambda c: c["id"])
def test_config_vector(c):
    _gate()
    if c["refused"]:
        with pytest.raises(ValueError, match="decoy guard: canary"):
            create_decoy_guard(canaries=cfg(c["canaries"]))
    else:
        create_decoy_guard(canaries=cfg(c["canaries"]))


def test_config_error_names_allowed_values_and_refuses_bool():
    with pytest.raises(ValueError, match="env_file, client_bundle"):
        create_decoy_guard(canaries=[{"decoyId": "x", "sha256": "a" * 64, "location": "desktop"}])
    for bad in (True, False, 0, 7, 1.5, ["env_file"], ""):
        with pytest.raises(ValueError, match="is not one of"):
            create_decoy_guard(canaries=[{"decoyId": "x", "sha256": "a" * 64, "location": bad}])
    with pytest.raises(ValueError, match="two different locations"):  # none vs env_file is two locations
        create_decoy_guard(canaries=[{"decoyId": "x", "sha256": "a" * 64}, {"decoyId": "y", "sha256": "A" * 64, "location": "env_file"}])


@pytest.mark.parametrize("h", CASES["hits"], ids=lambda h: h["id"])
def test_hit_vector(h):
    _gate()
    decoys = create_decoy_guard(routes=h.get("routes") or [], canaries=cfg(h["canaries"]))
    got = decoys.inspect(dict(h["request"]))
    if got:  # W12A: header + scheme are pinned by conformance/decoy-presented-cases.json, not by these vectors
        got.pop("header", None)
        got.pop("scheme", None)
    assert got == h["inspect"]
    events = []
    g = create_guard(mode="block", hints=False, decoys=decoys, now=lambda: NOW, on_event=events.append)
    d = g.decide(dict(h["request"]))
    resp = d.get("respond")
    assert ({"status": resp["status"], "text": resp["text"]} if resp else None) == h["respond"]
    ev = next((e for e in events if e["type"] == "decoy_hit"), None)
    assert (as_json(ev) if ev else None) == h["event"]
    if ev is not None:
        if "decoyLocation" not in h["event"]:
            assert "decoyLocation" not in ev
        assert to_avad(ev, {"id": h["avad"]["id"]}) == h["avad"]


@pytest.mark.parametrize("name", sorted(CASES["mapper"]))
def test_mapper_vector(name):
    _gate()
    m = CASES["mapper"][name]
    assert to_avad(m["ev"], m["opts"]) == m["avad"]


def test_no_location_has_no_location_keys():
    v = "acme_NOLOC_1234567890"
    decoys = create_decoy_guard(canaries=[{"decoyId": "d", "sha256": canary_sha256(v)}])
    req = {"method": "GET", "url": "/", "headers": {"authorization": "Bearer " + v}, "ip": "203.0.113.9"}
    assert decoys.inspect(dict(req)) == {"decoyId": "d", "kind": "canary", "header": "authorization", "scheme": "bearer"}
    events = []
    create_guard(mode="block", hints=False, decoys=decoys, now=lambda: NOW, on_event=events.append).decide(dict(req))
    assert "decoyLocation" not in events[0]
    assert "placement" not in to_avad(events[0], {"id": "00000000-0000-4000-8000-000000000001"})["decoy"]


def test_custom_decoys_cannot_inject_a_location():
    class Custom(object):
        def __init__(self, hit):
            self.hit = hit

        def inspect(self, info):
            return dict(self.hit)

        def is_blocked(self, ip):
            return False

    for hit in ({"decoyId": "d", "kind": "canary", "location": "env_file\n<script>"},
                {"decoyId": "d", "kind": "canary", "location": 7},
                {"decoyId": "d", "kind": "route", "location": "env_file"}):
        events = []
        g = create_guard(mode="block", hints=False, decoys=Custom(hit), now=lambda: NOW, on_event=events.append)
        g.decide({"method": "GET", "url": "/", "headers": {}, "ip": "203.0.113.8"})
        ev = next(e for e in events if e["type"] == "decoy_hit")
        assert "decoyLocation" not in ev, hit


def test_mint_canaries_rules():
    out = mint_canaries(["env_file", "client_bundle", "log_line"], prefix="acme_svc_", id_prefix="acme-")
    assert [p["decoyId"] for p in out["plant"]] == ["acme-env_file", "acme-client_bundle", "acme-log_line"]
    for p, c in zip(out["plant"], out["canaries"]):
        assert re.fullmatch(r"acme_svc_[0-9A-Za-z]{32}", p["value"])
        assert c == {"decoyId": p["decoyId"], "sha256": canary_sha256(p["value"]), "location": p["location"]}
    assert len({p["value"] for p in out["plant"]}) == 3
    assert mint_canaries(["db_row"], prefix="intk_")["canaries"][0]["decoyId"] == "canary-db_row"
    assert len(mint_canaries(["db_row"], prefix="intk_", length=16)["plant"][0]["value"]) == 5 + 16
    assert len(mint_canaries(["db_row"], prefix="intk_", length=128)["plant"][0]["value"]) == 5 + 128
    # the minted canaries build a decoy guard that names each location on a hit
    decoys = create_decoy_guard(canaries=out["canaries"])
    hit = decoys.inspect({"url": "/", "headers": {"authorization": "Bearer " + out["plant"][2]["value"]}})
    assert hit == {"decoyId": "acme-log_line", "kind": "canary", "header": "authorization", "scheme": "bearer", "location": "log_line"}
    bad = [
        (([],), {"prefix": "acme_"}, "non-empty"),
        ((["desktop"],), {"prefix": "acme_"}, "not one of"),
        ((["env_file", "env_file"],), {"prefix": "acme_"}, "listed twice"),
        ((["env_file"],), {}, "prefix is required"),
        ((["env_file"],), {"prefix": "a"}, "prefix is required"),
        ((["env_file"],), {"prefix": "abc\nsk_live_"}, "prefix is required"),
        ((["env_file"],), {"prefix": "abc\n"}, "prefix is required"),
        ((["env_file"],), {"prefix": "1abc"}, "prefix is required"),
        ((["env_file"],), {"prefix": "a" * 17}, "prefix is required"),
        ((["env_file"],), {"prefix": "SK_LIVE_x"}, "real vendor key"),
        ((["env_file"],), {"prefix": "AKIAxyz"}, "real vendor key"),
        ((["env_file"],), {"prefix": "ghp_abc"}, "real vendor key"),
        ((["env_file"],), {"prefix": "sk-anything"}, "real vendor key"),
        ((["env_file"],), {"prefix": "acme_", "length": 15}, "length"),
        ((["env_file"],), {"prefix": "acme_", "length": 129}, "length"),
        ((["env_file"],), {"prefix": "acme_", "length": True}, "length"),
        ((["env_file"],), {"prefix": "acme_", "length": 32.5}, "length"),
    ]
    for args, kw, msg in bad:
        with pytest.raises(ValueError, match=msg):
            mint_canaries(*args, **kw)


# conformance/decoy-route-canary-cases.json (W13C row 79, list 58): a route hit's fields are unchanged, canary_of()
# names the canary the same request presents, and a live guard with a console reporter reports both touches, in order
def test_w13c_route_canary_vectors():
    rc = json.load(open(os.path.join(REPO, "conformance", "decoy-route-canary-cases.json"), encoding="utf-8"))
    canaries = [{"decoyId": c["decoyId"], "sha256": c["sha256"]} for c in rc["defaults"]["canaries"]]

    class Console(object):
        def attach(self, sink): pass
        def event(self, *a): pass
        def tick(self): pass
        def pull(self): pass
        def drain(self, *a): return True

    class Trips(object):
        def __init__(self): self.trips = []
        def trip(self, did, req): self.trips.append([did, req.get("presentedHeader"), req.get("presentedScheme")])

    for c in rc["cases"]:
        info = {"method": "GET", "url": c["path"], "headers": c["headers"], "ip": "203.0.113.9"}
        dg = create_decoy_guard(routes=rc["defaults"]["routes"], canaries=canaries)
        got = dg.inspect(dict(info))
        if c["hit"] is None:
            assert got is None, c["id"]
        elif c["hit"]["kind"] == "route":
            assert got == c["hit"], c["id"]
            also = dg.canary_of(dict(info))
            assert (None if also is None else {k: also[k] for k in ("decoyId", "header", "scheme")}) == c["canary"], c["id"]
        else:
            assert {k: got[k] for k in ("decoyId", "kind")} == c["hit"], c["id"]
        rep = Trips()
        g = create_guard(reporter=Console(), hints=False, rate_limit=False, mode="block",
                         decoys=create_decoy_guard(routes=rc["defaults"]["routes"], canaries=canaries, reporter=rep))
        d = g.decide(dict(info))
        assert rep.trips == c["trips"], c["id"]
        if c["hit"] is not None and c["hit"]["kind"] == "route":
            assert d["respond"]["status"] == 404, c["id"]
        rep2 = Trips()
        create_guard(hints=False, rate_limit=False,
                     decoys=create_decoy_guard(routes=rc["defaults"]["routes"], canaries=canaries, reporter=rep2)).decide(dict(info))
        assert rep2.trips == [], c["id"]
