"""XDefend avad: a PURE mapper, ported from avad.js, from one guard event (the dict the guard hands your on_event
callback) to an AVAD event, the open agent-defence spec's wire format (github.com/xtarwall/agent-defence-spec, DRAFT
0.2, wire identifier "avad/0.2", section 4.1). Stdlib only, no network code, no I/O, not imported by guard.py.

Every port gives the answers in conformance/avad-cases.json (generated from avad.js): the required fields (spec, id,
time as YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind +
identity.hash + identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind and
a key id, else dropped), no query string, every copied string made inert (controls, line/paragraph separators and
text-direction characters removed, then capped by code points), and signals outside the closed list prefixed
"x-xtarwall." (class "context"; x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is near-certain).
"""

import math
import os
import re
import time

AVAD_SPEC = "avad/0.2"
AVAD_CAPS = {"path": 512, "user_agent": 256, "method": 16, "ip": 64, "country": 8, "label": 128}

_NOT_INERT = re.compile("[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_HASH_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_UUID_RE = re.compile(r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
# the closed canary location list (decoys.py CANARY_LOCATIONS), exported as the spec's optional decoy.placement (s4.1)
AVAD_PLACEMENTS = ("env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret")
# the closed section 6 response list (AVAD 0.2): an action outside it goes out as x-xtarwall.response_<name> (context)
AVAD_RESPONSES = ("session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse")
_DECOY_SIGNAL = {"route": "decoy.route_touched", "canary": "decoy.canary_used", "honey": "decoy.honey_read"}


def avad_inert(s, cap):
    """make one copied string inert (section 4.1): drop control, line-break and text-direction characters, cap by code
    points. A non-string becomes ""."""
    if not isinstance(s, str):
        return ""
    return _NOT_INERT.sub("", s)[:max(cap, 0)]


def avad_identity_block(ident):
    """the identity block, or None: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept."""
    if not isinstance(ident, dict):
        return None
    h = ident.get("hash")
    if not isinstance(h, str) or not _HASH_RE.match(h):
        return None
    kind = avad_inert(ident.get("kind"), AVAD_CAPS["label"])
    key_id = avad_inert(ident.get("hash_key_id"), AVAD_CAPS["label"])
    if not kind or not key_id:
        return None
    return {"kind": kind, "hash": h, "hash_key_id": key_id}


def avad_signal(ev):
    """(signal, class, decoy block or None) for one guard event."""
    t = ev.get("type") if isinstance(ev.get("type"), str) else ""
    if t == "decoy_hit":
        ref = ev.get("ref")
        did = avad_inert("" if ref is None else str(ref), AVAD_CAPS["label"]) or "unknown"
        kind = ev.get("decoyKind")
        if isinstance(kind, str) and kind in _DECOY_SIGNAL:
            decoy = {"kind": kind, "id": did}
            loc = ev.get("decoyLocation")
            # decoy.placement only for a canary whose location is on the closed list; absent otherwise (never None)
            if kind == "canary" and isinstance(loc, str) and loc in AVAD_PLACEMENTS:
                decoy["placement"] = loc
            return _DECOY_SIGNAL[kind], "near_certain", decoy
        return "x-xtarwall.decoy_touched", "near_certain", {"kind": "unknown", "id": did}
    if t == "rule_match":
        return "rule.signature_match", "context", None
    if t == "response_tripwire":
        if ev.get("action") in ("observed", "blocked") and ev.get("reason") is None:
            return "decoy.marker_in_response", "near_certain", {"kind": "marker", "id": "response-tripwire"}
        return "x-xtarwall.response_unscanned", "context", None
    if t == "slam_blocked":
        return "x-xtarwall.slam_blocked", "context", None
    if t == "identity_denied":
        return "x-xtarwall.identity_denied", "context", None
    if t == "response":
        a = ev.get("action")
        if isinstance(a, str) and a in AVAD_RESPONSES:
            return "response." + a, "response", None
        clean = re.sub(r"[^a-z0-9_]", "", avad_inert("" if a is None else _js_str(a), AVAD_CAPS["label"])) or "unknown"
        return "x-xtarwall.response_" + clean, "context", None
    clean = re.sub(r"[^a-z0-9_]", "", avad_inert(t, AVAD_CAPS["label"])) or "unknown"
    return "x-xtarwall." + clean, "context", None


def _js_str(v):
    """String(v) for the values a guard event can carry (True -> "true", None handled by the caller)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    return v if isinstance(v, str) else str(v)


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def avad_time(ms):
    """RFC 3339 UTC with milliseconds (the one shape every port writes)."""
    t = int(ms) if _is_num(ms) else int(time.time() * 1000)
    secs, milli = divmod(t, 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(secs)) + ".%03dZ" % milli


def _uuid4():
    """a random RFC 4122 version-4 UUID from os.urandom (the package keeps to its small stdlib import list)."""
    b = bytearray(os.urandom(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def avad_path(p):
    """the path with no query string, fragment or path parameter (each segment cut at its first ";" or "%3B", any
    case), inert and capped; "/" when nothing is left (avad.js avadPath)."""
    s = re.split(r"[?#]", p, maxsplit=1)[0] if isinstance(p, str) else ""
    s = "/".join(re.split(r";|%3[bB]", seg, maxsplit=1)[0] for seg in s.split("/"))
    return avad_inert(s, AVAD_CAPS["path"]) or "/"


def to_avad(ev, opts=None):
    """One guard event -> one AVAD 0.2 event (a JSON-ready dict). opts: {"id": a UUID to use (else a random one),
    "identity": {kind, hash, hash_key_id} (wins over ev["identity"])}."""
    e = ev if isinstance(ev, dict) else {}
    o = opts if isinstance(opts, dict) else {}
    signal, cls, decoy = avad_signal(e)
    oid = o.get("id")
    eid = oid.lower() if isinstance(oid, str) and _UUID_RE.match(oid) else _uuid4()
    out = {"spec": AVAD_SPEC, "id": eid, "time": avad_time(e.get("timestamp")), "signal": signal, "class": cls}
    ident = avad_identity_block(o["identity"] if "identity" in o else e.get("identity"))
    if ident:
        out["identity"] = ident
    if decoy:
        out["decoy"] = decoy
    if cls == "response":
        # action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
        # action.expires (optional) when the action has a time limit
        out["action"] = {"taken": e.get("action"), "mode": "auto"}
        if _is_num(e.get("expires")):
            out["action"]["expires"] = avad_time(e["expires"])
    method = re.sub(r"[a-z]", lambda m: m.group(0).upper(), avad_inert(e.get("method"), AVAD_CAPS["method"]))
    http = {"method": method} if method else {}
    rp = e.get("reportPath")
    http["path"] = avad_path(rp if isinstance(rp, str) else e.get("path"))  # the raw-cut path wins (no path parameter)
    out["http"] = http
    source = {}
    ip = avad_inert(e.get("ip"), AVAD_CAPS["ip"])
    if ip:
        source["ip"] = ip
    asn = e.get("asn")
    if _is_num(asn) and float(asn).is_integer() and asn >= 0:
        source["asn"] = int(asn)
    country = avad_inert(e.get("country"), AVAD_CAPS["country"])
    if country:
        source["country"] = country
    ua = avad_inert(e.get("userAgent"), AVAD_CAPS["user_agent"])
    if ua:
        source["user_agent"] = ua
    if source:
        out["source"] = source
    return out
