"""W13U-x6: TripBuffer releases (the `send` an engine TripBuffer plugs into), as console/console.js makeTripRelease.

POST <console>/api/defend/trip-release with the org id (lower case) in x-xtarwall-defend-org, equal to body.orgId, the
signature over the exact body bytes and the body {v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action,
sourceKeySha256, source:{ip, asn, country}}, rows} and nothing else. A 429 is retried up to 3 times after its
retryAfterSeconds; a 401 means the trip key was rotated (re-pull it). Returns {"releaseId"} only when the console
recorded it; raises on every other outcome, so the buffer keeps its rows."""
import json
import re

DEFEND_ORG_HEADER = "x-xtarwall-defend-org"
#: below the console's release body cap (3.8 MB answers 413)
MAX_BYTES = 3700000
RETRIES = 3
_ACTIONS = frozenset(["defend.incident_opened", "decoy.tripped"])
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_MAX_SAFE = 2 ** 53 - 1


def _whole(v):
    return isinstance(v, int) and not isinstance(v, bool) and -_MAX_SAFE <= v <= _MAX_SAFE


def body(r, org):
    """the release body from an allow-list (anything else in the release is dropped); ValueError on a bad shape."""
    def bad(w):
        raise ValueError("console reporter: trip release refused before sending: " + w)
    if not isinstance(r, dict):
        bad("the release must be an object")
    if not isinstance(r.get("orgId"), str) or r["orgId"].lower() != org:
        bad("orgId is not this reporter's organization")
    if not isinstance(r.get("bufferId"), str) or not _UUID.match(r["bufferId"]):
        bad("bufferId must be a lower-case uuid")
    t = r.get("trip")
    if not isinstance(t, dict):
        bad("trip must be an object")
    if not _whole(t.get("seq")) or t["seq"] < 1:
        bad("trip.seq must be a whole number of at least 1")
    if not isinstance(t.get("action"), str) or t["action"] not in _ACTIONS:
        bad("trip.action must be defend.incident_opened or decoy.tripped")
    if not isinstance(t.get("sourceKeySha256"), str) or not _HEX64.match(t["sourceKeySha256"]):
        bad("trip.sourceKeySha256 must be 64 hex characters")
    s = t.get("source")
    if not isinstance(s, dict) or not isinstance(s.get("ip"), str) or not s["ip"]:
        bad("trip.source.ip must be an address")
    asn, country = s.get("asn"), s.get("country")
    if not (asn is None or _whole(asn)):
        bad("trip.source.asn must be a whole number or null")
    if not (country is None or isinstance(country, str)):
        bad("trip.source.country must be a string or null")
    if not isinstance(r.get("rows"), list):
        bad("rows must be an array")
    return {"v": 1, "orgId": org, "kind": "trip_release", "bufferId": r["bufferId"],
            "trip": {"seq": t["seq"], "action": t["action"], "sourceKeySha256": t["sourceKeySha256"],
                     "source": {"ip": s["ip"], "asn": asn, "country": country}}, "rows": r["rows"]}


def retry_after(headers, raw):
    """seconds to wait after a 429: the answer's retryAfterSeconds, else Retry-After, else 1 (1 to 60)."""
    s = None
    try:
        if raw and len(raw) <= 64000:
            v = json.loads(raw.decode("utf-8")).get("retryAfterSeconds")
            s = float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None
    except Exception:
        s = None
    if s is None:
        try:
            s = float((headers or {}).get("retry-after"))
        except (TypeError, ValueError):
            s = None
    if s is None or s != s or s in (float("inf"), float("-inf")):
        s = 1.0
    return max(1.0, min(s, 60.0))
