"""XDefend feeds: PURE formatters, ported from feeds.js, that map one minimal guard event (the dict the guard hands
your on_event callback) into the shapes a SIEM / SOAR / identity provider reads -- OCSF, ECS (Elastic Common Schema)
and a flat Sentinel-style row. No dependencies, NO network code, no I/O: these functions only shape a dict. Shipping
the result anywhere is your app's own job, done with your app's own network client, OUTSIDE the guard (so the package
stays "no dependencies, no network code"). The output keys and envelope are IDENTICAL to feeds.js (proven byte-for-byte
against the node reference in tests/fixtures/feeds_golden.json), so XDefend's JS and Python live events speak one schema.

The event every formatter takes (exactly the PII-light fields the guard hands on_event, never a body, never a query):
    {"type": "rule_match" | "decoy_hit" | "slam_blocked" | "identity_denied" | "response_tripwire",
     "action": "observed" | "blocked" | "not_scannable",   # not_scannable: ONLY a response_tripwire whose outgoing
                                                           #   body could not be scanned; delivered unscanned
     "ruleId": str | None, "ref": str | None,   # ref: the decoy / slam id, or a response_tripwire's marker count
     # "reason": ONLY on a not_scannable response_tripwire: "encoding" | "charset" | "partial" (as guard.js), or the
     #   Python-only "file" | "async" | "unscanned"; "scan_timeout" with "bytesScanned", "limit", "timeoutMs" is ONLY a
     #   JS Worker tripwire scan that hit its time bound (the Python guard never emits it; the formatters still read it)
     "method": str, "path": str,                 # path has no query string
     "ip": str | None, "asn": int | None, "country": str | None, "userAgent": str | None,
     "timestamp": int}                            # ms since the epoch, from the guard's own clock

The opts are keyword arguments (Python's form of feeds.js's opts object): ``product`` (a dict overriding any of name /
vendor / url / version), ``product_version`` (feeds.js productVersion) and ``repo_id`` (feeds.js repoId).
"""

import math
import re
import time

# the product every formatter stamps on its output; override any field through the product= / product_version= args.
_PRODUCT = {"name": "XDefend", "vendor": "Xtarwall", "url": "https://github.com/xtarwall/xdefend"}

_OCSF_SEV_ID = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_OCSF_SEV_NAME = {"info": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"}
# XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
_SENTINEL_SEV = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}


def _finite(x):
    """JavaScript Number.isFinite(x): a real int/float (never a bool), finite; everything else (None, str) is False."""
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _js_num_or_0(x):
    """`${Number(x) || 0}` in feeds.js: the number as JS prints it, 0 for NaN / 0 / None / anything not numeric."""
    if isinstance(x, bool):
        v = float(x)
    elif isinstance(x, (int, float)):
        v = float(x)
    elif isinstance(x, str):
        t = x.strip()
        try:
            v = float(t) if t else 0.0
        except ValueError:
            try:
                v = float(int(t, 0)) if t[:2].lower() in ("0x", "0o", "0b") else 0.0
            except ValueError:
                v = 0.0
    else:
        v = 0.0
    if v != v or v == 0:
        return "0"
    if math.isinf(v):
        return "Infinity" if v > 0 else "-Infinity"
    if v.is_integer() and abs(v) < 1e21:
        return str(int(v))
    return repr(v)


def _ms(ev):
    """feeds.js ms(ev): the event timestamp when finite, else the current time in ms (an integer, like Date.now()).
    An integer-valued float is normalised to int so the output is identical to JS, which cannot tell 2000.0 from 2000."""
    t = ev.get("timestamp") if isinstance(ev, dict) else None
    if not _finite(t):
        return int(time.time() * 1000)
    if isinstance(t, float) and t.is_integer():
        return int(t)
    return t


def _iso(ms):
    """new Date(ms).toISOString(): a UTC ISO-8601 string with milliseconds and a Z. int() truncates toward zero (JS
    TimeClip); divmod gives a 0..999 ms remainder even for a negative time."""
    secs, rem = divmod(int(ms), 1000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(secs)) + ".%03dZ" % rem


def _product(product, product_version):
    """feeds.js product(opts): the default product, with any field overridden by the product dict; version is
    product_version first (?? p.version). name / vendor / url use ?? (only None falls back to the default)."""
    p = product or {}
    name = p.get("name")
    vendor = p.get("vendor")
    url = p.get("url")
    return {
        "name": name if name is not None else _PRODUCT["name"],
        "vendor": vendor if vendor is not None else _PRODUCT["vendor"],
        "url": url if url is not None else _PRODUCT["url"],
        "version": product_version if product_version is not None else p.get("version"),
    }


_RESPONSE_TEXT = {"session_kill": "ended the session", "key_rotate": "rotated the exposed key",
                  "component_isolate": "isolated the component", "identity_quarantine": "quarantined the identity"}
_NOT_ACTION = re.compile(r"[^A-Za-z0-9_.:\-]")
_KEYED_HASH = re.compile(r"[0-9a-f]{64}")


def _response_action(ev):
    a = ev.get("action")
    return (_NOT_ACTION.sub("", a)[:64] if isinstance(a, str) else "") or "?"


def _response_expires(ev):
    """a time in years 1970-9999 (0 .. 253402300799999 ms, the plain ISO form every port writes the same), else None."""
    x = ev.get("expires")
    if not _finite(x) or x < 0 or x > 253402300799999:
        return None
    return int(x) if isinstance(x, float) and x.is_integer() else x


def _response_identity(ev):
    i = ev.get("identity")
    if not isinstance(i, dict) or not isinstance(i.get("hash"), str) or _KEYED_HASH.fullmatch(i["hash"]) is None:
        return None
    out = {}
    if isinstance(i.get("kind"), str):
        out["kind"] = i["kind"]
    out["hash"] = i["hash"]
    if isinstance(i.get("hash_key_id"), str):
        out["hash_key_id"] = i["hash_key_id"]
    return out


def _is_alert(ev):
    return ev.get("action") == "blocked" or ev.get("type") == "response"


def feed_severity(ev):
    """severity level for an event: a response (an action the guard took) and a decoy touch or a proved-path slam are
    highest, then a block, then an observe. Never above low for an un-acted (observe) rule match."""
    if ev.get("type") == "response":
        return "high"
    if ev.get("type") in ("decoy_hit", "slam_blocked"):
        return "high"
    if ev.get("type") == "response_tripwire" and ev.get("reason") == "scan_timeout":
        return "low" if ev.get("action") == "blocked" else "info"
    if ev.get("type") == "response_tripwire":
        return "info" if ev.get("action") == "not_scannable" else "high" if ev.get("action") == "blocked" else "medium"
    if ev.get("action") == "blocked":
        return "medium"
    return "low"


def describe_feed_event(ev):
    """a short, body-free sentence describing the event (the OCSF/ECS message and the Sentinel row's Message)."""
    where = "%s %s" % (ev.get("method") or "?", ev.get("path") or "/")
    t = ev.get("type")
    if t == "response":
        act, x = _response_action(ev), _response_expires(ev)
        text = ": " + _RESPONSE_TEXT[act] if act in _RESPONSE_TEXT else ""
        until = " until " + _iso(x) if x is not None else ""
        return "Took response action %s%s%s (%s)." % (act, text, until, where)
    if t == "decoy_hit":
        ref = ev.get("ref")
        return "Blocked a request that touched decoy %s (%s)." % ("?" if ref is None else ref, where)
    if t == "slam_blocked":
        rule = " (rule %s)" % ev.get("ruleId") if ev.get("ruleId") else ""
        return "Blocked a request to a path Xtarwall proved for your organisation%s (%s)." % (rule, where)
    if t == "response_tripwire":
        blocked = ev.get("action") == "blocked"
        if ev.get("reason") == "scan_timeout":
            return "%s an outgoing response whose tripwire scan timed out%s: only the first %s of %s bytes were checked, the rest was not scanned (%s)." % (
                "Refused" if blocked else "Delivered", " (onTimeout: closed)" if blocked else "",
                _js_num_or_0(ev.get("bytesScanned")), _js_num_or_0(ev.get("limit")), where)
        if ev.get("action") == "not_scannable":
            if ev.get("reason") == "charset":
                return "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (%s)." % where
            if ev.get("reason") == "partial":
                return "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (%s)." % where
            if ev.get("reason") == "offload":
                return "Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (%s)." % where
            if ev.get("reason") == "upgrade":
                return "Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (%s)." % where
            if ev.get("reason") == "encoding":
                return "Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (%s)." % where
            if ev.get("reason") == "unscanned":
                return "Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (%s)." % where
            if ev.get("reason") == "async":
                return "Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (%s)." % where
            if ev.get("reason") == "file":
                return "Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (%s)." % where
            if ev.get("reason") == "stream":
                return "Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (%s)." % where
            if ev.get("reason") == "buffer":
                return "Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (%s)." % where
            return "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (%s)." % where
        ref = ev.get("ref")
        return "%s %s planted marker(s) (%s)." % ("Refused an outgoing response carrying" if blocked else "Recorded an outgoing response carrying",
                                                 "?" if ref is None else ref, where)
    verb = "Blocked a request matching" if ev.get("action") == "blocked" else "Recorded a match for"
    rid = ev.get("ruleId")
    return "%s rule %s (%s, %s mode)." % (verb, "?" if rid is None else rid, where, "block" if ev.get("action") == "blocked" else "observe")


def _event_uid(ev):
    """a stable id for one event (OCSF finding_info.uid). No crypto (the package forbids it): the kind, the
    rule/decoy/slam reference, the source and the time tell two events apart and de-duplicate a re-sent one."""
    ref = ev.get("ruleId")
    if ref is None:
        ref = ev.get("ref")
    if ref is None:
        ref = "-"
    ip = ev.get("ip")
    ip = "-" if ip is None else ip
    return "%s:%s:%s:%s" % (ev.get("type"), ref, ip, _ms(ev))


def to_ocsf(ev, product=None, product_version=None, repo_id=None):
    """OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0, matched to
    the envelope @xtarwall/xwatch writes. The request's source and path ride as a standard OCSF Evidence Artifact: `url`
    is always present so the evidence satisfies the Evidence Artifact anyOf even for an ip-less event (http_request
    alone is a valid property but NOT an anyOf branch; url and src_endpoint are, which keeps ip-less OCSF schema-valid
    for a strict SIEM). This was a fixed JS bug; the fix is matched here."""
    sev = feed_severity(ev)
    pr = _product(product, product_version)
    t = _ms(ev)
    is_alert = _is_alert(ev)
    uid = _event_uid(ev)
    msg = describe_feed_event(ev)
    rule_id, ref = ev.get("ruleId"), ev.get("ref")
    ip, asn, country = ev.get("ip"), ev.get("asn"), ev.get("country")

    prod = {"name": pr["name"], "vendor_name": pr["vendor"], "url_string": pr["url"]}
    if pr["version"]:
        prod["version"] = pr["version"]

    analytic_ref = rule_id if rule_id is not None else (ref if ref is not None else ev.get("type"))
    analytic_uid_ref = rule_id if rule_id is not None else (ref if ref is not None else "-")
    types = [x for x in (ev.get("type"), rule_id) if x]

    evidence = {"url": {"path": ev.get("path")}}
    if ip or _finite(asn) or country:
        src = {}
        if ip:
            src["ip"] = ip
        if _finite(asn):
            src["autonomous_system"] = {"number": asn}
        if country:
            src["location"] = {"country": country}
        evidence["src_endpoint"] = src
    http_request = {"http_method": ev.get("method"), "url": {"path": ev.get("path")}}
    if ev.get("userAgent"):
        http_request["user_agent"] = ev.get("userAgent")
    evidence["http_request"] = http_request

    res_name = ev.get("path") or "app"
    unmapped = {"type": ev.get("type"), "action": ev.get("action")}
    if ref:
        unmapped["ref"] = ref
    if repo_id:
        unmapped["repo"] = repo_id
    if ev.get("type") == "response":
        if _response_expires(ev) is not None:
            unmapped["expires"] = _response_expires(ev)
        if _response_identity(ev) is not None:
            unmapped["identity"] = _response_identity(ev)

    return {
        "activity_id": 1,
        "activity_name": "Create",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "type_uid": 200401,
        "type_name": "Detection Finding: Create",
        "time": t,
        "severity_id": _OCSF_SEV_ID[sev],
        "severity": _OCSF_SEV_NAME[sev],
        "status_id": 1,
        "status": "New",
        "is_alert": is_alert,
        "message": msg,
        "metadata": {
            "version": "1.10.0",
            "product": prod,
            "uid": uid,
            "labels": [ev.get("type"), ev.get("action")],
        },
        "finding_info": {
            "uid": uid,
            "title": msg,
            "desc": msg,
            "types": types,
            "analytic": {"name": analytic_ref, "type_id": 1, "type": "Rule", "uid": "%s/%s" % (ev.get("type"), analytic_uid_ref)},
        },
        "evidences": [evidence],
        "resources": [{"name": res_name, "uid": "%s:%s" % (repo_id if repo_id is not None else pr["name"], res_name), "type": "application"}],
        "unmapped": unmapped,
    }


def to_ecs(ev, product=None, product_version=None, repo_id=None):
    """Elastic Common Schema (ECS) document: an observer=waf alert/event with source, http, url and user_agent fields
    any Elastic / OpenSearch SIEM reads. A block is event.kind "alert", outcome "success", type "denied"; an observe is
    event.kind "event", outcome "unknown", type "allowed"."""
    sev = feed_severity(ev)
    pr = _product(product, product_version)
    is_alert = _is_alert(ev)
    rule_id, ref = ev.get("ruleId"), ev.get("ref")
    ip, asn, country = ev.get("ip"), ev.get("asn"), ev.get("country")

    out = {
        "@timestamp": _iso(_ms(ev)),
        "message": describe_feed_event(ev),
        "event": {
            "kind": "alert" if is_alert else "event",
            "category": ["intrusion_detection"],
            "type": ["denied" if is_alert else "allowed"],
            "action": ev.get("type"),
            "outcome": "success" if is_alert else "unknown",
            "provider": "xdefend",
            "module": "xdefend",
            "dataset": "xdefend.guard",
            "severity": _OCSF_SEV_ID[sev],
        },
    }
    if rule_id or ref:
        rule = {}
        if rule_id:
            rule["id"] = rule_id
            rule["name"] = rule_id
        if ref:
            rule["uuid"] = ref
        rule["ruleset"] = "xdefend"
        out["rule"] = rule
    source = {}
    if ip:
        source["ip"] = ip
    if _finite(asn):
        source["as"] = {"number": asn}
    if country:
        source["geo"] = {"country_iso_code": country}
    out["source"] = source
    out["http"] = {"request": {"method": ev.get("method")}}
    out["url"] = {"path": ev.get("path")}
    if ev.get("userAgent"):
        out["user_agent"] = {"original": ev.get("userAgent")}
    observer = {"vendor": pr["vendor"], "product": pr["name"], "type": "waf"}
    if pr["version"]:
        observer["version"] = pr["version"]
    out["observer"] = observer
    out["tags"] = [ev.get("type"), ev.get("action")]
    if ev.get("type") == "response":  # its expiry and the keyed identity hash, in XDefend's own ECS field set
        r = {"action": _response_action(ev)}
        if _response_expires(ev) is not None:
            r["expires"] = _iso(_response_expires(ev))
        if _response_identity(ev) is not None:
            r["identity"] = _response_identity(ev)
        out["xdefend"] = {"response": r}
    return out


# The columns a Sentinel-style flat row carries, reusing @xtarwall/xwatch's column names where they overlap. Stable
# order; add, never rename.
SIEM_COLUMNS = ("TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref",
                "Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message")


def to_siem_event(ev, product=None, product_version=None, repo_id=None):
    """A flat, generic SIEM / webhook row (one dict), good for Microsoft Sentinel's Logs Ingestion API, Splunk HEC's
    `event` field, a SOAR webhook or any log pipeline. Reuses XWatch's Sentinel column names."""
    pr = _product(product, product_version)
    rule_id, ref, asn = ev.get("ruleId"), ev.get("ref"), ev.get("asn")
    return {
        "TimeGenerated": _iso(_ms(ev)),
        "Tool": pr["name"],
        "ToolVersion": pr["version"] if pr["version"] is not None else "",
        "Type": ev.get("type"),
        "Action": ev.get("action"),
        "RuleId": rule_id if rule_id is not None else "",
        "Ref": ref if ref is not None else "",
        "Severity": _SENTINEL_SEV[feed_severity(ev)],
        "Method": ev.get("method") if ev.get("method") is not None else "",
        "Path": ev.get("path") if ev.get("path") is not None else "",
        "SourceIp": ev.get("ip") if ev.get("ip") is not None else "",
        "Asn": asn if _finite(asn) else "",
        "Country": ev.get("country") if ev.get("country") is not None else "",
        "UserAgent": ev.get("userAgent") if ev.get("userAgent") is not None else "",
        "Message": describe_feed_event(ev),
    }
