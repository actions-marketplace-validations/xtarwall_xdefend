"""The XDefend in-app guard, ported from guard.js: no network code. Local-only by default; with reporter=
create_console_reporter(...) from the separate xdefend-console distribution (the ONLY code that talks to the network),
matches are reported and the console's VERIFIED answers (mode, toggles, blocks, the optional slam list) are applied.

Every request is checked in your own process against the rules (rules.py). One guard is safe to share between threads
(threaded WSGI servers, Django under ASGI, free-threaded Python): its tables sit behind one lock, held only for the
table work, never while a rule runs. In "observe" mode (the default) a match
lets the request through and records the rule; in "block" mode it is answered 403, a source that keeps matching gets
429 for a while, and a source that touched one of your decoys gets 403 for block_seconds. Any error inside the guard
lets the request through (fail open; on_error is told). Nothing ever leaves the process.
"""

import heapq
import math
import os
import re
import sys
import threading
import time
import weakref

from .rules import header_of, SPEC, RULES, RULE_IDS, CONSOLE_TOGGLES, match_rules, request_context, js_len, js_slice, is_absolute_target, absolute_path_search, whatwg_path_search, lenient_decode
from .adapters import UNINSPECTABLE


def _presented(info, hit):
    """decoys.presented, copied (no import cycle): the report info of a canary hit carries the header + scheme that
    presented it (presentedHeader / presentedScheme); a route hit carries none."""
    if not hit or hit.get("kind") != "canary" or not isinstance(hit.get("header"), str):
        return info
    return {**(info or {}), "presentedHeader": hit["header"], "presentedScheme": hit.get("scheme")}

# the closed canary location list (decoys.py CANARY_LOCATIONS; this file keeps its own copy, so a custom decoys object
# cannot put free text into an event: decoyLocation is copied only when it is on this list)
CANARY_LOCATIONS_GUARD = ("env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret")


def _with_location(ev, hit):
    loc = hit.get("location")
    if hit.get("kind") == "canary" and isinstance(loc, str) and loc in CANARY_LOCATIONS_GUARD:
        ev["decoyLocation"] = loc
    return ev

G = SPEC["guard"]

# every live guard, so a forked child (gunicorn / uwsgi preload) gets a fresh lock: a thread that held one at the fork
# (the console reporter's worker applying a verified answer, or a request thread) does not exist in the child, and the
# lock would otherwise stay held forever there, hanging every block-mode decide()
_LIVE = weakref.WeakSet()


def _after_fork_in_child():  # pragma: no cover - runs in the forked child (tested through os.fork)
    for g in list(_LIVE):
        try:
            g._lock = threading.RLock()
        except Exception:
            pass
        try:  # the parent's identify threads do not exist in the child: their slots are free (REVIEW-XD-PR91, item 15)
            if getattr(g, "_identity_slots", None) is not None:
                g._identity_slots = threading.BoundedSemaphore(IDENTITY_THREAD_SLOTS)
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
R = G["responses"]
HINT = SPEC["hint"]
_IP_RE = re.compile(r"[0-9a-fA-F:.]{2,45}\Z")
_V4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_MAPPED = re.compile(r"::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z")
_TAIL = re.compile(r":([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z")
_HEXG = re.compile(r"[0-9a-f]{1,4}\Z")
_ZEROS = re.compile(r"0+\Z")
_NONPRINT = re.compile(r"[^!-~]")  # anything outside printable ASCII 0x21..0x7E, stripped from an event's path


def _ua_of(headers):
    """the user-agent for an event when request_context could not be built (fallback only); <= 512 chars."""
    ua = None
    try:
        ua = headers.get("user-agent") if hasattr(headers, "get") else None
    except Exception:
        ua = None
    return (str(ua) if ua is not None else "")[:512]


def _v4_keys(s):
    o = s.split(".")
    return [s, "%s.%s.%s.0/24" % (o[0], o[1], o[2]), "%s.%s.0.0/16" % (o[0], o[1])]


def source_keys(ip):
    """the source key and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32 (IPv4-mapped IPv6 as IPv4)."""
    if not isinstance(ip, str) or not _IP_RE.match(ip):
        return None
    s = ip.lower()
    if ":" not in s:
        return _v4_keys(s) if _V4.match(s) else None
    m = _MAPPED.match(s)
    if m:
        return _v4_keys(m.group(1))
    v = s
    t = _TAIL.search(v)
    if t:
        o = [int(x) for x in t.group(1).split(".")]
        v = v[:t.start() + 1] + format((o[0] << 8) | o[1], "x") + ":" + format((o[2] << 8) | o[3], "x")
    halves = v.split("::")
    if len(halves) > 2:
        return None
    head = halves[0].split(":") if halves[0] else []
    rest = (halves[1].split(":") if halves[1] else []) if len(halves) == 2 else []
    groups = head + ["0"] * max(0, 8 - len(head) - len(rest)) + rest if len(halves) == 2 else head
    if len(groups) != 8 or any(not _HEXG.match(g) for g in groups):
        return None
    if all((_ZEROS.match(g) if i < 5 else g == "ffff") for i, g in enumerate(groups[:6])):
        a, b = int(groups[6], 16), int(groups[7], 16)
        return _v4_keys("%d.%d.%d.%d" % (a >> 8, a & 255, b >> 8, b & 255))
    g = [format(int(x, 16), "x") for x in groups]
    return [":".join(g[:4]) + "::/64", ":".join(g[:3]) + "::/48", ":".join(g[:2]) + "::/32"]


def source_key(ip):
    k = source_keys(ip)
    return k[0] if k else None


_JS_WS = "".join(chr(c) for c in (9, 10, 11, 12, 13, 32, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF)) + "".join(chr(c) for c in range(0x2000, 0x200B))
_RADIX = {"0x": 16, "0o": 8, "0b": 2}


def _js_number(v):
    """JavaScript Number(v) for the option values a caller can pass (None = an absent option = NaN, as undefined)."""
    if v is None:
        return float("nan")
    if isinstance(v, str):
        t = v.strip(_JS_WS)
        if t == "":
            return 0.0
        r = _RADIX.get(t[:2].lower())
        if r:
            try:
                return float(int(t[2:], r)) if t[2:] and "_" not in t and t[2:].isascii() else float("nan")
            except ValueError:
                return float("nan")
        if t in ("Infinity", "+Infinity", "-Infinity"):
            return float(t.replace("Infinity", "inf"))
        if not t.isascii() or "_" in t or t.lower().lstrip("+-") in ("inf", "infinity", "nan"):
            return float("nan")
        try:
            return float(t)
        except ValueError:
            return float("nan")
    try:
        return float(v)
    except Exception:
        return float("nan")


def _clamp(v, spec):
    """guard.js clamp(v, default, min, max): Number(v), the default when not finite, else clamped."""
    n = _js_number(v)
    if not math.isfinite(n):
        return spec["default"]
    return max(spec["min"], min(n, spec["max"]))


_hinted = False


def _hint_once(rule_id, action):
    global _hinted
    if _hinted:
        return
    _hinted = True
    try:
        rid = re.sub(r"[^\w.:-]", "", str(rule_id), flags=re.A)[:64]
        what = (HINT["blocked"] if action == "blocked" else HINT["observed"]).replace("{id}", rid)
        print(HINT["line"].replace("{what}", what).replace("{off}", "hints=False"), file=sys.stderr)
    except Exception:
        pass  # fail open: a broken stderr never touches the request


_CONSOLE_OPTIONS = ("console_url", "consoleUrl", "org_id", "orgId", "trip_key", "tripKey", "fetch")
_REPORTER_METHODS = ("attach", "event", "tick", "pull", "drain")

# ---- SLAM helpers (guard.js): no network code, every bound fixed here ----------------------------------------------
TRAP_COALESCE_MS = 60000
TRAP_SOURCES = 5000
SLAM_MAX = 100
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_SLAM_METHOD = re.compile(r"[A-Z]{3,7}\Z")
_SLAM_BAD = re.compile("[?#*" + re.escape(_JS_WS) + "]")  # JS \s exactly (Python's \s also takes U+001C..U+001F, U+0085)
_SLAM_BAD_CANON = re.compile("[*" + re.escape(_JS_WS) + "]")


def canon_path(p, case_sensitive=False):
    """the ONE canonical form a slam compares (guard.js canonPath), used on both sides, each already percent-decoded
    once by request_context: '\\' read as '/', repeated slashes collapsed, ';params' stripped from every segment, '.'
    and '..' resolved (clamped at the root), the trailing slash dropped, lower case unless case_sensitive."""
    out = []
    for raw in str(p).replace("\\", "/").split("/"):
        seg = raw.split(";", 1)[0]
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    c = "/" + "/".join(out)
    return c if case_sensitive else _js_lower(c)


def _js_lower(s):
    """String.prototype.toLowerCase for the paths a slam compares (Python's lower() differs only on a few code points:
    'İ' becomes 'i̇' in both; kept as a function so a port difference has one place to live)."""
    return s.lower()


def slam_path(p, case_sensitive=False):
    """a slam path in its canonical form; None = refused ("/" or anything that canonicalises to it, empty, a wildcard,
    a query or fragment, whitespace, over 256 characters). guard.js slamPath."""
    if not isinstance(p, str) or js_len(p) < 2 or js_len(p) > 256 or not p.startswith("/") or _SLAM_BAD.search(p):
        return None
    try:
        n = request_context({"method": "GET", "url": p, "headers": {}}, False).path
    except Exception:
        return None
    c = canon_path(n, case_sensitive)
    return c if js_len(c) >= 2 and c.startswith("/") and not _SLAM_BAD_CANON.search(c) else None


# ---- the slam DENY comparison: a superset of the one canonical form (XD031; guard.js slamReadings / slamFolds) -------
# canon_path / slam_path stay the ONE form every port reports. The deny check is wider on purpose, so an app that routes
# a path another plausible way can never reach a slammed route by that reading (a slam only ever denies more). A request
# is denied when ANY of its readings, under ANY of the folds, equals the slam's path under the same fold (each fold
# applied to both sides; case-sensitive slams compare the case-preserved forms only).
# Readings (case preserved): R1 = canon_path (';params' stripped BEFORE dots resolve); R2 = dots resolved with ';params'
# KEPT as part of the segment, then params stripped from the surviving segments and empty ones dropped.
# Folds: F1 = JS toLowerCase (_js_lower, the canonical form); F2 = each code point lowercased on its own (no Final_Sigma,
# U+0130 -> 'i', as Go's strings.ToLower); F3 = each code point upper- then lowercased on its own, a multi-character
# uppercase (ß -> SS) left as is (equal for every pair a simple case fold equates: ſ / s, ς / σ, K-sign / k). Full case
# folding (str.casefold, ß = ss) is not compared: JS and Go have none built in, and every port denies the same requests.
def _lower_cp(c):
    return c.lower()[:1] or c


def _upper_lower_cp(c):
    u = c.upper()
    return _lower_cp(u if len(u) == 1 else c)


def slam_folds(p, case_sensitive=False):
    """the folded forms of a case-preserved canonical path: [F1, F2, F3] (case-insensitive) or [p] (case-sensitive)"""
    if case_sensitive:
        return [p]
    if p.isascii():
        lo = p.lower()
        return [lo, lo, lo]
    return [_js_lower(p), "".join(_lower_cp(c) for c in p), "".join(_upper_lower_cp(c) for c in p)]


def slam_readings(p):
    """the case-preserved readings (R1, R2) of an already percent-decoded request path"""
    r1 = canon_path(p, True)
    kept = []
    for seg in str(p).replace("\\", "/").split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if kept:
                kept.pop()
            continue
        kept.append(seg)
    r2 = "/" + "/".join(x for x in (k.split(";", 1)[0] for k in kept) if x != "")
    return [r1] if r1 == r2 else [r1, r2]


# ---- path parameters read from the RAW target (XD035; guard.js cutRawParams / slamRawReading / reportPath) -----------
# a ';' that starts a path parameter in a RAW segment: a raw ';' or an encoded one (%3B any case, nested %253B, ...);
# only a raw '/' ends a segment
_RAW_PARAM = re.compile(r";|%(?:25)*3b", re.I)


def cut_raw_params(raw):
    """each RAW path segment cut at its first raw or encoded ';' (before any percent-decoding, so an encoded '/' inside a
    parameter, '/admin;%2Fx' or '/a;token=x%2FS3CR3T/.env', never reads as a segment boundary)"""
    s = str(raw)
    if not _RAW_PARAM.search(s):
        return s
    out = []
    for seg in s.split("/"):
        m = _RAW_PARAM.search(seg)
        out.append(seg[:m.start()] if m else seg)
    return "/".join(out)


def _raw_path_of(url):
    """the raw path of a request target: absolute form resolved, query and fragment cut, never decoded"""
    raw = url if isinstance(url, str) and url != "" else ("/" if not url else str(url))
    if is_absolute_target(raw):
        raw = absolute_path_search(raw)
    m = re.search(r"[?#]", raw)
    return raw[:m.start()] if m else raw


def slam_raw_reading(url):
    """the extra reading an app that reads ';params' before decoding routes on (a servlet container): the raw path with
    each segment's parameters cut BEFORE percent-decoding, then decoded once ('/admin;%2Fx' reads '/admin'). None when the
    raw path carries no raw or encoded ';'."""
    raw = _raw_path_of(url)
    return lenient_decode(cut_raw_params(raw)) if _RAW_PARAM.search(raw) else None


def slam_literal_reading(url):
    """the second raw reading (REVIEW-AUTO-XD035 1, 2): each RAW segment cut ONLY at a literal ';' (an encoded %3B stays
    part of the segment), then decoded once, so R2 resolves dots with a decoded ';' kept ('/api/x/..%3B/../../admin;%2Fx'
    reads '/api/admin'). None when the raw path carries no literal ';' (R2 of the decoded path already covers it)."""
    raw = _raw_path_of(url)
    if ";" not in raw:
        return None
    return lenient_decode("/".join(seg.split(";", 1)[0] for seg in raw.split("/")))


def report_path(url, decoded=False):
    """the path a reporter (events, trap events) sends to the console, built from the RAW target: absolute form resolved,
    query and fragment cut, capped at the path cap the rules read, each raw segment cut at its first raw or encoded ';',
    decoded, any decoded ';' cut too, then the event path shape. A jsessionid or other path parameter never leaves the
    server ('/a;token=x%2FS3CR3T/.env' is '/a/.env'); the local on_event feed keeps the decoded request path.
    decoded=True (info["url_decoded"]: an adapter rebuilt the url from the already-decoded path, WSGI without RAW_URI /
    REQUEST_URI, ASGI without raw_path, fallback_info): an encoded '/' inside a parameter is already a '/', so
    everything from the first ';' on is cut ('/a;token=x/S3CR3T/.env' is '/a')."""
    if decoded and isinstance(url, str) and ";" in url:
        url = url.split(";", 1)[0]
    d = lenient_decode(cut_raw_params(js_slice(_raw_path_of(url), SPEC["constants"]["pathMax"])))
    d = "/".join(seg.split(";", 1)[0] for seg in d.split("/"))
    return _NONPRINT.sub("", d if d.startswith("/") else "/")[:512] or "/"


def slam_request_forms(p, case_sensitive=False, url=None):
    """every reading of a request under every fold, computed ONCE per request (then compared with each slam): the rules'
    decoded path and, when the raw target carries a path parameter, the raw ';params' readings (cut at a raw or encoded
    ';', and cut at a literal ';' only; the union is compared)"""
    rs = slam_readings(p)
    if url is not None:
        for rr in (slam_raw_reading(url), slam_literal_reading(url)):
            if rr is not None:
                for r in slam_readings(rr):
                    if r not in rs:
                        rs.append(r)
    return [slam_folds(r, case_sensitive) for r in rs]


def _slam_fold_hit(forms, s):
    folds = s.get("folds") or ()
    for f in forms:
        for a, b in zip(f, folds):
            if a == b:
                return True
    return False


def slam_unreadable(url):
    """a raw request target a slam cannot read whole: a raw '#' anywhere (servers differ on where the path ends), or a
    raw path (absolute form handled, query removed, before decoding) longer than the path cap the rules read (UTF-16
    units, as JS counts). While any slam is active such a request is refused, never matched on a cut path."""
    raw = url if isinstance(url, str) and url != "" else ("/" if not url else str(url))
    if "#" in raw:
        return True
    if is_absolute_target(raw):
        raw = absolute_path_search(raw)
    q = raw.find("?")
    return js_len(raw[:q] if q >= 0 else raw) > SPEC["constants"]["pathMax"]


def slam_query_long(url):
    """a raw query (absolute form handled, before decoding) longer than the query cap the rules read (UTF-16 units).
    While a slammed RULE covers the request it is refused, never matched on a cut query (guard.js slamQueryLong)."""
    raw = url if isinstance(url, str) and url != "" else ("/" if not url else str(url))
    if is_absolute_target(raw):
        raw = absolute_path_search(raw)
    h = raw.find("#")
    if h >= 0:
        raw = raw[:h]
    q = raw.find("?")
    return q >= 0 and js_len(raw[q + 1:]) > SPEC["constants"]["queryMax"]


def slam_absolute_split(url):
    """an absolute-form target a path slam cannot read one way (guard.js slamAbsoluteSplit): an empty authority
    ("http:///admin": WHATWG takes "admin" as the host, a raw-text router "/admin"), a backslash in the authority, or a
    WHATWG path that differs from the raw text after the authority (each percent-decoded once, then canon_path with
    case kept). A target the WHATWG parser rejects is read by its raw text alone, so it cannot disagree."""
    if not isinstance(url, str) or not is_absolute_target(url):
        return False
    rest = url[url.index("://") + 3:]
    m = re.search(r"[/?#]", rest)
    auth = rest[:m.start()] if m else rest
    if auth == "" or "\\" in auth:
        return True
    after = "/" if not m else (rest[m.start():] if rest[m.start()] == "/" else "/" + rest[m.start():])
    try:
        w = whatwg_path_search(url)
    except Exception:
        return False

    def read(s):
        q = re.search(r"[?#]", s)
        return canon_path(lenient_decode(s[:q.start()] if q else s), True)
    return read(w) != read(after)


# the rules that read the request body (rules.json "procedure" names the body): a slam on one of them applies the
# block-mode body refusals in observe mode too (a body it could not read whole is refused, never waved through)
SLAM_BODY_RULES = ("ssrf.metadata-host", "money.negative-amount")


def _unknown_length(headers, body):
    """fail_closed_unknown_length (0.1.10 item 21, guard.js unknownLength; W11D-3 order): a Transfer-Encoding header =
    unknown, even with a Content-Length (RFC 9112); else a Content-Length counts only as ASCII digits 0-9 (space / tab
    around them allowed), anything else = unknown, with or without a body; else a non-empty body (text, bytes, a dict
    with a key, a non-empty list / views). Never raises."""
    try:
        if str(header_of(headers, "transfer-encoding")).strip(" \t"):
            return True
        cl = str(header_of(headers, "content-length")).strip(" \t")
        if cl:
            return not all("0" <= c <= "9" for c in cl)
        if body is None:
            return False
        if isinstance(body, (list, tuple)):
            return any(v is not None and (not hasattr(v, "__len__") or len(v) > 0) for v in body)
        if isinstance(body, (str, bytes, bytearray, dict)):
            return len(body) > 0
        return True
    except Exception:
        return True


# ---- RISING rules (W13U-x5; guard.js parseRising, shared vectors conformance/rising-cases.json) ----------------------
# The console's signed pull carries "rising": [{"id": "g2.v1.<slug>", "match": [rule ids], "action": ...}]. A rule TAGS a
# match of a listed rule (one more event, ruleId = the rising id, same action); action "block" (exactly) also blocks it
# in observe mode, never with allow_block=False. Not a list (or a pull answer without it) = no rules.
RISING_MAX = 64
RISING_TAGS_MAX = 8  # at most this many rising tags (extra events) per matched request, the first ones (W13U-x5F)
RISING_ID_RE = re.compile(r"^g2\.v1\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$")


def parse_rising(lst):
    """the rising list of a verified console answer, bounded again here; [] for anything that is not a list."""
    out = []
    if not isinstance(lst, list):
        return out
    seen = set()
    for r in lst[:RISING_MAX]:
        if not isinstance(r, dict):
            continue
        rid = r.get("id")
        if not isinstance(rid, str) or len(rid) > 64 or not RISING_ID_RE.fullmatch(rid) or rid in seen:
            continue
        m = r.get("match")
        if not isinstance(m, list):
            continue
        match = []
        for x in m[:len(RULE_IDS) * 2]:
            if isinstance(x, str) and x in RULE_IDS and x not in match:
                match.append(x)
        if not match:
            continue
        seen.add(rid)
        out.append({"id": rid, "match": tuple(match), "action": "block" if r.get("action") == "block" else "observe"})
    return out


def _parse_slams(lst, t, case_sensitive):
    """the slam list of a verified console answer, bounded again here (guard.js parseSlams): at most SLAM_MAX, uuid
    ids, a known rule id and/or a refused-if-broad path, the one method proven (HEAD read as GET), each for 1 s to a
    day. An entry with anything wrong is dropped whole."""
    out = []
    for s in lst[:SLAM_MAX]:
        if not isinstance(s, dict) or not isinstance(s.get("id"), str) or not _UUID_RE.match(s["id"]):
            continue
        sec = _js_number(s.get("seconds"))
        ms = max(0.0, min(sec, 86400.0)) * 1000 if math.isfinite(sec) else 0.0
        if not ms > 0:
            continue
        has_rule = s.get("ruleId") is not None
        has_path = s.get("path") is not None
        rule_id = s["ruleId"] if has_rule and isinstance(s["ruleId"], str) and s["ruleId"] in RULE_IDS else None
        path = slam_path(s["path"], case_sensitive) if has_path else None
        if (has_rule and not rule_id) or (has_path and not path) or (not rule_id and not path):
            continue
        m = s.get("method")
        if not isinstance(m, str) or not _SLAM_METHOD.match(m):
            continue
        e = {"id": s["id"], "path": path, "method": "GET" if m == "HEAD" else m, "ruleId": rule_id, "until": t + ms}
        if path:
            e["folds"] = tuple(slam_folds(slam_path(s["path"], True), case_sensitive))  # the deny comparison's (never reported)
        out.append(e)
    return out


def _opt(o, snake, camel=None):
    if snake in o:
        return o[snake]
    return o.get(camel) if camel else None


# ---- identity deny-list: constants ported from guard.js ---------------------------------------------------------
# deny-set membership is tested during the scan (identity_hit), short-circuiting on the first hit, bounded by this many
# EXAMINED values so a hostile, order-dependent identity_of (e.g. one that bulk-hashes attacker-controlled cookies)
# cannot push a real deny-listed token past a small index and skip the check, while the scan still stays bounded. Set
# membership is O(1), so the cap sits well above the handful of real tokens an app returns. guard.js:192 (IDENTITY_SCAN_CAP).
IDENTITY_SCAN_CAP = 1024
# identity_of's awaited (coroutine) result is bounded by this many ms so a slow / never-settling coroutine cannot stall
# the request; the timeout fails OPEN. Overridable per guard via identity_timeout_ms, clamped to [min, max]. guard.js:196.
IDENTITY_TIMEOUT_MS = {"default": 50, "min": 1, "max": 5000}
# Python-only bound (no JS twin): an async identity_of is driven in a worker thread (see Guard._race_identity). This caps
# how many such threads may be in flight at once so a downed identity backend plus an async identity_of cannot leak one
# blocked OS thread per request and exhaust the process. A sync identity_of (the supported path) uses no thread and no slot.
IDENTITY_THREAD_SLOTS = 64
_IDENTITY_TIMEOUT = object()  # the fail-open sentinel a timed-out / slot-starved awaited identity_of resolves to


def _close_awaitable(x):
    """Close a coroutine/generator we obtained but will not drive, so Python raises no "coroutine was never awaited"
    warning and leaks no resource. A non-closable awaitable is left as-is."""
    close = getattr(x, "close", None)
    if callable(close):
        try:
            close()
        except BaseException:  # noqa: BLE001 -- best-effort cleanup
            pass


def _identity_hit(v, deny_set):
    """True when any opaque token in what identity_of returned (a str, a list/tuple of str, or a dict's str values) is
    on the deny-set. Membership is tested DURING iteration and short-circuits on the first hit, so a deny-listed token
    is caught regardless of its position up to IDENTITY_SCAN_CAP examined values; non-strings and empty strings are
    skipped but still count toward the cap, so padding with Nones cannot make the scan unbounded. Tokens are compared
    WHOLE (set membership on the full string), never truncated -- the F3 truncation-bypass fix. Reads only what
    identity_of hands back; never touches the body or a query string and never records a token (raw or hashed)."""
    if v is None:
        return False
    if isinstance(v, str):
        return v != "" and v in deny_set
    if isinstance(v, (list, tuple)):
        arr = v
    elif isinstance(v, dict):
        arr = list(v.values())
    else:
        return False
    end = min(len(arr), IDENTITY_SCAN_CAP)
    for i in range(end):
        x = arr[i]
        if isinstance(x, str) and x and x in deny_set:
            return True
    return False


def _drive_awaitable(aw):
    """drive a coroutine / awaitable to completion with no event loop (asyncio is not importable in this package: it is
    on test_package.py's no-network blocklist). One __await__().send(None): StopIteration means the coroutine finished
    without suspending -- the common identity_of case (`async def f(): return hash_identity(...)`) -- so its value is
    returned. If send() returns instead, the coroutine tried to suspend on a real event loop, which this driver has no
    way to run, so it is closed and a RuntimeError is raised (the caller catches it and fails OPEN). A coroutine body
    that BLOCKS (time.sleep, Event.wait) runs synchronously inside this send() and is bounded by the worker-thread join
    in Guard._race_identity. Sync identity_of is the supported path."""
    it = aw.__await__()
    try:
        it.send(None)
    except StopIteration as e:
        return e.value
    try:
        aw.close()
    except Exception:
        pass
    raise RuntimeError("live guard: identity_of returned a coroutine that suspended on an external event loop; use a synchronous identity_of")


class Guard(object):
    """create_guard(...) returns one. decide(info) -> {"respond": None | {status, text, headers?}, "rule": id | None}."""

    def __init__(self, **o):
        given = [k for k in _CONSOLE_OPTIONS if o.get(k) is not None]
        if given:
            raise ValueError("xdefend: %s belong to the console plug-in: pass reporter=create_console_reporter(console_url=..., org_id=..., trip_key=...) from xdefend_console (pip install xdefend-console), or leave them out for local-only mode" % ", ".join(given))
        # a reporter is an object with all five methods; anything else given is refused (one reporter per guard)
        rep = o.get("reporter")
        if rep is not None and not all(callable(getattr(rep, m, None)) for m in _REPORTER_METHODS):
            raise ValueError("live guard: reporter must be create_console_reporter(...) (an object with attach, event, tick, pull and drain)")
        self._reporter = rep
        known = {"mode", "allow_block", "allowBlock", "disable", "rules", "decoys", "block_seconds", "blockSeconds", "rate_limit", "rateLimit",
                 "inspect_body", "inspectBody", "max_body", "maxBody", "max_read", "maxRead", "max_upload", "maxUpload", "ip_of", "ipOf", "proxy_hops", "proxyHops", "max_sources", "maxSources",
                 "strict_uploads", "strictUploads", "fail_closed_unknown_length", "failClosedUnknownLength", "hints", "now", "on_error", "onError",
                 "on_event", "onEvent", "deny_list", "denyList", "identity_of", "identityOf", "identity_timeout_ms", "identityTimeoutMs", "event_identity", "eventIdentity",
                 "response_tripwire", "responseTripwire", "contain", "trap", "reporter",
                 "identity_list", "identityList", "quarantine", "quarantine_identity", "quarantineIdentity"}
        unknown = [k for k in o if k not in known]
        if unknown:
            raise TypeError("xdefend: unknown option(s): " + ", ".join(sorted(unknown)))
        self.local = self._reporter is None
        self._console_mode = None      # the mode from the last VERIFIED console answer
        self._console_off = frozenset()  # the rules the org switched off in its console (CONSOLE_TOGGLES only)
        self._slams = []               # the active slam list (last verified answer carrying `slam`)
        self._rising = []              # the rising rules of the last verified answer carrying `rising` (W13U-x5)
        self._slam_seen = set()        # slam ids already reported as applied
        self._slam_warned = set()      # slam ids already warned as unenforceable on the body (slam_ineffective)
        self._trap_seen = {}           # kind|source|ref -> [at, n], insertion order = oldest first
        self._trap_drops, self._trap_drop_at = 0, float("-inf")  # trap sources dropped at the cap: on_error once a second
        self._local_mode = "block" if _opt(o, "mode") == "block" else "observe"
        self._allow_block = _opt(o, "allow_block", "allowBlock") is not False
        self._hints = _opt(o, "hints") is not False
        off = set(_opt(o, "disable") or [])
        self._rules = [r for r in (_opt(o, "rules") or RULES) if r.id not in off]
        self._uninspectable_on = UNINSPECTABLE_ID not in off  # Python only: see python/README.md "Bodies"
        self._too_large_on = TOO_LARGE_ID not in off
        self._encoding_on = ENCODING_ID not in off
        self._unscanned_on = UNSCANNED_ID not in off
        self._strict_uploads = _opt(o, "strict_uploads", "strictUploads") is True  # opt-in, default off
        # opt-in, default off (0.1.10 item 21): under a slammed body-reading rule, a body with no Content-Length is unread
        self._fail_closed_unknown_length = _opt(o, "fail_closed_unknown_length", "failClosedUnknownLength") is True
        self._decoys = _opt(o, "decoys")
        self._block_ms = _clamp(_opt(o, "block_seconds", "blockSeconds"), G["blockSeconds"]) * 1000
        rl = _opt(o, "rate_limit", "rateLimit")
        if rl is False:
            self._rl = None
        else:
            rl = rl if isinstance(rl, dict) else {}
            RL = G["rateLimit"]
            self._rl = {
                "matches": _clamp(_opt(rl, "matches"), RL["matches"]),
                "per_ms": _clamp(_opt(rl, "per_seconds", "perSeconds"), RL["perSeconds"]) * 1000,
                "hold_ms": _clamp(_opt(rl, "hold_seconds", "holdSeconds"), RL["holdSeconds"]) * 1000,
            }
        self._inspect_body = _opt(o, "inspect_body", "inspectBody") is not False
        self._max_body = _opt(o, "max_body", "maxBody")
        mr = _js_number(_opt(o, "max_read", "maxRead"))  # body bytes read (and inflated) per request; 64 MiB at most
        self._max_read = int(max(1, min(mr, MAX_READ_LIMIT))) if math.isfinite(mr) else G["bodyReadCap"]
        # multipart bytes spooled (to memory, then a temporary file) so the app can still read them; past it the body
        # is "too-large" (413 in block mode; observe mode hands the rest of the stream to the app uninspected)
        mu = _js_number(_opt(o, "max_upload", "maxUpload"))
        self._max_upload = int(max(1, mu)) if math.isfinite(mu) else MAX_UPLOAD
        clock = _opt(o, "now") or (lambda: time.time() * 1000)
        self._clock, self._last_now = clock, 0
        user_on_error = _opt(o, "on_error", "onError")
        self._user_on_error = user_on_error if callable(user_on_error) else None
        # on_event (optional, OFF by default): a local sink called once for each security-relevant event, with only the
        # minimal PII-light fields (no body, no query). It never sits in the request-decision path (fire and forget) and
        # adds no network code. No on_event (the default) = nothing happens, zero overhead. Must be local and fast (no
        # awaiting network) -- see feeds.py for turning an event into an OCSF / ECS / SIEM row to ship OUTSIDE the guard.
        on_event = _opt(o, "on_event", "onEvent")
        if on_event is not None and not callable(on_event):
            raise ValueError("live guard: on_event must be callable")
        self._on_event = on_event if callable(on_event) else None
        # IDENTITY DENY-LIST (opt-in, default OFF): block an inbound request whose identity token(s) are on the
        # operator's own local deny-list. The guard does no crypto and never sees a raw identity: identity_of(info)
        # returns the already-opaque token(s) (hash them with hash_identity from identity.py) in the SAME form the
        # deny-list holds. The list is a snapshot taken once here; updating it means building a new guard. OFF unless
        # BOTH an identity_of callable and a non-empty deny-list are given.
        identity_of = _opt(o, "identity_of", "identityOf")
        if identity_of is not None and not callable(identity_of):
            raise ValueError("live guard: identity_of must be callable")
        self._identity_of = identity_of if callable(identity_of) else None
        # event_identity (opt-in, default OFF; AVAD 0.2 section 4.2, as guard.js eventIdentity): a SYNC callable returning
        # the request's identity as an already-KEYED hash {"kind", "hash", "hash_key_id"} (hash = 64 lower-case hex
        # HMAC-SHA-256 your code made, e.g. with avad_identity). The guard does no crypto: it checks the shape and adds it
        # to on_event events (not response tripwires) as "identity" for to_avad. A raise, a coroutine or a wrong shape =
        # no identity on that event (on_error told). Unrelated to the deny-list, which stays OFF unless both are given.
        event_identity = _opt(o, "event_identity", "eventIdentity")
        if event_identity is not None and not callable(event_identity):
            raise ValueError("live guard: event_identity must be callable")
        self._event_identity = event_identity if callable(event_identity) else None
        deny = _opt(o, "deny_list", "denyList")
        self._deny_set = None
        if deny is not None:
            # a str iterates per character, and a dict is JS's plain object (no Symbol.iterator -> guard.js rejects it,
            # empty or not); refuse both, as guard.js does. A set / list / tuple / generator is fine.
            if isinstance(deny, (str, dict)):
                raise ValueError("live guard: deny_list must be an iterable of opaque string tokens (not a string)")
            try:
                iterator = iter(deny)
            except TypeError:
                raise ValueError("live guard: deny_list must be an iterable of opaque string tokens (not a string)")
            deny_set = set()
            seen = 0
            for x in iterator:
                seen += 1
                if isinstance(x, str) and x:
                    deny_set.add(x)
            # fail LOUD on a misconfigured list: a non-empty deny-list that yields no usable token (all numbers / bytes /
            # empty strings) would silently leave this security control OFF -- a footgun. An absent or empty list does NOT
            # raise (the intended default-OFF state).
            if seen > 0 and len(deny_set) == 0:
                raise ValueError("live guard: deny_list must be an iterable of non-empty strings (received a non-empty list with no valid string tokens)")
            self._deny_set = deny_set
        # ONE IDENTITY LIST ACROSS GUARDS (opt-in, default OFF; identity_list.py, row 55): the SAME list from
        # create_identity_list() handed to every guard you run; an identity_of token on it is refused (block mode) or
        # recorded (observe mode), like deny_list. A list that raises fails OPEN (on_error told).
        il = _opt(o, "identity_list", "identityList")
        if il is not None and not callable(getattr(il, "has", None)):
            raise ValueError("live guard: identity_list must be a list from create_identity_list()")
        self._identity_list = il
        # QUARANTINE (opt-in, default OFF; AVAD 0.2 section 6 identity_quarantine, as guard.js): with quarantine=True (or
        # {"seconds": n}), an identity_list that can add(), quarantine_identity and the app's OWN mode "block" (allow_block
        # not False), the keyed hash of the request that ITSELF touched a decoy route, presented a canary or read a honey
        # record goes on the list for `seconds` (default 3600, the list caps it), after the same browser checks evict uses.
        # A console that switches the mode to block never switches quarantine on. quarantine_identity is its OWN hook,
        # never event_identity (which may hash a client-sent, unverified id for telemetry): it returns the keyed hash of a
        # credential your server VERIFIED and the client has to hold (the session token or API key value), never an id
        # the client can name. Without it quarantine is refused at build time.
        qv = _opt(o, "quarantine")
        if qv is True:
            self._quarantine_s = 3600
        elif isinstance(qv, dict):
            sv = qv.get("seconds")
            self._quarantine_s = min(604_800, max(1, math.floor(sv))) if isinstance(sv, (int, float)) and not isinstance(sv, bool) and math.isfinite(sv) else 3600
        else:
            self._quarantine_s = 0
        if self._quarantine_s and not (il is not None and callable(getattr(il, "add", None))):
            raise ValueError("live guard: quarantine needs an identity_list from create_identity_list()")
        qi = _opt(o, "quarantine_identity", "quarantineIdentity")
        if qi is not None and not callable(qi):
            raise ValueError("live guard: quarantine_identity must be callable")
        if self._quarantine_s and not callable(qi):
            raise ValueError("live guard: quarantine needs quarantine_identity (the keyed hash of a server-verified credential; event_identity is never used to quarantine)")
        self._quarantine_identity = qi
        self._identity_deny = bool(self._identity_of and (self._deny_set or il is not None))
        # the awaited (coroutine) identity_of is bounded by this many ms (fail open on timeout); clamped to [min, max].
        self._identity_timeout_ms = _clamp(_opt(o, "identity_timeout_ms", "identityTimeoutMs"), IDENTITY_TIMEOUT_MS)
        self._identity_slots = threading.BoundedSemaphore(IDENTITY_THREAD_SLOTS) if self._identity_deny else None
        # RESPONSE TRIPWIRE (opt-in, default OFF): scan the OUTGOING response of the ready-made adapters for operator-
        # planted honey-markers; see tripwire.py. None = off (the adapters do not wrap the response at all).
        from .tripwire import parse_tripwire
        self._trip = parse_tripwire(_opt(o, "response_tripwire", "responseTripwire"), _opt, _clamp)
        self._trip_warned = set()
        self.proxy_hops = int(_clamp(_opt(o, "proxy_hops", "proxyHops"), G["proxyHops"]))
        self._max_sources = _clamp(_opt(o, "max_sources", "maxSources"), G["maxSources"])
        ip_of = _opt(o, "ip_of", "ipOf")
        self._ip_of = ip_of if callable(ip_of) else None
        self._blocked = {}      # source key -> until (decoy touchers)
        self._heap = []         # (until, key): the block that expires soonest on top
        self._holds = {}        # key -> until, insertion order = expiry order
        self._counts = {}       # key -> [ws, prev, cur, nets], least recently matched first
        self._nets = {}         # network -> {key: None} of its COUNTING keys, least recently matched first
        self._bucket = {"tokens": 0.0, "at": 0}
        self._lock = threading.RLock()  # the tables above; never held while a rule, a decoy check or ip_of runs
        _LIVE.add(self)  # a forked child replaces it with a fresh one (_after_fork_in_child)
        self.rules = [r.id for r in self._rules]
        # CONTAIN (opt-in, OFF by default; contain.py): the app's own hooks under `trap`, called only with contain=True
        # AND the app's OWN mode "block" AND allow_block not False AND the hook supplied
        from .contain import Contain, Tarpit, HOOKS, _get as _trap_get
        tp = _opt(o, "trap")
        if tp is not None and not isinstance(tp, dict):
            raise ValueError("live guard: trap must be a dict")
        # SLAM: absent trap or trap["slam"] is not True = no slam ever applies (and never without a reporter: no console)
        self._slam_on = bool(tp) and tp.get("slam") is True
        self._slam_case = bool(tp) and tp.get("case_sensitive_paths", tp.get("caseSensitivePaths")) is True
        for h in HOOKS:
            f = _trap_get(tp, h)
            if f is not None and not callable(f):
                raise ValueError("live guard: trap.%s must be a function" % h)
        tcfg = _trap_get(tp, "tarpit")
        wants = bool(tp) and (any(_trap_get(tp, h) is not None for h in HOOKS) or (tcfg is not None and tcfg is not False))
        contain_on = _opt(o, "contain") is True and self._local_mode == "block" and self._allow_block
        # contain slot age (the 600 s reclaim) on a monotonic clock: a wall-clock step never frees running slots early;
        # an injected `now` (tests, a simulated clock) is used for it too
        slot_now = self._now if _opt(o, "now") else (lambda: time.monotonic() * 1000)
        self._contain = Contain(tp, self._on_error, self._now, slot_now) if contain_on and tp else None
        self._tarpit = Tarpit(tcfg, source_key) if contain_on and (tcfg is True or isinstance(tcfg, dict)) else None
        if wants and not contain_on:
            self._on_error(RuntimeError('live guard: contain hooks / tarpit are configured but off (they need contain=True, mode="block" and allow_block not False); nothing will be called'))
        self._quarantine_on = bool(self._quarantine_s) and self._local_mode == "block" and self._allow_block
        if self._quarantine_s and not self._quarantine_on:
            self._on_error(RuntimeError('live guard: quarantine is configured but off (it needs mode="block" and allow_block not False); nothing will be quarantined'))
        # the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
        if self._reporter is not None:
            self._reporter.attach({"apply": self._apply_safely, "on_error": self._on_error})

    # ---- console answers + slam (only with a reporter) ------------------------------------------------------------
    def _fire(self, f):
        """one reporter call: a raise never reaches the request (on_error is told). Reporter calls only queue work."""
        try:
            f()
        except Exception as e:
            self._on_error(e)

    def _apply_safely(self, j):
        try:
            self._apply_console(j)
        except Exception as e:
            self._on_error(e)

    def _apply_console(self, j):
        """apply a console answer the reporter verified (signature, time window, org). The guard still bounds it: only
        "observe" or "block" as a mode, only CONSOLE_TOGGLES switched off, at most 1,000 blocks, each at most a day."""
        if not isinstance(j, dict):
            return
        if j.get("mode") in ("observe", "block"):
            self._console_mode = j["mode"]
        if isinstance(j.get("disable"), list):
            self._console_off = frozenset(x for x in j["disable"] if isinstance(x, str) and x in CONSOLE_TOGGLES)
        if isinstance(j.get("block"), list):
            ms = _clamp(j.get("blockSeconds"), G["consoleBlockSeconds"]) * 1000
            with self._lock:
                for ip in j["block"][:1000]:
                    if isinstance(ip, str):
                        self._block_ip(ip, ms)
        # SLAM: only when the app opted in (trap.slam) and blocking is allowed; the list replaces the old one
        if self._slam_on and self._allow_block and isinstance(j.get("slam"), list):
            lst = _parse_slams(j["slam"], self._now(), self._slam_case)
            for s in lst:
                if s["id"] not in self._slam_seen:
                    if len(self._slam_seen) >= 1000:
                        self._slam_seen.clear()
                    self._slam_seen.add(s["id"])
                    self._trap_event("rule_slammed", {}, s["path"], s["id"])
            self._slams = lst
        # RISING (W13U-x5), last so a bad value never stops the fields above: replaces the list; not a list or an
        # error while reading = no rules (never the old list)
        if "rising" in j:
            try:
                self._rising = parse_rising(j["rising"])
            except Exception as e:
                self._rising = []
                self._on_error(e)

    def _rising_tags(self, rule_id):
        return [x["id"] for x in self._rising if rule_id in x["match"]][:RISING_TAGS_MAX]

    def _rising_block_ids(self):
        if not self._allow_block:
            return frozenset()
        return frozenset(m for x in self._rising if x["action"] == "block" for m in x["match"])

    def rising(self):
        """the rising rules in force (W13U-x5): [{"id", "match", "action"}]."""
        return [{"id": x["id"], "match": list(x["match"]), "action": x["action"]} for x in self._rising]

    def _slam_ineffective(self, ctx, lst, sr):
        """a slammed body-reading rule covers a request carrying a body (Content-Length > 0 or Transfer-Encoding) while
        body inspection is off: ONE on_error warning per slam (by id), never a refusal. Never raises."""
        try:
            if ctx is None:
                return
            try:
                cl = int(str(ctx.header("content-length") or "0").strip() or "0")
            except ValueError:
                cl = 0
            if cl <= 0 and not str(ctx.header("transfer-encoding") or "").strip():
                return
            with self._lock:
                ids = [s["id"] for s in lst if s.get("ruleId") in SLAM_BODY_RULES and s["ruleId"] in sr and s["id"] not in self._slam_warned]
                if not ids:
                    return
                if len(self._slam_warned) >= 1000:
                    self._slam_warned.clear()
                self._slam_warned.update(ids)
            names = ", ".join(sorted({s["ruleId"] for s in lst if s["id"] in ids}))
            self._on_error(RuntimeError("slam_ineffective: body inspection off: a slam on a body-reading rule (%s) cannot see request "
                                        "bodies on this guard; only the rest of the rule (path, query) is enforced. Turn body "
                                        "inspection on (inspect_body) to enforce it on bodies" % names))
        except Exception:  # a warning only: never changes the answer
            pass

    def _active_slams(self):
        if not self._slam_on or not self._allow_block or not self._slams:
            return []
        t = self._now()
        return [s for s in self._slams if s["until"] > t]

    def _slam_path_hit(self, ctx, lst, forms):
        """a PATH-ONLY slam the request reaches under any reading and fold (slam_readings / slam_folds) with the slam's
        one method (HEAD hits a GET slam); EXACT, never the paths below it. An entry with a rule too denies only through
        that rule (_slam_rules_for)."""
        m = str(ctx.method or "").upper()
        for s in lst:
            if s["path"] and not s["ruleId"] and (s["method"] == m or (s["method"] == "GET" and m == "HEAD")):
                if _slam_fold_hit(forms(), s):
                    return s
        return None

    def _slam_rules_for(self, ctx, lst, forms):
        """the rule ids slammed for THIS request: a rule-only entry for its one method; an entry with a path and a rule
        only when the path and the method match too (never a wider slam than the one Xtarwall proved)."""
        m = str(ctx.method or "").upper()
        out = set()
        for s in lst:
            if not s["ruleId"] or not (s["method"] == m or (s["method"] == "GET" and m == "HEAD")):
                continue
            if s["path"] and not _slam_fold_hit(forms(), s):
                continue
            out.add(s["ruleId"])
        return frozenset(out)

    def _trap_event(self, kind, info, path, ref):
        """one slam action through the reporter's optional trap(): one per (kind, source, slam) a minute, repeats ride
        along as a count; minimal fields only. Never raises."""
        rep = self._reporter
        if rep is None or not callable(getattr(rep, "trap", None)):
            return
        t = self._now()
        k = "%s|%s|%s" % (kind, source_key(info.get("ip")) or "-", ref or "-")
        with self._lock:
            s = self._trap_seen.get(k)
            if s is not None and t - s[0] < TRAP_COALESCE_MS:
                s[1] += 1
                return
            # rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
            if s is None and kind != "rule_slammed" and len(self._trap_seen) >= TRAP_SOURCES:
                ok = next(iter(self._trap_seen))
                if t - self._trap_seen[ok][0] < TRAP_COALESCE_MS:
                    # counted, and told at most once a second with the count: never one on_error per dropped event
                    self._trap_drops += 1
                    if t - self._trap_drop_at >= 1000 or t < self._trap_drop_at:
                        n, self._trap_drops, self._trap_drop_at = self._trap_drops, 0, t
                    else:
                        n = 0
                    if n:
                        self._on_error(RuntimeError("live guard: too many trap sources this minute; %d trap events dropped" % n))
                    return
                del self._trap_seen[ok]
            count = s[1] + 1 if s is not None else 1
            self._trap_seen.pop(k, None)
            self._trap_seen[k] = [t, 0]
        self._fire(lambda: rep.trap(kind, {"ip": info.get("ip"), "asn": info.get("asn"), "country": info.get("country"),
                                           "userAgent": _ua_of(info.get("headers")) if info else "", "method": info.get("method"),
                                           "path": path, "ref": ref, "count": count}))

    def _report_event(self, rule_id, action, info, ctx, path):
        rep = self._reporter
        if rep is None:
            return
        # the path from the RAW target, ';params' cut (report_path), never the decoded path the local feed shows
        self._fire(lambda: rep.event(rule_id, action, {"ip": info.get("ip"), "asn": info.get("asn"), "country": info.get("country"),
                                                       "userAgent": (ctx.header("user-agent") or "")[:512], "method": ctx.method,
                                                       "path": report_path(info.get("url"), info.get("url_decoded") is True)}))

    def pull(self):
        """pull the console's answer now (with a reporter); None in local-only mode."""
        if self._reporter is not None:
            self._fire(self._reporter.pull)

    def drain(self, timeout=5.0):
        """wait (at most `timeout` s) for every report the reporter still has queued or in flight (tests; a graceful
        shutdown). True when nothing is left (local-only mode: always)."""
        if self._reporter is not None:
            try:
                return self._reporter.drain(timeout) is not False
            except Exception as e:
                self._on_error(e)
                return False
        return True

    def trap(self):
        """{"slam", "slams"}: whether slams are switched on, and the slams in force now."""
        return {"slam": self._slam_on, "slams": [{k: v for k, v in s.items() if k != "folds"} for s in self._active_slams()]}

    def console_disabled(self):
        return sorted(self._console_off)

    # ---- helpers -------------------------------------------------------------------------------------------------
    def _now(self):
        try:
            v = float(self._clock())
        except Exception:
            v = float("nan")
        if math.isfinite(v):
            self._last_now = v
        return self._last_now

    def _on_error(self, e):
        if self._user_on_error:
            try:
                self._user_on_error(e)
            except Exception:
                pass

    # ---- on_event sink + identity deny-list (ported from guard.js) -----------------------------------------------
    def _ev_now(self):
        """the event timestamp: the guard's own clock in whole ms (Date.now() is an integer in JS)."""
        t = self._now()
        return int(t) if (isinstance(t, (int, float)) and math.isfinite(t)) else t

    def _emit(self, build):
        """hand one security event to the local on_event sink (if set), fire-and-forget; never raises into decide.
        `build` is a thunk: with no sink set it is NEVER called, so no event is built and no request field (e.g. the
        user-agent) is read on the match path; a throw while building it (a hostile encoding) is caught (on_error told)
        and can never flip decide's response open. There is no `tasks` return (the Python guard's decide is synchronous,
        unlike the async JS core): on_event is called inline and must be local and fast, not a coroutine."""
        if self._on_event is None:
            return
        try:
            ret = self._on_event(build())
            if hasattr(ret, "__await__"):
                try:
                    ret.close()
                except Exception:
                    pass
                self._on_error(RuntimeError("live guard: on_event returned a coroutine; it must be local and fast (synchronous), not async"))
        except Exception as e:
            self._on_error(e)

    def _ev_request(self, info):
        """(method, sanitized path, user-agent) for an event: the path has no query, is printable ASCII and <= 512
        chars; the user-agent is <= 512 chars. Parses info at most once; a throw (hostile encoding) falls back so an
        event can never turn a deny/match into a pass."""
        c = None
        try:
            c = request_context(info, False)
        except Exception:
            c = None
        if c is not None:
            p = c.path if (isinstance(c.path, str) and c.path.startswith("/")) else "/"
            p = _NONPRINT.sub("", p)[:512] or "/"
            return c.method, p, (c.header("user-agent") or "")[:512]
        m = info.get("method")
        return (m if isinstance(m, str) and m else "GET").upper(), "/", _ua_of(info.get("headers"))

    def _with_identity(self, ev, info):
        """add event_identity(info) to an event when it returns a well-formed keyed identity; anything else is dropped."""
        try:
            r = self._event_identity(info)
        except Exception as e:  # noqa: BLE001 -- an operator hook must never break the event
            self._on_error(e)
            return
        if r is None:
            return
        if hasattr(r, "__await__"):
            try:
                r.close()
            except Exception:
                pass
            self._on_error(RuntimeError("live guard: event_identity returned a coroutine; it must return {kind, hash, hash_key_id} synchronously (no identity on this event)"))
            return
        h = r.get("hash") if isinstance(r, dict) else None
        ok = (isinstance(r, dict) and isinstance(r.get("kind"), str) and r["kind"] != "" and isinstance(r.get("hash_key_id"), str)
              and r["hash_key_id"] != "" and isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) is not None)
        if not ok:
            self._on_error(ValueError("live guard: event_identity must return {kind, hash, hash_key_id} with hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event"))
            return
        ev["identity"] = {"kind": r["kind"], "hash": h, "hash_key_id": r["hash_key_id"]}

    def _ev(self, ev_type, action, info, rule_id=None, ref=None, reason=None, decoy_kind=None):
        """one event dict with exactly the minimal, PII-light fields (the same shape, keys and order as guard.js).
        ``reason`` (after ref, as guard.js) is set ONLY on a not_scannable response_tripwire event."""
        method, path, ua = self._ev_request(info)
        ev = {"type": ev_type, "action": action, "ruleId": rule_id, "ref": ref}
        if decoy_kind is not None:
            ev["decoyKind"] = decoy_kind
        if reason is not None:
            ev["reason"] = reason
        ev.update({"method": method, "path": path, "ip": info.get("ip"), "asn": info.get("asn"),
                   "country": info.get("country"), "userAgent": ua, "timestamp": self._ev_now()})
        # a path parameter in the RAW target (';jsessionid=', '%3Btoken='): add reportPath, cut from the raw target as the
        # reporter gets it, so to_avad never exports the decoded one; absent otherwise (guard.js withReportPath)
        url = info.get("url")
        decoded = info.get("url_decoded") is True
        if isinstance(url, str) and (_RAW_PARAM.search(_raw_path_of(url)) or (decoded and ";" in url)):
            ev["reportPath"] = report_path(url, decoded)
        # a response event (AUTO-SEC-W13M 22) never gets the event_identity telemetry hash (it may hash a client-sent id):
        # it carries only the verified identity the action itself used (identity_quarantine's), else none
        if self._event_identity is not None and ev_type not in ("response_tripwire", "response"):
            self._with_identity(ev, info)
        return ev

    def _trip_event(self, info, action, count):
        """one response_tripwire event (observed / blocked): ref is the COUNT of distinct markers found, as a string. Goes
        to on_event AND (as guard.js) the console reporter, with the minimal rule-match fields (never a marker or body)."""
        self._emit(lambda: self._ev("response_tripwire", action, info, None, str(count)))
        rep = self._reporter
        if rep is not None:
            def send():
                method, _path, ua = self._ev_request(info)
                rep.event("response.tripwire", action, {"ip": info.get("ip"), "asn": info.get("asn"), "country": info.get("country"),
                                                        "userAgent": ua, "method": method, "path": report_path(info.get("url"), info.get("url_decoded") is True)})
            self._fire(send)

    def _trip_not_scannable(self, info, reason, message):
        """a response passed through UNSCANNED (content-encoded, sent as a file, an undecodable charset, ...): a
        not_scannable event (ref None) to the local on_event sink EVERY time, so no response passes unscanned silently
        (stricter than guard.js, which warns once); on_error is warned only ONCE per guard per ``reason`` (a mounting
        mistake is one warning, not a flood). The event carries ``reason`` as guard.js does: "encoding", "charset",
        "partial", "offload" (an X-Accel-Redirect / X-Sendfile style header), or a Python-only "file" (ASGI pathsend / zerocopysend), "async" (Django async streaming) or
        "unscanned" (a body sent before the response head)."""
        with self._lock:
            first = reason not in self._trip_warned
            self._trip_warned.add(reason)
        if first:
            self._on_error(RuntimeError(message))
        self._emit(lambda: self._ev("response_tripwire", "not_scannable", info, None, None, reason))

    def _race_identity(self, result):
        """bound an operator-supplied identity_of result. A plain (synchronous) value -- the documented, ideal path --
        is returned as-is with no thread and no timeout (matches guard.js raceIdentity for a non-thenable). A coroutine
        / awaitable is driven to completion in a daemon worker thread bounded by identity_timeout_ms: on timeout, or
        when no thread slot is free, it returns the _IDENTITY_TIMEOUT sentinel (fail open). guard.js races the promise
        against a setTimeout on one event loop; Python's decide is synchronous and asyncio is not importable here, so
        the awaited case runs on a worker thread instead and the CALLING thread blocks up to identity_timeout_ms."""
        if not hasattr(result, "__await__"):
            return result
        if self._identity_slots is None or not self._identity_slots.acquire(False):
            _close_awaitable(result)  # we won't drive it; close so it raises no "never awaited" warning / leak
            return _IDENTITY_TIMEOUT  # no free slot: fail open rather than add an unbounded thread
        box = {}

        def runner():
            try:
                box["v"] = _drive_awaitable(result)
            except BaseException as e:  # noqa: BLE001 -- carried back to the caller, which fails open
                box["e"] = e
            finally:
                self._identity_slots.release()  # released by the thread that holds it, even if it outlives the timeout

        th = threading.Thread(target=runner, daemon=True)
        try:
            th.start()
        except BaseException:  # noqa: BLE001 -- thread exhaustion: release the slot we took + close the coroutine,
            self._identity_slots.release()  # then re-raise so the caller fails open (else the slot leaks forever)
            _close_awaitable(result)
            raise
        th.join(self._identity_timeout_ms / 1000.0)
        if th.is_alive():
            return _IDENTITY_TIMEOUT  # still running: the coroutine body blocked; leave the daemon thread, fail open
        if "e" in box:
            raise box["e"]
        return box.get("v")

    def mode(self):
        return "observe" if not self._allow_block else (self._console_mode or self._local_mode)

    def _block_room(self, k, until):
        if k in self._blocked or len(self._blocked) < self._max_sources:
            return True
        t = self._now()
        while self._heap:
            r, key = self._heap[0]
            if self._blocked.get(key) != r:
                heapq.heappop(self._heap)
                continue
            if r <= t or r < until:
                heapq.heappop(self._heap)
                del self._blocked[key]
                return True
            return False
        return False

    def _block_ip(self, ip, ms):
        k = source_key(ip)
        if not k or ms <= 0:
            return
        until = self._now() + ms
        if self._blocked.get(k, 0) >= until:
            return
        if not self._block_room(k, until):
            self._on_error(RuntimeError("live guard: block table full of longer blocks; block not added"))
            return
        self._blocked[k] = until
        heapq.heappush(self._heap, (until, k))
        if len(self._heap) > 4 * len(self._blocked) + 1024:
            self._heap = [(u, key) for key, u in self._blocked.items()]
            heapq.heapify(self._heap)

    def is_blocked(self, ip):
        with self._lock:
            return self._is_blocked(ip)

    def _is_blocked(self, ip):
        k = source_key(ip)
        if not k:
            return False
        u = self._blocked.get(k)
        if u is None:
            return False
        if u <= self._now():
            del self._blocked[k]
            return False
        return True

    def is_held(self, ip):
        k = source_key(ip)
        with self._lock:
            h = self._holds.get(k) if k else None
            return h is not None and h > self._now()

    def _purge_holds(self, t):
        while self._holds:
            k = next(iter(self._holds))
            if self._holds[k] > t:
                return
            del self._holds[k]

    def _uncount(self, k):
        w = self._counts.pop(k, None)
        if not w:
            return
        for p in w[3]:
            s = self._nets.get(p)
            if s is None:
                continue
            s.pop(k, None)
            if not s:
                del self._nets[p]

    def _refill(self, t):
        b, rl = self._bucket, self._rl
        if not b["at"]:
            b["tokens"], b["at"] = rl["matches"], t
        if t > b["at"]:
            b["tokens"] = min(rl["matches"], b["tokens"] + ((t - b["at"]) * rl["matches"]) / rl["per_ms"])
            b["at"] = t
        return b["tokens"]

    def _note_match(self, ip):
        keys = source_keys(ip)
        rl = self._rl
        if not rl or not keys:
            return
        t, k = self._now(), keys[0]
        self._purge_holds(t)
        h = self._holds.get(k)
        if h is not None:
            if h > t:
                return
            del self._holds[k]
        w = self._counts.get(k)
        if w:
            del self._counts[k]
            self._counts[k] = w
            for p in w[3]:
                s = self._nets[p]
                del s[k]
                s[k] = None
        else:
            for i in (1, 2):
                s = self._nets.get(keys[i])
                if s and len(s) >= (G["netCap"] if i == 1 else G["wideCap"]):
                    self._uncount(next(iter(s)))
            if len(self._counts) + len(self._holds) >= self._max_sources:
                if not self._counts:
                    self._refill(t)
                    self._bucket["tokens"] = max(0, self._bucket["tokens"] - 1)
                    return
                self._uncount(next(iter(self._counts)))
            w = [t, 0, 0, (keys[1], keys[2])]
            self._counts[k] = w
            for p in w[3]:
                self._nets.setdefault(p, {})[k] = None
        d = t - w[0]
        if d >= 2 * rl["per_ms"]:
            w[1], w[2], w[0] = 0, 0, t
        elif d >= rl["per_ms"]:
            w[1], w[2], w[0] = w[2], 0, w[0] + rl["per_ms"]
        w[2] += 1
        inside = min(1, max(0, 1 - (t - w[0]) / rl["per_ms"]))
        if w[1] * inside + w[2] >= rl["matches"]:
            self._uncount(k)
            self._holds.pop(k, None)
            self._holds[k] = t + rl["hold_ms"]

    def _limited_for(self, ip):
        rl = self._rl
        if not rl:
            return 0
        k = source_key(ip)
        if not k:
            return 0
        t = self._now()
        h = self._holds.get(k)
        if h is not None:
            if h > t:
                return h - t
            del self._holds[k]
        if k in self._counts:
            return 0
        if len(self._holds) < self._max_sources:
            return 0
        self._purge_holds(t)
        if len(self._holds) < self._max_sources:
            return 0
        tokens = self._refill(t)
        return 0 if tokens >= 1 else math.ceil(((1 - tokens) * rl["per_ms"]) / rl["matches"])

    def sources(self):
        with self._lock:
            return {"blocked": len(self._blocked), "held": len(self._holds), "counting": len(self._counts), "networks": len(self._nets),
                    "heapNodes": len(self._heap), "overflowTokens": self._bucket["tokens"]}

    # ---- the decision ------------------------------------------------------------------------------------------
    def decide(self, info, inspect_body=None):
        """decide one request. info = {method, url, headers, ip, body?}. Never raises."""
        try:
            ip = info.get("ip")
            if self._reporter is not None:
                self._fire(self._reporter.tick)
            blocking = self.mode() == "block"
            if blocking:
                with self._lock:
                    if self._is_blocked(ip):
                        # TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook
                        if self._tarpit is not None:
                            return {"respond": dict(R["blocked"]), "rule": None, "tarpit": True}
                        return {"respond": dict(R["blocked"]), "rule": None}
                    wait = self._limited_for(ip)
            else:
                wait = 0
            if wait > 0:
                lim = R["limited"]
                return {"respond": {"status": lim["status"], "text": lim["text"], "headers": {lim["retryAfterHeader"]: str(int(math.ceil(wait / 1000)))}}, "rule": None}
            if self._decoys is not None:
                hit = None
                try:
                    hit = self._decoys.inspect(info)
                except Exception as e:
                    self._on_error(e)
                if hit:
                    try:
                        with self._lock:
                            self._block_ip(ip, self._block_ms)
                    except Exception as e:  # the decoy answer is decided: a bookkeeping error never undoes it
                        self._on_error(e)
                    # on_event sink (built lazily, outside the lock): a decoy touch, ref = the decoy id, ruleId None
                    self._emit(lambda: _with_location(self._ev("decoy_hit", "blocked", info, rule_id=None, ref=hit.get("decoyId"), decoy_kind=hit.get("kind")), hit))
                    if self._reporter is not None and callable(getattr(self._decoys, "report", None)):
                        self._fire(lambda: self._decoys.report(hit.get("decoyId"), _presented(info, hit)))  # local-only mode: nothing is reported
                        # a decoy route hit that also presented a canary is reported as both (W13C row 79): the canary next
                        also = None
                        if hit.get("kind") == "route" and callable(getattr(self._decoys, "canary_of", None)):
                            try:
                                also = self._decoys.canary_of(info)
                            except Exception as e:
                                self._on_error(e)
                        if also and also.get("decoyId"):
                            self._fire(lambda: self._decoys.report(also.get("decoyId"), _presented(info, also)))
                    if blocking:
                        self._contain_for("decoy_route" if hit["kind"] == "route" else "canary_key", info, hit.get("decoyId"), hit["kind"], hit.get("basic") is True)
                    if blocking and self._quarantine_on:
                        self._quarantine_for(info, hit["kind"], hit.get("basic") is True)
                    d = {"respond": dict(R["decoyRoute"] if hit["kind"] == "route" else R["decoyCanary"]), "rule": None}
                    if blocking and self._tarpit is not None and hit["kind"] == "route":
                        d["tarpit"] = True  # TARPIT: decoy routes only, never a canary's 401
                    return d
            # IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list
            # is blocked (block mode) or recorded (observe mode), before the body is parsed. It never sees or records the
            # raw token (only action/method/path/ip + the usual PII-light fields), never rate-limit-counts, never
            # _block_ip()s, and fails OPEN: a throw / timeout in identity_of reaches on_error and the request falls
            # through to the ordinary rule checks, so decide's response is never flipped shut by an identity error. The
            # deny is delivered ONLY via the local on_event sink -- never logged, never over any network (privacy gate
            # G2): the reporter is never called here, so an identity deny stays local by construction.
            if self._identity_deny:
                found = False
                try:
                    raw = self._race_identity(self._identity_of(info))
                    if raw is _IDENTITY_TIMEOUT:
                        self._on_error(RuntimeError("live guard: identityOf unavailable (timed out after %dms, or no free worker slot); failing open" % self._identity_timeout_ms))  # fail open
                    else:
                        found = (bool(self._deny_set) and _identity_hit(raw, self._deny_set)) or (self._identity_list is not None and _identity_hit(raw, self._identity_list))
                except Exception as e:
                    self._on_error(e)
                    found = False
                if found:
                    action = "blocked" if blocking else "observed"
                    self._emit(lambda: self._ev("identity_denied", action, info, rule_id=None, ref=None))
                    if blocking:
                        return {"respond": dict(R["blocked"]), "rule": "identity.denied"}
                    # observe mode: do NOT block; fall through to the ordinary rule checks
            ib = self._inspect_body if inspect_body is None else inspect_body
            # SLAM (with a reporter and trap.slam): a path Xtarwall proved for your org is denied (any mode); a slammed
            # rule blocks even in observe mode. Checked after decoys and the identity deny, before the rules.
            sl = self._active_slams()
            ctx0 = None
            if sl or self._reporter is not None:
                ctx0 = request_context(info, False)
            path = "/"
            if ctx0 is not None:
                path = _NONPRINT.sub("", ctx0.path if ctx0.path.startswith("/") else "/")[:512] or "/"
            sf = []

            def forms():  # once per request, only when a slam needs it
                if not sf:
                    sf.append(slam_request_forms(ctx0.path, self._slam_case, info.get("url")))
                return sf[0]
            if sl:
                # a target a slam cannot read whole (a raw '#', or a raw path past the path cap) is refused while any
                # slam is active: never matched on a cut path, by a path slam or a forced rule (ref None: no one slam
                # proved it)
                cut = slam_unreadable(info.get("url"))
                # an absolute-form target read two ways is refused while a path slam is active
                if not cut and any(s.get("path") for s in sl) and slam_absolute_split(info.get("url")):
                    cut = True
                sp = None if cut else self._slam_path_hit(ctx0, sl, forms)
                if cut or sp is not None:
                    ref = sp["id"] if sp is not None else None
                    self._emit(lambda: self._ev("slam_blocked", "blocked", info, rule_id=None, ref=ref))
                    self._trap_event("slam_blocked", info, report_path(info.get("url"), info.get("url_decoded") is True), ref)
                    return {"respond": dict(R["blocked"]), "rule": None}
            sr = self._slam_rules_for(ctx0, sl, forms) if sl else frozenset()
            if sr and (slam_query_long(info.get("url")) or slam_absolute_split(info.get("url"))):
                # a slammed rule never reads a cut query: a raw query past the query cap is refused (any mode); nor an
                # absolute-form target read two ways (empty authority, '\' in the authority, WHATWG and raw paths differ)
                self._emit(lambda: self._ev("slam_blocked", "blocked", info, rule_id=None, ref=None))
                self._trap_event("slam_blocked", info, report_path(info.get("url"), info.get("url_decoded") is True), None)
                return {"respond": dict(R["blocked"]), "rule": None}
            # a slammed body-reading rule: a body cut at max_body is refused in any mode (the rule would read only its
            # head); the block-mode body refusals apply in observe mode too, even when another rule matched
            slam_body = any(x in sr for x in SLAM_BODY_RULES)
            forced_body = not blocking and slam_body
            rules = self._rules
            # a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are
            rb_all = self._rising_block_ids()
            if self._console_off:
                rules = [x for x in rules if x.id not in self._console_off or x.id in sr or x.id in rb_all]
            forced = False
            r = None
            views = info.get("views") if ib else None
            # RISING block rules (W13U-x5): tried first as a slammed rule is (an earlier rule's observe-only match never
            # hides them); they block in observe mode too, never with allow_block=False
            rb = rb_all if not blocking else frozenset()
            passes = []
            if not blocking and sr:
                passes.append([x for x in self._rules if x.id in sr])
            if rb:
                passes.append([x for x in self._rules if x.id in rb])
            passes.append(rules)
            for pass_rules in passes:
                if isinstance(views, (list, tuple)) and views:
                    # an adapter's body views (adapters.body_views): each runs through the rules whole and on its own,
                    # never joined to another and cut; the first view that matches decides (one block, never counted twice)
                    for v in views:
                        one = dict(info)
                        one["body"] = v
                        r = match_rules(request_context(one, True, self._max_body, whole=True), pass_rules)
                        if r:
                            break
                else:
                    r = match_rules(request_context(info, ib, self._max_body), pass_rules)
                if r:
                    forced = pass_rules is not rules
                    break
            body_cut = False
            if slam_body and ib:
                if isinstance(views, (list, tuple)) and views:
                    # views are read whole, never cut; a view the guard could not write as text (or raw bytes) is unread.
                    # Every view is checked, apart from the match loop (it stops at the first match)
                    for v in views:
                        one = dict(info)
                        one["body"] = v
                        if request_context(one, True, self._max_body, whole=True).truncated:
                            body_cut = True
                            break
                elif info.get("body") is not None:
                    body_cut = request_context(info, True, self._max_body).truncated
                # an adapter's unread mark (past max_read, a content encoding, an unscanned part) or a body read the wrong
                # way is unread whatever the operator's disable toggles say (body.too-large off keeps large uploads
                # working, never a slammed body rule's bypass): refused as guard.js bodyCut does
                if not body_cut and (info.get("unread") or info.get("body") is UNINSPECTABLE or info.get("body_unscanned") is True):
                    body_cut = True  # body_unscanned: a part the scanner could not inspect, with or without strict uploads / views
                # fail_closed_unknown_length on (default off): a body with no Content-Length is unread (guard.js bodyCut)
                if not body_cut and self._fail_closed_unknown_length and (info.get("length_unknown") is True or _unknown_length(info.get("headers"), views if isinstance(views, (list, tuple)) and views else info.get("body"))):
                    body_cut = True  # length_unknown: an adapter saw a Content-Type, no length and no bytes
            if slam_body and not ib:
                # body inspection off: the slammed body rule cannot see a body this request carries (warned once per slam)
                self._slam_ineffective(ctx0, sl, sr)
            refusal = None
            if ib:
                # after every rule, as Express's body parser answers before the JS guard: a body read the wrong way
                # (403), or not read whole (413 / 415, never counted against the source)
                unread = info.get("unread")
                if self._uninspectable_on and info.get("body") is UNINSPECTABLE:
                    refusal = _UNINSPECTABLE_RULE
                elif unread == "too-large" and self._too_large_on:
                    refusal = _TOO_LARGE_RULE
                elif unread == "encoding" and self._encoding_on:
                    refusal = _ENCODING_RULE
                elif unread == "unscanned" and self._strict_uploads and self._unscanned_on:
                    refusal = _UNSCANNED_RULE  # strict uploads: a part the guard could not fully inspect (413 in block mode)
            # an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces
            # (or a body cut at max_body): answered with that refusal, the matched rule kept and reported as observed
            body_refused = None
            if r and not blocking and not forced:
                if forced_body and refusal is not None:
                    body_refused = dict(_UNREAD_RESPONSES.get(refusal.id, R["blocked"]))
                elif body_cut:
                    body_refused = dict(R["blocked"])
            if not r:
                if refusal is not None:
                    r = refusal
                    forced = forced_body  # a slammed body-reading rule: answered as block mode would
                elif body_cut:
                    r = _UNSCANNED_RULE  # the cut body under a slammed body-reading rule: 403 (as guard.js answers it)
                    forced = True
            if not r:
                return {"respond": None, "rule": None}
            if self.local and self._hints and not _hinted:
                _hint_once(r.id, "blocked" if blocking else "observed")
            # on_event sink (built lazily): a rule match (synthetic body.* rules included), ref None, ruleId = the rule id
            action = "blocked" if blocking or forced else "observed"
            # match the JS oracle + Go port: among the synthetic body.* rules, ONLY body.unscanned reaches on_event
            # (body.too-large / body.encoding / body.uninspectable do not); every real rule still emits.
            if r.id not in (TOO_LARGE_ID, ENCODING_ID, UNINSPECTABLE_ID):
                self._emit(lambda: self._ev("rule_match", action, info, rule_id=r.id, ref=None))
                if ctx0 is not None:
                    self._report_event(r.id, action, info, ctx0, path)
                # RISING tags (W13U-x5): one more event per rising rule listing the matched rule, ruleId = the rising id
                for tag in self._rising_tags(r.id):
                    self._emit(lambda tag=tag: self._ev("rule_match", action, info, rule_id=tag, ref=None))
                    if ctx0 is not None:
                        self._report_event(tag, action, info, ctx0, path)
            if body_refused is not None:
                return {"respond": body_refused, "rule": r.id}
            if forced:
                return {"respond": dict(_UNREAD_RESPONSES.get(r.id, R["blocked"])), "rule": r.id}
            if not blocking:
                return {"respond": None, "rule": r.id}
            if r.id in _UNREAD_RESPONSES:
                return {"respond": dict(_UNREAD_RESPONSES[r.id]), "rule": r.id}
            try:
                with self._lock:
                    self._note_match(ip)
            except Exception as e:  # the 403 is decided: a bookkeeping error never lets the request through
                self._on_error(e)
            return {"respond": dict(R["blocked"]), "rule": r.id}
        except Exception as e:
            self._on_error(e)
            return {"respond": None, "rule": None}

    # ---- contain (opt-in, OFF by default) -------------------------------------------------------------------------
    def _contain_for(self, reason, info, decoy_id, kind, basic=False):
        """the contain hooks for the request that ITSELF touched a decoy (never a later request from the blocked
        source). info["request"] (the framework request an adapter puts there), else info, goes to identify()."""
        if self._contain is None or self.mode() != "block":
            return
        try:
            from .contain import contain_for
            contain_for(self._contain, self._on_error, self._now, reason, info, decoy_id, kind, info.get("request"), basic,
                        told=lambda taken: (lambda: self._response_event(info, taken)))
        except Exception as e:  # never changes the answer
            self._on_error(e)

    def _response_event(self, info, taken, expires=None, identity=None):
        """every action the guard took is told to the owner as a response event on on_event (AVAD 0.2 section 6 "an
        owner alert"), only once it SUCCEEDED (a hook that raised or timed out took no action). A quarantine event names
        its own token (the one put on the list) and when the list really lets go."""
        def build():
            ev = self._ev("response", taken, info, None, None)
            if expires is not None:
                ev["expires"] = expires
            if identity is not None:
                ev["identity"] = identity
            return ev
        self._emit(build)

    def _quarantine_for(self, info, kind, basic):
        """QUARANTINE: the keyed hash of THIS request (quarantine_identity) on the shared list, after the same browser
        checks evict uses. Fails open: a raise or a bad shape = nothing added (on_error told)."""
        try:
            from .contain import same_origin_script, browser_marked, _present
            h = info.get("headers")
            canary = kind == "canary"
            if not same_origin_script(h) and not (canary and not basic and not _present(h, "cookie") and not browser_marked(h)):
                return
            r = self._quarantine_identity(info)
            if r is None:
                return
            if hasattr(r, "__await__"):
                try:
                    r.close()
                except Exception:
                    pass
                self._on_error(RuntimeError("live guard: quarantine_identity returned a coroutine; it must return a keyed hash synchronously; nothing quarantined"))
                return
            hv = r.get("hash") if isinstance(r, dict) else None
            ok = (isinstance(r, dict) and isinstance(r.get("kind"), str) and r["kind"] != "" and isinstance(r.get("hash_key_id"), str)
                  and r["hash_key_id"] != "" and isinstance(hv, str) and re.fullmatch(r"[0-9a-f]{64}", hv) is not None)
            if not ok:
                self._on_error(ValueError("live guard: quarantine_identity must return {kind, hash, hash_key_id} with hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential); nothing quarantined"))
                return
            if self._identity_list.add(hv, self._quarantine_s) is not True:
                # the hash is valid here: a refusal means the list is full of live console-order entries
                self._on_error(RuntimeError("live guard: the identity list is full of console-ordered identities; this catch was not quarantined (raise max_entries)"))
                return
            expires = None
            try:
                x = self._identity_list.expires_at(hv) if callable(getattr(self._identity_list, "expires_at", None)) else None
                if isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x):
                    expires = x
            except Exception as e:
                self._on_error(e)
            if expires is None:
                expires = self._now() + self._quarantine_s * 1000
            self._response_event(info, "identity_quarantine", expires, {"kind": r["kind"], "hash": hv, "hash_key_id": r["hash_key_id"]})
        except Exception as e:  # never changes the answer
            self._on_error(e)

    def honey_read(self, ref, info=None, ip=None):
        """your code read a row: when `ref` is one of the decoy guard's honey records, the reader's source is blocked
        (as a decoy hit) and the contain hooks run (when on). info = {"method", "url", "headers", "ip", "request"?};
        a trusted `ip` you pass wins over info["ip"]. Returns {"decoyId": id} or None (not a honey record). Never raises."""
        try:
            rec = getattr(self._decoys, "record_of", None) if self._decoys is not None else None
            did = rec(ref) if callable(rec) else None
            if not isinstance(did, str) or not did:
                return None
            info = dict(info) if isinstance(info, dict) else {}
            if isinstance(ip, str) and _IP_RE.match(ip):
                info["ip"] = ip
            with self._lock:
                self._block_ip(info.get("ip"), self._block_ms)
            if self._reporter is not None and callable(getattr(self._decoys, "report", None)):
                self._fire(lambda: self._decoys.report(did, info))  # local-only mode: nothing is reported
            self._contain_for("honey_record", info, did, "record")
            if self._quarantine_on and self.mode() == "block":
                self._quarantine_for(info, "record", False)
            return {"decoyId": did}
        except Exception as e:
            self._on_error(e)
            return None

    def tarpit(self, cancel=None, source=None, multithread=True):
        """a decision with "tarpit": True (decide() callers on other frameworks, sync): call this before answering.
        One bounded wait; cancel = a threading.Event that ends it early; source = info["ip"] (one wait per source; pass
        it); multithread = False on a single-threaded server (no wait). A sync wait holds a worker: at most 1 at once
        unless you set tarpit max_concurrent yourself. False = no wait (contain off, or no free slot)."""
        if self._tarpit is None:
            return False
        try:
            return self._tarpit.hold(cancel, source, multithread)
        except Exception as e:
            self._on_error(e)
            return False

    async def tarpit_async(self, disconnected=None, source=None):
        """the async form (ASGI): await it before answering; `disconnected` = an awaitable that completes when the
        client hangs up (the wait ends and the slot is freed at once); source = info["ip"] (one wait per source)."""
        if self._tarpit is None:
            if disconnected is not None and hasattr(disconnected, "close"):
                disconnected.close()
            return False
        try:
            return await self._tarpit.hold_async(disconnected, source)
        except Exception as e:  # a cancel (BaseException) still propagates: the request is gone
            self._on_error(e)
            return False

    def contain(self):
        """{"on", "tarpit", "hooks"}: whether contain is on, the tarpit's counters and the hooks' counters."""
        return {"on": self._contain is not None, "tarpit": self._tarpit.stats() if self._tarpit else None,
                "hooks": self._contain.stats() if self._contain else None}

    # ---- ready-made adapters --------------------------------------------------------------------------------------
    def asgi(self, app):
        """ASGI middleware (FastAPI, Starlette, Quart, Django's ASGI, any ASGI app): app = guard.asgi(app)."""
        from .adapters import asgi_middleware
        return asgi_middleware(self, app)

    def wsgi(self, app):
        """WSGI middleware (Flask, Django's WSGI, Bottle, Pyramid, any WSGI app): app.wsgi_app = guard.wsgi(app.wsgi_app)."""
        from .adapters import wsgi_middleware
        return wsgi_middleware(self, app)

    def ip_from(self, peer, xff):
        """the source IP: ip_of(...) when given, else the proxy_hops-th X-Forwarded-For entry from the RIGHT, else the peer."""
        if self.proxy_hops > 0:
            parts = [x.strip() for x in (xff or "").split(",") if x.strip()]
            ip = parts[len(parts) - self.proxy_hops] if len(parts) >= self.proxy_hops else None
            if ip and _IP_RE.match(ip):
                return ip
        return peer


class _SyntheticRule(object):
    __slots__ = ("id", "family", "title")

    def __init__(self, rid, family, title):
        self.id, self.family, self.title = rid, family, title


UNINSPECTABLE_ID = "body.uninspectable"
_UNINSPECTABLE_RULE = _SyntheticRule(UNINSPECTABLE_ID, "evasion",
                                     "a body the guard cannot read the way the app would (a UTF-16 or UTF-32 body, a charset that reads two ways, a multipart field in another transfer encoding)")
TOO_LARGE_ID = "body.too-large"
_TOO_LARGE_RULE = _SyntheticRule(TOO_LARGE_ID, "evasion", "a body past max_read: the rules would never see the rest (413 in block mode)")
ENCODING_ID = "body.encoding"
_ENCODING_RULE = _SyntheticRule(ENCODING_ID, "evasion", "a Content-Encoding the guard cannot undo (only gzip, x-gzip, deflate): 415 in block mode")
UNSCANNED_ID = "body.unscanned"
_UNSCANNED_RULE = _SyntheticRule(UNSCANNED_ID, "evasion",
                                 "a multipart part the guard could not fully inspect (opaque binary): only with strict_uploads on (403 in block mode)")
_UNREAD_RESPONSES = {TOO_LARGE_ID: {"status": 413, "text": "Payload Too Large"},
                     ENCODING_ID: {"status": 415, "text": "Unsupported Media Type"},
                     UNSCANNED_ID: {"status": 403, "text": "Forbidden"}}
MAX_READ_LIMIT = 64 * 1024 * 1024
MAX_UPLOAD = 25 * 1024 * 1024  # max_upload's default


def create_guard(mode="observe", **options):
    """create_guard(mode="observe"|"block", allow_block=True, disable=[], decoys=create_decoy_guard(...),
    block_seconds=600, rate_limit={"matches": 10, "per_seconds": 60, "hold_seconds": 60} | False, inspect_body=True,
    max_body=16384, max_read=102400, max_upload=26214400, proxy_hops=0, ip_of=None, max_sources=50000,
    strict_uploads=False, hints=True, now=None (ms), on_error=None, reporter=None (create_console_reporter(...) from
    the separate xdefend-console package), trap=None ({"slam": True, "case_sensitive_paths": ...} and the contain hooks)).

    strict_uploads (default False): when a multipart body holds a part the guard cannot fully inspect (opaque binary
    bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload through.
    Default off: such a part passes un-scanned and uploads keep working. Does nothing when inspect_body is off."""
    return Guard(mode=mode, **options)


def _reset_hint_for_tests():
    global _hinted
    _hinted = False
