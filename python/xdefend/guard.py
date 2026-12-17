"""The XDefend in-app guard, ported from guard.js: local-only (no reporter, no console, no network code).

Every request is checked in your own process against the rules (rules.py). One guard is safe to share between threads
(threaded WSGI servers, Django under ASGI, free-threaded Python): its tables sit behind one lock, held only for the
table work, never while a rule runs. In "observe" mode (the default) a match
lets the request through and records the rule; in "block" mode it is answered 403, a source that keeps matching gets
429 for a while, and a source that touched one of your decoys gets 403 for block_seconds. Any error inside the guard
lets the request through (fail open; on_error is told). Nothing ever leaves the process.
"""

import heapq
import math
import re
import sys
import threading
import time

from .rules import SPEC, RULES, match_rules, request_context
from .adapters import UNINSPECTABLE

G = SPEC["guard"]
R = G["responses"]
HINT = SPEC["hint"]
_IP_RE = re.compile(r"[0-9a-fA-F:.]{2,45}\Z")
_V4 = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}\Z")
_MAPPED = re.compile(r"::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z")
_TAIL = re.compile(r":([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z")
_HEXG = re.compile(r"[0-9a-f]{1,4}\Z")
_ZEROS = re.compile(r"0+\Z")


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


_CONSOLE_OPTIONS = ("console_url", "consoleUrl", "org_id", "orgId", "trip_key", "tripKey", "fetch", "reporter", "trap")


def _opt(o, snake, camel=None):
    if snake in o:
        return o[snake]
    return o.get(camel) if camel else None


class Guard(object):
    """create_guard(...) returns one. decide(info) -> {"respond": None | {status, text, headers?}, "rule": id | None}."""

    def __init__(self, **o):
        given = [k for k in _CONSOLE_OPTIONS if o.get(k) is not None]
        if given:
            raise ValueError("xdefend: %s: the Python guard is local-only (no console reporter yet); leave them out" % ", ".join(given))
        known = {"mode", "allow_block", "allowBlock", "disable", "rules", "decoys", "block_seconds", "blockSeconds", "rate_limit", "rateLimit",
                 "inspect_body", "inspectBody", "max_body", "maxBody", "max_read", "maxRead", "max_upload", "maxUpload", "ip_of", "ipOf", "proxy_hops", "proxyHops", "max_sources", "maxSources",
                 "strict_uploads", "strictUploads", "hints", "now", "on_error", "onError"}
        unknown = [k for k in o if k not in known]
        if unknown:
            raise TypeError("xdefend: unknown option(s): " + ", ".join(sorted(unknown)))
        self.local = True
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
        self.rules = [r.id for r in self._rules]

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

    def mode(self):
        return "observe" if not self._allow_block else self._local_mode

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
            blocking = self.mode() == "block"
            if blocking:
                with self._lock:
                    if self._is_blocked(ip):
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
                    return {"respond": dict(R["decoyRoute"] if hit["kind"] == "route" else R["decoyCanary"]), "rule": None}
            ib = self._inspect_body if inspect_body is None else inspect_body
            views = info.get("views") if ib else None
            if isinstance(views, (list, tuple)) and views:
                # an adapter's body views (adapters.body_views): each runs through the rules whole and on its own,
                # never joined to another and cut; the first view that matches decides (one block, never counted twice)
                r = None
                for v in views:
                    one = dict(info)
                    one["body"] = v
                    r = match_rules(request_context(one, True, self._max_body, whole=True), self._rules)
                    if r:
                        break
            else:
                r = match_rules(request_context(info, ib, self._max_body), self._rules)
            if not r and ib:
                # after every rule, as Express's body parser answers before the JS guard: a body read the wrong way
                # (403), or not read whole (413 / 415, never counted against the source)
                unread = info.get("unread")
                if self._uninspectable_on and info.get("body") is UNINSPECTABLE:
                    r = _UNINSPECTABLE_RULE
                elif unread == "too-large" and self._too_large_on:
                    r = _TOO_LARGE_RULE
                elif unread == "encoding" and self._encoding_on:
                    r = _ENCODING_RULE
                elif unread == "unscanned" and self._strict_uploads and self._unscanned_on:
                    r = _UNSCANNED_RULE  # strict uploads: a part the guard could not fully inspect (413 in block mode)
            if not r:
                return {"respond": None, "rule": None}
            if self._hints and not _hinted:
                _hint_once(r.id, "blocked" if blocking else "observed")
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
                                 "a multipart part the guard could not fully inspect (opaque binary): only with strict_uploads on (413 in block mode)")
_UNREAD_RESPONSES = {TOO_LARGE_ID: {"status": 413, "text": "Payload Too Large"},
                     ENCODING_ID: {"status": 415, "text": "Unsupported Media Type"},
                     UNSCANNED_ID: {"status": 413, "text": "Payload Too Large"}}
MAX_READ_LIMIT = 64 * 1024 * 1024
MAX_UPLOAD = 25 * 1024 * 1024  # max_upload's default


def create_guard(mode="observe", **options):
    """create_guard(mode="observe"|"block", allow_block=True, disable=[], decoys=create_decoy_guard(...),
    block_seconds=600, rate_limit={"matches": 10, "per_seconds": 60, "hold_seconds": 60} | False, inspect_body=True,
    max_body=16384, max_read=102400, max_upload=26214400, proxy_hops=0, ip_of=None, max_sources=50000,
    strict_uploads=False, hints=True, now=None (ms), on_error=None).

    strict_uploads (default False): when a multipart body holds a part the guard cannot fully inspect (opaque binary
    bytes it does not decode), refuse it in block mode (413, rule body.unscanned) instead of letting the upload through.
    Default off: such a part passes un-scanned and uploads keep working. Does nothing when inspect_body is off."""
    return Guard(mode=mode, **options)


def _reset_hint_for_tests():
    global _hinted
    _hinted = False
