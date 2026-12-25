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


_CONSOLE_OPTIONS = ("console_url", "consoleUrl", "org_id", "orgId", "trip_key", "tripKey", "fetch", "reporter")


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
            raise ValueError("xdefend: %s: the Python guard is local-only (no console reporter yet); leave them out" % ", ".join(given))
        known = {"mode", "allow_block", "allowBlock", "disable", "rules", "decoys", "block_seconds", "blockSeconds", "rate_limit", "rateLimit",
                 "inspect_body", "inspectBody", "max_body", "maxBody", "max_read", "maxRead", "max_upload", "maxUpload", "ip_of", "ipOf", "proxy_hops", "proxyHops", "max_sources", "maxSources",
                 "strict_uploads", "strictUploads", "hints", "now", "on_error", "onError",
                 "on_event", "onEvent", "deny_list", "denyList", "identity_of", "identityOf", "identity_timeout_ms", "identityTimeoutMs",
                 "response_tripwire", "responseTripwire", "contain", "trap"}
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
        self._identity_deny = bool(self._identity_of and self._deny_set)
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
        self.rules = [r.id for r in self._rules]
        # CONTAIN (opt-in, OFF by default; contain.py): the app's own hooks under `trap`, called only with contain=True
        # AND the app's OWN mode "block" AND allow_block not False AND the hook supplied
        from .contain import Contain, Tarpit, HOOKS, _get as _trap_get
        tp = _opt(o, "trap")
        if tp is not None and not isinstance(tp, dict):
            raise ValueError("live guard: trap must be a dict")
        if tp and (tp.get("slam") is not None or tp.get("case_sensitive_paths", tp.get("caseSensitivePaths")) is not None):
            raise ValueError("xdefend: trap.slam: the Python guard is local-only (no console reporter yet); only the contain hooks and tarpit go under trap")
        for h in HOOKS:
            f = _trap_get(tp, h)
            if f is not None and not callable(f):
                raise ValueError("live guard: trap.%s must be a function" % h)
        tcfg = _trap_get(tp, "tarpit")
        wants = bool(tp) and (any(_trap_get(tp, h) is not None for h in HOOKS) or (tcfg is not None and tcfg is not False))
        contain_on = _opt(o, "contain") is True and self._local_mode == "block" and self._allow_block
        self._contain = Contain(tp, self._on_error, self._now) if contain_on and tp else None
        self._tarpit = Tarpit(tcfg, source_key) if contain_on and (tcfg is True or isinstance(tcfg, dict)) else None
        if wants and not contain_on:
            self._on_error(RuntimeError('live guard: contain hooks / tarpit are configured but off (they need contain=True, mode="block" and allow_block not False); nothing will be called'))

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

    def _ev(self, ev_type, action, info, rule_id=None, ref=None, reason=None):
        """one event dict with exactly the minimal, PII-light fields (the same shape, keys and order as guard.js).
        ``reason`` (after ref, as guard.js) is set ONLY on a not_scannable response_tripwire event."""
        method, path, ua = self._ev_request(info)
        ev = {"type": ev_type, "action": action, "ruleId": rule_id, "ref": ref}
        if reason is not None:
            ev["reason"] = reason
        ev.update({"method": method, "path": path, "ip": info.get("ip"), "asn": info.get("asn"),
                   "country": info.get("country"), "userAgent": ua, "timestamp": self._ev_now()})
        return ev

    def _trip_event(self, info, action, count):
        """one response_tripwire event (observed / blocked): ref is the COUNT of distinct markers found, as a string."""
        self._emit(lambda: self._ev("response_tripwire", action, info, None, str(count)))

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
                    self._emit(lambda: self._ev("decoy_hit", "blocked", info, rule_id=None, ref=hit.get("decoyId")))
                    if blocking:
                        self._contain_for("decoy_route" if hit["kind"] == "route" else "canary_key", info, hit.get("decoyId"), hit["kind"], hit.get("basic") is True)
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
            # G2): there is no reporter path in the Python port at all, so this is local by construction.
            if self._identity_deny:
                found = False
                try:
                    raw = self._race_identity(self._identity_of(info))
                    if raw is _IDENTITY_TIMEOUT:
                        self._on_error(RuntimeError("live guard: identityOf unavailable (timed out after %dms, or no free worker slot); failing open" % self._identity_timeout_ms))  # fail open
                    else:
                        found = _identity_hit(raw, self._deny_set)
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
            # on_event sink (built lazily): a rule match (synthetic body.* rules included), ref None, ruleId = the rule id
            action = "blocked" if blocking else "observed"
            # match the JS oracle + Go port: among the synthetic body.* rules, ONLY body.unscanned reaches on_event
            # (body.too-large / body.encoding / body.uninspectable do not); every real rule still emits.
            if r.id not in (TOO_LARGE_ID, ENCODING_ID, UNINSPECTABLE_ID):
                self._emit(lambda: self._ev("rule_match", action, info, rule_id=r.id, ref=None))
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
            contain_for(self._contain, self._on_error, self._now, reason, info, decoy_id, kind, info.get("request"), basic)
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
            self._contain_for("honey_record", info, did, "record")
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
    strict_uploads=False, hints=True, now=None (ms), on_error=None).

    strict_uploads (default False): when a multipart body holds a part the guard cannot fully inspect (opaque binary
    bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload through.
    Default off: such a part passes un-scanned and uploads keep working. Does nothing when inspect_body is off."""
    return Guard(mode=mode, **options)


def _reset_hint_for_tests():
    global _hinted
    _hinted = False
