"""XDefend identity list (Python port of identity-list.js): ONE list of opaque identity tokens shared by every guard you
run (row 55; AVAD 0.2 section 3.3 cross-guard quarantine). Off by default: nothing uses it until you hand the SAME list
to each guard as ``identity_list`` (with that guard's ``identity_of``).

A token is the 64 lower-case hex HMAC-SHA-256 that ``hash_identity`` makes; a raw id, an email or anything else is
refused. The list never holds a raw identity. Bounds: at most ``max_entries`` tokens (the soonest expiry is evicted at
the cap, but never a live console-order entry: when the list is full of those, ``add`` refuses the new local catch and
returns False, so the guard tells on_error), every entry expires, none lives past ``max_ttl_seconds``.

Three sources, kept apart so one never wipes another: ``add`` (a guard that caught an identity on a near-certain decoy
trigger, or your own code), ``apply_signed_order`` (your console's full list; an empty list clears the console's
entries only) and ``load`` (THIS process's own restart cache). The ONLY cross-guard path is your console's signed
order, sequenced per org by issuedAt (one at or below the last applied is a replay): an older order never undoes a newer
one. ``snapshot`` / ``load`` are a local restart cache: ``load`` takes only this list's own origin (give a stable
``origin_id``, unique per worker, to restore after a restart), merges (an empty or older copy erases nothing) and
refuses a generation not above one this list made or loaded. A release keeps a tombstone for max_ttl_seconds.
Fork-safe: a forked child gets a new lock and, unless origin_id was given, a new origin.

Every answer is the one identity-list.js gives (conformance/avad-l2-l3-cases.json). Times are ms since the epoch and
the snapshot wire format is the JavaScript one, so a snapshot moves between ports. Thread-safe (one lock).
"""

import hashlib
import hmac
import json
import math
import os
import re
import threading
import time
import weakref

IDENTITY_LIST_FORMAT = "xdefend-identity-list/1"
IDENTITY_LIST_LIMITS = {
    "max_entries": {"default": 10_000, "min": 1, "max": 100_000},
    "max_ttl_seconds": {"default": 86_400, "min": 60, "max": 604_800},
    "default_ttl_seconds": {"default": 3_600, "min": 1, "max": 604_800},
    "order_skew_seconds": 300,
    "max_order_bytes": 4 * 1024 * 1024,
}
_TOKEN_RE = re.compile(r"[0-9a-f]{64}")
_ORIGIN_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_HEADER_RE = re.compile(r"t=([0-9]{1,12}),v1=([0-9a-f]{64})")
# String.prototype.trim's whitespace set (not Python's str.strip set), so every port reads the same header
_JS_WS = "\t\n\u000b\u000c\r                  　﻿"
_SURROGATE = re.compile("[\ud800-\udfff]")
_LISTS = weakref.WeakSet()  # every list in this process, re-armed in a forked child


def _after_fork_in_child():
    for lst in list(_LISTS):
        lst._after_fork()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def _num(v):
    """a finite number that is not a bool (JavaScript typeof number + Number.isFinite). Total: an int too large for a
    double (JSON.parse makes it Infinity) is not a number, never an OverflowError."""
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        return math.isfinite(v)
    except OverflowError:
        return False


def _count(v):
    """a whole number 0..2**53-1 (Number.isSafeInteger and >= 0); 5.0 counts, as JSON.parse reads it as 5."""
    return _num(v) and float(v).is_integer() and 0 <= v <= 9007199254740991


def _clamp_int(v, d, lo, hi):
    return min(hi, max(lo, math.floor(v))) if _num(v) else d


def is_identity_token(t):
    """True for a token this list accepts: 64 lower-case hex (an HMAC-SHA-256 from hash_identity)."""
    return isinstance(t, str) and _TOKEN_RE.fullmatch(t) is not None


def _is_origin(g):
    return isinstance(g, str) and _ORIGIN_RE.fullmatch(g) is not None


def _utf8(s):
    """the bytes TextEncoder gives (a lone surrogate becomes U+FFFD)."""
    return _SURROGATE.sub("�", s).encode("utf-8")


def _no_constant(name):
    raise ValueError("not JSON: " + name)  # NaN / Infinity: JSON.parse refuses them


def _opt(o, snake, camel):
    v = o.get(snake)
    return o.get(camel) if v is None else v


class IdentityList:
    """Build with create_identity_list(); hand the SAME object to every guard (identity_list=...)."""

    format = IDENTITY_LIST_FORMAT

    def __init__(self, opts=None):
        o = opts if isinstance(opts, dict) else {}
        L = IDENTITY_LIST_LIMITS
        self._max_entries = _clamp_int(_opt(o, "max_entries", "maxEntries"), L["max_entries"]["default"], L["max_entries"]["min"], L["max_entries"]["max"])
        self._max_ttl = _clamp_int(_opt(o, "max_ttl_seconds", "maxTtlSeconds"), L["max_ttl_seconds"]["default"], L["max_ttl_seconds"]["min"], L["max_ttl_seconds"]["max"])
        self._def_ttl = min(self._max_ttl, _clamp_int(_opt(o, "default_ttl_seconds", "defaultTtlSeconds"), L["default_ttl_seconds"]["default"],
                                                      L["default_ttl_seconds"]["min"], L["default_ttl_seconds"]["max"]))
        now = o.get("now")
        self._now = now if callable(now) else (lambda: time.time() * 1000)
        key = _opt(o, "order_key", "orderKey")
        if key is not None and (not isinstance(key, str) or len(key) < 16):
            raise ValueError("identity list: order_key must be a string of at least 16 characters")
        org = _opt(o, "org_id", "orgId")
        if org is not None and (not isinstance(org, str) or not org):
            raise ValueError("identity list: org_id must be a non-empty string")
        origin = _opt(o, "origin_id", "originId")
        if origin is not None and not _is_origin(origin):
            raise ValueError("identity list: origin_id must be 1-64 characters of A-Z a-z 0-9 . _ : -")
        self._order_key, self._org_id = key, org
        self._origin_given = origin is not None
        self.origin = origin if origin is not None else "o-" + os.urandom(8).hex()
        # token -> {"local", "local_at", "order"}; ms (0 = none)
        self._entries = {}
        # token -> [at, until]: a release made here, held max_ttl_seconds (every entry it can block expires by then)
        self._tombs = {}
        self._last_order_at = -math.inf
        self._generation = 0  # the highest snapshot generation this list made or loaded
        self._lock = threading.RLock()
        _LISTS.add(self)

    def _after_fork(self):
        """in a forked child: a new lock (the parent's may have been held by another thread at fork time) and, unless
        origin_id was given, a new origin (each worker its own; an explicit origin_id must be unique per worker)."""
        self._lock = threading.RLock()
        if not self._origin_given:
            self.origin = "o-" + os.urandom(8).hex()

    # ---- internals (call with the lock held) ----
    def _cap_at(self, t):
        return t + self._max_ttl * 1000

    @staticmethod
    def _expiry(e):
        return max(e["local"], e["order"])

    def _purge(self, t):
        for k in list(self._entries):
            e = self._entries[k]
            if e["local"] <= t:
                e["local"], e["local_at"] = 0, 0
            if e["order"] <= t:
                e["order"] = 0
            if self._expiry(e) == 0:
                del self._entries[k]
        for k in [k for k, x in self._tombs.items() if x[1] <= t]:
            del self._tombs[k]

    def _make_room(self, t):
        # expired entries go first, then the one that expires soonest among those with NO live console-order part; a
        # live console-order entry is never evicted (False = no room: the local catch is refused)
        if len(self._entries) < self._max_entries:
            return True
        self._purge(t)
        if len(self._entries) < self._max_entries:
            return True
        worst, w = None, math.inf
        for k, e in self._entries.items():
            if e["order"] > t:
                continue
            x = self._expiry(e)
            if x < w:
                w, worst = x, k
        if worst is None:
            return False
        del self._entries[worst]
        return True

    def _entry(self, token, t):
        e = self._entries.get(token)
        if e is None:
            if not self._make_room(t):
                return None
            e = {"local": 0, "local_at": 0, "order": 0}
            self._entries[token] = e
        return e

    def _ttl_of(self, v):
        return _clamp_int(v, self._def_ttl, 1, self._max_ttl) if _num(v) else self._def_ttl

    def _tomb(self, token, at, until, t):
        old = self._tombs.get(token)
        if old is not None:
            old[0], old[1] = max(old[0], at), max(old[1], until)
            return
        if len(self._tombs) >= self._max_entries:
            for k in [k for k, x in self._tombs.items() if x[1] <= t]:
                del self._tombs[k]
            if len(self._tombs) >= self._max_entries:
                worst, w = None, math.inf
                for k, x in self._tombs.items():
                    if x[1] < w:
                        w, worst = x[1], k
                if worst is not None:
                    del self._tombs[worst]
        self._tombs[token] = [at, until]

    def _honour(self, token, at):
        e = self._entries.get(token)
        if e is None:
            return
        if e["local"] and e["local_at"] <= at:
            e["local"], e["local_at"] = 0, 0
        if self._expiry(e) == 0:
            del self._entries[token]

    def _clear_order(self):
        for k in list(self._entries):
            e = self._entries[k]
            e["order"] = 0
            if self._expiry(e) == 0:
                del self._entries[k]

    # ---- the list ----
    def add(self, token, ttl_seconds=None):
        """put one token on the list for ttl_seconds (default default_ttl_seconds, capped at max_ttl_seconds). False =
        refused. A release (tombstone) of that token stays; the new catch is stamped strictly after it."""
        if not is_identity_token(token):
            return False
        with self._lock:
            t = self._now()
            e = self._entry(token, t)
            if e is None:  # full of live console-order entries: the new local catch is refused, the orders stay
                return False
            d = self._tombs.get(token)
            e["local"] = max(e["local"], t + self._ttl_of(ttl_seconds) * 1000)
            e["local_at"] = max(e["local_at"], t, d[0] + 1 if d is not None else 0)
            return True

    def has(self, token):
        """True while the token is on the list (any source) and not expired. Never raises."""
        if not isinstance(token, str):
            return False
        with self._lock:
            e = self._entries.get(token)
            if e is None:
                return False
            if self._expiry(e) > self._now():
                return True
            del self._entries[token]
            return False

    __contains__ = has

    def expires_at(self, token):
        """when the token comes off the list (ms epoch), or None when it is not on it."""
        if not isinstance(token, str):
            return None
        with self._lock:
            e = self._entries.get(token)
            if e is None:
                return None
            x = self._expiry(e)
            return x if x > self._now() else None

    def remove(self, token):
        """take one token off every source (your one-step release, AVAD section 6) and keep a tombstone for
        max_ttl_seconds: a restart cache made before the release never brings it back. True = it was on the list."""
        if not is_identity_token(token):
            return False
        with self._lock:
            t = self._now()
            e = self._entries.pop(token, None)
            x = self._expiry(e) if e is not None else 0
            self._tomb(token, t, self._cap_at(t), t)
            return x > t

    @property
    def size(self):
        with self._lock:
            self._purge(self._now())
            return len(self._entries)

    def __len__(self):
        return self.size

    def snapshot(self):
        """a LOCAL restart cache of this list, JSON-safe: {format, origin, generation, entries: [{token, expires, at}],
        removed: [{token, at, until}], orderAt, orders: [{token, expires}]} (ms epoch; orderAt = issuedAt of the last
        console order applied, None when none). Each call is numbered above any generation this list made or loaded."""
        with self._lock:
            t = self._now()
            self._purge(t)
            out = [{"token": k, "expires": e["local"], "at": e["local_at"]} for k, e in self._entries.items() if e["local"] > t]
            ords = [{"token": k, "expires": e["order"]} for k, e in self._entries.items() if e["order"] > t]
            gone = [{"token": k, "at": x[0], "until": x[1]} for k, x in self._tombs.items() if x[1] > t]
            for rows in (out, ords, gone):
                rows.sort(key=lambda r: r["token"])
            self._generation += 1
            oa = None if self._last_order_at == -math.inf else self._last_order_at
            return {"format": IDENTITY_LIST_FORMAT, "origin": self.origin, "generation": self._generation, "entries": out,
                    "removed": gone, "orderAt": oa, "orders": ords}

    def load(self, snap):
        """restore this list's OWN snapshot (after a restart: build the list with the same origin_id). Another origin, a
        bad format, a missing generation or one not above every generation this list made or loaded = ValueError,
        nothing changed. It MERGES: nothing held is erased; its releases drop only entries caught at or before them; an
        entry caught at or before a known release is skipped; the console part is taken only when its orderAt is newer
        than the last order applied here (and not more than 300 s ahead). The whole snapshot is validated before
        anything changes. Returns how many entries were taken."""
        if not isinstance(snap, dict) or snap.get("format") != IDENTITY_LIST_FORMAT or not isinstance(snap.get("entries"), list):
            raise ValueError("identity list: load needs a %s snapshot" % IDENTITY_LIST_FORMAT)
        if not _is_origin(snap.get("origin")):
            raise ValueError("identity list: load needs a snapshot with an origin")
        if snap["origin"] != self.origin:
            raise ValueError("identity list: load takes only this list's own snapshot (same origin_id); share across guards with signed console orders")
        removed = snap.get("removed", [])
        if "removed" in snap and not isinstance(removed, list):
            raise ValueError("identity list: snapshot removed must be a list")
        orders = snap.get("orders", [])
        if "orders" in snap and not isinstance(orders, list):
            raise ValueError("identity list: snapshot orders must be a list")
        gen = snap.get("generation")
        if not _count(gen):
            raise ValueError("identity list: snapshot generation must be a whole number")
        order_at = snap.get("orderAt")
        if order_at is not None and not _count(order_at):
            raise ValueError("identity list: snapshot orderAt must be a whole number or null")
        with self._lock:
            if gen <= self._generation:
                raise ValueError("identity list: snapshot is not newer than one this list already made or loaded")
            t = self._now()
            skew = IDENTITY_LIST_LIMITS["order_skew_seconds"] * 1000
            gone, take, ords = [], [], []
            for r in removed[:self._max_entries]:
                if not isinstance(r, dict) or not is_identity_token(r.get("token")) or not _num(r.get("at")) or not _num(r.get("until")):
                    continue
                if r["until"] <= t or r["at"] > t:  # dated after now: skipped, never clamped (never removes a later catch)
                    continue
                gone.append((r["token"], r["at"], min(r["until"], self._cap_at(t))))
            for x in snap["entries"][:self._max_entries]:
                if not isinstance(x, dict) or not is_identity_token(x.get("token")) or not _num(x.get("expires")) or x["expires"] <= t:
                    continue
                if not _num(x.get("at")) or x["at"] > t + skew:
                    continue
                take.append((x["token"], min(x["expires"], self._cap_at(t)), x["at"]))
            newer = order_at is not None and order_at > self._last_order_at and order_at <= math.floor(t / 1000) + IDENTITY_LIST_LIMITS["order_skew_seconds"]
            if newer:
                for x in orders[:self._max_entries]:
                    if not isinstance(x, dict) or not is_identity_token(x.get("token")) or not _num(x.get("expires")) or x["expires"] <= t:
                        continue
                    d = self._tombs.get(x["token"])
                    if d is not None and int(order_at) * 1000 <= d[0]:
                        continue  # released here after that order was issued (seconds vs ms): stale
                    ords.append((x["token"], min(x["expires"], self._cap_at(t))))
            # validated: now mutate
            self._generation = int(gen)
            for token, at, until in gone:
                self._tomb(token, at, until, t)
                self._honour(token, at)
            n = 0
            for token, exp, at in take:
                d = self._tombs.get(token)
                if d is not None and at <= d[0]:
                    continue  # caught before a release we know of: stale
                e = self._entry(token, t)
                if e is None:  # full of live console-order entries: a cached local catch never evicts one
                    continue
                e["local"], e["local_at"] = max(e["local"], exp), max(e["local_at"], at)
                n += 1
            if newer:
                self._clear_order()
                for token, exp in ords:
                    e = self._entry(token, t)
                    if e is not None:
                        e["order"] = max(e["order"], exp)
                self._last_order_at = int(order_at)
            return n

    def apply_signed_order(self, raw_body, header):
        """apply your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the
        header "t=<unix s>,v1=<hex HMAC-SHA-256(order_key, t + '.' + raw_body)>". Returns {"ok": True, "applied": n} or
        {"ok": False, "reason": ...}; never raises; on any failure the list is unchanged. The signed order is your
        console's word: it is applied even over a local release (tombstone)."""
        try:
            if not isinstance(self._order_key, str) or not isinstance(self._org_id, str):
                return {"ok": False, "reason": "not_configured"}
            mx = IDENTITY_LIST_LIMITS["max_order_bytes"]
            if not isinstance(raw_body, str) or len(raw_body) > mx or len(_utf8(raw_body)) > mx:
                return {"ok": False, "reason": "bad_body"}
            m = _HEADER_RE.fullmatch(header.strip(_JS_WS) if isinstance(header, str) else "")
            if not m:
                return {"ok": False, "reason": "bad_signature"}
            ts = int(m.group(1))
            with self._lock:
                now_s = math.floor(self._now() / 1000)
            if abs(now_s - ts) > IDENTITY_LIST_LIMITS["order_skew_seconds"]:
                return {"ok": False, "reason": "stale"}
            want = hmac.new(_utf8(self._order_key), _utf8(m.group(1) + "." + raw_body), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, m.group(2)):
                return {"ok": False, "reason": "bad_signature"}
            try:
                j = json.loads(raw_body, parse_constant=_no_constant)
            except (ValueError, RecursionError):
                return {"ok": False, "reason": "bad_body"}
            if not isinstance(j, dict) or j.get("orgId") != self._org_id or not isinstance(j.get("orgId"), str):
                return {"ok": False, "reason": "wrong_org"}
            ia = j.get("issuedAt")
            if not _num(ia) or not float(ia).is_integer() or ia != ts:
                return {"ok": False, "reason": "bad_body"}
            with self._lock:
                if ia <= self._last_order_at:
                    return {"ok": False, "reason": "replay"}
                ids = j.get("identities")
                if not isinstance(ids, list):
                    return {"ok": False, "reason": "bad_body"}
                t = self._now()
                take = [(x["token"], self._ttl_of(x.get("ttlSeconds"))) for x in ids[:self._max_entries]
                        if isinstance(x, dict) and is_identity_token(x.get("token"))]
                for k in list(self._entries):
                    e = self._entries[k]
                    e["order"] = 0
                    if self._expiry(e) == 0:
                        del self._entries[k]
                for token, ttl in take:
                    e = self._entry(token, t)
                    if e is not None:
                        e["order"] = max(e["order"], t + ttl * 1000)
                self._last_order_at = ts
                # AUTO-SEC-W13M 18 (REVIEW-XD-PR130): the distinct tokens actually on the list, never a duplicate twice
                applied = sum(1 for k in dict.fromkeys(k for k, _ in take) if (self._entries.get(k) or {}).get("order", 0) > t)
                return {"ok": True, "applied": applied}
        except Exception:
            return {"ok": False, "reason": "error"}


def create_identity_list(opts=None, **kw):
    """Build one shared list. opts (or keywords): max_entries, max_ttl_seconds, default_ttl_seconds, org_id + order_key
    (only for apply_signed_order: the key that signs your console's orders, never the report key), origin_id (this
    list's provenance id; random by default), now (ms since the epoch, tests). camelCase keys are accepted too."""
    o = dict(opts) if isinstance(opts, dict) else {}
    o.update(kw)
    return IdentityList(o)
