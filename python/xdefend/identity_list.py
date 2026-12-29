"""XDefend identity list (Python port of identity-list.js): ONE list of opaque identity tokens shared by every guard you
run (row 55; AVAD 0.2 section 3.3 cross-guard quarantine). Off by default: nothing uses it until you hand the SAME list
to each guard as ``identity_list`` (with that guard's ``identity_of``).

A token is the 64 lower-case hex HMAC-SHA-256 that ``hash_identity`` makes; a raw id, an email or anything else is
refused. The list never holds a raw identity. Bounds: at most ``max_entries`` tokens (the soonest expiry is evicted at
the cap), every entry expires, none lives past ``max_ttl_seconds``.

Three sources, kept apart so one never wipes another: ``add`` (a guard that caught an identity on a near-certain decoy
trigger, or your own code), ``load`` (a snapshot another process exported: the cross-process share through your own
storage; one slot per origin) and ``apply_signed_order`` (your console's full list; an empty list clears the console's
entries only). A snapshot carries only the exporting list's OWN catches (with its origin and catch time) plus its own
releases (tombstones): a removed identity never comes back from another guard's stale copy.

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

IDENTITY_LIST_FORMAT = "xdefend-identity-list/1"
IDENTITY_LIST_LIMITS = {
    "max_entries": {"default": 10_000, "min": 1, "max": 100_000},
    "max_ttl_seconds": {"default": 86_400, "min": 60, "max": 604_800},
    "default_ttl_seconds": {"default": 3_600, "min": 1, "max": 604_800},
    "order_skew_seconds": 300,
    "max_peers": 64,
    "max_order_bytes": 4 * 1024 * 1024,
}
_TOKEN_RE = re.compile(r"[0-9a-f]{64}")
_ORIGIN_RE = re.compile(r"[A-Za-z0-9._:-]{1,64}")
_HEADER_RE = re.compile(r"t=([0-9]{1,12}),v1=([0-9a-f]{64})")
# String.prototype.trim's whitespace set (not Python's str.strip set), so every port reads the same header
_JS_WS = "\t\n\u000b\u000c\r                  　﻿"
_SURROGATE = re.compile("[\ud800-\udfff]")


def _num(v):
    """a finite number that is not a bool (JavaScript typeof number + Number.isFinite)."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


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
        self.origin = origin if origin is not None else "o-" + os.urandom(8).hex()
        # token -> {"local", "local_at", "order", "snap": {origin: (exp, at)}}; ms (0 = none)
        self._entries = {}
        # token -> [at, until, own]: a release seen here (own) or in a loaded snapshot; only own ones are exported
        self._tombs = {}
        self._peers = {}  # origin -> last load time (ms), at most max_peers
        self._last_order_at = -math.inf
        self._lock = threading.RLock()

    # ---- internals (call with the lock held) ----
    def _cap_at(self, t):
        return t + self._max_ttl * 1000

    @staticmethod
    def _expiry(e):
        x = max(e["local"], e["order"])
        for exp, _at in e["snap"].values():
            if exp > x:
                x = exp
        return x

    def _purge(self, t):
        for k in list(self._entries):
            e = self._entries[k]
            if e["local"] <= t:
                e["local"], e["local_at"] = 0, 0
            if e["order"] <= t:
                e["order"] = 0
            for g in [g for g, s in e["snap"].items() if s[0] <= t]:
                del e["snap"][g]
            if self._expiry(e) == 0:
                del self._entries[k]
        for k in [k for k, x in self._tombs.items() if x[1] <= t]:
            del self._tombs[k]

    def _make_room(self, t):
        if len(self._entries) < self._max_entries:
            return
        self._purge(t)
        if len(self._entries) < self._max_entries:
            return
        worst, w = None, math.inf
        for k, e in self._entries.items():
            x = self._expiry(e)
            if x < w:
                w, worst = x, k
        if worst is not None:
            del self._entries[worst]

    def _entry(self, token, t):
        e = self._entries.get(token)
        if e is None:
            self._make_room(t)
            e = {"local": 0, "local_at": 0, "order": 0, "snap": {}}
            self._entries[token] = e
        return e

    def _ttl_of(self, v):
        return _clamp_int(v, self._def_ttl, 1, self._max_ttl) if _num(v) else self._def_ttl

    def _tomb(self, token, at, until, own, t):
        old = self._tombs.get(token)
        if old is not None:
            old[0], old[1], old[2] = max(old[0], at), max(old[1], until), old[2] or own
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
        self._tombs[token] = [at, until, own]

    def _honour(self, token, at):
        e = self._entries.get(token)
        if e is None:
            return
        if e["local"] and e["local_at"] <= at:
            e["local"], e["local_at"] = 0, 0
        for g in [g for g, s in e["snap"].items() if s[1] <= at]:
            del e["snap"][g]
        if self._expiry(e) == 0:
            del self._entries[token]

    def _clear_peer(self, g):
        for k in list(self._entries):
            e = self._entries[k]
            if e["snap"].pop(g, None) is not None and self._expiry(e) == 0:
                del self._entries[k]

    # ---- the list ----
    def add(self, token, ttl_seconds=None):
        """put one token on the list for ttl_seconds (default default_ttl_seconds, capped at max_ttl_seconds). False =
        refused. A fresh catch here is new evidence: it clears a release (tombstone) of that token."""
        if not is_identity_token(token):
            return False
        with self._lock:
            t = self._now()
            e = self._entry(token, t)
            e["local"] = max(e["local"], t + self._ttl_of(ttl_seconds) * 1000)
            e["local_at"] = t
            self._tombs.pop(token, None)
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
        """take one token off every source (your one-step release, AVAD section 6) and keep a bounded tombstone until
        the removed entry would have expired (at most max_ttl_seconds): exported in snapshot(), honoured by load().
        True = it was on the list."""
        if not is_identity_token(token):
            return False
        with self._lock:
            t = self._now()
            e = self._entries.pop(token, None)
            x = self._expiry(e) if e is not None else 0
            until = min(x if x > t else self._cap_at(t), self._cap_at(t))
            self._tomb(token, t, until, True, t)
            return x > t

    @property
    def size(self):
        with self._lock:
            self._purge(self._now())
            return len(self._entries)

    def __len__(self):
        return self.size

    def snapshot(self):
        """this list's OWN catches for another process, JSON-safe: {format, origin, entries: [{token, expires, at}],
        removed: [{token, at, until}]} (ms epoch). Loaded entries and console orders are never exported."""
        with self._lock:
            t = self._now()
            self._purge(t)
            out = [{"token": k, "expires": e["local"], "at": e["local_at"]} for k, e in self._entries.items() if e["local"] > t]
            gone = [{"token": k, "at": x[0], "until": x[1]} for k, x in self._tombs.items() if x[2] and x[1] > t]
            out.sort(key=lambda r: r["token"])
            gone.sort(key=lambda r: r["token"])
            return {"format": IDENTITY_LIST_FORMAT, "origin": self.origin, "entries": out, "removed": gone}

    def load(self, snap):
        """take another process's snapshot: it REPLACES what this list holds from that snapshot's origin (other origins,
        your own catches and console orders stay). Its releases are honoured first; an entry caught at or before a known
        release of the same token is skipped. Bad format or origin = ValueError (nothing changed); a bad entry is
        skipped; expiries are capped at now + max_ttl_seconds. Returns how many entries were taken."""
        if not isinstance(snap, dict) or snap.get("format") != IDENTITY_LIST_FORMAT or not isinstance(snap.get("entries"), list):
            raise ValueError("identity list: load needs a %s snapshot" % IDENTITY_LIST_FORMAT)
        if not _is_origin(snap.get("origin")):
            raise ValueError("identity list: load needs a snapshot with an origin")
        removed = snap.get("removed", [])
        if "removed" in snap and not isinstance(removed, list):
            raise ValueError("identity list: snapshot removed must be a list")
        g = snap["origin"]
        with self._lock:
            t = self._now()
            skew = IDENTITY_LIST_LIMITS["order_skew_seconds"] * 1000
            for r in removed[:self._max_entries]:
                if not isinstance(r, dict) or not is_identity_token(r.get("token")) or not _num(r.get("at")) or not _num(r.get("until")):
                    continue
                if r["until"] <= t or r["at"] > t + skew:
                    continue
                self._tomb(r["token"], r["at"], min(r["until"], self._cap_at(t)), False, t)
                self._honour(r["token"], r["at"])
            take = []
            for x in snap["entries"][:self._max_entries]:
                if not isinstance(x, dict) or not is_identity_token(x.get("token")) or not _num(x.get("expires")) or x["expires"] <= t:
                    continue
                if not _num(x.get("at")) or x["at"] > t + skew:
                    continue
                d = self._tombs.get(x["token"])
                if d is not None and d[1] > t and x["at"] <= d[0]:
                    continue  # caught before a release we know of: stale
                take.append((x["token"], min(x["expires"], self._cap_at(t)), x["at"]))
            self._clear_peer(g)
            if g not in self._peers and len(self._peers) >= IDENTITY_LIST_LIMITS["max_peers"]:
                old, w = None, math.inf
                for k, at in self._peers.items():
                    if at < w:
                        w, old = at, k
                if old is not None:
                    del self._peers[old]
                    self._clear_peer(old)
            self._peers.pop(g, None)
            self._peers[g] = t
            for token, exp, at in take:
                self._entry(token, t)["snap"][g] = (exp, at)
            return len(take)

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
                    e["order"] = max(e["order"], t + ttl * 1000)
                self._last_order_at = ts
                return {"ok": True, "applied": len(take)}
        except Exception:
            return {"ok": False, "reason": "error"}


def create_identity_list(opts=None, **kw):
    """Build one shared list. opts (or keywords): max_entries, max_ttl_seconds, default_ttl_seconds, org_id + order_key
    (only for apply_signed_order: the key that signs your console's orders, never the report key), origin_id (this
    list's provenance id; random by default), now (ms since the epoch, tests). camelCase keys are accepted too."""
    o = dict(opts) if isinstance(opts, dict) else {}
    o.update(kw)
    return IdentityList(o)
