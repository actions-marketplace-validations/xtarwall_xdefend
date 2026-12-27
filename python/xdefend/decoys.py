"""The XDefend decoy guard, ported from client.js: decoy routes, canary keys and honey records, local-only.

A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request presenting one of YOUR canary
keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls record_read(ref, info) when it
reads one of YOUR honey records. Pass the decoy guard to create_guard(decoys=...) and the live guard answers decoy
touches and (in block mode) blocks the source for block_seconds. Nothing is ever sent anywhere.
"""

import hashlib
import os
import re
import threading
import weakref

from .rules import SPEC, PATTERNS, atob, header_of, js_trim, absolute_path_search, is_absolute_target

_D = SPEC["decoys"]
_WS = SPEC["patterns"]["wsRun"]["portable"][:-1]  # JS whitespace, one character
_BEARER = re.compile(r"((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))" + _WS + r"+([^\n\r\u2028\u2029]+)\Z")
_BASIC = re.compile(r"[bB][aA][sS][iI][cC]" + _WS + r"+([A-Za-z0-9+/=]+)\Z")
del PATTERNS


def canary_sha256(value):
    """sha256 hex of a string (use it once to turn a planted canary value into the hash you configure)."""
    return hashlib.sha256(str(value).encode("utf-8", "surrogatepass")).hexdigest()


_RAW_PARAM = re.compile(r";|%(?:25)*3b", re.I)  # a raw or encoded ';' (guard.py cut_raw_params)


def _path_only(url):
    s = url if isinstance(url, str) and url else "/"
    if is_absolute_target(s):
        p = re.split(r"[?#]", absolute_path_search(s), maxsplit=1)[0]
    else:
        p = re.split(r"[?#]", s, maxsplit=1)[0]
    return p or "/"


def _credentials_of(headers, names, raw=None):
    """the credentials in each named header: the value the guard was given (Node-style, repeats joined with ", ") AND
    every raw value of a repeated header (info["raw_headers"], kept by the ASGI adapter): Starlette's headers.get()
    hands the app the FIRST value, so "x-api-key: <canary>" sent twice is still the canary. Each is (value, basic):
    basic = it came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)."""
    out = []
    values = []
    for n in names:
        values.append(header_of(headers, n) if headers else "")
        if isinstance(raw, dict):
            r = raw.get(n.lower())
            values.extend(r if isinstance(r, (list, tuple)) else [])
    for v in values:
        if not isinstance(v, str) or len(v) == 0 or len(v) > 4096:
            continue
        m = _BEARER.match(v)
        if m:
            out.append((js_trim(m.group(2)), False))
            continue
        b = _BASIC.match(v)
        if b:
            try:
                parts = atob(b.group(1)).split(":")
                out.extend([(parts[0], True), (":".join(parts[1:]), True)])
            except ValueError:
                pass
            continue
        out.append((js_trim(v), False))
    return [x for x in out if len(x[0]) > 0]



# every live decoy guard: a forked child gets a fresh lock (a request thread that held it at the fork is gone there)
_LIVE = weakref.WeakSet()


def _after_fork_in_child():  # pragma: no cover - runs in the forked child (tested through os.fork)
    for d in list(_LIVE):
        try:
            d._lock = threading.Lock()
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)

class DecoyGuard(object):
    def __init__(self, routes=None, canaries=None, records=None, credential_headers=None, block_seconds=0, now=None, on_error=None, **o):
        given = [k for k in ("report_url", "reportUrl", "org_id", "orgId", "trip_key", "tripKey", "fetch") if o.get(k) is not None]
        if given:
            raise ValueError("xdefend: %s belong to the console plug-in: pass reporter=create_decoy_reporter(report_url=..., org_id=..., trip_key=...) from xdefend_console (pip install xdefend-console), or leave them out to answer decoys locally" % ", ".join(given))
        reporter = o.pop("reporter", None)
        if reporter is not None and not callable(getattr(reporter, "trip", None)):
            raise ValueError("decoy guard: reporter must be create_decoy_reporter(...) (an object with trip)")
        self._reporter = reporter
        if o:
            raise TypeError("xdefend: unknown option(s): " + ", ".join(sorted(o)))
        self._routes = {r["path"]: r["decoyId"] for r in (routes or [])}
        self._canaries = {str(c["sha256"]).lower(): c["decoyId"] for c in (canaries or [])}
        self._records = {str(r["ref"]): r["decoyId"] for r in (records or [])}
        self._cred_headers = list(credential_headers or _D["credentialHeaders"])
        try:
            bs = float(block_seconds or 0)
        except Exception:
            bs = 0
        self._block_ms = max(0, min(bs if bs == bs else 0, _D["blockSecondsMax"])) * 1000
        self._now = now if callable(now) else None
        self._on_error = on_error if callable(on_error) else (lambda e: None)
        self._blocked = {}
        self._lock = threading.Lock()  # one decoy guard may be shared between threads
        _LIVE.add(self)

    def _t(self):
        if self._now:
            return self._now()
        import time
        return time.time() * 1000

    def inspect(self, info):
        """{"decoyId", "kind": "route"|"canary"} or None; a canary that came in HTTP Basic credentials also has
        "basic": True (contain then never evicts or isolates for it unless the request is a same-origin script)."""
        p = _path_only(info.get("path") if info.get("path") is not None else info.get("url"))
        r = self._routes.get(p)
        if r is None and len(p) > 1 and p.endswith("/"):
            r = self._routes.get(p[:-1])
        # each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
        c = "/".join(_RAW_PARAM.split(seg, 1)[0] for seg in p.split("/"))
        if r is None and c != p:
            r = self._routes.get(c)
            if r is None and len(c) > 1 and c.endswith("/"):
                r = self._routes.get(c[:-1])
        if r is not None:
            return {"decoyId": r, "kind": "route"}
        if self._canaries:
            for c, basic in _credentials_of(info.get("headers"), self._cred_headers, info.get("raw_headers")):
                d = self._canaries.get(canary_sha256(c))
                if d:
                    return {"decoyId": d, "kind": "canary", "basic": True} if basic else {"decoyId": d, "kind": "canary"}
        return None

    def is_blocked(self, ip):
        if not ip or not self._block_ms:
            return False
        with self._lock:
            until = self._blocked.get(ip)
            if until is None:
                return False
            if until <= self._t():
                self._blocked.pop(ip, None)
                return False
            return True

    def report(self, decoy_id, info=None):
        """one touch: blocks the source locally (block_seconds), then hands it to the reporter, which queues it and
        returns at once (a background sender signs and sends it). Returns 0: no status is awaited on the caller's thread."""
        try:
            self._report_local(decoy_id, info)
        finally:
            if self._reporter is not None:
                try:
                    self._reporter.trip(decoy_id, info or {})
                except Exception as e:  # fail open: a reporter that raises never reaches the caller
                    self._on_error(e)
        return 0

    def _report_local(self, decoy_id, info=None):
        info = info or {}
        ip = info.get("ip")
        if ip and self._block_ms:
            with self._lock:
                if len(self._blocked) >= _D["blockTableMax"] and ip not in self._blocked:
                    # a full table drops the block that ends soonest (client.js; never a wipe)
                    self._blocked.pop(min(self._blocked, key=self._blocked.get), None)
                self._blocked[ip] = self._t() + self._block_ms
        return 0

    def record_of(self, ref):
        """the decoy id of a honey record (None when ref is not one); records nothing (Guard.honey_read uses it)."""
        return self._records.get(str(ref)) or None

    def record_read(self, ref, info=None):
        """call when your code reads a row; True (and a touch) when ref is one of your honey records."""
        d = self._records.get(str(ref))
        if not d:
            return False
        self.report(d, info or {})
        return True


def create_decoy_guard(**options):
    """create_decoy_guard(routes=[{"decoyId", "path"}], canaries=[{"decoyId", "sha256"}], records=[{"decoyId", "ref"}],
    credential_headers=["authorization", "x-api-key"], block_seconds=0, now=None (ms), on_error=None)."""
    return DecoyGuard(**options)
