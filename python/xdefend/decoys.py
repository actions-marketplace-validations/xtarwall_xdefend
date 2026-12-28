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


# WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was stolen
# from. A closed list, the same as client.js CANARY_LOCATIONS (docs/CANARY-LOCATIONS.md): anything else is refused when
# the decoy guard is built. guard.py and avad.py keep their own copies (tests/test_canary_location.py keeps them equal).
CANARY_LOCATIONS = ("env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret")
# real vendor key shapes a canary must never imitate (client.js VENDOR_KEY_PREFIXES, exactly)
VENDOR_KEY_PREFIXES = ("sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_")
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,15}")


def _location_of(c):
    """the canary's location (None = no location), or ValueError naming the allowed values (config time only)."""
    loc = c.get("location")
    if loc is None:
        return None
    if not isinstance(loc, str) or loc not in CANARY_LOCATIONS:  # True is an int, 7 is not a str: both refused
        raise ValueError("decoy guard: canary %s location %s is not one of %s (leave it out for no location)"
                         % (_js_str(str(c.get("decoyId"))), _js_str(loc if isinstance(loc, str) else str(loc)), ", ".join(CANARY_LOCATIONS)))
    return loc


def _js_str(v):
    import json
    return json.dumps(v)


def mint_canaries(locations, prefix=None, id_prefix="canary-", length=32):
    """Mint one DISTINCT canary per location (so one hit names one location). Returns {"plant": [{decoyId, location,
    value}], "canaries": [{decoyId, sha256, location}]}: put each plant value in its place and throw that list away
    (shown once); pass canaries (no values) to create_decoy_guard. prefix is REQUIRED (2-16 characters, a letter first,
    then letters, digits, _ or -) and never a real vendor key shape; length = random base62 characters (16 to 128)."""
    if not isinstance(locations, (list, tuple)) or len(locations) == 0:
        raise ValueError("mint_canaries: locations must be a non-empty list")
    if not isinstance(prefix, str) or _PREFIX_RE.fullmatch(prefix) is None:
        raise ValueError("mint_canaries: prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)")
    lower = prefix.lower()
    vendor = next((v for v in VENDOR_KEY_PREFIXES if lower.startswith(v)), None)
    if vendor:
        raise ValueError("mint_canaries: prefix %s looks like a real vendor key (%s); use a prefix of your own" % (_js_str(prefix), vendor))
    id_prefix = "canary-" if id_prefix is None else str(id_prefix)
    if isinstance(length, bool) or not isinstance(length, int) or length < 16 or length > 128:
        raise ValueError("mint_canaries: length must be an integer from 16 to 128")
    seen, plant, canaries = set(), [], []
    for location in locations:
        if not isinstance(location, str) or location not in CANARY_LOCATIONS:
            raise ValueError("mint_canaries: location %s is not one of %s" % (_js_str(location if isinstance(location, str) else str(location)), ", ".join(CANARY_LOCATIONS)))
        if location in seen:
            raise ValueError("mint_canaries: location %s is listed twice (one canary per location)" % location)
        seen.add(location)
        # rejection sampling: 62 does not divide 256, so bytes >= 248 are drawn again (no modulo bias)
        out = []
        while len(out) < length:
            for b in os.urandom(length):  # the OS CSPRNG (secrets uses it too)
                if b < 248 and len(out) < length:
                    out.append(_B62[b % 62])
        value = prefix + "".join(out)
        decoy_id = id_prefix + location
        plant.append({"decoyId": decoy_id, "location": location, "value": value})
        canaries.append({"decoyId": decoy_id, "sha256": canary_sha256(value), "location": location})
    return {"plant": plant, "canaries": canaries}


_RAW_PARAM = re.compile(r";|%(?:25)*3b", re.I)  # a raw or encoded ';' (guard.py cut_raw_params)


_UNRESERVED_ESC = re.compile(r"%([0-9A-Fa-f]{2})")
_UNRESERVED = re.compile(r"[A-Za-z0-9\-._~]")


def _unreserved_or_keep(m):
    ch = chr(int(m.group(1), 16))
    return ch if _UNRESERVED.fullmatch(ch) else m.group(0)


def _refuse_non_canonical_route(path):
    """XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the canonical lookup
    would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and message in all 8 ports
    and the front door (conformance/decoy-path-cases.json routeChecks)."""
    import json
    r = str(path)
    # XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
    if r == "/":
        raise ValueError('decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old"')
    c = canonical_decoy_path(r)
    if c != r:
        q = lambda v: json.dumps(v, ensure_ascii=False)
        raise ValueError("decoy guard: route %s is not a plain path: it resolves to %s (dot segments, ';' parameters, repeated '/' and %%XX of unreserved characters are resolved before matching), so requests to %s would be trapped; configure the resolved path itself" % (q(r), q(c), q(c)))


def canonical_decoy_path(p):
    """XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
    replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
    (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
    pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
    %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept."""
    if not p.startswith("/"):
        return p
    out = []
    trailing = False
    for raw in p.split("/")[1:]:
        seg = _UNRESERVED_ESC.sub(_unreserved_or_keep, raw.split(";", 1)[0])
        if seg in ("", "."):
            trailing = True
            continue
        if seg == "..":
            if out:
                out.pop()
            trailing = True
            continue
        out.append(seg)
        trailing = False
    return "/" + "/".join(out) + ("/" if trailing and out else "")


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
    hands the app the FIRST value, so "x-api-key: <canary>" sent twice is still the canary. Each is (value, basic,
    header, scheme): basic = it came in HTTP Basic credentials (a browser caches and resends those on its own, like a
    cookie); header = the lowercase header name it came in; scheme = "bearer" | "token" | "basic" | "plain"."""
    out = []
    values = []
    for n in names:
        h = _ascii_lower(str(n))
        values.append((h, header_of(headers, n) if headers else ""))
        if isinstance(raw, dict):
            r = raw.get(n.lower())
            values.extend((h, x) for x in (r if isinstance(r, (list, tuple)) else []))
    for h, v in values:
        if not isinstance(v, str) or len(v) == 0 or len(v) > 4096:
            continue
        m = _BEARER.match(v)
        if m:
            out.append((js_trim(m.group(2)), False, h, _ascii_lower(m.group(1))))
            continue
        b = _BASIC.match(v)
        if b:
            try:
                parts = atob(b.group(1)).split(":")
                out.extend([(parts[0], True, h, "basic"), (":".join(parts[1:]), True, h, "basic")])
            except ValueError:
                pass
            continue
        out.append((js_trim(v), False, h, "plain"))
    return [x for x in out if len(x[0]) > 0]


def _ascii_lower(s):
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in s)


#: headers a cross-site page can make a browser send without a preflight the app allows (client.js BROWSER_SENDABLE)
_BROWSER_SENDABLE = frozenset(["cookie", "accept", "accept-language", "content-language", "content-type"])


def _presentation_rank(scheme, header):
    """client.js presentationRank: 0 = a header a browser cannot send on its own, 1 = Basic, 2 = cookie / CORS-safelisted;
    the lowest wins, a tie keeps the first match in credential_headers order."""
    return 1 if scheme == "basic" else 2 if header in _BROWSER_SENDABLE else 0


def presented(info, hit):
    """client.js presented(): the report info of a canary hit with the header + scheme that presented it
    (presentedHeader / presentedScheme); a route hit carries none."""
    if not hit or hit.get("kind") != "canary" or not isinstance(hit.get("header"), str):
        return info
    return {**(info or {}), "presentedHeader": hit["header"], "presentedScheme": hit.get("scheme")}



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
        for r in (routes or []):
            _refuse_non_canonical_route(r["path"])
        self._routes = {r["path"]: r["decoyId"] for r in (routes or [])}
        # the same routes by their canonical spelling (XD042), looked up when the exact and the cut path miss
        self._canon = {canonical_decoy_path(r["path"]): r["decoyId"] for r in (routes or [])}
        # sha256 -> (decoyId, location). A location (optional) must be on CANARY_LOCATIONS: refused HERE, at config time;
        # the same sha256 given two different locations (None counts) is refused too (a hit would be ambiguous)
        self._canaries = {}
        for c in (canaries or []):
            key = str(c["sha256"]).lower()
            loc = _location_of(c)
            prev = self._canaries.get(key)
            if prev is not None and prev[1] != loc:
                raise ValueError("decoy guard: canary sha256 %s... is given two different locations (%s, %s): mint one value per location (mint_canaries)"
                                 % (key[:12], prev[1] or "none", loc or "none"))
            self._canaries[key] = (c["decoyId"], loc)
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
        """{"decoyId", "kind": "route"|"canary"} or None; a canary hit also has "header" (lowercase) and "scheme" ("bearer" |
        "token" | "basic" | "plain": pass them on with presented(info, hit) before report(); the live guard does), and one
        that came in HTTP Basic credentials "basic": True (contain then never evicts or isolates for it unless the
        request is a same-origin script)."""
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
        # the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
        if r is None:
            k = canonical_decoy_path(p)
            r = self._canon.get(k)
            if r is None and len(k) > 1 and k.endswith("/"):
                r = self._canon.get(k[:-1])
        if r is not None:
            return {"decoyId": r, "kind": "route"}
        return self.canary_of(info)

    def canary_of(self, info):
        """the canary hit a request presents (the strongest match, inspect()'s fields), whatever its path, or None. The
        live guard asks it for a decoy ROUTE hit (W13C row 79): a route + canary request is reported as both (the route,
        then the canary with presented()), and the answer stays the route's 404."""
        if self._canaries:
            # every presented credential is checked and the strongest match reported (_presentation_rank), so a canary
            # also sent in a header a browser cannot send (x-api-key, Bearer) is never reported as its cookie / Basic copy
            best, best_rank = None, 3
            for c, basic, header, scheme in _credentials_of(info.get("headers"), self._cred_headers, info.get("raw_headers")):
                m = self._canaries.get(canary_sha256(c))
                rank = _presentation_rank(scheme, header) if m and m[0] else 3
                if rank < best_rank:
                    # location only when one was configured: an existing config (no location) gets exactly today's fields
                    best = {"decoyId": m[0], "kind": "canary", "header": header, "scheme": scheme}
                    if basic:
                        best["basic"] = True
                    if m[1] is not None:
                        best["location"] = m[1]
                    best_rank = rank
            if best:
                return best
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
    """create_decoy_guard(routes=[{"decoyId", "path"}], canaries=[{"decoyId", "sha256", "location"?}], records=[{"decoyId", "ref"}],
    credential_headers=["authorization", "x-api-key"], block_seconds=0, now=None (ms), on_error=None)."""
    return DecoyGuard(**options)
