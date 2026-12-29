"""Xtarwall console plug-in for the XDefend Python guard, ported from console/console.js: the ONLY part of XDefend for
Python that talks to the network, kept in its own distribution (xdefend-console) so the guard itself (xdefend) has no
network code at all. Pure Python 3.9+, standard library only (hmac, hashlib, urllib).

Two reporters, each passed into the guard that uses it (dependency injection):
  create_console_reporter(console_url=, org_id=, trip_key=)  ->  create_guard(reporter=...)
    - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path without
      query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
    - every pull_seconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
    - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
      the exact body, inside +-5 minutes, with the key derived from your trip key), it names your org; each field it
      carries (mode, toggles, block list, slam list) applies only when not older (signed time) than the newest answer
      that carried that field, and a pull answer with an older field asks for one early re-pull (1 s); anything else is
      ignored. The guard then bounds what it applies (mode, toggles, block list, and the optional slam list,
      passed through untouched: only a guard created with trap={"slam": True} applies it; this plug-in never creates one).
    - trap(kind, info): each slam action the guard hands over (rule_slammed / slam_blocked) becomes a minimal signed
      event POSTed to <console>/api/defend/trap; at most 256 waiting, each retried at most 3 times with the same event id.
    - it never sits in the request path: every call queues work for a background sender (started on first use, and
      again after a fork), every send has a timeout (timeout_ms), at most max_in_flight run at once, repeats of one
      (rule, action, source) within coalesce_ms ride along as one event with a count (the source is the guard's source
      key: an IPv6 address by its /64, IPv4-mapped as IPv4; at most 5,000 sources waiting, at most 312 of them from one
      IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32), every source string is capped (ip 64, country 8,
      user agent 512, method 16, path 512), and a 429 / 5xx / unreachable console is retried at most 3 times with the
      same event id, then dropped (on_error). Events and trap events share max_in_flight - 1 slots (one FIFO, a
      finishing post hands its slot to the next); the pull keeps the last slot, so a flood of events never delays a
      policy update (with max_in_flight 1 the pull goes to the head of the FIFO). Events dropped at a cap reach
      on_error at most once a second with a count, never on the request thread.
  create_decoy_reporter(report_url=, org_id=, trip_key=)     ->  create_decoy_guard(reporter=...)
    - each decoy touch becomes a signed report (ids, time, IP / ASN / country / user agent / method / path; no query
      string, never a body) POSTed to report_url; a 429 / 5xx / unreachable answer is retried with backoff, re-signed
      each time with the same trip id: every attempt has a timeout (timeout_ms, default 5 s), at most 4 retries within
      about 20 seconds, at most 100 reports waiting to retry and 256 outstanding (queued + in flight + retrying) at
      once, the last 16 only for a network with none open; past that the report is dropped and on_error is called. A
      touch sent without a coalescing window (the window table full) is rate-bounded: 2 a second per IPv4 /24 | IPv6
      /48 (burst 4), 10 a second per IPv4 /16 | IPv6 /32 (burst 20) and 50 a second in all (burst 50), plus 10 a
      second (burst 10) kept for a quiet network's first touch (quiet: its /16 | /32 quiet too; at most 1 a second
      per /16 | /32); past that it is dropped (counted, on_error). Source strings are capped as above.
It never contacts the source of a request or anyone else: the only traffic is to the console URL you configure, with
no environment proxy and no redirect followed. The trip key stays on your server.
"""

import base64
import collections
import hashlib
import hmac
import json
import os
import random
import re
import socket
import threading
import time
import uuid
import heapq
import io
import weakref
import http.client
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from xdefend import source_keys

from . import trip_release as _trip_release
from xdefend.rules import lenient_decode, is_absolute_target, absolute_path_search

__all__ = ["create_console_reporter", "create_decoy_reporter", "DEFEND_KEY_CONTEXT", "DEFEND_SIGNATURE_HEADER",
           "DECOY_SIGNATURE_HEADER"]
__version__ = "0.1.0"

#: the live-defense key: HMAC-SHA256(trip key, DEFEND_KEY_CONTEXT); every event, pull, trap and answer is signed with it.
DEFEND_KEY_CONTEXT = "dh-defend-v1"
#: "t=<unix seconds>,v1=<hex HMAC-SHA256(key, '<t>.<body>')>" on events, pulls, traps and answers.
DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature"
#: the header on decoy reports: "t=<unix seconds>,v1=<hex HMAC-SHA256(trip key, '<t>.<body>')>".
DECOY_SIGNATURE_HEADER = "x-xtarwall-signature"
TOLERANCE_S = 300
MAX_ANSWER = 1000000
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_SIG = re.compile(r"t=(\d{1,12}),v1=([0-9a-f]{64})\Z")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
# retry waits are multiplied by this (tests shrink it; the computed waits, budgets and caps are the JS ones)
_DELAY_SCALE = 1.0
_sleep = time.sleep  # how a trip-release 429 retry waits (tests replace it)
#: string caps on every source field before it is serialised (events, traps and decoy touches alike)
_CAPS = {"ip": 64, "country": 8, "userAgent": 512, "method": 16, "path": 512}
#: coalescing table: at most this many (rule, action, source) entries waiting, and at most _NET_SHARE of them from one
#: network (IPv4 /24, IPv6 /48; addresses that are not IPs share one bucket), so one network can never fill the table
MAX_SOURCES = 5000
_NET_SHARE = MAX_SOURCES // 16
#: and at most this many from one wide network (IPv4 /16, IPv6 /32): many /48s of one /32 cannot fill the table either
_WIDE_SHARE = 500
#: decoy touches outstanding at once (queued + in flight + waiting to retry); past it a touch is dropped (on_error)
MAX_DECOY_OUTSTANDING = 256
#: decoy touches outstanding from one IPv4 /24 | IPv6 /48 (1/16 of the total) and one /16 | /32 (1/10)
DECOY_NET_OPEN, DECOY_WIDE_OPEN = MAX_DECOY_OUTSTANDING // 16, MAX_DECOY_OUTSTANDING // 10
#: the last DECOY_QUIET_SLOTS outstanding slots take only a touch from a network with none open
DECOY_QUIET_SLOTS = 16
# touches sent without a window (the window table or a network's share of it full): token buckets (rate per second,
# burst) per IPv4 /24 | IPv6 /48, per IPv4 /16 | IPv6 /32 (checked first: rotating /24s or /48s inside one wide network
# share it), in all, and a reserve for a quiet network's first touch (no window, none open, no recent uncoalesced
# touch, in its /24 | /48 AND its /16 | /32) once the global bucket is empty, of which one /16 | /32 takes at most
# _UNCOALESCED_QUIET_WIDE (1/s: a paced wide network, a touch every ~110 ms from fresh /24s, stays "quiet" but cannot
# drain the reserve; W11B-3); at most _UNCOALESCED_NETS buckets of each kind (a full one is forgotten; past the cap new
# networks share one overflow bucket)
_UNCOALESCED_NET, _UNCOALESCED_WIDE, _UNCOALESCED_ALL, _UNCOALESCED_QUIET, _UNCOALESCED_NETS = (2, 4), (10, 20), (50, 50), (10, 10), 1024
_UNCOALESCED_QUIET_WIDE = (1, 1)

# every live reporter, so a forked child (gunicorn / uwsgi preload) gets fresh locks and empty queues: the parent's
# threads do not exist there, and a lock one of them held at the fork would stay held forever in the child
_LIVE = weakref.WeakSet()


def _after_fork_in_child():  # pragma: no cover - runs in the forked child (tested through os.fork)
    global _DNS_SLOTS, _DNS_PULL_SLOT, _DNS_LOCK, _DNS_INFLIGHT, _DNS_HELD
    _DNS_SLOTS = threading.BoundedSemaphore(_DNS_THREADS)  # the parent's lookup threads do not exist here
    _DNS_PULL_SLOT = threading.BoundedSemaphore(1)
    _DNS_LOCK, _DNS_INFLIGHT, _DNS_HELD = threading.Lock(), {}, {}
    for r in list(_LIVE):
        try:
            r._reset_after_fork()
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def _cap(v, field):
    """a non-empty string cut to its cap; anything else None (left out)."""
    return v[:_CAPS[field]] if isinstance(v, str) and v else None


def _clamp(v, d, lo, hi):
    try:
        n = float(v)
    except (TypeError, ValueError):
        return d
    if v is None or isinstance(v, bool) or n != n or n in (float("inf"), float("-inf")):
        return d
    return max(lo, min(n, hi))


def _b64url(s):
    s = str(s).strip().replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
    except Exception:
        return b""


def _require_secure_url(raw, who, field):
    """https only, except plain http to this machine's loopback names (localhost, 127.0.0.1, [::1]); no user-info."""
    if not isinstance(raw, str) or not re.match(r"https?://[^\s/]+(/\S*)?\Z", raw):
        raise ValueError("%s: %s must be https://<your console>" % (who, field))
    try:
        u = urlsplit(raw)
        host = u.hostname or ""
        user, pw = u.username, u.password
    except ValueError:
        raise ValueError("%s: %s must be https://<your console> (not a valid URL)" % (who, field))
    if user or pw or "@" in u.netloc:
        raise ValueError("%s: %s must not carry a user name or password (user@host)" % (who, field))
    if u.scheme == "https":
        return
    if u.scheme == "http" and host in _LOOPBACK:
        return
    raise ValueError("%s: %s must be https:// (plain http:// is allowed only for localhost, 127.0.0.1 or [::1] in development); got %s://%s" % (who, field, u.scheme, host))


def _iso(ms):
    """JS Date.prototype.toISOString: YYYY-MM-DDTHH:MM:SS.sssZ."""
    ms = int(ms // 1)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ms // 1000)) + ".%03dZ" % (ms % 1000)


def _dumps(obj):
    """JSON.stringify: no spaces, non-ASCII as UTF-8, keys whose value is None (JS undefined) left out by the callers."""
    try:
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate: escape it (still valid JSON, and the signature covers these bytes)
        return json.dumps(obj, separators=(",", ":")).encode("ascii")


def _src(**kv):
    # None = JS undefined (left out); a non-finite number (asn) too, since JSON has no NaN / Infinity; every string
    # field cut to its cap (_CAPS) before serialising
    out = {}
    for k, v in kv.items():
        if v is None or isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            continue
        if k in _CAPS:
            if not isinstance(v, str):
                continue
            v = v[:_CAPS[k]]
        out[k] = v
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # a 3xx is the answer (status), never followed: the signed body goes only to the configured URL


class _DeadlineRaw(io.RawIOBase):
    """the answer's socket, read against ONE deadline for the whole call (JS: AbortSignal.timeout): every receive gets
    only the time left, so a console that drips a byte at a time (status line, headers or body) cannot hold a worker."""

    def __init__(self, sock, raw, deadline):
        self._sock, self._raw, self._deadline = sock, raw, deadline  # raw: the socket's own reader (it keeps the socket open)

    def readable(self):
        return True

    def readinto(self, b):
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("console call deadline passed")
        self._sock.settimeout(left)
        return self._raw.readinto(b)

    def close(self):
        try:
            self._raw.close()
        finally:
            io.RawIOBase.close(self)


# the system resolver (getaddrinfo) takes no timeout: each lookup runs on its own daemon thread and the call waits only
# until the call's deadline. Calls to the same (host, port) share ONE in-flight lookup (a burst of reports and the policy
# pull to a slow but healthy resolver cost one thread, so the pull is never starved by its own events); at most
# _DNS_THREADS lookups at once (a hung resolver holds a slot until it returns) and a call waits for a slot only up to its
# deadline (then unreachable, status 0), so a hung resolver can never pile up threads. A lookup older than _DNS_JOIN_S
# is not joined any more (a new call starts a fresh one when a slot is free), but one (host, port) never holds more than
# _DNS_PER_KEY slots: a name the resolver hangs on (a decoy report_url, say) cannot take the slots the console's own
# host needs for its pull (past the cap a call joins the newest lookup for its name). The policy pull also has one
# reserved slot of its own (_DNS_PULL_SLOT): with every shared slot held (several hung names) it still resolves.
_DNS_THREADS = 4
_DNS_PER_KEY = 2
_DNS_JOIN_S = 30.0
_DNS_SLOTS = threading.BoundedSemaphore(_DNS_THREADS)
_DNS_PULL_SLOT = threading.BoundedSemaphore(1)
_DNS_LOCK = threading.Lock()
_DNS_INFLIGHT = {}  # (host, port) -> newest _Lookup
_DNS_HELD = {}  # (host, port) -> slots its lookups hold


class _Lookup(object):
    __slots__ = ("done", "out", "started")

    def __init__(self):
        self.done, self.out, self.started = threading.Event(), None, time.monotonic()


def _join_or_none(key):
    """under _DNS_LOCK: the in-flight lookup this call should wait on, or None to start one"""
    lk = _DNS_INFLIGHT.get(key)
    if lk is None:
        return None
    if time.monotonic() - lk.started <= _DNS_JOIN_S or _DNS_HELD.get(key, 0) >= _DNS_PER_KEY:
        return lk
    return None


def _resolve(host, port, deadline, pull=False):
    """getaddrinfo(host, port) bounded by the call's deadline (raises TimeoutError past it); shares an in-flight lookup.
    pull = the policy pull: with every shared slot held it waits on its own reserved slot instead."""
    key = (host, port)
    lock, inflight, held = _DNS_LOCK, _DNS_INFLIGHT, _DNS_HELD
    with lock:
        lk = _join_or_none(key)
    if lk is None:
        slots = _DNS_SLOTS
        if pull and slots.acquire(False):
            pass  # a shared slot was free
        else:
            if pull:
                slots = _DNS_PULL_SLOT
            if not slots.acquire(True, max(0.0, deadline - time.monotonic())):
                raise TimeoutError("console call deadline passed (every DNS lookup slot is held)")
        with lock:
            lk = _join_or_none(key)
            if lk is not None:  # another call started this lookup (or hit the cap) while we waited for a slot
                slots.release()
            else:
                lk = _Lookup()
                inflight[key] = lk
                held[key] = held.get(key, 0) + 1

                def look(lk=lk, slots=slots):
                    try:
                        lk.out = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
                    except BaseException as e:  # handed to the callers (or dropped when they gave up)
                        lk.out = e
                    finally:
                        with lock:
                            if inflight.get(key) is lk:
                                del inflight[key]
                            n = held.get(key, 1) - 1
                            if n > 0:
                                held[key] = n
                            else:
                                held.pop(key, None)
                        slots.release()
                        lk.done.set()
                try:
                    threading.Thread(target=look, name="xdefend-console-dns", daemon=True).start()
                except BaseException:
                    del inflight[key]
                    n = held.get(key, 1) - 1
                    if n > 0:
                        held[key] = n
                    else:
                        held.pop(key, None)
                    slots.release()
                    raise
    if not lk.done.wait(max(0.0, deadline - time.monotonic())):
        raise TimeoutError("console call deadline passed (DNS lookup)")
    out = lk.out
    if isinstance(out, BaseException):
        if isinstance(out, OSError):  # each waiter raises its own copy (one exception object, many threads)
            try:
                out = type(out)(*out.args)
            except Exception:  # an OSError subclass with another constructor: raise the shared one
                pass
        raise out
    return out


def _deadline_connect(deadline, pull=False):
    """socket.create_connection with the lookup and every connect attempt inside the call's deadline"""
    def connect(address, timeout=None, source_address=None, *a, **k):
        err = None
        for af, st, proto, _, sa in _resolve(address[0], address[1], deadline, pull):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("console call deadline passed")
            sock = socket.socket(af, st, proto)
            try:
                sock.settimeout(left)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sa)
                sock.settimeout(max(0.001, deadline - time.monotonic()))  # the send; each read sets its own (_DeadlineRaw)
                return sock
            except OSError as e:
                err = e
                sock.close()
        raise err if err is not None else OSError("getaddrinfo returned nothing for %r" % (address[0],))
    return connect


def _deadline_conn(base, deadline, pull=False):
    class _Resp(http.client.HTTPResponse):
        def __init__(self, sock, *a, **k):
            http.client.HTTPResponse.__init__(self, sock, *a, **k)
            self.fp = io.BufferedReader(_DeadlineRaw(sock, self.fp.detach(), deadline))  # nothing read yet

    class _Conn(base):
        response_class = _Resp

        def __init__(self, *a, **k):
            base.__init__(self, *a, **k)
            self._create_connection = _deadline_connect(deadline, pull)  # HTTPS still wraps with server_hostname=self.host
    return _Conn


class _DeadlineHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_deadline_conn(http.client.HTTPConnection, req.xd_deadline, getattr(req, "xd_pull", False)), req)


class _DeadlineHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        kw = {"context": self._context}
        if hasattr(self, "_check_hostname"):  # Python < 3.12 passes it along; 3.12+ dropped it
            kw["check_hostname"] = self._check_hostname
        return self.do_open(_deadline_conn(http.client.HTTPSConnection, req.xd_deadline, getattr(req, "xd_pull", False)), req, **kw)


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTP, _DeadlineHTTPS)


def _urllib_transport(url, headers, body, timeout_s):
    """POST body; returns (status, headers (lower-case names), body bytes or None when declared over 1 MB). Raises on
    no answer (refused, timed out). No environment proxy, no redirect. timeout_s is ONE deadline for the whole call
    (DNS lookup, connect, send and reading the answer), as console.js's AbortSignal.timeout: the system resolver runs on
    a bounded lookup thread the call stops waiting for at the deadline."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    req.xd_deadline = time.monotonic() + timeout_s
    req.xd_pull = urlsplit(url).path.endswith("/api/defend/pull")  # the pull's reserved DNS slot
    try:
        res = _OPENER.open(req, timeout=timeout_s)
    except urllib.error.HTTPError as e:
        raw = b""
        if e.code == 429:  # W13U-x6: a trip-release 429 carries retryAfterSeconds in its body
            try:
                raw = e.read(64001) or b""
            except Exception:
                raw = b""
        try:
            e.close()
        except Exception:
            pass
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, raw
    with res:
        h = {k.lower(): v for k, v in res.headers.items()}
        try:
            declared = int(h.get("content-length", "0") or 0)
        except ValueError:
            declared = 0
        if res.status != 200 or declared > MAX_ANSWER:
            return res.status, h, None
        return res.status, h, res.read(MAX_ANSWER + 1)


class _Sender(object):
    """one background scheduler thread (a heap of due tasks) feeding at most `workers` worker threads. Started on first
    use, and started afresh in a forked child (a pre-forking server: the parent's threads do not exist there)."""

    def __init__(self, workers, on_error):
        self._workers_max = workers
        self._on_error = on_error
        self._lock = threading.Condition()
        self._pid = None

    def _reset_after_fork(self):
        self._lock = threading.Condition()  # the parent's may be held by a thread that does not exist here
        self._pid = None

    def _start(self):
        self._heap, self._seq, self._ready, self._idle, self._workers, self._busy = [], 0, [], 0, 0, 0
        self._work = threading.Condition(self._lock)
        t = threading.Thread(target=self._loop, name="xdefend-console", daemon=True)
        t.start()  # a raise (thread limit) leaves _pid unset: the next submit tries again (the caller's _fire catches)
        self._pid = os.getpid()

    def submit(self, fn, delay_ms=0, front=False):
        """run fn after delay_ms; front (the pull): ahead of every task already due."""
        with self._lock:
            if self._pid != os.getpid():
                self._start()
            if front:
                self._ready.insert(0, fn)
            else:
                self._seq += 1
                heapq.heappush(self._heap, (time.monotonic() + max(0.0, delay_ms) / 1000.0, self._seq, fn))
            self._lock.notify_all()

    def idle(self):
        with self._lock:
            return self._pid != os.getpid() or (not self._heap and not self._ready and self._busy == 0)

    def _loop(self):
        while True:
            spawn = 0
            with self._lock:
                while True:
                    now = time.monotonic()
                    while self._heap and self._heap[0][0] <= now:
                        self._ready.append(heapq.heappop(self._heap)[2])
                    if self._ready:
                        # one worker per ready task, up to the cap: due retries and flushes run side by side (JS: 16 in flight)
                        spawn = max(0, min(len(self._ready) - self._idle, self._workers_max - self._workers))
                        self._workers += spawn
                        self._work.notify(len(self._ready))
                        if spawn:
                            break  # threads start after the lock is released: a submit() never waits on a bootstrap
                    wait = (self._heap[0][0] - now) if self._heap else None
                    self._lock.wait(wait if wait is None else max(wait, 0.001))
            failed = None
            for _ in range(spawn):
                try:
                    threading.Thread(target=self._worker, name="xdefend-console-send", daemon=True).start()
                except Exception as e:  # thread limit: undo the count, tell on_error, try again shortly (never die)
                    failed = e
                    with self._lock:
                        self._workers -= 1
            if failed is not None:
                self._on_error(failed)
                time.sleep(0.5)

    def _worker(self):
        while True:
            with self._lock:
                self._idle += 1
                while not self._ready:
                    self._work.wait()
                self._idle -= 1
                fn = self._ready.pop(0)
                self._busy += 1
            try:
                fn()
            except Exception as e:  # pragma: no cover - every task catches its own
                self._on_error(e)
            finally:
                with self._lock:
                    self._busy -= 1
                    self._lock.notify_all()


class ConsoleReporter(object):
    """create_console_reporter(...) returns one; pass it to create_guard(reporter=...). One reporter per guard."""

    def __init__(self, console_url=None, org_id=None, trip_key=None, pull_seconds=None, timeout_ms=None, max_in_flight=None,
                 coalesce_ms=None, transport=None, now=None, on_error=None, trip_release=None, trip_release_deadline_ms=None, **camel):
        alias = {"consoleUrl": "console_url", "orgId": "org_id", "tripKey": "trip_key", "pullSeconds": "pull_seconds",
                 "timeoutMs": "timeout_ms", "maxInFlight": "max_in_flight", "coalesceMs": "coalesce_ms", "onError": "on_error",
                 "tripRelease": "trip_release", "tripReleaseDeadlineMs": "trip_release_deadline_ms"}
        unknown = [k for k in camel if k not in alias]
        if unknown:
            raise TypeError("console reporter: unknown option(s): " + ", ".join(sorted(unknown)))
        loc = locals()
        o = {v: (camel[k] if loc.get(v) is None and k in camel else loc.get(v)) for k, v in alias.items()}
        _require_secure_url(o["console_url"], "console reporter", "console_url")
        if not isinstance(o["org_id"], str) or not _UUID.match(o["org_id"]):
            raise ValueError("console reporter: org_id must be a UUID")
        trip = _b64url(o["trip_key"]) if isinstance(o["trip_key"], str) else b""
        if len(trip) < 32:
            raise ValueError("console reporter: trip_key must be at least 32 bytes (base64url, from the console)")
        self._org = o["org_id"]
        self._key = hmac.new(trip, DEFEND_KEY_CONTEXT.encode(), hashlib.sha256).digest()
        base = o["console_url"].rstrip("/")
        self._event_url, self._pull_url, self._trap_url = base + "/api/defend/event", base + "/api/defend/pull", base + "/api/defend/trap"
        # W13U-x6: TripBuffer releases, off unless trip_release=True (one in flight at a time)
        self._release_on, self._release_url = o["trip_release"] is True, base + "/api/defend/trip-release"
        self._release_lock = threading.Lock()
        self._release_deadline_s = _clamp(o["trip_release_deadline_ms"], 120000, 100, 600000) / 1000.0
        self._release_count_lock, self._release_out, self._release_out_bytes = threading.Lock(), 0, 0
        self._release_holds = set()  # W13U-x6J: live _ReleaseHold objects (reclaimed past their bound)
        self._pull_ms = _clamp(o["pull_seconds"], 30, 0, 3600) * 1000
        self._timeout_s = _clamp(o["timeout_ms"], 3000, 100, 30000) / 1000.0
        self._max_in_flight = int(_clamp(o["max_in_flight"], 16, 1, 256))
        self._coalesce_ms = _clamp(o["coalesce_ms"], 5000, 0, 60000)
        self._transport = transport if callable(transport) else _urllib_transport
        self._clock = now if callable(now) else (lambda: time.time() * 1000)
        self._last_now = 0.0
        self._user_on_error = o["on_error"] if callable(o["on_error"]) else None
        self._sink = None
        self._lock = threading.RLock()
        self._answer_lock = threading.Lock()  # only around the newest-answer checks + apply (never held with self._lock)
        # per field (mode, disable, block with its blockSeconds, slam): the signed time of the newest answer that carried
        # it; an answer's field older than that is never applied
        self._newest = {}
        self._repulled = self._early_next = False  # one early re-pull per pull cycle after a stale pull answer
        self._entries = {}
        self._nets = {}  # network (/24, /48) -> entries waiting from it (the per-network share)
        self._wides = {}  # wide network (/16, /32) -> entries waiting from it (the wide share)
        self._in_flight = 0  # events and trap events in flight (at most _ev_cap; the pull has its own slot)
        # one slot is kept for the pull when there are two or more; with one, the pull goes to the head of the FIFO
        self._ev_cap = max(1, self._max_in_flight - 1)
        self._waitq = collections.deque()  # work waiting for a slot; a finishing POST hands its slot to the head
        self._drops, self._drop_timer = {}, False  # dropped events since the last report: on_error once a second
        self._last_pull = float("-inf")
        self._pulling = False
        self._traps = 0
        # one worker more than the POSTs that can hold a slot, so timers and the pull never wait behind posts
        self._sender = _Sender(self._max_in_flight + 1, self._on_error)
        _LIVE.add(self)

    def _reset_after_fork(self):
        """in a forked child: fresh locks, empty queues. The parent keeps (and sends) what it had waiting, so the child
        starting empty never reports anything twice; the newest applied answer time stays (the guard's state did too)."""
        self._lock = threading.RLock()
        self._answer_lock = threading.Lock()
        self._entries, self._nets, self._wides = {}, {}, {}
        self._in_flight, self._pulling, self._traps = 0, False, 0
        self._waitq = collections.deque()
        self._drops, self._drop_timer = {}, False
        self._last_pull = float("-inf")
        self._sender._reset_after_fork()

    # ---- helpers ------------------------------------------------------------------------------------------------
    def _now(self):
        try:
            v = float(self._clock())
        except Exception:
            v = float("nan")
        if v == v and v not in (float("inf"), float("-inf")):
            self._last_now = v
        return self._last_now

    def _on_error(self, e):
        f = self._user_on_error or (self._sink or {}).get("on_error")
        if callable(f):
            try:
                f(e)
            except Exception:
                pass

    def _apply_answer(self, status, headers, body, pull=False):
        """verify a console answer (signature over the exact body, inside +-5 minutes, our org); hand the guard each field
        that is not older than the newest answer that carried it. Returns {"stale": a carried field was dropped as older},
        or None when the answer was refused."""
        m = _SIG.match((headers or {}).get(DEFEND_SIGNATURE_HEADER.lower()) or "")
        if not m or body is None:
            return None
        t = int(m.group(1))
        if abs(self._now() / 1000 - t) > TOLERANCE_S:
            return None
        try:
            if int((headers or {}).get("content-length") or 0) > MAX_ANSWER:
                return None  # declared too big: never read
        except ValueError:
            pass
        if len(body) > MAX_ANSWER:
            return None
        mac = hmac.new(self._key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, m.group(2)):
            return None
        try:
            j = json.loads(body.decode("utf-8"))
        except Exception:
            return None
        if not isinstance(j, dict) or j.get("orgId") != self._org:
            return None
        if pull and "rising" not in j:
            j = dict(j, rising=[])  # W13U-x5: a verified PULL answer without `rising` = no rising rules
        with self._answer_lock:
            # per field: never apply a field older than the newest answer that carried it (a replayed or reordered answer
            # inside the window would roll it back); the fields it carries that are not older are applied and advance;
            # the same signed second re-applies (a re-sent answer is idempotent)
            out, stale = {}, False
            for f in ("mode", "disable", "block", "slam", "rising"):
                if f not in j:
                    continue
                if f in self._newest and t < self._newest[f]:
                    stale = True
                    continue
                self._newest[f] = t
                out[f] = j[f]
                if f == "block" and "blockSeconds" in j:
                    out["blockSeconds"] = j["blockSeconds"]
            sink = self._sink
            if sink and out:
                sink["apply"](out)
        return {"stale": stale}

    def _post(self, url, obj, on_answer=None):
        """one signed POST; returns its status (0 = unreachable / timed out). Never raises. on_answer gets what
        _apply_answer returned (pulls: a stale answer asks for an early re-pull)."""
        body = _dumps(obj)
        t = int(self._now() // 1000)
        try:
            mac = hmac.new(self._key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
            status, headers, rbody = self._transport(url, {"content-type": "application/json", DEFEND_SIGNATURE_HEADER: "t=%d,v1=%s" % (t, mac)}, body, self._timeout_s)
            status = int(status)
            if status == 200:
                try:
                    a = self._apply_answer(status, headers, rbody, isinstance(obj, dict) and obj.get("kind") == "pull")
                    if a is not None and on_answer is not None:
                        on_answer(a)
                except Exception as e:
                    self._on_error(e)
            return status
        except Exception as e:
            self._on_error(e)
            return 0

    def trip_release(self, release):
        """W13U-x6: send one TripBuffer release (see trip_release.py). Returns {"releaseId": ...} once the console
        recorded it; raises on every other outcome (RuntimeError; ValueError before sending), so the buffer keeps its
        rows. Off (the default) it raises and sends nothing. W13U-x6F: it returns or raises by a wall-clock deadline
        counted from the call (trip_release_deadline_ms, default 120 s): the queue wait, each attempt (run on its own
        thread, so a transport that never returns cannot hold it), the body read and every 429 backoff; at most
        8 releases and 8,000,000 body bytes outstanding per reporter (past either it raises at once)."""
        if not self._release_on:
            raise RuntimeError("console reporter: trip release is off (set trip_release=True to send TripBuffer releases)")
        # W13U-x6J (AUTO-SEC W13UX6 10): reclaim holds past their bound, lazily here (no timer to depend on), before the caps
        now_ms = self._now()
        with self._release_count_lock:
            for old in [x for x in self._release_holds if now_ms >= x.reclaim_at]:
                old.free_locked()
        b, dropped, path_cut = _trip_release.body(release, self._org, _trip_row_path)
        body = _dumps(b)
        if len(body) > _trip_release.MAX_BYTES:
            raise ValueError("console reporter: trip release refused before sending: too big (%d bytes, at most %d)" % (len(body), _trip_release.MAX_BYTES))
        deadline = time.monotonic() + self._release_deadline_s
        late = RuntimeError("console reporter: trip release not recorded: no answer by the deadline (%d ms)" % int(self._release_deadline_s * 1000))
        with self._release_count_lock:
            if self._release_out + 1 > _trip_release.MAX_OUTSTANDING or self._release_out_bytes + len(body) > _trip_release.MAX_OUTSTANDING_BYTES:
                raise RuntimeError("console reporter: trip release not sent: too many releases outstanding (at most %d and %d bytes)"
                                   % (_trip_release.MAX_OUTSTANDING, _trip_release.MAX_OUTSTANDING_BYTES))
            self._release_out += 1
            self._release_out_bytes += len(body)
            # bound: the deadline + the transport timeout (never past the deadline) + a grace
            hold = _ReleaseHold(self, len(body), now_ms + 1000.0 * (self._release_deadline_s + min(max(self._timeout_s, 15.0), self._release_deadline_s)
                                                                    + _TRIP_RELEASE_HOLD_GRACE_S))
            self._release_holds.add(hold)
        try:
            # the one-in-flight gate is taken by wall clock: a release ahead of us never holds it past our deadline
            if not self._release_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
                raise late
            try:
                out = self._trip_release_send(body, b["bufferId"], deadline, late, hold)
                out["dropped"] = dropped  # W13U-x6G: malformed rows left out
                out["pathCut"] = path_cut  # W13U-x6H: rows whose path cut dropped later segments
                return out
            finally:
                self._release_lock.release()
        finally:
            hold.drop()  # W13U-x6H: the call's hold; a still-running attempt keeps its own

    def _trip_release_send(self, body, buffer_id, deadline, late, hold):
        i = 0
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise late
            t = int(self._now() // 1000)
            mac = hmac.new(self._key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
            h = {"content-type": "application/json", _trip_release.DEFEND_ORG_HEADER: self._org, DEFEND_SIGNATURE_HEADER: "t=%d,v1=%s" % (t, mac)}
            out = {}

            def attempt():
                try:
                    out["r"] = self._transport(self._release_url, h, body, max(0.001, min(max(self._timeout_s, 15.0), left)))
                except BaseException as e:  # noqa: B902 - reported to the caller below
                    out["e"] = e
                finally:
                    hold.drop()  # W13U-x6H: the slot drops only once the transport returned
            th = threading.Thread(target=attempt, name="xdefend-trip-release", daemon=True)
            hold.take()
            try:
                th.start()
            except BaseException:
                hold.drop()
                raise
            th.join(left)  # the transport call returns its body too, so the body read is inside this race
            if th.is_alive():
                raise late
            if "e" in out:
                raise RuntimeError("console reporter: trip release not sent (console unreachable: %s)" % out["e"])
            try:
                status, rh, rb = out["r"]
                status = int(status)
            except Exception as e:
                raise RuntimeError("console reporter: trip release not sent (console unreachable: %s)" % e)
            if status == 200:
                j = self._verified(rh, rb)
                # W13U-x6F (AUTO-SEC W13UX6 1): the signed answer must name the buffer we sent and a release id
                if (j is None or j.get("status") != "recorded" or j.get("bufferId") != buffer_id
                        or not isinstance(j.get("releaseId"), str) or j["releaseId"] == ""):
                    raise RuntimeError("console reporter: trip release answer did not verify (not counted as recorded)")
                return {"releaseId": j["releaseId"]}
            if status == 429 and i < _trip_release.RETRIES:
                i += 1
                wait = _trip_release.retry_after(rh, rb) * _DELAY_SCALE
                if time.monotonic() + wait >= deadline:
                    raise late
                _sleep(wait)
                continue
            if status == 401:
                raise RuntimeError("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console")
            raise RuntimeError("console reporter: trip release not recorded (status %d)" % status)

    def _verified(self, headers, body):
        """a signed answer of ours (dict), or None."""
        m = _SIG.match((headers or {}).get(DEFEND_SIGNATURE_HEADER) or "")
        if not m or body is None or len(body) > MAX_ANSWER or abs(self._now() / 1000 - int(m.group(1))) > TOLERANCE_S:
            return None
        mac = hmac.new(self._key, m.group(1).encode() + b"." + body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, m.group(2)):
            return None
        try:
            j = json.loads(body.decode("utf-8"))
        except Exception:
            return None
        return j if isinstance(j, dict) and j.get("orgId") == self._org else None

    # ---- in-flight slots (events and trap events share them; the pull has its own) --------------------------------
    def _acquire(self, fn, front=False):
        """take a slot for one POST (True), or queue fn to run holding the slot a finishing POST hands over (False)."""
        with self._lock:
            if self._in_flight < self._ev_cap:
                self._in_flight += 1
                return True
            if front:
                self._waitq.appendleft(fn)
            else:
                self._waitq.append(fn)
            return False

    def _release(self):
        """end one POST: its slot goes straight to the oldest waiting work (FIFO hand-off, never a timer re-arm), or back."""
        with self._lock:
            if not self._waitq:
                self._in_flight -= 1
                return
            fn = self._waitq.popleft()
        self._sender.submit(fn)

    def _drop(self, why):
        """(self._lock held) count one dropped event; the first drop of a quiet spell arms one report a second later, so
        a flood reaches on_error at most once a second with a count, never on the request thread."""
        self._drops[why] = self._drops.get(why, 0) + 1
        if not self._drop_timer:
            self._drop_timer = True
            self._sender.submit(self._report_drops, 1000)

    def _report_drops(self):
        with self._lock:
            d, self._drops, self._drop_timer = self._drops, {}, False
        for why in ("too many distinct sources waiting", "too many sources waiting from one network",
                    "too many sources waiting from one wide network", "too many trap events waiting"):
            if d.get(why):
                self._on_error(RuntimeError("console reporter: %s; %d events dropped" % (why, d[why])))

    # ---- events (coalesced per rule, action and source) -----------------------------------------------------------
    def _take(self, e, t):
        """(self._lock held) the next batch of e: the failed one as it was (same event id, count and time), else what is
        pending as a new batch (a new id). Matches that came in during a retry wait go in the batch after it."""
        b = e["retry"]
        if b is not None:
            e["retry"] = None
            e["sentAt"] = t
            return b
        b = {"id": str(uuid.uuid4()), "n": e["pending"], "first": t, "sent": False}
        e["pending"] = 0
        e["sentAt"] = e["firstAt"] = t
        return b

    def _send(self, e, b):
        """post batch b now when a slot is free (the caller claimed e: sending += 1 in the step that took b); with every
        slot taken it waits in e (and e once in the FIFO) until a finishing POST hands its slot over (_send_held). No timer
        re-arms meanwhile: no busy loop with coalesce_ms 0."""
        with self._lock:
            if self._in_flight >= self._ev_cap:
                e["sending"] -= 1  # not sent: unclaimed
                if b["sent"]:
                    e["retry"] = b  # a retry waits as it was
                else:
                    e["pending"] += b["n"]  # never posted: its matches form the next batch
                if not e["waiting"]:
                    e["waiting"] = True
                    self._waitq.append(lambda: self._send_held(e))
                return
            self._in_flight += 1
        self._post_event(e, b)

    def _send_held(self, e):
        """runs holding a slot handed over by _release: sends what e collected while it waited, or passes the slot on."""
        with self._lock:
            e["waiting"] = False
            t = self._now()
            if (e["pending"] <= 0 and e["retry"] is None) or t < e["notBefore"]:
                b = None
            else:
                b = self._take(e, t)
                e["sending"] += 1
        if b is None:
            self._release()
        else:
            self._post_event(e, b)
        self._schedule(e)

    def _post_event(self, e, b):
        """post batch b of e holding a slot, then release it. A retryable failure re-sends b as it was after the JS
        2/4/8 s backoff (same event id: a send that timed out but landed is counted once); an answer resets the retries.
        The end of the send and the retry bookkeeping are one locked step (no other batch of e can start between them)."""
        status = 0
        try:
            i = e["info"]
            status = self._post(self._event_url, {
                "v": 1, "orgId": self._org, "eventId": b["id"], "ruleId": e["ruleId"], "action": e["action"], "count": b["n"],
                "observedAt": _iso(b["first"]),
                "source": _src(ip=i.get("ip") or None, asn=i.get("asn") if isinstance(i.get("asn"), (int, float)) and not isinstance(i.get("asn"), bool) else None,
                               country=i.get("country") or None, userAgent=i.get("userAgent") or None, method=i.get("method") or None, path=i.get("path")),
            })
        finally:
            self._release()
        retry = False
        if status == 429 or status == 0 or status >= 500:
            with self._lock:
                e["sending"] -= 1
                e["retries"] += 1
                retry = e["retries"] <= 3
                if retry:
                    b["sent"] = True
                    e["retry"] = b
                    # notBefore, not a timer: a timer armed meanwhile (or coalesce_ms 0) must not retry early
                    e["notBefore"] = self._now() + 1000 * 2 ** e["retries"] * _DELAY_SCALE
                else:
                    e["retries"] = 0  # the next batch gets its own 3 retries
            if retry:
                self._schedule(e)
            else:
                self._on_error(RuntimeError("console reporter: event not accepted (status %d); %d dropped" % (status, b["n"])))
        else:
            with self._lock:
                e["sending"] -= 1
                e["retries"] = 0  # answered: the next batch gets its own 3 retries
            if status != 200:
                self._on_error(RuntimeError("console reporter: event refused (status %d)" % status))

    def _schedule(self, e, min_ms=0):
        """arm e's timer. Nothing while e is sending or waiting for a slot: one batch of an entry in flight at a time,
        and that send's caller schedules again once it is done."""
        with self._lock:
            if e["timer"] or e["waiting"] or e["sending"]:
                return
            t = self._now()
            wait = max(min_ms * _DELAY_SCALE if min_ms else 0, e["sentAt"] + self._coalesce_ms - t, e["notBefore"] - t, 0)
            e["timer"] = True

        def fire():
            with self._lock:
                e["timer"] = False
            self._flush(e)
        self._sender.submit(fire, wait)

    def _flush(self, e):
        with self._lock:
            if e["sending"] or e["waiting"]:
                return  # one batch of an entry in flight: its caller schedules again when it is done
            if e["pending"] <= 0 and e["retry"] is None:
                if self._entries.get(e["k"]) is e:
                    del self._entries[e["k"]]
                    for tab, k in ((self._nets, e["net"]), (self._wides, e["wide"])):
                        left = tab.get(k, 1) - 1
                        if left > 0:
                            tab[k] = left
                        else:
                            tab.pop(k, None)
                return
            t = self._now()
            if t < e["notBefore"]:
                b = None  # a timer armed before a failed send fired early: keep the retry backoff
            else:
                b = self._take(e, t)
                e["sending"] += 1  # claimed in the step that took b
        if b is not None:
            self._send(e, b)
        self._schedule(e)

    def event(self, rule_id, action, info):
        """report one match: the first of a (rule, action, source) is sent at once, repeats within coalesce_ms ride
        along later as a count. Queues only; never blocks the caller."""
        if not isinstance(info, dict):
            return None
        # keyed on the guard's source key (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4), never the raw address;
        # two shares: its /24 or /48 (312) and its /16 or /32 (500); every non-IP source is one bucket in both
        keys = source_keys(info.get("ip"))
        net, wide = (keys[1], keys[2]) if keys else ("-", "-")
        k = "%s|%s|%s" % (rule_id, action, keys[0] if keys else "-")
        with self._lock:
            e = self._entries.get(k)
            if e is None:
                if len(self._entries) >= MAX_SOURCES:
                    self._drop("too many distinct sources waiting")
                    return None
                if self._nets.get(net, 0) >= _NET_SHARE:
                    self._drop("too many sources waiting from one network")
                    return None
                if self._wides.get(wide, 0) >= _WIDE_SHARE:
                    self._drop("too many sources waiting from one wide network")
                    return None
                t = self._now()
                e = {"k": k, "net": net, "wide": wide, "ruleId": str(rule_id), "action": str(action), "info": dict(info), "pending": 0,
                     "retries": 0, "retry": None, "timer": True, "waiting": False, "sending": 1, "notBefore": 0.0, "sentAt": t, "firstAt": t}
                self._entries[k] = e
                self._nets[net] = self._nets.get(net, 0) + 1
                self._wides[wide] = self._wides.get(wide, 0) + 1
                b = {"id": str(uuid.uuid4()), "n": 1, "first": t, "sent": False}

                def first():  # e was created claimed (sending 1)
                    self._send(e, b)
                    with self._lock:
                        e["timer"] = False
                    self._schedule(e)  # closes the entry (or flushes what came in meanwhile) after coalesce_ms
                self._sender.submit(first)
                return None
            e["pending"] += 1
        self._schedule(e)
        return None

    # ---- pulls ----------------------------------------------------------------------------------------------------
    def _maybe_pull(self):
        if not self._pull_ms:
            return None
        with self._lock:
            if self._pulling or self._now() - self._last_pull < self._pull_ms:
                return None
            self._last_pull = self._now()
            self._pulling = True
            if self._early_next:
                self._early_next = False  # this is the early re-pull: its own stale answer asks for none
            else:
                self._repulled = False  # a regular cycle may ask for one early re-pull again
        # the pull carries policy updates: never behind events or trap events an attacker can fill the queue with. With
        # max_in_flight > 1 it has its own slot (events and trap events take max_in_flight - 1; _pulling keeps it to
        # one) and goes to the front of the sender; with max_in_flight 1 it takes the slot or the head of the FIFO.
        reserved = self._max_in_flight > 1

        def run():
            try:
                self._post(self._pull_url, {"v": 1, "orgId": self._org, "kind": "pull"}, self._on_pull_answer)
            finally:
                with self._lock:
                    self._pulling = False
                if not reserved:
                    self._release()
        if reserved or self._acquire(run, front=True):
            self._sender.submit(run, front=True)
        return None

    def _on_pull_answer(self, a):
        """a pull answer with a field older than the newest applied (an event answer signed later won the race): pull
        again in 1 s instead of pull_seconds; once per pull cycle (never chained), so a stale console cannot storm."""
        if not a.get("stale"):
            return
        with self._lock:
            if self._repulled:
                return
            self._repulled = self._early_next = True
            self._last_pull = min(self._last_pull, self._now() - self._pull_ms + min(1000, self._pull_ms))

    def tick(self):
        """called by the guard on each request: queues a pull when one is due."""
        return self._maybe_pull()

    def pull(self):
        """pull now, whatever pull_seconds says (a pull already running counts)."""
        if not self._pull_ms:
            # pull_seconds=0: pull() does nothing, as in JS (maybePull returns early on pullMs 0)
            return None
        with self._lock:
            self._last_pull = float("-inf")
        return self._maybe_pull()

    # ---- trap events (slam) ---------------------------------------------------------------------------------------
    def trap(self, kind, info):
        """one signed slam event (rule_slammed / slam_blocked); the same event id on every retry. Queues only."""
        if kind not in ("rule_slammed", "slam_blocked") or not isinstance(info, dict):
            return None

        with self._lock:
            if self._traps >= 256:
                self._drop("too many trap events waiting")
                return None
            self._traps += 1
        asn = info.get("asn")
        ref = info.get("ref")
        body = {"v": 1, "orgId": self._org, "eventId": str(uuid.uuid4()), "kind": kind,
                "ref": ref if isinstance(ref, str) and _UUID.match(ref) else None,
                "count": int(_clamp(info.get("count"), 1, 1, 100000) // 1), "observedAt": _iso(self._now()),
                "source": _src(ip=_cap(info.get("ip"), "ip"), asn=asn if isinstance(asn, (int, float)) and not isinstance(asn, bool) else None,
                               country=_cap(info.get("country"), "country"), userAgent=_cap(info.get("userAgent"), "userAgent"),
                               method=_cap(info.get("method"), "method"), path=_cap(info.get("path"), "path"))}

        def post(i):  # holding a slot
            try:
                status = self._post(self._trap_url, body)
            finally:
                self._release()
            if not (status == 429 or status == 0 or status >= 500):
                if status != 200:
                    self._on_error(RuntimeError("console reporter: trap event refused (status %d)" % status))
            elif i < 3:
                self._sender.submit(lambda: attempt(i + 1), 1000 * 2 ** i * _DELAY_SCALE)
                return
            else:
                self._on_error(RuntimeError("console reporter: trap event not accepted; dropped"))
            with self._lock:
                self._traps -= 1

        def attempt(i):  # a slot like every event (a new one per retry)
            if self._acquire(lambda: post(i)):
                post(i)
        self._sender.submit(lambda: attempt(0))
        return None

    # ---- wiring -----------------------------------------------------------------------------------------------------
    def attach(self, sink):
        """called once by the guard it is passed to; the guard hands over the only way to apply a verified answer."""
        if self._sink is not None:
            raise RuntimeError("console reporter: already attached to a guard (create one reporter per guard)")
        if not isinstance(sink, dict) or not callable(sink.get("apply")):
            raise ValueError("console reporter: attach needs {'apply': ...}")
        self._sink = sink

    def drain(self, timeout=5.0):
        """wait (at most `timeout` seconds) for every report still queued or in flight (tests; a graceful shutdown)."""
        end = time.monotonic() + float(timeout)
        while time.monotonic() < end:
            with self._lock:
                busy = bool(self._entries or self._in_flight or self._waitq or self._pulling or self._traps)
            if not busy and self._sender.idle():
                return True
            time.sleep(0.005)
        return False


def create_console_reporter(**options):
    """create_console_reporter(console_url=, org_id=, trip_key=, pull_seconds=30, timeout_ms=3000, max_in_flight=16,
    coalesce_ms=5000, transport=None, now=None (ms), on_error=None). camelCase names are accepted too.
    transport(url, headers, body, timeout_s) -> (status, headers with lower-case names, body bytes): for tests or your
    own HTTP stack; the default is urllib with no environment proxy and no redirect followed."""
    return ConsoleReporter(**options)


#: a decoy trip's optional request verdict (client/console.js requestMeta, the console's allowlists)
_FETCH_SITES = frozenset(["cross-site", "same-site", "same-origin", "none"])
_FETCH_MODES = frozenset(["cors", "navigate", "no-cors", "same-origin", "websocket"])
_PRESENTED_SCHEMES = frozenset(["basic", "bearer", "token", "plain"])
_PRESENTED_HEADER = re.compile(r"[a-z0-9-]{1,64}")


def _lower_trim(v):
    if not isinstance(v, str):
        return ""
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in v.strip())  # JS trim: Unicode whitespace


def _request_meta(req):
    """the request's Sec-Fetch-Site / Sec-Fetch-Mode (a browser sets them, a page cannot change them) and, for a canary,
    the lowercase header that presented it (req["presentedHeader"]) and its scheme (req["presentedScheme"], only with a
    header; set by the decoy guard). Known values only, trimmed and lower-cased; anything else is left out (the console
    refuses a trip with an unknown value); None when nothing is left."""
    out = {}
    site = _lower_trim(_header_of(req.get("headers"), "sec-fetch-site"))
    mode = _lower_trim(_header_of(req.get("headers"), "sec-fetch-mode"))
    ph, sc = _lower_trim(req.get("presentedHeader")), _lower_trim(req.get("presentedScheme"))
    if site in _FETCH_SITES:
        out["fetchSite"] = site
    if mode in _FETCH_MODES:
        out["fetchMode"] = mode
    if _PRESENTED_HEADER.fullmatch(ph):
        out["presentedHeader"] = ph
        if sc in _PRESENTED_SCHEMES:
            out["presentedScheme"] = sc
    return out or None


def _header_of(headers, name):
    if not headers:
        return None
    try:
        v = headers.get(name)
        if v is None:
            v = headers.get(name.lower())
    except Exception:
        return None
    return v[0] if isinstance(v, (list, tuple)) and v else v


_RAW_PARAM = re.compile(r";|%(?:25)*3b", re.I)  # a raw or encoded ';' (%3B any case, nested %253B ...) in a RAW segment
_NONPRINT = re.compile(r"[^!-~]")


def _path_only(url):
    """the decoy touch's path, built from the RAW request target (xdefend report_path): absolute form resolved, query and
    fragment cut, each raw segment cut at its first raw or encoded ';' BEFORE decoding (only a raw '/' ends a segment, so
    an encoded '/' inside a parameter never reads as a boundary), decoded, any decoded ';' cut too, printable ASCII only:
    a jsessionid or other path parameter never leaves the server ('/a;token=x%2FS3CR3T/.env' is '/a/.env')."""
    s = str(url or "") or "/"
    if is_absolute_target(s):
        try:
            s = absolute_path_search(s)
        except Exception:
            s = "/"
    m = re.search(r"[?#]", s)
    if m:
        s = s[:m.start()]
    if _RAW_PARAM.search(s):
        s = "/".join((seg[:mm.start()] if mm else seg) for seg, mm in ((g, _RAW_PARAM.search(g)) for g in s.split("/")))
    s = "/".join(seg.split(";", 1)[0] for seg in lenient_decode(s).split("/"))
    return _NONPRINT.sub("", s if s.startswith("/") else "/") or "/"


#: W13U-x6J (AUTO-SEC W13UX6 9): after decoding, a trip row's path is cut at its first ';', '?' or '#', also still encoded
#: or nested (%3B, %3F, %23, %253F ...): '/a%3Ftoken=S3CR3T' decodes to a query that would otherwise be kept
#: W13U-x6L (AUTO-SEC W13UX6 11): searched AFTER the printable-ASCII strip; a '%' still left after the one decode cuts too
_TRIP_PATH_CUT = re.compile(r"[;?#%]")
#: W13U-x6J (AUTO-SEC W13UX6 10): a release hold still held this long past its deadline + transport timeout is reclaimed
_TRIP_RELEASE_HOLD_GRACE_S = 5.0


def _trip_row_path(p):
    """W13U-x6H (AUTO-SEC W13UX6 8): (path, cut) for a buffered row's path, the same whatever form it came in (a raw
    request target or an already-decoded path, as the guard matched it): absolute form resolved, query and fragment cut,
    decoded ONCE, then cut from its first ';' (or a still-encoded %3B, %253B ...: a nested parameter never leaves the
    server), printable ASCII only. cut = the cut dropped later segments (counted as pathCut).
    W13U-x6L (AUTO-SEC W13UX6 11): order fixed: right after the one decode every character outside '!'..'~' is stripped,
    THEN the path is cut at its first ';', '?', '#' or still-left '%' (a still-encoded character after one decode is never
    needed in a reported path); nothing is removed after the cut, so '/a%25%003Btoken=S3CR3T' is '/a'."""
    s = p or "/"
    if is_absolute_target(s):
        try:
            s = absolute_path_search(s)
        except Exception:
            s = "/"
    m = re.search(r"[?#]", s)
    if m:
        s = s[:m.start()]
    s = _NONPRINT.sub("", lenient_decode(s))
    m = _TRIP_PATH_CUT.search(s)
    cut = m is not None and "/" in s[m.start():]
    if m:
        s = s[:m.start()]
    return s if s.startswith("/") else "/", cut


class _ReleaseHold(object):
    """W13U-x6H (AUTO-SEC W13UX6 7): one release's outstanding slot (count + body bytes), held by the call and by every
    transport attempt it started; it drops when the last holder lets go, so a caller that gave up at the deadline leaves
    the abandoned attempt holding the slot until the transport returns (late posts never pile up past the caps).
    W13U-x6J (10): bounded: the reporter reclaims it at its next trip_release() once reclaim_at (reporter clock, ms)
    passed; the slot is given back once per hold, so a late return after a reclaim frees nothing twice."""

    def __init__(self, rep, nbytes, reclaim_at):
        self._rep, self._n, self._held, self._lock = rep, nbytes, 1, threading.Lock()
        self.reclaim_at, self._freed = reclaim_at, False

    def free_locked(self):
        """give the slot back (once); the caller holds rep._release_count_lock."""
        if self._freed:
            return
        self._freed = True
        self._rep._release_holds.discard(self)
        self._rep._release_out -= 1
        self._rep._release_out_bytes -= self._n

    def take(self):
        with self._lock:
            self._held += 1

    def drop(self):
        with self._lock:
            self._held -= 1
            last = self._held == 0
        if last:
            with self._rep._release_count_lock:
                self.free_locked()


def _touch_path(req):
    """the raw target (req["url"]) when there is one; else a path the caller gave, or a url an adapter rebuilt from the
    decoded path (req["url_decoded"]), which may already be decoded (an encoded '/' inside a parameter cannot be told
    from a boundary): everything from its first ';' on is cut"""
    u = req.get("url")
    if isinstance(u, str) and u:
        # an adapter that rebuilt the url from the decoded path (url_decoded): cut from its first ';' as a given path
        return _path_only(u.split(";", 1)[0] if req.get("url_decoded") is True else u)
    p = req.get("path")
    return _path_only(str(p if p is not None else "/").split(";", 1)[0])


class DecoyReporter(object):
    """create_decoy_reporter(...) returns one; pass it to create_decoy_guard(reporter=...)."""

    RETRY_BUDGET_MS, RETRY_MAX_WAIT_MS, MAX_WAITING = 20000, 8000, 100

    def __init__(self, report_url=None, org_id=None, trip_key=None, timeout_ms=None, transport=None, now=None, on_error=None,
                 max_retries=None, coalesce_ms=None, **camel):
        alias = {"reportUrl": "report_url", "orgId": "org_id", "tripKey": "trip_key", "timeoutMs": "timeout_ms", "onError": "on_error",
                 "maxRetries": "max_retries", "coalesceMs": "coalesce_ms"}
        unknown = [k for k in camel if k not in alias]
        if unknown:
            raise TypeError("decoy reporter: unknown option(s): " + ", ".join(sorted(unknown)))
        loc = locals()
        o = {v: (camel[k] if loc.get(v) is None and k in camel else loc.get(v)) for k, v in alias.items()}
        if not isinstance(o["report_url"], str) or not re.match(r"https?://", o["report_url"]):
            raise ValueError("decoy reporter: report_url is required")
        _require_secure_url(o["report_url"], "decoy reporter", "report_url")
        if not isinstance(o["org_id"], str) or not _UUID.match(o["org_id"]):
            raise ValueError("decoy reporter: org_id is required")
        key = _b64url(o["trip_key"] or "")
        if len(key) < 32:
            raise ValueError("decoy reporter: trip_key is required (base64url, from the mint response)")
        self._url, self._org, self._key = o["report_url"], o["org_id"], key
        self._transport = transport if callable(transport) else _urllib_transport
        self._now = now if callable(now) else (lambda: time.time() * 1000)
        self._user_on_error = o["on_error"] if callable(o["on_error"]) else None
        self._timeout_s = _clamp(o["timeout_ms"], 5000, 100, 30000) / 1000.0
        mr = o["max_retries"]
        self._max_retries = max(0, min(mr if isinstance(mr, int) and not isinstance(mr, bool) else 4, 4))
        self._coalesce_ms = _clamp(o["coalesce_ms"], 5000, 0, 60000)
        self._lock = threading.Lock()
        self._sender = _Sender(16, self._on_error)
        self._reset_state()
        _LIVE.add(self)

    def _reset_state(self):
        self._waiting = 0
        self._open = 0  # outstanding: queued + in flight + waiting to retry (at most MAX_DECOY_OUTSTANDING)
        # (decoy, source key) -> its window [until, net, wide]; per-network counts of the windows and of the outstanding
        self._wins, self._win_net, self._win_wide, self._open_net, self._open_wide = {}, {}, {}, {}, {}
        self._next_sweep = float("-inf")
        self._drops, self._drop_timer = {}, False
        # token buckets [tokens, at] for touches sent without a window (refilled from now())
        self._all_b, self._quiet_b, self._net_b = [float(_UNCOALESCED_ALL[1]), float("-inf")], [float(_UNCOALESCED_QUIET[1]), float("-inf")], {}
        self._wide_b, self._quiet_wide_b = {}, {}

    def _reset_after_fork(self):
        """in a forked child: a fresh lock, no outstanding reports, windows or drop counts (the parent still sends its own)."""
        self._lock = threading.Lock()
        self._reset_state()
        self._sender._reset_after_fork()

    # every lock-held helper below runs under self._lock
    @staticmethod
    def _inc(m, k):
        m[k] = m.get(k, 0) + 1

    @staticmethod
    def _dec(m, k):
        n = m.get(k, 0) - 1
        if n > 0:
            m[k] = n
        else:
            m.pop(k, None)

    def _forget(self, k, w):
        if self._wins.get(k) is not w:
            return
        del self._wins[k]
        self._dec(self._win_net, w[1])
        self._dec(self._win_wide, w[2])

    def _sweep(self, t):
        for k, w in [kv for kv in self._wins.items() if not t < kv[1][0]]:
            self._forget(k, w)
        self._next_sweep = t + max(self._coalesce_ms / 2.0, 100)

    @staticmethod
    def _refill(b, rb, t):
        rate, burst = rb
        if t > b[1]:
            b[0] = min(float(burst), b[0] + (t - b[1]) / 1000.0 * rate)
            b[1] = t
        return b[0]

    def _bucket_of(self, m, rb, net, t):
        b = m.get(net)
        if b is not None:
            return b
        if len(m) >= _UNCOALESCED_NETS:
            for n, x in list(m.items()):
                if self._refill(x, rb, t) >= rb[1]:
                    del m[n]
        if len(m) >= _UNCOALESCED_NETS:
            net = "*"  # past the cap: new networks share one overflow bucket
        b = m.get(net)
        if b is None:
            b = m[net] = [float(rb[1]), t]
        return b

    def _quiet_in(self, m, rb, open_, wins, net, t):
        """no window, none open and no recent uncoalesced touch in this network (m: its bucket map)"""
        known = m.get(net)
        return open_.get(net, 0) <= 0 and wins.get(net, 0) <= 0 and (known is None or self._refill(known, rb, t) >= rb[1])

    def _uncoalesced_ok(self, net, wide, t):
        """a touch without a window: may it go out now? (takes the tokens only when every check passes)"""
        # quiet only when its wide network is quiet too: rotating /48s (or /24s) inside one /32 (or /16) are not quiet
        quiet = (self._quiet_in(self._net_b, _UNCOALESCED_NET, self._open_net, self._win_net, net, t)
                 and self._quiet_in(self._wide_b, _UNCOALESCED_WIDE, self._open_wide, self._win_wide, wide, t))
        wb = self._bucket_of(self._wide_b, _UNCOALESCED_WIDE, wide, t)
        if self._refill(wb, _UNCOALESCED_WIDE, t) < 1:
            self._drop(self._DROP_WHY[6])
            return False
        nb = self._bucket_of(self._net_b, _UNCOALESCED_NET, net, t)
        if self._refill(nb, _UNCOALESCED_NET, t) < 1:
            self._drop(self._DROP_WHY[4])
            return False
        if self._refill(self._all_b, _UNCOALESCED_ALL, t) >= 1:
            self._all_b[0] -= 1
        elif quiet and self._refill(self._quiet_b, _UNCOALESCED_QUIET, t) >= 1:
            # the reserve's share per wide network: a paced /16 | /32 stays quiet (its wide bucket refills between touches)
            qb = self._bucket_of(self._quiet_wide_b, _UNCOALESCED_QUIET_WIDE, wide, t)
            if self._refill(qb, _UNCOALESCED_QUIET_WIDE, t) < 1:
                self._drop(self._DROP_WHY[5])
                return False
            self._quiet_b[0] -= 1
            qb[0] -= 1
        else:
            self._drop(self._DROP_WHY[5])
            return False
        nb[0] -= 1
        wb[0] -= 1
        return True

    _DROP_WHY = ("too many reports outstanding", "too many reports outstanding from one network",
                 "too many reports outstanding from one wide network", "too many reports waiting to retry",
                 "too many uncoalesced reports from one network", "too many uncoalesced reports",
                 "too many uncoalesced reports from one wide network")

    def _drop(self, why):
        """count one dropped touch; the first drop of a quiet spell arms one report a second later on the sender thread,
        so a flood reaches on_error at most once a second with a count, never on the request thread."""
        self._drops[why] = self._drops.get(why, 0) + 1
        if not self._drop_timer:
            self._drop_timer = True
            self._sender.submit(self._report_drops, 1000)

    def _report_drops(self):
        with self._lock:
            d, self._drops, self._drop_timer = self._drops, {}, False
        for why in self._DROP_WHY:
            if d.get(why):
                self._on_error(RuntimeError("decoy reporter: %s; %d dropped" % (why, d[why])))

    def _on_error(self, e):
        if self._user_on_error:
            try:
                self._user_on_error(e)
            except Exception:
                pass

    def _attempt(self, body):
        """one attempt: signed afresh (a new t), same body and trip id, so the console records the touch once."""
        t = int(float(self._now()) // 1000)
        mac = hmac.new(self._key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
        try:
            status, headers, _ = self._transport(self._url, {"content-type": "application/json", DECOY_SIGNATURE_HEADER: "t=%d,v1=%s" % (t, mac)}, body, self._timeout_s)
            try:
                ra = float((headers or {}).get("retry-after"))
            except (TypeError, ValueError):
                ra = float("nan")
            return int(status), (ra * 1000 if ra == ra and ra >= 0 else None)
        except Exception as e:
            self._on_error(e)
            return 0, None

    def trip(self, decoy_id, req=None):
        """report one touch (signed), in the background; returns None at once (the status reaches no caller)."""
        req = req if isinstance(req, dict) else {}
        keys = source_keys(req.get("ip"))
        net, wide = (keys[1], keys[2]) if keys else ("-", "-")  # every non-IP source one bucket in both shares
        did = "" if decoy_id is None else str(decoy_id)
        k = "%d:%s|%s" % (len(did), did, keys[0]) if keys and self._coalesce_ms > 0 else None  # a non-IP source is never coalesced
        t = float(self._now())
        with self._lock:
            if not t < self._next_sweep:
                self._sweep(t)
            w = None
            if k is not None:
                old = self._wins.get(k)
                if old is not None and t < old[0]:
                    return None  # a repeat inside the window: the console already has this source's touch of this decoy
                if old is not None:
                    self._forget(k, old)
            if self._open >= MAX_DECOY_OUTSTANDING:
                self._drop(self._DROP_WHY[0])
                return None
            # the last slots are kept for a network with none open: a flood cannot take every slot from a quiet network
            if self._open >= MAX_DECOY_OUTSTANDING - DECOY_QUIET_SLOTS and self._open_net.get(net, 0) > 0:
                self._drop(self._DROP_WHY[0])
                return None
            if self._open_net.get(net, 0) >= DECOY_NET_OPEN:
                self._drop(self._DROP_WHY[1])
                return None
            if self._open_wide.get(wide, 0) >= DECOY_WIDE_OPEN:
                self._drop(self._DROP_WHY[2])
                return None
            if k is not None:
                if len(self._wins) >= MAX_SOURCES or self._win_net.get(net, 0) >= _NET_SHARE or self._win_wide.get(wide, 0) >= _WIDE_SHARE:
                    self._sweep(t)
                # the window table (or this network's share of it) full: the touch is sent without coalescing (a flood
                # cannot hide a new source's first touch), rate-bounded per network and in all, with a reserve for a
                # quiet network
                if len(self._wins) < MAX_SOURCES and self._win_net.get(net, 0) < _NET_SHARE and self._win_wide.get(wide, 0) < _WIDE_SHARE:
                    w = [t + self._coalesce_ms, net, wide]
                    self._wins[k] = w
                    self._inc(self._win_net, net)
                    self._inc(self._win_wide, wide)
                elif not self._uncoalesced_ok(net, wide, t):
                    return None
            self._open += 1
            self._inc(self._open_net, net)
            self._inc(self._open_wide, wide)
        sent = [False]

        def finish():
            with self._lock:
                self._open -= 1
                self._dec(self._open_net, net)
                self._dec(self._open_wide, wide)
                if w is not None and not sent[0]:
                    self._forget(k, w)  # an unreachable / dropped report frees its pair (the next touch is sent)
        try:
            body = self._body(decoy_id, req)
        except Exception as e:
            finish()
            self._sender.submit(lambda err=e: self._on_error(err))  # bound now: e is unset after the except block
            return None

        def step(i, spent):
            done = True
            try:
                done = self._step(body, i, spent, step, sent)
            finally:
                if done:
                    finish()
        self._sender.submit(lambda: step(0, 0))
        return None

    def _body(self, decoy_id, req):
        asn = req.get("asn")
        return _dumps({"v": 1, "orgId": self._org, "decoyId": decoy_id, "tripId": str(uuid.uuid4()), "observedAt": _iso(float(self._now())),
                       "source": _src(ip=req.get("ip") or None, asn=asn if isinstance(asn, (int, float)) and not isinstance(asn, bool) else None,
                                      country=req.get("country") or None, userAgent=_header_of(req.get("headers"), "user-agent") or None,
                                      method=req.get("method") or None, path=_touch_path(req)),
                       # the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (left out when empty)
                       **({"request": m} if (m := _request_meta(req)) else {})})

    def _step(self, body, i, spent, step, sent=None):
        """one attempt; True when this report is finished (sent, refused or dropped), False when a retry is queued."""
        status, ra = self._attempt(body)
        retryable = status == 429 or status == 0 or status >= 500
        if sent is not None and not retryable:
            sent[0] = True  # an answer (accepted or refused) keeps the (decoy, source) window
        if retryable and i < self._max_retries:
            backoff = min(1000 * 2 ** i, self.RETRY_MAX_WAIT_MS)
            wait = min(max(ra or 0, backoff) + random.randint(0, 249), self.RETRY_MAX_WAIT_MS + 250)
            if spent + wait <= self.RETRY_BUDGET_MS:
                with self._lock:
                    full = self._waiting >= self.MAX_WAITING
                    if not full:
                        self._waiting += 1
                    else:
                        self._drop(self._DROP_WHY[3])
                if not full:
                    def again():
                        with self._lock:
                            self._waiting -= 1
                        step(i + 1, spent + wait)
                    self._sender.submit(again, wait * _DELAY_SCALE)
                    return False
        if retryable:
            self._on_error(RuntimeError("decoy reporter: report not accepted (status %d)" % status))
        return True

    def drain(self, timeout=5.0):
        end = time.monotonic() + float(timeout)
        while time.monotonic() < end:
            with self._lock:
                busy = self._open
            if not busy and self._sender.idle():
                return True
            time.sleep(0.005)
        return False


def create_decoy_reporter(**options):
    """create_decoy_reporter(report_url=, org_id=, trip_key=, timeout_ms=5000, transport=None, now=None (ms),
    on_error=None, max_retries=4, coalesce_ms=5000). camelCase names are accepted too.

    Repeats of one (decoy, source key) within coalesce_ms (0..60000; 0 = every touch) are not sent again: the console
    already has that source's touch of that decoy. At most 5,000 (decoy, source) pairs in that window, at most 312 from
    one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32; a source that is not an IP is never coalesced.
    Outstanding reports (queued, in flight or retrying): at most 256, at most 16 from one /24 | /48 and 25 from one
    /16 | /32 (every non-IP source one bucket), with coalesce_ms 0 too. A touch dropped at any cap is counted and the
    counts reach on_error at most once a second from the sender thread, never from trip() (the request thread). A report
    that never got an answer frees its pair."""
    return DecoyReporter(**options)
