"""Xtarwall console plug-in for the XDefend Python guard, ported from console/console.js: the ONLY part of XDefend for
Python that talks to the network, kept in its own distribution (xdefend-console) so the guard itself (xdefend) has no
network code at all. Pure Python 3.9+, standard library only (hmac, hashlib, urllib).

Two reporters, each passed into the guard that uses it (dependency injection):
  create_console_reporter(console_url=, org_id=, trip_key=)  ->  create_guard(reporter=...)
    - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path without
      query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
    - every pull_seconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
    - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
      the exact body, inside +-5 minutes, with the key derived from your trip key), it names your org and it is not
      older (signed time) than the newest answer already applied; anything else is ignored. The guard then bounds what it applies (mode, toggles, block list, and the optional slam list,
      passed through untouched: only a guard created with trap={"slam": True} applies it; this plug-in never creates one).
    - trap(kind, info): each slam action the guard hands over (rule_slammed / slam_blocked) becomes a minimal signed
      event POSTed to <console>/api/defend/trap; at most 256 waiting, each retried at most 3 times with the same event id.
    - it never sits in the request path: every call queues work for a background sender (started on first use, and
      again after a fork), every send has a timeout (timeout_ms), at most max_in_flight run at once, repeats of one
      (rule, action, source) within coalesce_ms ride along as one event with a count (the source is the guard's source
      key: an IPv6 address by its /64, IPv4-mapped as IPv4; at most 5,000 sources waiting, at most 312 of them from one
      IPv4 /24 or IPv6 /48), every source string is capped (ip 64, country 8, user agent 512, method 16, path 512),
      and a 429 / 5xx / unreachable console is retried at most 3 times, then dropped (on_error).
  create_decoy_reporter(report_url=, org_id=, trip_key=)     ->  create_decoy_guard(reporter=...)
    - each decoy touch becomes a signed report (ids, time, IP / ASN / country / user agent / method / path; no query
      string, never a body) POSTed to report_url; a 429 / 5xx / unreachable answer is retried with backoff, re-signed
      each time with the same trip id: every attempt has a timeout (timeout_ms, default 5 s), at most 4 retries within
      about 20 seconds, at most 100 reports waiting to retry and 256 outstanding (queued + in flight + retrying) at
      once; past that the report is dropped and on_error is called. Source strings are capped as above.
It never contacts the source of a request or anyone else: the only traffic is to the console URL you configure, with
no environment proxy and no redirect followed. The trip key stays on your server.
"""

import base64
import hashlib
import hmac
import json
import os
import random
import re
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
#: string caps on every source field before it is serialised (events, traps and decoy touches alike)
_CAPS = {"ip": 64, "country": 8, "userAgent": 512, "method": 16, "path": 512}
#: coalescing table: at most this many (rule, action, source) entries waiting, and at most _NET_SHARE of them from one
#: network (IPv4 /24, IPv6 /48; addresses that are not IPs share one bucket), so one network can never fill the table
MAX_SOURCES = 5000
_NET_SHARE = MAX_SOURCES // 16
#: decoy touches outstanding at once (queued + in flight + waiting to retry); past it a touch is dropped (on_error)
MAX_DECOY_OUTSTANDING = 256

# every live reporter, so a forked child (gunicorn / uwsgi preload) gets fresh locks and empty queues: the parent's
# threads do not exist there, and a lock one of them held at the fork would stay held forever in the child
_LIVE = weakref.WeakSet()


def _after_fork_in_child():  # pragma: no cover - runs in the forked child (tested through os.fork)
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


def _deadline_conn(base, deadline):
    class _Resp(http.client.HTTPResponse):
        def __init__(self, sock, *a, **k):
            http.client.HTTPResponse.__init__(self, sock, *a, **k)
            self.fp = io.BufferedReader(_DeadlineRaw(sock, self.fp.detach(), deadline))  # nothing read yet

    class _Conn(base):
        response_class = _Resp
    return _Conn


class _DeadlineHTTP(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_deadline_conn(http.client.HTTPConnection, req.xd_deadline), req)


class _DeadlineHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        kw = {"context": self._context}
        if hasattr(self, "_check_hostname"):  # Python < 3.12 passes it along; 3.12+ dropped it
            kw["check_hostname"] = self._check_hostname
        return self.do_open(_deadline_conn(http.client.HTTPSConnection, req.xd_deadline), req, **kw)


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTP, _DeadlineHTTPS)


def _urllib_transport(url, headers, body, timeout_s):
    """POST body; returns (status, headers (lower-case names), body bytes or None when declared over 1 MB). Raises on
    no answer (refused, timed out). No environment proxy, no redirect. timeout_s is ONE deadline for the whole call
    (connect, send and reading the answer), as console.js's AbortSignal.timeout; only a hung DNS lookup is left to the
    system resolver."""
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    req.xd_deadline = time.monotonic() + timeout_s
    try:
        res = _OPENER.open(req, timeout=timeout_s)
    except urllib.error.HTTPError as e:
        try:
            e.close()
        except Exception:
            pass
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b""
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

    def submit(self, fn, delay_ms=0):
        with self._lock:
            if self._pid != os.getpid():
                self._start()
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
                 coalesce_ms=None, transport=None, now=None, on_error=None, **camel):
        alias = {"consoleUrl": "console_url", "orgId": "org_id", "tripKey": "trip_key", "pullSeconds": "pull_seconds",
                 "timeoutMs": "timeout_ms", "maxInFlight": "max_in_flight", "coalesceMs": "coalesce_ms", "onError": "on_error"}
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
        self._answer_lock = threading.Lock()  # only around the newest-answer check + apply (never held with self._lock)
        self._applied_t = None  # the signed time of the newest answer applied: an older one is never applied
        self._entries = {}
        self._nets = {}  # network -> entries waiting from it (the per-network share)
        self._in_flight = 0
        self._last_pull = float("-inf")
        self._pulling = False
        self._traps = 0
        self._sender = _Sender(self._max_in_flight, self._on_error)
        _LIVE.add(self)

    def _reset_after_fork(self):
        """in a forked child: fresh locks, empty queues. The parent keeps (and sends) what it had waiting, so the child
        starting empty never reports anything twice; the newest applied answer time stays (the guard's state did too)."""
        self._lock = threading.RLock()
        self._answer_lock = threading.Lock()
        self._entries, self._nets = {}, {}
        self._in_flight, self._pulling, self._traps = 0, False, 0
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

    def _apply_answer(self, status, headers, body):
        """verify a console answer (signature over the exact body, inside +-5 minutes, our org); hand it to the guard."""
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
        with self._answer_lock:
            # never apply an answer older than the newest one applied (a replayed or reordered answer inside the window
            # would roll the guard back); the same signed second re-applies (a re-sent answer is idempotent)
            if self._applied_t is not None and t < self._applied_t:
                return None
            self._applied_t = t
            sink = self._sink
            if sink:
                sink["apply"]({k: j[k] for k in ("mode", "disable", "block", "blockSeconds", "slam") if k in j})
        return j

    def _post(self, url, obj):
        """one signed POST; returns its status (0 = unreachable / timed out). Never raises."""
        body = _dumps(obj)
        t = int(self._now() // 1000)
        try:
            mac = hmac.new(self._key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
            status, headers, rbody = self._transport(url, {"content-type": "application/json", DEFEND_SIGNATURE_HEADER: "t=%d,v1=%s" % (t, mac)}, body, self._timeout_s)
            status = int(status)
            if status == 200:
                try:
                    self._apply_answer(status, headers, rbody)
                except Exception as e:
                    self._on_error(e)
            return status
        except Exception as e:
            self._on_error(e)
            return 0

    # ---- events (coalesced per rule, action and source) -----------------------------------------------------------
    def _send(self, e, n):
        with self._lock:
            if self._in_flight >= self._max_in_flight:
                e["pending"] += n
                self._schedule(e)
                return
            self._in_flight += 1
        status = 0
        try:
            i = e["info"]
            status = self._post(self._event_url, {
                "v": 1, "orgId": self._org, "eventId": str(uuid.uuid4()), "ruleId": e["ruleId"], "action": e["action"], "count": n,
                "observedAt": _iso(e["firstAt"]),
                "source": _src(ip=i.get("ip") or None, asn=i.get("asn") if isinstance(i.get("asn"), (int, float)) and not isinstance(i.get("asn"), bool) else None,
                               country=i.get("country") or None, userAgent=i.get("userAgent") or None, method=i.get("method") or None, path=i.get("path")),
            })
        finally:
            with self._lock:
                self._in_flight -= 1
        if status == 429 or status == 0 or status >= 500:
            with self._lock:
                e["retries"] += 1
                retry = e["retries"] <= 3
                if retry:
                    e["pending"] += n
                    self._schedule(e, 1000 * 2 ** e["retries"])
            if not retry:
                self._on_error(RuntimeError("console reporter: event not accepted (status %d); %d dropped" % (status, n)))
        elif status != 200:
            self._on_error(RuntimeError("console reporter: event refused (status %d)" % status))

    def _schedule(self, e, min_ms=0):
        with self._lock:
            if e["timer"]:
                return
            wait = max(min_ms * _DELAY_SCALE if min_ms else 0, e["sentAt"] + self._coalesce_ms - self._now(), 0)
            e["timer"] = True

        def fire():
            with self._lock:
                e["timer"] = False
            self._flush(e)
        self._sender.submit(fire, wait)

    def _flush(self, e):
        with self._lock:
            if e["pending"] > 0:
                n, e["pending"] = e["pending"], 0
                e["sentAt"] = e["firstAt"] = self._now()
            else:
                if self._entries.get(e["k"]) is e:
                    del self._entries[e["k"]]
                    left = self._nets.get(e["net"], 1) - 1
                    if left > 0:
                        self._nets[e["net"]] = left
                    else:
                        self._nets.pop(e["net"], None)
                return
        self._send(e, n)
        self._schedule(e)

    def event(self, rule_id, action, info):
        """report one match: the first of a (rule, action, source) is sent at once, repeats within coalesce_ms ride
        along later as a count. Queues only; never blocks the caller."""
        if not isinstance(info, dict):
            return None
        # keyed on the guard's source key (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4), never the raw address
        keys = source_keys(info.get("ip"))
        net = keys[1] if keys else "-"
        k = "%s|%s|%s" % (rule_id, action, keys[0] if keys else "-")
        with self._lock:
            e = self._entries.get(k)
            if e is None:
                if len(self._entries) >= MAX_SOURCES:
                    self._on_error(RuntimeError("console reporter: too many distinct sources waiting; event dropped"))
                    return None
                if self._nets.get(net, 0) >= _NET_SHARE:
                    self._on_error(RuntimeError("console reporter: too many sources waiting from one network; event dropped"))
                    return None
                t = self._now()
                e = {"k": k, "net": net, "ruleId": str(rule_id), "action": str(action), "info": dict(info), "pending": 0, "retries": 0,
                     "timer": False, "sentAt": t, "firstAt": t}
                self._entries[k] = e
                self._nets[net] = self._nets.get(net, 0) + 1

                def first():  # JS: send(e, 1).then(() => schedule(e)); a backoff timer _send set is kept
                    self._send(e, 1)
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

        def run():
            try:
                self._post(self._pull_url, {"v": 1, "orgId": self._org, "kind": "pull"})
            finally:
                with self._lock:
                    self._pulling = False
        self._sender.submit(run)
        return None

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
                self._on_error(RuntimeError("console reporter: too many trap events waiting; event dropped"))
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

        def attempt(i):
            status = self._post(self._trap_url, body)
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
                busy = bool(self._entries or self._in_flight or self._pulling or self._traps)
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


def _path_only(url):
    s = str(url or "/")
    if s.startswith("http://") or s.startswith("https://"):
        try:
            p = urlsplit(s).path
        except ValueError:
            p = "/"
    else:
        p = re.split(r"[?#]", s, 1)[0]
    return p or "/"


class DecoyReporter(object):
    """create_decoy_reporter(...) returns one; pass it to create_decoy_guard(reporter=...)."""

    RETRY_BUDGET_MS, RETRY_MAX_WAIT_MS, MAX_WAITING = 20000, 8000, 100

    def __init__(self, report_url=None, org_id=None, trip_key=None, timeout_ms=None, transport=None, now=None, on_error=None,
                 max_retries=None, **camel):
        alias = {"reportUrl": "report_url", "orgId": "org_id", "tripKey": "trip_key", "timeoutMs": "timeout_ms", "onError": "on_error",
                 "maxRetries": "max_retries"}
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
        self._lock = threading.Lock()
        self._waiting = 0
        self._open = 0  # outstanding: queued + in flight + waiting to retry (at most MAX_DECOY_OUTSTANDING)
        self._sender = _Sender(16, self._on_error)
        _LIVE.add(self)

    def _reset_after_fork(self):
        """in a forked child: a fresh lock and no outstanding reports (the parent still sends its own)."""
        self._lock = threading.Lock()
        self._waiting = self._open = 0
        self._sender._reset_after_fork()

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
        with self._lock:
            full = self._open >= MAX_DECOY_OUTSTANDING
            if not full:
                self._open += 1
        if full:
            self._on_error(RuntimeError("decoy reporter: too many reports outstanding; this one is dropped"))
            return None
        try:
            body = self._body(decoy_id, req)
        except Exception as e:
            with self._lock:
                self._open -= 1
            self._on_error(e)
            return None

        def step(i, spent):
            done = True
            try:
                done = self._step(body, i, spent, step)
            finally:
                if done:
                    with self._lock:
                        self._open -= 1
        self._sender.submit(lambda: step(0, 0))
        return None

    def _body(self, decoy_id, req):
        asn = req.get("asn")
        return _dumps({"v": 1, "orgId": self._org, "decoyId": decoy_id, "tripId": str(uuid.uuid4()), "observedAt": _iso(float(self._now())),
                       "source": _src(ip=req.get("ip") or None, asn=asn if isinstance(asn, (int, float)) and not isinstance(asn, bool) else None,
                                      country=req.get("country") or None, userAgent=_header_of(req.get("headers"), "user-agent") or None,
                                      method=req.get("method") or None, path=_path_only(req["path"] if req.get("path") is not None else req.get("url")))})

    def _step(self, body, i, spent, step):
        """one attempt; True when this report is finished (sent, refused or dropped), False when a retry is queued."""
        status, ra = self._attempt(body)
        retryable = status == 429 or status == 0 or status >= 500
        if retryable and i < self._max_retries:
            backoff = min(1000 * 2 ** i, self.RETRY_MAX_WAIT_MS)
            wait = min(max(ra or 0, backoff) + random.randint(0, 249), self.RETRY_MAX_WAIT_MS + 250)
            if spent + wait <= self.RETRY_BUDGET_MS:
                with self._lock:
                    full = self._waiting >= self.MAX_WAITING
                    if not full:
                        self._waiting += 1
                if full:
                    self._on_error(RuntimeError("decoy reporter: too many reports waiting to retry; this one is dropped"))
                else:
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
    on_error=None, max_retries=4). camelCase names are accepted too."""
    return DecoyReporter(**options)
