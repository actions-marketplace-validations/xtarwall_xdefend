"""CONTAIN (opt-in, OFF by default): ported from guard.js (makeContain, makeTarpit, containFor, sameOriginScript).

Nothing here runs unless the app sets contain=True AND its OWN mode="block" (allow_block not False) AND supplies the hook
under `trap`. The guard only CALLS the app's own hooks; it never ends a session, rotates a key or switches anything off
itself. No network code and no dependency.

  on_evict(identity, ctx)    identity = your identify(info) -> {"user_id", "session_id"} (server-verified only)
  on_rotate(key_ref, ctx)    key_ref = trap["keys"][canary decoyId] (your own reference, never the canary value)
  on_isolate(component, ctx) component = trap["components"][decoyId] (a route decoy also needs isolate_on_route)
  ctx = {"reason", "decoy_id", "source", "method", "path" (no query), "at"}: read-only mappings; path at most 512
  characters, source 64, method 16, decoy_id 256. The identity is passed WHOLE (never cut short); one whose user_id or session_id is over IDENTITY_MAX_BYTES UTF-8
  bytes is refused (no identity: nothing evicted or isolated for it) and reported to on_error.

Hooks never run on the request path and run independently of each other: each hook call gets its own daemon thread (a
coroutine hook on a running event loop gets its own task there; with no loop it is run with asyncio.run on its thread),
so a stalled hook never holds back a later one. At most LIVE_MAX calls of EACH hook hold a running slot (stalled evicts never
block a rotate; a call still running after ROTATING_MS frees its slot) and at most ALIVE_FACTOR * LIVE_MAX are alive
at once, stalled ones included (past that a hook is not started; the block itself still applies); a coroutine hook gets HOOK_TIMEOUT_S seconds, then it is cancelled and counted failed (a sync hook
cannot be stopped: give it your own timeout). A raise goes to on_error and never changes the answer; a thread / task
that cannot be started, or one cancelled before it ran, marks the call failed, frees its dedupe entry (so a later hit
retries) and goes to on_error. The tarpit: one bounded wait per tarpitted answer (a decoy route's 404, an
already-blocked source's 403), at most max_concurrent waiting at once, at most ONE waiting per source (keyed as the
guard keys a source: an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4), and a sync wait (WSGI / sync Django: it occupies a
worker) at most 1 at once unless you set max_concurrent yourself; no free slot = no wait (fail open); a cancelled wait
(client hang-up) frees its slot.
"""
import hashlib
import os
import re
import sys
import threading
import time
import weakref
MappingProxyType = type(type.__dict__)  # types.MappingProxyType, a read-only view (no new import)


def _awaitable(x):
    return hasattr(x, "__await__")


def _is_coroutine_fn(f):
    return bool(getattr(getattr(f, "__code__", None), "co_flags", 0) & 0x80)  # CO_COROUTINE: an async def

HOOKS = ("identify", "on_evict", "on_rotate", "on_isolate")
_CAMEL = {"identify": "identify", "on_evict": "onEvict", "on_rotate": "onRotate", "on_isolate": "onIsolate",
          "keys": "keys", "components": "components", "isolate_on_route": "isolateOnRoute",
          "dedupe_seconds": "dedupeSeconds", "max_per_minute": "maxPerMinute", "tarpit": "tarpit",
          "delay_ms": "delayMs", "max_concurrent": "maxConcurrent"}
def _aio():
    """the asyncio module the HOST already loaded (an ASGI server, Django's async path), or None. This package never
    imports asyncio (it is on test_package.py's no-network blocklist); contain only uses its sleep, task, wait and
    executor calls, and only from code that is already running on that host's event loop."""
    return sys.modules.get("asyncio")


def _drive(aw):
    """run a coroutine hook on a thread with no event loop: asyncio.run when the host loaded asyncio, else one send()
    (a coroutine that never suspends); one that suspends with no loop to run it is closed and reported."""
    aio = _aio()
    if aio is not None:
        async def _w():
            return await aio.wait_for(aw, HOOK_TIMEOUT_S)
        return aio.run(_w())
    it = aw.__await__()
    try:
        it.send(None)
    except StopIteration as e:
        return e.value
    close = getattr(aw, "close", None)
    if callable(close):
        close()
    raise RuntimeError("live guard: an async contain hook suspended with no event loop to run it; use a sync hook")


SEEN_MAX = 10000  # per hook: the dedupe table never grows past this (oldest key leaves first)
IDENTITY_MAX_BYTES = 4096  # a user_id / session_id longer than this (UTF-8 bytes) is refused, never cut short
ROTATING_MS = 600000  # an in-flight rotate holds its key at most this long (as PHP's ROTATING_TTL); then it is stale
LIVE_MAX = 256  # per hook: its threads / tasks holding a running slot; past this a call is not started (failed, retried later)
ALIVE_FACTOR = 4  # per hook: threads / tasks really alive (reclaimed stalled ones included); at ALIVE_FACTOR * LIVE_MAX a
#                   call is not started (on_error told; the block / tarpit / mark itself still applies: never fail open)
HOOK_TIMEOUT_S = 30.0  # a coroutine hook running longer is cancelled (failed, on_error told)
_NONPRINT = re.compile(r"[^!-~]")


def _get(o, snake):
    """an option by its snake_case or camelCase name (snake wins), from a dict; None when absent."""
    if not isinstance(o, dict):
        return None
    v = o.get(snake)
    return o.get(_CAMEL.get(snake, snake)) if v is None else v


def _clamp(v, default, lo, hi):
    """guard.js clamp(): a finite number (bool is not one) clamped to [lo, hi], else the default."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v or v in (float("inf"), float("-inf")):
        return default
    return max(lo, min(hi, v))


def cap_str(v, n):
    """a non-empty string (or a finite number, as text) capped at n characters (None = whole); anything else is None."""
    if isinstance(v, str) and v:
        return v if n is None else v[:n]
    if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and v not in (float("inf"), float("-inf")):
        s = str(int(v)) if float(v).is_integer() else repr(float(v))
        return s if n is None else s[:n]
    return None


def path_of(u):
    """the path of a request target: no query or fragment, printable ASCII only, at most 512 characters."""
    s = "/" if u is None else str(u)
    if re.match(r"^https?://", s, re.I):
        m = re.match(r"^https?://[^/?#]*(/[^?#]*)?", s, re.I)
        s = (m.group(1) if m else None) or "/"
    s = re.split(r"[?#]", s, maxsplit=1)[0]
    return _NONPRINT.sub("", s if s.startswith("/") else "/")[:512] or "/"


def _hdr(h, n):
    """a header value (lower-cased, trimmed; "" when absent) from a dict of lower-case names (a list = its first)."""
    try:
        v = h.get(n) if h is not None else None
    except Exception:
        v = None
    if isinstance(v, (list, tuple)):
        v = v[0] if v else None
    if isinstance(v, bytes):
        v = v.decode("latin-1")
    return ("" if v is None else str(v)).strip().lower()


def same_origin_script(h):
    """a decoy-ROUTE hit or a honey read may evict or isolate only for your own page's script calling your own origin:
    Sec-Fetch-Site same-origin with mode cors / same-origin and dest empty; a browser without Sec-Fetch-* must send an
    Origin whose host is the Host header. A link, an <img>, a prefetch or a form from another site never qualifies."""
    site = _hdr(h, "sec-fetch-site")
    if site:
        return site == "same-origin" and _hdr(h, "sec-fetch-mode") in ("cors", "same-origin") and _hdr(h, "sec-fetch-dest") == "empty"
    origin, host = _hdr(h, "origin"), _hdr(h, "host")
    if not origin or not host or origin == "null":
        return False
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#]*)", origin)
    if not m or not m.group(2):
        return False
    oh = m.group(2)
    # URL.host drops the scheme's default port; Host keeps what the client sent
    if origin.startswith("https://") and oh.endswith(":443"):
        oh = oh[:-4]
    elif origin.startswith("http://") and oh.endswith(":80"):
        oh = oh[:-3]
    return oh == host


def _present(h, n):
    try:
        return h is not None and h.get(n) is not None
    except Exception:
        return True  # unreadable headers: assume a browser (never evict on doubt)


def _host_of(u):
    """the host[:port] of an absolute http(s) URL (default port dropped), lower case; None when it is not one."""
    m = re.match(r"^(https?)://([^/?#@]*@)?([^/?#]*)", u)
    if not m or not m.group(3):
        return None
    oh = m.group(3)
    if m.group(1) == "https" and oh.endswith(":443"):
        oh = oh[:-4]
    elif m.group(1) == "http" and oh.endswith(":80"):
        oh = oh[:-3]
    return oh


def browser_marked(h):
    """the request looks like a browser's: any Sec-Fetch-* header, an Origin (also "null"), Upgrade-Insecure-Requests,
    or a Referer that is not this origin (one that cannot be read, or no Host to compare with, counts as a mark)."""
    if any(_hdr(h, n) for n in ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user")):
        return True
    if _present(h, "origin") or _present(h, "upgrade-insecure-requests"):
        return True
    if _present(h, "referer"):
        ref, host = _hdr(h, "referer"), _hdr(h, "host")
        return not host or _host_of(ref) != host
    return False


# every live Tarpit / Contain: a forked child (gunicorn / uwsgi preload) gets fresh locks and in-flight counts. A hook or
# request thread that held a lock, a tarpit wait or a running hook slot at the fork does not exist in the child, so the
# lock would stay held there for good (stalling every tarpitted answer and every contain hit) and the counts would never
# come down. The child keeps what the parent decided (dedupe, rotated keys, stats), as the guard's own reset does.
_LIVE = weakref.WeakSet()


def _after_fork_in_child():  # pragma: no cover - runs in the forked child (tested through os.fork)
    for o in list(_LIVE):
        try:
            o._after_fork()
        except Exception:
            pass


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


class Tarpit(object):
    """one bounded wait per tarpitted answer: at most max_concurrent waiting at once (WSGI threads and ASGI tasks share
    the count), at most ONE waiting per source, each at most delay_ms; no free slot = no wait (fail open). A sync wait
    (hold: WSGI / sync Django) occupies a worker thread, so sync waits are capped separately: at most 1 at once unless
    max_concurrent was set explicitly (then max_concurrent). The slot is released in finally."""

    def __init__(self, cfg, key_of=None):
        c = cfg if isinstance(cfg, dict) else {}
        self._key_of = key_of if callable(key_of) else (lambda s: None)
        self.delay_ms = _clamp(_get(c, "delay_ms"), 5000, 0, 30000)
        explicit = _clamp(_get(c, "max_concurrent"), None, 1, 1024)
        self.max_concurrent = int(32 if explicit is None else explicit)
        self.max_sync = 1 if explicit is None else self.max_concurrent
        self._lock = threading.Lock()
        self._sources = set()  # sources with a wait in progress (at most one each)
        self.active = self.active_sync = self.applied = self.skipped = self.peak = 0
        _LIVE.add(self)

    def _after_fork(self):  # pragma: no cover - runs in the forked child (tested through os.fork)
        """in a forked child: no wait of the parent's is running here (its threads and tasks are gone)"""
        self._lock = threading.Lock()
        self._sources = set()
        self.active = self.active_sync = 0

    def _key(self, source):
        """the per-source key: the guard's source key (same /64, IPv4-mapped as IPv4), else the raw value; None = none."""
        if not isinstance(source, str) or not source:
            return None
        try:
            k = self._key_of(source)
        except Exception:
            k = None
        return k if isinstance(k, str) and k else source

    def _take(self, source, sync):
        with self._lock:
            if (self.delay_ms <= 0 or self.active >= self.max_concurrent or (sync and self.active_sync >= self.max_sync)
                    or (source is not None and source in self._sources)):
                self.skipped += 1
                return False
            self.active += 1
            if sync:
                self.active_sync += 1
            if source is not None:
                self._sources.add(source)
            self.applied += 1
            self.peak = max(self.peak, self.active)
            return True

    def _give(self, source, sync):
        with self._lock:
            self.active -= 1
            if sync:
                self.active_sync -= 1
            if source is not None:
                self._sources.discard(source)

    def hold(self, cancel=None, source=None, multithread=True):
        """sync (WSGI / Django): wait delay_ms or until `cancel` (a threading.Event) is set. source = the client
        address (one wait per source; None = not checked). multithread False (a single-threaded WSGI server) = no
        wait. True = a slot was used."""
        source = self._key(source)
        if not multithread or (cancel is not None and cancel.is_set()):
            with self._lock:
                self.skipped += 1
            return False
        if not self._take(source, True):
            return False
        try:
            (cancel or threading.Event()).wait(self.delay_ms / 1000.0)
        finally:
            self._give(source, True)
        return True

    async def hold_async(self, disconnected=None, source=None):
        """async (ASGI): asyncio.sleep(delay_ms), cut short when the awaitable `disconnected` completes (the client hung
        up) or when the task is cancelled; the slot is freed either way. True = a slot was used."""
        aio = _aio()
        source = self._key(source)
        if aio is None or not self._take(source, False):
            if aio is None:
                with self._lock:
                    self.skipped += 1
            if disconnected is not None and hasattr(disconnected, "close"):
                disconnected.close()
            return False
        asyncio = aio
        try:
            if disconnected is None:
                await asyncio.sleep(self.delay_ms / 1000.0)
            else:
                sleep = asyncio.ensure_future(asyncio.sleep(self.delay_ms / 1000.0))
                gone = asyncio.ensure_future(disconnected)
                try:
                    await asyncio.wait({sleep, gone}, return_when=asyncio.FIRST_COMPLETED)
                finally:
                    for f in (sleep, gone):
                        if not f.done():
                            f.cancel()
                    for f in (sleep, gone):
                        try:
                            await f
                        except BaseException:
                            pass
        finally:
            self._give(source, False)
        return True

    def stats(self):
        with self._lock:
            return {"active": self.active, "applied": self.applied, "skipped": self.skipped, "peak": self.peak,
                    "delay_ms": self.delay_ms, "max_concurrent": self.max_concurrent, "max_sync": self.max_sync}


def _table(v):
    if not isinstance(v, dict):
        return {}
    out = {}
    for k, x in v.items():
        if isinstance(k, str) and isinstance(x, str) and 0 < len(x) <= 256:
            out[k] = x
            if len(out) >= 1000:
                break
    return out


class Contain(object):
    """the app's contain hooks: deduped per (hook, key) for dedupe_seconds, capped per hook per minute (one hook's flood
    never uses up another's room), never run on the request path; a raise goes to on_error."""

    def __init__(self, trap, on_error, now, slot_now=None):
        self._on_error, self._now = on_error, now
        self._slot_now = slot_now or now  # slot age: monotonic unless the app injected its own clock
        self.hooks = {"evict": _get(trap, "on_evict"), "rotate": _get(trap, "on_rotate"), "isolate": _get(trap, "on_isolate")}
        self.identify = _get(trap, "identify")
        self.keys, self.components = _table(_get(trap, "keys")), _table(_get(trap, "components"))
        r = _get(trap, "isolate_on_route")
        self.route_isolate = set([x for x in r if isinstance(x, str)][:1000]) if isinstance(r, (list, tuple, set, frozenset)) else set()
        if self.route_isolate and not self.identify:
            on_error(RuntimeError("live guard: trap.isolate_on_route needs trap.identify (a route isolates only for a verified identity); no route will isolate"))
        self.per_minute = _clamp(_get(trap, "max_per_minute"), 30, 1, 1000)
        self.dedupe_ms = _clamp(_get(trap, "dedupe_seconds"), 300, 10, 86400) * 1000
        self._per = {k: {"seen": {}, "win_at": float("-inf"), "win_n": 0} for k in self.hooks}
        # a key reference is rotated at most ONCE per process (marked only after the hook returns cleanly); `_inflight`
        # stops two concurrent hits from running the same hook for the same key twice, every kind (an evict / isolate
        # still running past dedupe_seconds is not started again either)
        # ((kind, key) -> this call's own hold {"at"}; a hold older than ROTATING_MS is stale: a hung sync hook must not
        # block the key for good, the next hit re-arms it and `rearmed` counts it; a call frees only its own hold)
        self._rotated, self._inflight = set(), {}
        self._async_warned = self._type_warned = False
        self._lock = threading.Lock()
        self._live = {}         # running thread / task -> its hook kind (strong refs; drain() waits on them in tests)
        self._live_n = {k: 0 for k in self.hooks}
        # running thread / task -> (kind, start ms): its running slot. Whoever pops it frees the slot (the call's end, or
        # the 600 s reclaim below), so a late return never frees a slot twice and stalled hooks never hold all LIVE_MAX
        self._slots = {}
        # this hook's threads / tasks really alive: +1 with `_live`, -1 only when the call ends (never by the reclaim)
        self._alive_n = {k: 0 for k in self.hooks}
        self.called = self.deduped = self.dropped = self.failed = self.rearmed = 0
        _LIVE.add(self)

    def _after_fork(self):  # pragma: no cover - runs in the forked child (tested through os.fork)
        """in a forked child: no hook of the parent's runs here (its threads and tasks are gone), so its running slots
        are free; dedupe entries, rotated keys and the in-flight holds (finite, ROTATING_MS) stay as the parent
        left them, so a fork never makes the child repeat a hook the parent is still running"""
        self._lock = threading.Lock()
        self._live = {}
        self._live_n = {k: 0 for k in self.hooks}
        self._slots = {}
        self._alive_n = {k: 0 for k in self.hooks}

    @property
    def has_evict(self):
        return self.hooks["evict"] is not None

    def take(self, kind, key):
        """dedupe + cap for one hook call; True = the call goes ahead (it is counted as called)."""
        if self.hooks.get(kind) is None:
            return False
        t, k = self._now(), str(key)
        stale = None
        with self._lock:
            st = self._per[kind]
            last = st["seen"].get(k)
            held = self._inflight.get((kind, k))
            if (kind == "rotate" and k in self._rotated) or (held is not None and t - held["at"] < ROTATING_MS):
                self.deduped += 1
                return False
            if last is not None and t - last < self.dedupe_ms:
                self.deduped += 1
                return False
            if t - st["win_at"] >= 60000:
                st["win_at"], st["win_n"] = t, 0
            full = st["win_n"] >= self.per_minute
            if not full:
                st["win_n"] += 1
                st["seen"].pop(k, None)
                if len(st["seen"]) >= SEEN_MAX:
                    st["seen"].pop(next(iter(st["seen"])))
                st["seen"][k] = t
                stale = held
                if stale is not None:
                    self.rearmed += 1
                self._inflight[(kind, k)] = {"at": t}
                self.called += 1
            else:
                self.dropped += 1
        if stale is not None:
            what = {"rotate": "key reference", "evict": "identity"}.get(kind, "component")
            self._on_error(RuntimeError("live guard: a contain %s of this %s has not returned after %d s; started again (the earlier call may still be running)" % (kind, what, round((t - stale["at"]) / 1000.0))))
        if full:
            self._on_error(RuntimeError("live guard: contain %s cap (%d a minute) reached; hook not called" % (kind, self.per_minute)))
            return False
        return True

    def _done(self, kind, key, ok, hold=None):
        """hold = the call's own in-flight hold (None = taken but never started: freed as is); a call started again
        after ROTATING_MS never frees the newer call's hold."""
        with self._lock:
            fk = (kind, str(key))
            if hold is None or self._inflight.get(fk) is hold:
                self._inflight.pop(fk, None)
            if kind == "rotate" and ok:
                self._rotated.add(key)
            if not ok:
                self.failed += 1

    def identity(self, req):
        """identify(req) on the hit request only; a raise = no identity (logged). It must return a SERVER-VERIFIED
        identity and be synchronous: a coroutine = no identity, on_error told once. Values are passed whole; one over
        IDENTITY_MAX_BYTES UTF-8 bytes = no identity (on_error told), never a cut-short id."""
        r = None
        if self.identify is not None:
            try:
                r = self.identify(req)
            except Exception as e:
                self._on_error(e)
                r = None
        if _awaitable(r):
            close = getattr(r, "close", None)
            if callable(close):
                close()
            if not self._async_warned:
                self._async_warned = True
                self._on_error(RuntimeError("live guard: trap.identify returned an awaitable; it must return {user_id, session_id} synchronously (no identity used, nothing evicted or isolated)"))
            r = None
        get = (lambda n: _get(r, n) if _get(r, n) is not None else r.get({"user_id": "userId", "session_id": "sessionId"}[n])) if isinstance(r, dict) else (lambda n: getattr(r, n, None))
        uid = sid = None
        if r is not None:
            try:
                raw = (get("user_id"), get("session_id"))
                uid, sid = cap_str(raw[0], None), cap_str(raw[1], None)
                if any(v is not None and v != "" and c is None for v, c in zip(raw, (uid, sid))) and not self._type_warned:
                    self._type_warned = True
                    self._on_error(RuntimeError("live guard: trap.identify returned a user_id / session_id that is not a string or number (a UUID? use str()); that value is not used"))
            except Exception as e:
                self._on_error(e)
            if any(v is not None and len(v.encode("utf-8", "surrogatepass")) > IDENTITY_MAX_BYTES for v in (uid, sid)):
                self._on_error(RuntimeError("live guard: trap.identify returned a user_id / session_id over %d bytes; refused (no identity used, nothing evicted or isolated)" % IDENTITY_MAX_BYTES))
                uid = sid = None
        return MappingProxyType({"user_id": uid, "session_id": sid})

    def _started(self, kind, key):
        """a hook call is starting now: its dedupe time is stamped at the start, not when it was queued."""
        with self._lock:
            seen = self._per[kind]["seen"]
            if key in seen:
                seen[key] = self._now()

    def _not_started(self, kind, key, e):
        """a thread / task could not be started: the call failed, its dedupe entry goes (a later hit retries)."""
        with self._lock:
            self._per[kind]["seen"].pop(key, None)
        self._done(kind, key, False)
        self._on_error(e)

    def run(self, calls):
        """run each hook call of one containment independently, off the request path; calls = [(kind, key, args)]."""
        if not calls:
            return
        loop, aio = None, _aio()
        if aio is not None:
            try:
                loop = aio.get_running_loop()
            except RuntimeError:
                loop = None
        for call in calls:
            kind, key, args = call[0], call[1], call[2]
            then = call[3] if len(call) > 3 else None
            try:
                self._start(loop, kind, key, args, then)
            except BaseException as e:  # a start failure never escapes the guard and never leaves the call pending
                self._not_started(kind, key, e if isinstance(e, Exception) else RuntimeError("live guard: contain %s hook not started: %r" % (kind, e)))

    def _full(self, kind):
        return RuntimeError("live guard: %d contain %s hooks still running; %s hook not started" % (LIVE_MAX, kind, kind))

    def _too_alive(self, kind):
        return RuntimeError("live guard: %d contain %s hook calls still alive (stalled ones included); %s hook not started (the containment itself still applies)" % (ALIVE_FACTOR * LIVE_MAX, kind, kind))

    def _reclaim(self, kind):
        """at the cap only: frees the running slots of this hook's calls started ROTATING_MS ago or more (they may still
        be running and stay counted in `_alive_n`), so stalled hooks never stop new containments for good; returns how
        many it freed (told once, after the start decision)"""
        try:
            t = float(self._slot_now())
        except Exception:
            return 0
        freed = 0
        with self._lock:
            if self._live_n[kind] < LIVE_MAX:
                return 0
            for x, (k, at) in list(self._slots.items()):
                if k == kind and t - at >= ROTATING_MS:
                    del self._slots[x]
                    self._live_n[kind] -= 1
                    freed += 1
        return freed

    def _start(self, loop, kind, key, args, then=None):
        """order: reclaim (count only), slot cap, alive ceiling, reserve + start; the freed slots are told once
        afterwards (a raising on_error can never leak a reservation)"""
        freed = self._reclaim(kind)
        try:
            self._start_one(loop, kind, key, args, then)
        finally:
            if freed:
                self._on_error(RuntimeError("live guard: %d contain %s hook call(s) have not returned after %d s; their running slots are freed (the calls may still be running)" % (freed, kind, ROTATING_MS // 1000)))

    def _start_one(self, loop, kind, key, args, then=None):
        f = self.hooks[kind]
        at = self._slot_at()  # read outside the lock (the clock may be app code)
        with self._lock:  # the hold take() made just now, on this thread
            hold = self._inflight.get((kind, str(key)))
        if loop is not None and _is_coroutine_fn(f):
            with self._lock:  # checked first, so a refused call never creates a coroutine
                if self._live_n[kind] >= LIVE_MAX:
                    raise self._full(kind)
                if self._alive_n[kind] >= ALIVE_FACTOR * LIVE_MAX:
                    raise self._too_alive(kind)
            coro = self._run_async(kind, key, args)
            try:
                task = loop.create_task(coro)
            except BaseException:
                coro.close()
                raise
            with self._lock:  # the task has not run yet (nothing awaited since create_task)
                self._live_n[kind] += 1
                self._alive_n[kind] += 1
                self._live[task] = kind
                self._slots[task] = (kind, at)
            task.add_done_callback(lambda t, kind=kind, key=key, hold=hold, then=then: self._task_done(kind, key, t, hold, then))
            return
        th = threading.Thread(target=self._run_thread, args=(kind, key, args, hold, then), name="xdefend-contain", daemon=True)
        with self._lock:  # check and take one of this hook's LIVE_MAX slots under one lock
            if self._live_n[kind] >= LIVE_MAX:
                raise self._full(kind)
            if self._alive_n[kind] >= ALIVE_FACTOR * LIVE_MAX:
                raise self._too_alive(kind)
            self._live_n[kind] += 1
            self._alive_n[kind] += 1
            self._live[th] = kind
            self._slots[th] = (kind, at)
        try:
            th.start()
        except BaseException:
            self._forget(th)
            raise

    def _slot_at(self):
        try:
            return float(self._slot_now())
        except Exception:  # a broken clock: the slot is held until the call ends, as before
            return float("inf")

    def _forget(self, x):
        with self._lock:
            k = self._live.pop(x, None)
            if k is not None:
                self._alive_n[k] -= 1
            slot = self._slots.pop(x, None)
            if slot is not None:
                self._live_n[slot[0]] -= 1

    def _succeeded(self, then):
        """the hook returned in time: tell the owner (a response event); a raise here never escapes"""
        if then is None:
            return
        try:
            then()
        except Exception as e:
            self._on_error(e)

    def _task_done(self, kind, key, task, hold=None, then=None):
        """a hook task finished, raised, timed out or was cancelled (also before it ever ran): all bookkeeping here."""
        self._forget(task)
        if task.cancelled():
            with self._lock:
                self._per[kind]["seen"].pop(key, None)
            self._done(kind, key, False, hold)
            return
        try:
            ok = task.result() is True
        except BaseException as e:
            self._on_error(e)
            ok = False
        self._done(kind, key, ok, hold)
        if ok:
            self._succeeded(then)

    def _run_thread(self, kind, key, args, hold=None, then=None):
        try:
            self._started(kind, key)
            ok = False
            try:
                r = self.hooks[kind](*args)
                if _awaitable(r):
                    _drive(r)
                ok = True
            except BaseException as e:  # a hook's raise (SystemExit included) never escapes the guard
                self._on_error(e)
            self._done(kind, key, ok, hold)
            if ok:
                self._succeeded(then)
        finally:
            self._forget(threading.current_thread())

    async def _run_async(self, kind, key, args):
        """True = the hook returned; the bookkeeping is done in _task_done (a cancelled task included)."""
        self._started(kind, key)
        aio = _aio()
        try:
            await aio.wait_for(self.hooks[kind](*args), HOOK_TIMEOUT_S)
            return True
        except aio.TimeoutError:
            self._on_error(RuntimeError("live guard: contain %s hook timed out after %ss; cancelled" % (kind, HOOK_TIMEOUT_S)))
        except Exception as e:
            self._on_error(e)
        except (SystemExit, KeyboardInterrupt) as e:  # never out of the event loop (a cancel still propagates)
            self._on_error(RuntimeError("live guard: contain %s hook raised %r" % (kind, e)))
        return False

    def drain(self, timeout=5.0):
        """wait (up to timeout seconds) until every hook started so far has returned (tests; never on the request path).
        Hook tasks on a running event loop are not waited for here: await them with drain_async()."""
        end = time.time() + timeout
        while time.time() < end:
            with self._lock:
                ths = [x for x in self._live if isinstance(x, threading.Thread)]
            if not ths:
                return True
            for th in ths:
                th.join(max(0.0, end - time.time()))
        return False

    async def drain_async(self, timeout=5.0):
        with self._lock:
            tasks = [x for x in self._live if not isinstance(x, threading.Thread)]
        if tasks:
            await _aio().wait(tasks, timeout=timeout)
        return self.drain(timeout)

    def stats(self):
        with self._lock:
            # alive: per kind, calls really unfinished (stalled ones included); saturated: some kind is at its alive
            # ceiling, so its new calls are not started until calls return. Same shape in every port (decision 11+12 (a)).
            alive = {k: self._alive_n.get(k, 0) for k in ("evict", "rotate", "isolate")}
            return {"called": self.called, "deduped": self.deduped, "dropped": self.dropped, "failed": self.failed,
                    "rearmed": self.rearmed, "alive": alive,
                    "saturated": any(n >= ALIVE_FACTOR * LIVE_MAX for n in alive.values())}


def identity_key(sid, uid):
    """the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (no two identities share one; None is "-")."""
    parts = []
    for v in (sid, uid):
        b = None if v is None else v.encode("utf-8", "surrogatepass")
        parts.append(b"-" if b is None else str(len(b)).encode("ascii") + b":" + b)
    return hashlib.sha256(b"|".join(parts)).hexdigest()


def contain_for(c, on_error, now, reason, info, decoy_id, kind, req, basic=False, told=None):
    """CONTAIN, on a high-confidence signal only: the request that ITSELF hit a decoy route, presented a canary key, or
    read a honey record. rotate (a mapped canary), isolate (a mapped decoy), evict (a verified identity); each runs on
    its own. A route hit or a honey read acts only on a same-origin script request carrying a verified identity. A
    canary always rotates; it isolates or evicts only for a same-origin script request, or for a request with no
    browser marks at all (no Sec-Fetch-*, Origin, Upgrade-Insecure-Requests or cross-origin Referer: a server-side
    client) that also carries no ambient browser credentials (no Cookie header, and the canary not in HTTP Basic
    credentials, which a browser resends on its own): a cross-site page that makes the victim's browser send the canary
    never evicts the victim's own session."""
    if not isinstance(decoy_id, str):
        return
    try:
        t = now()
        at = int(t) if isinstance(t, float) and t.is_integer() else t
    except Exception:
        at = None
    ctx = MappingProxyType({"reason": reason, "decoy_id": decoy_id[:256], "source": cap_str(info.get("ip"), 64),
                            "method": cap_str(info.get("method"), 16), "path": path_of(info.get("url")), "at": at})
    canary = kind == "canary"
    calls = []

    def then(taken):  # told(taken) -> the callback run once that hook SUCCEEDED (a response event); None = nobody told
        try:
            return told(taken) if told is not None else None
        except Exception as e:
            on_error(e)
            return None
    try:
        if canary:
            ref = c.keys.get(decoy_id)
            # started at once, BEFORE identify runs app code: a BaseException there never skips the rotate or leaves its
            # key marked rotating (REVIEW-AUTO-XD026 item 2); inside the try, so one landing between take and run frees
            # it too (REVIEW-XD-PR84 item 11; a stale hold also expires after ROTATING_MS)
            if ref and c.take("rotate", ref):
                calls.append(("rotate", ref, (ref, ctx), then("key_rotate")))
                run, calls = calls, []
                c.run(run)
        h = info.get("headers")
        if same_origin_script(h) or (canary and not basic and not _present(h, "cookie") and not browser_marked(h)):
            comp = c.components.get(decoy_id)
            want_isolate = bool(comp) and (kind != "route" or decoy_id in c.route_isolate)
            if want_isolate or c.has_evict:
                if c.identify is None:
                    if canary and want_isolate and c.take("isolate", comp):
                        calls.append(("isolate", comp, (comp, ctx), then("component_isolate")))
                else:
                    ident = c.identity(req if req is not None else info)
                    known = ident["session_id"] is not None or ident["user_id"] is not None
                    if want_isolate and (canary or known) and c.take("isolate", comp):
                        calls.append(("isolate", comp, (comp, ctx), then("component_isolate")))
                    if c.has_evict and known:
                        k = identity_key(ident["session_id"], ident["user_id"])
                        if c.take("evict", k):
                            calls.append(("evict", k, (ident, ctx), then("session_kill")))
        run, calls = calls, []
        c.run(run)
    finally:
        # taken but never started (a BaseException between take and run): free its dedupe entry, count it failed
        for call_ in calls:
            kind_, key_ = call_[0], call_[1]
            try:
                c._not_started(kind_, key_, RuntimeError("live guard: contain %s hook not started (interrupted)" % kind_))
            except Exception:
                pass
