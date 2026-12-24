"""RESPONSE TRIPWIRE (opt-in, default OFF), ported from guard.js: inspect the OUTGOING response for operator-planted
honey-markers (a canary API key, a secret-file sentinel). Block mode refuses a response that carries one (403
Forbidden, the original body and every staged header discarded) so a data dump never leaves the app; observe mode
delivers the body unchanged and records a ``response_tripwire`` event. Off unless ``markers`` yields a usable marker.

The same limits as the JavaScript guard (conformance/tripwire-cases.json): each marker 8-512 characters counted as JS
counts them (UTF-16 code units), at most 256 distinct markers; the scan reads the first ``max_scan`` bytes (default
65536, clamped to [256, 262144]) decoded as UTF-8, and never buffers past that. FAIL OPEN: any error in the wrapper
delivers the original response untouched (on_error told). The event carries only method, path (no query), ip / asn /
country, user agent, a timestamp and the COUNT of distinct markers found as ``ref``: never the body, never a marker.

Adapters: ASGI (wraps ``send``), WSGI (defers ``start_response`` and wraps the body iterable) and the Django
middleware (reads ``response.content`` or the first ``streaming_content`` chunks). Not covered, delivered unscanned:
a WSGI app's legacy ``write()`` callable (it switches the response live), a Django async streaming response, ASGI
messages other than ``http.response.start`` / ``http.response.body`` (pathsend, zerocopysend, trailers: the response
goes live). ``on_timeout`` is accepted ("open" / "closed", anything else raises) but, as with the JS ``express()``
adapter, Python's buffering never waits on a timer, so it has no effect.
"""

import math
import re

TRIP_MAXSCAN = {"default": 65536, "min": 256, "max": 262144}
TRIP_MARKER = {"minLen": 8, "maxLen": 512, "maxCount": 256}
TRIP_ON_TIMEOUT = ("open", "closed")
_SSE_RE = re.compile(r"^text/event-stream\b", re.I)
_ENCODING_WARNING = ("response tripwire: response is %s-encoded and was not scanned; mount the guard AFTER your "
                     "compression middleware so it scans the plaintext body")


def _u16len(s):
    """String.length in JS: UTF-16 code units (an astral character counts 2), not code points."""
    return len(s.encode("utf-16-le", "surrogatepass")) // 2


def parse_tripwire(rt, opt, clamp):
    """the response_tripwire option -> None (off) or (markers, max_scan, on_timeout); raises ValueError on a
    misconfiguration exactly where guard.js throws. ``opt`` / ``clamp`` are guard.py's snake/camel getter and clamp."""
    if rt is None or rt is False:
        return None
    if not isinstance(rt, dict):
        raise ValueError("live guard: responseTripwire must be { markers, maxScan?, onTimeout? } or false")
    on_timeout = opt(rt, "on_timeout", "onTimeout")
    if on_timeout is not None:
        if not isinstance(on_timeout, str) or on_timeout not in TRIP_ON_TIMEOUT:
            raise ValueError('live guard: responseTripwire.onTimeout must be "open" or "closed" (got %s)' % repr(str(on_timeout))[:40])
    else:
        on_timeout = "open"
    mk = rt.get("markers")
    if mk is None:
        return None
    if isinstance(mk, (str, bytes, bytearray, dict)):
        raise ValueError("live guard: responseTripwire.markers must be an iterable of opaque string markers (not a string)")
    try:
        it = iter(mk)
    except TypeError:
        raise ValueError("live guard: responseTripwire.markers must be an iterable of opaque string markers (not a string)")
    markers, kept, seen = [], set(), 0
    for x in it:
        seen += 1
        if len(markers) >= TRIP_MARKER["maxCount"]:
            break
        if isinstance(x, str) and TRIP_MARKER["minLen"] <= _u16len(x) <= TRIP_MARKER["maxLen"] and x not in kept:
            kept.add(x)
            markers.append(x)
    if seen > 0 and not markers:
        raise ValueError("live guard: responseTripwire.markers had no usable marker (each must be a string of %d-%d characters)"
                         % (TRIP_MARKER["minLen"], TRIP_MARKER["maxLen"]))
    if not markers:
        return None
    # floor: guard.js keeps a fractional maxScan, but its byte cap is effectively floor(maxScan) (conformance cases)
    max_scan = int(math.floor(clamp(opt(rt, "max_scan", "maxScan"), TRIP_MAXSCAN)))
    return markers, max_scan, on_timeout


def scan_count(buf, cap, markers):
    """how many distinct markers appear in the first ``cap`` bytes, decoded as UTF-8 (a cut or invalid sequence becomes
    U+FFFD). Never raises: a failure fails open to 0."""
    try:
        text = bytes(buf[:cap]).decode("utf-8", "replace")
        return sum(1 for m in markers if m in text)
    except Exception:
        return 0


def _encoded(value):
    v = (value or "").strip().lower()
    return v if v and v != "identity" else ""


class _Scan(object):
    """the per-response state shared by every adapter: the first max_scan bytes and the guard hooks."""

    def __init__(self, guard, info):
        self.guard, self.info = guard, info
        self.markers, self.cap = guard._trip[0], guard._trip[1]
        self.buf = bytearray()

    def add(self, chunk):
        if chunk and len(self.buf) < self.cap:
            self.buf += bytes(chunk[:self.cap - len(self.buf)])

    @property
    def full(self):
        return len(self.buf) >= self.cap

    def count(self):
        return scan_count(self.buf, self.cap, self.markers)

    def event(self, action, count):
        self.guard._trip_event(self.info, action, count)

    def not_scannable(self, enc):
        self.guard._trip_not_scannable(self.info, _ENCODING_WARNING % enc)


def _refusal():
    from .rules import SPEC
    R = SPEC["guard"]["responses"]
    return R["blocked"]["status"], R["blocked"]["text"], R["contentType"]


# ---- ASGI -----------------------------------------------------------------------------------------------------------
def _asgi_header(msg, name):
    want = name.encode("latin-1")
    for k, v in msg.get("headers") or ():
        if bytes(k).lower() == want:
            return bytes(v).decode("latin-1")
    return ""


class AsgiSend(object):
    """wraps an ASGI ``send`` for one response. Call ``await finish()`` after the app returns."""

    def __init__(self, guard, info, send):
        self.s = _Scan(guard, info)
        self.send = send
        self.block = guard.mode() == "block"
        self.state = "buffering"   # buffering | passthrough | blocked | done
        self.start = None
        self.held = []
        self.enc = ""

    async def __call__(self, msg):
        if self.block:
            await self._block(msg)
        else:
            self._observe(msg)
            await self.send(msg)

    # observe: never buffers, never delays; a side copy is scanned when the body ends
    def _observe(self, msg):
        if self.state != "buffering":
            return
        try:
            t = msg.get("type")
            if t == "http.response.start":
                self.enc = _encoded(_asgi_header(msg, "content-encoding"))
            elif t == "http.response.body":
                self.s.add(msg.get("body") or b"")
                if not msg.get("more_body", False):
                    self.state = "done"
                    if self.enc:
                        self.s.not_scannable(self.enc)
                    else:
                        n = self.s.count()
                        if n:
                            self.s.event("observed", n)
        except Exception as e:
            self.s.guard._on_error(e)

    async def _live(self):
        """replay what is held and stream the rest unscanned."""
        self.state = "passthrough"
        held, start = self.held, self.start
        self.held, self.start = [], None
        if start is not None:
            await self.send(start)
        for m in held:
            await self.send(m)

    async def _refuse(self, n):
        status, text, ct = _refusal()
        self.held, self.start = [], None
        self.state = "blocked"
        try:
            self.s.event("blocked", n)
        except Exception as e:
            self.s.guard._on_error(e)
        await self.send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ct.encode("latin-1"))]})
        await self.send({"type": "http.response.body", "body": text.encode("utf-8")})

    def _decide(self, msg):
        """what to do with one message while buffering: 'hold', 'live' (replay + send this one live), 'live-held'
        (this one is already held: replay), 'refuse:<n>' or 'end' (held, scanned clean: replay and finish)."""
        t = msg.get("type")
        if t == "http.response.start" and self.start is None:
            self.start = msg
            if _SSE_RE.match(_asgi_header(msg, "content-type")):
                return "live-held"
            enc = _encoded(_asgi_header(msg, "content-encoding"))
            if enc:
                self.s.not_scannable(enc)
                return "live-held"
            return "hold"
        if t != "http.response.body" or self.start is None:
            return "live"   # trailers, pathsend, zerocopysend, a body before start: deliver unscanned
        body, more = msg.get("body") or b"", msg.get("more_body", False)
        if not body and more:
            return "skip"   # an empty flush message: nothing to scan, nothing to hold
        self.held.append(msg)
        self.s.add(body)
        if not more or self.s.full:
            n = self.s.count()
            if n:
                return "refuse:%d" % n
            return "end" if not more else "live-held"
        return "hold"

    async def _block(self, msg):
        if self.state == "blocked":
            return   # the refusal is complete: the app's later messages are swallowed
        if self.state != "buffering":
            await self.send(msg)
            return
        try:
            what = self._decide(msg)
        except Exception as e:   # fail open: deliver the original
            self.s.guard._on_error(e)
            what = "live-held" if (msg in self.held or msg is self.start) else "live"
        if what in ("hold", "skip"):
            return
        if what.startswith("refuse:"):
            await self._refuse(int(what[7:]))
            return
        await self._live()
        if what == "live":
            await self.send(msg)
        elif what == "end":
            self.state = "done"

    async def finish(self):
        """the app returned (or raised): a response still held is scanned and refused or delivered."""
        if not self.block or self.state != "buffering" or self.start is None:
            return
        try:
            n = self.s.count()
        except Exception as e:
            self.s.guard._on_error(e)
            n = 0
        if n:
            await self._refuse(n)
        else:
            await self._live()


# ---- WSGI -----------------------------------------------------------------------------------------------------------
def _wsgi_header(headers, name):
    for k, v in headers or ():
        if str(k).lower() == name:
            return str(v)
    return ""


def wsgi_call(guard, info, app, environ, start_response):
    s = _Scan(guard, info)
    if guard.mode() != "block":
        return _wsgi_observe(s, app, environ, start_response)
    return _wsgi_block(s, app, environ, start_response)


def _close(result):
    close = getattr(result, "close", None)
    if close is not None:
        close()


def _wsgi_observe(s, app, environ, start_response):
    enc = [""]

    def sr(status, headers, exc_info=None):
        try:
            enc[0] = _encoded(_wsgi_header(headers, "content-encoding"))
        except Exception as e:
            s.guard._on_error(e)
        return start_response(status, headers, exc_info) if exc_info is not None else start_response(status, headers)

    result = app(environ, sr)

    def body():
        try:
            for chunk in result:
                try:
                    s.add(chunk)
                except Exception as e:
                    s.guard._on_error(e)
                yield chunk
            try:
                if enc[0]:
                    s.not_scannable(enc[0])
                else:
                    n = s.count()
                    if n:
                        s.event("observed", n)
            except Exception as e:
                s.guard._on_error(e)
        finally:
            _close(result)
    return body()


def _wsgi_block(s, app, environ, start_response):
    st = {"head": None, "live": False}

    def go_live():
        """start the real response with the deferred head; returns the real write()."""
        st["live"] = True
        head, st["head"] = st["head"], None
        if head is not None:
            return start_response(head[0], head[1], head[2]) if head[2] is not None else start_response(head[0], head[1])
        return None

    def write(data):   # the legacy write() callable: the response goes live, unscanned (documented)
        w = go_live() if not st["live"] else st.get("write")
        if w is not None:
            st["write"] = w
            return w(data)

    def sr(status, headers, exc_info=None):
        if st["live"]:
            w = start_response(status, headers, exc_info) if exc_info is not None else start_response(status, headers)
            st["write"] = w
            return w
        st["head"] = (status, list(headers), exc_info)   # deferred (a later call with exc_info replaces it)
        return write

    result = app(environ, sr)

    def body():
        held = []
        try:
            it = iter(result)
            checked = False
            for chunk in it:
                if st["live"]:
                    yield chunk
                    continue
                what = "hold"
                try:
                    if st["head"] is None:
                        what = "live"   # a body before start_response: not ours to reorder
                    elif not checked:
                        checked = True
                        hs = st["head"][1]
                        enc = _encoded(_wsgi_header(hs, "content-encoding"))
                        if _SSE_RE.match(_wsgi_header(hs, "content-type")):
                            what = "live"
                        elif enc:
                            s.not_scannable(enc)
                            what = "live"
                    if what == "hold" and chunk:
                        held.append(chunk)
                        s.add(chunk)
                        if s.full:
                            n = s.count()
                            what = "refuse:%d" % n if n else "live-held"
                except Exception as e:   # fail open
                    s.guard._on_error(e)
                    what = "live-held" if (held and held[-1] is chunk) else "live"
                if what == "hold":
                    continue
                if what.startswith("refuse:"):
                    for out in _wsgi_refuse(s, start_response, int(what[7:])):
                        yield out
                    return
                go_live()
                for h in held:
                    yield h
                held = []
                if what == "live":
                    yield chunk
            if not st["live"]:
                try:
                    n = s.count()
                except Exception as e:
                    s.guard._on_error(e)
                    n = 0
                if n and st["head"] is not None:
                    for out in _wsgi_refuse(s, start_response, n):
                        yield out
                    return
                go_live()
                for h in held:
                    yield h
        finally:
            _close(result)
    return body()


def _wsgi_refuse(s, start_response, n):
    status, text, ct = _refusal()
    try:
        s.event("blocked", n)
    except Exception as e:
        s.guard._on_error(e)
    start_response("%d %s" % (status, text), [("content-type", ct)])
    yield text.encode("utf-8")


def _chain(held, rest):
    for c in held:
        yield c
    for c in rest:
        yield c


# ---- Django ---------------------------------------------------------------------------------------------------------
def django_response(guard, info, response, make_refusal):
    """scan a Django response; returns the response to send (the original, or ``make_refusal()`` on a block hit)."""
    s = _Scan(guard, info)
    block = guard.mode() == "block"
    try:
        enc = _encoded(response.get("Content-Encoding") if hasattr(response, "get") else "")
        sse = bool(_SSE_RE.match((response.get("Content-Type") if hasattr(response, "get") else "") or ""))
        streaming = bool(getattr(response, "streaming", False))
        if enc:
            s.not_scannable(enc)
            return response
        if streaming and getattr(response, "is_async", False):
            return response   # an async iterator cannot be read from this sync middleware: delivered unscanned
        if not streaming:
            s.add(response.content)
            n = s.count()
            if n and block and not sse:
                s.event("blocked", n)
                return make_refusal()
            if n and not block:
                s.event("observed", n)
            return response
        if block:
            if sse:
                return response
            it = iter(response.streaming_content)
            held = []
            for chunk in it:
                held.append(chunk)
                s.add(chunk)
                if s.full:
                    break
            n = s.count()
            if n:
                s.event("blocked", n)
                try:
                    response.close()
                except Exception as e:
                    guard._on_error(e)
                return make_refusal()
            response.streaming_content = _chain(held, it)
            return response
        source = response.streaming_content

        def observed():
            for chunk in source:
                try:
                    s.add(chunk)
                except Exception as e:
                    guard._on_error(e)
                yield chunk
            try:
                n = s.count()
                if n:
                    s.event("observed", n)
            except Exception as e:
                guard._on_error(e)
        response.streaming_content = observed()
        return response
    except Exception as e:   # fail open
        guard._on_error(e)
        return response
