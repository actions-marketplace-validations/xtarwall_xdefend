"""RESPONSE TRIPWIRE (opt-in, default OFF), ported from guard.js: inspect the OUTGOING response for operator-planted
honey-markers (a canary API key, a secret-file sentinel). Block mode refuses a response that carries one (403
Forbidden, the original body and every staged header discarded) so a data dump never leaves the app; observe mode
delivers the body unchanged and records a ``response_tripwire`` event. Off unless ``markers`` yields a usable marker.

The same limits as the JavaScript guard (conformance/tripwire-cases.json): each marker 8-512 characters counted as JS
counts them (UTF-16 code units), at most 256 distinct markers; the scan reads the first ``max_scan`` bytes (default
65536, clamped to [256, 262144]) decoded as UTF-8 AND, when the response declares another charset (UTF-16, Latin-1,
...), in that charset too, and in the encoding a leading byte-order mark names (UTF-16 / UTF-32 LE or BE) whatever
the declared charset, as a browser lets the BOM win (the distinct markers found by any decode are counted); it never
buffers past that. FAIL
OPEN: any error in the wrapper delivers the original response untouched (on_error told). The event carries only
method, path (no query), ip / asn / country, user agent, a timestamp and the COUNT of distinct markers found as
``ref``: never the body, never a marker.

NEVER SILENT (stricter than the JS adapter; the conformance ``expectStrict`` answers):
  - a response that cannot be scanned is delivered with a ``not_scannable`` event EVERY time (on_error is warned once
    per guard per reason): a Content-Encoding other than identity (mount your compression middleware OUTSIDE the
    guard, so it wraps it and compresses after the scan; in Django list GZipMiddleware ABOVE XDefendMiddleware), an
    ASGI ``http.response.pathsend`` / ``zerocopysend`` message, an undecodable response charset or a 206 /
    Content-Range partial body when nothing matched (the charset reason wins; a hit still blocks / observes), a Django
    async streaming response, a body sent before the response head, and a response carrying an offload header
    (X-Accel-Redirect, X-Sendfile, X-LiteSpeed-Location, X-Lighttpd-Send-File: the front server sends a file the guard
    never sees; any body the app wrote is still scanned and refused on a hit). The event carries ``reason``
    ("encoding", "charset", "partial", "offload", or the Python-only "file", "async", "unscanned");
  - a block-mode response that goes live unscanned-so-far (``text/event-stream``) keeps being counted up to
    ``max_scan`` and a delivered marker is recorded as ``observed``;
  - observe mode records as soon as ``max_scan`` bytes were seen, else when the body ends, the app returns or raises,
    or the server closes the response (a client that disconnects early cannot skip the event).
With the tripwire on, the app gets a copy of the ASGI scope without the pathsend / zerocopysend extensions (file bytes
then arrive as body messages and are scanned). In BLOCK mode the app also sees the request without Range / If-Range
(a partial response could split a marker across requests) and Accept-Charset, with charset parameters removed from
Accept and with ``Accept-Encoding: identity`` (a body it compresses itself could not be scanned): a scope / environ
copy for ASGI / WSGI, Django's request.META changed for the view and restored after it. Observe mode never changes
the request.

Adapters: ASGI (wraps ``send``), WSGI (defers ``start_response`` and wraps the body iterable; the legacy ``write()``
callable is held and scanned like the iterable, as PEP 3333 allows) and the Django middleware (reads
``response.content`` or the first ``streaming_content`` chunks). Python has no response flush to honour: an empty ASGI
body message with more_body is held like any other. ``on_timeout`` is accepted ("open" / "closed", anything else
raises) but, as with the JS ``express()`` adapter, Python's buffering never waits on a timer, so it has no effect.
"""

import codecs
import math
import re

TRIP_MAXSCAN = {"default": 65536, "min": 256, "max": 262144}
TRIP_MARKER = {"minLen": 8, "maxLen": 512, "maxCount": 256}
TRIP_ON_TIMEOUT = ("open", "closed")
_SSE_RE = re.compile(r"^text/event-stream\b", re.I)
_CHARSET_RE = re.compile(r";\s*charset\s*=\s*(\"[^\"]*\"|[^;,\s]*)", re.I)
_FILE_SENDS = ("http.response.pathsend", "http.response.zerocopysend")
# response headers that hand the body to the front server (an offloaded file): the guard never sees that file
_OFFLOAD = ("x-accel-redirect", "x-sendfile", "x-litespeed-location", "x-lighttpd-send-file")
_WARN = {
    "encoding": ("response tripwire: a response is %s-encoded and was not scanned; mount your compression middleware "
                 "OUTSIDE the guard (wrapping it, so it compresses after the scan; Django: GZipMiddleware ABOVE "
                 "XDefendMiddleware). Each such response gets a not_scannable event"),
    "file": ("response tripwire: a response was sent as %s and was not scanned (the app was given a scope without "
             "that extension but used it anyway). Each such response gets a not_scannable event"),
    "charset": ("response tripwire: a response declares the charset %s, which cannot be decoded; only its UTF-8 "
                "reading was scanned. Each such response gets a not_scannable event"),
    "async": ("response tripwire: a %s cannot be held by the synchronous Django middleware (a WSGI server, or a sync "
              "middleware chain) and was not scanned; serve it under ASGI, where XDefendMiddleware runs async and holds "
              "it. Each such response gets a not_scannable event"),
    "unscanned": ("response tripwire: %s, so it was not scanned. Each such response gets a not_scannable event"),
    "offload": ("response tripwire: a response carries %s, so the front server (nginx, Apache, LiteSpeed, lighttpd) "
                "sends a file the guard never sees; only the body the app wrote was scanned. Each such response gets a "
                "not_scannable event"),
    "partial": ("response tripwire: a 206 / Content-Range partial response was delivered with only the part seen "
                "scanned (a marker may be split across ranges)%s. Each such response gets a not_scannable event"),
}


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


def bom_codecs(raw):
    """the codecs a leading byte-order mark names (a browser lets the BOM win over the declared charset): UTF-32 is
    checked before UTF-16, and FF FE 00 00 is read both ways (UTF-32LE, or UTF-16LE starting with U+0000). The UTF-8
    BOM needs nothing: the UTF-8 reading always runs (the BOM decodes as U+FEFF)."""
    if raw[:4] == b"\xff\xfe\x00\x00":
        return ("utf-32-le", "utf-16-le")
    if raw[:4] == b"\x00\x00\xfe\xff":
        return ("utf-32-be",)
    if raw[:2] == b"\xff\xfe":
        return ("utf-16-le",)
    if raw[:2] == b"\xfe\xff":
        return ("utf-16-be",)
    return ()


def scan_count(buf, cap, markers, charset=None, failed=None):
    """how many DISTINCT markers appear in the first ``cap`` bytes, decoded as UTF-8, when ``charset`` names another
    text codec in that charset as well, and in the encoding a leading byte-order mark names whatever the declared
    charset (a cut or invalid sequence becomes U+FFFD). Never raises. Each alternate decode runs in its own try: one
    that fails is skipped (its codec name appended to the ``failed`` list when given) and the UTF-8 reading still
    counts, so a codec that raises on the body never discards a UTF-8 hit."""
    try:
        raw = bytes(buf[:cap])
        texts = [raw.decode("utf-8", "replace")]
    except Exception:
        return 0
    alts = []
    if charset:
        alts.append((charset, raw))
        if charset in ("utf-16", "utf-32"):   # no BOM: Python reads little-endian, RFC 2781 says big-endian
            alts.append((charset + "-be", raw))
    for codec in bom_codecs(raw):
        alts.append((codec, raw[4 if codec.startswith("utf-32") else 2:]))
    for codec, data in alts:
        try:
            texts.append(data.decode(codec, "replace"))
        except Exception:
            if failed is not None:
                failed.append(codec)
    try:
        return sum(1 for m in markers if any(m in t for t in texts))
    except Exception:
        return 0


def response_charset(content_type):
    """(codec, bad): the Python codec of a declared charset other than UTF-8 (None when absent or UTF-8), or the
    declared name in ``bad`` when it is not a text codec Python can decode."""
    m = _CHARSET_RE.search(content_type or "")
    if not m:
        return None, ""
    name = m.group(1).strip().strip('"').strip()
    if not name:
        return None, ""
    try:
        ci = codecs.lookup(name)
        if not getattr(ci, "_is_text_encoding", True):
            raise LookupError(name)
        b"xx".decode(ci.name, "replace")   # the scan's own call: a codec that cannot decode bytes is not usable
    except Exception:
        return None, name[:40]
    return (None if ci.name == "utf-8" else ci.name), ""


def _encoded(value):
    v = (value or "").strip().lower()
    return v if v and v != "identity" else ""


class _Scan(object):
    """the per-response state shared by every adapter: the first max_scan bytes, the declared charset and the guard
    hooks. ``reported`` keeps a response to one observed/blocked decision event."""

    def __init__(self, guard, info):
        self.guard, self.info = guard, info
        self.markers, self.cap = guard._trip[0], guard._trip[1]
        self.buf = bytearray()
        self.charset, self.bad_charset = None, ""
        self.reported = False
        self.flagged = False       # one charset / partial not_scannable event per response (guard.js t.flagged)
        self.partial = False       # a 206 status or a Content-Range header: only one range of the body is seen
        self.offloaded = False     # one offload not_scannable event per response
        self.offload_pending = ""  # block mode: the offload header seen, reported once the response is delivered

    def offload_check(self, get, defer=False):
        """an offload header (X-Accel-Redirect, X-Sendfile, ...) with a value: one not_scannable "offload" event for
        this response (the front server sends a file the guard never sees). Scanning goes on: a body the app wrote is
        still held and refused on a hit. ``defer`` (block mode): reported by ``offload_release`` when the response is
        delivered; a refused response never reaches the front server, so it gets only its "blocked" event (as guard.js).
        ``get(name)`` returns the response header's value or ""."""
        if self.offloaded or self.offload_pending:
            return
        for h in _OFFLOAD:
            v = get(h)
            if v and str(v).strip():
                if defer:
                    self.offload_pending = h
                else:
                    self.offloaded = True
                    self.not_scannable("offload", h)
                return

    def offload_release(self):
        """the response is delivered: report a deferred offload header. Never raises."""
        h, self.offload_pending = self.offload_pending, ""
        if h and not self.offloaded:
            self.offloaded = True
            try:
                self.not_scannable("offload", h)
            except Exception as e:
                self.guard._on_error(e)

    def set_type(self, content_type):
        self.charset, self.bad_charset = response_charset(content_type)

    def set_head(self, status, content_range):
        """the response head: a 206 status or any Content-Range header marks the body partial (only one range seen)."""
        try:
            code = int(str(status).split()[0]) if status is not None else 0
        except (ValueError, IndexError):
            code = 0
        self.partial = code == 206 or bool((content_range or "").strip())

    def add(self, chunk):
        if chunk and len(self.buf) < self.cap:
            self.buf += bytes(chunk[:self.cap - len(self.buf)])

    @property
    def full(self):
        return len(self.buf) >= self.cap

    def count(self):
        """the distinct markers in what was seen; when none were found in a non-empty window, one not_scannable event
        for this response if it was not a full reading (as guard.js): an undecodable declared charset ("charset", the
        bytes were only read as UTF-8) wins over a 206 / Content-Range partial body ("partial"). A hit still blocks /
        observes as usual."""
        failed = []
        n = scan_count(self.buf, self.cap, self.markers, self.charset, failed)
        if self.charset and self.charset in failed and not self.bad_charset:
            self.bad_charset = self.charset[:40]   # the declared charset raised on these bytes: only read as UTF-8
        if not n and self.buf and not self.flagged:
            if self.bad_charset:
                self.flagged = True
                self.not_scannable("charset", self.bad_charset)
            elif self.partial:
                self.flagged = True
                self.not_scannable("partial", "")
        return n

    def event(self, action, count):
        self.reported = True
        self.guard._trip_event(self.info, action, count)

    def report(self):
        """observe (or a block-mode response delivered live): record a delivered marker once. Never raises."""
        if self.reported:
            return
        self.reported = True
        try:
            n = self.count()
            if n:
                self.event("observed", n)
        except Exception as e:
            self.guard._on_error(e)

    def not_scannable(self, reason, what):
        self.guard._trip_not_scannable(self.info, reason, _WARN[reason] % what)


def _refusal():
    from .rules import SPEC
    R = SPEC["guard"]["responses"]
    return R["blocked"]["status"], R["blocked"]["text"], R["contentType"]


# ---- the request a block-mode app sees ----------------------------------------------------------------------------
_MISSING = object()
_ACCEPT_CHARSET_PARAM = re.compile(r";\s*charset\s*=\s*(\"[^\"]*\"|[^;,]*)", re.I)


def _strip_accept_charset(accept):
    return _ACCEPT_CHARSET_PARAM.sub("", accept)


def block_meta(meta):
    """change a WSGI environ / Django request.META in place for a block-mode app (no Range / If-Range /
    Accept-Charset, no charset in Accept, Accept-Encoding identity); returns what to hand ``restore_meta``."""
    saved = {}

    def put(k, v):
        if k not in saved:
            saved[k] = meta.get(k, _MISSING)
        if v is None:
            meta.pop(k, None)
        else:
            meta[k] = v
    for k in ("HTTP_RANGE", "HTTP_IF_RANGE", "HTTP_ACCEPT_CHARSET"):
        if k in meta:
            put(k, None)
    put("HTTP_ACCEPT_ENCODING", "identity")
    acc = meta.get("HTTP_ACCEPT")
    if isinstance(acc, str) and "charset" in acc.lower():
        put("HTTP_ACCEPT", _strip_accept_charset(acc))
    return saved


def restore_meta(meta, saved):
    for k, v in saved.items():
        if v is _MISSING:
            meta.pop(k, None)
        else:
            meta[k] = v


_DROP_HEADERS = (b"range", b"if-range", b"accept-charset", b"accept-encoding")


def app_scope(guard, scope):
    """the ASGI scope the app gets while the tripwire is on: a copy without the pathsend / zerocopysend extensions;
    in block mode also with the request headers a block-mode app sees (see block_meta). The original is untouched."""
    sc = dict(scope)
    ext = scope.get("extensions")
    if isinstance(ext, dict) and any(k in ext for k in _FILE_SENDS):
        sc["extensions"] = {k: v for k, v in ext.items() if k not in _FILE_SENDS}
    if guard.mode() == "block":
        hs = []
        for k, v in scope.get("headers") or ():
            name = bytes(k).lower()
            if name in _DROP_HEADERS:
                continue
            if name == b"accept" and b"charset" in bytes(v).lower():
                v = _strip_accept_charset(bytes(v).decode("latin-1")).encode("latin-1")
            hs.append((k, v))
        hs.append((b"accept-encoding", b"identity"))
        sc["headers"] = hs
    return sc


# ---- ASGI -----------------------------------------------------------------------------------------------------------
def _asgi_header(msg, name):
    want = name.encode("latin-1")
    for k, v in msg.get("headers") or ():
        if bytes(k).lower() == want:
            return bytes(v).decode("latin-1")
    return ""


class AsgiSend(object):
    """wraps an ASGI ``send`` for one response. Call ``await finish()`` after the app returns (or raises)."""

    def __init__(self, guard, info, send):
        self.s = _Scan(guard, info)
        self.send = send
        self.block = guard.mode() == "block"
        self.state = "buffering"   # buffering | live | blocked | done
        self.counting = False      # block mode, live: count the body up to max_scan and record a delivered marker
        self.start = None
        self.held = []

    def scope(self, scope):
        """the scope to hand the app (fail open: the original on any error)."""
        try:
            return app_scope(self.s.guard, scope)
        except Exception as e:
            self.s.guard._on_error(e)
            return scope

    async def __call__(self, msg):
        if self.block:
            await self._block(msg)
        else:
            self._observe(msg)
            await self.send(msg)

    # observe: never buffers, never delays; a side copy of the first max_scan bytes is scanned
    def _observe(self, msg):
        if self.state != "buffering":
            return
        try:
            t = msg.get("type")
            if t == "http.response.start":
                self.s.offload_check(lambda h: _asgi_header(msg, h))
                enc = _encoded(_asgi_header(msg, "content-encoding"))
                if enc:
                    self.state = "done"
                    self.s.not_scannable("encoding", enc)
                else:
                    self.s.set_type(_asgi_header(msg, "content-type"))
                    self.s.set_head(msg.get("status"), _asgi_header(msg, "content-range"))
            elif t == "http.response.body":
                self.s.add(msg.get("body") or b"")
                if self.s.full or not msg.get("more_body", False):
                    self.state = "done"
                    self.s.report()
            elif t in _FILE_SENDS:
                self.state = "done"
                self.s.report()
                self.s.not_scannable("file", t)
        except Exception as e:
            self.s.guard._on_error(e)

    def _count_live(self, msg):
        try:
            self.s.add(msg.get("body") or b"")
            if self.s.full or not msg.get("more_body", False):
                self.counting = False
                self.s.report()
        except Exception as e:
            self.counting = False
            self.s.guard._on_error(e)

    async def _live(self):
        """replay what is held; the rest streams live (counted while ``counting``)."""
        self.state = "live"
        self.s.offload_release()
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
        """what to do with one message while buffering: 'forward' (send it, keep buffering), 'hold', 'skip',
        'live' (replay + send this one live), 'live-held' (this one is already held: replay), 'refuse:<n>' or
        'end' (held, scanned clean: replay and finish)."""
        t = msg.get("type")
        if t == "http.response.start" and self.start is None:
            self.start = msg
            self.s.set_head(msg.get("status"), _asgi_header(msg, "content-range"))
            self.s.offload_check(lambda h: _asgi_header(msg, h), defer=True)
            if _SSE_RE.match(_asgi_header(msg, "content-type")):
                self.counting = True   # a live stream: still counted, a delivered marker is recorded
                self.s.set_type(_asgi_header(msg, "content-type"))
                return "live-held"
            enc = _encoded(_asgi_header(msg, "content-encoding"))
            if enc:
                self.s.not_scannable("encoding", enc)
                return "live-held"
            self.s.set_type(_asgi_header(msg, "content-type"))
            return "hold"
        if self.start is None:
            if t == "http.response.body" or t in _FILE_SENDS:
                self.s.not_scannable("unscanned", "a body was sent before the response head")
                return "live"
            return "forward"   # an informational / extension message before the head: not body, keep buffering
        if t != "http.response.body":
            # a non-body message after the head (pathsend, zerocopysend, trailers): what is held is decided first
            n = self.s.count()
            if n:
                return "refuse:%d" % n
            if t in _FILE_SENDS:
                self.s.not_scannable("file", t)
            else:
                self.counting = True   # e.g. trailers: the rest of the body is still counted, a marker recorded
            return "live"
        body, more = msg.get("body") or b"", msg.get("more_body", False)
        if not body and more:
            return "skip"   # an empty body message: nothing to scan, nothing to hold (no flush to honour)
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
            if self.counting and msg.get("type") == "http.response.body":
                self._count_live(msg)
            await self.send(msg)
            return
        try:
            what = self._decide(msg)
        except Exception as e:   # fail open: deliver the original
            self.s.guard._on_error(e)
            self.counting = False
            what = "live-held" if (any(m is msg for m in self.held) or msg is self.start) else "live"
        if what in ("hold", "skip"):
            return
        if what == "forward":
            await self.send(msg)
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
        """the app returned (or raised): observe records what was seen; a block-mode response still held is scanned
        and refused or delivered; one that went live records a delivered marker."""
        if not self.block:
            if self.state == "buffering":
                self.state = "done"
                self.s.report()
            return
        if self.state == "live":
            if self.counting:
                self.counting = False
                self.s.report()
            return
        if self.state != "buffering" or self.start is None:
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


class _Closing(object):
    """the body iterable handed back to the WSGI server: iterates ``it``; ``close()`` closes it, then runs
    ``finalize`` once (the server calls close() even when the client went away early)."""

    def __init__(self, it, finalize):
        self._it, self._finalize, self._closed = it, finalize, False

    def __iter__(self):
        return self._it

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            close = getattr(self._it, "close", None)
            if close is not None:
                close()
        finally:
            self._finalize()


def _once(fn):
    done = []

    def run():
        if not done:
            done.append(True)
            fn()
    return run


def _close(result):
    close = getattr(result, "close", None)
    if close is not None:
        close()


def wsgi_call(guard, info, app, environ, start_response):
    s = _Scan(guard, info)
    if guard.mode() != "block":
        return _wsgi_observe(s, app, environ, start_response)
    try:
        env = dict(environ)
        block_meta(env)
    except Exception as e:   # fail open: the app gets the original environ
        guard._on_error(e)
        env = environ
    return _wsgi_block(s, app, env, start_response)


def _wsgi_observe(s, app, environ, start_response):
    st = {"skip": False}

    def feed(chunk):
        if st["skip"] or s.reported:
            return
        try:
            s.add(chunk)
            if s.full:
                s.report()
        except Exception as e:
            s.guard._on_error(e)

    def sr(status, headers, exc_info=None):
        try:
            s.offload_check(lambda h: _wsgi_header(headers, h))
            enc = _encoded(_wsgi_header(headers, "content-encoding"))
            if enc and not st["skip"]:
                st["skip"] = True
                s.not_scannable("encoding", enc)
            elif not enc:
                s.set_type(_wsgi_header(headers, "content-type"))
                s.set_head(status, _wsgi_header(headers, "content-range"))
        except Exception as e:
            s.guard._on_error(e)
        w = start_response(status, headers, exc_info) if exc_info is not None else start_response(status, headers)

        def write(data):   # the legacy write() callable: delivered at once, a side copy counted
            feed(data)
            return w(data)
        return write

    result = app(environ, sr)
    closer = _once(lambda: _close(result))

    def body():
        try:
            for chunk in result:
                feed(chunk)
                yield chunk
            if not st["skip"]:
                s.report()
        finally:
            closer()

    def finalize():
        try:
            if not st["skip"]:
                s.report()
        finally:
            closer()
    return _Closing(body(), finalize)


class _WsgiBlock(object):
    """block-mode state for one WSGI response: the deferred head, the held chunks (from the iterable or write())."""

    def __init__(self, s, start_response):
        self.s, self.sr0 = s, start_response
        self.head = None
        self.live = False
        self.real_write = None
        self.held = []
        self.checked = False
        self.refused = 0
        self.counting = False

    def start_response(self, status, headers, exc_info=None):
        if self.live:
            self.real_write = self.sr0(status, headers, exc_info) if exc_info is not None else self.sr0(status, headers)
            return self.real_write
        self.head = (status, list(headers), exc_info)   # deferred (a later call with exc_info replaces it)
        self.checked = False
        try:
            self.s.set_head(status, _wsgi_header(headers, "content-range"))
            self.s.offload_pending = ""   # a later start_response (exc_info) replaces the head
            self.s.offload_check(lambda h: _wsgi_header(headers, h), defer=True)
        except Exception as e:   # fail open: never break the app's start_response
            self.s.guard._on_error(e)
        return self.write

    def go_live(self):
        self.live = True
        self.s.offload_release()
        head, self.head = self.head, None
        if head is not None:
            self.real_write = self.sr0(head[0], head[1], head[2]) if head[2] is not None else self.sr0(head[0], head[1])

    def count(self, chunk):
        if not self.counting:
            return
        try:
            self.s.add(chunk)
            if self.s.full:
                self.counting = False
                self.s.report()
        except Exception as e:
            self.counting = False
            self.s.guard._on_error(e)

    def feed(self, chunk):
        """one body chunk while not live: None (held), "refuse", or the chunks to deliver now, in order (live)."""
        what = "hold"
        try:
            if self.head is None:
                self.s.not_scannable("unscanned", "a body was sent before start_response")
                what = "live"
            elif not self.checked:
                self.checked = True
                hs = self.head[1]
                enc = _encoded(_wsgi_header(hs, "content-encoding"))
                ct = _wsgi_header(hs, "content-type")
                if enc:
                    self.s.not_scannable("encoding", enc)
                    what = "live"
                else:
                    self.s.set_type(ct)
                    if _SSE_RE.match(ct):
                        self.counting = True   # a live stream: still counted, a delivered marker is recorded
                        what = "live"
            if what == "hold" and chunk:
                self.held.append(chunk)
                self.s.add(chunk)
                if self.s.full:
                    n = self.s.count()
                    what = "refuse:%d" % n if n else "live-held"
        except Exception as e:   # fail open
            self.s.guard._on_error(e)
            self.counting = False
            what = "live-held" if (self.held and self.held[-1] is chunk) else "live"
        if what == "hold":
            return None
        if what.startswith("refuse:"):
            self.refused = int(what[7:])
            self.held = []
            return "refuse"
        out, self.held = self.held, []
        if what == "live":
            self.count(chunk)
            out.append(chunk)
        self.go_live()
        return out

    def end(self):
        """the body ended: None (refuse) or the held chunks to deliver."""
        if self.live:
            if self.counting:
                self.counting = False
                self.s.report()
            return []
        try:
            n = self.s.count()
        except Exception as e:
            self.s.guard._on_error(e)
            n = 0
        if n and self.head is not None:
            self.refused = n
            self.held = []
            return None
        out, self.held = self.held, []
        self.go_live()
        return out

    def write(self, data):
        """the legacy write() callable: held and scanned like the iterable (PEP 3333 lets write() buffer)."""
        if self.refused:
            return None   # the refusal is decided: the app's later writes are swallowed
        if self.live:
            self.count(data)
            return self.real_write(data) if self.real_write is not None else None
        out = self.feed(data)
        if out is None or out == "refuse":
            return None
        for c in out:
            if self.real_write is not None:
                self.real_write(c)
        return None

    def refusal(self):
        status, text, ct = _refusal()
        try:
            self.s.event("blocked", self.refused)
        except Exception as e:
            self.s.guard._on_error(e)
        self.sr0("%d %s" % (status, text), [("content-type", ct)])
        return text.encode("utf-8")


def _wsgi_block(s, app, environ, start_response):
    b = _WsgiBlock(s, start_response)
    result = app(environ, b.start_response)
    closer = _once(lambda: _close(result))

    def body():
        try:
            if b.refused:   # decided while the app was still calling write()
                yield b.refusal()
                return
            for chunk in result:
                if b.live:
                    b.count(chunk)
                    yield chunk
                    continue
                out = b.feed(chunk)
                if out is None:
                    continue
                if out == "refuse":
                    yield b.refusal()
                    return
                for c in out:
                    yield c
            out = b.end()
            if out is None:
                yield b.refusal()
                return
            for c in out:
                yield c
        finally:
            closer()
    return _Closing(body(), closer)


def _chain(held, rest):
    for c in held:
        yield c
    for c in rest:
        yield c


def _chain_raise(held, exc):
    for c in held:
        yield c
    raise exc


# ---- Django ---------------------------------------------------------------------------------------------------------
def django_block_request(request):
    """change request.META for a block-mode view (see block_meta); returns what to hand ``django_restore_request``.
    A ``request.headers`` cached by an earlier middleware is set aside so the view reads the changed META."""
    saved = block_meta(request.META)
    cached = request.__dict__.pop("headers", _MISSING) if hasattr(request, "__dict__") else _MISSING
    return saved, cached


def django_restore_request(request, token):
    saved, cached = token
    restore_meta(request.META, saved)
    if hasattr(request, "__dict__"):
        request.__dict__.pop("headers", None)
        if cached is not _MISSING:
            request.__dict__["headers"] = cached


def _observed(s, source, guard):
    """yield the source unchanged, counting the first max_scan bytes; a marker is recorded at max_scan, at the end,
    or when the response is closed early (finally)."""
    try:
        for chunk in source:
            if not s.reported:
                try:
                    s.add(chunk)
                    if s.full:
                        s.report()
                except Exception as e:
                    guard._on_error(e)
            yield chunk
    finally:
        s.report()


def django_response(guard, info, response, make_refusal):
    """scan a Django response; returns the response to send (the original, or ``make_refusal()`` on a block hit). An
    offload header is reported only when the original response is delivered."""
    s = _Scan(guard, info)
    out = _django_scan(s, guard, response, make_refusal)
    if out is response:
        s.offload_release()
    return out


async def _aobserved(s, source, guard):
    """_observed for an async streaming_content: yielded unchanged, the first max_scan bytes counted; recorded at
    max_scan, at the end, or when the response is closed early (finally)."""
    try:
        async for chunk in source:
            if not s.reported:
                try:
                    s.add(chunk)
                    if s.full:
                        s.report()
                except Exception as e:
                    guard._on_error(e)
            yield chunk
    finally:
        s.report()


async def _achain(held, ait, exc=None):
    for c in held:
        yield c
    if exc is not None:
        raise exc
    if ait is None:
        return
    while True:
        try:
            c = await ait.__anext__()
        except StopAsyncIteration:
            return
        yield c


async def _aclose(guard, response, ait):
    for close in (getattr(ait, "aclose", None), getattr(response, "close", None)):
        if close is None:
            continue
        try:
            r = close()
            if hasattr(r, "__await__"):
                await r
        except Exception as e:
            guard._on_error(e)


_HOLD_ASYNC = object()   # _django_scan: an async streaming body that the async middleware must hold (block mode)


async def django_response_async(guard, info, response, make_refusal, run_sync=None):
    """django_response for the async middleware (ASGI): an async streaming response is held in block mode (up to
    max_scan bytes, never more) and refused or released, as a sync one. ``run_sync`` runs the sync scan (which may
    pull a sync generator's first chunks, ORM queries included) off the event loop."""
    s = _Scan(guard, info)
    if run_sync is not None:
        out = await run_sync(_django_scan)(s, guard, response, make_refusal, True)
    else:
        out = _django_scan(s, guard, response, make_refusal, can_await=True)
    if out is _HOLD_ASYNC:
        out = await _django_hold_async(s, guard, response, make_refusal)
    if out is response:
        s.offload_release()
    return out


async def _django_hold_async(s, guard, response, make_refusal):
    try:
        ait = response.streaming_content.__aiter__()
    except Exception as e:   # fail open: delivered, and never silent
        guard._on_error(e)
        s.not_scannable("async", "async streaming response")
        return response
    held = []
    try:
        while not s.full:
            try:
                chunk = await ait.__anext__()
            except StopAsyncIteration:
                ait = None
                break
            held.append(chunk)
            s.add(chunk)
    except Exception as e:   # the view's own iterator raised: what it gave is decided first
        n = s.count()
        if n:
            s.event("blocked", n)
            await _aclose(guard, response, None)
            return make_refusal()
        response.streaming_content = _achain(held, None, e)   # clean: deliver it, then the view's error
        return response
    try:
        n = s.count()
    except Exception as e:   # fail open: what is held is delivered
        guard._on_error(e)
        n = 0
    if n:
        s.event("blocked", n)
        await _aclose(guard, response, ait)
        return make_refusal()
    response.streaming_content = _achain(held, ait)
    return response


def _django_scan(s, guard, response, make_refusal, can_await=False):
    block = guard.mode() == "block"
    try:
        enc = _encoded(response.get("Content-Encoding") if hasattr(response, "get") else "")
        ct = (response.get("Content-Type") if hasattr(response, "get") else "") or ""
        sse = bool(_SSE_RE.match(ct))
        streaming = bool(getattr(response, "streaming", False))
        if hasattr(response, "get"):
            s.offload_check(lambda h: response.get(h) or "", defer=True)
        if enc:
            s.not_scannable("encoding", enc)
            return response
        s.set_type(ct)
        s.set_head(getattr(response, "status_code", 200), (response.get("Content-Range") if hasattr(response, "get") else "") or "")
        if streaming and getattr(response, "is_async", False):
            if block and not sse:
                if can_await:
                    return _HOLD_ASYNC   # the async middleware holds it (django_response_async)
                s.not_scannable("async", "async streaming response")
                return response
            # observe mode, or a block-mode event stream delivered live: counted as it goes out
            response.streaming_content = _aobserved(s, response.streaming_content, guard)
            return response
        if not streaming:
            s.add(response.content)
            n = s.count()
            if n and block and not sse:
                s.event("blocked", n)
                return make_refusal()
            if n:
                s.offload_release()      # guard.js order: a delivered offloaded response's not_scannable event first
                s.event("observed", n)   # observe mode, or a block-mode event stream delivered live
            return response
        if block and not sse:
            it = iter(response.streaming_content)
            held = []
            try:
                for chunk in it:
                    held.append(chunk)
                    s.add(chunk)
                    if s.full:
                        break
            except Exception as e:   # the view's own iterator raised: what it gave is decided first
                n = s.count()
                if n:
                    s.event("blocked", n)
                    try:
                        response.close()
                    except Exception as e2:
                        guard._on_error(e2)
                    return make_refusal()
                response.streaming_content = _chain_raise(held, e)   # clean: deliver it, then the view's error
                return response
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
        # observe mode, or a block-mode event stream delivered live: counted as it goes out
        response.streaming_content = _observed(s, response.streaming_content, guard)
        return response
    except Exception as e:   # fail open
        guard._on_error(e)
        return response
