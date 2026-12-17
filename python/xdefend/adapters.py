"""Ready-made ASGI and WSGI middleware for the XDefend guard. The guard reads the RAW path and query (never a path
the server already decoded, which would decode twice), the headers, the source IP and the body, which your app still
gets unchanged.

Bodies (python/README.md "Bodies"; the same policy as the Go port and the front door). Python apps read a body
whatever its Content-Type says (FastAPI's request.json() and Django's json.loads(request.body) ignore it), so every
body is read except a declared binary upload (BINARY_TYPES), chunked or not, up to max_read bytes (default
guard.bodyReadCap, 102,400: body-parser's 100 kB):
  - JSON first (decoded as json.loads(bytes) decodes it), else a urlencoded form (a declared form type, or text that
    is strictly k=v(&k=v)*), else the raw text. A whole body that parses is inspected parsed (whitespace padding
    cannot push a field past max_body); a longer one, or one that does not parse, as its raw text.
  - multipart/*: the text fields (parts without a filename), at most MAX_PARTS, base64 fields decoded.
  - a declared binary type is never refused; it is inspected only when it is whole and parses as a JSON object or
    array (an app's json.loads would still read it).
  - gzip / x-gzip / deflate are inflated first (at most max_read bytes); any other Content-Encoding is not read.
  - a body the guard could not read whole is marked info["unread"] = "too-large" (past max_read) or "encoding" (a
    Content-Encoding it cannot undo): block mode answers 413 / 415 (rules body.too-large / body.encoding, after every
    other rule), observe mode only reports it. Opt out with disable=[...] or raise max_read."""

import base64
import codecs
import io
import json
import re
import zlib
from .rules import SPEC, js_json_parse, lenient_decode, utf8_text

READ_CAP = SPEC["guard"]["bodyReadCap"]
_JSON_CT = re.compile(r"application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b", re.I | re.A)  # never application/jsonp
_FORM_CT = re.compile(r"application/x-www-form-urlencoded\b", re.I | re.A)
_MULTIPART_CT = re.compile(r"multipart/", re.I | re.A)
# declared binary uploads, never read as text: the front door's list (front/shared.js BINARY_TYPE) minus multipart/
BINARY_TYPES = r"(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b"
_BINARY_CT = re.compile(BINARY_TYPES, re.I | re.A)
_FORMISH = re.compile(r"\A[^\s&=]+=[^\s&]*(?:&[^\s&=]+=[^\s&]*)*\Z")  # strict k=v(&k=v)*: prose is never a form
_INFLATE = {"gzip": 31, "x-gzip": 31, "deflate": 15}  # zlib wbits: gzip wrapper / zlib wrapper (body-parser's)
MAX_PARTS = 1000  # Django's DATA_UPLOAD_MAX_NUMBER_FIELDS and Starlette's max_fields: past it the app refuses the body
_CHARSET = re.compile(r';\s*charset\s*=\s*"?([^";\s]*)', re.I | re.A)
_BOUNDARY = re.compile(r';\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^";\s]{1,200}))', re.I | re.A)
_PART_NAME = re.compile(r'(?:^|;)\s*name\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]*))', re.I | re.A)
_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_PART_FILENAME = re.compile(r"(?:^|;)\s*filename\*?\s*=", re.I | re.A)
_UTF8_FAMILY = frozenset(["utf-8", "utf-8-sig", "ascii"])  # read as utf8_text (ASCII is a subset; a BOM is dropped)
_HIGH_ESCAPE = re.compile(r"%[89a-fA-F][0-9a-fA-F]")


class _Uninspectable(object):
    """the body marker for bytes the guard cannot read the way the app would (guard.decide answers it as the rule
    body.uninspectable: blocked in block mode, reported in observe mode)."""
    __slots__ = ()

    def __repr__(self):
        return "UNINSPECTABLE"


UNINSPECTABLE = _Uninspectable()
_SAFE = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/")

# Node's http module (IncomingMessage): for these a repeated header keeps its FIRST value; set-cookie becomes a list;
# cookie is joined with "; "; every other repeated header is joined with ", "
_FIRST_ONLY = frozenset(["age", "authorization", "content-length", "content-type", "etag", "expires", "from", "host", "if-modified-since",
                         "if-unmodified-since", "last-modified", "location", "max-forwards", "proxy-authorization", "referer",
                         "retry-after", "server", "user-agent"])


def encode_path(b):
    """percent-encode a decoded path's bytes back into a raw path ('%' included, so it is never decoded twice)."""
    return "".join(chr(x) if x in _SAFE else "%%%02X" % x for x in b)


def body_kind(guard, headers):
    """None (inspection off), "binary" (a declared binary upload), "json", "form", "multipart" or "any" (any other
    type, or none)."""
    if not guard._inspect_body:
        return None
    ct = headers.get("content-type", "")
    ct = ct.strip() if isinstance(ct, str) else ""
    if _BINARY_CT.match(ct):
        return "binary"
    if _JSON_CT.match(ct):
        return "json"
    if _FORM_CT.match(ct):
        return "form"
    if _MULTIPART_CT.match(ct):
        return "multipart"
    return "any"


def body_plan(guard, headers):
    """(kind, encoding to inflate or None, unread or None) for a request's headers, before any byte is read."""
    kind = body_kind(guard, headers)
    if kind is None:
        return None, None, None
    enc = headers.get("content-encoding") or ""
    enc = enc.strip().lower() if isinstance(enc, str) else "?"
    if enc in ("", "identity"):
        return kind, None, None
    if enc in _INFLATE:
        return kind, enc, None
    return (None, None, None) if kind == "binary" else (kind, None, "encoding")


def skip_read(guard, kind, content_length):
    """block mode answers a body declared past max_read without reading it (413), as Go and Express do."""
    return (kind != "binary" and content_length is not None and content_length > guard._max_read
            and guard._too_large_on and guard.mode() == "block")


def _int(v):
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _inflate(data, enc, cap, complete):
    """(bytes, whole) for a gzip / deflate body, at most cap bytes (a zip bomb stops there); (None, False) when the
    bytes do not inflate, or hold more than one gzip member (the app may inflate the rest)."""
    d = zlib.decompressobj(_INFLATE[enc])
    try:
        out = d.decompress(data, cap + 1)
    except zlib.error:
        return None, False
    if len(out) > cap:
        return out[:cap], False
    if complete and (not d.eof or d.unused_data):
        return None, False
    return out, complete


def parse_form(text):
    """express.urlencoded() (querystring): a flat dict, a repeated key becomes a list, '+' is a space."""
    out = {}
    for piece in text.split("&"):
        if piece == "":
            continue
        i = piece.find("=")
        k, v = (piece, "") if i < 0 else (piece[:i], piece[i + 1:])
        _add(out, lenient_decode(k.replace("+", " ")), lenient_decode(v.replace("+", " ")))
    return out


def _add(out, k, v):
    if k in out:
        cur = out[k]
        if isinstance(cur, list):
            cur.append(v)
        else:
            out[k] = [cur, v]
    else:
        out[k] = v


def _declared_charsets(content_type):
    """every charset parameter, in order: a repeated one is ambiguous (Django keeps the LAST, others the first)."""
    if not isinstance(content_type, str):
        return []
    return [m.strip().lower() for m in _CHARSET.findall(content_type)]


def _codec_name(enc):
    try:
        return codecs.lookup(enc).name
    except (LookupError, TypeError, ValueError):
        return None


def _decode_as(enc, data, complete):
    """data decoded with codec enc as the app would: strictly (surrogatepass, as json.loads(bytes)) when whole; a cut
    body ends on a code-unit boundary. None when enc is unknown or the bytes do not decode."""
    try:
        name = codecs.lookup(enc).name
    except (LookupError, TypeError, ValueError):
        return None
    if name in _UTF8_FAMILY:
        return utf8_text(data)
    try:
        if complete:
            return data.decode(name, "surrogatepass")
        return codecs.getincrementaldecoder(name)("replace").decode(data, final=False)
    except Exception:
        return None


def _one_text(data, encs, complete):
    """the text every one of encs reads from data, or UNINSPECTABLE when two read differently or one cannot."""
    if all(_codec_name(e) in ("utf-8", "utf-8-sig") for e in encs):
        return utf8_text(data)  # the common case, unchanged
    texts = set()
    for e in encs:
        t = _decode_as(e, data, complete)
        if t is None:
            return UNINSPECTABLE
        texts.add(t)
    return texts.pop() if len(texts) == 1 else UNINSPECTABLE


def body_text(kind, data, complete, content_type=None):
    """the body bytes as text, read the way the app reads them, or UNINSPECTABLE.
    JSON and any other read type: Python apps call json.loads(bytes) (Django, Starlette and FastAPI's request.json(),
    Flask's get_json), which picks UTF-8, UTF-16 or UTF-32 from a BOM or the null-byte pattern
    (json.detect_encoding) and ignores any declared charset; others (Django REST framework, a text read) decode with
    the declared charset. Every way the app might read the bytes must give the same text, else the body is
    uninspectable: an attack sent as UTF-16 would otherwise reach the app while the guard reads garbage.
    Forms: read with the declared charset (Django's request.encoding), UTF-8 when none; a %XX escape of a high byte
    under any charset but UTF-8 is percent-decoded differently by the app, so that body is uninspectable too."""
    declared = _declared_charsets(content_type)
    if kind == "form":
        encs = [] if declared else ["utf-8"]
    else:
        try:
            encs = [json.detect_encoding(data)]
        except Exception:
            encs = ["utf-8"]
    text = _one_text(data, encs + declared, complete)
    if text is not UNINSPECTABLE and kind == "form" and any(_codec_name(e) not in _UTF8_FAMILY for e in declared) \
            and _HIGH_ESCAPE.search(text):
        return UNINSPECTABLE
    return text


def parse_multipart(data, content_type, complete):
    """the text fields of a multipart body (parts with a filename are uploads, skipped), as a flat dict (a repeated
    name becomes a list); a base64 field is decoded (Django does). None when it has no boundary or no part;
    UNINSPECTABLE when a field cannot be read the way the app would (another transfer encoding, a charset that reads
    two ways)."""
    m = _BOUNDARY.search(content_type or "")
    if not m:
        return None
    delim = b"--" + (m.group(1) or m.group(2)).encode("latin-1", "replace")
    # a delimiter must sit on its own line (python-multipart and Werkzeug split only there, Django anywhere): one in
    # the middle of a line would hide a part from the guard or from the app, so that body is uninspectable
    at = data.find(delim, 1)
    while at > 0:
        after = data[at + len(delim):at + len(delim) + 2]
        if data[at - 1:at] != b"\n" or (after not in (b"\r\n", b"--") and not after.startswith(b"\n")
                                         and at + len(delim) + len(after) < len(data)):
            return UNINSPECTABLE
        at = data.find(delim, at + 1)
    pieces = data.split(delim)
    if len(pieces) < 2:
        return None
    declared = _declared_charsets(content_type)
    out, last = {}, len(pieces) - 1
    for i in range(1, min(last, MAX_PARTS) + 1):
        piece = pieces[i]
        if piece.startswith(b"--"):
            break  # the closing delimiter
        piece = piece[2:] if piece.startswith(b"\r\n") else piece[1:] if piece.startswith(b"\n") else piece
        h, sep = piece.find(b"\r\n\r\n"), 4
        if h < 0:
            h, sep = piece.find(b"\n\n"), 2
        if h < 0:
            break  # headers cut off
        headers = {}
        for line in re.split(r"\r?\n", utf8_text(piece[:h])):
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        value = piece[h + sep:]
        cut = i == last  # no delimiter after it: the body ended (or was cut) inside this part
        if not cut:
            value = value[:-2] if value.endswith(b"\r\n") else value[:-1] if value.endswith(b"\n") else value
        cd = headers.get("content-disposition", "")
        bare = _QUOTED.sub('""', cd)  # parameters are found outside quoted values only (name="x;filename=y" is a field)
        if '"' in bare.replace('""', ""):
            return UNINSPECTABLE
        if _PART_FILENAME.search(bare):
            continue
        nm = _PART_NAME.search(cd)
        name = (nm.group(1) or nm.group(2) or "") if nm and _PART_NAME.search(bare) else ""
        cte = headers.get("content-transfer-encoding", "").lower()
        if cte == "base64":
            v = re.sub(rb"\s+", b"", value)
            try:
                value = base64.b64decode(v[:len(v) // 4 * 4] if cut else v, validate=True)
            except Exception:
                return UNINSPECTABLE
        elif cte not in ("", "7bit", "8bit", "binary"):
            return UNINSPECTABLE
        text = _one_text(value, ["utf-8"] + declared + _declared_charsets(headers.get("content-type")), complete or not cut)
        if text is UNINSPECTABLE:
            return text
        _add(out, name, text)
    return out


def body_for_guard(kind, data, complete, content_type=None):
    """what the guard inspects for these body bytes: the parsed body (a dict or list) when it is whole and parses, else
    the raw text; UNINSPECTABLE when the guard cannot read the bytes the way the app would (see body_text)."""
    if kind == "multipart":
        fields = parse_multipart(data, content_type, complete)
        if fields is not None:
            return fields
        kind = "any"
    text = body_text(kind, data, complete, content_type)
    if text is UNINSPECTABLE or not complete:
        return text
    if kind in ("json", "any"):
        try:
            doc = js_json_parse(text)
            if isinstance(doc, (dict, list)):  # body-parser's strict mode: an object or an array
                return doc
        except Exception:
            pass
    if kind == "form" or (kind == "any" and _FORMISH.match(text)):
        try:
            return parse_form(text)
        except Exception:
            pass
    return text


def _binary_json(data):
    """a declared binary body an app's json.loads(bytes) would still read: the parsed object or array, else None."""
    text = body_text("json", data, True)
    if text is UNINSPECTABLE or text.lstrip()[:1] not in ("{", "["):
        return None
    try:
        doc = js_json_parse(text)
    except Exception:
        return None
    return doc if isinstance(doc, (dict, list)) else None


def body_info(kind, enc, data, complete, content_type, cap):
    """(what the guard inspects or None, unread or None) for the first bytes of a body (at most cap + 1)."""
    if enc:
        out, ok = _inflate(data, enc, cap, complete)
        if out is None:
            return None, (None if kind == "binary" else "encoding")
        data, complete = out, ok
    complete = complete and len(data) <= cap
    if kind == "binary":
        return (_binary_json(data) if complete and data else None), None
    if not data:
        return None, (None if complete else "too-large")
    return body_for_guard(kind, data, complete, content_type), (None if complete else "too-large")


def source_ip(guard, x, peer, xff):
    """ip_of(x) when given (a raising ip_of is reported and the request is still checked, without an IP, as guard.js
    does), else guard.ip_from(peer, xff)."""
    if guard._ip_of:
        try:
            return guard._ip_of(x) or None
        except Exception as e:
            guard._on_error(e)
            return None
    return guard.ip_from(peer, xff)


def _headers_from_asgi(scope):
    h = {}
    for k, v in scope.get("headers") or []:
        name = k.decode("latin-1").lower()
        val = v.decode("latin-1")
        if name not in h:
            h[name] = [val] if name == "set-cookie" else val
        elif name == "set-cookie":
            h[name].append(val)
        elif name == "cookie":
            h[name] = h[name] + "; " + val
        elif name not in _FIRST_ONLY:
            h[name] = h[name] + ", " + val
    return h


def asgi_middleware(guard, app):
    async def middleware(scope, receive, send):
        if scope.get("type") != "http":
            await app(scope, receive, send)
            return
        pending = []
        try:
            headers = _headers_from_asgi(scope)
            raw = scope.get("raw_path")
            path = raw.decode("latin-1") if raw else encode_path((scope.get("root_path", "") + scope.get("path", "/")).encode("utf-8", "surrogatepass"))
            qs = (scope.get("query_string") or b"").decode("latin-1")
            info = {"method": scope.get("method", "GET"), "url": path + ("?" + qs if qs else ""), "headers": headers}
            peer = (scope.get("client") or [None])[0]
            info["ip"] = source_ip(guard, scope, peer, headers.get("x-forwarded-for"))
            kind, enc, unread = body_plan(guard, headers)
            if kind and not unread:
                if skip_read(guard, kind, _int(headers.get("content-length"))):
                    unread = "too-large"
                else:
                    # read up to cap + 1 bytes, content-length or not (chunked bodies too); every message is replayed
                    cap, body, more, ended = guard._max_read, b"", True, False
                    while more:
                        msg = await receive()
                        pending.append(msg)
                        if msg.get("type") != "http.request":
                            break
                        body += msg.get("body", b"")
                        ended = not msg.get("more_body", False)
                        more = not ended and len(body) <= cap
                    got, unread = body_info(kind, enc, body, ended, headers.get("content-type"), cap)
                    if got is not None:
                        info["body"] = got
            if unread:
                info["unread"] = unread
            d = guard.decide(info)
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None

        async def replay():
            if pending:
                return pending.pop(0)
            return await receive()

        if not d or not d["respond"]:
            await app(scope, replay if pending else receive, send)
            return
        r = d["respond"]
        hs = [(b"content-type", SPEC["guard"]["responses"]["contentType"].encode("latin-1"))] + [(k.encode("latin-1"), str(v).encode("latin-1")) for k, v in (r.get("headers") or {}).items()]
        await send({"type": "http.response.start", "status": r["status"], "headers": hs})
        await send({"type": "http.response.body", "body": r["text"].encode("utf-8")})

    return middleware


def _headers_from_environ(env):
    # the WSGI server already merged repeated headers into one HTTP_* value (most join them with ",")
    h = {}
    for k, v in env.items():
        if k.startswith("HTTP_"):
            h[k[5:].replace("_", "-").lower()] = v
    if env.get("CONTENT_TYPE"):
        h["content-type"] = env["CONTENT_TYPE"]
    if env.get("CONTENT_LENGTH"):
        h["content-length"] = env["CONTENT_LENGTH"]
    return h


def info_from_environ(guard, env, read_body=None):
    """the request info from a WSGI environ (Django's request.META is one too). read_body(cap) -> (bytes, whole) or
    None: at most cap + 1 bytes of the body and whether that is the whole body. info["unread"] is set for a body the
    guard could not read whole ("too-large" / "encoding")."""
    headers = _headers_from_environ(env)
    raw = env.get("RAW_URI") or env.get("REQUEST_URI")
    if not raw:
        p = (env.get("SCRIPT_NAME", "") + env.get("PATH_INFO", "")) or "/"
        qs = env.get("QUERY_STRING", "")
        raw = encode_path(p.encode("latin-1", "replace")) + ("?" + qs if qs else "")
    info = {"method": env.get("REQUEST_METHOD", "GET"), "url": raw, "headers": headers}
    peer = env.get("REMOTE_ADDR")
    info["ip"] = source_ip(guard, env, peer, headers.get("x-forwarded-for"))
    kind, enc, unread = body_plan(guard, headers)
    if kind and not unread and read_body:
        if skip_read(guard, kind, _int(env.get("CONTENT_LENGTH"))):
            unread = "too-large"
        else:
            got = read_body(guard._max_read)
            if got:
                data, whole = got
                body, unread = body_info(kind, enc, data, whole, headers.get("content-type"), guard._max_read)
                if body is not None:
                    info["body"] = body
    if unread:
        info["unread"] = unread
    return info


class PrefixedInput(object):
    """wsgi.input for the app: the bytes the guard read, then the rest of the original stream (never past `left` more
    bytes when the content-length is known, so the app can never block on a socket the body already ended on)."""

    def __init__(self, prefix, rest, left):
        self._buf = io.BytesIO(prefix)
        self._rest = rest
        self._left = left  # bytes still in the original stream; None = read until it ends (wsgi.input_terminated)

    def _more(self, n):
        if self._rest is None or self._left == 0:
            return b""
        if self._left is not None:
            n = self._left if n is None or n < 0 else min(n, self._left)
        d = self._rest.read(n) if n is not None and n >= 0 else self._rest.read()
        if self._left is not None:
            self._left -= len(d)
        return d

    def read(self, size=-1):
        if size is None or size < 0:
            return self._buf.read() + self._more(-1)
        d = self._buf.read(size)
        if len(d) < size:
            d += self._more(size - len(d))
        return d

    def readline(self, size=-1):
        line = self._buf.readline(size if size is not None and size >= 0 else -1)
        if line.endswith(b"\n") or (size is not None and 0 <= size <= len(line)):
            return line
        if self._rest is None or self._left == 0:
            return line
        want = -1 if size is None or size < 0 else size - len(line)
        if self._left is not None:
            want = self._left if want < 0 else min(want, self._left)
        tail = self._rest.readline(want) if want >= 0 else self._rest.readline()
        if self._left is not None:
            self._left -= len(tail)
        return line + tail

    def readlines(self, hint=-1):
        out, n = [], 0
        while True:
            line = self.readline()
            if not line:
                return out
            out.append(line)
            n += len(line)
            if hint is not None and 0 < hint <= n:
                return out

    def __iter__(self):
        return iter(self.readline, b"")


def _read_wsgi_body(environ, cap):
    """at most cap + 1 bytes of the body and whether that is all of it; wsgi.input is replaced so the app still reads
    every byte. With no content-length the body is read only when the server says the stream ends
    (wsgi.input_terminated, as gunicorn and waitress do for chunked bodies); without it the app cannot read such a body
    either (PEP 3333), so there is nothing to inspect."""
    stream = environ.get("wsgi.input")
    if stream is None:
        return None
    try:
        cl = int(environ.get("CONTENT_LENGTH") or "")
    except ValueError:
        cl = None
    if cl is not None and cl < 0:
        return None
    if cl is None and not environ.get("wsgi.input_terminated"):
        return None
    want = cap + 1 if cl is None else min(cl, cap + 1)
    data = b""
    while len(data) < want:
        chunk = stream.read(want - len(data))
        if not chunk:
            break
        data += chunk
    left = None if cl is None else max(0, cl - len(data))
    environ["wsgi.input"] = PrefixedInput(data, stream, left)
    whole = len(data) <= cap and (left == 0 if cl is not None else len(data) < want)
    return data, whole


def wsgi_middleware(guard, app):
    def middleware(environ, start_response):
        try:
            d = guard.decide(info_from_environ(guard, environ, lambda cap: _read_wsgi_body(environ, cap)))
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            return app(environ, start_response)
        r = d["respond"]
        ct = SPEC["guard"]["responses"]["contentType"]
        start_response("%d %s" % (r["status"], r["text"]), [("content-type", ct)] + [(k, str(v)) for k, v in (r.get("headers") or {}).items()])
        return [r["text"].encode("utf-8")]

    return middleware
