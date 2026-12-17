"""Ready-made ASGI and WSGI middleware for the XDefend guard. The guard reads the RAW path and query (never a path
the server already decoded, which would decode twice), the headers, the source IP and the body as an Express app's
body parsers would hand it over: a JSON body (application/json or a +json type) or a urlencoded form, chunked or
not, up to guard.bodyReadCap bytes (102,400, body-parser's 100 kB default), parsed (so whitespace padding vanishes,
as JSON.stringify of express.json()'s object does) and handed on unchanged to your app. A body past that cap, or one
that does not parse, is inspected as its raw text (the rules read the first max_body characters)."""

import codecs
import io
import json
import re
from .rules import SPEC, js_json_parse, lenient_decode, utf8_text

READ_CAP = SPEC["guard"]["bodyReadCap"]
_JSON_CT = re.compile(r"application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b", re.I | re.A)  # never application/jsonp
_FORM_CT = re.compile(r"application/x-www-form-urlencoded\b", re.I | re.A)
_CHARSET = re.compile(r';\s*charset\s*=\s*"?([^";\s]*)', re.I | re.A)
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
    """"json", "form" or None: the bodies an Express app's express.json() / express.urlencoded() would parse."""
    if not guard._inspect_body:
        return None
    ct = headers.get("content-type", "")
    if not isinstance(ct, str):
        return None
    if _JSON_CT.match(ct):
        return "json"
    if _FORM_CT.match(ct):
        return "form"
    return None


def parse_form(text):
    """express.urlencoded() (querystring): a flat dict, a repeated key becomes a list, '+' is a space."""
    out = {}
    for piece in text.split("&"):
        if piece == "":
            continue
        i = piece.find("=")
        k, v = (piece, "") if i < 0 else (piece[:i], piece[i + 1:])
        k, v = lenient_decode(k.replace("+", " ")), lenient_decode(v.replace("+", " "))
        if k in out:
            cur = out[k]
            if isinstance(cur, list):
                cur.append(v)
            else:
                out[k] = [cur, v]
        else:
            out[k] = v
    return out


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


def body_text(kind, data, complete, content_type=None):
    """the body bytes as text, read the way the app reads them, or UNINSPECTABLE.
    JSON: Python apps call json.loads(bytes) (Django, Starlette and FastAPI's request.json(), Flask's get_json), which
    picks UTF-8, UTF-16 or UTF-32 from a BOM or the null-byte pattern (json.detect_encoding) and ignores any declared
    charset; others (Django REST framework) decode with the declared charset. Express's body parser honours the
    charset too. Every way the app might read the bytes must give the same text, else the body is uninspectable: an
    attack sent as UTF-16 would otherwise reach the app while the guard reads garbage.
    Forms: read with the declared charset (Django's request.encoding), UTF-8 when none; a %XX escape of a high byte
    under any charset but UTF-8 is percent-decoded differently by the app, so that body is uninspectable too."""
    declared = _declared_charsets(content_type)
    if kind == "json":
        try:
            encs = [json.detect_encoding(data)]
        except Exception:
            encs = ["utf-8"]
    else:
        encs = [] if declared else ["utf-8"]
    encs += declared
    if all(_codec_name(e) in ("utf-8", "utf-8-sig") for e in encs):
        return utf8_text(data)  # the common case, unchanged
    texts = set()
    for e in encs:
        t = _decode_as(e, data, complete)
        if t is None:
            return UNINSPECTABLE
        texts.add(t)
    if len(texts) != 1:
        return UNINSPECTABLE
    text = texts.pop()
    if kind == "form" and any(_codec_name(e) not in _UTF8_FAMILY for e in declared) and _HIGH_ESCAPE.search(text):
        return UNINSPECTABLE
    return text


def body_for_guard(kind, data, complete, content_type=None):
    """what the guard inspects for these body bytes: the parsed body (a dict or list) when it is whole and parses, else
    the raw text; UNINSPECTABLE when the guard cannot read the bytes the way the app would (see body_text)."""
    text = body_text(kind, data, complete, content_type)
    if text is UNINSPECTABLE:
        return text
    if complete and kind == "json":
        try:
            doc = js_json_parse(text)
            if isinstance(doc, (dict, list)):  # body-parser's strict mode: an object or an array
                return doc
        except Exception:
            pass
    elif complete and kind == "form":
        try:
            return parse_form(text)
        except Exception:
            pass
    return text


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
            kind = body_kind(guard, headers)
            if kind:
                # read up to READ_CAP + 1 bytes, content-length or not (chunked bodies too); every message is replayed
                body, more, ended = b"", True, False
                while more:
                    msg = await receive()
                    pending.append(msg)
                    if msg.get("type") != "http.request":
                        break
                    body += msg.get("body", b"")
                    ended = not msg.get("more_body", False)
                    more = not ended and len(body) <= READ_CAP
                info["body"] = body_for_guard(kind, body, ended and len(body) <= READ_CAP, headers.get("content-type"))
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
    None: at most cap + 1 bytes of the body and whether that is the whole body."""
    headers = _headers_from_environ(env)
    raw = env.get("RAW_URI") or env.get("REQUEST_URI")
    if not raw:
        p = (env.get("SCRIPT_NAME", "") + env.get("PATH_INFO", "")) or "/"
        qs = env.get("QUERY_STRING", "")
        raw = encode_path(p.encode("latin-1", "replace")) + ("?" + qs if qs else "")
    info = {"method": env.get("REQUEST_METHOD", "GET"), "url": raw, "headers": headers}
    peer = env.get("REMOTE_ADDR")
    info["ip"] = source_ip(guard, env, peer, headers.get("x-forwarded-for"))
    kind = body_kind(guard, headers)
    if kind and read_body:
        got = read_body(READ_CAP)
        if got:
            data, whole = got
            info["body"] = body_for_guard(kind, data, whole, headers.get("content-type"))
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
