"""Ready-made ASGI and WSGI middleware for the XDefend guard. The guard reads the RAW path and query (never a path
the server already decoded, which would decode twice), the headers, the source IP and the body, which your app still
gets unchanged.

Bodies (python/README.md "Bodies"; the same policy as the Go port, held by conformance/http-cases.json). Python apps
read a body whatever its Content-Type says (FastAPI's request.json() and Django's json.loads(request.body) ignore
it), so every body is read, chunked or not, up to max_read bytes (default guard.bodyReadCap, 102,400: body-parser's
100 kB), and the guard runs once per VIEW of it, each view whole (never joined to another view and cut):
  - the raw text: UTF-8, UTF-8 without NULs, the UTF-16/32 text json.loads(bytes) would read (BOM or null pattern),
    and the text of every declared charset;
  - each text parsed as JSON (an object or array; json.loads is strict) and as a form (a declared form type, or text
    that is strictly k=v(&k=v)*): the whole form, and the first and the last value of every repeated key (the value
    Django and Starlette hand the app).
  - a declared binary type is a hint only: the bytes are sniffed (BOM-, UTF-16/32- and whitespace-aware); a body that
    looks like JSON or text is read like any other, real binary bytes are never inspected nor size-limited.
  - multipart/*: parsed strictly, the WHOLE body (uploads are not size-limited; a spooled copy is replayed to the app).
    Anything the frameworks read differently makes the body uninspectable: a delimiter not on its own CRLF line,
    a backslash in a quoted Content-Disposition value, bytes after the closing delimiter other than a CRLF epilogue,
    more than MAX_PARTS text fields, cut part headers. Text fields, and file parts whose first 4 KB look like
    JSON or text, are inspected (at most max_read bytes each); base64 / quoted-printable parts both decoded and raw.
  - gzip / x-gzip / deflate are inflated first (at most max_read bytes); any other Content-Encoding is not read.
  - a body the guard could not read whole is marked info["unread"] = "too-large" (past max_read) or "encoding" (a
    Content-Encoding it cannot undo): block mode answers 413 / 415 (rules body.too-large / body.encoding, after every
    other rule and every view), observe mode only reports it. Opt out with disable=[...] or raise max_read."""

import base64
import codecs
import html
import io
import json
import quopri
import re
import tempfile
import zlib
from .rules import SPEC, js_json_parse, lenient_decode, utf8_text

READ_CAP = SPEC["guard"]["bodyReadCap"]
_JSON_CT = re.compile(r"application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b", re.I | re.A)  # never application/jsonp
_FORM_CT = re.compile(r"application/x-www-form-urlencoded\b", re.I | re.A)
_MULTIPART_CT = re.compile(r"multipart/", re.I | re.A)
# declared binary uploads (a hint only: the bytes are sniffed): the front door's list minus multipart/
BINARY_TYPES = r"(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b"
_BINARY_CT = re.compile(BINARY_TYPES, re.I | re.A)
_FORMISH = re.compile(r"\A[^\s&=]+=[^\s&]*(?:&[^\s&=]+=[^\s&]*)*\Z")  # strict k=v(&k=v)*: prose is never a form
_INFLATE = {"gzip": 31, "x-gzip": 31, "deflate": 15}  # zlib wbits: gzip wrapper / zlib wrapper (body-parser's)
MAX_PARTS = 1000  # Django's DATA_UPLOAD_MAX_NUMBER_FIELDS and Starlette's max_fields / max_files
SNIFF = 4096  # bytes of a file part (or a declared binary body) sniffed for JSON / text
_HEADER_MAX = 16384  # one multipart part's header block
_SPOOL_MEM = 1 << 20  # a multipart body is replayed from memory up to 1 MiB, then from a temporary file
MAX_CHARSETS = 4  # distinct charset parameters read per body (each one is a view); more = uninspectable
_TOO_MANY = "x-xdefend-too-many-charsets"  # no codec has this name: the body becomes uninspectable
_CHARSET = re.compile(r';\s*charset\s*=\s*"?([^";\s]*)', re.I | re.A)
_BOUNDARY = re.compile(r';\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^";\s]{1,200}))', re.I | re.A)
_UTF8_FAMILY = frozenset(["utf-8", "utf-8-sig", "ascii"])  # read as utf8_text (ASCII is a subset; a BOM is dropped)
_HIGH_ESCAPE = re.compile(r"%[89a-fA-F][0-9a-fA-F]")
_CTL = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_CD_PARAM = re.compile(r";[ \t]*(" + _TOKEN + r")[ \t]*=[ \t]*(?:\"([^\"\\]*)\"|(" + _TOKEN + r"))[ \t]*", re.A)
_CD_HEAD = re.compile(r"[ \t]*form-data[ \t]*", re.I | re.A)
_TEXT_CT = re.compile(r"text/|application/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml)\b|application/x-www-form-urlencoded\b", re.I | re.A)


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
    """None (inspection off), "binary" (a declared binary type: sniffed), "json", "form", "multipart" or "any"."""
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
    """(kind, encoding to inflate or None, unread or None) for a request's headers, before any byte is read. Any
    Content-Encoding but gzip / x-gzip / deflate (and any on a multipart body) is "encoding": 415 in block mode."""
    kind = body_kind(guard, headers)
    if kind is None:
        return None, None, None
    enc = headers.get("content-encoding") or ""
    enc = enc.strip().lower() if isinstance(enc, str) else "?"
    if enc in ("", "identity"):
        return kind, None, None
    if enc in _INFLATE and kind != "multipart":
        return kind, enc, None
    return kind, None, "encoding"


def skip_read(guard, kind, content_length):
    """block mode answers a body declared past max_read without reading it (413), as Go and Express do. A declared
    binary body is read (its first bytes decide); multipart is limited by max_upload instead (multipart_too_large)."""
    return (kind not in ("binary", "multipart") and content_length is not None and content_length > guard._max_read
            and guard._too_large_on and guard.mode() == "block")


def multipart_too_large(guard, content_length):
    """a multipart body declared past max_upload is never read or spooled: "too-large" (413 in block mode; in observe
    mode the app reads it straight from the stream, uninspected and reported)."""
    return content_length is not None and content_length > guard._max_upload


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


def _add_view(views, v):
    if v is not None and v != "" and v not in views:
        views.append(v)


def _form_views(d):
    """a parsed form, then (when a key repeats) the first and the last value of every key: each value is checked on
    its own, and the money rule sees the one value the framework hands the app."""
    out = [d]
    if any(isinstance(v, list) for v in d.values()):
        out.append({k: (v[0] if isinstance(v, list) else v) for k, v in d.items()})
        out.append({k: (v[-1] if isinstance(v, list) else v) for k, v in d.items()})
    return out


def _declared_charsets(content_type):
    """every charset parameter, in order (a repeated one is read every way)."""
    if not isinstance(content_type, str):
        return []
    out, seen = [], set()
    for m in _CHARSET.findall(content_type):
        e = m.strip().lower()
        k = _codec_name(e) or e
        if k not in seen:
            seen.add(k)
            out.append(e)
    return out if len(out) <= MAX_CHARSETS else [_TOO_MANY]  # never silently drop a reading: fail closed


def _codec_name(enc):
    try:
        return codecs.lookup(enc).name
    except (LookupError, TypeError, ValueError):
        return None


def _decode_as(enc, data, complete):
    """data decoded with codec enc as the app would: strictly (surrogatepass, as json.loads(bytes)) when whole; a cut
    body ends on a code-unit boundary. None when enc is unknown or the bytes do not decode."""
    name = _codec_name(enc)
    if name is None:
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
    """the text every one of encs reads from data, or UNINSPECTABLE when two read differently or one cannot (used for
    multipart fields, whose values sit in one parsed view)."""
    if all(_codec_name(e) in ("utf-8", "utf-8-sig") for e in encs):
        return utf8_text(data)
    texts = set()
    for e in encs:
        t = _decode_as(e, data, complete)
        if t is None:
            return UNINSPECTABLE
        texts.add(t)
    return texts.pop() if len(texts) == 1 else UNINSPECTABLE


def text_views(kind, data, complete, content_type=None):
    """every text an app may read from these bytes, or UNINSPECTABLE: UTF-8 (and UTF-8 without NULs: the ASCII inside a
    UTF-16/32 body), the encoding json.loads(bytes) detects (BOM or null pattern), every declared charset. A charset
    that is unknown or does not decode, or a %XX escape of a high byte in a form under any charset but UTF-8 (the app
    percent-decodes it differently), is uninspectable."""
    views = []
    u = utf8_text(data)
    _add_view(views, u)
    if "\x00" in u:
        _add_view(views, u.replace("\x00", ""))
    if kind != "form":
        try:
            det = json.detect_encoding(data)
        except Exception:
            det = "utf-8"
        if _codec_name(det) not in _UTF8_FAMILY:
            t = _decode_as(det, data, complete)
            if t is None:
                return UNINSPECTABLE
            _add_view(views, t)
    for e in _declared_charsets(content_type):
        if _codec_name(e) in _UTF8_FAMILY:
            continue
        t = _decode_as(e, data, complete)
        if t is None:
            return UNINSPECTABLE
        if kind == "form" and _HIGH_ESCAPE.search(t):
            return UNINSPECTABLE
        _add_view(views, t)
    return views


def body_views(kind, data, complete, content_type=None):
    """the views the guard checks for these body bytes (each whole, each on its own): every raw text, then (when the
    body is whole) each text parsed as JSON and as a form; UNINSPECTABLE when the bytes cannot be read as the app
    would (see text_views)."""
    texts = text_views(kind, data, complete, content_type)
    if texts is UNINSPECTABLE:
        return texts
    views = list(texts)
    if complete:
        for t in texts:
            try:
                doc = js_json_parse(t)
            except Exception:
                doc = None
            if isinstance(doc, (dict, list)):  # json.loads is strict: an object or an array the app reads
                _add_view(views, doc)
            elif doc is None:
                _add_view(views, _first_value(t))
            if kind == "form" or _FORMISH.match(t):
                try:
                    for v in _form_views(parse_form(t)):
                        _add_view(views, v)
                except Exception:
                    pass
    return views


_JSON_WS = " \t\r\n"


def _first_value(t):
    """the first JSON object or array in t when bytes follow it, as Go's json.Decoder reads it (Python's json.loads,
    Django, Starlette and Flask refuse such a body; the view is checked so every port gives one answer). None else."""
    s = t.lstrip(_JSON_WS)
    if s[:1] not in ("{", "["):
        return None
    try:
        doc, _ = json.JSONDecoder().raw_decode(s)
    except Exception:
        return None
    return doc if isinstance(doc, (dict, list)) else None


def body_for_guard(kind, data, complete, content_type=None):
    """kept for 0.1.x callers and tests: body_views for any kind (multipart parsed whole from data)."""
    if kind == "multipart":
        scan = start_multipart(content_type, READ_CAP)
        if scan is UNINSPECTABLE:
            return scan
        if scan is not None:
            scan.feed(data, True)
            views, _ = scan.result()
            return views
        kind = "any"
    return body_views(kind, data, complete, content_type)


def sniff(data):
    """"json", "text" or None (binary) for the first bytes of a declared-binary body or a file part: BOM-, UTF-16/32-
    and whitespace-aware (whitespace only is "text": what follows may be JSON)."""
    try:
        det = _codec_name(json.detect_encoding(data))
    except Exception:
        det = "utf-8"
    if det and det not in _UTF8_FAMILY:
        try:
            t = codecs.getincrementaldecoder(det)("strict").decode(data, final=False)
        except Exception:
            t = None
        if t is not None:
            s = t.lstrip("\ufeff \t\r\n")
            if s[:1] in ("", "{", "[", '"'):
                return "json"
            if not _CTL.search(t):
                return "text"
    d = data[3:] if data[:3] == b"\xef\xbb\xbf" else data
    s = d.lstrip(b" \t\r\n")
    if s[:1] in (b"", b"{", b"[", b'"'):
        return "json" if s else "text"
    try:
        t = codecs.getincrementaldecoder("utf-8")("strict").decode(d, final=False)
    except UnicodeDecodeError:
        return None
    return None if _CTL.search(t) else "text"


def body_info(kind, enc, data, complete, content_type, cap):
    """(views or UNINSPECTABLE or None, unread or None) for the first bytes of a non-multipart body (at most cap + 1)."""
    views, unread, _opaque = body_info_opaque(kind, enc, data, complete, content_type, cap)
    return views, unread


def body_info_opaque(kind, enc, data, complete, content_type, cap):
    """body_info plus whether the body was opaque binary bytes (a declared binary type that sniffs as neither JSON nor
    text): never inspected, so a slammed body-reading rule counts it unread (body_unscanned), as the JVM and Go do."""
    if enc:
        out, ok = _inflate(data, enc, cap, complete)
        if out is None:
            return None, "encoding", False
        data, complete = out, ok
    complete = complete and len(data) <= cap
    data = data[:cap]
    if not data:
        return None, (None if complete else "too-large"), False
    if kind == "binary":
        if sniff(data) is None:
            return None, None, True  # real binary bytes: never inspected, never size-limited (unread for a slammed body rule)
        kind = "any"
    if kind == "multipart":
        kind = "any"  # no boundary: read like any body
    return body_views(kind, data, complete, content_type), (None if complete else "too-large"), False


# ---- multipart: one strict streaming parser ---------------------------------------------------------------------
# a filename* every reader decodes the same way (RFC 2231/5987: utf-8 or us-ascii, attr-chars and well-formed %XX
# escapes only); anything else makes the part uninspectable (same rule as go/multipart.go rfc2231Re).
_RFC2231 = re.compile(r"(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*\Z")
def _rfc2231_clean(v):
    """the filename* shape matches AND its %XX bytes decode strictly in the declared charset (utf-8 or us-ascii):
    readers that decode with replacement and readers that refuse would otherwise disagree about the name."""
    if not _RFC2231.match(v):
        return False
    charset, _, rest = v.partition("'")
    value = rest.split("'", 1)[1]
    raw, k = bytearray(), 0
    while k < len(value):  # %XX -> its byte (the regex already proved every % is followed by two hex digits)
        if value[k] == "%":
            raw.append(int(value[k + 1:k + 3], 16)); k += 3
        else:
            raw.append(ord(value[k])); k += 1
    try:
        bytes(raw).decode("ascii" if charset.lower() == "us-ascii" else "utf-8", "strict")
    except UnicodeDecodeError:
        return False
    return True


def _disposition(v):
    """(name, is_file) from a part's Content-Disposition, or None when it is not plain form-data every framework reads
    the same way (a backslash or quote inside a quoted value, a repeated parameter, no name, stray text)."""
    m = _CD_HEAD.match(v)
    if not m:
        return None
    pos, params = m.end(), {}
    while pos < len(v):
        p = _CD_PARAM.match(v, pos)
        if not p:
            return None
        k = p.group(1).lower()
        if k in params:
            return None
        params[k] = p.group(2) if p.group(2) is not None else p.group(3)
        pos = p.end()
    if "name" not in params:
        return None
    if "filename*" in params and not _rfc2231_clean(params["filename*"]):
        return None  # a filename* the readers may decode differently (or not at all): fail closed
    names = [params[k] for k in ("filename", "filename*") if k in params]
    return params["name"], bool(names) and all(_file_name(n) for n in names)


def _file_name(v):
    """the file name Django keeps (sanitize_file_name: html-unescaped, the last path piece, printable characters only;
    "", "." and ".." are not names). A part is a file only when every filename parameter gives one: an empty or
    ambiguous filename is inspected as a text field (Django reads filename="" as a field; Starlette and Werkzeug as an
    empty file)."""
    if "''" in v:
        v = v.split("''", 1)[1]  # RFC 2231 filename*: charset'lang'value
        v = lenient_decode(v)
    v = html.unescape(v).replace("\\", "/").rsplit("/", 1)[-1]
    v = "".join(ch for ch in v if ch.isprintable()).strip()
    return v not in ("", ".", "..")


class MultipartScan(object):
    """feed(bytes, final) the whole body in order; result() -> (views or UNINSPECTABLE, unread or None). Bounded like
    any body: at most 2 * cap bytes of the current part are kept, and at most cap bytes IN ALL (text fields and
    text-looking files together) are inspected; past that the body is "too-large" (413 in block mode). The views are
    a fixed handful (every value by name, the first and the last value of each name, the parsed JSON files), whatever
    the number of parts."""

    def __init__(self, boundary, content_type, cap, limit=None):
        self.d = b"--" + boundary
        self.cap = cap
        self.limit = limit  # max_upload: the bytes a reader may spool before it stops (over_limit())
        self.declared = _declared_charsets(content_type)
        self.buf = b""
        self.state = "start"
        self.bad = False
        self.too_large = False
        self.fields = []
        self.docs = []
        self.used = 0
        self.nfields = self.nfiles = 0
        self.part = None
        self.seen = 0
        self.unscanned = False  # a part the guard could not fully inspect (opaque binary): the strict-uploads switch
        # (guard._strict_uploads) turns this into the rule body.unscanned; by default it is only recorded, never acted on
        self.short = False  # the stream ended before its declared length (an earlier layer read the first bytes)

    def over_limit(self):
        return self.limit is not None and self.seen > self.limit

    def feed(self, chunk, final=False):
        self.seen += len(chunk)
        if self.bad:
            return
        self.buf += chunk
        self._run(final)
        if final and not self.bad and self.state not in ("epilogue", "after"):
            self.bad = True  # the body ended inside a part (cut headers, no closing delimiter)

    def _run(self, final):
        d, n = self.d, len(self.d)
        while not self.bad:
            st = self.state
            if st == "start":
                if len(self.buf) < n + 2:
                    if final or not d.startswith(self.buf[:n]):
                        self.bad = True
                    return
                if not self.buf.startswith(d):
                    self.bad = True  # a preamble: some frameworks skip it, others refuse
                    return
                after, self.buf = self.buf[n:n + 2], self.buf[n + 2:]
                self._next(after)
            elif st == "headers":
                i = self.buf.find(b"\r\n\r\n")
                if i < 0:
                    if len(self.buf) > _HEADER_MAX or final:
                        self.bad = True
                    return
                if not self._headers(self.buf[:i]):
                    self.bad = True
                    return
                self.buf = self.buf[i + 4:]
                self.state = "body"
            elif st == "body":
                i = self.buf.find(d)
                if i < 0:
                    keep = n + 2
                    if len(self.buf) > keep:
                        self._content(self.buf[:-keep])
                        self.buf = self.buf[-keep:]
                    return
                if i < 2 or self.buf[i - 2:i] != b"\r\n":
                    self.bad = True  # a delimiter after a bare LF / CR or inside a line: frameworks split differently
                    return
                if len(self.buf) < i + n + 2:
                    if final:
                        self.bad = True
                    return
                self._content(self.buf[:i - 2])
                self._end_part()
                after, self.buf = self.buf[i + n:i + n + 2], self.buf[i + n + 2:]
                self._next(after)
            elif st == "epilogue":
                if len(self.buf) < 2:
                    if final and self.buf:
                        self.bad = True
                    return
                if self.buf[:2] != b"\r\n":
                    self.bad = True  # bytes after the closing delimiter that are not a plain epilogue
                    return
                self.buf = self.buf[2:]
                self.state = "after"
            else:  # "after": a plain epilogue holds no delimiter (Django keeps parsing after the close)
                if d in self.buf:
                    self.bad = True
                self.buf = self.buf[-n:]
                return

    def _next(self, after):
        if after == b"\r\n":
            self.state = "headers"
        elif after == b"--":
            self.state = "epilogue"
        else:
            self.bad = True  # transport padding or anything else after a delimiter

    def _headers(self, block):
        flat = block.replace(b"\r\n", b"")
        if b"\r" in flat or b"\n" in flat:
            return False
        h = {}
        for line in block.split(b"\r\n"):
            if not line or line[:1] in (b" ", b"\t"):
                return False
            k, sep, v = line.partition(b":")
            k = k.decode("latin-1").lower()
            if not sep or k != k.strip() or not k or k in h:
                return False
            h[k] = utf8_text(v.strip())
        cd = _disposition(h.get("content-disposition", ""))
        cte = h.get("content-transfer-encoding", "").strip().lower()
        if cd is None or cte not in ("", "7bit", "8bit", "binary", "base64", "quoted-printable"):
            return False
        name, is_file = cd
        if is_file:
            self.nfiles += 1
        else:
            self.nfields += 1
        if self.nfields > MAX_PARTS or self.nfiles > MAX_PARTS:
            return False  # the app refuses the body past its limit
        self.part = {"name": name, "file": is_file, "cte": cte, "ct": h.get("content-type", ""), "raw": bytearray(), "over": False}
        return True

    def _content(self, b):
        p = self.part
        if p is None or not b:
            return
        room = 2 * self.cap + 8 - len(p["raw"])
        if room > 0:
            p["raw"] += b[:room]
        if len(b) > room:
            p["over"] = True

    def _end_part(self):
        p, self.part = self.part, None
        raw = bytes(p["raw"])
        variants = [raw]
        if p["cte"] == "base64":
            v = re.sub(rb"[ \t\r\n]", b"", raw)
            try:
                variants = [base64.b64decode(v[:len(v) // 4 * 4] if p["over"] else v, validate=True), raw]
            except Exception:
                self.bad = True
                return
        elif p["cte"] == "quoted-printable":
            variants = [quopri.decodestring(raw), raw]
        if p["file"] and not _TEXT_CT.match(p["ct"].strip()) and sniff(variants[0][:SNIFF]) is None:
            self.unscanned = True  # opaque binary bytes: a scanning blind spot (strict uploads can refuse it)
            return  # a real binary upload: never inspected, never size-limited
        if p["over"]:
            self.too_large = True
        texts = []
        for v in variants:
            # one budget for the whole body: every byte kept for a view (a decoded part AND its raw form) counts
            room = self.cap - self.used
            if len(v) > room:
                self.too_large = True
            if room <= 0:
                break
            whole = not p["over"] and len(v) <= room
            v = v[:room]
            self.used += len(v)
            if p["file"]:
                views = body_views("any", v, whole, p["ct"])
                if views is UNINSPECTABLE:
                    self.bad = True
                    return
                for x in views:
                    if isinstance(x, str):
                        if x not in texts:
                            texts.append(x)
                    else:
                        _add_view(self.docs, x)
                continue
            t = _one_text(v, ["utf-8"] + self.declared + _declared_charsets(p["ct"]), whole)
            if t is UNINSPECTABLE:
                self.bad = True
                return
            texts.append(t)
        if texts:
            self.fields.append((p["name"], texts))

    def result(self):
        if self.bad:
            return UNINSPECTABLE, None
        views = []
        if self.fields:
            everything = {}
            for name, ts in self.fields:
                for t in ts:
                    _add(everything, name, t)
            _add_view(views, everything)
            for vi in range(max(len(ts) for _, ts in self.fields)):
                first, last = {}, {}
                for name, ts in self.fields:
                    t = ts[vi] if vi < len(ts) else ts[0]
                    first.setdefault(name, t)
                    last[name] = t
                _add_view(views, first)
                _add_view(views, last)
        if self.docs:
            _add_view(views, self.docs)  # every parsed JSON file in one view
        return views, ("too-large" if self.too_large else None)


def start_multipart(content_type, cap, limit=None):
    """a MultipartScan for this Content-Type, None when it names no boundary (read like any body), UNINSPECTABLE when it
    names two."""
    found = _BOUNDARY.findall(content_type or "")
    if not found:
        return None
    if len(found) > 1:
        return UNINSPECTABLE
    b = found[0][0] or found[0][1]
    return MultipartScan(b.encode("latin-1", "replace"), content_type, cap, limit)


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


def _body_declared(headers):
    """whether the request declares a body: a Content-Length over 0, or any Transfer-Encoding"""
    n = _int(headers.get("content-length"))
    te = headers.get("transfer-encoding")
    return (n is not None and n > 0) or bool(isinstance(te, str) and te.strip())


# the protocol values a real server reports for HTTP/1.0 and 1.1 (WSGI SERVER_PROTOCOL, ASGI scope http_version), matched
# exactly: anything else (HTTP/2, "2", "3", missing) is no signal. Event translators make the value up instead of parsing
# HTTP/1 framing: Mangum (AWS Lambda; API Gateway v1/v2, ALB, Lambda@Edge) and the Azure Functions ASGI bridge hard-code
# "1.1" while the request may have come over h2, so a scope that carries their keys ("aws.*", "azure_functions.*") is no
# signal either (the Content-Type rule stays). WSGI translators (apig-wsgi, serverless-wsgi) always set CONTENT_LENGTH
# from the body, so the Content-Length path covers them.
_H1_WSGI = ("HTTP/1.0", "HTTP/1.1")
_H1_ASGI = ("1.0", "1.1")
_ASGI_TRANSLATOR_PREFIXES = ("aws.", "azure_functions.")


def _asgi_h1(scope):
    """the scope's http_version is HTTP/1.0 or 1.1 as a server's own HTTP/1 parser reported it (not an event translator)"""
    if scope.get("http_version") not in _H1_ASGI:
        return False
    return not any(isinstance(k, str) and k.startswith(_ASGI_TRANSLATOR_PREFIXES) for k in scope)


def _mark_length_unknown(info, headers, views, h1=False):
    """fail_closed_unknown_length (AUTO-SEC-W11D2 3): no Content-Length and no Transfer-Encoding, yet a Content-Type says
    the request has a body, and no bytes reached the guard (an earlier reader consumed it: HTTP/2, an upstream parser):
    the body is of unknown length. Only a flag: the guard reads it only with the option on.
    h1 (row 78): the server says the request came over HTTP/1.0 or 1.1. There a request with neither header has no body
    at all (RFC 9112 section 6.3), so nothing can have been consumed before the guard: a trustworthy "no body" signal
    that replaces the Content-Type heuristic (a genuinely empty POST with a Content-Type passes). HTTP/2 and 3 frame the
    body without either header and have no such rule, so there the heuristic stays (the first ASGI receive is no signal:
    an outer Starlette middleware that streamed the body hands on the same empty final message as a truly empty
    request, see tests/fixtures/eof)."""
    if views is UNINSPECTABLE or views:
        return
    if str(headers.get("content-length") or "").strip(" \t") or str(headers.get("transfer-encoding") or "").strip(" \t"):
        return
    if h1:
        return
    if str(headers.get("content-type") or "").strip():
        info["length_unknown"] = True


def _set_body(info, views, unread, unscanned=False):
    if views is UNINSPECTABLE:
        info["body"] = UNINSPECTABLE
    elif views:
        info["views"] = views
    if unread:
        info["unread"] = unread
    if unscanned:
        # a multipart part the scanner could not fully inspect (opaque binary) or a read that failed part way, kept
        # apart from strict_uploads and the body.unscanned toggle: a slammed body-reading rule refuses it either way
        info["body_unscanned"] = True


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


def _raw_headers_from_asgi(scope):
    """every value of every header, in order ({name: [values]}): decoy canaries are checked in each one."""
    raw = {}
    for k, v in scope.get("headers") or []:
        raw.setdefault(k.decode("latin-1").lower(), []).append(v.decode("latin-1"))
    return raw


class _Replay(object):
    """the ASGI receive the app gets: the messages the guard read (or a spooled multipart body), then the live ones."""

    def __init__(self, receive):
        self.receive = receive
        self.pending = []
        self.spool = None
        self.left = 0
        self.ended = True

    async def __call__(self):
        if self.spool is not None:
            b = self.spool.read(65536)
            self.left -= len(b)
            more = self.left > 0 or not self.ended
            if self.left <= 0:
                self.spool.close()
                self.spool = None
            return {"type": "http.request", "body": b, "more_body": more}
        if self.pending:
            return self.pending.pop(0)
        return await self.receive()


def _asgi_short(headers, seen, ended):
    """the body ended (no more_body) before its Content-Length: an outer middleware read the first bytes and the guard
    saw only the rest, never the whole body (as WSGI's spool_stream short and Go's shortOfLength): unscanned"""
    n = _int(headers.get("content-length"))
    return bool(ended) and seen > 0 and n is not None and seen < n


async def _asgi_multipart(scan, replay, receive):
    """every message into the strict parser and a spool the app is replayed from; past max_upload the guard stops
    (the spool, then the live messages, go to the app) and the body is "too-large"."""
    spool = tempfile.SpooledTemporaryFile(_SPOOL_MEM)
    total, ended, over, live = 0, False, False, False
    while True:
        msg = await receive()
        if msg.get("type") != "http.request":
            replay.pending.append(msg)
            break
        b = msg.get("body", b"")
        spool.write(b)
        total += len(b)
        ended = not msg.get("more_body", False)
        scan.feed(b, ended)
        if scan.over_limit():
            over, live = True, not ended
            break
        if ended:
            break
    if not ended and not over:
        scan.feed(b"", True)
    spool.seek(0)
    replay.spool, replay.left, replay.ended = spool, total, not live
    if over:
        return None, "too-large"
    return scan.result() if total else (None, None)


async def _disconnected(receive):
    """completes when the ASGI server reports the client gone (the request body still unread is drained)."""
    while True:
        msg = await receive()
        if msg.get("type") == "http.disconnect":
            return


def asgi_middleware(guard, app):
    async def middleware(scope, receive, send):
        if scope.get("type") != "http":
            await app(scope, receive, send)
            return
        replay = _Replay(receive)
        info = None
        try:
            headers = _headers_from_asgi(scope)
            raw = scope.get("raw_path")
            path = raw.decode("latin-1") if raw else encode_path((scope.get("root_path", "") + scope.get("path", "/")).encode("utf-8", "surrogatepass"))
            qs = (scope.get("query_string") or b"").decode("latin-1")
            info = {"method": scope.get("method", "GET"), "url": path + ("?" + qs if qs else ""), "headers": headers,
                    "raw_headers": _raw_headers_from_asgi(scope)}
            if not raw:
                info["url_decoded"] = True  # rebuilt from the decoded path: reporters cut it at its first ';'
            peer = (scope.get("client") or [None])[0]
            info["ip"] = source_ip(guard, scope, peer, headers.get("x-forwarded-for"))
            info["request"] = scope  # handed only to a contain trap's identify()
            kind, enc, unread = body_plan(guard, headers)
            views, unscanned = None, False
            scan = start_multipart(headers.get("content-type"), guard._max_read, guard._max_upload) if kind == "multipart" and not unread else None
            if scan is UNINSPECTABLE:
                views = UNINSPECTABLE
            elif scan is not None and multipart_too_large(guard, _int(headers.get("content-length"))):
                unread = "too-large"  # never read or spooled: the app reads the live stream
                # hard size cap; strict + body.too-large off still fails closed so an un-scanned over-cap body is not released (F5 sibling)
                if guard._strict_uploads and not guard._too_large_on and guard._unscanned_on:
                    unread = "unscanned"
            elif scan is not None:
                views, unread = await _asgi_multipart(scan, replay, receive)
                unscanned = bool(scan.unscanned) or _asgi_short(headers, scan.seen, replay.ended)
                if not scan.seen and _body_declared(headers):
                    unscanned = True  # a declared body that gave no bytes (an outer middleware took it): never scanned
                # strict uploads, enabled-aware so the downstream gate cannot drop the block (F5). A part the guard could
                # not fully inspect — an opaque binary part (scan.unscanned) OR a scanned field past the read budget
                # (unread "too-large", within max_upload) — fails closed as body.unscanned (403) when that rule is on;
                # when it is off the too-large signal keeps its own answer, so disabling body.unscanned loses no too-large
                # block. The stop-at-max_upload case (over_limit) is a hard size cap: it keeps too-large (413) unless the
                # operator disabled body.too-large under strict, when it still fails closed. views is UNINSPECTABLE only
                # for a malformed part (bad), which keeps its own answer.
                if guard._strict_uploads and views is not UNINSPECTABLE:
                    if scan.over_limit():
                        if not guard._too_large_on and guard._unscanned_on:
                            unread = "unscanned"
                    elif (scan.unscanned or unread == "too-large") and guard._unscanned_on:
                        unread = "unscanned"
            elif kind and not unread:
                if skip_read(guard, kind, _int(headers.get("content-length"))):
                    unread = "too-large"
                else:
                    # read up to cap + 1 bytes, content-length or not (chunked bodies too); every message is replayed
                    cap, body, more, ended = guard._max_read, b"", True, False
                    while more:
                        msg = await receive()
                        replay.pending.append(msg)
                        if msg.get("type") != "http.request":
                            break
                        body += msg.get("body", b"")
                        ended = not msg.get("more_body", False)
                        more = not ended and len(body) <= cap
                    views, unread, unscanned = body_info_opaque(kind, enc, body, ended, headers.get("content-type"), cap)
                    unscanned = unscanned or _asgi_short(headers, len(body), ended)
                    if not body and _body_declared(headers):
                        unscanned = True  # as above: a declared body that gave no bytes was never scanned
            _set_body(info, views, unread, unscanned)
            if kind:
                _mark_length_unknown(info, headers, views, _asgi_h1(scope))
            d = guard.decide(info)
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None

        if not d or not d["respond"]:
            tsend = None
            if guard._trip is not None:
                try:
                    if info is None:
                        info = fallback_info(scope.get("method"), (scope.get("root_path") or "") + (scope.get("path") or "/"),
                                             (scope.get("client") or [None])[0], lambda: _headers_from_asgi(scope))
                    from .tripwire import AsgiSend
                    tsend = AsgiSend(guard, info, send)
                except Exception as e:  # fail open: the response is not wrapped
                    guard._on_error(e)
            if tsend is None:
                await app(scope, replay, send)
                return
            try:
                await app(tsend.scope(scope), replay, tsend)
            finally:
                await tsend.finish()
            return
        if replay.spool is not None:
            replay.spool.close()
        r = d["respond"]
        if d.get("tarpit"):
            # TARPIT (contain on): one bounded wait; a client that hangs up (http.disconnect) frees its slot at once
            await guard.tarpit_async(_disconnected(receive), (info or {}).get("ip"))
        hs = [(b"content-type", SPEC["guard"]["responses"]["contentType"].encode("latin-1"))] + [(k.encode("latin-1"), str(v).encode("latin-1")) for k, v in (r.get("headers") or {}).items()]
        await send({"type": "http.response.start", "status": r["status"], "headers": hs})
        await send({"type": "http.response.body", "body": r["text"].encode("utf-8")})

    return middleware


def _headers_from_environ(env):
    # the WSGI server already merged repeated headers into one HTTP_* value (most join them with ",")
    h = {}
    for k, v in env.items():
        # a client header "Content_Length" / "Content_Type" folds to HTTP_CONTENT_LENGTH / HTTP_CONTENT_TYPE: the length
        # and type come only from the real CONTENT_LENGTH / CONTENT_TYPE (AUTO-SEC-W11D2 4)
        if k.startswith("HTTP_") and k not in ("HTTP_CONTENT_LENGTH", "HTTP_CONTENT_TYPE"):
            h[k[5:].replace("_", "-").lower()] = v
    if env.get("CONTENT_TYPE"):
        h["content-type"] = env["CONTENT_TYPE"]
    if env.get("CONTENT_LENGTH"):
        h["content-length"] = env["CONTENT_LENGTH"]
    return h


def fallback_info(method, path, ip, headers=None):
    """the minimal request info (method, path without the query, headers, peer IP) the response tripwire uses when
    building the full info failed: the guard fails open, the tripwire never does. ``headers`` is a callable returning
    the header dict (its failure leaves them empty). Never raises."""
    try:
        p = str(path or "/").split("?", 1)[0] or "/"
    except Exception:
        p = "/"
    try:
        h = dict(headers()) if headers else {}
    except Exception:
        h = {}
    # the path is always the decoded one (PATH_INFO, scope["path"]): reporters cut it at its first ';'
    return {"method": str(method or "GET"), "url": p, "headers": h, "ip": ip if isinstance(ip, str) else None,
            "url_decoded": True}


def fallback_info_environ(env):
    """fallback_info from a WSGI environ / Django request.META. Never raises."""
    try:
        path = (env.get("SCRIPT_NAME", "") or "") + (env.get("PATH_INFO", "") or "")
    except Exception:
        path = "/"
    return fallback_info(env.get("REQUEST_METHOD"), path, env.get("REMOTE_ADDR"), lambda: _headers_from_environ(env))


def info_from_environ(guard, env, read_body=None, read_all=None):
    """the request info from a WSGI environ (Django's request.META is one too). read_body(cap) -> (bytes, whole) or
    None: at most cap + 1 bytes of the body and whether that is the whole body. read_all(scan) -> bool: hands the body
    to scan.feed(bytes, final) up to scan.limit bytes (multipart; spool_stream: the app still gets every byte), False
    when the body cannot be read.
    info["views"] holds the body views, info["unread"] marks a body not read whole ("too-large" / "encoding")."""
    headers = _headers_from_environ(env)
    raw = env.get("RAW_URI") or env.get("REQUEST_URI")
    rebuilt = not raw
    if rebuilt:
        p = (env.get("SCRIPT_NAME", "") + env.get("PATH_INFO", "")) or "/"
        qs = env.get("QUERY_STRING", "")
        raw = encode_path(p.encode("latin-1", "replace")) + ("?" + qs if qs else "")
    info = {"method": env.get("REQUEST_METHOD", "GET"), "url": raw, "headers": headers}
    if rebuilt:
        info["url_decoded"] = True  # rebuilt from the decoded PATH_INFO: reporters cut it at its first ';'
    peer = env.get("REMOTE_ADDR")
    info["ip"] = source_ip(guard, env, peer, headers.get("x-forwarded-for"))
    kind, enc, unread = body_plan(guard, headers)
    views, unscanned = None, False
    scan = start_multipart(headers.get("content-type"), guard._max_read, guard._max_upload) if kind == "multipart" and not unread else None
    if scan is UNINSPECTABLE:
        views = UNINSPECTABLE
    elif scan is not None and multipart_too_large(guard, _int(env.get("CONTENT_LENGTH"))):
        unread = "too-large"  # never read or spooled: the app reads the live stream
        # hard size cap; strict + body.too-large off still fails closed so an un-scanned over-cap body is not released (F5 sibling)
        if guard._strict_uploads and not guard._too_large_on and guard._unscanned_on:
            unread = "unscanned"
    elif scan is not None:
        try:
            whole = bool(read_all and read_all(scan))
            if (not whole or not scan.seen) and _body_declared(headers):
                # the body could not be read (no length, no wsgi.input_terminated), or a declared body gave no bytes
                # (an earlier layer already read the stream, e.g. Django request.POST): never scanned
                unscanned = True
        except Exception as e:
            # the body read failed (a reset client, a broken stream): reported to on_error and the body left
            # uninspected (fail open), except under strict uploads, which fail an upload they could not scan closed
            # as body.unscanned; the request info built above is kept, so the response tripwire still runs
            guard._on_error(e)
            whole = False
            unscanned = True  # never scanned whole: unread for a slammed body rule whatever the toggles
            if guard._strict_uploads and guard._unscanned_on:
                unread = "unscanned"
        if whole:
            if scan.over_limit():
                unread = "too-large"  # the guard stopped at max_upload; the rest goes to the app uninspected
                # hard size cap: keep too-large unless the operator disabled body.too-large under strict, when the
                # un-scanned remainder still fails closed as body.unscanned (F5 sibling)
                if guard._strict_uploads and not guard._too_large_on and guard._unscanned_on:
                    unread = "unscanned"
            elif scan.seen:
                views, unread = scan.result()
                # a stream shorter than its declared length (an earlier layer read the first bytes): the guard saw
                # only the rest, never scanned whole (as Go's shortOfLength)
                unscanned = bool(scan.unscanned) or bool(getattr(scan, "short", False))
                # strict uploads, enabled-aware (F5): a scanned part the guard could not fully inspect fails closed as
                # body.unscanned (403) when that rule is on; when off, the too-large signal keeps its own answer so a
                # disabled body.unscanned loses no too-large block.
                if guard._strict_uploads and views is not UNINSPECTABLE and (scan.unscanned or unread == "too-large") and guard._unscanned_on:
                    unread = "unscanned"
    elif kind and not unread and read_body:
        if skip_read(guard, kind, _int(env.get("CONTENT_LENGTH"))):
            unread = "too-large"
        else:
            try:
                got = read_body(guard._max_read)
            except Exception as e:  # as above: reported, the body left uninspected (fail open), the request info kept
                guard._on_error(e)
                got = None
                unscanned = True  # never scanned: unread for a slammed body rule (nothing changes with no slam)
            if not got and _body_declared(headers):
                unscanned = True  # None / False with a declared body (chunked without wsgi.input_terminated, POST
                # already read by an earlier middleware): never scanned, so a slammed body rule refuses it
            if got:
                data, whole = got
                views, unread, unscanned = body_info_opaque(kind, enc, data, whole, headers.get("content-type"), guard._max_read)
    _set_body(info, views, unread, unscanned)
    if kind:
        _mark_length_unknown(info, headers, views, env.get("SERVER_PROTOCOL") in _H1_WSGI)
    return info


class PrefixedInput(object):
    """wsgi.input for the app: the bytes the guard read, then the rest of the original stream (never past `left` more
    bytes when the content-length is known, so the app can never block on a socket the body already ended on)."""

    def __init__(self, prefix, rest, left):
        self._buf = prefix if hasattr(prefix, "read") else io.BytesIO(prefix)  # bytes, or a spooled file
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
            out = [self._buf.read()]
            while True:  # read() means everything: a socket-like stream may hand it over in pieces
                d = self._more(-1 if self._left is None else 65536)
                if not d:
                    return b"".join(out)
                out.append(d)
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


def _wsgi_length(environ):
    """(stream, content-length or None) when the body can be read (PEP 3333: with no content-length only when the
    server says the stream ends, wsgi.input_terminated, as gunicorn and waitress do for chunked bodies), else None."""
    stream = environ.get("wsgi.input")
    if stream is None:
        return None
    try:
        cl = int(environ.get("CONTENT_LENGTH") or "")
    except ValueError:
        cl = None
    if (cl is not None and cl < 0) or (cl is None and not environ.get("wsgi.input_terminated")):
        return None
    return stream, cl


def _read_wsgi_body(environ, cap):
    """at most cap + 1 bytes of the body and whether that is all of it; wsgi.input is replaced so the app still reads
    every byte."""
    got = _wsgi_length(environ)
    if got is None:
        return None
    stream, cl = got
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


def spool_stream(stream, cl, scan):
    """every body byte (cl bytes, or to the end when cl is None) into scan.feed and a spooled copy, stopping once
    scan.over_limit() (max_upload); returns the stream the app reads: the copy, then whatever the guard left unread."""
    spool = tempfile.SpooledTemporaryFile(_SPOOL_MEM)
    left = cl
    while left is None or left > 0:
        chunk = stream.read(65536 if left is None else min(65536, left))
        if not chunk:
            break
        spool.write(chunk)
        scan.feed(chunk, False)
        if left is not None:
            left -= len(chunk)
        if scan.over_limit():
            break
    if not scan.over_limit():
        scan.feed(b"", True)
        if left is not None and left > 0:
            scan.short = True  # fewer bytes than CONTENT_LENGTH: the guard scanned only what was left (unscanned)
    spool.seek(0)
    if left == 0 or not scan.over_limit():
        return spool
    return PrefixedInput(spool, stream, left)


def _read_wsgi_all(environ, scan):
    got = _wsgi_length(environ)
    if got is None:
        return False
    environ["wsgi.input"] = spool_stream(got[0], got[1], scan)
    return True


def wsgi_middleware(guard, app):
    def middleware(environ, start_response):
        info = None
        try:
            info = info_from_environ(guard, environ, lambda cap: _read_wsgi_body(environ, cap),
                                     lambda scan: _read_wsgi_all(environ, scan))
            info["request"] = environ  # handed only to a contain trap's identify()
            d = guard.decide(info)
        except Exception as e:  # fail open
            guard._on_error(e)
            d = None
        if not d or not d["respond"]:
            if guard._trip is not None:
                if info is None:
                    info = fallback_info_environ(environ)
                from .tripwire import wsgi_call
                return wsgi_call(guard, info, app, environ, start_response)
            return app(environ, start_response)
        r = d["respond"]
        if d.get("tarpit"):
            # TARPIT (contain on): one bounded wait (WSGI cannot see a client hang-up); a sync wait holds a worker, so
            # none on a single-threaded server, one per source, and 1 at once unless max_concurrent is set
            guard.tarpit(None, info.get("ip"), bool(environ.get("wsgi.multithread")))
        ct = SPEC["guard"]["responses"]["contentType"]
        start_response("%d %s" % (r["status"], r["text"]), [("content-type", ct)] + [(k, str(v)) for k, v in (r.get("headers") or {}).items()])
        return [r["text"].encode("utf-8")]

    return middleware
