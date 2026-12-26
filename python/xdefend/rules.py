"""XDefend request rules, ported from rules.js.

Every number, set, pattern and answer comes from the bundled rules.json, which is generated from the JavaScript
rules (scripts/export-rules.mjs); the code here implements the named procedures of rules.js and must give the same
answers as the JavaScript guard on conformance/cases.json. Pure Python, no dependencies, no network code.

JavaScript behaviour kept on purpose (see rules/README.md): regexes in the portable dialect (Unicode whitespace for
\\s, ASCII-only case folding, `$` as the end of input only), lengths counted in UTF-16 code units, lenient percent
decoding with the WHATWG UTF-8 decoder, the WHATWG URL host parser, JSON.stringify spacing and forgiving base64.
"""

import json
import math
import os
import re
import unicodedata
from decimal import Decimal

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "rules.json"), encoding="utf-8") as _f:
    SPEC = json.load(_f)
if SPEC.get("format") != "xdefend-rules" or SPEC.get("formatVersion") != 1:
    raise RuntimeError("xdefend: rules.json has a format this version does not read")


def _py_source(src):
    """the portable dialect for Python's re: `$` outside a class becomes \\Z (end of input only, as in JS)."""
    out, i, in_class = [], 0, False
    while i < len(src):
        c = src[i]
        if c == "\\":
            out.append(src[i:i + 2])
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "$":
            out.append("\\Z")
            i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _compile(name):
    p = SPEC["patterns"][name]
    flags = re.ASCII | (re.IGNORECASE if "i" in p["flags"] else 0)
    return re.compile(_py_source(p["portable"]), flags)


PATTERNS = {name: _compile(name) for name in SPEC["patterns"]}
C = SPEC["constants"]
P = PATTERNS

RULE_IDS = [r["id"] for r in SPEC["rules"]]
CONSOLE_TOGGLES = tuple(C["consoleToggles"])

# JS \s (Unicode whitespace), as a class, for the few places the code itself (not a shipped pattern) needs it
_WS = PATTERNS["wsRun"]
_WS_EDGE = re.compile("^" + SPEC["patterns"]["wsRun"]["portable"][:-1] + "*|" + SPEC["patterns"]["wsRun"]["portable"][:-1] + "*\\Z")


def js_trim(s):
    """String.prototype.trim: JS whitespace and line terminators (not Python's wider str.strip set)."""
    return _WS_EDGE.sub("", s)


# ---- UTF-16 code units --------------------------------------------------------------------------------------------
def js_len(s):
    """the length JavaScript reports: an astral character counts 2."""
    if not s or s.isascii():
        return len(s)
    return len(s) + sum(1 for ch in s if ord(ch) > 0xFFFF)


def js_slice(s, n):
    """s.slice(0, n) in UTF-16 code units; a pair cut in two keeps its high surrogate, as JS does."""
    if len(s) <= n // 2 or s.isascii() or max(s) <= "\uffff":
        return s[:n]
    units = 0
    for i, ch in enumerate(s):
        w = 2 if ord(ch) > 0xFFFF else 1
        if units + w > n:
            if w == 2 and units + 1 == n:
                return s[:i] + chr(0xD800 + ((ord(ch) - 0x10000) >> 10))
            return s[:i]
        units += w
    return s


# ---- lenient percent decoding (TextDecoder: each maximal invalid subpart becomes U+FFFD) ------------------------------
_PCT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")


def lenient_decode(s):
    if "%" not in s:
        return s
    return _PCT_RUN.sub(lambda m: utf8_text(bytes.fromhex(m.group(0).replace("%", ""))), s)


def utf8_text(b):
    """TextDecoder("utf-8").decode(b): a leading BOM is dropped, invalid bytes become U+FFFD (maximal subparts)."""
    return (b[3:] if b[:3] == b"\xef\xbb\xbf" else b).decode("utf-8", "replace")


# ---- JSON.stringify (no spaces; JS key order and number format) ---------------------------------------------------
_ARRAY_INDEX = re.compile(r"(?:0|[1-9][0-9]*)\Z")
_JSON_ESC = re.compile('["\\\\\x00-\x1f\ud800-\udfff]')
_JSON_SHORT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _js_string(s):
    return '"' + _JSON_ESC.sub(lambda m: _JSON_SHORT.get(m.group(0)) or "\\u%04x" % ord(m.group(0)), s) + '"'


def js_number(x):
    """Number.prototype.toString for a finite number (NaN and infinities are written null by JSON.stringify)."""
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int):
        if abs(x) < 10 ** 21:
            return str(x)
        try:
            x = float(x)
        except OverflowError:  # past the largest double: JS reads it as Infinity, which JSON.stringify writes null
            return "null"
    if not math.isfinite(x):
        return "null"
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).normalize().as_tuple()
    digits = "".join(map(str, t.digits))
    k, n = len(digits), len(digits) + t.exponent
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    es = ("+" if e > 0 else "-") + str(abs(e))
    return sign + (digits if k == 1 else digits[0] + "." + digits[1:]) + "e" + es


def _key(k):
    if isinstance(k, str):
        return k
    if k is None or isinstance(k, (bool, int, float)):
        return js_number(k) if not (k is None) else "null"
    return str(k)


def js_stringify(v):
    """JSON.stringify(v) for dicts, lists, strings, numbers, booleans and None. Raises on a cycle (as JS does).
    Iterative: a body nested thousands deep is written out (a recursive writer would fail and leave the body unread)."""
    out, active = [], set()
    todo = [(0, v)]  # (0, value): write it; (1, text): emit it; (2, id): leave that container
    while todo:
        op, x = todo.pop()
        if op == 1:
            out.append(x)
            continue
        if op == 2:
            active.discard(x)
            continue
        if x is None:
            out.append("null")
        elif isinstance(x, bool):
            out.append("true" if x else "false")
        elif isinstance(x, str):
            out.append(_js_string(x))
        elif isinstance(x, (int, float)):
            out.append(js_number(x))
        elif isinstance(x, (list, tuple, dict)):
            if id(x) in active:
                raise ValueError("cycle")
            active.add(id(x))
            if isinstance(x, dict):
                items = [(_key(k), val) for k, val in x.items()]
                idx = sorted((it for it in items if _ARRAY_INDEX.match(it[0]) and int(it[0]) < 2 ** 32 - 1), key=lambda it: int(it[0]))
                rest = [it for it in items if not (_ARRAY_INDEX.match(it[0]) and int(it[0]) < 2 ** 32 - 1)]
                seq = [(1, "{")]
                for i, (k, val) in enumerate(idx + rest):
                    seq.append((1, ("," if i else "") + _js_string(k) + ":"))
                    seq.append((0, val))
                seq.append((1, "}"))
            else:
                seq = [(1, "[")]
                for i, item in enumerate(x):
                    if i:
                        seq.append((1, ","))
                    seq.append((0, item))
                seq.append((1, "]"))
            seq.append((2, id(x)))
            todo.extend(reversed(seq))
        else:
            out.append("null")
    return "".join(out)


def _no_constant(name):
    raise ValueError("not JSON: " + name)


def js_json_parse(text):
    """JSON.parse: no NaN / Infinity (Python's json would accept them)."""
    return json.loads(text, parse_constant=_no_constant)


# ---- forgiving base64 (atob): the bytes as a Latin-1 string -------------------------------------------------------
_B64 = {c: i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")}


def atob(s):
    """window.atob: raises ValueError where atob throws."""
    s = re.sub("[\t\n\f\r ]", "", s)
    if len(s) % 4 == 0:
        if s.endswith("=="):
            s = s[:-2]
        elif s.endswith("="):
            s = s[:-1]
    if len(s) % 4 == 1:
        raise ValueError("bad base64")
    out, buf, bits = bytearray(), 0, 0
    for ch in s:
        v = _B64.get(ch)
        if v is None:
            raise ValueError("bad base64")
        buf = (buf << 6) | v
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buf >> bits) & 0xFF)
    return out.decode("latin-1")


# ---- IPv4 / IPv6 (rules.js parseV4, parseV6) -----------------------------------------------------------------------
_HEX_PART = re.compile(r"0x[0-9a-f]{0,8}\Z", re.I | re.A)
_OCT_PART = re.compile(r"0[0-7]{1,11}\Z")
_DEC_PART = re.compile(r"(?:0|[1-9][0-9]{0,9})\Z")


def parse_v4(s):
    """IPv4 the way URL parsers and inet_aton read it; the 32-bit value or -1."""
    if s.endswith("."):
        s = s[:-1]
    parts = s.split(".")
    if not parts or len(parts) > 4:
        return -1
    n = []
    for p in parts:
        if _HEX_PART.match(p):
            n.append(int(p[2:], 16) if len(p) > 2 else 0)
        elif _OCT_PART.match(p):
            n.append(int(p, 8))
        elif _DEC_PART.match(p):
            n.append(int(p))
        else:
            return -1
    last = n.pop()
    if any(x > 255 for x in n) or last >= 2 ** (8 * (4 - len(n))):
        return -1
    return sum(x * 2 ** (8 * (3 - i)) for i, x in enumerate(n)) + last


_V4_TAIL = re.compile(r":([0-9]{1,3}(?:\.[0-9]{1,3}){3})\Z")
_GROUP = re.compile(r"[0-9a-f]{1,4}\Z", re.I | re.A)


def parse_v6(s):
    """an IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or None."""
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    z = s.find("%")
    if z >= 0:
        s = s[:z]
    if js_len(s) > 45 or ":" not in s:
        return None
    d = _V4_TAIL.search(s)
    if d:
        o = [int(x) for x in d.group(1).split(".")]
        if any(x > 255 for x in o):
            return None
        s = s[:d.start() + 1] + format((o[0] << 8) | o[1], "x") + ":" + format((o[2] << 8) | o[3], "x")
    halves = s.split("::")
    if len(halves) > 2:
        return None
    head = halves[0].split(":") if halves[0] else []
    rest = (halves[1].split(":") if halves[1] else []) if len(halves) == 2 else []
    if len(halves) == 2 and len(head) + len(rest) > 7:
        return None
    groups = head + ["0"] * (8 - len(head) - len(rest)) + rest if len(halves) == 2 else head
    if len(groups) != 8 or any(not _GROUP.match(g) for g in groups):
        return None
    return [int(g, 16) for g in groups]


def _cidr_v4(c):
    a, bits = c.split("/")
    size, base = 2 ** (32 - int(bits)), parse_v4(a)
    return lambda v: base <= v < base + size


METADATA_NAMES = frozenset(C["metadataNames"])
METADATA_V4 = frozenset(parse_v4(a) for a in C["metadataV4"])
LINK_LOCAL_V4 = _cidr_v4(C["linkLocalV4"])
METADATA_V6 = parse_v6(C["metadataV6"])
_V6_NET = parse_v6(C["metadataV6Net"].split("/")[0])
_V6_NET_BITS = int(C["metadataV6Net"].split("/")[1])


def _embedded_v4(g):
    def zero(a, b):
        return all(x == 0 for x in g[a:b])
    v4 = g[6] * 65536 + g[7]
    if zero(0, 5) and g[5] == 0xFFFF:
        return v4
    if zero(0, 4) and g[4] == 0xFFFF and g[5] == 0:
        return v4
    if zero(0, 6):
        return v4
    if g[0] == 0x64 and g[1] == 0xFF9B and zero(2, 6):
        return v4
    return -1


def _in_v6_net(g):
    bit = 0
    while bit < _V6_NET_BITS:
        take, i = min(16, _V6_NET_BITS - bit), bit // 16
        mask = (0xFFFF << (16 - take)) & 0xFFFF
        if (g[i] & mask) != (_V6_NET[i] & mask):
            return False
        bit += 16
    return True


def _host_hit(h):
    if h in METADATA_NAMES:
        return True
    if h.startswith("["):
        g = parse_v6(h)
        if not g:
            return False
        if _in_v6_net(g):
            return True
        v4 = _embedded_v4(g)
        return v4 >= 0 and (LINK_LOCAL_V4(v4) or v4 in METADATA_V4)
    v4 = parse_v4(h)
    return v4 >= 0 and (LINK_LOCAL_V4(v4) or v4 in METADATA_V4)


_LABEL_SPLIT = re.compile(r"[.-]")
_HEXDASH = re.compile(r"[0-9a-f-]+\Z")


def _embedded_hit(h):
    if not h or h.startswith("["):
        return False
    labels = _LABEL_SPLIT.split(h)
    run = 0
    for i, lab in enumerate(labels):
        run = run + 1 if (P["decOctet"].search(lab) and int(lab) <= 255) else 0
        if run >= 4:
            v4 = ((int(labels[i - 3]) * 256 + int(labels[i - 2])) * 256 + int(labels[i - 1])) * 256 + int(lab)
            if LINK_LOCAL_V4(v4) or v4 in METADATA_V4:
                return True
    for label in h.split("."):
        if js_len(label) > 45 or ("--" not in label and len(label.split("-")) < 8):
            continue
        g = parse_v6(label.replace("-", ":")) if _HEXDASH.match(label) else None
        if not g:
            continue
        if _in_v6_net(g):
            return True
        v4 = _embedded_v4(g)
        if v4 >= 0 and (LINK_LOCAL_V4(v4) or v4 in METADATA_V4):
            return True
    return False


_IP_HAS_DIGIT = re.compile("[0-9]")
_LEAD_SEP = re.compile(r"^[:.]+")
_PORT_END = re.compile(r":[0-9]{1,5}\Z")


def _bare_hit(u):
    if P["metadataNameText"].search(u) or P["metadataLiteral"].search(u):
        return True
    for m in P["ipToken"].finditer(u):
        t = m.group(0)
        if not _IP_HAS_DIGIT.search(t):
            continue
        if t.startswith("["):
            e = t.find("]")
            t = t[1:e] if e > 0 else t[1:]
        if t.count(":") >= 2:
            g = parse_v6(t)
            if not g:
                continue
            if g == METADATA_V6:
                return True
            v4 = _embedded_v4(g)
            if v4 >= 0 and v4 in METADATA_V4:
                return True
            continue
        t = _PORT_END.sub("", _LEAD_SEP.sub("", t, count=1), count=1)
        if ":" in t or ("." not in t and not t[:2].lower() == "0x"):
            continue
        v4 = parse_v4(t)
        if v4 >= 0 and v4 in METADATA_V4:
            return True
    return False


# ---- the WHATWG URL host parser (what new URL(...).hostname gives, or None where it throws) ------------------------
_FORBIDDEN_DOMAIN = frozenset(chr(c) for c in range(0x20)) | frozenset(" #%/:<>?@[\\]^|\x7f")
_UTS46_DOTS = {"\u3002": ".", "\uff0e": ".", "\uff61": "."}
# the code points a URL host drops (constants.hostIgnored, the set Node 24's URL parser maps to nothing): stripped from an
# authority before it is parsed (as rules.js ssrfHit does) and again after percent-decoding (Node 24 does), so a host
# such as "169.254.1.1\u2064" is read as the bare address on every runtime
_IGNORED = frozenset(chr(c) for a, b in C["hostIgnored"] for c in range(a, b + 1))
_IGNORED_TABLE = dict.fromkeys(ord(c) for c in _IGNORED)


def strip_host_ignored(s):
    """s without the hostIgnored code points (rules.js HOST_IGNORED_RE)."""
    return s.translate(_IGNORED_TABLE) if not s.isascii() else s


def _domain_to_ascii(domain):
    s = strip_host_ignored(domain)
    s = unicodedata.normalize("NFKC", s)
    s = unicodedata.normalize("NFKC", s.lower())
    s = "".join(_UTS46_DOTS.get(ch, ch) for ch in s)
    out = []
    for label in s.split("."):
        if label.isascii():
            out.append(label)  # an xn-- label passes as is (Node's URL parser does not decode it to check)
            continue
        for ch in label:
            if ord(ch) > 0x7F and (unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zs", "Zl", "Zp") or ch == "\ufffd"):
                return None
        if unicodedata.category(label[0]).startswith("M"):
            return None
        try:
            out.append("xn--" + label.encode("punycode").decode("ascii"))
        except Exception:
            return None
    return ".".join(out)


def _ends_in_number(s):
    parts = s.split(".")
    if parts[-1] == "":
        if len(parts) == 1:
            return False
        parts.pop()
    last = parts[-1]
    if last and all("0" <= c <= "9" for c in last):
        return True
    return last[:2] in ("0x", "0X") and all(c in "0123456789abcdefABCDEF" for c in last[2:])


def _whatwg_v4(s):
    parts = s.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4:
        return None
    nums = []
    for p in parts:
        if p == "":
            return None
        r = 10
        if len(p) >= 2 and p[:2] in ("0x", "0X"):
            p, r = p[2:], 16
        elif len(p) >= 2 and p[0] == "0":
            p, r = p[1:], 8
        if p == "":
            nums.append(0)
            continue
        digits = "0123456789abcdefABCDEF"[: (22 if r == 16 else r)]
        if not all(c in digits for c in p):
            return None
        nums.append(int(p, r))
    if any(x > 255 for x in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return None
    return sum(x * 256 ** (3 - i) for i, x in enumerate(nums[:-1])) + nums[-1]


def _whatwg_v6(s):
    """the WHATWG IPv6 parser: 8 numbers or None."""
    a = [0] * 8
    piece, compress, i, n = 0, None, 0, len(s)
    hexd = "0123456789abcdefABCDEF"
    if i < n and s[i] == ":":
        if s[i + 1:i + 2] != ":":
            return None
        i += 2
        piece += 1
        compress = piece
    while i < n:
        if piece == 8:
            return None
        if s[i] == ":":
            if compress is not None:
                return None
            i += 1
            piece += 1
            compress = piece
            continue
        value = length = 0
        while length < 4 and i < n and s[i] in hexd:
            value = value * 16 + int(s[i], 16)
            i += 1
            length += 1
        if i < n and s[i] == ".":
            if length == 0:
                return None
            i -= length
            if piece > 6:
                return None
            seen = 0
            while i < n:
                v4 = None
                if seen > 0:
                    if s[i] == "." and seen < 4:
                        i += 1
                    else:
                        return None
                if i >= n or not ("0" <= s[i] <= "9"):
                    return None
                while i < n and "0" <= s[i] <= "9":
                    num = int(s[i])
                    if v4 is None:
                        v4 = num
                    elif v4 == 0:
                        return None
                    else:
                        v4 = v4 * 10 + num
                    if v4 > 255:
                        return None
                    i += 1
                a[piece] = a[piece] * 0x100 + v4
                seen += 1
                if seen in (2, 4):
                    piece += 1
            if seen != 4:
                return None
            break
        elif i < n and s[i] == ":":
            i += 1
            if i >= n:
                return None
        elif i < n:
            return None
        a[piece] = value
        piece += 1
    if compress is not None:
        swaps = piece - compress
        piece = 7
        while piece != 0 and swaps > 0:
            a[piece], a[compress + swaps - 1] = a[compress + swaps - 1], a[piece]
            piece -= 1
            swaps -= 1
    elif piece != 8:
        return None
    return a


def _serialize_v6(a):
    best, best_len, cur, cur_len = None, 1, None, 0
    for i, x in enumerate(a + [1]):
        if i < 8 and x == 0:
            if cur is None:
                cur, cur_len = i, 0
            cur_len += 1
        else:
            if cur is not None and cur_len > best_len:
                best, best_len = cur, cur_len
            cur = None
    out, i = "", 0
    while i < 8:
        if i == best:
            out += "::" if i == 0 else ":"
            i += best_len
            continue
        out += format(a[i], "x") + (":" if i < 7 else "")
        i += 1
    return "[" + out + "]"


def whatwg_host(host):
    """the host part of an authority (no user-info, no port) as WHATWG serializes it, or None (failure)."""
    if host.startswith("["):
        if not host.endswith("]"):
            return None
        a = _whatwg_v6(host[1:-1])
        return None if a is None else _serialize_v6(a)
    if host == "":
        return None
    domain = _percent_decode_utf8(host)
    ascii_domain = _domain_to_ascii(domain)
    if ascii_domain is None or ascii_domain == "":
        return None
    if any(ch in _FORBIDDEN_DOMAIN for ch in ascii_domain):
        return None
    if _ends_in_number(ascii_domain):
        v = _whatwg_v4(ascii_domain)
        if v is None:
            return None
        return ".".join(str((v >> s) & 255) for s in (24, 16, 8, 0))
    return ascii_domain


def _percent_decode_utf8(s):
    """WHATWG percent-decode of the UTF-8 bytes of s, then UTF-8 decode with replacement."""
    b = s.encode("utf-8", "surrogatepass")
    out, i = bytearray(), 0
    hexd = b"0123456789abcdefABCDEF"
    while i < len(b):
        if b[i] == 0x25 and i + 2 < len(b) and b[i + 1] in hexd and b[i + 2] in hexd:
            out.append(int(b[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(b[i])
            i += 1
    return bytes(out).decode("utf-8", "replace")


def whatwg_authority_host(authority):
    """new URL("http://" + authority + "/").hostname, or None where it throws."""
    at = authority.rfind("@")
    if at >= 0:
        rest = authority[at + 1:]
        if rest == "":
            return None
    else:
        rest = authority
    inside, cut = False, len(rest)
    for i, ch in enumerate(rest):
        if ch == "[":
            inside = True
        elif ch == "]":
            inside = False
        elif ch == ":" and not inside:
            cut = i
            break
    host, port = rest[:cut], rest[cut + 1:] if cut < len(rest) else ""
    if host == "":
        return None
    if port:
        if not all("0" <= c <= "9" for c in port) or int(port) > 65535:
            return None
    return whatwg_host(host)


# ---- absolute URLs in info["url"]: what new URL(raw).pathname + .search give ---------------------------------------
_PATH_SET = frozenset(' "#<>?`{}')
_QUERY_SET = frozenset(" \"#<>'")


def _pct_encode(s, extra):
    out = []
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            ch, o = "\ufffd", 0xFFFD
        if o < 0x20 or o > 0x7E or ch in extra:
            out.append("".join("%%%02X" % b for b in ch.encode("utf-8")))
        else:
            out.append(ch)
    return "".join(out)


_SINGLE_DOT = frozenset([".", "%2e"])
_DOUBLE_DOT = frozenset(["..", ".%2e", "%2e.", "%2e%2e"])


_ABSOLUTE = re.compile(r"https?://", re.I | re.A)


def is_absolute_target(raw):
    return isinstance(raw, str) and _ABSOLUTE.match(raw) is not None


def absolute_path_search(raw):
    """rules.js absolutePathSearch: pathname + search of an absolute-form target; when the WHATWG parser rejects the
    host, the text after the authority (what the app routes by), never "/"."""
    try:
        return whatwg_path_search(raw)
    except Exception:
        pass
    rest = re.sub(r"(?i)\Ahttps?://+", "", raw)
    m = re.search(r"[/?#\\]", rest)
    if not m:
        return "/"
    i = m.start()
    return "/" + rest[i:] if rest[i] in "?#" else rest[i:]


def whatwg_path_search(raw):
    """pathname + search of an http(s) URL; raises ValueError where new URL(raw) throws."""
    s = raw.strip("".join(chr(c) for c in range(0x21)))
    s = re.sub("[\t\n\r]", "", s)
    m = re.match(r"(?i)https?:", s)
    if not m:
        raise ValueError("not http(s)")
    s = s[m.end():]
    i = 0
    while i < len(s) and s[i] in "/\\":
        i += 1
    s = s[i:]
    end = len(s)
    for j, ch in enumerate(s):
        if ch in "/\\?#":
            end = j
            break
    if whatwg_authority_host(s[:end]) is None:
        raise ValueError("bad host")
    s = s[end:]
    h = s.find("#")
    if h >= 0:
        s = s[:h]
    q = s.find("?")
    path_str, query = (s[:q], s[q + 1:]) if q >= 0 else (s, None)
    if path_str[:1] in ("/", "\\"):
        path_str = path_str[1:]
    pieces = re.split(r"[/\\]", path_str)
    path = []
    for k, piece in enumerate(pieces):
        last = k == len(pieces) - 1
        low = piece.lower()
        if low in _DOUBLE_DOT:
            if path:
                path.pop()
            if last:
                path.append("")
        elif low in _SINGLE_DOT:
            if last:
                path.append("")
        else:
            path.append(_pct_encode(piece, _PATH_SET))
    search = "?" + _pct_encode(query, _QUERY_SET) if query else ""
    return "/" + "/".join(path) + search


# ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) ------------------------------------------------------------------
MARK, QUOTE = "\uffff", "\ufffe"
_ESC_CHAR = {'"': QUOTE, "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescape(m):
    hx, ch, other = m.group(1), m.group(2), m.group(3)
    if hx:
        x = chr(int(hx, 16))
        return QUOTE if x == '"' else x
    if ch:
        return _ESC_CHAR[ch]
    return MARK


def _walk_strings(root, units):
    seen, stack = set(), [root]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            units.append(v)
        elif isinstance(v, (list, tuple)):
            if id(v) in seen:
                continue
            seen.add(id(v))
            stack.extend(reversed(v))
        elif isinstance(v, dict):
            if id(v) in seen:
                continue
            seen.add(id(v))
            for k, x in v.items():
                units.append(_key(k))
                stack.append(x)


def _ssrf_units(c):
    units = [c.path]
    for k, v in c.params:
        units.append(k)
        if v is not None:
            units.append(v)
    if isinstance(c.body_obj, (dict, list, tuple)):
        _walk_strings(c.body_obj, units)
        return units
    if not c.body:
        return units
    try:
        doc = js_json_parse(c.body)
    except Exception:
        doc = _NOT_PARSED
    if doc is not _NOT_PARSED:
        _walk_strings(doc, units)
        return units
    t = P["jsonEscape"].sub(_unescape, c.body)
    for raw in t.split('"'):
        piece = raw.replace(QUOTE, '"') if QUOTE in raw else raw
        units.append(piece)
        if "%" in piece:
            units.append(lenient_decode(piece))
        if "&" in piece:
            for part in piece.split("&"):
                units.append(part)
                if "%" in part:
                    units.append(lenient_decode(part))
    return units


_NOT_PARSED = object()
_URL_LIKE = re.compile(PATTERNS["urlStart"].pattern, PATTERNS["urlStart"].flags)
_CRLFTAB = re.compile("[\t\n\r]")


def _mark_in_url(u):
    for run in _WS.split(u):
        m = run.rfind(MARK)
        if m > 0 and _URL_LIKE.search(run[:m]):
            return True
    return False


def _ssrf_hit(c):
    parses = 0
    for raw in _ssrf_units(c):
        if _bare_hit(raw):
            return True
        if js_len(raw) < 3 or (":" not in raw and "/" not in raw and "\\" not in raw):
            continue
        u = _CRLFTAB.sub("", raw)
        if MARK in u and _mark_in_url(u):
            return True
        for m in P["urlStart"].finditer(u):
            frm = m.end()
            if m.group(0)[-1] in "/\\":
                e = P["authorityEnd"].search(u, frm)
                to = e.start() if e else len(u)
            else:
                e = P["slashlessEnd"].search(u, frm)
                to = e.start() if e else len(u)
                if js_len(u[frm:to]) > C["slashlessMax"]:
                    return True
            authority = strip_host_ignored(u[frm:to])
            host = authority[authority.rfind("@") + 1:]
            if not P["hostParseHint"].search(host) and not P["nonAscii"].search(host):
                continue
            parses += 1
            if parses > C["urlParseMax"]:
                return True
            h = whatwg_authority_host(authority)
            if h is None:
                if not host.startswith("[") and _embedded_hit(P["portTail"].sub("", host, count=1).lower()):
                    return True
                continue
            h = h.lower()
            if h.endswith("."):
                h = h[:-1]
            if _host_hit(h) or _embedded_hit(h):
                return True
    return False


# ---- the secret-file, traversal and XSS rules ---------------------------------------------------------------------
DOT_SEGMENT_OK = frozenset(C["dotSegmentOk"])
_SEP = re.compile(r"[/\\]")


def _secret_path(p):
    twice = lenient_decode(p)
    for v in ([p] if twice == p else [p, twice]):
        for seg in _SEP.split(v):
            if seg[:1] == "." and seg.lower() not in DOT_SEGMENT_OK:
                return True
            if P["keyFile"].search(seg):
                return True
    return False


def _travel_view(v):
    segs = lenient_decode(v).replace("\\", "/").split("/")
    return "/".join(x for i, x in enumerate(segs) if (x != "" and x != ".") or i == 0)


def _is_alpha(s, i):
    if i >= len(s):
        return False
    o = ord(s[i])
    return 65 <= o <= 90 or 97 <= o <= 122


_SPACE = frozenset([32, 9, 10, 12, 13])


def has_event_handler(s):
    """the one-pass tag tokenizer of rules.js (HTML spec tag states)."""
    TEXT, TAG_NAME, BEFORE_NAME, NAME, AFTER_NAME, BEFORE_VALUE, DQ, SQ, UNQUOTED, AFTER_QUOTED, SELF_CLOSING = range(11)
    handler = P["handler"]
    st, i, n = TEXT, 0, len(s)
    while i < n:
        ch = ord(s[i])
        if st == TEXT:
            if ch == 60 and _is_alpha(s, i + 1):
                st = TAG_NAME
                i += 2
                continue
        elif st == TAG_NAME:
            if ch in _SPACE:
                st = BEFORE_NAME
            elif ch == 47:
                st = SELF_CLOSING
            elif ch == 62:
                st = TEXT
        elif st == BEFORE_NAME:
            if ch in _SPACE:
                pass
            elif ch == 47 or ch == 62:
                st = AFTER_NAME
                continue
            else:
                if handler.match(s, i):
                    return True
                st = NAME
        elif st == NAME:
            if ch in _SPACE or ch == 47 or ch == 62:
                st = AFTER_NAME
                continue
            if ch == 61:
                st = BEFORE_VALUE
        elif st == AFTER_NAME:
            if ch in _SPACE:
                pass
            elif ch == 47:
                st = SELF_CLOSING
            elif ch == 61:
                st = BEFORE_VALUE
            elif ch == 62:
                st = TEXT
            else:
                if handler.match(s, i):
                    return True
                st = NAME
        elif st == BEFORE_VALUE:
            if ch not in _SPACE:
                st = DQ if ch == 34 else SQ if ch == 39 else TEXT if ch == 62 else UNQUOTED
        elif st == DQ:
            if ch == 34:
                st = AFTER_QUOTED
        elif st == SQ:
            if ch == 39:
                st = AFTER_QUOTED
        elif st == UNQUOTED:
            if ch in _SPACE:
                st = BEFORE_NAME
            elif ch == 62:
                st = TEXT
        elif st == AFTER_QUOTED:
            if ch in _SPACE:
                st = BEFORE_NAME
            elif ch == 47:
                st = SELF_CLOSING
            elif ch == 62:
                st = TEXT
            else:
                st = BEFORE_NAME
                continue
        else:  # SELF_CLOSING
            if ch == 62:
                st = TEXT
            else:
                st = BEFORE_NAME
                continue
        i += 1
    return False


def _handler_backstop(s):
    i = s.find("<")
    while i >= 0:
        if not _is_alpha(s, i + 1):
            i = s.find("<", i + 1)
            continue
        end = s.find(">", i)
        if P["backstop"].search(s[i:] if end < 0 else s[i:end]):
            return True
        if end < 0:
            return False
        i = s.find("<", end + 1)
    return False


def _xss_unit(s):
    return "<" in s and (has_event_handler(s) or _handler_backstop(s))


def _jwt_alg_none(c):
    a = c.header("authorization")
    p = P["bearerPrefix"].match(a)
    if not p:
        return False
    start = p.end()
    seg = P["jwtSegment"].match(a, start).group(0)
    if len(p.group(0)) - 6 + len(seg) > C["jwtHeaderMax"]:
        return True
    m1 = seg.replace("=", "")
    nxt = start + len(seg)
    if len(m1) < 2 or nxt >= len(a) or a[nxt] != ".":
        return False
    try:
        text = atob(m1.replace("-", "+").replace("_", "/") + "==="[(len(m1) + 3) % 4:])
    except ValueError:
        return False
    if P["jwtAlgNone"].search(text):
        return True
    try:
        h = js_json_parse(text)
    except Exception:
        return False
    return isinstance(h, dict) and isinstance(h.get("alg"), str) and h["alg"].lower() == "none"


def _pq(c):
    return c.path + " " + c.query


_TESTS = {
    "probe.secret-file": lambda c: _secret_path(c.path),
    "sqli.tautology": lambda c: bool(P["sqliTautology"].search(_pq(c))),
    "sqli.union-select": lambda c: bool(P["sqliUnionSelect"].search(_pq(c))),
    "sqli.stacked-query": lambda c: bool(P["sqliStackedQuery"].search(_pq(c))),
    "sqli.time-delay": lambda c: bool(P["sqliTimeDelay"].search(_pq(c))),
    "traversal.parent-dir": lambda c: any(P["traversal"].search(_travel_view(v)) for v in [c.path] + [(p[1] if p[1] is not None else p[0]) for p in c.params]),
    "ssrf.metadata-host": lambda c: _bare_hit(_pq(c) + " " + c.body) or _ssrf_hit(c),
    "xss.script-tag": lambda c: bool(P["xssScriptOrJsUrl"].search(c.query)) or any(_xss_unit(x) for x in c.parts) or any(_xss_unit(k) or (v is not None and _xss_unit(v)) for k, v in c.params),
    "authz.jwt-alg-none": _jwt_alg_none,
    "encoding.overlong": lambda c: c.malformed,
    "money.negative-amount": lambda c: bool(P["moneyNegativeBody"].search(c.body)) or bool(P["moneyNegativeQuery"].search(c.query)),
    "probe.scanner-ua": lambda c: bool(P["scannerUa"].search(c.header("user-agent"))),
}


class Rule(object):
    __slots__ = ("id", "family", "title", "test")

    def __init__(self, id, family, title, test):
        self.id, self.family, self.title, self.test = id, family, title, test

    def __repr__(self):
        return "Rule(%r)" % self.id


_missing = [r["id"] for r in SPEC["rules"] if r["id"] not in _TESTS]
if _missing:
    raise RuntimeError("xdefend: rules.json names rules this version does not implement: " + ", ".join(_missing))
RULES = [Rule(r["id"], r["family"], r["title"], _TESTS[r["id"]]) for r in sorted(SPEC["rules"], key=lambda r: r["order"])]


# ---- the request context ------------------------------------------------------------------------------------------
def header_of(headers, name):
    """headers[name] or headers[name.lower()]; a list's first value; "" when missing (rules.js headerOf)."""
    if not headers:
        return ""
    try:
        v = headers.get(name)
        if v is None:
            v = headers.get(name.lower())
    except Exception:
        return ""
    if isinstance(v, (list, tuple)):
        v = v[0] if v else None
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("latin-1")
    return v if isinstance(v, str) else (js_number(v) if isinstance(v, (int, float)) else str(v))


class RequestContext(object):
    __slots__ = ("method", "path", "query", "params", "parts", "malformed", "headers", "body", "body_obj", "truncated")

    def header(self, name):
        return header_of(self.headers, name)


def _num(v):
    try:
        if v is None or isinstance(v, bool):
            return float("nan") if v is None else float(v)
        return float(v)
    except Exception:
        return float("nan")


def request_context(info, inspect_body=False, max_body=None, whole=False):
    """the context the rules read (rules.js requestContext). info: {method, url, headers, body?}. whole=True: the body
    is one of an adapter's views, already bounded by max_read, and is read whole (never cut at max_body). Never raises."""
    mb = _num(max_body)
    max_body = int(max(0, min(mb if (mb == mb and mb != 0) else C["maxBodyDefault"], C["maxBodyCap"])))
    url = info.get("url")
    raw = url if isinstance(url, str) and url != "" else ("/" if not url else str(url))
    if is_absolute_target(raw):
        raw = absolute_path_search(raw)
    h = raw.find("#")
    if h >= 0:
        raw = raw[:h]
    q = raw.find("?")
    raw_path = js_slice(raw[:q] if q >= 0 else raw, C["pathMax"])
    raw_query = js_slice(raw[q + 1:] if q >= 0 else "", C["queryMax"])
    body, body_obj, truncated = "", None, False
    b = info.get("body")
    if inspect_body and b is not None:
        if isinstance(b, str):
            body = b if whole else js_slice(b, max_body)
            truncated = not whole and js_len(b) > max_body
        elif isinstance(b, (bytes, bytearray, memoryview)):
            # raw bytes are not read as text: the body counts as unread (truncated), so a slammed body-reading rule
            # refuses it rather than wave it through unread (rules.js: a Buffer / typed array)
            truncated = True
        elif isinstance(b, (dict, list, tuple)):
            body_obj = b
            try:
                t = js_stringify(b)
                body = t if whole else js_slice(t, max_body)
                truncated = not whole and js_len(t) > max_body
            except Exception:
                # a body that cannot be written as JSON text (a cycle, nesting past the recursion limit, a value with no
                # JSON form) was never read as text: unread, whole view or not (rules.js: JSON.stringify threw)
                body = ""
                truncated = True

    def dec(x):
        return lenient_decode(x.replace("+", " "))

    raw_parts = [] if raw_query == "" else raw_query.split("&")
    params = []
    for p in raw_parts:
        i = p.find("=")
        params.append((dec(p), None) if i < 0 else (dec(p[:i]), dec(p[i + 1:])))
    c = RequestContext()
    m = info.get("method")
    c.method = (m if isinstance(m, str) and m else "GET").upper()
    c.path = lenient_decode(raw_path) or "/"
    c.query = "&".join(k if v is None else k + "=" + v for k, v in params)
    c.params = params
    c.parts = [dec(p) for p in raw_parts if "=" in p]
    c.malformed = bool(P["overlong"].search(raw_path) or P["overlong"].search(raw_query))
    c.headers = info.get("headers")
    c.body = body
    c.body_obj = body_obj
    c.truncated = truncated  # the body text was cut at max_body, or not read as text at all (rules.js truncated)
    return c


def match_rules(ctx, rules=None):
    """the first rule the request matches, or None."""
    for r in (RULES if rules is None else rules):
        if r.test(ctx):
            return r
    return None
