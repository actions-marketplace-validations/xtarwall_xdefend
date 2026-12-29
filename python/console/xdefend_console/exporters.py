"""Opt-in network exporters for XDefend events (row 67), the Python port of console/exporters.js. OFF by default: nothing is
sent until you build an exporter and call ``push(ev)`` from your guard's ``on_event``. Standard library only.

* ``create_otlp_log_exporter(endpoint=...)``: OpenTelemetry logs over OTLP/HTTP (JSON), POST to the exact URL you give.
  Redirects are refused.
* ``create_syslog_exporter(host=...)``: syslog RFC 5424 over TLS (RFC 5425 octet-counting framing, port 6514). The
  certificate is always verified (``ca_file`` / ``ca_data`` for a private CA).
* ``create_security_hub_exporter(region=..., account_id=..., credentials=...)``: AWS Security Hub BatchImportFindings
  (ASFF), signed with SigV4 here (``sign_v4``, no SDK).
* ``create_google_scc_exporter(source=..., service_account=...)``: Google Security Command Center findings (v2) with the
  OAuth 2.0 service-account JWT bearer flow (RS256, signed in pure Python: the standard library has no RSA).
* ``create_sentinel_exporter(endpoint=..., dcr_immutable_id=..., stream_name=..., tenant_id=..., client_id=...,
  client_secret=...)``: Microsoft Sentinel through the Azure Monitor Logs Ingestion API (DCR), OAuth client credentials.

The cloud exporters talk to exactly the token host and the API host fixed when you build them. Credentials and key
material come only from the caller: nothing is read from the environment, files or instance metadata.

Every exporter keeps a bounded queue (``max_queue``, default 1000): ``push`` never blocks and never raises, a full queue
drops the new event (counted in ``stats``, ``on_error`` told at most once a second) and a failed send drops its batch
(no retry). One daemon sender thread per exporter. Plain http / plain TCP only to localhost, 127.0.0.1 or ::1. Errors
name the host only, never a header value, token, query string or event. Records carry the same allow-list of fields as
the JavaScript exporter unless you pass ``describe`` / ``severity`` / ``fields`` (for example the xdefend.feeds
formatters).
"""

import base64
import collections
import hashlib
import http.client
import hmac
import json
import math
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone

__all__ = ["create_otlp_log_exporter", "create_syslog_exporter", "format_syslog", "sign_v4", "create_security_hub_exporter",
           "create_google_scc_exporter", "create_sentinel_exporter"]

_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_ALLOWED = ("type", "action", "ruleId", "decoyId", "method", "path", "ip", "timestamp", "expires")
_SEV = {"critical": (21, "FATAL", 2), "high": (17, "ERROR", 3), "medium": (13, "WARN", 4), "low": (9, "INFO", 5), "info": (9, "INFO", 6)}
_INERT = re.compile("[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]")


def _inert(s, n):
    return _INERT.sub("", "" if s is None else str(s))[:n]


def _clamp(v, lo, hi, d):
    if v is None or isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return d
    return int(min(hi, max(lo, v)))


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _default_fields(ev):
    o = {}
    for k in _ALLOWED:
        v = ev.get(k)
        if isinstance(v, str):
            o[k] = _inert(v, 512)
        elif _num(v):
            o[k] = v
    ident = ev.get("identity")
    if isinstance(ident, dict) and isinstance(ident.get("hash"), str) and re.fullmatch(r"[0-9a-f]{64}", ident["hash"]):
        o["identity.hash"] = ident["hash"]
    return o


def _default_severity(ev):
    if ev.get("type") in ("response", "decoy_hit", "slam_blocked"):
        return "high"
    return "medium" if ev.get("action") == "blocked" else "low"


def _default_describe(ev):
    return " ".join(str(ev[k]) for k in ("type", "action", "method", "path") if ev.get(k)) or "event"


class _Exporter:
    def __init__(self, name, kind, send, o):
        self.kind = kind
        self._name, self._send = name, send
        self._max = _clamp(o.get("max_queue"), 1, 100_000, 1000)
        self._batch = _clamp(o.get("batch_size"), 1, 1000, 100)
        self._flush_s = _clamp(o.get("flush_ms"), 10, 60_000, 1000) / 1000.0
        self._on_error = o.get("on_error") if callable(o.get("on_error")) else None
        self._describe = o.get("describe") if callable(o.get("describe")) else _default_describe
        self._severity = o.get("severity") if callable(o.get("severity")) else _default_severity
        self._fields = o.get("fields") if callable(o.get("fields")) else _default_fields
        self._q = collections.deque()
        self._cv = threading.Condition()
        self._busy = False
        self._closed = False
        self._drop_told = -math.inf
        self.stats = {"queued": 0, "sent": 0, "dropped": 0, "failed": 0}
        self._thread = threading.Thread(target=self._run, name="xdefend-" + kind + "-exporter", daemon=True)
        self._thread.start()

    def _err(self, msg):
        if self._on_error:
            try:
                self._on_error(RuntimeError(msg))
            except Exception:  # never break the caller
                pass

    def push(self, ev):
        """queue one guard event; False = dropped. Never raises, never waits on the network."""
        try:
            if not isinstance(ev, dict):
                return False
            # formatters (default and yours) see the path cut from the RAW target (reportPath: no ';jsessionid=...'), never the raw path
            safe = dict(ev, path=ev["reportPath"]) if isinstance(ev.get("reportPath"), str) else ev
            try:
                sev = str(self._severity(safe) or "low").lower()
                fields = self._fields(safe) or {}
                msg = _inert(self._describe(safe), 2048)
            except Exception:
                with self._cv:
                    self.stats["dropped"] += 1
                self._err(self._name + ": formatter raised; event dropped")
                return False
            ts = ev.get("timestamp") if _num(ev.get("timestamp")) else time.time() * 1000
            rec = {"ts": ts, "sev": sev if sev in _SEV else "low", "fields": fields, "msg": msg}
            tell = False
            with self._cv:
                if self._closed:
                    return False
                if len(self._q) >= self._max:
                    self.stats["dropped"] += 1
                    t = time.monotonic()
                    if t - self._drop_told >= 1.0:
                        self._drop_told, tell = t, True
                    dropped = self.stats["dropped"]
                else:
                    self._q.append(rec)
                    self.stats["queued"] = len(self._q)
                    self._cv.notify_all()
                    return True
            if tell:
                self._err("%s: queue full (%d); events dropped (%d so far)" % (self._name, self._max, dropped))
            return False
        except Exception:
            return False

    def _run(self):
        while True:
            with self._cv:
                if not self._q and not self._closed:
                    self._cv.wait()
                if self._q and len(self._q) < self._batch and not self._closed:
                    self._cv.wait(self._flush_s)
                if not self._q:
                    if self._closed:
                        self._cv.notify_all()
                        return
                    continue
                batch = [self._q.popleft() for _ in range(min(self._batch, len(self._q)))]
                self.stats["queued"] = len(self._q)
                self._busy = True
            refused, part_why = 0, None
            try:
                r = self._send(batch)
                ok, why = True, None
                # a cloud exporter may report part of a batch refused or undelivered: counted, told, never retried
                if isinstance(r, tuple) and len(r) == 2 and isinstance(r[0], int) and not isinstance(r[0], bool):
                    refused, part_why = min(len(batch), max(0, r[0])), r[1]
            except Exception as e:  # the batch is dropped, never retried
                ok, why = False, getattr(e, "xd_reason", None) or type(e).__name__
            with self._cv:
                if ok:
                    self.stats["sent"] += len(batch) - refused
                    self.stats["failed"] += refused
                else:
                    self.stats["failed"] += len(batch)
                self._busy = False
                self._cv.notify_all()
            if not ok:
                self._err("%s: send failed, %d event(s) dropped (%s)" % (self._name, len(batch), why))
            elif refused:
                self._err("%s: %d of %d event(s) not accepted (%s); not retried" % (self._name, refused, len(batch), _inert(part_why or "refused by the service", 200)))

    def flush(self, timeout=10.0):
        """wait (at most timeout seconds) until the queue is empty and no send is running."""
        end = time.monotonic() + timeout
        with self._cv:
            self._cv.notify_all()
            while self._q or self._busy:
                left = end - time.monotonic()
                if left <= 0:
                    return False
                self._cv.wait(min(left, 0.05))
                self._cv.notify_all()
        return True

    def close(self, timeout=10.0):
        """stop taking events, send what is queued (bounded by timeout)."""
        with self._cv:
            self._closed = True
            self._cv.notify_all()
        self._thread.join(timeout)


def _reason(msg):
    e = RuntimeError(msg)
    e.xd_reason = msg
    return e


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # egress only to the configured endpoint
        return None


def create_otlp_log_exporter(endpoint, headers=None, service_name="xdefend", timeout_ms=5000, **o):
    """OpenTelemetry logs over OTLP/HTTP (JSON). ``endpoint`` = the full logs URL, https:// (plain http only for loopback)."""
    name = "otlp exporter"
    try:
        u = urllib.parse.urlsplit(endpoint)
    except (TypeError, ValueError, AttributeError):
        raise ValueError(name + ": endpoint must be an absolute URL")
    host = u.hostname or ""
    if not host or u.scheme not in ("https", "http"):
        raise ValueError(name + ": endpoint must be an absolute URL")
    if u.username or u.password:
        raise ValueError(name + ": endpoint must not carry a user name or password (use headers)")
    if u.scheme != "https" and host not in _LOOPBACK:
        raise ValueError(name + ": endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])")
    hdrs = {"Content-Type": "application/json"}
    for k, v in (headers or {}).items():
        if not isinstance(k, str) or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}", k) or not isinstance(v, str) or re.search(r"[\r\n\0]", v):
            raise ValueError(name + ": a header is not valid")
        hdrs[k] = v
    timeout = _clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
    service = _inert(service_name, 128) or "xdefend"
    ctx = ssl.create_default_context()
    # no environment proxy (HTTP_PROXY / HTTPS_PROXY): egress only to the configured endpoint, as in JavaScript
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    where = u.netloc.rsplit("@", 1)[-1]

    def attr(k, v):
        if isinstance(v, bool):
            return {"key": k, "value": {"boolValue": v}}
        if isinstance(v, int):
            return {"key": k, "value": {"intValue": str(v)}}
        if isinstance(v, float):
            return {"key": k, "value": {"doubleValue": v}}
        return {"key": k, "value": {"stringValue": _inert(v, 1024)}}

    def send(batch):
        now_ns = "%d000000" % int(time.time() * 1000)
        recs = [{"timeUnixNano": "%d000000" % int(r["ts"]), "observedTimeUnixNano": now_ns, "severityNumber": _SEV[r["sev"]][0],
                 "severityText": _SEV[r["sev"]][1], "body": {"stringValue": r["msg"]},
                 "attributes": [attr("xdefend." + _inert(k, 64), v) for k, v in r["fields"].items() if v is not None and not isinstance(v, (dict, list, tuple))]}
                for r in batch]
        body = json.dumps({"resourceLogs": [{"resource": {"attributes": [attr("service.name", service)]},
                                             "scopeLogs": [{"scope": {"name": "xdefend"}, "logRecords": recs}]}]}, separators=(",", ":")).encode()
        req = urllib.request.Request(endpoint, data=body, headers=hdrs, method="POST")
        try:
            with opener.open(req, timeout=timeout) as res:
                res.read()
                status = res.status
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception:
            raise _reason("request to %s failed" % where)
        if not 200 <= status <= 299:
            raise _reason("HTTP %d from %s" % (status, where))

    return _Exporter(name, "otlp", send, o)


def _sd_value(v):
    return re.sub(r'([\\"\]])', r"\\\1", _inert(v, 512))


def _sd_name(k):
    return re.sub(r'[^\x21-\x7e]|[= \]"]', "_", _inert(k, 32)) or "_"


def _print_us(s, n, d):
    return re.sub(r"[^\x21-\x7e]", "", _inert(s, n)) or d


def format_syslog(r, facility=13, app_name="xdefend", hostname="-", proc_id="-", sd_id="xdefend@32473"):
    """one RFC 5424 message (no framing), byte for byte the JavaScript formatSyslog."""
    pri = facility * 8 + _SEV[r["sev"]][2]
    t = datetime.fromtimestamp(r["ts"] / 1000.0, tz=timezone.utc)
    stamp = t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (int(r["ts"]) % 1000)
    msg_id = _print_us(r["fields"].get("type", "event"), 32, "event")
    params = " ".join('%s="%s"' % (_sd_name(k), _sd_value(v)) for k, v in r["fields"].items() if v is not None and not isinstance(v, (dict, list, tuple)))
    sd = "[%s %s]" % (sd_id, params) if params else "-"
    return "<%d>1 %s %s %s %s %s %s \ufeff%s" % (pri, stamp, _print_us(hostname, 255, "-"), _print_us(app_name, 48, "-"), _print_us(proc_id, 128, "-"), msg_id, sd, _inert(r["msg"], 2048))


def create_syslog_exporter(host, port=None, tls=True, ca_file=None, ca_data=None, server_hostname=None, facility=13,
                           app_name="xdefend", hostname=None, timeout_ms=5000, **o):
    """syslog RFC 5424 over TLS (certificate always verified); ``tls=False`` only for localhost / 127.0.0.1 / ::1."""
    name = "syslog exporter"
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.:\-\[\]]{1,253}", host):
        raise ValueError(name + ": host must be a host name or address")
    h = host.strip("[]")
    if not tls and h not in _LOOPBACK:
        raise ValueError(name + ": plain TCP (tls=False) only for localhost, 127.0.0.1 or ::1; use TLS")
    if o.pop("verify", True) is False:
        raise ValueError(name + ": certificate checks cannot be turned off; pass ca_file or ca_data for a private CA")
    port = _clamp(port, 1, 65535, 6514 if tls else 601)
    timeout = _clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
    fmt = {"facility": _clamp(facility, 0, 23, 13), "app_name": app_name, "hostname": hostname or socket.gethostname() or "-", "proc_id": str(os.getpid())}
    ctx = None
    if tls:
        ctx = ssl.create_default_context(cafile=ca_file, cadata=ca_data)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    state = {"sock": None}

    def drop():
        s, state["sock"] = state["sock"], None
        if s is not None:
            try:
                s.close()
            except OSError:
                pass

    def send(batch):
        data = b"".join(b"%d %s" % (len(m), m) for m in (format_syslog(r, **fmt).encode("utf-8") for r in batch))
        try:
            if state["sock"] is None:
                raw = socket.create_connection((h, port), timeout=timeout)
                state["sock"] = ctx.wrap_socket(raw, server_hostname=server_hostname or h) if ctx else raw
            state["sock"].settimeout(timeout)
            state["sock"].sendall(data)
        except Exception as e:
            drop()
            raise _reason("%s to %s:%d" % ("certificate refused" if isinstance(e, ssl.SSLCertVerificationError) else "send", h, port))

    ex = _Exporter(name, "syslog", send, o)
    base_close = ex.close

    def close(timeout=10.0):
        base_close(timeout)
        drop()

    ex.close = close
    return ex


# ----------------------------------------------------------------------------------------------------------------------
# Cloud exporters (W13U-x1): AWS Security Hub, Google Security Command Center, Microsoft Sentinel. Same queue as above.

_BODY_CAP = 65536
_SAFE_TOKEN = re.compile(r"[\x21-\x7e]{1,8192}")
_NO_CTL = re.compile(r"[^\r\n\0]{1,4096}")


def _iso(ts):
    try:
        t = datetime.fromtimestamp(ts / 1000.0, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        t = datetime.now(tz=timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (int(t.microsecond / 1000))


def _flat(fields):
    return [(k, v) for k, v in (fields or {}).items() if v is not None and not isinstance(v, (dict, list, tuple))]


_KEY_BAD = re.compile(r"[^A-Za-z0-9_]")


def _safe_key(k, max_len, taken):
    """a field name made safe for a cloud schema (SCC sourceProperties keys, Sentinel columns): only [A-Za-z0-9_], a letter
    first (else an f_ prefix), at most max_len characters; a name already taken gets _2, _3, ... so nothing is overwritten.
    An empty name is skipped (None). The JavaScript port maps every name the same way."""
    raw = _inert(k, 512)
    if not raw:
        return None
    s = _KEY_BAD.sub("_", raw)
    if not re.match(r"[A-Za-z]", s):
        s = "f_" + s
    s = s[:max_len]
    c = s
    for n in range(2, 10_000):
        if c not in taken:
            taken.add(c)
            return c
        suf = "_%d" % n
        c = s[:max_len - len(suf)] + suf
    return None


def _check(v, pattern, name, what):
    if not isinstance(v, str) or not re.fullmatch(pattern, v):
        raise ValueError("%s: %s" % (name, what))
    return v


def _check_url(endpoint, name):
    """(scheme, netloc, origin) of an https URL (plain http only for loopback); no user info."""
    try:
        u = urllib.parse.urlsplit(endpoint)
        host = u.hostname or ""
        u.port  # raises on a bad port
    except (TypeError, ValueError, AttributeError):
        raise ValueError(name + ": endpoint must be an absolute URL")
    if not host or u.scheme not in ("https", "http"):
        raise ValueError(name + ": endpoint must be an absolute URL")
    if u.username or u.password:
        raise ValueError(name + ": endpoint must not carry a user name or password")
    if u.scheme != "https" and host not in _LOOPBACK:
        raise ValueError(name + ": endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])")
    return u.scheme + "://" + u.netloc, u.netloc


def _make_poster():
    """POST with no proxy, certificate always verified, no redirect followed, response read up to 64 KiB.
    Returns (status, bytes); every failure becomes an error that names the host only.
    One overall deadline per request (connect, TLS, headers and body), as in the JavaScript port: urllib's timeout only
    bounds each socket operation, so a timer shuts the socket down when the deadline passes and a slow drip cannot hold
    the sender thread. The name lookup (DNS) runs before the socket exists and is not bounded by it."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    local = threading.local()

    def kill(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def track(conn):
        orig = conn._create_connection

        def create(*a, **k):
            sock = orig(*a, **k)
            box = getattr(local, "box", None)
            if box is not None:
                # AUTO-SEC-W13UX1 4: HTTPS wraps (and detaches) this socket, so the timer holds a duplicate descriptor of
                # the same connection: shutting it down also stops the TLS socket in use. Closed in post()'s finally.
                dup = sock.dup()
                with box["lock"]:
                    box["sock"] = dup
                    late = box["expired"]
                if late:
                    kill(dup)
            return sock

        conn._create_connection = create

    class _Conn(http.client.HTTPConnection):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            track(self)

    class _SConn(http.client.HTTPSConnection):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            track(self)

    class _Http(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_Conn, req)

    class _Https(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_SConn, req, context=self._context)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _Http(), _Https(context=ctx))

    def post(url, where, headers, body, timeout):
        box = {"lock": threading.Lock(), "sock": None, "expired": False}

        def expire():
            with box["lock"]:
                box["expired"] = True
                sock = box["sock"]
            if sock is not None:
                kill(sock)

        late = _reason("timed out after %d ms (%s)" % (round(timeout * 1000), where))
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        local.box = box
        timer = threading.Timer(timeout, expire)
        timer.daemon = True
        timer.start()
        try:
            try:
                with opener.open(req, timeout=timeout) as res:
                    status, text = res.status, res.read(_BODY_CAP + 1)
            except urllib.error.HTTPError as e:
                status, text = e.code, b""
                try:
                    e.close()
                except Exception:
                    pass
            except Exception:
                raise late if box["expired"] else _reason("request to %s failed" % where)
            if box["expired"]:
                raise late
        finally:
            timer.cancel()
            local.box = None
            with box["lock"]:
                held, box["sock"] = box["sock"], None
            if held is not None:
                try:
                    held.close()
                except OSError:
                    pass
        if len(text) > _BODY_CAP:
            raise _reason("response from %s too large" % where)
        return status, text

    return post


class _TokenCache:
    """bearer token renewed a minute before expiry; after a failed request no new one for 30 s (no retry storm)."""

    def __init__(self, fetch, cooldown=30.0):
        self._fetch, self._cooldown = fetch, cooldown
        self._tok, self._exp, self._failed = None, 0.0, -math.inf

    def get(self):
        now = time.monotonic()
        if self._tok and now < self._exp:
            return self._tok
        if now - self._failed < self._cooldown:
            raise _reason("token request skipped for 30 s after a failure")
        try:
            tok, expires_in = self._fetch()
        except Exception as e:
            self._failed, self._tok = time.monotonic(), None
            raise _reason(getattr(e, "xd_reason", None) or "token request failed")
        self._tok, self._exp = tok, time.monotonic() + max(0, expires_in - 60)
        return tok

    def drop(self):
        self._tok, self._exp = None, 0.0

    def __repr__(self):
        return "<token cache>"


def _read_token(status, text, where):
    if not 200 <= status <= 299:
        raise _reason("token request to %s: HTTP %d" % (where, status))
    try:
        j = json.loads(text.decode("utf-8"))
    except Exception:
        raise _reason("token response from %s is not JSON" % where)
    tok = j.get("access_token") if isinstance(j, dict) else None
    if not isinstance(tok, str) or not _SAFE_TOKEN.fullmatch(tok):
        raise _reason("token response from %s has no usable access_token" % where)
    ei = j.get("expires_in")
    try:
        ei = float(ei)
        ei = 3600 if not math.isfinite(ei) else min(86400, max(60, ei))
    except (TypeError, ValueError):
        ei = 3600
    return tok, ei


# --- AWS Signature Version 4 ------------------------------------------------------------------------------------------
def _rfc3986(s):
    return urllib.parse.quote(s, safe="-_.~")


def _hmac(k, d):
    return hmac.new(k, d.encode("utf-8"), hashlib.sha256).digest()


def sign_v4(method, url, headers=None, body=b"", region="", service="", access_key_id="", secret_access_key="", session_token=None, date=None):
    """Sign one request with AWS Signature Version 4 (header form), byte for byte the JavaScript signV4. Every header
    you pass is signed (plus host, x-amz-date and x-amz-security-token when a session token is given). Returns a dict:
    headers (lower-case names, with authorization), canonical_request, string_to_sign, signature. No network."""
    u = urllib.parse.urlsplit(url)
    when = date if isinstance(date, datetime) else datetime.now(tz=timezone.utc)
    amz_date = when.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    h = {}
    for k, v in (headers or {}).items():
        h[k.lower()] = " ".join(str(v).split())
    h.setdefault("host", u.netloc)
    h["x-amz-date"] = amz_date
    if session_token:
        h["x-amz-security-token"] = session_token
    names = sorted(h)
    # non-S3 services: each path segment URI-encoded once more (as the JavaScript URL parser leaves it encoded once)
    path = "/".join(_rfc3986(urllib.parse.quote(urllib.parse.unquote(seg), safe="!$&'()*+,;=:@")) for seg in (u.path or "/").split("/")) or "/"
    pairs = sorted((_rfc3986(k), _rfc3986(v)) for k, v in urllib.parse.parse_qsl(u.query, keep_blank_values=True))
    query = "&".join("%s=%s" % kv for kv in pairs)
    signed = ";".join(names)
    data = body if isinstance(body, bytes) else (body or "").encode("utf-8")
    creq = "\n".join([method.upper(), path, query, "".join("%s:%s\n" % (n, h[n]) for n in names), signed, hashlib.sha256(data).hexdigest()])
    scope = "%s/%s/%s/aws4_request" % (day, region, service)
    sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(creq.encode("utf-8")).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_access_key).encode("utf-8"), day), region), service), "aws4_request")
    sig = hmac.new(k, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    out = dict(h)
    out["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (access_key_id, scope, signed, sig)
    return {"headers": out, "canonical_request": creq, "string_to_sign": sts, "signature": sig}


_ASFF_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFORMATIONAL"}


def _aws_creds(c, name):
    if not isinstance(c, dict):
        raise ValueError(name + ": credentials are not valid (access_key_id, secret_access_key, optional session_token)")
    ak, sk, st = c.get("access_key_id"), c.get("secret_access_key"), c.get("session_token")
    if (not isinstance(ak, str) or not re.fullmatch(r"[A-Z0-9]{4,128}", ak) or not isinstance(sk, str) or not re.fullmatch(r"[\x21-\x7e]{1,256}", sk)
            or (st is not None and (not isinstance(st, str) or not _SAFE_TOKEN.fullmatch(st)))):
        raise ValueError(name + ": credentials are not valid (access_key_id, secret_access_key, optional session_token)")
    return ak, sk, st or None


def create_security_hub_exporter(region, account_id, credentials=None, endpoint=None, product_arn=None, resource_id=None,
                                 resource_type="Other", partition="aws", service_name="xdefend", timeout_ms=5000, **o):
    """AWS Security Hub BatchImportFindings (ASFF), SigV4-signed. ``credentials``: a dict (access_key_id,
    secret_access_key, optional session_token) or a callable returning one; never read from the environment. At most
    100 findings per request."""
    name = "security hub exporter"
    _check(region, r"[a-z]{2}(-[a-z]+)+-\d{1,2}", name, "region must be an AWS region name (us-east-1)")
    _check(account_id, r"\d{12}", name, "account_id must be the 12-digit AWS account id")
    _check(partition, r"aws(-[a-z]+){0,2}", name, "partition must be aws, aws-cn or aws-us-gov")
    get_creds = credentials if callable(credentials) else None
    fixed = None if get_creds else _aws_creds(credentials, name)
    origin, where = _check_url(endpoint or "https://securityhub.%s.amazonaws.com%s" % (region, ".cn" if partition == "aws-cn" else ""), name)
    target = origin + "/findings/import"
    if product_arn is None:
        product_arn = "arn:%s:securityhub:%s:%s:product/%s/default" % (partition, region, account_id, account_id)
    _check(product_arn, r"arn:aws(-[a-z]+){0,2}:securityhub:[a-z0-9-]{1,32}:\d{12}:product/[A-Za-z0-9._/-]{1,200}", name, "product_arn is not a Security Hub product ARN")
    service = _inert(service_name, 128) or "xdefend"
    rid = _inert(resource_id or ("xdefend/" + service), 512) or "xdefend"
    rtype = _print_us(resource_type, 256, "Other")
    timeout = _clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
    post = _make_poster()

    def finding(r):
        t = _iso(r["ts"])
        label = _ASFF_SEV.get(r["sev"], "LOW")
        kind = _print_us(r["fields"].get("type", "event"), 64, "event").replace("/", "_")
        types = ["Unusual Behaviors/Application/" + kind]
        pf = {}
        for k, v in _flat(r["fields"])[:49]:
            pf["xdefend/" + _inert(k, 100)] = _inert(v, 2048)
        pf["xdefend/service"] = service
        title = _inert(r["msg"], 256) or "xdefend event"
        return {"SchemaVersion": "2018-10-08", "Id": "xdefend/" + str(uuid.uuid4()), "ProductArn": product_arn, "GeneratorId": "xdefend/" + kind,
                "AwsAccountId": account_id, "Types": types, "CreatedAt": t, "UpdatedAt": t, "Severity": {"Label": label},
                "FindingProviderFields": {"Severity": {"Label": label}, "Types": types}, "Title": title,
                "Description": _inert(r["msg"], 1024) or title,
                "Resources": [{"Type": rtype, "Id": rid, "Partition": partition, "Region": region}], "ProductFields": pf}

    def send(batch):
        if get_creds:
            try:
                raw = get_creds()
            except Exception:
                raise _reason("credentials callback failed")
            try:
                ak, sk, st = _aws_creds(raw, name)
            except ValueError:
                raise _reason("credentials are not valid")
        else:
            ak, sk, st = fixed
        body = json.dumps({"Findings": [finding(r) for r in batch]}, separators=(",", ":")).encode()
        signed = sign_v4("POST", target, {"content-type": "application/json"}, body, region, "securityhub", ak, sk, st)
        status, text = post(target, where, signed["headers"], body, timeout)
        if not 200 <= status <= 299:
            raise _reason("HTTP %d from %s" % (status, where))
        try:
            failed = json.loads(text.decode("utf-8")).get("FailedCount")
        except Exception:
            failed = 0
        if isinstance(failed, int) and not isinstance(failed, bool) and failed > 0:
            return failed, "%d finding(s) refused by %s" % (failed, where)
        return None

    o["batch_size"] = min(100, _clamp(o.get("batch_size"), 1, 1000, 100))
    return _Exporter(name, "securityhub", send, o)


# --- RS256 in pure Python (Google service-account JWT) ----------------------------------------------------------------
_PEM = re.compile("-----BEGIN (RSA )?PRIVATE" r" KEY-----([A-Za-z0-9+/=\s]+)-----END (RSA )?PRIVATE" r" KEY-----")
_RSA_OID = bytes.fromhex("2a864886f70d010101")
_SHA256_DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")


def _der(b, i):
    if i + 2 > len(b):
        raise ValueError("short")
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or i + n > len(b):
            raise ValueError("length")
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        raise ValueError("length")
    return tag, b[i:i + ln], i + ln


def _der_items(b):
    out, i = [], 0
    while i < len(b):
        t, c, i = _der(b, i)
        out.append((t, c))
    return out


def _rsa_key(pem):
    """(n, e, d, p, q, dp, dq, qi) from a PKCS#8 or PKCS#1 PEM RSA private key."""
    m = _PEM.search(pem if isinstance(pem, str) else "")
    if not m:
        raise ValueError("not a PEM private key")
    der = base64.b64decode("".join(m.group(2).split()), validate=True)
    t, body, _ = _der(der, 0)
    items = _der_items(body)
    if not m.group(1):  # PKCS#8 PrivateKeyInfo: version, AlgorithmIdentifier, OCTET STRING
        alg = _der_items(items[1][1])
        if alg[0] != (0x06, _RSA_OID) or items[2][0] != 0x04:
            raise ValueError("not an RSA key")
        t, body, _ = _der(items[2][1], 0)
        items = _der_items(body)
    ints = [int.from_bytes(c, "big") for tag, c in items if tag == 0x02]
    if len(ints) < 9 or ints[0] != 0:
        raise ValueError("not an RSA private key")
    n, e, d, p, q, dp, dq, qi = ints[1:9]
    if n.bit_length() < 2048 or p * q != n:
        raise ValueError("RSA key must be at least 2048 bits")
    return n, e, d, p, q, dp, dq, qi


def _rs256(key, data):
    """RSASSA-PKCS1-v1_5 with SHA-256 (deterministic), CRT with blinding, and the signature checked before use."""
    n, e, d, p, q, dp, dq, qi = key
    k = (n.bit_length() + 7) // 8
    t = _SHA256_DIGESTINFO + hashlib.sha256(data).digest()
    m = int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t, "big")
    while True:
        r = secrets.randbelow(n - 3) + 2
        if math.gcd(r, n) == 1:
            break
    mb = (m * pow(r, e, n)) % n
    m1, m2 = pow(mb, dp, p), pow(mb, dq, q)
    s = (m2 + ((qi * (m1 - m2)) % p) * q) % n
    s = (s * pow(r, -1, n)) % n
    if pow(s, e, n) != m:
        raise ValueError("signature check failed")
    return s.to_bytes(k, "big")


def _b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


_SCC_SEV = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "LOW"}


def create_google_scc_exporter(source, service_account=None, location="global", endpoint=None, token_url=None,
                               resource_name=None, service_name="xdefend", timeout_ms=5000, **o):
    """Google Security Command Center: one findings.create (API v2) per event, token from the OAuth 2.0 service-account
    JWT flow. ``service_account`` = the key JSON itself (dict or its text), never a file path; its token_uri is
    ignored (the signed JWT only goes to ``token_url``)."""
    name = "google scc exporter"
    _check(source, r"organizations/\d{1,30}/sources/\d{1,30}", name, "source must be organizations/<id>/sources/<id>")
    _check(location, r"[a-z0-9-]{1,40}", name, "location is not valid")
    sa = service_account
    if isinstance(sa, str):
        if not re.match(r"\s*\{", sa):
            raise ValueError(name + ": service_account must be the key JSON itself (dict or text), not a path")
        try:
            sa = json.loads(sa)
        except ValueError:
            raise ValueError(name + ": service_account is not valid JSON")
    if not isinstance(sa, dict):
        raise ValueError(name + ": service_account (the key JSON) is required")
    email = _check(sa.get("client_email"), r"[^\s@]{1,128}@[A-Za-z0-9.-]{1,253}", name, "service_account client_email is not valid")
    try:
        key = _rsa_key(sa.get("private_key"))
    except (ValueError, TypeError, IndexError):
        raise ValueError(name + ": service_account private_key is not a PEM RSA private key")
    kid = sa.get("private_key_id") if isinstance(sa.get("private_key_id"), str) and re.fullmatch(r"[A-Za-z0-9]{1,128}", sa.get("private_key_id")) else None
    tok_origin, tok_where = _check_url(token_url or "https://oauth2.googleapis.com/token", name)
    tok_target = urllib.parse.urlunsplit(urllib.parse.urlsplit(token_url or "https://oauth2.googleapis.com/token")._replace(query="", fragment=""))
    origin, where = _check_url(endpoint or "https://securitycenter.googleapis.com", name)
    findings_url = "%s/v2/%s/locations/%s/findings" % (origin, source, location)
    service = _inert(service_name, 128) or "xdefend"
    rname = _inert(resource_name or ("//xdefend/" + service), 1024) or "//xdefend"
    timeout = _clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
    post = _make_poster()

    def fetch_token():
        iat = int(time.time())
        head = _b64url(json.dumps(dict({"alg": "RS256", "typ": "JWT"}, **({"kid": kid} if kid else {})), separators=(",", ":")).encode())
        claims = _b64url(json.dumps({"iss": email, "scope": "https://www.googleapis.com/auth/cloud-platform", "aud": tok_target, "iat": iat, "exp": iat + 3600}, separators=(",", ":")).encode())
        jwt = "%s.%s.%s" % (head, claims, _b64url(_rs256(key, ("%s.%s" % (head, claims)).encode("ascii"))))
        body = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": jwt}).encode()
        status, text = post(tok_target, tok_where, {"Content-Type": "application/x-www-form-urlencoded"}, body, timeout)
        return _read_token(status, text, tok_where)

    tokens = _TokenCache(fetch_token)

    def finding(r):
        props, taken = {}, set()
        for k, v in _flat(r["fields"])[:50]:
            c = _safe_key(k, 255, taken)
            if c:
                props[c] = _inert(v, 1024) if isinstance(v, str) else v
        cat = re.sub(r"[^A-Z0-9_]", "_", _print_us(r["fields"].get("type", "event"), 48, "EVENT").upper())
        return {"state": "ACTIVE", "resourceName": rname, "category": "XDEFEND_" + cat, "eventTime": _iso(r["ts"]),
                "severity": _SCC_SEV.get(r["sev"], "LOW"), "findingClass": "THREAT", "description": _inert(r["msg"], 1024), "sourceProperties": props}

    def send(batch):
        deadline = time.monotonic() + timeout * 2
        tok = tokens.get()
        refused, why = 0, None
        for i, r in enumerate(batch):
            try:
                if time.monotonic() > deadline:
                    raise _reason("batch deadline passed (%s)" % where)
                url = "%s?findingId=%s" % (findings_url, secrets.token_hex(16))
                status, _ = post(url, where, {"Content-Type": "application/json", "Authorization": "Bearer " + tok},
                                 json.dumps(finding(r), separators=(",", ":")).encode(), timeout)
            except Exception as e:  # network error or the batch deadline: this event and the rest are not sent (never retried)
                if i == 0:
                    raise
                return refused + len(batch) - i, getattr(e, "xd_reason", None) or "error"
            if 200 <= status <= 299:
                continue
            if status == 401:
                tokens.drop()
            msg = "HTTP %d from %s" % (status, where)
            if 400 <= status <= 499 and status not in (401, 403, 429):
                # one event's 4xx (400, 404, 409, 413, ...) refuses that event only; the rest of the batch still goes
                refused, why = refused + 1, msg
                continue
            # 401, 403, 429, 5xx or a redirect: stop; this event and the rest are not sent (never retried)
            if i == 0:
                raise _reason(msg)
            return refused + len(batch) - i, msg
        return (refused, why) if refused else None

    o["batch_size"] = min(20, _clamp(o.get("batch_size"), 1, 1000, 20))
    return _Exporter(name, "googlescc", send, o)


# --- Microsoft Sentinel (Azure Monitor Logs Ingestion API) -----------------------------------------------------------
_RESERVED_COLUMNS = {"TimeGenerated", "Severity", "Message"}
_SENTINEL_MAX_BODY = 1_000_000


def create_sentinel_exporter(endpoint, dcr_immutable_id=None, stream_name=None, tenant_id=None, client_id=None, client_secret=None,
                             authority=None, scope=None, timeout_ms=5000, **o):
    """Microsoft Sentinel through the Logs Ingestion API (POST {endpoint}/dataCollectionRules/{dcr}/streams/{stream}
    ?api-version=2023-01-01, a JSON array of records), token from the Microsoft Entra client-credentials flow
    ({authority}/{tenant}/oauth2/v2.0/token). The client secret comes only from you. A batch is split into requests under
    1 MB (the API limit); only a single record over 1 MB on its own is dropped, counted and told."""
    name = "sentinel exporter"
    origin, where = _check_url(endpoint, name)
    _check(dcr_immutable_id, r"dcr-[0-9a-f]{32}", name, "dcr_immutable_id must look like dcr-<32 hex>")
    _check(stream_name, r"(Custom|Microsoft)-[A-Za-z0-9_]{1,100}", name, "stream_name must be Custom-<name> or Microsoft-<name>")
    _check(tenant_id, r"[A-Za-z0-9.-]{1,64}", name, "tenant_id is not valid")
    _check(client_id, r"[A-Za-z0-9-]{1,64}", name, "client_id is not valid")
    if not isinstance(client_secret, str) or not _NO_CTL.fullmatch(client_secret):
        raise ValueError(name + ": client_secret is required")
    scope = "https://monitor.azure.com//.default" if scope is None else _check(scope, r"https://[A-Za-z0-9.-]{1,253}/{1,2}\.default", name, "scope must be https://<audience>/.default")
    a_origin, a_where = _check_url(authority or "https://login.microsoftonline.com", name)
    tok_url = "%s/%s/oauth2/v2.0/token" % (a_origin, tenant_id)
    target = "%s/dataCollectionRules/%s/streams/%s?api-version=2023-01-01" % (origin, dcr_immutable_id, stream_name)
    timeout = _clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
    post = _make_poster()
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret, "scope": scope}).encode()

    def fetch_token():
        status, text = post(tok_url, a_where, {"Content-Type": "application/x-www-form-urlencoded"}, form, timeout)
        return _read_token(status, text, a_where)

    tokens = _TokenCache(fetch_token)

    def record(r):
        rec = {"TimeGenerated": _iso(r["ts"]), "Severity": r["sev"], "Message": _inert(r["msg"], 2048)}
        taken = set(_RESERVED_COLUMNS)
        for k, v in _flat(r["fields"]):
            c = _safe_key(k, 45, taken)
            if c:
                rec[c] = _inert(v, 2048) if isinstance(v, str) else v
        return rec

    def send(batch):
        deadline = time.monotonic() + timeout * 2
        # each record is serialised once; requests are cut from those same bytes, so the size checked is the size sent
        refused, why, sent, cur, size, chunks = 0, None, 0, [], 2, []
        for r in batch:
            s = json.dumps(record(r), separators=(",", ":")).encode()
            if len(s) + 2 > _SENTINEL_MAX_BODY:
                refused, why = refused + 1, "a record over 1 MB was dropped (%s)" % where
                continue
            if cur and size + 1 + len(s) > _SENTINEL_MAX_BODY:
                chunks.append(cur)
                cur, size = [], 2
            size += (1 if cur else 0) + len(s)
            cur.append(s)
        if cur:
            chunks.append(cur)
        if not chunks:
            return (refused, why) if refused else None
        tok = tokens.get()
        for i, chunk in enumerate(chunks):
            err = None
            try:
                if time.monotonic() > deadline:
                    raise _reason("batch deadline passed (%s)" % where)
                status, _ = post(target, where, {"Content-Type": "application/json", "Authorization": "Bearer " + tok}, b"[" + b",".join(chunk) + b"]", timeout)
                if status == 401:
                    tokens.drop()
                if not 200 <= status <= 299:
                    err = _reason("HTTP %d from %s" % (status, where))
            except Exception as e:
                err = e
            if err is not None:  # this request and the ones after it are not sent (never retried); earlier ones count as sent
                if not sent and not refused:
                    raise err
                return refused + sum(len(c) for c in chunks[i:]), getattr(err, "xd_reason", None) or "error"
            sent += len(chunk)
        return (refused, why) if refused else None

    return _Exporter(name, "sentinel", send, o)
