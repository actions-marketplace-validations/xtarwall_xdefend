"""Opt-in network exporters for XDefend events (row 67), the Python port of console/exporters.js. OFF by default: nothing is
sent until you build an exporter and call ``push(ev)`` from your guard's ``on_event``. Standard library only.

* ``create_otlp_log_exporter(endpoint=...)``: OpenTelemetry logs over OTLP/HTTP (JSON), POST to the exact URL you give.
  Redirects are refused.
* ``create_syslog_exporter(host=...)``: syslog RFC 5424 over TLS (RFC 5425 octet-counting framing, port 6514). The
  certificate is always verified (``ca_file`` / ``ca_data`` for a private CA).

Every exporter keeps a bounded queue (``max_queue``, default 1000): ``push`` never blocks and never raises, a full queue
drops the new event (counted in ``stats``, ``on_error`` told at most once a second) and a failed send drops its batch
(no retry). One daemon sender thread per exporter. Plain http / plain TCP only to localhost, 127.0.0.1 or ::1. Errors
name the host only, never a header value, token, query string or event. Records carry the same allow-list of fields as
the JavaScript exporter unless you pass ``describe`` / ``severity`` / ``fields`` (for example the xdefend.feeds
formatters).
"""

import collections
import json
import math
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

__all__ = ["create_otlp_log_exporter", "create_syslog_exporter", "format_syslog"]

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
            try:
                self._send(batch)
                ok, why = True, None
            except Exception as e:  # the batch is dropped, never retried
                ok, why = False, getattr(e, "xd_reason", None) or type(e).__name__
            with self._cv:
                self.stats["sent" if ok else "failed"] += len(batch)
                self._busy = False
                self._cv.notify_all()
            if not ok:
                self._err("%s: send failed, %d event(s) dropped (%s)" % (self._name, len(batch), why))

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
