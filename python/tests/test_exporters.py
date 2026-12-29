"""Row 67 exporters (OTLP logs over HTTP, syslog RFC 5424 over TCP/TLS), Python port, against LOCAL endpoints only."""
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time

import pytest

from xdefend_console.exporters import create_otlp_log_exporter, create_syslog_exporter, format_syslog

EV = {"type": "response", "action": "identity_quarantine", "method": "GET", "path": "/admin-old", "ip": "203.0.113.9",
      "timestamp": 1767000000000, "expires": 1767003600000, "identity": {"kind": "session", "hash": "a" * 64, "hash_key_id": "k1"},
      "body": "SECRET-BODY", "headers": {"cookie": "sid=SECRET"}}
BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"


def _http(handler_status, got, location=None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("content-length") or 0)
            got.append({"path": self.path, "auth": self.headers.get("authorization"), "body": json.loads(self.rfile.read(n) or b"{}")})
            self.send_response(handler_status)
            if location:
                self.send_header("location", location)
            self.send_header("content-length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_otlp_posts_otlp_json_with_allow_listed_fields():
    got = []
    srv = _http(200, got)
    try:
        x = create_otlp_log_exporter("http://127.0.0.1:%d/v1/logs" % srv.server_address[1], headers={"Authorization": "Bearer TOKEN-1"}, service_name="shop")
        assert x.push(EV) is True
        assert x.flush(5)
        x.close()
        assert len(got) == 1 and got[0]["path"] == "/v1/logs" and got[0]["auth"] == "Bearer TOKEN-1"
        rl = got[0]["body"]["resourceLogs"][0]
        assert rl["resource"]["attributes"] == [{"key": "service.name", "value": {"stringValue": "shop"}}]
        rec = rl["scopeLogs"][0]["logRecords"][0]
        assert rec["timeUnixNano"] == "1767000000000000000" and rec["severityNumber"] == 17 and rec["severityText"] == "ERROR"
        assert {"xdefend.identity.hash", "xdefend.expires"} <= {a["key"] for a in rec["attributes"]}
        assert "SECRET" not in json.dumps(got[0]["body"])
        assert x.stats["sent"] == 1 and x.stats["failed"] == 0
    finally:
        srv.shutdown()


def test_otlp_https_only_and_header_checks():
    for bad in ["http://collector.example/v1/logs", "http://localhost.evil.com/v1/logs", "https://u:p@collector.example/v1/logs", "not a url"]:
        with pytest.raises(ValueError):
            create_otlp_log_exporter(bad)
    with pytest.raises(ValueError):
        create_otlp_log_exporter("https://c.example/v1/logs", headers={"x-k": "a\r\nInjected: 1"})
    create_otlp_log_exporter("https://c.example/v1/logs").close()


def test_otlp_redirect_never_followed_and_errors_name_the_host_only():
    other = []
    elsewhere = _http(200, other)
    got = []
    srv = _http(307, got, location="http://127.0.0.1:%d/steal" % elsewhere.server_address[1])
    try:
        errs = []
        x = create_otlp_log_exporter("http://127.0.0.1:%d/v1/logs?token=QSECRET" % srv.server_address[1], headers={"authorization": "Bearer HSECRET"}, on_error=errs.append)
        x.push(EV)
        assert x.flush(5)
        x.close()
        assert len(got) == 1 and other == []
        assert x.stats["failed"] == 1 and x.stats["sent"] == 0
        assert len(errs) == 1 and "SECRET" not in str(errs[0]) and "HTTP 307" in str(errs[0])
    finally:
        srv.shutdown()
        elsewhere.shutdown()


def test_bounded_queue_drops_and_push_never_waits():
    errs = []
    gate = threading.Event()
    x = create_otlp_log_exporter("https://c.example/v1/logs", max_queue=3, batch_size=1, on_error=errs.append)
    x._send = lambda batch: (gate.wait(5), (_ for _ in ()).throw(RuntimeError("down")))  # a stalled, then failing collector
    t0 = time.monotonic()
    r = [x.push(dict(EV, timestamp=EV["timestamp"] + i)) for i in range(10)]
    assert time.monotonic() - t0 < 0.5
    assert r.count(True) in (3, 4) and x.stats["dropped"] == 10 - r.count(True)
    assert sum("queue full" in str(e) for e in errs) == 1
    gate.set()
    x.close(5)
    assert x.stats["failed"] == r.count(True) and x.push(EV) is False


def test_syslog_format_is_the_javascript_one():
    m = format_syslog({"ts": 1767000000000, "sev": "high", "msg": "line\nbreak", "fields": {"type": "response", "path": '/a"b]c\\', "identity.hash": "a" * 64}}, hostname="web-1", proc_id="42")
    assert m == '<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type="response" path="/a\\"b\\]c\\\\" identity.hash="%s"] %slinebreak' % ("a" * 64, BOM)


def _frames(buf):
    out = []
    while buf:
        sp = buf.index(b" ")
        n = int(buf[:sp])
        out.append(buf[sp + 1:sp + 1 + n].decode())
        buf = buf[sp + 1 + n:]
    return out


def _collect(srv_sock, wrap=None):
    buf = bytearray()

    def run():
        try:
            c, _ = srv_sock.accept()
            if wrap:
                c = wrap(c)
            c.settimeout(5)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                buf.extend(d)
        except (OSError, ssl.SSLError):
            pass

    th = threading.Thread(target=run, daemon=True)
    th.start()
    return buf, th


def test_syslog_plain_tcp_loopback_only_and_frames_arrive():
    with pytest.raises(ValueError):
        create_syslog_exporter("logs.example", tls=False)
    with pytest.raises(ValueError):
        create_syslog_exporter("logs.example", verify=False)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    buf, th = _collect(s)
    x = create_syslog_exporter("127.0.0.1", port=s.getsockname()[1], tls=False, hostname="web-1", batch_size=2)
    x.push(EV)
    x.push(dict(EV, type="decoy_hit", action="blocked"))
    assert x.flush(5)
    x.close()
    th.join(5)
    s.close()
    f = _frames(bytes(buf))
    assert len(f) == 2 and f[0].startswith("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ") and " decoy_hit [" in f[1]
    assert b"SECRET" not in bytes(buf) and x.stats["sent"] == 2


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not available")
def test_syslog_tls_refuses_an_unknown_certificate_and_accepts_its_ca():
    d = tempfile.mkdtemp()
    try:
        k, c = os.path.join(d, "k.pem"), os.path.join(d, "c.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", k, "-out", c], check=True, capture_output=True)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(c, k)
        for trusted in (False, True):
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            buf, th = _collect(s, wrap=lambda c2: sctx.wrap_socket(c2, server_side=True))
            errs = []
            x = create_syslog_exporter("localhost", port=s.getsockname()[1], ca_file=c if trusted else None, on_error=errs.append)
            x.push(EV)
            assert x.flush(5)
            x.close()
            th.join(5)
            s.close()
            if trusted:
                assert x.stats["sent"] == 1 and bytes(buf).split(b" ", 1)[1].startswith(b"<107>1 ")
            else:
                assert x.stats["failed"] == 1 and bytes(buf) == b"" and "send failed" in str(errs[0])
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_otlp_ignores_environment_proxies(monkeypatch):
    proxy_hits, got = [], []
    proxy = _http(200, proxy_hits)
    srv = _http(200, got)
    try:
        for k in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(k, raising=False)
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:%d" % proxy.server_address[1])
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:%d" % proxy.server_address[1])
        x = create_otlp_log_exporter("http://127.0.0.1:%d/v1/logs" % srv.server_address[1])
        x.push(EV)
        assert x.flush(5)
        x.close()
        assert len(got) == 1 and proxy_hits == []
    finally:
        srv.shutdown()
        proxy.shutdown()


def test_formatters_see_the_cut_report_path_never_the_raw_path():
    """AUTO-SEC-W13M 19: default and user-supplied describe/severity/fields get reportPath, never ';jsessionid=...'."""
    raw = dict(EV, path="/admin-old;jsessionid=SECRET-SID", reportPath="/admin-old")
    got = []
    srv = _http(200, got)
    url = "http://127.0.0.1:%d/v1/logs" % srv.server_address[1]
    try:
        x = create_otlp_log_exporter(url)
        assert x.push(raw) is True
        assert x.flush(5)
        x.close()
        body = json.dumps(got[0]["body"])
        assert "/admin-old" in body
        assert "jsessionid" not in body and "SECRET-SID" not in body
        seen = []

        def describe(e):
            seen.append(e["path"])
            return "d " + e["path"]

        def severity(e):
            seen.append(e["path"])
            return "high"

        def fields(e):
            seen.append(e["path"])
            return {"p": e["path"]}

        y = create_otlp_log_exporter(url, describe=describe, severity=severity, fields=fields)
        assert y.push(raw) is True
        assert y.flush(5)
        y.close()
        assert seen == ["/admin-old", "/admin-old", "/admin-old"]
        assert "jsessionid" not in json.dumps(got[1]["body"])
        assert raw["path"] == "/admin-old;jsessionid=SECRET-SID"  # the caller's event is not changed
        z = create_otlp_log_exporter(url, fields=fields)
        z.push(EV)
        z.flush(5)
        z.close()
        assert seen[-1] == "/admin-old"
    finally:
        srv.shutdown()
