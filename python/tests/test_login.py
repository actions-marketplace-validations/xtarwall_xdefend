"""W13Y-2a: `xdefend login` (python -m xdefend_console login) against a fake console on an ephemeral loopback port. The
same cases as console/test/login.test.js. Engine contract: engine/src/api/leads.ts on xtarwall main."""
import http.server
import json
import os
import re
import threading

from xdefend_console import login as L

DEVICE = "d" * 43
NOTICE = "We'll email you about Xtarwall products. Unsubscribe any time."
PRIVACY = "https://xtarwall.com/privacy/"


class Fake:
    def __init__(self, start, polls):
        self.seen = []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("content-length") or 0))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = raw
                fake.seen.append((self.path, body, dict(self.headers)))
                if self.path == "/api/leads/device/start":
                    st, js = start(fake.origin)
                elif self.path == "/api/leads/device/poll":
                    st, js = polls.pop(0) if polls else (200, {"status": "pending", "interval": 5})
                else:
                    st, js = 404, {"error": "not found"}
                data = js if isinstance(js, bytes) else json.dumps(js).encode()
                self.send_response(st)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.origin = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def start_ok(origin):
    return 200, {"device_code": DEVICE, "user_code": "BCDF-GHJK", "verification_uri": origin + "/auth/device", "expires_in": 600, "interval": 5, "notice": NOTICE, "privacy": PRIVACY}


def run(origin, args=()):
    out, err, sleeps, t = [], [], [], [0.0]

    def sleep(s):
        sleeps.append(s)
        t[0] += s

    code = L.run_login(list(args), {"XDEFEND_CONSOLE_URL": origin}, out.append, err.append, sleep=sleep, now=lambda: t[0])
    return code, "".join(out), "".join(err), sleeps


def test_happy_path_body_page_code_notice():
    f = Fake(start_ok, [(200, {"status": "pending", "interval": 5}), (200, {"status": "approved", "product": "xdefend", "email": "dev@example.com", "login": "dev", "notice": NOTICE, "privacy": PRIVACY})])
    try:
        code, out, err, sleeps = run(f.origin)
        assert code == 0, err
        assert f.seen[0][0] == "/api/leads/device/start" and f.seen[0][1] == {"product": "xdefend"}
        assert [s[0] for s in f.seen[1:]] == ["/api/leads/device/poll"] * 2
        assert all(s[1] == {"device_code": DEVICE} for s in f.seen[1:])
        assert (f.origin + "/auth/device\n") in out and "BCDF-GHJK" in out
        assert not re.search(r"https?://\S*BCDF-GHJK", out + err)
        assert NOTICE in out and PRIVACY in out and "Approved: dev@example.com is now linked to XDefend in the console. Nothing was stored on this machine.\n" in out
        assert DEVICE not in out + err
        assert sleeps == [5, 5]
        for s in f.seen:
            assert not any(re.match(r"x-|authorization|cookie", k, re.I) for k in s[2])
    finally:
        f.close()


def test_code_carrying_or_foreign_uri_never_printed():
    for v in (lambda o: o + "/auth/device?user_code=BCDF-GHJK", lambda o: o + "/auth/device#BCDF-GHJK", lambda o: o + "/auth/device/bcdf-ghjk", lambda o: "https://evil.example/auth/device"):
        def start(o, v=v):
            st, js = start_ok(o)
            js["verification_uri"] = v(o)
            return st, js
        f = Fake(start, [(410, {"status": "expired", "interval": 5})])
        try:
            code, out, err, _ = run(f.origin)
            assert code == 1
            assert not re.search(r"https?://\S*BCDF-GHJK", out + err, re.I)
            assert "evil.example" not in out and (f.origin + "/auth/device\n") in out
        finally:
            f.close()


def test_slow_down_backoff():
    f = Fake(start_ok, [(200, {"status": "slow_down", "interval": 5}), (429, {"status": "slow_down"}), (200, {"status": "pending", "interval": 5}), (200, {"status": "approved", "product": "xdefend", "email": None, "login": "octo"})])
    try:
        code, out, err, sleeps = run(f.origin)
        assert code == 0, err
        assert sleeps == [5, 10, 15, 15]
        assert "Approved: octo is now linked to XDefend" in out
    finally:
        f.close()


def test_expired_and_unknown_exit_1():
    for poll, word in (((410, {"status": "expired", "interval": 5}), "expired"), ((404, {"status": "unknown", "interval": 5}), "no longer valid")):
        f = Fake(start_ok, [poll])
        try:
            code, _, err, _ = run(f.origin)
            assert code == 1 and word in err and "xdefend login" in err
        finally:
            f.close()


def test_not_open_yet_and_rate_limited_start():
    for rep, word in (((404, {"error": "not found"}), "not open yet"), ((401, {"error": "unauthorized"}), "not open yet"), ((429, {"error": "too many"}), "too many")):
        f = Fake(lambda o, rep=rep: rep, [])
        try:
            code, _, err, _ = run(f.origin)
            assert code == 1 and word in err.lower() and len(f.seen) == 1
        finally:
            f.close()


def test_offline():
    f = Fake(start_ok, [])
    origin = f.origin
    f.close()
    code, _, err, _ = run(origin)
    assert code == 2 and "could not reach" in err and "Nothing was stored" in err


def test_deadline_ends_wait():
    def start(o):
        st, js = start_ok(o)
        js["expires_in"] = 12
        return st, js
    f = Fake(start, [])
    try:
        code, _, err, sleeps = run(f.origin)
        assert code == 1 and "expired" in err and len(sleeps) <= 3
    finally:
        f.close()


def test_console_url_rules_and_escape_stripping():
    for bad in ("http://console.example", "http://localhost.evil.com", "http://user@127.0.0.1:1", "ftp://x"):
        code, _, err, _ = run(bad)
        assert code == 2 and "XDEFEND_CONSOLE_URL" in err, bad
    f = Fake(start_ok, [(200, {"status": "approved", "product": "xdefend", "email": "a\x1b]8;;https://evil\x07b@example.com", "login": None, "notice": "hi\x1b[2J", "privacy": "javascript:alert(1)"})])
    try:
        code, out, err, _ = run(f.origin)
        assert code == 0, err
        assert not re.search("[\x00-\x08\x0b-\x1f\x7f-\x9f]", out)
        assert "javascript:" not in out and PRIVACY in out
    finally:
        f.close()


def test_arguments():
    code, out, _, _ = run("https://console.invalid", ["--help"])
    assert code == 0 and L.LOGIN_USAGE in out
    code, _, err, _ = run("https://console.invalid", ["--email", "x@y.z"])
    assert code == 2 and L.LOGIN_USAGE in err


def test_source_guard_no_machine_identity():
    src = open(L.__file__, encoding="utf-8").read()
    code = re.sub(r'"""[\s\S]*?"""', "", src)
    code = re.sub(r"(?m)^\s*#.*$", "", code)
    assert not re.search(r"\bimport (os|socket|getpass|platform|subprocess|uuid)\b|from (os|socket|getpass|platform|subprocess|uuid)\b|gethostname|getuser|getnode|\bgit\b|environ\b|(?<![.\w])open\(", code)
    here = os.path.dirname(L.__file__)
    assert "login" in open(os.path.join(here, "__main__.py"), encoding="utf-8").read()


# ---- W13Y-2aF: fixes from REVIEW-LOGIN-PR54-138.md ----
UA = "xtarwall-login/1"


def test_w13y2af_item1_fixed_user_agent():
    f = Fake(start_ok, [(410, {"status": "expired", "interval": 5})])
    try:
        code, out, err, _ = run(f.origin)
        assert code == 1, err
        assert len(f.seen) == 2
        for s in f.seen:
            h = {k.lower(): v for k, v in s[2].items()}
            assert h.get("user-agent") == UA, h
    finally:
        f.close()


def test_w13y2af_item2_page_is_always_console_auth_device():
    for v in ("/auth/device/BCDF%2DGHJK", "/auth/device/BCDFGHJK", "/other/page"):
        def start(o, v=v):
            st, js = start_ok(o)
            js["verification_uri"] = o + v
            return st, js
        f = Fake(start, [(410, {"status": "expired", "interval": 5})])
        try:
            code, out, err, _ = run(f.origin)
            assert code == 1
            assert (":\n  " + f.origin + "/auth/device\n") in out, out
            assert not re.search(r"https?://\S*BCDF", out + err, re.I), out
            assert "/other/page" not in out
        finally:
            f.close()


def test_w13y2af_item4_bad_status_line_and_deep_json_are_plain_messages():
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)

    def serve():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            c.recv(65536)
            c.sendall(b"garbage\r\n\r\n")
            c.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        code, out, err, _ = run("http://127.0.0.1:%d" % srv.getsockname()[1])
        assert code == 2 and "could not reach" in err, err
    finally:
        srv.close()
    f = Fake(lambda o: (200, b"[" * (64 * 1024)), [])
    try:
        code, out, err, _ = run(f.origin)
        assert code == 2 and "does not understand" in err, err
    finally:
        f.close()


def test_w13y2af_items5_8_9_strip_wording_privacy():
    f = Fake(start_ok, [(200, {"status": "approved", "product": "xdefend", "email": "a؜b​c‍d e f﻿g@example.com", "login": None, "notice": NOTICE, "privacy": "https://Xtarwall.com/pri vacy/é"})])
    try:
        code, out, err, _ = run(f.origin)
        assert code == 0, err
        assert "Approved: abcdefg@example.com is now linked to XDefend in the console. Nothing was stored on this machine.\n" in out, repr(out)
        assert "Signed in" not in out
        assert "Privacy Policy: https://xtarwall.com/pri%20vacy/%C3%A9\n" in out, repr(out)
    finally:
        f.close()


def test_w13y2af_item6_proxy_env_is_ignored(monkeypatch):
    for k in ("no_proxy", "NO_PROXY", "all_proxy", "ALL_PROXY", "REQUEST_METHOD"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    f = Fake(start_ok, [(410, {"status": "expired", "interval": 5})])
    try:
        code, out, err, _ = run(f.origin)
        assert code == 1, err
        assert len(f.seen) == 2
    finally:
        f.close()


def test_w13y2af_item7_main_flushes_stdout_after_each_write(monkeypatch):
    from xdefend_console import __main__ as M
    log = []

    class Rec:
        def write(self, s):
            log.append(("w", s))
            return len(s)

        def flush(self):
            log.append(("f",))

    def stub(args, env, stdout, stderr, **k):
        stdout("page and code\n")
        stdout("done\n")
        return 0

    monkeypatch.setattr(M, "run_login", stub)
    monkeypatch.setattr(M.sys, "stdout", Rec())
    assert M.main(["login"]) == 0
    assert log == [("w", "page and code\n"), ("f",), ("w", "done\n"), ("f",)], log
