"""W13U-x1 cloud exporters (Security Hub SigV4, Google SCC service-account JWT, Sentinel DCR), Python port, against LOCAL
fake endpoints only: no real cloud call, no real credential (AWS's published example key, RSA keys made per run)."""
import base64
import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime

import pytest

from xdefend_console import exporters as X
from xdefend_console.exporters import create_google_scc_exporter, create_security_hub_exporter, create_sentinel_exporter, sign_v4

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VECTORS = json.load(open(os.path.join(REPO, "console", "test", "sigv4-vectors.json")))
AWS_KEY = {"access_key_id": "AKIDEXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
EV = {"type": "response", "action": "identity_quarantine", "method": "GET", "path": "/admin-old", "ip": "203.0.113.9",
      "timestamp": 1767000000000, "expires": 1767003600000, "identity": {"kind": "session", "hash": "a" * 64, "hash_key_id": "k1"},
      "body": "SECRET-BODY", "headers": {"cookie": "sid=SECRET"}}
DCR = "dcr-" + "0123456789abcdef" * 2


class Fake:
    def __init__(self, handler):
        self.hits = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                hit = {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": self.rfile.read(n).decode()}
                outer.hits.append(hit)
                status, hdrs, body = handler(hit)
                self.send_response(status)
                for k, v in (hdrs or {}).items():
                    self.send_header(k, v)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.base = "http://127.0.0.1:%d" % self.port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def J(status, obj=None, hdrs=None):
    return status, dict({"content-type": "application/json"}, **(hdrs or {})), b"" if obj is None else json.dumps(obj).encode()


def test_sigv4_published_vectors():
    assert len(VECTORS["cases"]) >= 4
    for c in VECTORS["cases"]:
        r = sign_v4(c["method"], c["url"], c["headers"], c["body"], c["region"], c["service"], c["accessKeyId"], c["secretAccessKey"],
                    date=datetime.fromisoformat(c["timestamp"].replace("Z", "+00:00")))
        assert r["canonical_request"] == c["canonicalRequest"], c["name"]
        assert r["string_to_sign"] == c["stringToSign"], c["name"]
        assert r["signature"] == c["signature"], c["name"]


def test_security_hub_signed_asff_post():
    f = Fake(lambda h: J(200, {"FailedCount": 0, "SuccessCount": 1}))
    try:
        errs = []
        x = create_security_hub_exporter("us-east-1", "111111111111", credentials=dict(AWS_KEY, session_token="SESSION-TOKEN-1"), endpoint=f.base, on_error=lambda e: errs.append(str(e)))
        assert x.kind == "securityhub"
        assert x.push(dict(EV, reportPath="/admin-old", path="/admin-old;jsessionid=SECRET-SID")) is True
        assert x.flush(5)
        x.close()
        assert len(f.hits) == 1
        h = f.hits[0]
        assert h["path"] == "/findings/import" and h["headers"]["host"] == "127.0.0.1:%d" % f.port
        d = datetime.strptime(h["headers"]["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=X.timezone.utc)
        re_ = sign_v4("POST", f.base + "/findings/import", {"content-type": h["headers"]["content-type"]}, h["body"].encode(), "us-east-1", "securityhub",
                      "AKIDEXAMPLE", AWS_KEY["secret_access_key"], "SESSION-TOKEN-1", date=d)
        assert h["headers"]["authorization"] == re_["headers"]["authorization"]
        assert "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token," in h["headers"]["authorization"]
        fd = json.loads(h["body"])["Findings"][0]
        for k in ("SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "UpdatedAt", "Severity", "Title", "Description", "Resources"):
            assert k in fd, k
        assert fd["ProductArn"] == "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default"
        assert fd["CreatedAt"] == fd["UpdatedAt"] == "2025-12-29T09:20:00.000Z"
        assert fd["Severity"] == {"Label": "HIGH"} and fd["FindingProviderFields"]["Severity"] == {"Label": "HIGH"}
        assert fd["ProductFields"]["xdefend/identity.hash"] == "a" * 64
        assert "SECRET" not in h["body"] and "jsessionid" not in h["body"] and "EXAMPLEKEY" not in h["body"]
        assert x.stats == {"queued": 0, "sent": 1, "dropped": 0, "failed": 0} and errs == []
    finally:
        f.close()


def test_security_hub_partial_cap_rotation_and_quiet_errors():
    n = {"i": 0}

    def handler(h):
        n["i"] += 1
        if n["i"] == 3:
            return J(403, {"message": "bad key " + AWS_KEY["secret_access_key"]})
        return J(200, {"FailedCount": 2 if n["i"] == 1 else 0, "SuccessCount": 1})

    f = Fake(handler)
    try:
        errs, calls = [], []
        x = create_security_hub_exporter("eu-west-1", "222222222222", credentials=lambda: calls.append(1) or AWS_KEY, endpoint=f.base,
                                         batch_size=500, flush_ms=10, on_error=lambda e: errs.append(str(e)))
        for i in range(150):
            x.push(dict(EV, timestamp=EV["timestamp"] + i))
        assert x.flush(5)
        assert [len(json.loads(h["body"])["Findings"]) for h in f.hits] == [100, 50]
        assert len(calls) == 2
        assert x.stats["sent"] == 148 and x.stats["failed"] == 2
        x.push(EV)
        x.flush(5)
        x.close()
        assert x.stats["failed"] == 3
        assert any("2 of 100 event(s) not accepted" in m for m in errs), errs
        assert any("HTTP 403 from 127.0.0.1" in m for m in errs), errs
        for m in errs:
            assert "EXAMPLEKEY" not in m and "AKIDEXAMPLE" not in m
    finally:
        f.close()


def test_credentials_only_from_the_caller_and_bad_input_refused(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/k.json")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "s")
    with pytest.raises(ValueError, match="credentials are not valid"):
        create_security_hub_exporter("us-east-1", "111111111111")
    with pytest.raises(ValueError, match="service_account"):
        create_google_scc_exporter("organizations/1/sources/2")
    with pytest.raises(ValueError, match="client_secret"):
        create_sentinel_exporter("https://d.ingest.monitor.azure.com", DCR, "Custom-X", "t", "c")
    with pytest.raises(ValueError, match="not a path"):
        create_google_scc_exporter("organizations/1/sources/2", service_account="/home/me/key.json")
    with pytest.raises(ValueError, match="https"):
        create_security_hub_exporter("us-east-1", "111111111111", AWS_KEY, endpoint="http://securityhub.example")
    with pytest.raises(ValueError, match="region"):
        create_security_hub_exporter("us-east-1/../x", "111111111111", AWS_KEY)
    with pytest.raises(ValueError, match="user name"):
        create_sentinel_exporter("https://u:p@d.example", DCR, "Custom-X", "t", "c", "s")
    with pytest.raises(ValueError, match="dcr_immutable_id"):
        create_sentinel_exporter("https://d.example", "dcr-../../x", "Custom-X", "t", "c", "s")
    with pytest.raises(ValueError, match="source"):
        create_google_scc_exporter("organizations/1/sources/2/../../x", {})
    x = create_sentinel_exporter("https://d.example", DCR, "Custom-X", "t", "c", "CLIENT-SECRET-REPR")
    assert "CLIENT-SECRET-REPR" not in repr(x) and "CLIENT-SECRET-REPR" not in repr(vars(x))
    x.close(1)


def _openssl_key(dirname, traditional=False):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    k = os.path.join(dirname, "k.pem")
    if subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", k], capture_output=True).returncode != 0:
        pytest.skip("openssl genpkey not available")
    if traditional:
        t = os.path.join(dirname, "t.pem")
        r = subprocess.run(["openssl", "rsa", "-traditional", "-in", k, "-out", t], capture_output=True)
        if r.returncode != 0:
            pytest.skip("openssl rsa -traditional not available")
        k = t
    return k


@pytest.mark.parametrize("traditional", [False, True])
def test_rs256_byte_equal_to_openssl(traditional):
    d = tempfile.mkdtemp()
    try:
        k = _openssl_key(d, traditional)
        data = b"header.claims-\xe2\x9c\x93"
        msg = os.path.join(d, "m")
        open(msg, "wb").write(data)
        want = subprocess.run(["openssl", "dgst", "-sha256", "-sign", k, msg], check=True, capture_output=True).stdout
        assert X._rs256(X._rsa_key(open(k).read()), data) == want
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _sa(d, **extra):
    k = _openssl_key(d)
    return dict({"type": "service_account", "client_email": "xd@proj.iam.gserviceaccount.com", "private_key_id": "abc123", "private_key": open(k).read()}, **extra), k


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_google_scc_jwt_token_cache_and_findings():
    d = tempfile.mkdtemp()
    elsewhere = Fake(lambda h: J(200, {"access_token": "STOLEN", "expires_in": 3600}))
    tok = Fake(lambda h: J(200, {"access_token": "ya29.TOKEN-1", "expires_in": 3600}))
    scc = Fake(lambda h: J(200, {"name": "x"}))
    try:
        sa, keyfile = _sa(d, token_uri=elsewhere.base + "/token")
        x = create_google_scc_exporter("organizations/123/sources/456", json.dumps(sa), token_url=tok.base + "/token", endpoint=scc.base, flush_ms=10)
        assert x.kind == "googlescc"
        x.push(EV)
        x.push(dict(EV, type="decoy_hit", action="blocked"))
        assert x.flush(10)
        x.push(EV)
        assert x.flush(10)
        x.close()
        assert elsewhere.hits == [] and len(tok.hits) == 1
        form = urllib.parse.parse_qs(tok.hits[0]["body"])
        assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
        hd, cl, sig = form["assertion"][0].split(".")
        msg = os.path.join(d, "m")
        open(msg, "wb").write(("%s.%s" % (hd, cl)).encode())
        open(msg + ".sig", "wb").write(_b64d(sig))
        v = subprocess.run(["openssl", "dgst", "-sha256", "-verify", "/dev/stdin", "-signature", msg + ".sig", msg],
                           input=subprocess.run(["openssl", "pkey", "-in", keyfile, "-pubout"], check=True, capture_output=True).stdout, capture_output=True)
        assert v.returncode == 0, v.stdout + v.stderr
        assert json.loads(_b64d(hd)) == {"alg": "RS256", "typ": "JWT", "kid": "abc123"}
        claims = json.loads(_b64d(cl))
        assert claims["iss"] == sa["client_email"] and claims["aud"] == tok.base + "/token"
        assert claims["scope"] == "https://www.googleapis.com/auth/cloud-platform" and claims["exp"] - claims["iat"] == 3600
        assert len(scc.hits) == 3
        ids = set()
        for h in scc.hits:
            p, _, q = h["path"].partition("?findingId=")
            assert p == "/v2/organizations/123/sources/456/locations/global/findings" and len(q) == 32 and q.isalnum()
            ids.add(q)
            assert h["headers"]["authorization"] == "Bearer ya29.TOKEN-1"
        assert len(ids) == 3
        fd = json.loads(scc.hits[1]["body"])
        assert fd["state"] == "ACTIVE" and fd["findingClass"] == "THREAT" and fd["category"] == "XDEFEND_DECOY_HIT"
        assert fd["severity"] == "HIGH" and fd["eventTime"] == "2025-12-29T09:20:00.000Z"
        assert not any("SECRET" in h["body"] for h in scc.hits)
        assert x.stats == {"queued": 0, "sent": 3, "dropped": 0, "failed": 0}
    finally:
        elsewhere.close(); tok.close(); scc.close()
        shutil.rmtree(d, ignore_errors=True)


def test_google_scc_token_cooldown_and_401_drop():
    d = tempfile.mkdtemp()
    state = {"tok": 500, "scc": 401}
    tok = Fake(lambda h: J(200, {"access_token": "ya29.TOKEN-2", "expires_in": 3600}) if state["tok"] == 200 else J(state["tok"], {"echo": "SECRET"}))
    scc = Fake(lambda h: J(state["scc"], {"error": "Bearer ya29.TOKEN-2 SECRET"}))
    try:
        sa, _ = _sa(d)
        errs = []
        x = create_google_scc_exporter("organizations/1/sources/2", sa, token_url=tok.base + "/token", endpoint=scc.base, flush_ms=10, on_error=lambda e: errs.append(str(e)))
        x.push(EV); x.flush(5)
        x.push(EV); x.flush(5)
        assert len(tok.hits) == 1 and scc.hits == [] and x.stats["failed"] == 2
        state["tok"] = 200
        y = create_google_scc_exporter("organizations/1/sources/2", sa, token_url=tok.base + "/token", endpoint=scc.base, flush_ms=10, on_error=lambda e: errs.append(str(e)))
        y.push(EV); y.flush(5)
        state["scc"] = 200
        y.push(EV); y.flush(5)
        assert len(tok.hits) == 3 and y.stats["sent"] == 1 and y.stats["failed"] == 1
        for m in errs:
            assert "SECRET" not in m and "TOKEN-2" not in m and "ya29" not in m, m
        assert any("token request to 127.0.0.1:%d: HTTP 500" % tok.port in m for m in errs), errs
        x.close(); y.close()
    finally:
        tok.close(); scc.close()
        shutil.rmtree(d, ignore_errors=True)


def _sentinel(tok_base, ing_base, **kw):
    return create_sentinel_exporter(ing_base, DCR, "Custom-XDefend_CL", "contoso.onmicrosoft.com", "11111111-2222-3333-4444-555555555555",
                                    "CLIENT-SECRET-1", authority=tok_base, flush_ms=10, **kw)


def test_sentinel_token_and_dcr_post():
    tok = Fake(lambda h: J(200, {"access_token": "eyJ.TOKEN-3", "expires_in": 3599}))
    ing = Fake(lambda h: (204, {}, b""))
    try:
        x = _sentinel(tok.base, ing.base)
        assert x.kind == "sentinel"
        x.push(dict(EV, reportPath="/admin-old", path="/admin-old;jsessionid=SECRET-SID"))
        x.push(EV)
        assert x.flush(5)
        x.close()
        assert len(tok.hits) == 1 and tok.hits[0]["path"] == "/contoso.onmicrosoft.com/oauth2/v2.0/token"
        form = urllib.parse.parse_qs(tok.hits[0]["body"])
        assert form["grant_type"] == ["client_credentials"] and form["client_secret"] == ["CLIENT-SECRET-1"]
        assert form["scope"] == ["https://monitor.azure.com//.default"]
        assert len(ing.hits) == 1
        assert ing.hits[0]["path"] == "/dataCollectionRules/%s/streams/Custom-XDefend_CL?api-version=2023-01-01" % DCR
        assert ing.hits[0]["headers"]["authorization"] == "Bearer eyJ.TOKEN-3"
        recs = json.loads(ing.hits[0]["body"])
        assert len(recs) == 2 and recs[0]["TimeGenerated"] == "2025-12-29T09:20:00.000Z" and recs[0]["Severity"] == "high"
        assert recs[0]["identity_hash"] == "a" * 64 and recs[0]["path"] == "/admin-old"
        assert "SECRET" not in ing.hits[0]["body"]
        assert x.stats == {"queued": 0, "sent": 2, "dropped": 0, "failed": 0}
    finally:
        tok.close(); ing.close()


def test_sentinel_redirects_never_followed():
    other = Fake(lambda h: J(200, {"access_token": "STOLEN", "expires_in": 3600}))
    tok = Fake(lambda h: J(200, {"access_token": "eyJ.TOKEN-4", "expires_in": 3600}))
    ing = Fake(lambda h: (307, {"location": other.base + "/steal"}, b""))
    tok_r = Fake(lambda h: (302, {"location": other.base + "/token"}, b""))
    try:
        errs = []
        x = _sentinel(tok.base, ing.base, on_error=lambda e: errs.append(str(e)))
        x.push(EV); x.flush(5); x.close()
        y = _sentinel(tok_r.base, ing.base, on_error=lambda e: errs.append(str(e)))
        y.push(EV); y.flush(5); y.close()
        assert other.hits == [] and len(ing.hits) == 1 and len(tok_r.hits) == 1
        assert x.stats["failed"] == 1 and y.stats["failed"] == 1
        for m in errs:
            assert "TOKEN-4" not in m and "CLIENT" not in m, m
    finally:
        other.close(); tok.close(); ing.close(); tok_r.close()


def test_cloud_tls_always_verified_and_env_proxy_ignored(monkeypatch):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    d = tempfile.mkdtemp()
    proxied = Fake(lambda h: J(200, {}))
    try:
        r0 = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext",
                             "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", os.path.join(d, "k.pem"), "-out", os.path.join(d, "c.pem")], capture_output=True)
        if r0.returncode != 0:
            pytest.skip("openssl req -addext not available")
        got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(1)
                self.send_response(200); self.send_header("content-length", "2"); self.end_headers(); self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(d, "c.pem"), os.path.join(d, "k.pem"))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]
        try:
            errs = []
            x = create_security_hub_exporter("us-east-1", "111111111111", AWS_KEY, endpoint="https://127.0.0.1:%d" % port, on_error=lambda e: errs.append(str(e)))
            x.push(EV); x.flush(5); x.close()
            y = _sentinel("https://127.0.0.1:%d" % port, "https://127.0.0.1:%d" % port, on_error=lambda e: errs.append(str(e)))
            y.push(EV); y.flush(5); y.close()
            assert got == [] and x.stats["failed"] == 1 and y.stats["failed"] == 1
            assert all("127.0.0.1" in m and "EXAMPLEKEY" not in m and "CLIENT-SECRET" not in m for m in errs), errs
        finally:
            srv.shutdown(); srv.server_close()
        # an ambient proxy never reroutes the export
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            monkeypatch.setenv(k, proxied.base)
        monkeypatch.setenv("NO_PROXY", "")
        monkeypatch.setenv("no_proxy", "")
        f = Fake(lambda h: J(200, {"FailedCount": 0}))
        try:
            z = create_security_hub_exporter("us-east-1", "111111111111", AWS_KEY, endpoint=f.base)
            z.push(EV); z.flush(5); z.close()
            assert proxied.hits == [] and len(f.hits) == 1 and z.stats["sent"] == 1
        finally:
            f.close()
    finally:
        proxied.close()
        shutil.rmtree(d, ignore_errors=True)


# --- W13U-x1F (REVIEW-XD-PR133 items 1-3 + LOWs): strict local fakes that apply each service's published rule ----------
import re as _re  # noqa: E402
import socket as _socket  # noqa: E402

SCC_KEY = _re.compile(r"[A-Za-z][A-Za-z0-9_]{0,254}")
SENTINEL_COL = _re.compile(r"[A-Za-z][A-Za-z0-9_]{0,44}")
KEY_TABLE_FIELDS = {"type": "probe", "identity.hash": "a" * 64, "_private": "v", "1st": "v", "a.b": "v", "a_b": "v", "x-y z": "v", "é": "v",
                    "\U0001F642x": "v", "": "v", "k" * 300: "v", "Message": "v", "TimeGenerated": "v"}
SCC_KEYS = ["type", "identity_hash", "f__private", "f_1st", "a_b", "a_b_2", "x_y_z", "f__", "f__x", "k" * 255, "Message", "TimeGenerated"]
SENTINEL_KEYS = ["TimeGenerated", "Severity", "Message", "type", "identity_hash", "f__private", "f_1st", "a_b", "a_b_2", "x_y_z", "f__", "f__x",
                 "k" * 45, "Message_2", "TimeGenerated_2"]


def _strict_scc(h):
    fd = json.loads(h["body"])
    if any(not SCC_KEY.fullmatch(k) for k in fd.get("sourceProperties", {})):
        return J(400, {"error": "Invalid property key"})
    if "/poison" in fd["description"]:
        return J(400, {"error": "poison"})
    if "/ratelimit" in fd["description"]:
        return J(429, {"error": "slow down"})
    return J(200, {"name": "x"})


def test_scc_strict_keys_one_refused_event_never_drops_the_rest():
    d = tempfile.mkdtemp()
    tok = Fake(lambda h: J(200, {"access_token": "ya29.T", "expires_in": 3600}))
    scc = Fake(_strict_scc)
    try:
        errs = []
        sa, _ = _sa(d)
        x = create_google_scc_exporter("organizations/1/sources/2", sa, token_url=tok.base + "/token", endpoint=scc.base, flush_ms=10, on_error=lambda e: errs.append(str(e)))
        for ev in (EV, dict(EV, path="/poison"), EV):
            x.push(ev)
        assert x.flush(10)
        assert len(scc.hits) == 3 and json.loads(scc.hits[0]["body"])["sourceProperties"]["identity_hash"] == "a" * 64
        assert x.stats == {"queued": 0, "sent": 2, "dropped": 0, "failed": 1}
        for ev in (dict(EV, path="/poison"), EV, EV):
            x.push(ev)
        assert x.flush(10)
        assert len(scc.hits) == 6, "a refused FIRST event does not throw the batch away"
        assert x.stats == {"queued": 0, "sent": 4, "dropped": 0, "failed": 2}
        for ev in (EV, dict(EV, path="/ratelimit"), EV, EV):
            x.push(ev)
        assert x.flush(10)
        assert len(scc.hits) == 8, "a 429 stops the batch"
        assert x.stats == {"queued": 0, "sent": 5, "dropped": 0, "failed": 5}
        assert any(_re.search(r"3 of 4 event\(s\) not accepted \(HTTP 429", m) for m in errs), errs
        x.close()
    finally:
        tok.close(); scc.close()
        shutil.rmtree(d, ignore_errors=True)


def test_one_key_normaliser_scc_and_sentinel():
    d = tempfile.mkdtemp()
    tok = Fake(lambda h: J(200, {"access_token": "T", "expires_in": 3600}))
    scc = Fake(_strict_scc)
    ing = Fake(lambda h: (400, {}, b"") if any(not SENTINEL_COL.fullmatch(k) for r in json.loads(h["body"]) for k in r) else (204, {}, b""))
    try:
        sa, _ = _sa(d)
        fields = lambda ev: dict(KEY_TABLE_FIELDS)  # noqa: E731
        x = create_google_scc_exporter("organizations/1/sources/2", sa, token_url=tok.base + "/token", endpoint=scc.base, flush_ms=10, fields=fields)
        x.push(EV)
        assert x.flush(10)
        assert list(json.loads(scc.hits[0]["body"])["sourceProperties"]) == SCC_KEYS
        assert x.stats["sent"] == 1
        y = _sentinel(tok.base, ing.base, fields=fields)
        y.push(EV)
        assert y.flush(10)
        rec = json.loads(ing.hits[0]["body"])[0]
        assert list(rec) == SENTINEL_KEYS and rec["Message_2"] == "v"
        assert y.stats["sent"] == 1
        x.close(); y.close()
    finally:
        tok.close(); scc.close(); ing.close()
        shutil.rmtree(d, ignore_errors=True)


def test_sentinel_splits_under_1mb_drops_only_the_oversize_record():
    tok = Fake(lambda h: J(200, {"access_token": "T", "expires_in": 3600}))
    state = {"fail_at": 0}

    def ing_handler(h):
        if len(h["body"].encode()) > 1_000_000:
            return 413, {}, b""
        if state["fail_at"] and len(ing.hits) == state["fail_at"]:
            return 500, {}, b""
        return 204, {}, b""

    ing = Fake(ing_handler)
    try:
        errs = []

        def fields(ev):
            if ev.get("big"):
                return {"b%d" % i: "y" * 2048 for i in range(600)}
            return dict({"n": ev["n"]}, **{"f%d" % i: "x" * 2000 for i in range(10)})

        x = _sentinel(tok.base, ing.base, batch_size=1000, max_queue=2000, fields=fields, on_error=lambda e: errs.append(str(e)))
        for n in range(1000):
            x.push(dict(EV, big=True) if n == 500 else dict(EV, n=n))
        assert x.flush(60)
        assert len(ing.hits) >= 20
        assert all(len(h["body"].encode()) <= 1_000_000 for h in ing.hits)
        got = [r["n"] for h in ing.hits for r in json.loads(h["body"])]
        assert got == [n for n in range(1000) if n != 500]
        assert len(tok.hits) == 1
        assert x.stats == {"queued": 0, "sent": 999, "dropped": 0, "failed": 1}
        assert any("1 of 1000 event(s) not accepted" in m for m in errs), errs
        before = len(ing.hits)
        state["fail_at"] = before + 2
        for n in range(1000):
            x.push(dict(EV, n=n))
        assert x.flush(60)
        assert len(ing.hits) == before + 2
        first = len(json.loads(ing.hits[before]["body"]))
        assert x.stats == {"queued": 0, "sent": 999 + first, "dropped": 0, "failed": 1 + 1000 - first}
        x.close()
    finally:
        tok.close(); ing.close()


def test_rsa_key_under_2048_bits_refused():
    d = tempfile.mkdtemp()
    try:
        if not shutil.which("openssl"):
            pytest.skip("openssl not available")
        k = os.path.join(d, "small.pem")
        if subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", k], capture_output=True).returncode != 0:
            pytest.skip("openssl genpkey not available")
        with pytest.raises(ValueError):
            create_google_scc_exporter("organizations/1/sources/2", {"client_email": "xd@proj.iam.gserviceaccount.com", "private_key": open(k).read()})
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_one_overall_deadline_per_request_even_on_a_slow_drip():
    """each byte arrives well inside the per-socket timeout, so only a whole-request deadline can stop it"""
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def drip():
        c, _ = srv.accept()
        try:
            c.recv(65536)
            c.sendall(b"HTTP/1.1 200 OK\r\n")
            while not stop.is_set():
                c.sendall(b"X")
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=drip, daemon=True).start()
    out = {}

    def call():
        t0 = time.monotonic()
        try:
            X._make_poster()("http://127.0.0.1:%d/x" % port, "127.0.0.1:%d" % port, {}, b"{}", 1.0)
            out["r"] = "returned"
        except Exception as e:
            out["r"] = getattr(e, "xd_reason", None) or repr(e)
        out["t"] = time.monotonic() - t0

    th = threading.Thread(target=call, daemon=True)
    th.start()
    th.join(4.0)
    stop.set()
    srv.close()
    assert not th.is_alive(), "the request ran past its deadline"
    assert out["t"] < 2.5 and "timed out after 1000 ms" in out["r"], out


def test_one_overall_deadline_holds_over_tls_during_a_slow_handshake():
    """AUTO-SEC-W13UX1 4: the TLS wrap detaches the raw socket, so the deadline must still reach the connection in use"""
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def drip():
        c, _ = srv.accept()
        try:
            c.recv(65536)
            c.sendall(b"\x16\x03\x03\x40\x00")  # a handshake record that claims 16 KB, then one byte at a time
            while not stop.is_set():
                c.sendall(b"\x00")
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            c.close()

    threading.Thread(target=drip, daemon=True).start()
    out = {}

    def call():
        t0 = time.monotonic()
        try:
            X._make_poster()("https://127.0.0.1:%d/x" % port, "127.0.0.1:%d" % port, {}, b"{}", 1.0)
            out["r"] = "returned"
        except Exception as e:
            out["r"] = getattr(e, "xd_reason", None) or repr(e)
        out["t"] = time.monotonic() - t0

    th = threading.Thread(target=call, daemon=True)
    th.start()
    th.join(4.0)
    stop.set()
    srv.close()
    assert not th.is_alive(), "the TLS request ran past its deadline"
    assert out["t"] < 2.5 and out["r"] != "returned", out
