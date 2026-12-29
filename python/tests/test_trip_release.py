"""W13U-x6: the console reporter's trip-release sender (the `send` an engine TripBuffer plugs into), against a fake
console (an in-process transport that checks every signature). Mirrors console/test/trip-release.test.js."""
import base64
import hashlib
import hmac
import json
import time

import pytest

import xdefend_console
from xdefend_console import DEFEND_KEY_CONTEXT, DEFEND_SIGNATURE_HEADER, create_console_reporter

ORG = "0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e"
TRIP = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
KEY = hmac.new(bytes(range(32)), DEFEND_KEY_CONTEXT.encode(), hashlib.sha256).digest()
BUF = "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d"
SK = "a" * 64
ROWS = [{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "method": "GET", "path": "/admin", "status": 200, "bytes": 10,
         "userAgent": None, "user": None, "sessionSha": None, "provenance": "trip_buffer"}]


def release(**over):
    r = {"orgId": ORG, "bufferId": BUF, "trip": {"seq": 7, "action": "defend.incident_opened", "sourceKeySha256": SK,
                                                  "source": {"ip": "203.0.113.7", "asn": 64500, "country": "NL", "userAgent": "x"}}, "rows": ROWS}
    r.update(over)
    return r


def trip(**over):
    t = dict(release()["trip"])
    t.update(over)
    return t


def sign(body):
    t = int(time.time())
    return "t=%d,v1=%s" % (t, hmac.new(KEY, str(t).encode() + b"." + body, hashlib.sha256).hexdigest())


class Fake(object):
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, url, headers, body, timeout_s):
        sig = headers.get(DEFEND_SIGNATURE_HEADER, "")
        t, mac = sig[2:].split(",v1=") if sig.startswith("t=") else ("0", "")
        ok = hmac.compare_digest(hmac.new(KEY, t.encode() + b"." + body, hashlib.sha256).hexdigest(), mac)
        self.calls.append((url, dict(headers), body, ok))
        a = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        status, j = a if isinstance(a, tuple) else (a, {"orgId": ORG, "bufferId": BUF, "status": "recorded", "releaseId": "r-1"} if a == 200 else {"error": "x"})
        out = json.dumps(j).encode()
        return status, {DEFEND_SIGNATURE_HEADER: sign(out)}, out


@pytest.fixture
def waits(monkeypatch):
    w = []
    monkeypatch.setattr(xdefend_console, "_sleep", lambda s: w.append(s))
    return w


def make(fake, **kw):
    return create_console_reporter(console_url="https://console.example", org_id=ORG, trip_key=TRIP, pull_seconds=0, transport=fake, **kw)


def test_off_by_default_raises_and_sends_nothing():
    f = Fake([200])
    with pytest.raises(RuntimeError, match="trip release is off"):
        make(f).trip_release(release())
    assert f.calls == []


def test_on_one_signed_post_with_org_header_and_allow_listed_body():
    f = Fake([200])
    assert make(f, trip_release=True).trip_release(release()) == {"releaseId": "r-1"}
    assert len(f.calls) == 1
    url, h, body, ok = f.calls[0]
    assert url == "https://console.example/api/defend/trip-release"
    assert ok
    assert h["x-xtarwall-defend-org"] == ORG and h["content-type"] == "application/json"
    b = json.loads(body)
    assert list(b) == ["v", "orgId", "kind", "bufferId", "trip", "rows"]
    assert b == {"v": 1, "orgId": ORG, "kind": "trip_release", "bufferId": BUF,
                 "trip": {"seq": 7, "action": "defend.incident_opened", "sourceKeySha256": SK, "source": {"ip": "203.0.113.7", "asn": 64500, "country": "NL"}}, "rows": ROWS}
    assert body == json.dumps(b, separators=(",", ":")).encode()  # compact, as console.js sends it


def test_camel_case_option_and_upper_case_org():
    f = Fake([200])
    make(f, tripRelease=True).trip_release(release(orgId=ORG.upper()))
    assert json.loads(f.calls[0][2])["orgId"] == ORG
    with pytest.raises(ValueError, match="refused before sending"):
        make(f, trip_release=True).trip_release(release(orgId="00000000-0000-4000-8000-000000000000"))
    assert len(f.calls) == 1


@pytest.mark.parametrize("bad", [
    release(bufferId="nope"), release(rows={}), release(trip=trip(seq=0)), release(trip=trip(seq=True)), release(trip=trip(seq=1.5)),
    release(trip=trip(action="defend.other")), release(trip=trip(sourceKeySha256=5)),
    release(trip=trip(source={"ip": "", "asn": None, "country": None})),
    release(trip=trip(source={"ip": "1.2.3.4", "asn": "64500", "country": None})),
    release(trip=trip(source={"ip": "1.2.3.4", "asn": True, "country": None})),
    release(trip=trip(source={"ip": "1.2.3.4", "asn": None, "country": 1})), None,
])
def test_bad_shape_refused_before_sending(bad):
    f = Fake([200])
    with pytest.raises(ValueError, match="refused before sending"):
        make(f, trip_release=True).trip_release(bad)
    assert f.calls == []


def test_429_waits_retry_after_and_resends_same_bytes(waits):
    f = Fake([(429, {"status": "busy", "retryAfterSeconds": 60}), 200])
    assert make(f, trip_release=True).trip_release(release()) == {"releaseId": "r-1"}
    assert waits == [60]
    assert len(f.calls) == 2 and all(c[3] for c in f.calls)
    assert f.calls[1][2] == f.calls[0][2]


def test_429_every_time_raises_after_3_retries(waits):
    f = Fake([(429, {"retryAfterSeconds": 1})])
    with pytest.raises(RuntimeError, match="status 429"):
        make(f, trip_release=True).trip_release(release())
    assert len(f.calls) == 4


def test_401_no_retry_re_pull_the_key(waits):
    f = Fake([401])
    with pytest.raises(RuntimeError, match="re-pull the trip key"):
        make(f, trip_release=True).trip_release(release())
    assert len(f.calls) == 1


@pytest.mark.parametrize("status", [400, 404, 413, 503])
def test_other_statuses_raise(status, waits):
    f = Fake([status])
    with pytest.raises(RuntimeError, match="status %d" % status):
        make(f, trip_release=True).trip_release(release())
    assert len(f.calls) == 1


def test_unreachable_and_unverified_200_raise():
    def down(*a):
        raise OSError("down")
    with pytest.raises(RuntimeError, match="unreachable"):
        make(down, trip_release=True).trip_release(release())

    def forged(url, headers, body, timeout_s):
        return 200, {DEFEND_SIGNATURE_HEADER: "t=%d,v1=%s" % (int(time.time()), "0" * 64)}, json.dumps({"orgId": ORG, "status": "recorded", "releaseId": "r"}).encode()
    with pytest.raises(RuntimeError, match="did not verify"):
        make(forged, trip_release=True).trip_release(release())


def test_too_big_refused_before_sending():
    f = Fake([200])
    with pytest.raises(ValueError, match="too big"):
        make(f, trip_release=True).trip_release(release(rows=[{"path": "/" + "x" * 100000}] * 40))
    assert f.calls == []
