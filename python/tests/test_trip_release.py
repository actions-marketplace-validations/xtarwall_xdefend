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
    assert make(f, trip_release=True).trip_release(release()) == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}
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
    assert make(f, trip_release=True).trip_release(release()) == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}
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
        make(f, trip_release=True).trip_release(release(rows=[{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/p%d" % i, "userAgent": "u" * 300} for i in range(10000)]))
    assert f.calls == []


# ---- W13U-x6F (AUTO-SEC W13UX6 items 1-3) ----------------------------------------------------------------------------
import threading

OTHER_BUF = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"


def _rep(fake, **over):
    o = dict(console_url="https://console.invalid", org_id=ORG, trip_key=TRIP, pull_seconds=0, transport=fake, trip_release=True)
    o.update(over)
    return create_console_reporter(**o)


def _answer(**over):
    j = {"orgId": ORG, "bufferId": BUF, "status": "recorded", "releaseId": "r-1"}
    j.update(over)
    return (200, {k: v for k, v in j.items() if v is not None})


def test_x6f_item1_answer_must_name_the_sent_buffer_and_a_release_id():
    f = Fake([_answer(bufferId=OTHER_BUF), _answer(bufferId=None), _answer(releaseId=""), 200])
    r = _rep(f)
    for _ in range(3):
        with pytest.raises(RuntimeError, match="did not verify"):
            r.trip_release(release())
    assert r.trip_release(release()) == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}


@pytest.fixture
def gate():
    ev = threading.Event()
    yield ev
    ev.set()


def test_x6f_item2_hung_transport_rejects_by_the_deadline_and_the_next_is_sent(gate):
    ok, n = Fake([200]), [0]

    def t(url, h, body, timeout_s):
        n[0] += 1
        if n[0] == 1:
            gate.wait(10)
            return 200, {}, b""
        return ok(url, h, body, timeout_s)
    r = _rep(t, trip_release_deadline_ms=300)
    t0 = time.time()
    with pytest.raises(RuntimeError, match="deadline"):
        r.trip_release(release())
    assert time.time() - t0 < 2
    assert r.trip_release(release()) == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}


def test_x6f_item2_backoff_never_sleeps_past_the_deadline(waits):
    r = _rep(Fake([(429, {"retryAfterSeconds": 60})]), trip_release_deadline_ms=300)
    with pytest.raises(RuntimeError, match="deadline"):
        r.trip_release(release())
    assert waits == []


def test_x6f_item2_outstanding_capped_by_count_and_bytes(gate):
    def hung(url, h, body, timeout_s):
        gate.wait(10)
        return 200, {}, b""
    r = _rep(hung, trip_release_deadline_ms=600)
    errs = []

    def go(rel):
        try:
            r.trip_release(rel)
        except Exception as e:
            errs.append(str(e))
    ths = [threading.Thread(target=go, args=(release(),)) for _ in range(8)]
    [x.start() for x in ths]
    time.sleep(0.1)
    with pytest.raises(RuntimeError, match="outstanding"):
        r.trip_release(release())
    [x.join() for x in ths]
    gate.set()
    time.sleep(0.1)
    gate.clear()
    big = [{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/p%d" % i, "userAgent": "u" * 300} for i in range(7000)]
    ths = [threading.Thread(target=go, args=(release(rows=big),)) for _ in range(2)]
    [x.start() for x in ths]
    time.sleep(0.1)
    with pytest.raises(RuntimeError, match="outstanding"):
        r.trip_release(release(rows=big))
    [x.join() for x in ths]
    gate.set()
    time.sleep(0.1)
    gate.clear()
    assert all("deadline" in e for e in errs), errs
    with pytest.raises(RuntimeError, match="deadline"):
        r.trip_release(release())
    gate.set()


def test_x6f_item3_rows_through_the_allow_list():
    f = Fake([200])
    _rep(f).trip_release(release(rows=[{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/a;jsessionid=S3CR3T/b?token=x",
                                        "cookie": "sid=1", "sessionSha": "b" * 64}]))
    assert json.loads(f.calls[0][2])["rows"] == [{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "method": None, "path": "/a", "status": None,
                                                  "bytes": None, "userAgent": None, "user": None, "sessionSha": "b" * 64, "provenance": "trip_buffer"}]


def _sent_rows(f):
    return json.loads(f.calls[0][2])["rows"]


def _w(**o):
    d = dict(ROWS[0])
    d.update(o)
    return d


def test_x6g_item4_over_long_strings_cut_by_code_point_and_sent():
    f = Fake([200])
    out = _rep(f).trip_release(release(rows=[_w(userAgent="\U0001F600" * 301, user="u" * 129, method="G" * 17, path="/" + "p" * 600),
                                             _w(userAgent="u" * 5000000)]))
    assert out == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}
    a, b = _sent_rows(f)
    assert a["userAgent"] == "\U0001F600" * 300 and a["user"] == "u" * 128 and a["method"] == "G" * 16 and a["path"] == "/" + "p" * 511
    assert b["userAgent"] == "u" * 300


def test_x6g_item4_malformed_row_dropped_alone_and_counted():
    f = Fake([200])
    row = ROWS[0]
    bads = ["x", None, 7, [row], _w(sessionSha="abc"), _w(sessionSha="A" * 64), _w(status="200"), _w(status=1000), _w(status=True), _w(bytes=-1), _w(bytes=1.5),
            _w(user=5), _w(userAgent={}), _w(method=1), _w(path=7), _w(at=1), _w(at=""), _w(at="1" * 41), _w(ip=""), _w(ip="1" * 65), _w(provenance="evil")]
    out = _rep(f).trip_release(release(rows=[row] + bads + [row]))
    assert out == {"releaseId": "r-1", "dropped": len(bads), "pathCut": 0}
    assert len(f.calls) == 1
    assert _sent_rows(f) == [row, row]


def test_x6g_item4_too_many_rows_still_refused_before_sending():
    f = Fake([200])
    with pytest.raises(ValueError, match="refused before sending"):
        _rep(f).trip_release(release(rows=[ROWS[0]] * 10001))
    assert f.calls == []


def test_x6g_item5_path_cut_from_the_first_semicolon_like_touch_path():
    f = Fake([200])
    paths = ["/a;jsessionid=S3CR3T/b", "/a;token=x%2FS3CR3T/.env", "/a;token=x/S3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/api/v1;v=S3CR3T?q=S3CR3T"]
    _rep(f).trip_release(release(rows=[_w(path=p) for p in paths]))
    assert [x["path"] for x in _sent_rows(f)] == ["/a", "/a", "/a", "/a", "/api/v1"]  # x6H item 8: decoded once, then cut
    assert b"S3CR3T" not in f.calls[0][2]


# ---- W13U-x6H (AUTO-SEC W13UX6 items 6-8) -------------------------------------------------------------------------
def test_x6h_item6_percent_before_multibyte_or_sign_is_literal():
    f = Fake([200])
    paths = ["/%\u20ac", "/%a\u20ac", "/%\U0001F600", "/%+5", "/%-5", "/%5"]
    _rep(f).trip_release(release(rows=[_w(path=p) for p in paths]))
    # W13U-x6L (AUTO-SEC W13UX6 11): a '%' still left after the one decode cuts the trip path
    # (was "/%", "/%a", "/%", "/%+5", "/%-5", "/%5")
    assert [x["path"] for x in _sent_rows(f)] == ["/"] * 6


def test_x6h_item7_abandoned_post_keeps_its_slot_until_the_transport_returns():
    ev = threading.Event()
    n = [0]

    def hung(url, h, body, timeout_s):
        n[0] += 1
        ev.wait(10)
        return 500, {}, b""
    r = _rep(hung, trip_release_deadline_ms=100)
    try:
        for _ in range(8):
            with pytest.raises(RuntimeError, match="deadline"):
                r.trip_release(release())
        assert n[0] == 8
        with pytest.raises(RuntimeError, match="outstanding"):
            r.trip_release(release())
        assert n[0] == 8
    finally:
        ev.set()
    time.sleep(0.2)
    with pytest.raises(RuntimeError, match="status 500"):
        r.trip_release(release())
    assert n[0] == 9


def test_x6h_item8_row_path_decoded_once_then_cut_whatever_its_form():
    f = Fake([200])
    raw = ["/a;x=1/b", "/a%3Bx/b", "/a%2Fb;c", "/a%253Bx=S3CR3T/b", "/ok/path"]
    dec = ["/a;x=1/b", "/a;x/b", "/a/b;c", "/a%3Bx=S3CR3T/b", "/ok/path"]
    out = _rep(f).trip_release(release(rows=[_w(path=p) for p in raw + dec]))
    got = [x["path"] for x in _sent_rows(f)]
    assert got[:5] == ["/a", "/a", "/a/b", "/a", "/ok/path"]
    assert got[5:] == got[:5]
    assert out == {"releaseId": "r-1", "dropped": 0, "pathCut": 6}
    assert b"S3CR3T" not in f.calls[0][2]


# ---- W13U-x6J (AUTO-SEC W13UX6 items 9-10) ------------------------------------------------------------------------
def test_x6j_item9_path_also_cut_at_query_or_fragment_after_decoding_raw_or_nested():
    f = Fake([200])
    raw = ["/a%3Ftoken=S3CR3T", "/a%253Ftoken=S3CR3T", "/a%23token=S3CR3T", "/a%25253ftoken=S3CR3T"]
    dec = ["/a?token=S3CR3T", "/a%3Ftoken=S3CR3T", "/a#token=S3CR3T", "/a%253ftoken=S3CR3T"]
    out = _rep(f).trip_release(release(rows=[_w(path=p) for p in raw + dec]))
    assert [x["path"] for x in _sent_rows(f)] == ["/a"] * 8  # the raw and the decoded form give the same path
    assert out == {"releaseId": "r-1", "dropped": 0, "pathCut": 0}  # no later segment was dropped
    assert b"S3CR3T" not in f.calls[0][2]


def test_x6j_item10_never_settling_hold_reclaimed_after_the_bound_and_a_late_settlement_frees_nothing_twice():
    evs = []
    n = [0]
    clock = [time.time() * 1000]

    def hung(url, h, body, timeout_s):
        n[0] += 1
        ev = threading.Event()
        evs.append(ev)
        ev.wait(30)
        return 500, {}, b""
    r = _rep(hung, trip_release_deadline_ms=100, now=lambda: clock[0])
    try:
        for _ in range(8):
            with pytest.raises(RuntimeError, match="deadline"):
                r.trip_release(release())
        with pytest.raises(RuntimeError, match="outstanding"):
            r.trip_release(release())
        bound = 100 + 100 + 5000  # deadline + the transport timeout (never past the deadline) + 5 s grace
        clock[0] += bound - 1
        with pytest.raises(RuntimeError, match="outstanding"):  # not reclaimed before the bound
            r.trip_release(release())
        clock[0] += 1
        with pytest.raises(RuntimeError, match="deadline"):
            r.trip_release(release())
        assert n[0] == 9  # past the bound the 8 never-settling holds are reclaimed: a release is sent again
        for ev in evs[:8]:  # the 8 reclaimed attempts return late
            ev.set()
        time.sleep(0.2)
        for _ in range(7):
            with pytest.raises(RuntimeError, match="deadline"):
                r.trip_release(release())
        assert n[0] == 16
        with pytest.raises(RuntimeError, match="outstanding"):  # 1 + 7 held: the late returns freed nothing twice
            r.trip_release(release())
    finally:
        for ev in evs:
            ev.set()


# ---- W13U-x6L (AUTO-SEC W13UX6 item 11) ----------------------------------------------------------------------------
#: the same table in console.js, Python, Go and Rust: a hidden byte (NUL, LF, space, a control, non-ASCII) between '%' and
#: the hex digits is stripped BEFORE the cut, and any '%' left after the one decode cuts the path
X6L_PATHS = ["/a%25%003Btoken=S3CR3T/x", "/a%25%0A3Ftoken=S3CR3T", "/a%\u20ac3Btoken=S3CR3T", "/a%25%003F", "/a%25%0A3B", "/a%253%2546", "/a%25%003Bx/S3CR3T", "/a%25%203Ftoken=S3CR3T", "/a%25%013Ftoken=S3CR3T", "/a%25%C3%A93ftoken=x"]


def test_x6l_item11_path_stripped_before_the_cut_then_cut_at_any_remaining_percent():
    f = Fake([200])
    out = _rep(f).trip_release(release(rows=[_w(path=p) for p in X6L_PATHS]))
    assert [x["path"] for x in _sent_rows(f)] == ["/a"] * len(X6L_PATHS)
    assert out == {"releaseId": "r-1", "dropped": 0, "pathCut": 2}  # only the two rows with a later segment
    assert b"S3CR3T" not in f.calls[0][2]
    for i, p in enumerate(X6L_PATHS):
        assert xdefend_console._trip_row_path(p) == ("/a", i in (0, 6)), p
