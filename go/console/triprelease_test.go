package console

// W13U-x6: the reporter's trip-release sender (the send an engine TripBuffer plugs into), against a fake console on
// loopback (httptest, an ephemeral port). Mirrors console/test/trip-release.test.js.

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const trBuf = "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d"

var trSK = strings.Repeat("a", 64)

type trHit struct {
	path   string
	header http.Header
	body   []byte
	ok     bool
}

type trFake struct {
	mu      sync.Mutex
	hits    []trHit
	answers []any // an int status, or a [2]any{status, json}
	srv     *httptest.Server
}

func newTrFake(t *testing.T, answers ...any) *trFake {
	f := &trFake{answers: answers}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ok := false
		if v := r.Header.Get(SignatureHeader); strings.HasPrefix(v, "t=") {
			p := strings.SplitN(v[2:], ",v1=", 2)
			if len(p) == 2 {
				tt, _ := strconv.ParseInt(p[0], 10, 64)
				ok = hmac.Equal([]byte(sig(tt, b)), []byte(v))
			}
		}
		f.mu.Lock()
		f.hits = append(f.hits, trHit{r.URL.Path, r.Header.Clone(), b, ok})
		a := f.answers[0]
		if len(f.answers) > 1 {
			f.answers = f.answers[1:]
		}
		f.mu.Unlock()
		status, j := 0, ""
		switch x := a.(type) {
		case int:
			status = x
			if x == 200 {
				j = `{"orgId":"` + org + `","bufferId":"` + trBuf + `","status":"recorded","releaseId":"r-1"}`
			} else {
				j = `{"error":"x"}`
			}
		case [2]any:
			status, j = x[0].(int), x[1].(string)
		}
		w.Header().Set(SignatureHeader, sig(time.Now().Unix(), []byte(j)))
		w.WriteHeader(status)
		w.Write([]byte(j))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func trRelease() TripRelease {
	asn, country := int64(64500), "NL"
	return TripRelease{OrgID: org, BufferID: trBuf, Trip: TripReleaseTrip{Seq: 7, Action: "defend.incident_opened", SourceKeySha256: trSK,
		Source: TripReleaseSource{IP: "203.0.113.7", ASN: &asn, Country: &country}},
		Rows: []any{map[string]any{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/admin", "provenance": "trip_buffer"}}}
}

func trReporter(t *testing.T, f *trFake, on bool, waits *[]time.Duration) *Reporter {
	r, err := New(Options{ConsoleURL: f.srv.URL, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: on,
		Sleep: func(d time.Duration) {
			if waits != nil {
				*waits = append(*waits, d)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTripReleaseOffByDefault(t *testing.T) {
	f := newTrFake(t, 200)
	if _, err := trReporter(t, f, false, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "trip release is off") {
		t.Fatalf("want off error, got %v", err)
	}
	if len(f.hits) != 0 {
		t.Fatalf("off sent %d", len(f.hits))
	}
}

func TestTripReleaseWire(t *testing.T) {
	f := newTrFake(t, 200)
	id, err := trReporter(t, f, true, nil).TripRelease(trRelease())
	if err != nil || id != "r-1" {
		t.Fatalf("got %q %v", id, err)
	}
	if len(f.hits) != 1 {
		t.Fatalf("hits %d", len(f.hits))
	}
	h := f.hits[0]
	if h.path != "/api/defend/trip-release" || !h.ok || h.header.Get("x-xtarwall-defend-org") != org || h.header.Get("content-type") != "application/json" {
		t.Fatalf("bad request %+v", h)
	}
	want := `{"v":1,"orgId":"` + org + `","kind":"trip_release","bufferId":"` + trBuf + `","trip":{"seq":7,"action":"defend.incident_opened","sourceKeySha256":"` + trSK +
		`","source":{"ip":"203.0.113.7","asn":64500,"country":"NL"}},"rows":[{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","path":"/admin","provenance":"trip_buffer"}]}`
	if string(h.body) != want {
		t.Fatalf("body\n got %s\nwant %s", h.body, want)
	}
	// null asn / country are sent as null
	f2 := newTrFake(t, 200)
	rel := trRelease()
	rel.Trip.Source.ASN, rel.Trip.Source.Country = nil, nil
	rel.OrgID = strings.ToUpper(org)
	if _, err := trReporter(t, f2, true, nil).TripRelease(rel); err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	json.Unmarshal(f2.hits[0].body, &b)
	src := b["trip"].(map[string]any)["source"].(map[string]any)
	if b["orgId"] != org || src["asn"] != nil || src["country"] != nil || len(src) != 3 {
		t.Fatalf("bad %s", f2.hits[0].body)
	}
}

func TestTripReleaseBadShapeRefusedBeforeSending(t *testing.T) {
	f := newTrFake(t, 200)
	r := trReporter(t, f, true, nil)
	muts := []func(*TripRelease){
		func(x *TripRelease) { x.OrgID = "00000000-0000-4000-8000-000000000000" },
		func(x *TripRelease) { x.BufferID = "nope" },
		func(x *TripRelease) { x.Rows = nil },
		func(x *TripRelease) { x.Trip.Seq = 0 },
		func(x *TripRelease) { x.Trip.Seq = 1 << 53 },
		func(x *TripRelease) { x.Trip.Action = "defend.other" },
		func(x *TripRelease) { x.Trip.SourceKeySha256 = "zz" },
		func(x *TripRelease) { x.Trip.Source.IP = "" },
		func(x *TripRelease) { x.Rows = []any{strings.Repeat("x", 3_800_000)} },
	}
	for i, m := range muts {
		rel := trRelease()
		m(&rel)
		if _, err := r.TripRelease(rel); err == nil || !strings.Contains(err.Error(), "refused before sending") {
			t.Fatalf("%d: want refused, got %v", i, err)
		}
	}
	if len(f.hits) != 0 {
		t.Fatalf("sent %d", len(f.hits))
	}
}

func TestTripRelease429RetryAfter(t *testing.T) {
	f := newTrFake(t, [2]any{429, `{"status":"busy","retryAfterSeconds":60}`}, 200)
	var waits []time.Duration
	if id, err := trReporter(t, f, true, &waits).TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("got %q %v", id, err)
	}
	if len(waits) != 1 || waits[0] != 60*time.Second || len(f.hits) != 2 || !f.hits[0].ok || !f.hits[1].ok || !bytes.Equal(f.hits[0].body, f.hits[1].body) {
		t.Fatalf("waits %v hits %d", waits, len(f.hits))
	}
	g := newTrFake(t, [2]any{429, `{"retryAfterSeconds":1}`})
	if _, err := trReporter(t, g, true, &waits).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "status 429") || len(g.hits) != 4 {
		t.Fatalf("want 429 after 4 tries, got %v (%d)", err, len(g.hits))
	}
}

func TestTripReleaseFailuresError(t *testing.T) {
	f := newTrFake(t, 401)
	if _, err := trReporter(t, f, true, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "re-pull the trip key") || len(f.hits) != 1 {
		t.Fatalf("401: %v (%d)", err, len(f.hits))
	}
	for _, s := range []int{400, 404, 413, 503} {
		g := newTrFake(t, s)
		if _, err := trReporter(t, g, true, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "status "+strconv.Itoa(s)) || len(g.hits) != 1 {
			t.Fatalf("%d: %v (%d)", s, err, len(g.hits))
		}
	}
	// a 200 whose signature does not verify is not recorded
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(SignatureHeader, "t="+strconv.FormatInt(time.Now().Unix(), 10)+",v1="+strings.Repeat("0", 64))
		w.Write([]byte(`{"orgId":"` + org + `","status":"recorded","releaseId":"r"}`))
	}))
	defer bad.Close()
	r, _ := New(Options{ConsoleURL: bad.URL, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: true})
	if _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("forged: %v", err)
	}
	// unreachable
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	u := dead.URL
	dead.Close()
	r2, _ := New(Options{ConsoleURL: u, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: true})
	if _, err := r2.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("dead: %v", err)
	}
}
