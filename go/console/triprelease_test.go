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
	if _, _, _, err := trReporter(t, f, false, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "trip release is off") {
		t.Fatalf("want off error, got %v", err)
	}
	if len(f.hits) != 0 {
		t.Fatalf("off sent %d", len(f.hits))
	}
}

func TestTripReleaseWire(t *testing.T) {
	f := newTrFake(t, 200)
	id, _, _, err := trReporter(t, f, true, nil).TripRelease(trRelease())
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
		`","source":{"ip":"203.0.113.7","asn":64500,"country":"NL"}},"rows":[{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","method":null,"path":"/admin","status":null,"bytes":null,"userAgent":null,"user":null,"sessionSha":null,"provenance":"trip_buffer"}]}`
	if string(h.body) != want {
		t.Fatalf("body\n got %s\nwant %s", h.body, want)
	}
	// null asn / country are sent as null
	f2 := newTrFake(t, 200)
	rel := trRelease()
	rel.Trip.Source.ASN, rel.Trip.Source.Country = nil, nil
	rel.OrgID = strings.ToUpper(org)
	if _, _, _, err := trReporter(t, f2, true, nil).TripRelease(rel); err != nil {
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
		func(x *TripRelease) { // too big (W13U-x6G: a non-object row is now dropped alone, so size it with valid rows)
			x.Rows = make([]any, 10000)
			for i := range x.Rows {
				x.Rows[i] = trRow("userAgent", strings.Repeat("u", 300), "path", "/"+strings.Repeat("p", 511))
			}
		},
	}
	for i, m := range muts {
		rel := trRelease()
		m(&rel)
		if _, _, _, err := r.TripRelease(rel); err == nil || !strings.Contains(err.Error(), "refused before sending") {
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
	if id, _, _, err := trReporter(t, f, true, &waits).TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("got %q %v", id, err)
	}
	if len(waits) != 1 || waits[0] != 60*time.Second || len(f.hits) != 2 || !f.hits[0].ok || !f.hits[1].ok || !bytes.Equal(f.hits[0].body, f.hits[1].body) {
		t.Fatalf("waits %v hits %d", waits, len(f.hits))
	}
	g := newTrFake(t, [2]any{429, `{"retryAfterSeconds":1}`})
	if _, _, _, err := trReporter(t, g, true, &waits).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "status 429") || len(g.hits) != 4 {
		t.Fatalf("want 429 after 4 tries, got %v (%d)", err, len(g.hits))
	}
}

func TestTripReleaseFailuresError(t *testing.T) {
	f := newTrFake(t, 401)
	if _, _, _, err := trReporter(t, f, true, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "re-pull the trip key") || len(f.hits) != 1 {
		t.Fatalf("401: %v (%d)", err, len(f.hits))
	}
	for _, s := range []int{400, 404, 413, 503} {
		g := newTrFake(t, s)
		if _, _, _, err := trReporter(t, g, true, nil).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "status "+strconv.Itoa(s)) || len(g.hits) != 1 {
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
	if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("forged: %v", err)
	}
	// unreachable
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	u := dead.URL
	dead.Close()
	r2, _ := New(Options{ConsoleURL: u, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: true})
	if _, _, _, err := r2.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("dead: %v", err)
	}
}

// ---- W13U-x6F (AUTO-SEC W13UX6 items 1-3) ---------------------------------------------------------------------------

const trOther = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"

func trAnswer(buf, id string) [2]any {
	j := `{"orgId":"` + org + `","status":"recorded","releaseId":"` + id + `"`
	if buf != "" {
		j += `,"bufferId":"` + buf + `"`
	}
	return [2]any{200, j + "}"}
}

func TestX6FAnswerMustNameTheSentBuffer(t *testing.T) {
	f := newTrFake(t, trAnswer(trOther, "r-1"), trAnswer("", "r-1"), trAnswer(trBuf, ""), 200)
	r := trReporter(t, f, true, nil)
	for i := 0; i < 3; i++ {
		if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "did not verify") {
			t.Fatalf("%d: want refused, got %v", i, err)
		}
	}
	if id, _, _, err := r.TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("next: %q %v", id, err)
	}
}

type trRT func(*http.Request) (*http.Response, error)

func (f trRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type trBlock struct{ gate chan struct{} }

func (b trBlock) Read([]byte) (int, error) { <-b.gate; return 0, io.EOF }

// a reporter whose first `hang` requests hang (ignoring the request's context): mode "rt" in the round trip, "body" in the
// body read; later requests reach the fake console. sleepHangs: the 429 backoff never returns.
func trHung(t *testing.T, f *trFake, deadline time.Duration, hang int, mode string, sleepHangs bool, waits *[]time.Duration) *Reporter {
	gate := make(chan struct{})
	t.Cleanup(func() { close(gate) })
	var mu sync.Mutex
	n := 0
	rt := trRT(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		n++
		k := n
		mu.Unlock()
		if k <= hang {
			if mode == "body" {
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(trBlock{gate}), Request: req}, nil
			}
			<-gate
			return nil, io.EOF
		}
		return http.DefaultTransport.RoundTrip(req)
	})
	r, err := New(Options{ConsoleURL: f.srv.URL, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: true, TripReleaseDeadline: deadline,
		RoundTripper: rt, Sleep: func(d time.Duration) {
			if sleepHangs {
				<-gate
			}
			if waits != nil {
				*waits = append(*waits, d)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestX6FHungRequestRejectsByTheDeadline(t *testing.T) {
	for _, mode := range []string{"rt", "body", "sleep"} {
		f := newTrFake(t, 200)
		var r *Reporter
		if mode == "sleep" {
			f = newTrFake(t, [2]any{429, `{"retryAfterSeconds":1}`}, 200)
			r = trHung(t, f, 300*time.Millisecond, 0, "", true, nil)
		} else {
			r = trHung(t, f, 300*time.Millisecond, 1, mode, false, nil)
		}
		t0 := time.Now()
		if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("%s: want deadline, got %v", mode, err)
		}
		if el := time.Since(t0); el > 2*time.Second {
			t.Fatalf("%s: took %v", mode, el)
		}
		if mode != "sleep" {
			if id, _, _, err := r.TripRelease(trRelease()); err != nil || id != "r-1" {
				t.Fatalf("%s: next %q %v", mode, id, err)
			}
		}
	}
	var waits []time.Duration
	f := newTrFake(t, [2]any{429, `{"retryAfterSeconds":60}`})
	if _, _, _, err := trHung(t, f, 300*time.Millisecond, 0, "", false, &waits).TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "deadline") {
		t.Fatalf("want deadline, got %v", err)
	}
	if len(waits) != 0 {
		t.Fatalf("slept %v", waits)
	}
}

func trBig(n int) []any {
	rows := make([]any, n)
	for i := range rows {
		rows[i] = map[string]any{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/p" + strconv.Itoa(i), "userAgent": strings.Repeat("u", 300)}
	}
	return rows
}

func TestX6FOutstandingCappedByCountAndBytes(t *testing.T) {
	f := newTrFake(t, 200)
	r := trHung(t, f, 600*time.Millisecond, 1<<30, "rt", false, nil)
	run := func(n int, rows []any) *sync.WaitGroup {
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				rel := trRelease()
				if rows != nil {
					rel.Rows = rows
				}
				if _, _, _, err := r.TripRelease(rel); err == nil || !strings.Contains(err.Error(), "deadline") {
					t.Errorf("held release: want deadline, got %v", err)
				}
			}()
		}
		time.Sleep(100 * time.Millisecond)
		return &wg
	}
	wg := run(8, nil)
	if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "outstanding") {
		t.Fatalf("9th: want outstanding, got %v", err)
	}
	wg.Wait()
	big := trBig(7000)
	wg = run(2, big)
	rel := trRelease()
	rel.Rows = big
	if _, _, _, err := r.TripRelease(rel); err == nil || !strings.Contains(err.Error(), "outstanding") {
		t.Fatalf("bytes: want outstanding, got %v", err)
	}
	wg.Wait()
	rel.Rows = trBig(10000)
	if _, _, _, err := r.TripRelease(rel); err == nil || !strings.Contains(err.Error(), "too big") {
		t.Fatalf("want too big, got %v", err)
	}
}

func TestX6FRowsThroughTheAllowList(t *testing.T) {
	f := newTrFake(t, 200)
	rel := trRelease()
	rel.Rows = []any{map[string]any{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "path": "/a;jsessionid=S3CR3T/b?token=x", "cookie": "sid=1",
		"sessionSha": strings.Repeat("b", 64), "status": json.Number("200"), "bytes": 12.0}}
	if _, _, _, err := trReporter(t, f, true, nil).TripRelease(rel); err != nil {
		t.Fatal(err)
	}
	want := `"rows":[{"at":"2026-12-29T08:00:00.000Z","ip":"203.0.113.7","method":null,"path":"/a","status":200,"bytes":12,"userAgent":null,"user":null,"sessionSha":"` +
		strings.Repeat("b", 64) + `","provenance":"trip_buffer"}]}`
	if !bytes.HasSuffix(f.hits[0].body, []byte(want)) {
		t.Fatalf("rows: %s", f.hits[0].body)
	}
}

func trRow(kv ...any) map[string]any {
	m := map[string]any{"at": "2026-12-29T08:00:00.000Z", "ip": "203.0.113.7", "method": "GET", "path": "/admin", "status": 200.0, "bytes": 10.0,
		"userAgent": nil, "user": nil, "sessionSha": nil, "provenance": "trip_buffer"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func trSentRows(t *testing.T, f *trFake) []map[string]any {
	t.Helper()
	var b struct {
		Rows []map[string]any `json:"rows"`
	}
	if len(f.hits) != 1 {
		t.Fatalf("sent %d", len(f.hits))
	}
	if err := json.Unmarshal(f.hits[0].body, &b); err != nil {
		t.Fatal(err)
	}
	return b.Rows
}

func TestX6GOverLongStringsCutByCodePoint(t *testing.T) {
	f := newTrFake(t, 200)
	rel := trRelease()
	rel.Rows = []any{trRow("userAgent", strings.Repeat("\U0001F600", 301), "user", strings.Repeat("u", 129), "method", strings.Repeat("G", 17),
		"path", "/"+strings.Repeat("p", 600)), trRow("userAgent", strings.Repeat("u", 5000000))}
	id, dropped, _, err := trReporter(t, f, true, nil).TripRelease(rel)
	if err != nil || id != "r-1" || dropped != 0 {
		t.Fatalf("got %q %d %v", id, dropped, err)
	}
	rows := trSentRows(t, f)
	a, b := rows[0], rows[1]
	if a["userAgent"] != strings.Repeat("\U0001F600", 300) || a["user"] != strings.Repeat("u", 128) || a["method"] != strings.Repeat("G", 16) ||
		a["path"] != "/"+strings.Repeat("p", 511) || b["userAgent"] != strings.Repeat("u", 300) {
		t.Fatalf("rows: %v", rows)
	}
}

func TestX6GMalformedRowDroppedAloneAndCounted(t *testing.T) {
	f := newTrFake(t, 200)
	row := trRow()
	bads := []any{"x", nil, 7, []any{row}, trRow("sessionSha", "abc"), trRow("sessionSha", strings.Repeat("A", 64)), trRow("status", "200"), trRow("status", 1000),
		trRow("status", true), trRow("bytes", -1), trRow("bytes", 1.5), trRow("user", 5), trRow("userAgent", map[string]any{}), trRow("method", 1), trRow("path", 7),
		trRow("at", 1), trRow("at", ""), trRow("at", strings.Repeat("1", 41)), trRow("ip", ""), trRow("ip", strings.Repeat("1", 65)), trRow("provenance", "evil")}
	rel := trRelease()
	rel.Rows = append(append([]any{row}, bads...), row)
	id, dropped, _, err := trReporter(t, f, true, nil).TripRelease(rel)
	if err != nil || id != "r-1" || dropped != len(bads) {
		t.Fatalf("got %q %d %v", id, dropped, err)
	}
	rows := trSentRows(t, f)
	if len(rows) != 2 || rows[0]["path"] != "/admin" || rows[1]["method"] != "GET" {
		t.Fatalf("rows: %v", rows)
	}
}

func TestX6GTooManyRowsStillRefused(t *testing.T) {
	f := newTrFake(t, 200)
	rel := trRelease()
	rel.Rows = make([]any, 10001)
	for i := range rel.Rows {
		rel.Rows[i] = trRow()
	}
	if _, _, _, err := trReporter(t, f, true, nil).TripRelease(rel); err == nil || !strings.Contains(err.Error(), "refused before sending") {
		t.Fatalf("10001 rows: want refused, got %v", err)
	}
	if len(f.hits) != 0 {
		t.Fatalf("sent %d", len(f.hits))
	}
}

func TestX6GPathCutFromTheFirstSemicolonLikeTouchPath(t *testing.T) {
	f := newTrFake(t, 200)
	paths := []string{"/a;jsessionid=S3CR3T/b", "/a;token=x%2FS3CR3T/.env", "/a;token=x/S3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/api/v1;v=S3CR3T?q=S3CR3T"}
	rel := trRelease()
	rel.Rows = nil
	for _, p := range paths {
		rel.Rows = append(rel.Rows, trRow("path", p))
	}
	if _, _, _, err := trReporter(t, f, true, nil).TripRelease(rel); err != nil {
		t.Fatal(err)
	}
	want := []string{"/a", "/a", "/a", "/a", "/api/v1"} // W13U-x6K: decoded once, then cut (was /a/.env), as JS and Python
	for i, r := range trSentRows(t, f) {
		if r["path"] != want[i] {
			t.Fatalf("%d: %v", i, r["path"])
		}
	}
	if bytes.Contains(f.hits[0].body, []byte("S3CR3T")) {
		t.Fatalf("secret sent: %s", f.hits[0].body)
	}
}
