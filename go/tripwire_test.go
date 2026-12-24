package xdefend

// The opt-in RESPONSE TRIPWIRE on the shared vectors of conformance/tripwire-cases.json (recorded from the JS guard),
// through Middleware, plus the Go-specific edges: Content-Length kept over a real socket, fail-open, swallowed writes
// after a refusal, Hijack and Check (which has no response to scan).

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var tripCaps = map[string]bool{"flush": true} // Go's typed Options cannot express the untypedOptions cases

type tripCase struct {
	ID         string          `json:"id"`
	Mode       string          `json:"mode"`
	Tripwire   json.RawMessage `json:"tripwire"`
	FlushAfter *int            `json:"flushAfter"`
	Requires   []string        `json:"requires"`
	Response   struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Chunks  []json.RawMessage `json:"chunks"`
	} `json:"response"`
	Expect       tripExpect  `json:"expect"`
	ExpectStrict *tripExpect `json:"expectStrict"`
}

// tripExpect: a case's expected answer (expectStrict = the never-silent answer this port gives, when present)
type tripExpect struct {
	Throws        string               `json:"throws"`
	On            bool                 `json:"on"`
	Count         int                  `json:"count"`
	Status        int                  `json:"status"`
	Body          string               `json:"body"`
	Events        []map[string]*string `json:"events"`
	ContentType   string               `json:"contentType"`
	AbsentHeaders []string             `json:"absentHeaders"`
	KeptHeaders   []string             `json:"keptHeaders"`
}

type tripFile struct {
	Limits struct {
		MarkerMinLength, MarkerMaxLength, MarkerMaxCount int
		MaxScan                                          clampSpec
	} `json:"limits"`
	Request struct {
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	} `json:"request"`
	Options   []tripCase `json:"options"`
	Responses []tripCase `json:"responses"`
}

func loadTrip(t *testing.T) tripFile {
	b, err := os.ReadFile(filepath.Join("..", "conformance", "tripwire-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f tripFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func skipUnlessCaps(t *testing.T, c tripCase) {
	for _, r := range c.Requires {
		if !tripCaps[r] {
			t.Skip("needs " + r)
		}
	}
}

// toTripwire: the case's option value as Go Options (null / false = absent).
func toTripwire(t *testing.T, raw json.RawMessage) *ResponseTripwire {
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "false" {
		return nil
	}
	var v struct {
		Markers   []string `json:"markers"`
		MaxScan   *float64 `json:"maxScan"`
		OnTimeout string   `json:"onTimeout"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("typed tripwire option: %v", err)
	}
	return &ResponseTripwire{Markers: v.Markers, MaxScan: v.MaxScan, OnTimeout: v.OnTimeout}
}

func chunkBytes(t *testing.T, raw []json.RawMessage) [][]byte {
	var out [][]byte
	for _, c := range raw {
		var s string
		if json.Unmarshal(c, &s) == nil {
			out = append(out, []byte(s))
			continue
		}
		var p struct{ Pad int }
		if err := json.Unmarshal(c, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, []byte(strings.Repeat("x", p.Pad)))
	}
	return out
}

func tripServe(g *Guard, status int, headers map[string]string, chunks [][]byte, flushAfter *int, url, ua string) *http.Response {
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		for i, c := range chunks {
			_, _ = w.Write(c)
			if flushAfter != nil && *flushAfter == i {
				w.(http.Flusher).Flush()
			}
		}
	}))
	req := httptest.NewRequest("GET", url, nil)
	req.RemoteAddr = "203.0.113.5:5000"
	req.Header.Set("User-Agent", ua)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

var leakRe = regexp.MustCompile(`SECRET|CANARY|HONEY|MARKER-`)

func TestTripwireConformanceResponses(t *testing.T) {
	f := loadTrip(t)
	ua := f.Request.Headers["user-agent"]
	for _, c := range f.Responses {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			skipUnlessCaps(t, c)
			exp := c.Expect
			if c.ExpectStrict != nil {
				exp = *c.ExpectStrict
			}
			var events []Event
			mode := Observe
			if c.Mode == "block" {
				mode = Block
			}
			g := New(Options{Mode: mode, Hints: Bool(false), OnEvent: func(e Event) { events = append(events, e) }, ResponseTripwire: toTripwire(t, c.Tripwire)})
			chunks := chunkBytes(t, c.Response.Chunks)
			res := tripServe(g, c.Response.Status, c.Response.Headers, chunks, c.FlushAfter, f.Request.URL, ua)
			body, _ := io.ReadAll(res.Body)
			want := string(joinBytes(chunks))
			if exp.Body == "Forbidden" {
				want = "Forbidden"
			}
			if res.StatusCode != exp.Status || string(body) != want {
				t.Fatalf("got %d %.60q, want %d %.60q", res.StatusCode, body, exp.Status, want)
			}
			var got []string
			for _, e := range events {
				if e.Type != "response_tripwire" {
					continue
				}
				ref := "null"
				if e.HasRef || e.Ref != "" {
					ref = e.Ref
				}
				got = append(got, e.Action+"/"+ref)
				if e.RuleID != "" || e.Method != "GET" || e.Path != "/export" || e.UserAgent != ua {
					t.Fatalf("event fields: %+v", e)
				}
				if leakRe.MatchString(fmt.Sprintf("%+v", e)) {
					t.Fatalf("event leaks a marker or the query: %+v", e)
				}
			}
			var wantEv []string
			for _, e := range exp.Events {
				ref := "null"
				if e["ref"] != nil {
					ref = *e["ref"]
				}
				wantEv = append(wantEv, *e["action"]+"/"+ref)
			}
			if strings.Join(got, ",") != strings.Join(wantEv, ",") {
				t.Fatalf("events %v, want %v", got, wantEv)
			}
			if res.StatusCode == 403 {
				if ct := res.Header.Get("Content-Type"); ct != exp.ContentType {
					t.Fatalf("content-type %q", ct)
				}
				for _, k := range exp.AbsentHeaders {
					if res.Header.Get(k) != "" {
						t.Fatalf("staged header %s survived the refusal", k)
					}
				}
			} else {
				for _, k := range exp.KeptHeaders {
					if res.Header.Get(k) != c.Response.Headers[k] {
						t.Fatalf("header %s not kept", k)
					}
				}
			}
		})
	}
}

func joinBytes(cs [][]byte) []byte {
	var out []byte
	for _, c := range cs {
		out = append(out, c...)
	}
	return out
}

func TestTripwireConformanceOptions(t *testing.T) {
	f := loadTrip(t)
	for _, c := range f.Options {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			skipUnlessCaps(t, c)
			rt := toTripwire(t, c.Tripwire)
			var events []Event
			var g *Guard
			msg := func() (m string) {
				defer func() {
					if e := recover(); e != nil {
						m = toString(e)
					}
				}()
				g = New(Options{Hints: Bool(false), OnEvent: func(e Event) { events = append(events, e) }, ResponseTripwire: rt})
				return ""
			}()
			if c.Expect.Throws != "" {
				want := map[string]string{"no usable marker": "no usable marker", "onTimeout": "onTimeout"}[c.Expect.Throws]
				if want == "" || !strings.Contains(msg, want) {
					t.Fatalf("panic %q, want %q", msg, c.Expect.Throws)
				}
				return
			}
			if msg != "" {
				t.Fatalf("unexpected panic %q", msg)
			}
			var probe []string
			if rt != nil {
				probe = rt.Markers
			}
			tripServe(g, 200, nil, [][]byte{[]byte(strings.Join(probe, " "))}, nil, "/export", "x")
			n := 0
			for _, e := range events {
				if e.Type == "response_tripwire" {
					fmt.Sscan(e.Ref, &n)
				}
			}
			if (n > 0) != c.Expect.On || n != c.Expect.Count {
				t.Fatalf("on/count = %v/%d, want %v/%d", n > 0, n, c.Expect.On, c.Expect.Count)
			}
		})
	}
}

func TestTripwireLimitsMatchTheSharedFile(t *testing.T) {
	f := loadTrip(t)
	if f.Limits.MarkerMinLength != tripMarkerMin || f.Limits.MarkerMaxLength != tripMarkerMax || f.Limits.MarkerMaxCount != tripMarkerCount || f.Limits.MaxScan != tripMaxScan {
		t.Fatalf("limits drifted: %+v", f.Limits)
	}
}

const gMark = "CANARY_7f3a9b2c4d"

// over a real socket: a clean response keeps its Content-Length framing, a marker one is refused.
func TestTripwireRealServerKeepsContentLength(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	srv := httptest.NewServer(g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/leak" {
			_, _ = io.WriteString(w, `{"k":"`+gMark+`"}`)
			return
		}
		_, _ = io.WriteString(w, "hello world")
	})))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(b) != "hello world" || res.ContentLength != 11 || res.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("clean: %d %q cl=%d ct=%q", res.StatusCode, b, res.ContentLength, res.Header.Get("Content-Type"))
	}
	res, err = http.Get(srv.URL + "/leak")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 403 || string(b) != "Forbidden" {
		t.Fatalf("leak: %d %q", res.StatusCode, b)
	}
}

func TestTripwireSwallowsWritesAfterARefusalAndFailsOpen(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}, MaxScan: Num(256)}})
	rec := httptest.NewRecorder()
	g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, gMark+strings.Repeat("x", 300))
		if n, err := io.WriteString(w, "more"); n != 4 || err != nil {
			t.Errorf("a write after the refusal reports success: %d %v", n, err)
		}
	})).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 403 || rec.Body.String() != "Forbidden" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	// a panic inside the wrapper (a hostile ResponseWriter) delivers the original, OnError told
	var errs []error
	g2 := New(Options{Mode: Block, Hints: Bool(false), OnError: func(e error) { errs = append(errs, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	tw := g2.newTripWriter(httptest.NewRecorder(), Info{Method: "GET", URL: "/"})
	tw.failOpen("boom")
	if len(errs) != 1 || tw.state != twPassthrough {
		t.Fatalf("fail-open: %v %d", errs, tw.state)
	}
}

func TestTripwireCheckAndNoHijack(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	rec := httptest.NewRecorder()
	if !g.Check(rec, httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("Check lets a clean request through (it has no response to scan)")
	}
	if _, ok := any(g.newTripWriter(rec, Info{})).(http.Hijacker); ok {
		t.Fatal("no Hijack: the package holds no network code (ResponseController reaches it through Unwrap)")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a bad OnTimeout panics at New")
		}
	}()
	New(Options{ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}, OnTimeout: "later"}})
}

// the never-silent edges (fix list 2024-12-24 items 5, 7, 9 and the observe early-end item)

func tripGuard(mode Mode, evs *[]Event, errs *[]error, maxScan *float64) *Guard {
	return New(Options{Mode: mode, Hints: Bool(false), OnEvent: func(e Event) { *evs = append(*evs, e) },
		OnError: func(e error) { *errs = append(*errs, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}, MaxScan: maxScan}})
}

func actions(evs []Event) string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Action+"/"+e.Ref)
	}
	return strings.Join(out, ",")
}

func TestTripwireBlockModeHidesRangeAndAsksForIdentity(t *testing.T) {
	var evs []Event
	var errs []error
	seen := map[string]string{}
	h := func(w http.ResponseWriter, r *http.Request) {
		seen["range"], seen["if-range"], seen["ae"] = r.Header.Get("Range"), r.Header.Get("If-Range"), r.Header.Get("Accept-Encoding")
		_, _ = io.WriteString(w, "ok")
	}
	req := func() *http.Request {
		q := httptest.NewRequest("GET", "/export", nil)
		q.Header.Set("Range", "bytes=0-5")
		q.Header.Set("If-Range", `"e1"`)
		q.Header.Set("Accept-Encoding", "gzip, br")
		return q
	}
	outer := req()
	tripGuard(Block, &evs, &errs, nil).Middleware(http.HandlerFunc(h)).ServeHTTP(httptest.NewRecorder(), outer)
	if seen["range"] != "" || seen["if-range"] != "" || seen["ae"] != "identity" {
		t.Fatalf("block mode: the handler saw %v", seen)
	}
	if outer.Header.Get("Range") != "bytes=0-5" || outer.Header.Get("Accept-Encoding") != "gzip, br" {
		t.Fatal("the caller's request (what an outer compression middleware reads) must stay untouched")
	}
	tripGuard(Observe, &evs, &errs, nil).Middleware(http.HandlerFunc(h)).ServeHTTP(httptest.NewRecorder(), req())
	if seen["range"] != "bytes=0-5" || seen["ae"] != "gzip, br" {
		t.Fatalf("observe mode changes nothing the handler sees: %v", seen)
	}
}

func TestTripwireNotScannableEveryTimeWarningOnce(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, gMark)
		})).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
		if rec.Code != 200 {
			t.Fatal(rec.Code)
		}
	}
	if actions(evs) != "not_scannable/,not_scannable/,not_scannable/" || len(errs) != 1 {
		t.Fatalf("events %q, %d warnings", actions(evs), len(errs))
	}
	if FeedSeverity(evs[0]) != "info" || !strings.HasPrefix(DescribeFeedEvent(evs[0]), "Could not scan an outgoing response") {
		t.Fatal(FeedSeverity(evs[0]), DescribeFeedEvent(evs[0]))
	}
}

func TestTripwireObserveRecordsAtAFullWindowAndOnAPanic(t *testing.T) {
	var evs []Event
	var errs []error
	atWrite := -1
	tripGuard(Observe, &evs, &errs, Num(256)).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, gMark+strings.Repeat("x", 300))
		atWrite = len(evs)
		_, _ = io.WriteString(w, "tail")
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/export", nil))
	if atWrite != 1 || len(evs) != 1 {
		t.Fatalf("recorded at the full window, once: %d %d", atWrite, len(evs))
	}
	// a client disconnect surfaces as a panic (http.ErrAbortHandler) in proxies: what was delivered is still recorded
	evs = nil
	func() {
		defer func() { _ = recover() }()
		tripGuard(Observe, &evs, &errs, nil).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, gMark)
			panic(http.ErrAbortHandler)
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/export", nil))
	}()
	if actions(evs) != "observed/1" {
		t.Fatalf("panic path: %q", actions(evs))
	}
	// block mode: a panicking handler sends nothing held and records nothing
	evs = nil
	rec := httptest.NewRecorder()
	func() {
		defer func() { _ = recover() }()
		tripGuard(Block, &evs, &errs, nil).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, gMark)
			panic("app bug")
		})).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
	}()
	if rec.Body.Len() != 0 || len(evs) != 0 {
		t.Fatalf("block panic: %q %q", rec.Body.String(), actions(evs))
	}
}

func TestTripwireFeedsRows(t *testing.T) {
	for _, c := range []struct{ action, ref, sev, text string }{
		{"blocked", "2", "high", "Refused an outgoing response carrying 2 planted marker(s) (GET /export)."},
		{"observed", "1", "medium", "Recorded an outgoing response carrying 1 planted marker(s) (GET /export)."},
		{"not_scannable", "", "info", "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (GET /export)."},
	} {
		ev := Event{Type: "response_tripwire", Action: c.action, Ref: c.ref, Method: "GET", Path: "/export"}
		if FeedSeverity(ev) != c.sev || DescribeFeedEvent(ev) != c.text {
			t.Errorf("%s: %q %q", c.action, FeedSeverity(ev), DescribeFeedEvent(ev))
		}
	}
}
