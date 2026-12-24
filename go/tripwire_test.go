package xdefend

// The opt-in RESPONSE TRIPWIRE on the shared vectors of conformance/tripwire-cases.json (recorded from the JS guard),
// through Middleware, plus the Go-specific edges: Content-Length kept over a real socket, fail-open, swallowed writes
// after a refusal, Hijack and Check (which has no response to scan).

import (
	"encoding/hex"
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
	"unicode/utf16"
)

// Go scans in the declared charset and flags a clean 206 / Content-Range body; its typed Options cannot express the
// untypedOptions cases. An unknown requirement is skipped (never a load failure).
var tripCaps = map[string]bool{"flush": true, "charset": true, "partial": true, "bom": true, "offload": true} // bom, offload: tripwire_rf2_test.go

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
		var p struct {
			Pad *int
			Hex *string
		}
		if err := json.Unmarshal(c, &p); err != nil {
			t.Fatal(err)
		}
		switch {
		case p.Pad != nil:
			out = append(out, []byte(strings.Repeat("x", *p.Pad)))
		case p.Hex != nil:
			b, err := hex.DecodeString(*p.Hex)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		default:
			return nil // a chunk type this runner does not know: the caller skips the case
		}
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
			if chunks == nil && len(c.Response.Chunks) > 0 {
				t.Skip("unknown chunk type")
			}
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
				if (e.Action == "not_scannable") != (e.Reason != "") {
					t.Fatalf("reason %q on a %s event", e.Reason, e.Action)
				}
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
		seen["accept-charset"], seen["accept"] = r.Header.Get("Accept-Charset"), r.Header.Get("Accept")
		_, _ = io.WriteString(w, "ok")
	}
	req := func() *http.Request {
		q := httptest.NewRequest("GET", "/export", nil)
		q.Header.Set("Range", "bytes=0-5")
		q.Header.Set("If-Range", `"e1"`)
		q.Header.Set("Accept-Encoding", "gzip, br")
		q.Header.Set("Accept-Charset", "utf-16")
		q.Header.Set("Accept", "text/html;charset=UTF-16;q=0.9, */*")
		return q
	}
	outer := req()
	tripGuard(Block, &evs, &errs, nil).Middleware(http.HandlerFunc(h)).ServeHTTP(httptest.NewRecorder(), outer)
	if seen["range"] != "" || seen["if-range"] != "" || seen["ae"] != "identity" || seen["accept-charset"] != "" || seen["accept"] != "text/html;q=0.9, */*" {
		t.Fatalf("block mode: the handler saw %v", seen)
	}
	if outer.Header.Get("Range") != "bytes=0-5" || outer.Header.Get("Accept-Encoding") != "gzip, br" {
		t.Fatal("the caller's request (what an outer compression middleware reads) must stay untouched")
	}
	tripGuard(Observe, &evs, &errs, nil).Middleware(http.HandlerFunc(h)).ServeHTTP(httptest.NewRecorder(), req())
	if seen["range"] != "bytes=0-5" || seen["ae"] != "gzip, br" || seen["accept-charset"] != "utf-16" {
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
	if FeedSeverity(evs[0]) != "info" || !strings.HasPrefix(DescribeFeedEvent(evs[0]), "Delivered a compressed (Content-Encoding) outgoing response unscanned") {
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

// ---- the large-write residual, item 12 (charsets) and item 15 (multipart temp files) ----------------------------------

// sizes records each Write the server's writer receives
type sizes struct {
	*httptest.ResponseRecorder
	writes []int
}

func (s *sizes) Write(p []byte) (int, error) {
	s.writes = append(s.writes, len(p))
	return s.ResponseRecorder.Write(p)
}

func TestTripwireOneLargeWriteIsNeverHeldPastMaxScan(t *testing.T) {
	var evs []Event
	var errs []error
	rec := &sizes{ResponseRecorder: httptest.NewRecorder()}
	big := []byte(strings.Repeat("x", 10000))
	tripGuard(Block, &evs, &errs, Num(256)).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(make([]byte, 200))
		if n, err := w.Write(big); n != len(big) || err != nil {
			t.Errorf("the big write reports %d %v", n, err)
		}
	})).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
	if rec.Code != 200 || rec.Body.Len() != 10200 || fmt.Sprint(rec.writes) != "[200 56 9944]" || len(evs) != 0 {
		t.Fatalf("%d len=%d writes=%v events=%s", rec.Code, rec.Body.Len(), rec.writes, actions(evs))
	}
	// a marker inside the window of one large write is still refused
	marked := []byte(strings.Repeat("x", 10000))
	copy(marked[100:], gMark)
	rec2 := httptest.NewRecorder()
	tripGuard(Block, &evs, &errs, Num(256)).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(marked)
	})).ServeHTTP(rec2, httptest.NewRequest("GET", "/export", nil))
	if rec2.Code != 403 || rec2.Body.String() != "Forbidden" || actions(evs) != "blocked/1" {
		t.Fatalf("%d %q %s", rec2.Code, rec2.Body.String(), actions(evs))
	}
}

func encodeUTF16(s string, bigEndian, bom bool) []byte {
	var out []byte
	u := utf16.Encode([]rune(s))
	if bom {
		u = append([]uint16{0xFEFF}, u...)
	}
	for _, c := range u {
		if bigEndian {
			out = append(out, byte(c>>8), byte(c))
		} else {
			out = append(out, byte(c), byte(c>>8))
		}
	}
	return out
}

func encodeUTF32LE(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
	}
	return out
}

func TestTripwireScansTheResponseCharset(t *testing.T) {
	body := `{"k":"` + gMark + `"}`
	cases := []struct {
		ct   string
		body []byte
	}{
		{"text/plain; charset=utf-16le", encodeUTF16(body, false, false)},
		{"text/plain; charset=UTF-16BE", encodeUTF16(body, true, false)},
		{"text/plain; charset=utf-16", encodeUTF16(body, true, false)},
		{"text/plain; charset=utf-16", encodeUTF16(body, false, true)},
		{"application/json; charset=\"utf-32le\"", encodeUTF32LE(body)},
		{"text/plain", encodeUTF16(body, false, true)}, // a byte-order mark alone
	}
	for _, c := range cases {
		var evs []Event
		var errs []error
		rec := httptest.NewRecorder()
		tripGuard(Block, &evs, &errs, nil).Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", c.ct)
			_, _ = w.Write(c.body)
		})).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
		if rec.Code != 403 || actions(evs) != "blocked/1" {
			t.Errorf("%s: %d %s", c.ct, rec.Code, actions(evs))
		}
	}
	// single-byte charsets: a non-ASCII marker in ISO-8859-1 and windows-1252 bytes
	for _, c := range []struct {
		ct, marker string
		body       []byte
	}{
		{"text/html; charset=ISO-8859-1", "CANARY_\u00e9t\u00e9_42", []byte("x CANARY_\xe9t\xe9_42 x")},
		{"text/html; charset=windows-1252", "CANARY_\u20ac_4242", []byte("x CANARY_\x80_4242 x")},
	} {
		var evs []Event
		g := New(Options{Mode: Observe, Hints: Bool(false), OnEvent: func(e Event) { evs = append(evs, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{c.marker}}})
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", c.ct)
			_, _ = w.Write(c.body)
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/export", nil))
		if actions(evs) != "observed/1" {
			t.Errorf("%s: %s", c.ct, actions(evs))
		}
	}
	// a charset this package cannot decode: delivered with a not_scannable event; the UTF-8 scan still refuses
	var evs []Event
	var errs []error
	rec := httptest.NewRecorder()
	h := func(text string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=x-no-such-charset")
			_, _ = io.WriteString(w, text)
		})
	}
	tripGuard(Block, &evs, &errs, nil).Middleware(h("hello")).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
	if rec.Code != 200 || rec.Body.String() != "hello" || actions(evs) != "not_scannable/" {
		t.Fatalf("unknown charset: %d %q %s", rec.Code, rec.Body.String(), actions(evs))
	}
	evs = nil
	rec = httptest.NewRecorder()
	tripGuard(Block, &evs, &errs, nil).Middleware(h(gMark)).ServeHTTP(rec, httptest.NewRequest("GET", "/export", nil))
	if rec.Code != 403 || actions(evs) != "blocked/1" {
		t.Fatalf("unknown charset, ASCII marker: %d %s", rec.Code, actions(evs))
	}
}

// item 15: a multipart form the block-mode handler parses on its (cloned) request leaves no temp file behind
func TestTripwireBlockModeRemovesMultipartTempFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	for _, panics := range []bool{false, true} {
		g := New(Options{Mode: Block, Hints: Bool(false), ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
		parsed := make(chan bool, 1)
		srv := httptest.NewServer(g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			err := r.ParseMultipartForm(1024) // the file part is over maxMemory: it goes to a multipart-* temp file
			onDisk := false
			if err == nil && r.MultipartForm != nil {
				for _, fhs := range r.MultipartForm.File {
					for _, fh := range fhs {
						if f, e := fh.Open(); e == nil {
							_, onDisk = f.(*os.File)
							f.Close()
						}
					}
				}
			}
			parsed <- onDisk
			if panics {
				panic(http.ErrAbortHandler)
			}
			_, _ = io.WriteString(w, "stored")
		})))
		var body strings.Builder
		body.WriteString("--BOUNDARY\r\nContent-Disposition: form-data; name=\"f\"; filename=\"notes.txt\"\r\nContent-Type: text/plain\r\n\r\n")
		body.WriteString(strings.Repeat("plain words ", 6000))
		body.WriteString("\r\n--BOUNDARY--\r\n")
		req, _ := http.NewRequest("POST", srv.URL+"/upload", strings.NewReader(body.String()))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=BOUNDARY")
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		srv.Close() // the server's own cleanup has run once Close returns
		select {
		case onDisk := <-parsed:
			if !onDisk {
				t.Fatalf("panics=%v: the upload was not spooled to disk, the test proves nothing", panics)
			}
		default:
			t.Fatalf("panics=%v: the handler did not run (%v)", panics, err)
		}
		left, _ := filepath.Glob(filepath.Join(dir, "multipart-*"))
		if len(left) != 0 {
			t.Fatalf("panics=%v: multipart temp files left behind: %v", panics, left)
		}
	}
}

// outerCE stands for compression mounted OUTSIDE the guard: it sets Content-Encoding on the shared header map when the
// head leaves (its WriteHeader, or a Flush before any write), as gzip wrappers do, without touching the bytes here.
type outerCE struct {
	*httptest.ResponseRecorder
	wrote bool
}

func (o *outerCE) WriteHeader(code int) {
	if !o.wrote && code >= 200 {
		o.wrote = true
		o.Header().Set("Content-Encoding", "gzip")
	}
	o.ResponseRecorder.WriteHeader(code)
}

func (o *outerCE) Write(p []byte) (int, error) {
	if !o.wrote {
		o.WriteHeader(200)
	}
	return o.ResponseRecorder.Write(p)
}

func (o *outerCE) Flush() {
	if !o.wrote {
		o.WriteHeader(200)
	}
	o.ResponseRecorder.Flush()
}

// FIN-C item 1: in observe mode an outer wrapper that sets Content-Encoding at WriteHeader / Flush must not make the
// guard's plaintext body look encoded (the encoding is read from the app's headers before the head leaves the guard).
func TestTripwireObserveOuterEncodingAtWriteHeaderOrFlush(t *testing.T) {
	for _, viaFlush := range []bool{false, true} {
		var events []Event
		g := New(Options{Mode: Observe, Hints: Bool(false), OnEvent: func(e Event) { events = append(events, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
		out := &outerCE{ResponseRecorder: httptest.NewRecorder()}
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if viaFlush {
				w.(http.Flusher).Flush()
			} else {
				w.WriteHeader(200)
			}
			_, _ = io.WriteString(w, `{"k":"`+gMark+`"}`)
		})).ServeHTTP(out, httptest.NewRequest("GET", "/export", nil))
		if len(events) != 1 || events[0].Action != "observed" || events[0].Ref != "1" {
			t.Fatalf("viaFlush=%v: events %+v, want one observed/1", viaFlush, events)
		}
	}
	// the app's OWN Content-Encoding (set before WriteHeader) is still not scanned: one not_scannable "encoding"
	var events []Event
	g := New(Options{Mode: Observe, Hints: Bool(false), OnEvent: func(e Event) { events = append(events, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		w.WriteHeader(200)
		_, _ = w.Write([]byte{1, 2, 3})
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/export", nil))
	if len(events) != 1 || events[0].Action != "not_scannable" || events[0].Reason != "encoding" {
		t.Fatalf("app-encoded: %+v", events)
	}
}

// FIN-C item 4: a clean 206 (or a Content-Range body) is flagged not_scannable "partial" in both modes; OnError is
// warned once per guard per reason.
func TestTripwirePartialAndReasonWarnings(t *testing.T) {
	var events []Event
	var errs []error
	g := New(Options{Mode: Observe, Hints: Bool(false), OnError: func(e error) { errs = append(errs, e) }, OnEvent: func(e Event) { events = append(events, e) }, ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	serve := func(status int, ct, cr string) {
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			if cr != "" {
				w.Header().Set("Content-Range", cr)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "0123456789")
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/export", nil))
	}
	serve(206, "", "")                           // partial by status
	serve(200, "", "bytes 0-9/100")              // partial by Content-Range
	serve(206, "text/plain; charset=x-nope", "") // undecodable charset wins over partial (as guard.js)
	serve(200, "text/plain; charset=utf-8", "")  // a whole clean body: no event
	var got []string
	for _, e := range events {
		got = append(got, e.Action+":"+e.Reason)
	}
	if strings.Join(got, ",") != "not_scannable:partial,not_scannable:partial,not_scannable:charset" {
		t.Fatalf("events %v", got)
	}
	if d := DescribeFeedEvent(events[0]); !strings.Contains(d, "partial (206)") {
		t.Fatalf("describe: %s", d)
	}
	if d := DescribeFeedEvent(events[2]); !strings.Contains(d, "charset the guard cannot decode") {
		t.Fatalf("describe: %s", d)
	}
	if len(errs) != 2 {
		t.Fatalf("want one warning per reason (2), got %d: %v", len(errs), errs)
	}
}
