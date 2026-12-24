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
	Expect struct {
		Throws        string               `json:"throws"`
		On            bool                 `json:"on"`
		Count         int                  `json:"count"`
		Status        int                  `json:"status"`
		Body          string               `json:"body"`
		Events        []map[string]*string `json:"events"`
		ContentType   string               `json:"contentType"`
		AbsentHeaders []string             `json:"absentHeaders"`
		KeptHeaders   []string             `json:"keptHeaders"`
	} `json:"expect"`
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
			if c.Expect.Body == "Forbidden" {
				want = "Forbidden"
			}
			if res.StatusCode != c.Expect.Status || string(body) != want {
				t.Fatalf("got %d %.60q, want %d %.60q", res.StatusCode, body, c.Expect.Status, want)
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
			var exp []string
			for _, e := range c.Expect.Events {
				ref := "null"
				if e["ref"] != nil {
					ref = *e["ref"]
				}
				exp = append(exp, *e["action"]+"/"+ref)
			}
			if strings.Join(got, ",") != strings.Join(exp, ",") {
				t.Fatalf("events %v, want %v", got, exp)
			}
			if res.StatusCode == 403 {
				if ct := res.Header.Get("Content-Type"); ct != c.Expect.ContentType {
					t.Fatalf("content-type %q", ct)
				}
				for _, k := range c.Expect.AbsentHeaders {
					if res.Header.Get(k) != "" {
						t.Fatalf("staged header %s survived the refusal", k)
					}
				}
			} else {
				for _, k := range c.Expect.KeptHeaders {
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

func TestTripwireCheckAndHijackStepAside(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}}})
	rec := httptest.NewRecorder()
	if !g.Check(rec, httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("Check lets a clean request through (it has no response to scan)")
	}
	tw := g.newTripWriter(httptest.NewRecorder(), Info{Method: "GET", URL: "/"})
	if _, _, err := tw.Hijack(); err != http.ErrNotSupported {
		t.Fatalf("a writer that cannot hijack says so: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("a bad OnTimeout panics at New")
		}
	}()
	New(Options{ResponseTripwire: &ResponseTripwire{Markers: []string{gMark}, OnTimeout: "later"}})
}
