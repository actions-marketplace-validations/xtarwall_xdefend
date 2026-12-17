package xdefend

// The ready-made net/http middleware, end to end with httptest (no network: requests are served in memory).

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type seen struct {
	mu    sync.Mutex
	calls int
	body  []byte
}

func (s *seen) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.calls++
		s.body = b
		s.mu.Unlock()
		_, _ = io.WriteString(w, "app")
	})
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func post(target, ctype, body string) *http.Request {
	r := httptest.NewRequest("POST", target, strings.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	return r
}

func TestMiddlewareBlockAndObserve(t *testing.T) {
	var s seen
	h := New(Options{Mode: Block, Hints: Bool(false)}).Middleware(s.handler())
	w := serve(h, httptest.NewRequest("GET", "/.env", nil))
	if w.Code != 403 || w.Body.String() != "Forbidden" || w.Header().Get("Content-Type") != "text/plain" || s.calls != 0 {
		t.Fatalf("block: %d %q %q calls %d", w.Code, w.Body.String(), w.Header().Get("Content-Type"), s.calls)
	}
	w = serve(h, httptest.NewRequest("GET", "/products?id=1", nil))
	if w.Code != 200 || w.Body.String() != "app" || s.calls != 1 {
		t.Fatalf("clean request: %d %q", w.Code, w.Body.String())
	}
	o := New(Options{Hints: Bool(false)}).Middleware(s.handler())
	if w = serve(o, httptest.NewRequest("GET", "/.env", nil)); w.Code != 200 || s.calls != 2 {
		t.Fatalf("observe lets it through: %d", w.Code)
	}
	// the raw target is read, never a decoded path: %2e%2e/%2e%2e is traversal
	if w = serve(h, httptest.NewRequest("GET", "/files?name=%2e%2e/%2e%2e/etc/passwd", nil)); w.Code != 403 {
		t.Fatalf("encoded traversal: %d", w.Code)
	}
}

func TestMiddlewareBodies(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), RateLimit: &RateLimit{Off: true}})
	var s seen
	h := g.Middleware(s.handler())
	meta := `{"url":"http://169.254.169.254/latest/meta-data/"}`
	pad := `{"pad":"` + strings.Repeat("x", 40000) + `","url":"http://[::ffff:a9fe:a9fe]/"}`
	form := "next=" + "http%3A%2F%2F169.254.169.254%2Flatest"
	cases := []struct {
		name, ctype, body string
		chunked           bool
	}{
		{"json", "application/json", meta, false},
		{"json past maxBody (padded)", "application/json; charset=utf-8", pad, false},
		{"chunked json", "application/json", pad, true},
		{"vendor json", "application/vnd.api+json", meta, false},
		{"form", "application/x-www-form-urlencoded", form, false},
		{"chunked form", "application/x-www-form-urlencoded", form, true},
		{"form, repeated key", "application/x-www-form-urlencoded", "u=ok&u=http%3A%2F%2F%5B%3A%3Affff%3Aa9fe%3Aa9fe%5D%2F", false},
		{"negative amount", "application/json", `{"amount":-5}`, false},
	}
	for _, c := range cases {
		r := post("/api/hook", c.ctype, c.body)
		if c.chunked {
			r.ContentLength = -1
		}
		if w := serve(h, r); w.Code != 403 {
			t.Errorf("%s: %d, want 403", c.name, w.Code)
		}
	}
	if s.calls != 0 {
		t.Fatalf("handler ran %d times", s.calls)
	}
	// gzip: inflated first
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	_, _ = zw.Write([]byte(pad))
	_ = zw.Close()
	r := post("/api/hook", "application/json", zb.String())
	r.Header.Set("Content-Encoding", "gzip")
	if w := serve(h, r); w.Code != 403 {
		t.Errorf("gzip json: %d", w.Code)
	}
	// a clean body reaches the handler unchanged, byte for byte
	clean := `{"name":"Ada","pad":"` + strings.Repeat("y", 70000) + `"}`
	if w := serve(h, post("/api/users", "application/json", clean)); w.Code != 200 || string(s.body) != clean {
		t.Fatalf("clean body: %d, handler got %d bytes, want %d", w.Code, len(s.body), len(clean))
	}
	// text and binary bodies are not read (as in JS: no express.json() / urlencoded() for them) and are handed on unchanged
	if w := serve(h, post("/notes", "text/plain", "see http://metadata.google.internal/")); w.Code != 200 {
		t.Fatalf("text body: %d", w.Code)
	}
	bin := "\x00\x01 169.254.169.254 \xff"
	if w := serve(h, post("/upload", "application/octet-stream", bin)); w.Code != 200 || string(s.body) != bin {
		t.Fatalf("binary body: %d", w.Code)
	}
}

func TestMiddlewareUnreadableBodies(t *testing.T) {
	var s seen
	small := Options{Mode: Block, Hints: Bool(false), MaxRead: 64 << 10}
	h := New(small).Middleware(s.handler())
	big := `{"pad":"` + strings.Repeat("x", 70<<10) + `"}`
	if w := serve(h, post("/api/x", "application/json", big)); w.Code != 413 || w.Body.String() != "Payload Too Large" {
		t.Fatalf("over MaxRead in block mode: %d %q", w.Code, w.Body.String())
	}
	r := post("/api/x", "application/json", big)
	r.ContentLength = -1
	if w := serve(h, r); w.Code != 413 {
		t.Fatalf("chunked over MaxRead in block mode: %d", w.Code)
	}
	r = post("/api/x", "application/json", "{}")
	r.Header.Set("Content-Encoding", "br")
	if w := serve(h, r); w.Code != 415 {
		t.Fatalf("unknown encoding in block mode: %d", w.Code)
	}
	small.Mode = Observe
	o := New(small).Middleware(s.handler())
	if w := serve(o, post("/api/x", "application/json", big)); w.Code != 200 || string(s.body) != big {
		t.Fatalf("observe: %d, handler got %d bytes", w.Code, len(s.body))
	}
	// inspection off: nothing is read
	off := New(Options{Mode: Block, Hints: Bool(false), InspectBody: Bool(false)}).Middleware(s.handler())
	if w := serve(off, post("/api/x", "application/json", `{"u":"http://169.254.169.254/"}`)); w.Code != 200 {
		t.Fatalf("InspectBody false: %d", w.Code)
	}
}

func TestMiddlewareSourceIPAndRateLimit(t *testing.T) {
	var s seen
	g := New(Options{Mode: Block, Hints: Bool(false), ProxyHops: 1, RateLimit: &RateLimit{Matches: Num(2)}})
	h := g.Middleware(s.handler())
	bad := func(xff string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/.git/config", nil)
		r.RemoteAddr = "10.0.0.1:5555"
		r.Header.Set("X-Forwarded-For", xff)
		return serve(h, r)
	}
	// the right-most entry is the one the proxy wrote; the left-most is the client's own and is ignored
	bad("1.1.1.1, 203.0.113.9")
	bad("2.2.2.2, 203.0.113.9")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "3.3.3.3, 203.0.113.9")
	w := serve(h, r)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" || !g.IsHeld("203.0.113.9") || g.IsHeld("10.0.0.1") {
		t.Fatalf("held source: %d retry-after %q", w.Code, w.Header().Get("Retry-After"))
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:443"
	if w := serve(New(Options{Mode: Block, Hints: Bool(false)}).Middleware(s.handler()), r); w.Code != 200 {
		t.Fatalf("v6 peer: %d", w.Code)
	}
	if got := splitHostPort("[2001:db8::1]:443"); got != "2001:db8::1" {
		t.Fatalf("splitHostPort: %q", got)
	}
}

func TestMiddlewareDecoys(t *testing.T) {
	var s seen
	d := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{"d1", "/admin-old"}}, Canaries: []Canary{{"c1", CanarySHA256("ck_live_x")}}})
	g := New(Options{Mode: Block, Hints: Bool(false), Decoys: d, BlockSeconds: Num(60)})
	h := g.Middleware(s.handler())
	r := httptest.NewRequest("GET", "/admin-old/", nil)
	r.RemoteAddr = "198.51.100.7:1000"
	if w := serve(h, r); w.Code != 404 {
		t.Fatalf("decoy route: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.7:1000"
	if w := serve(h, r); w.Code != 403 || !g.IsBlocked("198.51.100.7") {
		t.Fatalf("toucher blocked: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "/api/me", nil)
	r.RemoteAddr = "198.51.100.8:1000"
	r.Header.Set("Authorization", "Bearer ck_live_x")
	if w := serve(h, r); w.Code != 401 || w.Body.String() != "Unauthorized" {
		t.Fatalf("canary: %d", w.Code)
	}
	if d.RecordRead("missing", Info{}) {
		t.Fatal("an unknown record is no touch")
	}
}

func TestFormAndHeaders(t *testing.T) {
	f := parseForm("a=1&b=x+y&a=2&c&&%41=%7e")
	if got := jsonStringify(f); got != `{"a":["1","2"],"b":"x y","c":"","A":"~"}` {
		t.Fatalf("parseForm: %s", got)
	}
	h := http.Header{"User-Agent": {"first", "sqlmap"}, "X-Api-Key": {"a", "b"}, "Cookie": {"a=1", "b=2"}}
	n := nodeHeaders(h)
	if headerOf(n, "user-agent") != "first" || headerOf(n, "x-api-key") != "a, b" || headerOf(n, "cookie") != "a=1; b=2" {
		t.Fatalf("node headers: %v", n)
	}
	var s seen
	g := New(Options{Mode: Block, Hints: Bool(false), IPOf: func(*http.Request) string { panic("boom") }, OnError: func(error) {}})
	if w := serve(g.Middleware(s.handler()), httptest.NewRequest("GET", "/.env", nil)); w.Code != 403 {
		t.Fatalf("a panicking IPOf still checks the request: %d", w.Code)
	}
}

func TestHintOnce(t *testing.T) {
	var buf bytes.Buffer
	old := hintOut
	hintOut = &buf
	hinted.Store(false)
	defer func() { hintOut = old; hinted.Store(true) }()
	quiet := New(Options{Hints: Bool(false)})
	quiet.Decide(Info{URL: "/.env"})
	if buf.Len() != 0 {
		t.Fatalf("Hints false printed %q", buf.String())
	}
	g := New(Options{})
	g.Decide(Info{URL: "/.env"})
	g.Decide(Info{URL: "/.git/config"})
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "probe.secret-file") || !strings.Contains(out, "observe mode") || !strings.Contains(out, "Hints: xdefend.Bool(false)") {
		t.Fatalf("hint: %q", out)
	}
}

func TestConcurrentDecide(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), RateLimit: &RateLimit{Matches: Num(3)}})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				ip := fmt.Sprintf("203.0.%d.%d", i, j%7)
				g.Decide(Info{URL: "/.env", IP: ip})
				g.Decide(Info{URL: "/ok", IP: ip})
				g.IsHeld(ip)
				g.Sources()
			}
		}(i)
	}
	wg.Wait()
	if g.Sources().Held == 0 {
		t.Fatal("nothing held")
	}
}

func TestDecideFailsOpen(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, Hints: Bool(false), OnError: func(e error) { errs = append(errs, e) }})
	d := g.Decide(Info{URL: "/", Body: func() {}}) // a value encoding/json cannot encode
	if d.Respond != nil {
		t.Fatalf("got %v", d)
	}
	if d := g.Decide(Info{URL: "/x", Body: map[string]any{"u": "http://169.254.169.254/"}}); d.Rule != "ssrf.metadata-host" {
		t.Fatalf("a Go map body: %+v", d)
	}
}
