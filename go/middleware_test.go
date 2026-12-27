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
	"unicode/utf16"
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
	// a text body is read too (a Go handler decodes whatever the type says); a binary one is not, and is handed on unchanged
	if w := serve(h, post("/notes", "text/plain", `{"u":"http://169.254.169.254/latest/meta-data/"}`)); w.Code != 403 {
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
	d := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{"d1", "/admin-old"}}, Canaries: []Canary{{DecoyID: "c1", SHA256: CanarySHA256("ck_live_x")}}})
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

// Regression (review finding 1, 5, 6): every non-binary body is read, whatever its Content-Type, and block mode refuses
// what it cannot read whole.
func TestMiddlewareEveryBody(t *testing.T) {
	g := New(Options{Mode: Block, Hints: Bool(false), RateLimit: &RateLimit{Off: true}})
	var s seen
	h := g.Middleware(s.handler())
	meta := `{"url":"http://169.254.169.254/latest/meta-data/"}`
	mp := func(part string) string {
		return "--XB\r\n" + part + "\r\n--XB--\r\n"
	}
	cases := []struct{ name, ctype, body string }{
		{"text/plain json", "text/plain", meta},
		{"no content type", "", meta},
		{"text/json", "text/json", meta},
		{"xml", "application/xml", "<a>http://169.254.169.254/latest/meta-data/</a>"},
		{"json under a binary type", "image/png", "  " + meta},
		{"json after 100 spaces under a binary type", "image/png", strings.Repeat(" ", 100) + meta},
		{"json under a form type", "application/x-www-form-urlencoded", `{"amount":-5}`},
		{"multipart field", "multipart/form-data; boundary=XB",
			mp("Content-Disposition: form-data; name=\"url\"\r\n\r\nhttp://169.254.169.254/latest/meta-data/")},
		{"multipart quoted-printable", "multipart/form-data; boundary=XB",
			mp("Content-Disposition: form-data; name=\"url\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhttp=3A//169.254.169.254/latest/meta-data/")},
		{"multipart text file", "multipart/form-data; boundary=XB",
			mp("Content-Disposition: form-data; name=\"f\"; filename=\"a.json\"\r\nContent-Type: application/json\r\n\r\n" + meta)},
	}
	for _, c := range cases {
		r := post("/api/hook", c.ctype, c.body)
		if c.ctype == "" {
			r.Header.Del("Content-Type")
		}
		if w := serve(h, r); w.Code != 403 {
			t.Errorf("%s: %d, want 403", c.name, w.Code)
		}
	}
	if s.calls != 0 {
		t.Fatalf("handler ran %d times", s.calls)
	}
	// binary bodies (and a binary file part) are not read, and reach the handler unchanged
	png := "\x89PNG\r\n\x1a\n http://169.254.169.254/latest/meta-data/"
	if w := serve(h, post("/upload", "image/png", png)); w.Code != 200 || string(s.body) != png {
		t.Fatalf("png: %d", w.Code)
	}
	file := mp("Content-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" + png)
	if w := serve(h, post("/upload", "multipart/form-data; boundary=XB", file)); w.Code != 200 || string(s.body) != file {
		t.Fatalf("binary file part: %d", w.Code)
	}
	// past MaxRead: 413 for a text body too (padding, then the payload)
	small := New(Options{Mode: Block, Hints: Bool(false), MaxRead: 64 << 10}).Middleware(s.handler())
	padded := strings.Repeat("x", 70<<10) + " http://169.254.169.254/latest/meta-data/"
	for _, ct := range []string{"text/plain", "", "multipart/form-data; boundary=XB"} {
		body := padded
		if strings.HasPrefix(ct, "multipart/") {
			body = mp("Content-Disposition: form-data; name=\"note\"\r\n\r\n" + padded)
		}
		r := post("/notes", ct, body)
		if w := serve(small, r); w.Code != 413 {
			t.Errorf("%q over MaxRead: %d, want 413", ct, w.Code)
		}
		r = post("/notes", ct, body)
		r.ContentLength = -1
		if w := serve(small, r); w.Code != 413 {
			t.Errorf("chunked %q over MaxRead: %d, want 413", ct, w.Code)
		}
	}
	// an unknown content encoding: 415 for every body that is read
	for _, ct := range []string{"text/plain", "", "application/xml"} {
		r := post("/notes", ct, "x")
		r.Header.Set("Content-Encoding", "br")
		if w := serve(h, r); w.Code != 415 {
			t.Errorf("%q in br: %d, want 415", ct, w.Code)
		}
	}
}

func utf16le(s string, bom bool) string {
	var b []byte
	if bom {
		b = append(b, 0xff, 0xfe)
	}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

// UTF-16 / UTF-32 bodies (a BOM, or the NUL pattern of JSON text, as Python's json.loads(bytes) reads them) are
// decoded and inspected like any other text: a clean one passes, an attack in one is answered 403.
func TestMiddlewareWideBodies(t *testing.T) {
	var s seen
	g := New(Options{Mode: Block, Hints: Bool(false)})
	h := g.Middleware(s.handler())
	meta := `{"url":"http://169.254.169.254/latest/meta-data/"}`
	utf32be := "\x00\x00\x00{\x00\x00\x00}"
	clean := `{"name":"Ada"}`
	for name, body := range map[string]string{"utf-16le bom": utf16le(clean, true), "utf-16le": utf16le(clean, false),
		"utf-16be bom": "\xfe\xff\x00{\x00}", "utf-32be": utf32be} {
		if w := serve(h, post("/api/x", "application/json", body)); w.Code != 200 || string(s.body) != body {
			t.Errorf("%s: %d, want 200 and the body unchanged", name, w.Code)
		}
	}
	if w := serve(h, post("/api/x", "image/png", utf16le(clean, true))); w.Code != 200 {
		t.Errorf("clean utf-16 under a binary type: %d, want 200", w.Code)
	}
	calls := s.calls
	for name, body := range map[string]string{"utf-16le": utf16le(meta, false), "utf-16le bom": utf16le(meta, true)} {
		for _, ct := range []string{"application/json", "image/png", "text/plain"} {
			if w := serve(h, post("/api/x", ct, body)); w.Code != 403 {
				t.Errorf("%s attack under %s: %d, want 403", name, ct, w.Code)
			}
		}
	}
	if s.calls != calls {
		t.Fatalf("the handler ran for an attack")
	}
	o := New(Options{Hints: Bool(false)})
	info, unread := o.InfoFrom(post("/api/x", "application/json", utf16le(meta, false)))
	if d := o.Decide(info); unread != "" || d.Rule == "" || !strings.Contains(fmt.Sprint(info.Body), "169.254.169.254") {
		t.Fatalf("observe: %q %q %v", unread, d.Rule, info.Body)
	}
}

// Regression (review findings 2, 3): an absolute-form target is checked as the path and query the handler gets, even
// for a host the WHATWG parser rejects, and the scheme in any case.
func TestMiddlewareAbsoluteTargets(t *testing.T) {
	var s seen
	d := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{"d1", "/admin-old"}}})
	h := New(Options{Mode: Block, Hints: Bool(false), Decoys: d, RateLimit: &RateLimit{Off: true}}).Middleware(s.handler())
	for _, target := range []string{"http://1.2.3.4.5/.env", "http://1.2.3.4.5/x?next=http://169.254.169.254/latest/meta-data/",
		"http://[fe80::1%25en0]/.env", "http://a<b/.env", "http://a<b/x?next=http://169.254.169.254/latest/meta-data/",
		"HTTP://h.test/.env", "https://h.test/%2e%2e/%2e%2e/etc/passwd"} {
		if w := serve(h, httptest.NewRequest("GET", target, nil)); w.Code != 403 {
			t.Errorf("%s: %d, want 403", target, w.Code)
		}
	}
	for i, target := range []string{"http://1.2.3.4.5/admin-old", "HTTP://h.test/admin-old", "http://a<b/admin-old?x=1"} {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", i+1) // a decoy touch blocks its source
		if w := serve(h, r); w.Code != 404 {
			t.Errorf("decoy %s: %d, want 404", target, w.Code)
		}
	}
	if s.calls != 0 {
		t.Fatalf("handler ran %d times", s.calls)
	}
	for in, want := range map[string]string{"http://1.2.3.4.5/a%2fb?x=1": "/a%2fb?x=1", "http://h": "/", "http://h?q": "/?q",
		"/p?q=1": "/p?q=1", "*": "*"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RequestURI = in
		if in == "*" {
			r.Method = "OPTIONS"
		} else {
			r = httptest.NewRequest("GET", in, nil)
		}
		if got := requestTarget(r); got != want {
			t.Errorf("requestTarget(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"HTTP://h/admin-old": "/admin-old", "http://1.2.3.4.5/admin-old?x": "/admin-old",
		"http://a<b/admin-old#f": "/admin-old", "http://h?x/y": "/", "https://h.test/a?b": "/a"} {
		if got := pathOnly(in); got != want {
			t.Errorf("pathOnly(%q) = %q, want %q", in, got, want)
		}
	}
}

// Regression (review finding 4): a canary in any value of a repeated credential header is found.
func TestMiddlewareRepeatedCanaryHeader(t *testing.T) {
	var s seen
	d := NewDecoys(DecoyOptions{Canaries: []Canary{{DecoyID: "c1", SHA256: CanarySHA256("ck_live_x")}}})
	h := New(Options{Mode: Block, Hints: Bool(false), Decoys: d}).Middleware(s.handler())
	for i, vals := range [][]string{{"ck_live_x", "x"}, {"x", "ck_live_x"}, {"Bearer ck_live_x", "Bearer y"}} {
		r := httptest.NewRequest("GET", "/api/me", nil)
		r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", i+1) // a decoy touch blocks its source
		for _, v := range vals {
			r.Header.Add("X-Api-Key", v)
			r.Header.Add("Authorization", v)
		}
		if w := serve(h, r); w.Code != 401 {
			t.Errorf("%v: %d, want 401", vals, w.Code)
		}
	}
	// the joined form is still read when only Headers is given
	if hit := d.Inspect(Info{URL: "/", Headers: http.Header{"x-api-key": {"ck_live_x"}}}); hit == nil || hit.Kind != "canary" {
		t.Fatalf("joined: %+v", hit)
	}
}

// Regression (review finding 7): a full decoy block table drops the blocks that end soonest; it is never wiped, and a
// source is keyed as Guard keys it (an IPv6 /64).
func TestDecoyBlockTable(t *testing.T) {
	now := 0.0
	d := NewDecoys(DecoyOptions{BlockSeconds: 600, Now: func() float64 { return now }})
	max := spec.Decoys.BlockTableMax
	d.Report("d", Info{IP: "198.51.100.1"})
	last := ""
	for i := 0; i < max+50; i++ {
		now++
		last = fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		d.Report("d", Info{IP: last})
	}
	if len(d.blocked) > max || len(d.blocked) < max-1 {
		t.Fatalf("table size %d, max %d", len(d.blocked), max)
	}
	if d.IsBlocked("198.51.100.1") || !d.IsBlocked(last) || !d.IsBlocked("10.0.0.200") {
		t.Fatalf("the soonest-ending blocks go first, the rest stay")
	}
	d2 := NewDecoys(DecoyOptions{BlockSeconds: 600})
	d2.Report("d", Info{IP: "2001:db8::1"})
	if !d2.IsBlocked("2001:db8::2") || d2.IsBlocked("2001:db9::1") {
		t.Fatal("an IPv6 source is its /64")
	}
}
