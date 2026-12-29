package console

// The OTLP/HTTP logs and syslog RFC 5424 exporters (the Go port of console/exporters.js): local fake endpoints only.

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xdefend "github.com/xtarwall/xdefend/go"
)

func expEvent() xdefend.Event {
	exp := 1767000600000.0
	return xdefend.Event{Type: "response", Action: "identity_quarantine", Method: "GET", Path: "/admin", IP: "203.0.113.9",
		UserAgent: "SECRET-UA", Timestamp: 1767000000000, Expires: &exp, Identity: &xdefend.AvadIdentity{Kind: "session", Hash: strings.Repeat("a", 64)}}
}

type errSink struct {
	mu  sync.Mutex
	all []string
}

func (e *errSink) add(err error) { e.mu.Lock(); e.all = append(e.all, err.Error()); e.mu.Unlock() }
func (e *errSink) text() string  { e.mu.Lock(); defer e.mu.Unlock(); return strings.Join(e.all, "\n") }

// the same record gives the same bytes as console/test/exporters.test.js (and the Python test_syslog_format_is_the_javascript_one)
func TestSyslogFormatIsTheJavaScriptOne(t *testing.T) {
	m := FormatSyslog(Record{TS: 1767000000000, Sev: "high", Msg: "line\nbreak", Fields: []Field{{"type", "response"}, {"path", `/a"b]c\`}, {"identity.hash", strings.Repeat("a", 64)}}},
		SyslogFormat{Hostname: "web-1", ProcID: "42"})
	want := `<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type="response" path="/a\"b\]c\\" identity.hash="` + strings.Repeat("a", 64) + "\"] \uFEFFlinebreak"
	if m != want {
		t.Fatalf("got  %q\nwant %q", m, want)
	}
	// no fields: "-" structured data; control, C1 and bidi characters never reach the message; SD names are made safe
	if g := FormatSyslog(Record{TS: 0, Sev: "nope", Msg: "a\u202eb\u0085c"}, SyslogFormat{}); g != "<109>1 1970-01-01T00:00:00.000Z - xdefend - event - \uFEFFabc" {
		t.Fatalf("got %q", g)
	}
	if g := FormatSyslog(Record{TS: 0, Sev: "low", Fields: []Field{{"a=b c]\"", "x"}, {"n", 1.5}, {"z", 0.0}, {"skip", []int{1}}}}, SyslogFormat{}); !strings.Contains(g, `[xdefend@32473 a_b_c__="x" n="1.5" z="0"]`) {
		t.Fatalf("got %q", g)
	}
	// a cut through a surrogate pair is U+FFFD, as JavaScript's slice + UTF-8 encoding gives
	if g := inert(strings.Repeat("a", 2047)+"\U0001F600", 2048); g != strings.Repeat("a", 2047)+"\uFFFD" {
		t.Fatalf("got %q", g[2040:])
	}
}

func TestOtlpPostsOtlpJSONWithAllowListedFields(t *testing.T) {
	type hit struct {
		path, auth, ctype string
		body              map[string]any
	}
	var mu sync.Mutex
	var got []hit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		got = append(got, hit{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), m})
		mu.Unlock()
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	x, err := NewOtlpLogExporter(OtlpOptions{Endpoint: srv.URL + "/v1/logs", Headers: map[string]string{"Authorization": "Bearer TOKEN-1"}, ServiceName: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	if !x.Push(expEvent()) {
		t.Fatal("push refused")
	}
	x.Flush()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].path != "/v1/logs" || got[0].auth != "Bearer TOKEN-1" || got[0].ctype != "application/json" {
		t.Fatalf("got %+v", got)
	}
	rl := got[0].body["resourceLogs"].([]any)[0].(map[string]any)
	if a, _ := json.Marshal(rl["resource"]); string(a) != `{"attributes":[{"key":"service.name","value":{"stringValue":"shop"}}]}` {
		t.Fatalf("resource %s", a)
	}
	rec := rl["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	if rec["timeUnixNano"] != "1767000000000000000" || rec["severityNumber"] != 17.0 || rec["severityText"] != "ERROR" {
		t.Fatalf("record %+v", rec)
	}
	keys := []string{}
	for _, a := range rec["attributes"].([]any) {
		keys = append(keys, a.(map[string]any)["key"].(string))
	}
	if strings.Join(keys, ",") != "xdefend.type,xdefend.action,xdefend.method,xdefend.path,xdefend.ip,xdefend.timestamp,xdefend.expires,xdefend.identity.hash" {
		t.Fatalf("keys %v", keys)
	}
	if b, _ := json.Marshal(got[0].body); strings.Contains(string(b), "SECRET") {
		t.Fatal("a field outside the allow-list was sent")
	}
	if s := x.Stats(); s != (ExporterStats{Sent: 1}) {
		t.Fatalf("stats %+v", s)
	}
}

func TestOtlpHTTPSOnlyNoCredentialsNoCRLFHeaders(t *testing.T) {
	for _, bad := range []string{"http://collector.example/v1/logs", "http://localhost.evil.com/v1/logs", "https://u:p@collector.example/v1/logs", "not a url", "ftp://127.0.0.1/x", "https:///nohost"} {
		if _, err := NewOtlpLogExporter(OtlpOptions{Endpoint: bad}); err == nil || !strings.HasPrefix(err.Error(), "otlp exporter") {
			t.Errorf("%s: %v", bad, err)
		}
	}
	if _, err := NewOtlpLogExporter(OtlpOptions{Endpoint: "https://c.example/v1/logs", Headers: map[string]string{"x-k": "a\r\nInjected: 1"}}); err == nil || !strings.Contains(err.Error(), "not a valid header") {
		t.Errorf("CR/LF header: %v", err)
	}
	for _, ok := range []string{"https://c.example/v1/logs", "http://LOCALHOST:4318/v1/logs", "http://[::1]:4318/v1/logs"} {
		x, err := NewOtlpLogExporter(OtlpOptions{Endpoint: ok})
		if err != nil {
			t.Errorf("%s: %v", ok, err)
			continue
		}
		x.Close()
	}
}

func TestOtlpRedirectNeverFollowedErrorsNameTheHostOnly(t *testing.T) {
	var other int
	var mu sync.Mutex
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); other++; mu.Unlock() }))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	errs := &errSink{}
	x, err := NewOtlpLogExporter(OtlpOptions{Endpoint: srv.URL + "/v1/logs?token=QSECRET", Headers: map[string]string{"authorization": "Bearer HSECRET"}, ExporterOptions: ExporterOptions{OnError: errs.add}})
	if err != nil {
		t.Fatal(err)
	}
	x.Push(expEvent())
	x.Flush()
	x.Close()
	mu.Lock()
	defer mu.Unlock()
	msg := errs.text()
	if other != 0 || !strings.Contains(msg, "HTTP 307 from 127.0.0.1:") || strings.Contains(msg, "SECRET") || strings.Contains(msg, "/v1/logs") {
		t.Fatalf("other=%d errors=%q", other, msg)
	}
	if s := x.Stats(); s.Failed != 1 || s.Sent != 0 {
		t.Fatalf("stats %+v", s)
	}
	// a dead collector: the batch is dropped, the error names the host only
	dead := &errSink{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	y, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: "http://" + addr + "/v1/logs?k=QSECRET", ExporterOptions: ExporterOptions{OnError: dead.add}})
	y.Push(expEvent())
	y.Close()
	if m := dead.text(); !strings.Contains(m, "request to "+addr+" failed") || strings.Contains(m, "SECRET") {
		t.Fatalf("errors %q", m)
	}
}

func TestBoundedQueueDropsAndPushNeverWaits(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)
	errs := &errSink{}
	x, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: srv.URL, ExporterOptions: ExporterOptions{MaxQueue: 2, BatchSize: 1, Timeout: 2 * time.Second, OnError: errs.add}})
	start := time.Now()
	ok := 0
	for i := 0; i < 50; i++ {
		if x.Push(expEvent()) {
			ok++
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("push waited %v", d)
	}
	if ok > 3 { // two queued plus at most one already taken by the sender
		t.Fatalf("%d accepted with maxQueue 2", ok)
	}
	if n := strings.Count(errs.text(), "queue full (2)"); n != 1 {
		t.Fatalf("queue-full told %d times: %q", n, errs.text())
	}
	if s := x.Stats(); s.Dropped < 47 {
		t.Fatalf("stats %+v", s)
	}
}

func TestOtlpTLSIsVerifiedAndRootCAsTrustAPrivateCA(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); hits++; mu.Unlock() }))
	defer srv.Close()
	errs := &errSink{}
	x, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: srv.URL + "/v1/logs", ExporterOptions: ExporterOptions{OnError: errs.add}})
	x.Push(expEvent())
	x.Close()
	if s := x.Stats(); s.Failed != 1 || !strings.Contains(errs.text(), "request to 127.0.0.1:") {
		t.Fatalf("unknown certificate accepted: %+v %q", s, errs.text())
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	y, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: srv.URL + "/v1/logs", RootCAs: pool})
	y.Push(expEvent())
	y.Close()
	mu.Lock()
	defer mu.Unlock()
	if s := y.Stats(); s.Sent != 1 || hits != 1 {
		t.Fatalf("private CA: %+v hits %d", s, hits)
	}
}

// HTTP(S)_PROXY never widens egress: the request goes to the endpoint (here: nowhere), never to the proxy
func TestOtlpIgnoresEnvironmentProxies(t *testing.T) {
	var mu sync.Mutex
	proxied := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); proxied++; mu.Unlock(); w.WriteHeader(502) }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	x, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: "https://collector.invalid/v1/logs", ExporterOptions: ExporterOptions{Timeout: time.Second}})
	x.Push(expEvent())
	x.Close()
	mu.Lock()
	defer mu.Unlock()
	if proxied != 0 || x.Stats().Failed != 1 {
		t.Fatalf("proxied %d, stats %+v", proxied, x.Stats())
	}
}

func readFrames(t *testing.T, r *bufio.Reader, n int) []string {
	t.Helper()
	var out []string
	for len(out) < n {
		ls, err := r.ReadString(' ')
		if err != nil {
			t.Fatalf("frame length: %v", err)
		}
		k, err := strconv.Atoi(strings.TrimSpace(ls))
		if err != nil {
			t.Fatalf("frame length %q", ls)
		}
		b := make([]byte, k)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

func TestSyslogPlainTCPLoopbackOnlyAndFramesArrive(t *testing.T) {
	for _, h := range []string{"siem.example", "10.0.0.1", "localhost.evil.com"} {
		if _, err := NewSyslogExporter(SyslogOptions{Host: h, PlainTCP: true}); err == nil || !strings.Contains(err.Error(), "plain TCP only") {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range []string{"", "a b", "evil/host", strings.Repeat("a", 254)} {
		if _, err := NewSyslogExporter(SyslogOptions{Host: h}); err == nil {
			t.Errorf("host %q accepted", h)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	frames := make(chan []string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		frames <- readFrames(t, bufio.NewReader(c), 2)
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	x, err := NewSyslogExporter(SyslogOptions{Host: "127.0.0.1", Port: port, PlainTCP: true, Hostname: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	ev := expEvent()
	ev.ReportPath = "/admin/.env" // the cut path, never the raw one
	ev.Path = "/admin;jsessionid=SECRET/.env"
	x.Push(ev)
	x.Push(expEvent())
	x.Close()
	select {
	case f := <-frames:
		if !strings.HasPrefix(f[0], "<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ") || !strings.Contains(f[0], ` path="/admin/.env" `) || strings.Contains(f[0], "SECRET") {
			t.Fatalf("frame %q", f[0])
		}
		if !strings.HasSuffix(f[1], "\uFEFFresponse identity_quarantine GET /admin") {
			t.Fatalf("frame %q", f[1])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no frames")
	}
	if s := x.Stats(); s.Sent != 2 {
		t.Fatalf("stats %+v", s)
	}
}

func TestSyslogTLSRefusesAnUnknownCertificateAndAcceptsItsCA(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate (127.0.0.1 in its SANs)
	defer cert.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	frames := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				ls, err := r.ReadString(' ')
				if err != nil {
					return
				}
				k, _ := strconv.Atoi(strings.TrimSpace(ls))
				b := make([]byte, k)
				if _, err := io.ReadFull(r, b); err == nil {
					frames <- string(b)
				}
			}(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	errs := &errSink{}
	x, _ := NewSyslogExporter(SyslogOptions{Host: "127.0.0.1", Port: port, ExporterOptions: ExporterOptions{OnError: errs.add}})
	x.Push(expEvent())
	x.Close()
	if s := x.Stats(); s.Failed != 1 || !strings.Contains(errs.text(), "connect to 127.0.0.1:"+strconv.Itoa(port)+" failed") {
		t.Fatalf("unknown certificate accepted: %+v %q", s, errs.text())
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	y, _ := NewSyslogExporter(SyslogOptions{Host: "127.0.0.1", Port: port, RootCAs: pool, Hostname: "web-1"})
	y.Push(expEvent())
	y.Close()
	select {
	case f := <-frames:
		if !strings.HasPrefix(f, "<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ") {
			t.Fatalf("frame %q", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no frame over TLS")
	}
}

func TestFormatterPanicDropsTheEventAndFieldsSeeTheCutPath(t *testing.T) {
	errs := &errSink{}
	var seen string
	x, _ := NewOtlpLogExporter(OtlpOptions{Endpoint: "http://127.0.0.1:9/v1/logs", ExporterOptions: ExporterOptions{OnError: errs.add,
		Fields: func(ev xdefend.Event) []Field {
			if ev.Type == "boom" {
				panic("x")
			}
			seen = ev.Path
			return nil
		}}})
	defer x.Close()
	if x.Push(xdefend.Event{Type: "boom"}) || !strings.Contains(errs.text(), "formatter failed") {
		t.Fatal("a panicking formatter must drop the event and tell onError")
	}
	ev := expEvent()
	ev.Path, ev.ReportPath = "/a;jsessionid=S/.env", "/a/.env"
	x.Push(ev)
	if seen != "/a/.env" || ev.Path != "/a;jsessionid=S/.env" {
		t.Fatalf("formatter saw %q; caller's event %q", seen, ev.Path)
	}
}
