package console

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xdefend "github.com/xtarwall/xdefend/go"
)

// Every test talks only to a fake console on this machine's loopback (httptest); nothing leaves the Mac or the CI box.

const org = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"

var tripRaw = bytes.Repeat([]byte{7}, 32)
var tripKey = base64.RawURLEncoding.EncodeToString(tripRaw)

func defendKey() []byte {
	m := hmac.New(sha256.New, tripRaw)
	m.Write([]byte(DefendKeyContext))
	return m.Sum(nil)
}

func sig(t int64, body []byte) string {
	m := hmac.New(sha256.New, defendKey())
	m.Write([]byte(strconv.FormatInt(t, 10) + "."))
	m.Write(body)
	return "t=" + strconv.FormatInt(t, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

type hit struct {
	path, sig string
	body      []byte
	header    http.Header
}

// fakeConsole records every call and answers with what reply returns (status, signature header or "", body).
type fakeConsole struct {
	mu    sync.Mutex
	hits  []hit
	reply func(path string) (int, string, []byte)
	srv   *httptest.Server
}

func newConsole(t *testing.T, reply func(path string) (int, string, []byte)) *fakeConsole {
	f := &fakeConsole{reply: reply}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.hits = append(f.hits, hit{r.URL.Path, r.Header.Get(SignatureHeader), b, r.Header.Clone()})
		rp := f.reply
		f.mu.Unlock()
		st, s, body := 200, "", []byte(`{}`)
		if rp != nil {
			st, s, body = rp(r.URL.Path)
		}
		if s != "" {
			w.Header().Set(SignatureHeader, s)
		}
		w.WriteHeader(st)
		_, _ = w.Write(body)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeConsole) calls(path string) []hit {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []hit
	for _, h := range f.hits {
		if path == "" || h.path == path {
			out = append(out, h)
		}
	}
	return out
}

func newRep(t *testing.T, url string, mut func(*Options)) *Reporter {
	t.Helper()
	o := Options{ConsoleURL: url, OrgID: org, TripKey: tripKey, PullSeconds: num(0), CoalesceMs: num(50), TimeoutMs: num(2000)}
	if mut != nil {
		mut(&o)
	}
	r, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func num(f float64) *float64 { return &f }

func signedAnswer(t int64, j string) (int, string, []byte) { return 200, sig(t, []byte(j)), []byte(j) }

func nowS() int64 { return time.Now().Unix() }

func TestOptionsRefused(t *testing.T) {
	bad := []Options{
		{ConsoleURL: "http://console.example", OrgID: org, TripKey: tripKey},
		{ConsoleURL: "https://u:p@console.example", OrgID: org, TripKey: tripKey},
		{ConsoleURL: "ftp://console.example", OrgID: org, TripKey: tripKey},
		{ConsoleURL: "https://console.example", OrgID: "nope", TripKey: tripKey},
		{ConsoleURL: "https://console.example", OrgID: org, TripKey: "c2hvcnQ"},
		{ConsoleURL: "", OrgID: org, TripKey: tripKey},
	}
	for i, o := range bad {
		if _, err := New(o); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	for _, u := range []string{"https://console.example", "http://localhost:8787", "http://127.0.0.1", "http://[::1]:9"} {
		if _, err := New(Options{ConsoleURL: u, OrgID: org, TripKey: tripKey + "=="}); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
}

func TestNoProxyNoRedirectTransport(t *testing.T) {
	r := newRep(t, "https://console.example", nil)
	tr, ok := r.client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the default transport must have no proxy (never the environment's)")
	}
	if tr == http.DefaultTransport {
		t.Fatal("never the shared default transport")
	}
	if r.client.CheckRedirect == nil || r.client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("redirects must never be followed")
	}
	// a redirecting console: the second server is never reached
	var other atomic.Int32
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other.Add(1) }))
	defer b.Close()
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, b.URL+"/api/defend/event", http.StatusTemporaryRedirect)
	}))
	defer a.Close()
	var errs []error
	var mu sync.Mutex
	rep := newRep(t, a.URL, func(o *Options) { o.OnError = func(e error) { mu.Lock(); errs = append(errs, e); mu.Unlock() } })
	rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.9", Path: "/.env"})
	if !rep.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	if other.Load() != 0 {
		t.Fatal("a redirect was followed")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(errs) == 0 || !strings.Contains(errs[0].Error(), "307") {
		t.Fatalf("a 3xx is reported as refused: %v", errs)
	}
}

func TestEventSignedMinimalAndCoalesced(t *testing.T) {
	fc := newConsole(t, nil)
	rep := newRep(t, fc.srv.URL+"/", nil)
	g := xdefend.New(xdefend.Options{Reporter: rep, Hints: xdefend.Bool(false), RateLimit: &xdefend.RateLimit{Off: true}})
	info := xdefend.Info{Method: "GET", URL: "/.env?token=SECRET", IP: "203.0.113.9", ASN: 64500, Country: "NL",
		Headers: http.Header{"user-agent": {"scan/1"}, "cookie": {"sid=SECRET"}, "authorization": {"Bearer SECRET"}}}
	for i := 0; i < 5; i++ {
		g.Decide(info)
	}
	info.IP = "::ffff:203.0.113.9" // the same source key: coalesced with the others
	g.Decide(info)
	if !g.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	ev := fc.calls("/api/defend/event")
	if len(ev) != 2 {
		t.Fatalf("first at once, repeats as one count: %d events", len(ev))
	}
	total := 0
	for _, h := range ev {
		if strings.Contains(string(h.body), "SECRET") || h.header.Get("Cookie") != "" || h.header.Get("Authorization") != "" {
			t.Fatalf("a query, cookie or credential left the process: %s", h.body)
		}
		m := strings.SplitN(h.sig, ",v1=", 2)
		ts, _ := strconv.ParseInt(strings.TrimPrefix(m[0], "t="), 10, 64)
		if h.sig != sig(ts, h.body) {
			t.Fatal("event signature does not verify with HMAC(tripKey, dh-defend-v1)")
		}
		var b map[string]any
		if err := json.Unmarshal(h.body, &b); err != nil {
			t.Fatal(err)
		}
		src := b["source"].(map[string]any)
		if b["v"] != 1.0 || b["orgId"] != org || b["ruleId"] != "probe.secret-file" || b["action"] != "observed" ||
			src["path"] != "/.env" || src["method"] != "GET" || src["userAgent"] != "scan/1" || src["asn"] != 64500.0 || src["country"] != "NL" {
			t.Fatalf("event body %s", h.body)
		}
		if at, _ := b["observedAt"].(string); len(at) != 24 || !strings.HasSuffix(at, "Z") {
			t.Fatalf("observedAt %q", at)
		}
		total += int(b["count"].(float64))
	}
	if total != 6 {
		t.Fatalf("count %d, want 6", total)
	}
}

func TestVerifiedAnswerAppliedAndRefusals(t *testing.T) {
	var mu sync.Mutex
	var next func() (int, string, []byte)
	fc := newConsole(t, func(string) (int, string, []byte) {
		mu.Lock()
		defer mu.Unlock()
		return next()
	})
	set := func(f func() (int, string, []byte)) { mu.Lock(); next = f; mu.Unlock() }
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.PullSeconds = num(30) })
	g := xdefend.New(xdefend.Options{Reporter: rep, Hints: xdefend.Bool(false)})
	pull := func() {
		t.Helper()
		g.Pull()
		if !g.Drain(3 * time.Second) {
			t.Fatal("drain")
		}
	}
	good := `{"orgId":"` + org + `","mode":"block"}`
	cases := []struct {
		name string
		f    func() (int, string, []byte)
	}{
		{"unsigned", func() (int, string, []byte) { return 200, "", []byte(good) }},
		{"tampered", func() (int, string, []byte) {
			_, s, _ := signedAnswer(nowS(), good)
			return 200, s, []byte(strings.Replace(good, "block", "blocc", 1))
		}},
		{"replayed (outside 300 s)", func() (int, string, []byte) { return signedAnswer(nowS()-301, good) }},
		{"future (outside 300 s)", func() (int, string, []byte) { return signedAnswer(nowS()+301, good) }},
		{"wrong org", func() (int, string, []byte) {
			return signedAnswer(nowS(), `{"orgId":"00000000-0000-4000-8000-000000000000","mode":"block"}`)
		}},
		{"too big", func() (int, string, []byte) {
			j := `{"orgId":"` + org + `","mode":"block","pad":"` + strings.Repeat("x", MaxAnswer) + `"}`
			return signedAnswer(nowS(), j)
		}},
		{"not 200", func() (int, string, []byte) { st, s, b := signedAnswer(nowS(), good); _ = st; return 202, s, b }},
		{"upper-case hex", func() (int, string, []byte) {
			_, s, b := signedAnswer(nowS(), good)
			return 200, strings.ToUpper(s[:2]) + s[2:len(s)-64] + strings.ToUpper(s[len(s)-64:]), b
		}},
		{"not json", func() (int, string, []byte) { return signedAnswer(nowS(), `nope`) }},
	}
	for _, c := range cases {
		set(c.f)
		pull()
		if g.Mode() != xdefend.Observe {
			t.Fatalf("%s: answer applied", c.name)
		}
	}
	set(func() (int, string, []byte) { return signedAnswer(nowS()-299, good) })
	pull()
	if g.Mode() != xdefend.Block {
		t.Fatal("a valid answer (inside the window) was not applied")
	}
	if n := len(fc.calls("/api/defend/pull")); n != len(cases)+1 {
		t.Fatalf("pulls %d", n)
	}
	for _, h := range fc.calls("/api/defend/pull") {
		if string(h.body) != `{"v":1,"orgId":"`+org+`","kind":"pull"}` {
			t.Fatalf("pull body %s", h.body)
		}
	}
}

func TestDuplicateSignatureHeaderRefused(t *testing.T) {
	rep := newRep(t, "https://console.example", nil)
	applied := false
	_ = rep.Attach(xdefend.Sink{Apply: func(map[string]any) { applied = true }})
	j := []byte(`{"orgId":"` + org + `"}`)
	h := http.Header{}
	h.Add(SignatureHeader, sig(nowS(), j))
	h.Add(SignatureHeader, sig(nowS(), j))
	if rep.applyAnswer(h, j) || applied {
		t.Fatal("two signature headers must be refused")
	}
	h = http.Header{}
	h.Set(SignatureHeader, sig(nowS(), j))
	h.Set("Content-Length", strconv.Itoa(MaxAnswer+1))
	if rep.applyAnswer(h, j) {
		t.Fatal("a declared length over 1 MB must be refused")
	}
}

func TestOlderThanAppliedIgnored(t *testing.T) {
	rep := newRep(t, "https://console.example", nil)
	var modes []any
	_ = rep.Attach(xdefend.Sink{Apply: func(j map[string]any) { modes = append(modes, j["mode"]) }})
	ans := func(t0 int64, mode string) bool {
		j := []byte(`{"orgId":"` + org + `","mode":"` + mode + `","secret":"x"}`)
		h := http.Header{}
		h.Set(SignatureHeader, sig(t0, j))
		return rep.applyAnswer(h, j)
	}
	n := nowS()
	if !ans(n, "block") {
		t.Fatal("fresh answer refused")
	}
	if ans(n-10, "observe") {
		t.Fatal("an older (still in-window) answer was applied after a newer one")
	}
	if !ans(n, "block") {
		t.Fatal("a re-sent answer with the same time re-applies (idempotent)")
	}
	if !ans(n+1, "observe") {
		t.Fatal("a newer answer refused")
	}
	if len(modes) != 3 || modes[0] != "block" || modes[2] != "observe" {
		t.Fatalf("applied %v", modes)
	}
}

func TestOnlyBoundedFieldsReachGuard(t *testing.T) {
	rep := newRep(t, "https://console.example", nil)
	var got map[string]any
	_ = rep.Attach(xdefend.Sink{Apply: func(j map[string]any) { got = j }})
	j := []byte(`{"orgId":"` + org + `","mode":"block","disable":[],"block":[],"blockSeconds":5,"slam":[],"extra":1,"orgIdX":2}`)
	h := http.Header{}
	h.Set(SignatureHeader, sig(nowS(), j))
	rep.applyAnswer(h, j)
	if len(got) != 5 || got["extra"] != nil || got["orgId"] != nil {
		t.Fatalf("fields handed over: %v", got)
	}
	if err := rep.Attach(xdefend.Sink{Apply: func(map[string]any) {}}); err == nil {
		t.Fatal("second Attach must fail")
	}
}

func TestSlowConsoleNeverBlocksARequest(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	defer close(release)
	rep := newRep(t, slow.URL, func(o *Options) {
		o.TimeoutMs = num(300)
		o.PullSeconds = num(1)
		o.MaxInFlight = 256
		o.OnError = func(error) {}
	})
	rep.delayScale = 0.001
	g := xdefend.New(xdefend.Options{Reporter: rep, Mode: xdefend.Block, Hints: xdefend.Bool(false), RateLimit: &xdefend.RateLimit{Off: true}})
	start := time.Now()
	for i := 0; i < 200; i++ {
		d := g.Decide(xdefend.Info{Method: "GET", URL: "/.env", IP: "198.51.100." + strconv.Itoa(i%250+1)})
		if d.Respond == nil || d.Respond.Status != 403 {
			t.Fatalf("decision changed: %+v", d)
		}
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("200 decisions took %v with a hung console", el)
	}
	if !g.Drain(4 * time.Second) {
		t.Fatal("timeouts must end every call")
	}
}

func TestRetriesThenDropped(t *testing.T) {
	fc := newConsole(t, func(string) (int, string, []byte) { return 503, "", nil })
	var mu sync.Mutex
	var errs []string
	rep := newRep(t, fc.srv.URL, func(o *Options) {
		o.CoalesceMs = num(0)
		o.OnError = func(e error) { mu.Lock(); errs = append(errs, e.Error()); mu.Unlock() }
	})
	rep.delayScale = 0.005
	rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.9", Path: "/.env"})
	rep.Trap("slam_blocked", xdefend.TrapInfo{IP: "203.0.113.9", Path: "/admin", Ref: "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", Count: 2})
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	if n := len(fc.calls("/api/defend/event")); n != 4 {
		t.Fatalf("event attempts %d, want 1 + 3 retries", n)
	}
	tr := fc.calls("/api/defend/trap")
	if len(tr) != 4 {
		t.Fatalf("trap attempts %d, want 1 + 3 retries", len(tr))
	}
	var ids = map[string]bool{}
	for _, h := range tr {
		var b map[string]any
		_ = json.Unmarshal(h.body, &b)
		ids[b["eventId"].(string)] = true
		if b["ref"] != "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b" || b["count"] != 2.0 || b["kind"] != "slam_blocked" {
			t.Fatalf("trap body %s", h.body)
		}
	}
	if len(ids) != 1 {
		t.Fatal("a trap retry keeps its event id")
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, "1 dropped") || !strings.Contains(joined, "trap event not accepted") {
		t.Fatalf("drops reported: %s", joined)
	}
}

func TestTrapRefNullAndCaps(t *testing.T) {
	fc := newConsole(t, nil)
	rep := newRep(t, fc.srv.URL, nil)
	long := strings.Repeat("é", 600)
	rep.Trap("rule_slammed", xdefend.TrapInfo{Ref: "not-a-uuid", UserAgent: long, Path: "/" + long, Method: strings.Repeat("M", 40), IP: strings.Repeat("1", 80), Country: "NLNLNLNLNL"})
	rep.Trap("other", xdefend.TrapInfo{})
	if !rep.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	tr := fc.calls("/api/defend/trap")
	if len(tr) != 1 {
		t.Fatalf("traps %d (an unknown kind is never sent)", len(tr))
	}
	var b map[string]any
	_ = json.Unmarshal(tr[0].body, &b)
	src := b["source"].(map[string]any)
	if v, ok := b["ref"]; !ok || v != nil {
		t.Fatalf("ref must be an explicit null: %s", tr[0].body)
	}
	if len([]rune(src["userAgent"].(string))) != 512 || len([]rune(src["path"].(string))) != 512 || len(src["method"].(string)) != 16 ||
		len(src["ip"].(string)) != 64 || len(src["country"].(string)) != 8 {
		t.Fatalf("caps: %s", tr[0].body)
	}
}

func TestOutstandingCaps(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	var errMu sync.Mutex
	var errs []string
	rep := newRep(t, slow.URL, func(o *Options) {
		o.TimeoutMs = num(3000)
		o.CoalesceMs = num(60000)
		o.OnError = func(e error) {
			errMu.Lock()
			errs = append(errs, e.Error())
			errMu.Unlock()
		}
	})
	// dropped = still counted + already told (a report may fire mid-loop on a slow runner: sum both, never one window)
	reported := func(phrase string) int {
		errMu.Lock()
		defer errMu.Unlock()
		n := 0
		for _, e := range errs {
			if i := strings.Index(e, phrase+"; "); i >= 0 {
				v, _ := strconv.Atoi(strings.Fields(e[i+len(phrase)+2:])[0])
				n += v
			}
		}
		return n
	}
	dropped := func(why int, phrase string) int {
		rep.mu.Lock()
		d := rep.drops[why]
		rep.mu.Unlock()
		return d + reported(phrase)
	}
	const trapPhrase, netPhrase = "too many trap events waiting", "too many sources waiting from one network"
	for i := 0; i < 300; i++ {
		rep.Trap("slam_blocked", xdefend.TrapInfo{IP: "203.0.113.9"})
	}
	if d := dropped(dropTraps, trapPhrase); d != 300-maxTraps {
		t.Fatalf("trap cap: %d dropped, want %d", d, 300-maxTraps)
	}
	errMu.Lock()
	early := len(errs)
	errMu.Unlock()
	if early != 0 {
		t.Fatalf("OnError ran on the request path: %d calls", early) // 300 Trap calls take far less than the 1 s window
	}
	// one IPv6 /48 can never take more than its share of the 5,000-source table
	for i := 0; i < 600; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "2001:db8:1:" + strconv.FormatInt(int64(i), 16) + "::1", Path: "/.env"})
	}
	if d := dropped(dropNetwork, netPhrase); d != 600-maxPerNetwork {
		t.Fatalf("per-network share: %d dropped, want %d", d, 600-maxPerNetwork)
	}
	// never one OnError per dropped event: the counts arrive aggregated, at most one call per reason a second
	deadline := time.Now().Add(4 * time.Second)
	for reported(trapPhrase) != 300-maxTraps || reported(netPhrase) != 600-maxPerNetwork {
		if time.Now().After(deadline) {
			errMu.Lock()
			t.Fatalf("aggregated drop reports: %q", errs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	errMu.Lock()
	calls := len(errs)
	errMu.Unlock()
	if calls > 4 {
		t.Fatalf("%d OnError calls for 332 drops, want one per reason a second", calls)
	}
	rep.mu.Lock()
	n := len(rep.entries)
	rep.mu.Unlock()
	if n != maxPerNetwork {
		t.Fatalf("entries %d", n)
	}
	close(release)
}

func TestSlamAnswerEndToEnd(t *testing.T) {
	slam := `{"orgId":"` + org + `","slam":[{"id":"6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b","seconds":600,"path":"/admin","method":"GET"}]}`
	fc := newConsole(t, func(p string) (int, string, []byte) {
		if p == "/api/defend/pull" {
			return signedAnswer(nowS(), slam)
		}
		return 200, "", []byte(`{}`)
	})
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.PullSeconds = num(30) })
	g := xdefend.New(xdefend.Options{Reporter: rep, Trap: &xdefend.Trap{Slam: true}, Hints: xdefend.Bool(false)})
	g.Decide(xdefend.Info{Method: "GET", URL: "/", IP: "203.0.113.9"}) // the first Tick starts a pull
	if !g.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	d := g.Decide(xdefend.Info{Method: "GET", URL: "/ADMIN/", IP: "203.0.113.9"})
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("slam from a verified answer: %+v", d)
	}
	if !g.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	var kinds []string
	for _, h := range fc.calls("/api/defend/trap") {
		var b map[string]any
		_ = json.Unmarshal(h.body, &b)
		kinds = append(kinds, b["kind"].(string))
	}
	if strings.Join(kinds, ",") != "rule_slammed,slam_blocked" && strings.Join(kinds, ",") != "slam_blocked,rule_slammed" {
		t.Fatalf("trap events: %v", kinds)
	}
}

func TestNilSinkAndErrorsNeverPanic(t *testing.T) {
	rep := newRep(t, "http://127.0.0.1:1", func(o *Options) {
		o.TimeoutMs = num(100)
		o.CoalesceMs = num(0)
		o.OnError = func(error) { panic("x") }
	})
	rep.delayScale = 0.001
	rep.Event("r", "observed", xdefend.ReportInfo{})
	if !rep.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	_ = errors.New
}

func TestRuleSlammedWithoutPathOrSource(t *testing.T) {
	slam := `{"orgId":"` + org + `","slam":[{"id":"6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b","seconds":600,"ruleId":"probe.secret-file","method":"GET"}]}`
	fc := newConsole(t, func(p string) (int, string, []byte) {
		if p == "/api/defend/pull" {
			return signedAnswer(nowS(), slam)
		}
		return 200, "", []byte(`{}`)
	})
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.PullSeconds = num(30) })
	g := xdefend.New(xdefend.Options{Reporter: rep, Trap: &xdefend.Trap{Slam: true}, Hints: xdefend.Bool(false)})
	g.Pull()
	if !g.Drain(3 * time.Second) {
		t.Fatal("drain")
	}
	tr := fc.calls("/api/defend/trap")
	if len(tr) != 1 {
		t.Fatalf("traps %d", len(tr))
	}
	var b map[string]any
	_ = json.Unmarshal(tr[0].body, &b)
	src := b["source"].(map[string]any)
	if _, ok := src["path"]; ok {
		t.Fatalf("an empty path is left out (JS undefined): %s", tr[0].body)
	}
	if _, ok := src["ip"]; ok || b["kind"] != "rule_slammed" {
		t.Fatalf("rule_slammed has no source ip: %s", tr[0].body)
	}
}

// gatedConsole answers 200 {} once gate is closed (or after 20 s) and records the peak number of requests in flight.
func gatedConsole(t *testing.T) (srv *httptest.Server, gate chan struct{}, peak *atomic.Int32, paths func() map[string]int) {
	gate = make(chan struct{})
	peak = &atomic.Int32{}
	var cur atomic.Int32
	var mu sync.Mutex
	seen := map[string]int{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		n := cur.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		select {
		case <-gate:
		case <-time.After(20 * time.Second):
		}
		cur.Add(-1)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, gate, peak, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]int{}
		for k, v := range seen {
			out[k] = v
		}
		return out
	}
}

// review XD030 M1: CoalesceMs 0 + a slow console + a full in-flight cap must not spin on r.mu (the request path's lock).
func TestSlowConsoleCoalesceZeroNoBusyLoop(t *testing.T) {
	srv, gate, peak, _ := gatedConsole(t)
	var reads atomic.Int64
	rep := newRep(t, srv.URL, func(o *Options) {
		o.CoalesceMs = num(0)
		o.MaxInFlight = 1
		o.TimeoutMs = num(30000)
		o.Now = func() float64 { reads.Add(1); return float64(time.Now().UnixNano()) / 1e6 }
	})
	ip := func(i int) string { return "10." + strconv.Itoa(i) + ".0.1" }
	for i := 0; i < 200; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: ip(i), Path: "/.env"})
	}
	time.Sleep(300 * time.Millisecond)
	reads.Store(0)
	time.Sleep(time.Second)
	if n := reads.Load(); n > 2000 { // the spin read the clock ~1.45 million times a second
		t.Fatalf("busy loop while the console is slow: %d clock reads in 1 s", n)
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: ip(i % 200), Path: "/.env"})
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("1,000 Event calls took %v with a slow console", d)
	}
	if p := peak.Load(); p > 1 {
		t.Fatalf("in flight %d > MaxInFlight 1", p)
	}
	close(gate)
	if !rep.Drain(20 * time.Second) {
		t.Fatal("drain")
	}
}

// review XD030 M1 (second half): with CoalesceMs 0 the first send's retry still waits its 2 s backoff (here x0.1).
func TestFirstRetryKeepsBackoffWithCoalesceZero(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	fc := newConsole(t, func(p string) (int, string, []byte) {
		mu.Lock()
		defer mu.Unlock()
		at = append(at, time.Now())
		if len(at) == 1 {
			return 503, "", nil
		}
		return 200, "", []byte(`{}`)
	})
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.CoalesceMs = num(0) })
	rep.delayScale = 0.1
	rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.9", Path: "/.env"})
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(at) != 2 {
		t.Fatalf("calls %d, want 2", len(at))
	}
	if gap := at[1].Sub(at[0]); gap < 150*time.Millisecond {
		t.Fatalf("first retry after %v, want the 2 s backoff (x0.1)", gap)
	}
}

// review XD030 LOW: trap events and pulls hold the same MaxInFlight slots as events (bounded reply buffering).
func TestTrapsAndPullsShareInFlightCap(t *testing.T) {
	srv, gate, peak, paths := gatedConsole(t)
	rep := newRep(t, srv.URL, func(o *Options) {
		o.MaxInFlight = 2
		o.PullSeconds = num(30)
		o.TimeoutMs = num(30000)
	})
	for i := 0; i < 10; i++ {
		rep.Trap("slam_blocked", xdefend.TrapInfo{IP: "203.0.113." + strconv.Itoa(i)})
	}
	rep.Pull()
	for i := 0; i < 3; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "198.51.100." + strconv.Itoa(i), Path: "/.env"})
	}
	time.Sleep(300 * time.Millisecond)
	if p := peak.Load(); p > 2 {
		t.Fatalf("in flight %d > MaxInFlight 2", p)
	}
	close(gate)
	if !rep.Drain(10 * time.Second) {
		t.Fatal("drain")
	}
	if p := peak.Load(); p > 2 {
		t.Fatalf("in flight %d > MaxInFlight 2", p)
	}
	got := paths()
	if got["/api/defend/trap"] != 10 || got["/api/defend/pull"] != 1 || got["/api/defend/event"] != 3 {
		t.Fatalf("posts %v", got)
	}
}

// review XD030 item 7 (XD032 C): the one pull never waits behind events / trap events an attacker can queue. With
// MaxInFlight > 1 it has its own slot; on a console that holds every POST, it is still sent at once.
func TestPullNotStarvedByQueuedEvents(t *testing.T) {
	srv, gate, peak, paths := gatedConsole(t)
	rep := newRep(t, srv.URL, func(o *Options) {
		o.MaxInFlight = 4
		o.PullSeconds = num(30)
		o.TimeoutMs = num(30000)
		o.CoalesceMs = num(0)
	})
	for i := 0; i < 200; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "10." + strconv.Itoa(i) + ".0.1", Path: "/.env"})
	}
	for i := 0; i < 20; i++ {
		rep.Trap("slam_blocked", xdefend.TrapInfo{IP: "203.0.113." + strconv.Itoa(i)})
	}
	time.Sleep(200 * time.Millisecond)
	rep.mu.Lock()
	queued := len(rep.waitQ)
	rep.mu.Unlock()
	if queued < 100 {
		t.Fatalf("wait queue %d, want it full of events", queued)
	}
	rep.Pull()
	deadline := time.Now().Add(2 * time.Second)
	for paths()["/api/defend/pull"] != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("pull not sent while events wait: %v", paths())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if p := peak.Load(); p > 4 {
		t.Fatalf("in flight %d > MaxInFlight 4", p)
	}
	close(gate)
	if !rep.Drain(20 * time.Second) {
		t.Fatal("drain")
	}
}

// XD032 C with MaxInFlight 1: the pull takes the head of the FIFO, so it is the next POST after the one in flight.
func TestPullHeadOfQueueWithOneSlot(t *testing.T) {
	var mu sync.Mutex
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		order = append(order, r.URL.Path)
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	rep := newRep(t, srv.URL, func(o *Options) {
		o.MaxInFlight = 1
		o.PullSeconds = num(30)
		o.CoalesceMs = num(0)
	})
	for i := 0; i < 10; i++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "10." + strconv.Itoa(i) + ".0.1", Path: "/.env"})
	}
	time.Sleep(50 * time.Millisecond)
	rep.Pull()
	if !rep.Drain(10 * time.Second) {
		t.Fatal("drain")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 11 || order[1] != "/api/defend/pull" {
		t.Fatalf("order %v, want the pull second", order)
	}
}

// review XD030 item 4 (XD032 A): two tiers. 18 /48s of one IPv6 /32 (30 sources each) stay under the per-/48 share
// (312) but the /32 stops at 500.
func TestWideNetworkTier(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	rep := newRep(t, slow.URL, func(o *Options) {
		o.TimeoutMs = num(3000)
		o.CoalesceMs = num(60000)
		o.OnError = func(error) {}
	})
	for j := 0; j < 18; j++ {
		for i := 0; i < 30; i++ {
			rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "2001:db8:" + strconv.FormatInt(int64(j), 16) + ":" + strconv.FormatInt(int64(i), 16) + "::1", Path: "/.env"})
		}
	}
	// IPv4: 2 /24s of one /16 are each under 312 but the /16 has its own 500
	for j := 0; j < 2; j++ {
		for i := 0; i < 300; i++ {
			rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "198.18." + strconv.Itoa(j) + "." + strconv.Itoa(i%256), Path: "/" + strconv.Itoa(i)})
		}
	}
	rep.mu.Lock()
	n, wide, net := len(rep.entries), rep.drops[dropWide], rep.drops[dropNetwork]
	w32 := rep.perWide["2001:db8::/32"]
	rep.mu.Unlock()
	if w32 != maxPerWide || net != 0 {
		t.Fatalf("/32 holds %d (want %d), per-/48 drops %d (want 0)", w32, maxPerWide, net)
	}
	// IPv4 keys repeat (i%256): 2 x 256 distinct sources of one /16 -> 500 kept, 12 dropped at the wide tier
	if n != 2*maxPerWide || wide != 40+12 {
		t.Fatalf("entries %d, wide drops %d", n, wide)
	}
	close(release)
}

// CONSOLE-PORTS-DESIGN JS follow-up 5 (XD032 B5): an event retry carries the SAME event id and count (a send that
// timed out but landed is counted once), and a success resets the retries for the next batch.
func TestEventRetrySameIDAndRetriesReset(t *testing.T) {
	var mu sync.Mutex
	statuses := []int{503, 200, 503, 503, 503, 200}
	var got []map[string]any
	fc := newConsole(t, func(p string) (int, string, []byte) {
		mu.Lock()
		defer mu.Unlock()
		st := 200
		if len(statuses) > 0 {
			st, statuses = statuses[0], statuses[1:]
		}
		return st, "", []byte(`{}`)
	})
	var errs atomic.Int32
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.CoalesceMs = num(0); o.OnError = func(error) { errs.Add(1) } })
	rep.delayScale = 0.01
	info := xdefend.ReportInfo{IP: "203.0.113.9", Path: "/.env"}
	rep.Event("probe.secret-file", "observed", info)
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	rep.Event("probe.secret-file", "observed", info)
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	for _, h := range fc.calls("/api/defend/event") {
		var j map[string]any
		_ = json.Unmarshal(h.body, &j)
		got = append(got, j)
	}
	if len(got) != 6 {
		t.Fatalf("posts %d, want 6 (the second batch's 3 retries need the reset)", len(got))
	}
	if got[0]["eventId"] != got[1]["eventId"] || got[2]["eventId"] != got[5]["eventId"] || got[1]["eventId"] == got[2]["eventId"] {
		t.Fatalf("event ids %v %v %v %v", got[0]["eventId"], got[1]["eventId"], got[2]["eventId"], got[5]["eventId"])
	}
	if errs.Load() != 0 {
		t.Fatalf("%d OnError calls, want none (nothing dropped)", errs.Load())
	}
}

// ---- XD032B: one batch of an entry in flight, freshness per field, one early re-pull --------------------------------

func TestOneBatchOfAnEntryInFlightFailedBatchesNeverOverwrite(t *testing.T) {
	var mu sync.Mutex
	ok := map[string]float64{}
	n, cur, peak := 0, 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		mu.Lock()
		n++
		k := n
		cur++
		if cur > peak {
			peak = cur
		}
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		var j map[string]any
		_ = json.Unmarshal(b, &j)
		mu.Lock()
		defer mu.Unlock()
		cur--
		if k == 2 || k == 3 { // on 5be0003 these two overlap
			w.WriteHeader(503)
			return
		}
		id, _ := j["eventId"].(string)
		c, _ := j["count"].(float64)
		ok[id] = c
	}))
	t.Cleanup(srv.Close)
	var errs atomic.Int32
	rep := newRep(t, srv.URL, func(o *Options) {
		o.CoalesceMs = num(0)
		o.MaxInFlight = 4
		o.OnError = func(error) { errs.Add(1) }
	})
	rep.delayScale = 0.01
	calls := 0
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); calls++ {
		rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.77", Path: "/.env"})
		time.Sleep(5 * time.Millisecond)
	}
	if !rep.Drain(20 * time.Second) {
		t.Fatal("drain")
	}
	mu.Lock()
	defer mu.Unlock()
	sum := 0.0
	for _, c := range ok {
		sum += c
	}
	if errs.Load() != 0 || int(sum) != calls || peak != 1 {
		t.Fatalf("OnError %d, counted %v of %d matches, peak %d in flight (want 0, all, 1)", errs.Load(), sum, calls, peak)
	}
}

func TestFreshnessPerFieldOlderPullStillAppliesUncarriedFields(t *testing.T) {
	n := nowS()
	gate := make(chan struct{})
	fc := newConsole(t, func(p string) (int, string, []byte) {
		if p == "/api/defend/pull" {
			<-gate // lands after the event answer
			return signedAnswer(n-10, `{"orgId":"`+org+`","mode":"block","slam":[],"block":["198.51.100.2"]}`)
		}
		return signedAnswer(n, `{"orgId":"`+org+`","block":["198.51.100.1"],"blockSeconds":60}`)
	})
	rep := newRep(t, fc.srv.URL, func(o *Options) { o.PullSeconds = num(30); o.MaxInFlight = 4 })
	var mu sync.Mutex
	var applied []string
	_ = rep.Attach(xdefend.Sink{Apply: func(j map[string]any) {
		b, _ := json.Marshal(j)
		mu.Lock()
		applied = append(applied, string(b))
		mu.Unlock()
	}})
	rep.Pull()
	rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.1", Path: "/.env"})
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		mu.Lock()
		got := len(applied)
		mu.Unlock()
		if got > 0 {
			break
		}
	}
	close(gate)
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{`{"block":["198.51.100.1"],"blockSeconds":60}`, `{"mode":"block","rising":[],"slam":[]}`} // W13U-x5: a rising-less pull carries rising: []
	if len(applied) != 2 || applied[0] != want[0] || applied[1] != want[1] {
		t.Fatalf("applied %v, want %v", applied, want)
	}
}

func TestStalePullAnswerAsksForOneEarlyRePull(t *testing.T) {
	const T = int64(1700000000)
	var cmu sync.Mutex
	clock := float64(T * 1000)
	fc := newConsole(t, func(p string) (int, string, []byte) {
		if p == "/api/defend/event" {
			return signedAnswer(T, `{"orgId":"`+org+`","mode":"block"}`)
		}
		return signedAnswer(T-5, `{"orgId":"`+org+`","mode":"observe"}`) // every pull answer is older
	})
	rep := newRep(t, fc.srv.URL, func(o *Options) {
		o.PullSeconds = num(30)
		o.Now = func() float64 { cmu.Lock(); defer cmu.Unlock(); return clock }
	})
	_ = rep.Attach(xdefend.Sink{Apply: func(map[string]any) {}})
	step := func(ms float64) {
		cmu.Lock()
		clock += ms
		cmu.Unlock()
		rep.Tick()
		if !rep.Drain(5 * time.Second) {
			t.Fatal("drain")
		}
	}
	rep.Event("probe.secret-file", "observed", xdefend.ReportInfo{IP: "203.0.113.1", Path: "/.env"})
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	rep.Pull()
	if !rep.Drain(5 * time.Second) {
		t.Fatal("drain")
	}
	step(1000) // the early re-pull
	for i := 0; i < 10; i++ {
		step(1000) // its stale answer asks for none
	}
	if got := len(fc.calls("/api/defend/pull")); got != 2 {
		t.Fatalf("%d pulls, want 2 (one early re-pull, never a chain)", got)
	}
	step(30000)
	if got := len(fc.calls("/api/defend/pull")); got != 3 {
		t.Fatalf("%d pulls, want 3 (the regular cycle goes on)", got)
	}
}

// W13U-x5F (REVIEW-XD-PR136 LOW 4): a pull answer is known from the posted body's kind, never from whether a caller
// passed an answer callback: an event answer handed a callback still leaves the rising rules alone.
func TestEventAnswerWithACallbackIsNotAPull(t *testing.T) {
	n := nowS()
	fc := newConsole(t, func(p string) (int, string, []byte) {
		return signedAnswer(n, `{"orgId":"`+org+`","mode":"block"}`)
	})
	rep := newRep(t, fc.srv.URL, nil)
	var mu sync.Mutex
	var applied []string
	_ = rep.Attach(xdefend.Sink{Apply: func(j map[string]any) {
		b, _ := json.Marshal(j)
		mu.Lock()
		applied = append(applied, string(b))
		mu.Unlock()
	}})
	called := false
	rep.post(rep.eventURL, eventBody{V: 1, OrgID: org, RuleID: "probe.secret-file", Action: "observed", Count: 1}, func(bool) { called = true })
	rep.post(rep.pullURL, pullBody{V: 1, OrgID: org, Kind: "pull"})
	mu.Lock()
	defer mu.Unlock()
	want := []string{`{"mode":"block"}`, `{"mode":"block","rising":[]}`}
	if !called || len(applied) != 2 || applied[0] != want[0] || applied[1] != want[1] {
		t.Fatalf("called %v, applied %v, want %v", called, applied, want)
	}
}
