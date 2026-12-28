package xdefend

// Contain hooks + tarpit (opt-in, off by default), mirroring test/defend-contain.test.js: off by default; every switch
// needed; each hook gets the right identity / key reference / component and nothing else; hooks run independently;
// hook errors and panics never touch the request; dedupe and per-minute caps; rotate once per process; no hook on a
// later request from the blocked source; the tarpit is bounded, fails open, and a cancelled context frees the slot.

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const ctCanary = "sk_live_canary_0123456789"

type ctRec struct {
	mu    sync.Mutex
	calls []string
	ctxs  []ContainContext
}

func (r *ctRec) add(s string, c ContainContext) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, s)
	r.ctxs = append(r.ctxs, c)
	return nil
}

// got is the calls made, sorted: hooks run independently (XD025B item 5), so their order is not fixed.
func (r *ctRec) got() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := append([]string(nil), r.calls...)
	sort.Strings(c)
	return strings.Join(c, ",")
}

// want sorts an expected comma list the way got does.
func want(s string) string {
	if s == "" {
		return ""
	}
	c := strings.Split(s, ",")
	sort.Strings(c)
	return strings.Join(c, ",")
}

func (r *ctRec) trap() *Trap {
	return &Trap{
		Identify: func(i Info) Identity {
			h := i.Headers // a hand-built Info (Decide); the middleware's Info carries the *http.Request
			if i.Request != nil {
				h = i.Request.Header
			}
			return Identity{UserID: h.Get("X-User"), SessionID: h.Get("X-Session")}
		},
		OnEvict:        func(id Identity, c ContainContext) error { return r.add("evict:"+id.SessionID+"|"+id.UserID, c) },
		OnRotate:       func(k string, c ContainContext) error { return r.add("rotate:"+k, c) },
		OnIsolate:      func(k string, c ContainContext) error { return r.add("isolate:"+k, c) },
		Keys:           map[string]string{"d-canary": "stripe-live"},
		Components:     map[string]string{"d-route": "backups", "d-record": "customers-api"},
		IsolateOnRoute: []string{"d-route"},
	}
}

func ctDecoys() *DecoyGuard {
	return NewDecoys(DecoyOptions{Routes: []DecoyRoute{{"d-route", "/admin/backup.zip"}},
		Canaries: []Canary{{DecoyID: "d-canary", SHA256: CanarySHA256(ctCanary)}}, Records: []HoneyRecord{{"d-record", "cust_9999"}}})
}

var ctSame = map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}

func ctWho(extra map[string]string) map[string]string {
	h := map[string]string{"X-User": "u1", "X-Session": "s1"}
	for k, v := range ctSame {
		h[k] = v
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

func ctInfo(ip, url string, h map[string]string) Info {
	hh := http.Header{}
	for k, v := range h {
		hh.Set(k, v)
	}
	return Info{Method: "GET", URL: url, Headers: hh, IP: ip}
}

type ctErrs struct {
	mu sync.Mutex
	l  []string
}

func (e *ctErrs) add(err error) { e.mu.Lock(); e.l = append(e.l, err.Error()); e.mu.Unlock() }
func (e *ctErrs) has(s string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, x := range e.l {
		if strings.Contains(x, s) {
			n++
		}
	}
	return n
}

func ctGuard(t *Trap, errs *ctErrs, mod func(*Options)) *Guard {
	o := Options{Mode: Block, Contain: true, Decoys: ctDecoys(), RateLimit: &RateLimit{Off: true}, Hints: Bool(false), Trap: t}
	if errs != nil {
		o.OnError = errs.add
	}
	if mod != nil {
		mod(&o)
	}
	return New(o)
}

func settle(g *Guard) {
	if g.contain != nil {
		g.contain.wg.Wait()
	}
}

func TestContainOffByDefault(t *testing.T) {
	rec, errs := &ctRec{}, &ctErrs{}
	tr := rec.trap()
	tr.Tarpit = &Tarpit{DelayMs: Num(50)}
	g := New(Options{Mode: Block, Decoys: ctDecoys(), Trap: tr, OnError: errs.add, Hints: Bool(false)})
	d := g.Decide(ctInfo("203.0.113.1", "/admin/backup.zip", ctWho(nil)))
	if d.Respond.Status != 404 || d.Tarpit {
		t.Fatalf("decision %+v", d)
	}
	if d := g.Decide(ctInfo("203.0.113.1", "/", nil)); d.Tarpit {
		t.Fatal("no tarpit with contain off")
	}
	if rec.got() != "" || g.Contain().On || errs.has("configured but off") != 1 {
		t.Fatalf("calls %q on %v", rec.got(), g.Contain().On)
	}
}

func TestContainNeedsAllThreeSwitches(t *testing.T) {
	for i, mod := range []func(*Options){func(o *Options) { o.Mode = Observe }, func(o *Options) { o.Contain = false },
		func(o *Options) { o.AllowBlock = Bool(false) }} {
		rec := &ctRec{}
		g := ctGuard(rec.trap(), nil, mod)
		g.Decide(ctInfo("203.0.113.2", "/", ctWho(map[string]string{"Authorization": "Bearer " + ctCanary})))
		g.Decide(ctInfo("203.0.113.3", "/admin/backup.zip", ctWho(nil)))
		settle(g)
		if rec.got() != "" {
			t.Fatalf("case %d: %q", i, rec.got())
		}
	}
	g := ctGuard(&Trap{Keys: map[string]string{"d-canary": "k"}}, nil, nil)
	g.Decide(ctInfo("203.0.113.4", "/", map[string]string{"Authorization": "Bearer " + ctCanary}))
	if g.Contain().Hooks.Called != 0 {
		t.Fatal("no hook supplied: nothing called")
	}
}

func TestContainRouteIsolateThenEvictMinimalCtx(t *testing.T) {
	rec := &ctRec{}
	g := ctGuard(rec.trap(), nil, nil)
	if d := g.Decide(ctInfo("203.0.113.5", "/admin/backup.zip?x=secret", ctWho(nil))); d.Respond.Status != 404 {
		t.Fatalf("%+v", d)
	}
	settle(g)
	if got := rec.got(); got != want("isolate:backups,evict:s1|u1") {
		t.Fatalf("calls %q", got)
	}
	c := rec.ctxs[0]
	if c.Reason != "decoy_route" || c.DecoyID != "d-route" || c.Source != "203.0.113.5" || c.Method != "GET" || c.Path != "/admin/backup.zip" {
		t.Fatalf("ctx %+v", c)
	}
}

func TestContainCanaryRotateFirstNeverTheValue(t *testing.T) {
	rec := &ctRec{}
	tr := rec.trap()
	tr.Components["d-canary"] = "payments"
	g := ctGuard(tr, nil, nil)
	d := g.Decide(ctInfo("203.0.113.6", "/", map[string]string{"Authorization": "Bearer " + ctCanary, "X-User": "u2", "X-Session": "s2"}))
	if d.Respond.Status != 401 || d.Tarpit {
		t.Fatalf("%+v", d)
	}
	settle(g)
	if got := rec.got(); got != want("rotate:stripe-live,isolate:payments,evict:s2|u2") || strings.Contains(got, ctCanary) {
		t.Fatalf("calls %q", got)
	}
	if rec.ctxs[0].Reason != "canary_key" {
		t.Fatal(rec.ctxs[0])
	}
}

func TestContainHoneyRead(t *testing.T) {
	rec := &ctRec{}
	g := ctGuard(rec.trap(), nil, nil)
	r := httptest.NewRequest("GET", "/api/c/cust_9999?q=1", nil)
	r.RemoteAddr = "203.0.113.7:1000"
	for k, v := range ctWho(nil) {
		r.Header.Set(k, v)
	}
	if _, ok := g.HoneyRead("cust_1", r, ""); ok {
		t.Fatal("not a honey record")
	}
	id, ok := g.HoneyRead("cust_9999", r, "198.51.100.77")
	settle(g)
	if !ok || id != "d-record" || rec.got() != want("isolate:customers-api,evict:s1|u1") {
		t.Fatalf("%v %q %q", ok, id, rec.got())
	}
	if rec.ctxs[0].Source != "198.51.100.77" || rec.ctxs[0].Path != "/api/c/cust_9999" || !g.IsBlocked("198.51.100.77") {
		t.Fatalf("ctx %+v", rec.ctxs[0])
	}
}

func TestContainCrossSiteAndAnonymousNeverEvictOrIsolate(t *testing.T) {
	rec := &ctRec{}
	g := ctGuard(rec.trap(), nil, nil)
	ident := map[string]string{"X-User": "u1", "X-Session": "s1"}
	cross := []map[string]string{{}, {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
		{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"},
		{"Origin": "https://evil.example", "Host": "app.example"}, {"Origin": "null", "Host": "app.example"}}
	for i, h := range cross {
		for k, v := range ident {
			h[k] = v
		}
		g.Decide(ctInfo("203.0.113."+string(rune('a'+i)), "/admin/backup.zip", h))
	}
	g.Decide(ctInfo("203.0.113.20", "/admin/backup.zip", ctSame)) // same-origin, no identity
	settle(g)
	if rec.got() != "" {
		t.Fatalf("calls %q", rec.got())
	}
	// no Sec-Fetch-*: an Origin whose host is the request's Host
	r := httptest.NewRequest("GET", "http://app.example/admin/backup.zip", nil)
	r.RemoteAddr = "203.0.113.21:1"
	r.Header.Set("Origin", "https://app.example")
	for k, v := range ident {
		r.Header.Set(k, v)
	}
	g.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
	settle(g)
	if rec.got() != want("isolate:backups,evict:s1|u1") {
		t.Fatalf("calls %q", rec.got())
	}
	rec2 := &ctRec{}
	tr := rec2.trap()
	tr.IsolateOnRoute = nil
	g2 := ctGuard(tr, nil, nil)
	g2.Decide(ctInfo("203.0.113.22", "/admin/backup.zip", ctWho(nil)))
	settle(g2)
	if rec2.got() != want("evict:s1|u1") {
		t.Fatalf("a route isolates only when listed: %q", rec2.got())
	}
}

func TestContainHookErrorsAndPanicsAreIsolated(t *testing.T) {
	rec, errs := &ctRec{}, &ctErrs{}
	tr := rec.trap()
	tr.Components["d-canary"] = "payments"
	tr.OnRotate = func(string, ContainContext) error { return errors.New("rotate failed") }
	tr.OnIsolate = func(string, ContainContext) error { panic("isolate boom") }
	g := ctGuard(tr, errs, nil)
	d := g.Decide(ctInfo("203.0.113.26", "/", ctWho(map[string]string{"Authorization": "Bearer " + ctCanary})))
	settle(g)
	if d.Respond.Status != 401 || rec.got() != want("evict:s1|u1") || errs.has("rotate failed") != 1 || errs.has("isolate boom") != 1 {
		t.Fatalf("%+v %q", d, rec.got())
	}
	if g.Contain().Hooks.Failed != 2 {
		t.Fatal(g.Contain().Hooks)
	}
	tr2 := rec.trap()
	tr2.Identify = func(Info) Identity { panic("who") }
	g2 := ctGuard(tr2, errs, nil)
	if d := g2.Decide(ctInfo("203.0.113.27", "/admin/backup.zip", ctWho(nil))); d.Respond.Status != 404 || errs.has("who") != 1 {
		t.Fatal("identify panic: no identity, logged, request unaffected")
	}
}

func TestContainNoHookOnALaterRequestFromTheBlockedSource(t *testing.T) {
	rec := &ctRec{}
	g := ctGuard(rec.trap(), nil, func(o *Options) { o.BlockSeconds = Num(600) })
	g.Decide(ctInfo("203.0.113.28", "/admin/backup.zip", ctWho(nil)))
	settle(g)
	before := rec.got()
	if d := g.Decide(ctInfo("203.0.113.28", "/", ctWho(map[string]string{"Authorization": "Bearer " + ctCanary}))); d.Respond.Status != 403 {
		t.Fatal(d)
	}
	settle(g)
	if rec.got() != before {
		t.Fatal(rec.got())
	}
}

func TestContainDedupeAndPerMinuteCap(t *testing.T) {
	var mu sync.Mutex
	now := 1e6
	clock := func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	rec, errs := &ctRec{}, &ctErrs{}
	tr := rec.trap()
	tr.Components, tr.MaxPerMinute, tr.DedupeSeconds = nil, Num(3), Num(10)
	g := ctGuard(tr, errs, func(o *Options) { o.Now = clock })
	hit := func(ip, s string) {
		g.Decide(ctInfo(ip, "/admin/backup.zip", ctWho(map[string]string{"X-Session": s})))
		settle(g)
	}
	hit("203.0.113.30", "same")
	hit("203.0.113.31", "same")
	if n := len(strings.Split(rec.got(), ",")); n != 1 {
		t.Fatalf("one evict per identity: %q", rec.got())
	}
	for i := 0; i < 4; i++ {
		hit("203.0.113.4"+string(rune('0'+i)), "s"+string(rune('0'+i)))
	}
	if n := len(strings.Split(rec.got(), ",")); n != 3 || errs.has("cap (3 a minute)") != 2 {
		t.Fatalf("cap: %q %v", rec.got(), errs.l)
	}
	mu.Lock()
	now += 60000
	mu.Unlock()
	hit("203.0.113.50", "same")
	if n := len(strings.Split(rec.got(), ",")); n != 4 {
		t.Fatalf("after the window: %q", rec.got())
	}
}

func TestContainRotateOncePerProcessFailedRetriesConcurrentOnce(t *testing.T) {
	var mu sync.Mutex
	now := 0.0
	clock := func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	adv := func(ms float64) { mu.Lock(); now += ms; mu.Unlock() }
	rec := &ctRec{}
	g := ctGuard(&Trap{OnRotate: rec.trap().OnRotate, Keys: map[string]string{"d-canary": "stripe-live"}, DedupeSeconds: Num(10)}, nil, func(o *Options) { o.Now = clock })
	canary := map[string]string{"Authorization": "Bearer " + ctCanary}
	for i := 0; i < 3; i++ {
		adv(60000)
		g.Decide(ctInfo("203.0.113.6"+string(rune('0'+i)), "/", canary))
		settle(g)
	}
	if rec.got() != want("rotate:stripe-live") {
		t.Fatalf("once per process: %q", rec.got())
	}
	var n int
	var nmu sync.Mutex
	flaky := func(string, ContainContext) error {
		nmu.Lock()
		defer nmu.Unlock()
		n++
		if n == 1 {
			return errors.New("down")
		}
		return nil
	}
	g2 := ctGuard(&Trap{OnRotate: flaky, Keys: map[string]string{"d-canary": "k"}, DedupeSeconds: Num(10)}, nil, func(o *Options) { o.Now = clock })
	for i := 0; i < 3; i++ {
		adv(11000)
		g2.Decide(ctInfo("203.0.113.7"+string(rune('0'+i)), "/", canary))
		settle(g2)
	}
	if n != 2 {
		t.Fatalf("failed, retried after dedupe, then never again: %d", n)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var m int
	slow := func(string, ContainContext) error {
		nmu.Lock()
		m++
		nmu.Unlock()
		close(started)
		<-release
		return nil
	}
	g3 := ctGuard(&Trap{OnRotate: slow, Keys: map[string]string{"d-canary": "k"}, DedupeSeconds: Num(10)}, nil, func(o *Options) { o.Now = clock })
	g3.Decide(ctInfo("203.0.113.80", "/", canary))
	<-started
	adv(20000) // past dedupe: only the in-flight mark stops the second
	g3.Decide(ctInfo("203.0.113.81", "/", canary))
	close(release)
	settle(g3)
	if m != 1 {
		t.Fatalf("two concurrent hits ran %d rotates", m)
	}
}

func TestContainTarpitBoundsTargetsCapAndCancel(t *testing.T) {
	big := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(1e9), MaxConcurrent: Num(1e9)}}, nil, nil)
	if s := big.Contain().Tarpit; s.DelayMs != 30000 || s.MaxConcurrent != 1024 {
		t.Fatal(s)
	}
	if s := ctGuard(&Trap{Tarpit: &Tarpit{}}, nil, nil).Contain().Tarpit; s.DelayMs != 5000 || s.MaxConcurrent != 32 {
		t.Fatal(s)
	}
	g := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(200), MaxConcurrent: Num(2)}}, nil, func(o *Options) { o.BlockSeconds = Num(600) })
	for _, c := range []struct {
		ip, url string
		h       map[string]string
		want    bool
	}{{"203.0.113.90", "/admin/backup.zip", nil, true}, {"203.0.113.90", "/", nil, true}, {"198.51.100.2", "/", nil, false},
		{"198.51.100.3", "/?q=' OR 1=1 --", nil, false}, {"198.51.100.4", "/", map[string]string{"Authorization": "Bearer " + ctCanary}, false}} {
		if d := g.Decide(ctInfo(c.ip, c.url, c.h)); d.Tarpit != c.want {
			t.Fatalf("%s %s: tarpit %v", c.ip, c.url, d.Tarpit)
		}
	}
	t0 := time.Now()
	var wg sync.WaitGroup
	res := make([]bool, 2)
	for i := range res {
		wg.Add(1)
		go func(i int) { defer wg.Done(); res[i] = g.Tarpit(context.Background(), "") }(i)
	}
	for g.Contain().Tarpit.Active < 2 {
		time.Sleep(time.Millisecond)
	}
	t1 := time.Now()
	if g.Tarpit(context.Background(), "") || time.Since(t1) > 50*time.Millisecond {
		t.Fatal("no free slot = no wait")
	}
	wg.Wait()
	if !res[0] || !res[1] || time.Since(t0) < 190*time.Millisecond {
		t.Fatal(res, time.Since(t0))
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	t2 := time.Now()
	if !g.Tarpit(ctx, "") || time.Since(t2) > 150*time.Millisecond || g.Contain().Tarpit.Active != 0 {
		t.Fatal("a cancelled context frees the slot at once")
	}
}

func TestContainTarpitThroughMiddlewareAndCheckWrap(t *testing.T) {
	g := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(150)}}, nil, nil)
	r := httptest.NewRequest("GET", "/admin/backup.zip", nil)
	r.RemoteAddr = "203.0.113.95:1"
	w := httptest.NewRecorder()
	t0 := time.Now()
	g.Middleware(http.NotFoundHandler()).ServeHTTP(w, r)
	if w.Code != 404 || time.Since(t0) < 140*time.Millisecond {
		t.Fatal(w.Code, time.Since(t0))
	}
	g2 := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(3000)}}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	r2 := httptest.NewRequest("GET", "/admin/backup.zip", nil).WithContext(ctx)
	r2.RemoteAddr = "203.0.113.96:1"
	t1 := time.Now()
	pass, _, _, done := g2.CheckWrap(httptest.NewRecorder(), r2)
	done()
	if pass || time.Since(t1) > time.Second || g2.Contain().Tarpit.Active != 0 {
		t.Fatal("a hung-up client ends the wait")
	}
}

// ---- XD025B fix round (REVIEW-AUTO-XD025 items 1, 3-5; item 2 has no Go path: a go statement cannot fail) ----------

func TestContainTarpitOneWaitPerSource(t *testing.T) {
	g := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(300), MaxConcurrent: Num(8)}}, nil, func(o *Options) { o.BlockSeconds = Num(600) })
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("GET", "/admin/backup.zip", nil)
			r.RemoteAddr = "203.0.113.120:1"
			g.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	wg.Wait()
	if s := g.Contain().Tarpit; s.Peak != 1 || s.Applied != 1 || s.Skipped != 5 {
		t.Fatalf("one blocked source holds at most one wait: %+v", s)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := httptest.NewRequest("GET", "/admin/backup.zip", nil)
			r.RemoteAddr = "203.0.113.13" + string(rune('0'+i)) + ":1"
			g.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
		}(i)
	}
	wg.Wait()
	if s := g.Contain().Tarpit; s.Peak != 4 || s.Active != 0 {
		t.Fatalf("distinct sources still wait: %+v", s)
	}
}

func TestContainCrossSiteCanaryRotatesButNeverEvictsOrIsolates(t *testing.T) {
	canary := map[string]string{"Authorization": "Bearer " + ctCanary, "X-User": "victim", "X-Session": "vs"}
	cross := []map[string]string{{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
		{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
		{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, {"Sec-Fetch-Mode": "no-cors"},
		{"Origin": "https://evil.example", "Host": "app.example"}, {"Origin": "null", "Host": "app.example"}}
	mk := func(extra map[string]string) map[string]string {
		h := map[string]string{}
		for k, v := range canary {
			h[k] = v
		}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	for i, h := range cross {
		rec := &ctRec{}
		tr := rec.trap()
		tr.Components["d-canary"] = "payments"
		g := ctGuard(tr, nil, nil)
		g.Decide(ctInfo("203.0.113.18"+string(rune('0'+i)), "/", mk(h)))
		settle(g)
		if rec.got() != "rotate:stripe-live" {
			t.Fatalf("case %d %v: %q", i, h, rec.got())
		}
	}
	for i, h := range []map[string]string{ctSame, {"Origin": "https://app.example", "Host": "app.example"}, {}} {
		rec := &ctRec{}
		tr := rec.trap()
		tr.Components["d-canary"] = "payments"
		g := ctGuard(tr, nil, nil)
		g.Decide(ctInfo("203.0.113.19"+string(rune('0'+i)), "/", mk(h)))
		settle(g)
		if rec.got() != want("rotate:stripe-live,isolate:payments,evict:vs|victim") {
			t.Fatalf("allowed case %d: %q", i, rec.got())
		}
	}
}

func TestContainIdentifiersReachEvictWholeAndNeverCollide(t *testing.T) {
	var mu sync.Mutex
	var got []Identity
	errs := &ctErrs{}
	tr := &Trap{
		Identify: func(i Info) Identity {
			return Identity{UserID: i.Headers.Get("X-User"), SessionID: i.Headers.Get("X-Session")}
		},
		OnEvict: func(id Identity, _ ContainContext) error { mu.Lock(); got = append(got, id); mu.Unlock(); return nil },
	}
	g := ctGuard(tr, errs, nil)
	long1, long2 := strings.Repeat("s", 300)+"-one", strings.Repeat("s", 300)+"-two"
	ids := []Identity{{SessionID: long1}, {SessionID: long2}, {SessionID: "a|b"}, {SessionID: "a", UserID: "b"}}
	for i, id := range ids {
		h := map[string]string{"X-Session": id.SessionID}
		for k, v := range ctSame {
			h[k] = v
		}
		if id.UserID != "" {
			h["X-User"] = id.UserID
		}
		g.Decide(ctInfo("203.0.113.20"+string(rune('0'+i)), "/admin/backup.zip", h))
	}
	settle(g)
	seen := map[Identity]bool{}
	for _, id := range got {
		seen[id] = true
	}
	for _, id := range ids {
		if !seen[id] {
			t.Fatalf("evict did not get %q|%q whole (got %d calls)", id.SessionID, id.UserID, len(got))
		}
	}
	got = nil
	h := map[string]string{"X-Session": strings.Repeat("x", 5000)}
	for k, v := range ctSame {
		h[k] = v
	}
	g.Decide(ctInfo("203.0.113.210", "/admin/backup.zip", h))
	settle(g)
	if len(got) != 0 || errs.has("over 4096 bytes") != 1 {
		t.Fatalf("an over-long identity is refused, never cut short: %d %v", len(got), errs.l)
	}
}

func TestContainAStalledHookNeverHoldsBackALaterOne(t *testing.T) {
	release, evicted := make(chan struct{}), make(chan struct{})
	g := ctGuard(&Trap{
		Identify: func(Info) Identity { return Identity{SessionID: "s"} },
		OnRotate: func(string, ContainContext) error { <-release; return nil },
		OnEvict:  func(Identity, ContainContext) error { close(evicted); return nil },
		Keys:     map[string]string{"d-canary": "k"},
	}, nil, nil)
	g.Decide(ctInfo("203.0.113.220", "/", map[string]string{"Authorization": "Bearer " + ctCanary}))
	select {
	case <-evicted:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("evict was held back by a stalled rotate")
	}
	close(release)
	settle(g)
}

// ---- XD025C: second fix round (REVIEW-AUTO-XD025.md items 6-7, 9 and the 20:50 Go note) ----------------------------

func TestContainTarpitOneWaitPerSourceKey(t *testing.T) {
	g := ctGuard(&Trap{Tarpit: &Tarpit{DelayMs: Num(3000), MaxConcurrent: Num(8)}}, nil, nil)
	for _, p := range [][2]string{{"2001:db8:1:2::10", "2001:db8:1:2::20"}, {"203.0.113.5", "::ffff:203.0.113.5"}, {"unix-socket", "unix-socket"}} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan bool)
		go func() { done <- g.Tarpit(ctx, p[0]) }()
		for g.Contain().Tarpit.Active == 0 {
			time.Sleep(time.Millisecond)
		}
		if g.Tarpit(context.Background(), p[1]) {
			t.Fatalf("%s then %s: one source key, one wait", p[0], p[1])
		}
		cancel()
		<-done
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, s := range []string{"sock-a", "sock-b"} {
		go g.Tarpit(ctx, s)
	}
	deadline := time.Now().Add(2 * time.Second)
	for g.Contain().Tarpit.Active != 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if a := g.Contain().Tarpit.Active; a != 2 {
		t.Fatalf("two different unparsable sources each wait (raw fallback): active %d", a)
	}
}

func TestContainUnmarkedCanaryWithAmbientCredsRotatesOnly(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+ctCanary))
	mk := func(kv ...string) map[string]string {
		h := map[string]string{"X-User": "victim", "X-Session": "vs", "Authorization": "Bearer " + ctCanary}
		for i := 0; i+1 < len(kv); i += 2 {
			h[kv[i]] = kv[i+1]
		}
		return h
	}
	for i, h := range []map[string]string{mk("Authorization", basic), mk("Cookie", "sid=vs"),
		mk("Referer", "https://evil.example/x", "Host", "app.example"), mk("Upgrade-Insecure-Requests", "1"),
		mk("Referer", "not a url", "Host", "app.example"), mk("Referer", "https://app.example/")} {
		rec := &ctRec{}
		tr := rec.trap()
		tr.Components["d-canary"] = "payments"
		g := ctGuard(tr, nil, nil)
		g.Decide(ctInfo("203.0.113.23"+string(rune('0'+i)), "/", h))
		settle(g)
		if rec.got() != "rotate:stripe-live" {
			t.Fatalf("ambient case %d %v: %q", i, h, rec.got())
		}
	}
	same := func(kv ...string) map[string]string {
		h := mk(kv...)
		for k, v := range ctSame {
			h[k] = v
		}
		return h
	}
	for i, h := range []map[string]string{mk("Referer", "https://app.example/p", "Host", "app.example"),
		same("Authorization", basic), same("Cookie", "sid=1")} {
		rec := &ctRec{}
		tr := rec.trap()
		tr.Components["d-canary"] = "payments"
		g := ctGuard(tr, nil, nil)
		g.Decide(ctInfo("203.0.113.24"+string(rune('0'+i)), "/", h))
		settle(g)
		if rec.got() != want("rotate:stripe-live,isolate:payments,evict:vs|victim") {
			t.Fatalf("allowed case %d %v: %q", i, h, rec.got())
		}
	}
	// through the middleware (lower-case node headers, r.Host): a Basic canary from a plain client still only rotates
	rec := &ctRec{}
	g := ctGuard(rec.trap(), nil, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr, r.Host = "203.0.113.250:1", "app.example"
	r.Header.Set("Authorization", basic)
	r.Header.Set("X-Session", "vs")
	g.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r)
	settle(g)
	if rec.got() != "rotate:stripe-live" {
		t.Fatalf("middleware Basic canary: %q", rec.got())
	}
}

func TestContainStalledEvictsNeverBlockRotate(t *testing.T) {
	old := containLiveMax
	containLiveMax = 2
	defer func() { containLiveMax = old }()
	release, rotated := make(chan struct{}), make(chan struct{}, 1)
	errs := &ctErrs{}
	g := ctGuard(&Trap{Identify: func(i Info) Identity { return Identity{SessionID: i.Headers.Get("X-Session")} },
		OnEvict:  func(Identity, ContainContext) error { <-release; return nil },
		OnRotate: func(string, ContainContext) error { rotated <- struct{}{}; return nil },
		Keys:     map[string]string{"d-canary": "k"}}, errs, nil)
	defer func() { close(release); settle(g) }()
	for i := 0; i < 3; i++ {
		g.Decide(ctInfo("203.0.113.1"+string(rune('0'+i)), "/admin/backup.zip", ctWho(map[string]string{"X-Session": "s" + string(rune('0'+i))})))
	}
	if errs.has("evict hook not started") != 1 {
		t.Fatalf("the third evict hits the evict cap: %v", errs.l)
	}
	if f := g.Contain().Hooks.Failed; f != 1 {
		t.Fatalf("refused evict counted failed: %d", f)
	}
	g.Decide(ctInfo("203.0.113.20", "/", map[string]string{"Authorization": "Bearer " + ctCanary}))
	select {
	case <-rotated:
	case <-time.After(2 * time.Second):
		t.Fatal("rotate still runs while evicts are stalled")
	}
}

// W11A items 2 + 5: an evict still running past DedupeSeconds is not started again for that identity; a hold older
// than 600 s re-arms (OnError told, Hooks.Rearmed counted), the same as every other port.
func TestContainW11AInFlightHoldEveryKindAndRearmed(t *testing.T) {
	var mu sync.Mutex
	now := 1e6
	clock := func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	adv := func(ms float64) { mu.Lock(); now += ms; mu.Unlock() }
	var nmu sync.Mutex
	n := 0
	started, release := make(chan struct{}, 4), make(chan struct{})
	errs := &ctErrs{}
	g := ctGuard(&Trap{Identify: func(Info) Identity { return Identity{UserID: "u", SessionID: "s"} },
		OnEvict: func(Identity, ContainContext) error {
			nmu.Lock()
			n++
			nmu.Unlock()
			started <- struct{}{}
			<-release
			return nil
		},
		DedupeSeconds: Num(10)}, errs, func(o *Options) { o.Now = clock })
	hit := func(ip string) { g.Decide(ctInfo(ip, "/admin/backup.zip", ctWho(nil))) }
	hit("203.0.113.140")
	<-started
	adv(60000) // past DedupeSeconds, the first evict still running
	hit("203.0.113.141")
	if nmu.Lock(); n != 1 {
		nmu.Unlock()
		t.Fatalf("a second evict of the same identity started while the first still runs")
	}
	nmu.Unlock()
	if r := g.Contain().Hooks.Rearmed; r != 0 {
		t.Fatalf("rearmed = %d", r)
	}
	adv(640000) // the hold is stale (600 s)
	hit("203.0.113.142")
	<-started
	if r := g.Contain().Hooks.Rearmed; r != 1 {
		t.Fatalf("rearmed = %d, want 1", r)
	}
	if errs.has("contain evict of this identity has not returned after 700 s; started again") != 1 {
		t.Fatalf("OnError not told: %v", errs.l)
	}
	close(release)
	settle(g)
}

// W11A-2 (AUTO-SEC-W11A item 1): hooks that never return must not stop containment for good: 600 s after a call
// started, its running slot is freed (OnError told), and a late return never frees a slot twice.
func TestContainW11A2StalledHooksFreeTheirSlotsAfter600s(t *testing.T) {
	old := containLiveMax
	containLiveMax = 2
	defer func() { containLiveMax = old }()
	var mu sync.Mutex
	now := 1e6
	clock := func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	release, ran := make(chan struct{}), make(chan string, 16)
	errs := &ctErrs{}
	g := ctGuard(&Trap{Identify: func(i Info) Identity { return Identity{SessionID: i.Headers.Get("X-Session")} },
		OnEvict: func(w Identity, _ ContainContext) error { ran <- w.SessionID; <-release; return nil }}, errs, func(o *Options) { o.Now = clock })
	hit := func(n int, s string) {
		g.Decide(ctInfo("198.18.0."+strconv.Itoa(n), "/admin/backup.zip", ctWho(map[string]string{"X-Session": s})))
	}
	hit(1, "s1")
	hit(2, "s2")
	hit(3, "refused")
	if errs.has("evict hook not started") != 1 {
		t.Fatalf("2 stalled hooks hold both slots: %v", errs.l)
	}
	mu.Lock()
	now += 600001
	mu.Unlock()
	hit(4, "fresh")
	got := map[string]bool{}
	for deadline := time.After(2 * time.Second); !got["fresh"]; {
		select {
		case s := <-ran:
			got[s] = true
		case <-deadline:
			close(release)
			t.Fatalf("600 s later a new containment must run: %v %v", got, errs.l)
		}
	}
	if n := errs.has("2 contain evict hook call(s) have not returned after 600 s; their running slots are freed"); n != 1 {
		t.Fatalf("W11A-3 (c): one OnError per start, with the count: %d", n)
	}
	close(release)
	settle(g)
	g.contain.mu.Lock()
	live, slots := g.contain.live["evict"], len(g.contain.slots)
	g.contain.mu.Unlock()
	if live != 0 || slots != 0 {
		t.Fatalf("the late returns freed nothing twice: live %d slots %d", live, slots)
	}
}

// W11A-3 (b): a reclaimed slot's goroutine still runs; at containAliveFactor * containLiveMax a hook is not started
// (reported) while the block for a NEW source still applies; late returns never decrement twice (AUTO-SEC-W11A item 6)
func TestContainW11A3AliveCeilingRefusesTheHookNotTheBlock(t *testing.T) {
	old := containLiveMax
	containLiveMax = 2
	defer func() { containLiveMax = old }()
	var mu sync.Mutex
	now := 1e6
	clock := func() float64 { mu.Lock(); defer mu.Unlock(); return now }
	release, ran := make(chan struct{}), make(chan string, 64)
	errs := &ctErrs{}
	g := ctGuard(&Trap{Identify: func(i Info) Identity { return Identity{SessionID: i.Headers.Get("X-Session")} }, MaxPerMinute: ctF(1000),
		OnEvict: func(w Identity, _ ContainContext) error { ran <- w.SessionID; <-release; return nil }}, errs, func(o *Options) { o.Now = clock })
	n := 0
	hit := func(s string) string {
		n++
		ip := "198.18.0." + strconv.Itoa(n)
		g.Decide(ctInfo(ip, "/admin/backup.zip", ctWho(map[string]string{"X-Session": s})))
		return ip
	}
	for r := 0; r < 4; r++ {
		hit("a" + strconv.Itoa(r) + "-0")
		hit("a" + strconv.Itoa(r) + "-1")
		mu.Lock()
		now += 600001
		mu.Unlock()
	}
	for i := 0; i < 8; i++ {
		select {
		case <-ran:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("8 stalled hooks should have started: %v", errs.l)
		}
	}
	// W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
	if h := g.Contain().Hooks; !h.Saturated || h.Alive["evict"] != 8 || h.Alive["rotate"] != 0 || h.Alive["isolate"] != 0 {
		close(release)
		t.Fatalf("stats at the ceiling: saturated %v alive %v", h.Saturated, h.Alive)
	}
	ip := hit("over")
	select {
	case s := <-ran:
		close(release)
		t.Fatalf("8 goroutines still running: %q must not start", s)
	case <-time.After(100 * time.Millisecond):
	}
	if errs.has("8 contain evict hook calls still alive (stalled ones included); evict hook not started") != 1 {
		close(release)
		t.Fatalf("refusal reported once: %v", errs.l)
	}
	if d := g.Decide(ctInfo(ip, "/", nil)); d.Respond == nil || d.Respond.Status != 403 {
		close(release)
		t.Fatalf("the block for that NEW source still applies: %+v", d)
	}
	close(release)
	settle(g)
	g.contain.mu.Lock()
	alive, live, slots := g.contain.alive["evict"], g.contain.live["evict"], len(g.contain.slots)
	g.contain.mu.Unlock()
	if alive != 0 || live != 0 || slots != 0 {
		t.Fatalf("late returns decremented once each: alive %d live %d slots %d", alive, live, slots)
	}
	if h := g.Contain().Hooks; h.Saturated || h.Alive["evict"] != 0 {
		t.Fatalf("the returns cleared it: saturated %v alive %v", h.Saturated, h.Alive)
	}
}

// W11A-3 (d): no injected clock: slot age is monotonic, so a wall-clock step never frees running slots
func TestContainW11A3SlotAgeIsMonotonic(t *testing.T) {
	a := containMonoMs()
	time.Sleep(5 * time.Millisecond)
	if b := containMonoMs(); b-a < 4 || b-a > 5000 {
		t.Fatalf("monotonic ms clock: %v -> %v", a, b)
	}
	c := newContain(&Trap{OnEvict: func(Identity, ContainContext) error { return nil }}, func(error) {}, func() float64 { return 1e15 })
	if c.slotNow() > 1e12 {
		t.Fatal("without an injected Options.Now, slot age must not read the wall clock")
	}
}

func ctF(v float64) *float64 { return &v }
