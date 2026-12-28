package xdefend

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeReporter records what the guard hands it; the test applies answers through the captured sink (the signature
// checks are the console package's job and are tested there).
type fakeReporter struct {
	mu     sync.Mutex
	sink   *Sink
	events []string
	infos  []ReportInfo
	traps  []TrapInfo
	kinds  []string
	ticks  int
	pulls  int
}

func (f *fakeReporter) Attach(s Sink) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sink != nil {
		return errString("already attached")
	}
	f.sink = &s
	return nil
}
func (f *fakeReporter) Event(rule, action string, info ReportInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, rule+"|"+action)
	f.infos = append(f.infos, info)
}
func (f *fakeReporter) Tick()                    { f.mu.Lock(); f.ticks++; f.mu.Unlock() }
func (f *fakeReporter) Pull()                    { f.mu.Lock(); f.pulls++; f.mu.Unlock() }
func (f *fakeReporter) Drain(time.Duration) bool { return true }
func (f *fakeReporter) apply(j map[string]any)   { f.sink.Apply(j) }
func (f *fakeReporter) evs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.events...)
}
func (f *fakeReporter) trapKinds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.kinds...)
}
func (f *fakeReporter) lastTrap() TrapInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.traps[len(f.traps)-1]
}
func (f *fakeReporter) Trap(kind string, i TrapInfo) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kinds = append(f.kinds, kind)
	f.traps = append(f.traps, i)
}

type errString string

func (e errString) Error() string { return string(e) }

// answer decodes a JSON answer the way the console package hands it over (encoding/json into a generic map).
func answer(t *testing.T, s string) map[string]any {
	t.Helper()
	var j map[string]any
	if err := json.Unmarshal([]byte(s), &j); err != nil {
		t.Fatal(err)
	}
	return j
}

const slamID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"

func get(url string) Info {
	return Info{Method: "GET", URL: url, Headers: http.Header{"user-agent": {"t/1"}}, IP: "203.0.113.9"}
}

func TestSlamConformance(t *testing.T) {
	var c struct {
		SlamPath []struct {
			Input         string
			CaseSensitive bool
			Expect        *string
		}
		Decisions []struct {
			ID      string
			Options struct {
				CaseSensitivePaths      bool
				AllowBlock              *bool
				Slam                    *bool
				StrictUploads           bool
				FailClosedUnknownLength bool
			}
			Slams   []map[string]any
			Request struct {
				Method, URL string
				Headers     map[string]string
				Body        json.RawMessage
				Unscanned   bool
				BodyShape   string
			}
			Expect struct {
				Status int
				Rule   *string
			}
		}
	}
	if err := json.Unmarshal(repoFile(t, "conformance/slam-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.SlamPath) < 50 || len(c.Decisions) < 30 {
		t.Fatalf("slam-cases.json too small: %d / %d", len(c.SlamPath), len(c.Decisions))
	}
	for _, sc := range c.SlamPath {
		want := ""
		if sc.Expect != nil {
			want = *sc.Expect
		}
		if got := SlamPath(sc.Input, sc.CaseSensitive); got != want {
			t.Errorf("SlamPath(%q, %v) = %q, want %q", sc.Input, sc.CaseSensitive, got, want)
		}
	}
	for _, d := range c.Decisions {
		rep := &fakeReporter{}
		trap := &Trap{Slam: d.Options.Slam == nil || *d.Options.Slam, CaseSensitivePaths: d.Options.CaseSensitivePaths}
		g := New(Options{Reporter: rep, Trap: trap, Hints: Bool(false), RateLimit: &RateLimit{Off: true}, AllowBlock: d.Options.AllowBlock, StrictUploads: d.Options.StrictUploads, FailClosedUnknownLength: d.Options.FailClosedUnknownLength})
		sl := make([]any, len(d.Slams))
		for i, s := range d.Slams {
			sl[i] = s
		}
		rep.apply(map[string]any{"slam": sl})
		info := Info{Method: d.Request.Method, URL: d.Request.URL, Headers: http.Header{"user-agent": {"slam-conformance/1"}}, IP: "203.0.113.9"}
		for k, v := range d.Request.Headers {
			info.Headers[k] = []string{v}
		}
		if b := d.Request.Body; len(b) > 0 {
			// a string = raw text; an object = a body the app parsed (json.RawMessage keeps its key order, as JS does)
			var str string
			if b[0] == '"' && json.Unmarshal(b, &str) == nil {
				info.Body = str
			} else {
				info.Body = b
			}
		}
		if d.Request.BodyShape != "" {
			info.Body = bodyOfShape(d.Request.BodyShape) // a parsed body JSON cannot hold (gen-slam-cases.mjs bodyOfShape)
		}
		if d.Request.Unscanned {
			// a body the adapter could not read: in Go the middleware's views marked uninspectable (Decide's own marker;
			// too large / encoding / unscanned are the middleware's answers, tested in slamdeny_test.go)
			info.Body = bodyViews{uninspectable: true}
		}
		dec := g.Decide(info)
		status := 200
		if dec.Respond != nil {
			status = dec.Respond.Status
		}
		wantRule := ""
		if d.Expect.Rule != nil {
			wantRule = *d.Expect.Rule
		}
		if d.Request.Unscanned && wantRule == unscannedID && dec.Rule == uninspectableID {
			wantRule = uninspectableID // the same refusal under Go's Decide marker
		}
		if status != d.Expect.Status || dec.Rule != wantRule {
			t.Errorf("%s: got %d %q, want %d %q", d.ID, status, dec.Rule, d.Expect.Status, wantRule)
		}
	}
}

func TestConsoleAnswerModeTogglesBlocks(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Hints: Bool(false)})
	if g.Local() || g.Mode() != Observe {
		t.Fatal("start: reporter mode observe")
	}
	if d := g.Decide(get("/.env")); d.Respond != nil || d.Rule != "probe.secret-file" {
		t.Fatalf("observe: %+v", d)
	}
	rep.apply(answer(t, `{"mode":"block","disable":["money.negative-amount","probe.secret-file",3],"block":["198.51.100.7",5,"nope"],"blockSeconds":60}`))
	if g.Mode() != Block {
		t.Fatal("console mode not applied")
	}
	if got := g.ConsoleDisabled(); len(got) != 1 || got[0] != "money.negative-amount" {
		t.Fatalf("only console toggles switch off: %v", got)
	}
	if d := g.Decide(get("/.env")); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("block mode from the console: %+v", d)
	}
	if !g.IsBlocked("198.51.100.7") {
		t.Fatal("console block not applied")
	}
	if d := g.Decide(get("/pay?amount=-5")); d.Rule == "money.negative-amount" {
		t.Fatalf("console toggle off still matched: %+v", d)
	}
	rep.apply(answer(t, `{"mode":"weird"}`))
	if g.Mode() != Block {
		t.Fatal("an unknown mode changed the mode")
	}
	ev := rep.evs()
	if len(ev) < 2 || ev[0] != "probe.secret-file|observed" || ev[1] != "probe.secret-file|blocked" {
		t.Fatalf("events: %v", ev)
	}
	rep.mu.Lock()
	info := rep.infos[0]
	ticks := rep.ticks
	rep.mu.Unlock()
	if info.Path != "/.env" || info.Method != "GET" || info.UserAgent != "t/1" || info.IP != "203.0.113.9" || ticks < 3 {
		t.Fatalf("report info %+v ticks %d", info, ticks)
	}
	// AllowBlock false: the console can never switch block mode on
	rep2 := &fakeReporter{}
	g2 := New(Options{Reporter: rep2, AllowBlock: Bool(false)})
	rep2.apply(answer(t, `{"mode":"block"}`))
	if g2.Mode() != Observe {
		t.Fatal("AllowBlock false must stay observe")
	}
}

func TestConsoleBlockSecondsBounds(t *testing.T) {
	now := 1e12
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Mode: Block, Now: func() float64 { return now }})
	rep.apply(answer(t, `{"block":["198.51.100.1"],"blockSeconds":999999}`))
	now += 86400*1000 - 1
	if !g.IsBlocked("198.51.100.1") {
		t.Fatal("blocked for up to a day")
	}
	now += 2
	if g.IsBlocked("198.51.100.1") {
		t.Fatal("never longer than a day")
	}
	big := make([]string, 1500)
	for i := range big {
		big[i] = "10.0." + strconv.Itoa(i/250) + "." + strconv.Itoa(i%250+1)
	}
	b, _ := json.Marshal(map[string]any{"block": big})
	rep.apply(answer(t, string(b)))
	if s := g.Sources(); s.Blocked != 1000 {
		t.Fatalf("at most 1,000 blocks per answer: %d", s.Blocked)
	}
}

func TestSlamTrapEventsAndForcedRule(t *testing.T) {
	rep := &fakeReporter{}
	var evs []Event
	var emu sync.Mutex
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false),
		OnEvent: func(e Event) { emu.Lock(); evs = append(evs, e); emu.Unlock() }})
	rep.apply(map[string]any{"slam": []any{
		map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "HEAD"},
		map[string]any{"id": "7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d", "seconds": "60", "ruleId": "probe.secret-file", "method": "GET"},
	}})
	if k := rep.trapKinds(); len(k) != 2 || k[0] != "rule_slammed" || k[1] != "rule_slammed" {
		t.Fatalf("rule_slammed once per slam: %v", k)
	}
	st := g.Slam()
	if !st.On || len(st.Slams) != 2 || st.Slams[0].Method != "GET" {
		t.Fatalf("slam state %+v", st)
	}
	// the same answer again: no second rule_slammed
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"},
		map[string]any{"id": "7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d", "seconds": 60.0, "ruleId": "probe.secret-file", "method": "GET"}}})
	if k := rep.trapKinds(); len(k) != 2 {
		t.Fatalf("re-applied slam reported again: %v", k)
	}
	for i := 0; i < 3; i++ {
		if d := g.Decide(get("/Admin/")); d.Respond == nil || d.Respond.Status != 403 || d.Rule != "" {
			t.Fatalf("slammed path: %+v", d)
		}
	}
	if k := rep.trapKinds(); len(k) != 3 || k[2] != "slam_blocked" {
		t.Fatalf("slam_blocked once a minute per source: %v", k)
	}
	if tr := rep.lastTrap(); tr.Ref != slamID || tr.Path != "/Admin/" || tr.Method != "GET" || tr.IP != "203.0.113.9" || tr.Count != 1 || tr.UserAgent != "t/1" {
		t.Fatalf("trap info %+v", tr)
	}
	if d := g.Decide(Info{Method: "POST", URL: "/admin", IP: "203.0.113.9"}); d.Respond != nil {
		t.Fatalf("other method passes: %+v", d)
	}
	if d := g.Decide(get("/admin/users")); d.Respond != nil {
		t.Fatalf("paths below pass: %+v", d)
	}
	// the slammed rule (observe mode): forced 403, action blocked on the event and the report
	if d := g.Decide(get("/.env")); d.Respond == nil || d.Respond.Status != 403 || d.Rule != "probe.secret-file" {
		t.Fatalf("forced rule: %+v", d)
	}
	ev := rep.evs()
	if ev[len(ev)-1] != "probe.secret-file|blocked" {
		t.Fatalf("forced rule report: %v", ev)
	}
	if g.IsBlocked("203.0.113.9") || g.IsHeld("203.0.113.9") {
		t.Fatal("a forced slam 403 never blocks or counts the source")
	}
	emu.Lock()
	var kinds []string
	for _, e := range evs {
		kinds = append(kinds, e.Type+"|"+e.Action+"|"+e.Ref)
	}
	emu.Unlock()
	if kinds[0] != "slam_blocked|blocked|"+slamID {
		t.Fatalf("onEvent: %v", kinds)
	}
	// [] clears
	rep.apply(map[string]any{"slam": []any{}})
	if d := g.Decide(get("/admin")); d.Respond != nil {
		t.Fatalf("[] must clear: %+v", d)
	}
	// a non-list slam leaves the list alone, the rest of the answer still applies
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"}}})
	rep.apply(map[string]any{"slam": "x", "mode": "block"})
	if d := g.Decide(get("/admin")); d.Respond == nil || g.Mode() != Block {
		t.Fatalf("non-list slam: %+v %v", d, g.Mode())
	}
}

func TestSlamExpiresAndIsOffByDefault(t *testing.T) {
	now := 1e12
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Now: func() float64 { return now }})
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 2.0, "path": "/admin", "method": "GET"}}})
	if d := g.Decide(get("/admin")); d.Respond == nil {
		t.Fatal("slam in force")
	}
	now += 2001
	if d := g.Decide(get("/admin")); d.Respond != nil {
		t.Fatal("slam expired")
	}
	for _, o := range []Options{{Reporter: &fakeReporter{}}, {Reporter: &fakeReporter{}, Trap: &Trap{Slam: true}, AllowBlock: Bool(false)}} {
		g := New(o)
		o.Reporter.(*fakeReporter).apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"}}})
		if d := g.Decide(get("/admin")); d.Respond != nil || len(g.Slam().Slams) != 0 {
			t.Fatalf("slam must be off: %+v", d)
		}
	}
}

func TestReporterNeverGetsIdentityDenyAndHintsOff(t *testing.T) {
	rep := &fakeReporter{}
	tok := "opaque-token-1"
	g := New(Options{Reporter: rep, Mode: Block, IdentityOf: func(Info) []string { return []string{tok} }, DenyList: []string{tok}})
	if d := g.Decide(get("/")); d.Rule != "identity.denied" {
		t.Fatalf("deny: %+v", d)
	}
	if ev := rep.evs(); len(ev) != 0 {
		t.Fatalf("identity deny reached the reporter: %v", ev)
	}
}

func TestReporterSecondAttachPanics(t *testing.T) {
	rep := &fakeReporter{}
	New(Options{Reporter: rep})
	defer func() {
		if recover() == nil {
			t.Fatal("a reporter attached twice must panic at New")
		}
	}()
	New(Options{Reporter: rep})
}

type panicReporter struct{ fakeReporter }

func (p *panicReporter) Event(string, string, ReportInfo) { panic("boom") }
func (p *panicReporter) Tick()                            { panic("tick") }

func TestReporterPanicFailsOpen(t *testing.T) {
	var errs int
	var mu sync.Mutex
	g := New(Options{Reporter: &panicReporter{}, Mode: Block, OnError: func(error) { mu.Lock(); errs++; mu.Unlock() }})
	if d := g.Decide(get("/.env")); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("a panicking reporter must not change the answer: %+v", d)
	}
	if d := g.Decide(get("/ok")); d.Respond != nil {
		t.Fatalf("pass: %+v", d)
	}
	mu.Lock()
	defer mu.Unlock()
	if errs < 2 {
		t.Fatalf("OnError told: %d", errs)
	}
}

// answers applied from other goroutines while requests are decided: go test -race finds any unguarded state.
func TestConsoleAnswersRaceClean(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		w := w
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				mode := "observe"
				if (i+w)%2 == 0 {
					mode = "block"
				}
				rep.apply(map[string]any{"mode": mode, "disable": []any{"money.negative-amount"}, "block": []any{"198.51.100." + strconv.Itoa(i%200+1)},
					"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/admin", "method": "GET"}}})
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				g.Decide(get("/admin"))
				g.Decide(get("/.env"))
				_ = g.Mode()
				_ = g.Slam()
				_ = g.ConsoleDisabled()
			}
		}()
	}
	wg.Wait()
}

func TestTripwireAndUnscannedReachReporter(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep})
	g.tripEvent(get("/x?secret=1"), "observed", 2)
	ev := rep.evs()
	if len(ev) != 1 || ev[0] != "response.tripwire|observed" {
		t.Fatalf("tripwire: %v", ev)
	}
	rep.mu.Lock()
	p := rep.infos[0].Path
	rep.mu.Unlock()
	if p != "/x" {
		t.Fatalf("no query in a report: %q", p)
	}
}

func TestBodyUnscannedReachesReporter(t *testing.T) {
	var s seen
	rep := &fakeReporter{}
	png := "\x89PNG\r\n\x1a\n some-binary-bytes"
	file := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" + png + "\r\n--XB--\r\n"
	h := New(Options{Mode: Block, Reporter: rep, StrictUploads: true}).Middleware(s.handler())
	if w := serve(h, post("/upload?x=1", "multipart/form-data; boundary=XB", file)); w.Code != 403 {
		t.Fatalf("strict uploads: %d", w.Code)
	}
	ev := rep.evs()
	if len(ev) != 1 || ev[0] != "body.unscanned|blocked" {
		t.Fatalf("reporter events %v", ev)
	}
	rep.mu.Lock()
	defer rep.mu.Unlock()
	if rep.infos[0].Path != "/upload" || rep.infos[0].Method != "POST" {
		t.Fatalf("info %+v", rep.infos[0])
	}
}

// review XD030 LOW: a full trap-source table never calls OnError once per dropped slam_blocked on the request path.
func TestTrapSourceDropsToldOncePerSecond(t *testing.T) {
	rep := &fakeReporter{}
	var mu sync.Mutex
	var errs []string
	now := 1_000_000.0
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), RateLimit: &RateLimit{Off: true},
		Now:     func() float64 { mu.Lock(); defer mu.Unlock(); return now },
		OnError: func(e error) { mu.Lock(); errs = append(errs, e.Error()); mu.Unlock() }})
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 600.0, "path": "/admin", "method": "GET"}}})
	ip := func(i int) string {
		return "10." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255)
	}
	for i := 0; i < trapSources+500; i++ {
		g.Decide(Info{Method: "GET", URL: "/admin", IP: ip(i)})
	}
	count := func() (int, string) {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, e := range errs {
			if strings.Contains(e, "trap sources") {
				n++
			}
		}
		return n, strings.Join(errs, "\n")
	}
	if n, all := count(); n != 1 || !strings.Contains(all, "; 1 trap events dropped") {
		t.Fatalf("500 drops in one second: %d OnError calls, want 1: %s", n, all)
	}
	mu.Lock()
	now += 1500
	mu.Unlock()
	g.Decide(Info{Method: "GET", URL: "/admin", IP: ip(trapSources + 600)})
	// 501: the rule_slammed event at apply holds one of the 5,000 slots
	if n, all := count(); n != 2 || !strings.Contains(all, "; 501 trap events dropped") {
		t.Fatalf("the next second's report carries the count: %d: %s", n, all)
	}
}

// W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam.
func TestTrapSourceCapNeverDropsRuleSlammed(t *testing.T) {
	rep := &fakeReporter{}
	now := 1_000_000.0
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), RateLimit: &RateLimit{Off: true},
		Now: func() float64 { return now }, OnError: func(error) {}})
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 600.0, "path": "/admin", "method": "GET"}}})
	ip := func(i int) string {
		return "10." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255)
	}
	for i := 0; i < trapSources+10; i++ {
		g.Decide(Info{Method: "GET", URL: "/admin", IP: ip(i)})
	}
	count := func(kind string) (n int, refs []string) {
		rep.mu.Lock()
		defer rep.mu.Unlock()
		for i, k := range rep.kinds {
			if k == kind {
				n++
				refs = append(refs, rep.traps[i].Ref)
			}
		}
		return
	}
	if n, _ := count("slam_blocked"); n != trapSources-1 {
		t.Fatalf("the table is full: %d slam_blocked, want %d (the first rule_slammed holds one slot)", n, trapSources-1)
	}
	const id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 600.0, "path": "/admin", "method": "GET"},
		map[string]any{"id": id2, "seconds": 600.0, "path": "/export", "method": "GET"}}})
	if n, refs := count("rule_slammed"); n != 2 || refs[1] != id2 {
		t.Fatalf("the new slam's rule_slammed is sent: %d %v", n, refs)
	}
	if r := g.Decide(Info{Method: "GET", URL: "/admin", IP: "10.200.0.1"}); r.Respond == nil || r.Respond.Status != 403 {
		t.Fatalf("blocking is unaffected: %+v", r)
	}
	if n, _ := count("slam_blocked"); n != trapSources-1 {
		t.Fatalf("a new attacker source is still capped: %d", n)
	}
}

// bodyOfShape builds request.bodyShape: "cycle" = {amount: 5, self: <itself>}; "deep" = {a: {a: ... {amount: -5}}},
// 20000 levels (gen-slam-cases.mjs bodyOfShape)
func bodyOfShape(shape string) any {
	if shape == "cycle" {
		o := map[string]any{"amount": 5}
		o["self"] = o
		return o
	}
	var o any = map[string]any{"amount": -5}
	for i := 0; i < 20000; i++ {
		o = map[string]any{"a": o}
	}
	return o
}
