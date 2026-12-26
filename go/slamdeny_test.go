package xdefend

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// XD031: a slammed body-reading rule applies the block-mode body refusals in observe mode (too large, encoding,
// uninspectable); a slam on a rule that does not read the body, or for another method, does not.
func TestSlamForcedBodyRefusalsInObserveMode(t *testing.T) {
	big := strings.Repeat("a", 70<<10)
	cases := []struct {
		name, ct, ce, body string
		want               int
	}{
		{"too large", "text/plain", "", big, 413},
		{"encoding", "text/plain", "br", "x", 415},
		{"uninspectable", "text/plain; charset=klingon", "", "x", 403},
	}
	for _, rule := range []string{"ssrf.metadata-host", "money.negative-amount", "probe.secret-file"} {
		for _, c := range cases {
			for _, method := range []string{"POST", "PUT"} {
				rep := &fakeReporter{}
				g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), MaxRead: 64 << 10})
				rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": rule, "method": "POST"}}})
				h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
				r := httptest.NewRequest(method, "/upload", strings.NewReader(c.body))
				r.Header.Set("Content-Type", c.ct)
				if c.ce != "" {
					r.Header.Set("Content-Encoding", c.ce)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want := 200
				if method == "POST" && rule != "probe.secret-file" {
					want = c.want
				}
				if w.Code != want {
					t.Errorf("%s / %s / %s: %d, want %d", rule, c.name, method, w.Code, want)
				}
			}
		}
	}
}

// XD031: slamBodyRules is every rule whose procedure reads the body.
func TestSlamBodyRulesMatchRulesJSON(t *testing.T) {
	var s struct {
		Rules []struct{ ID, Procedure string }
	}
	if err := json.Unmarshal(rulesJSON, &s); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, r := range s.Rules {
		if regexp.MustCompile(`\bbody\b`).MatchString(r.Procedure) {
			want = append(want, r.ID)
		}
	}
	got := append([]string(nil), slamBodyRules...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("slamBodyRules %v, rules.json body readers %v", got, want)
	}
}

// XD031: a cut target is reported as slam_blocked with no slam ref; Slam() never shows the internal folds.
func TestSlamCutTargetAndPublicState(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
	rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "path": "/Adm%C4%B0n", "method": "GET"}}})
	if d := g.Decide(get("/x#/../admin")); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("raw '#': %+v", d)
	}
	rep.mu.Lock()
	last := rep.traps[len(rep.traps)-1]
	rep.mu.Unlock()
	if last.Ref != "" {
		t.Fatalf("cut target ref %q, want none", last.Ref)
	}
	if st := g.Slam(); len(st.Slams) != 1 || st.Slams[0].folds != nil || st.Slams[0].Path != "/admi̇n" {
		t.Fatalf("public slam state %+v", st)
	}
}

// XD031 fix round (HIGH): the forced refusal of a body read the wrong way under a slammed body-reading rule applies
// even when another (observe-only) rule matched: observe mode, unknown charset, a path that hits probe.secret-file.
func TestSlamForcedBodyRefusalWithOtherRuleMatched(t *testing.T) {
	for _, c := range []struct {
		rule string
		want int
	}{{"money.negative-amount", 403}, {"ssrf.metadata-host", 403}, {"probe.scanner-ua", 200}} {
		var events []Event
		rep := &fakeReporter{}
		g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), OnEvent: func(e Event) { events = append(events, e) }})
		rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": c.rule, "method": "POST"}}})
		h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
		r := httptest.NewRequest("POST", "/.env?x=1", strings.NewReader("x"))
		r.Header.Set("Content-Type", "text/plain; charset=klingon")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.rule, w.Code, c.want)
		}
		if len(events) == 0 || events[0].RuleID != "probe.secret-file" || events[0].Action != "observed" {
			t.Errorf("%s: the matched rule is reported as observed: %+v", c.rule, events)
		}
	}
}

// XD031C: a body Decide cannot write as JSON text (a channel, a func, a cycle) counts as unread: a slammed body-reading
// rule refuses it (403, body.unscanned); without the slam it goes on (observe mode)
func TestSlamUnserialisableBodyRefused(t *testing.T) {
	cyc := map[string]any{"amount": -5}
	cyc["self"] = cyc
	bodies := map[string]any{"chan": map[string]any{"c": make(chan int)}, "func": map[string]any{"f": func() {}}, "cycle": cyc}
	for _, rule := range []string{"money.negative-amount", "ssrf.metadata-host", ""} {
		for name, b := range bodies {
			rep := &fakeReporter{}
			g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false)})
			if rule != "" {
				rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": rule, "method": "POST"}}})
			}
			d := g.Decide(Info{Method: "POST", URL: "/pay", IP: "203.0.113.50", Body: b})
			want, wantRule := 403, unscannedID
			if rule == "" {
				want, wantRule = 200, ""
			}
			got := 200
			if d.Respond != nil {
				got = d.Respond.Status
			}
			if got != want || d.Rule != wantRule {
				t.Errorf("%q %s: %d %q, want %d %q", rule, name, got, d.Rule, want, wantRule)
			}
		}
	}
}

// XD031D (REVIEW-XD-PR89): an unread body is refused under a slammed body-reading rule whatever the Disable toggles say
// (body.too-large off keeps large uploads working; it must not let a padded body past a slammed rule), in any mode;
// without a slam the toggle keeps the request going.
func TestSlamUnreadBodyRefusedWithItsToggleOff(t *testing.T) {
	pad := `{"pad":"` + strings.Repeat("a", 4096) + `","amount":-5}`
	cases := []struct {
		name, disable, ct, ce, body string
	}{
		{"too large", "body.too-large", "application/json", "", pad},
		{"encoding", "body.encoding", "application/json", "br", `{"amount":-5}`},
		{"uninspectable", "body.uninspectable", "application/json; charset=klingon", "", `{"amount":-5}`},
	}
	for _, c := range cases {
		for _, mode := range []Mode{Observe, Block} {
			for _, slam := range []bool{true, false} {
				rep := &fakeReporter{}
				g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), Mode: mode, MaxRead: 1024, Disable: []string{c.disable}})
				if slam {
					rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}})
				}
				h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
				r := httptest.NewRequest("POST", "/pay", strings.NewReader(c.body))
				r.Header.Set("Content-Type", c.ct)
				if c.ce != "" {
					r.Header.Set("Content-Encoding", c.ce)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want := 200
				if slam {
					want = 403
				}
				if w.Code != want {
					t.Errorf("%s / %s / slam %v: %d, want %d", c.name, mode, slam, w.Code, want)
				}
			}
		}
	}
}

// XD031D M4: a body-rule slam on a guard with body inspection off is warned once per slam (slam_ineffective) and never
// refuses a body; a request with no body, or a guard that inspects bodies, is not warned.
func TestSlamIneffectiveWarnedOncePerSlam(t *testing.T) {
	var errs []string
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), InspectBody: Bool(false),
		OnError: func(e error) { errs = append(errs, e.Error()) }})
	slam := map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}}
	rep.apply(slam)
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	post := func(target, body string) int {
		r := httptest.NewRequest("POST", target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	count := func() (n int) {
		for _, e := range errs {
			if strings.HasPrefix(e, "slam_ineffective: body inspection off") {
				n++
			}
		}
		return
	}
	if c := post("/pay", `{"amount":-5}`); c != 200 {
		t.Fatalf("never refused: %d", c)
	}
	post("/pay", `{"amount":-5}`)
	if c := post("/pay?amount=-5", ""); c != 403 {
		t.Fatalf("the query half still enforces: %d", c)
	}
	rep.apply(slam) // the console resends it
	post("/pay", `{"amount":-5}`)
	if n := count(); n != 1 {
		t.Fatalf("warned %d times, want 1: %v", n, errs)
	}
	var errs2 []string
	rep2 := &fakeReporter{}
	g2 := New(Options{Reporter: rep2, Trap: &Trap{Slam: true}, Hints: Bool(false), OnError: func(e error) { errs2 = append(errs2, e.Error()) }})
	rep2.apply(slam)
	if d := g2.Decide(Info{Method: "POST", URL: "/pay", Headers: http.Header{"content-length": {"12"}}, Body: `{"amount":5}`}); d.Respond != nil || len(errs2) != 0 {
		t.Fatalf("inspection on: %+v %v", d, errs2)
	}
	g.Decide(Info{Method: "POST", URL: "/pay", Headers: http.Header{}})
	if n := count(); n != 1 {
		t.Fatalf("a request with no body is not warned: %v", errs)
	}
}

// REVIEW-AUTO-XD031 item 15 (XD032 E): an opaque binary multipart part is unread for a slammed body rule whether or not
// StrictUploads is on and body.unscanned enabled, also when it is the only part (no views); without a slam it passes
// (StrictUploads off, or body.unscanned disabled).
func TestSlamUnscannedPartRefusedWhateverTheToggles(t *testing.T) {
	bin := "\x00\x01\x02\x03\xff\xfe binary {\"amount\":-5}"
	only := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" + bin + "\r\n--XB--\r\n"
	withField := "--XB\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n" + only
	for _, body := range []string{only, withField} {
		for _, o := range []struct {
			strict  bool
			disable []string
		}{{false, nil}, {true, []string{"body.unscanned"}}, {false, []string{"body.unscanned"}}} {
			for _, slam := range []bool{true, false} {
				rep := &fakeReporter{}
				g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), StrictUploads: o.strict, Disable: o.disable})
				if slam {
					rep.apply(map[string]any{"slam": []any{map[string]any{"id": slamID, "seconds": 60.0, "ruleId": "money.negative-amount", "method": "POST"}}})
				}
				h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
				r := httptest.NewRequest("POST", "/pay", strings.NewReader(body))
				r.Header.Set("Content-Type", "multipart/form-data; boundary=XB")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want := 200
				if slam {
					want = 403
				}
				if w.Code != want {
					t.Errorf("parts %d / strict %v / disable %v / slam %v: %d, want %d", strings.Count(body, "--XB\r\n"), o.strict, o.disable, slam, w.Code, want)
				}
			}
		}
	}
}
