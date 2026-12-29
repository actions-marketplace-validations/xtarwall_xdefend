package xdefend

// Row 55 + AVAD L2/L3 in the Go port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
// replayed on IdentityList and ToAVAD, the response feed golden (python/tests/fixtures/response_feed_golden.json, from
// feeds.js) on the three formatters, then the guard wiring.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type l2l3Step struct {
	At     float64         `json:"at"`
	Op     string          `json:"op"`
	Args   []any           `json:"args"`
	JSON   string          `json:"json"`
	Body   string          `json:"body"`
	Header string          `json:"header"`
	Expect json.RawMessage `json:"expect"`
}

type l2l3Case struct {
	ID      string         `json:"id"`
	Options map[string]any `json:"options"`
	Steps   []l2l3Step     `json:"steps"`
}

type l2l3File struct {
	StartMs float64 `json:"startMs"`
	Tokens  []struct {
		Token    string `json:"token"`
		Accepted bool   `json:"accepted"`
	} `json:"tokens"`
	Sequences []l2l3Case `json:"sequences"`
	Orders    []l2l3Case `json:"orders"`
	Responses []struct {
		ID    string          `json:"id"`
		Event map[string]any  `json:"event"`
		Opts  map[string]any  `json:"opts"`
		Avad  json.RawMessage `json:"avad"`
	} `json:"responses"`
}

func loadL2L3(t *testing.T) l2l3File {
	t.Helper()
	raw, err := os.ReadFile("../conformance/avad-l2-l3-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var f l2l3File
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func canonJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(x)
	return string(out)
}

func optNum(m map[string]any, k string) *float64 {
	if v, ok := m[k].(float64); ok {
		return &v
	}
	return nil
}

func replayL2L3(t *testing.T, start float64, c l2l3Case) {
	t.Helper()
	clock := start
	str := func(k string) string { s, _ := c.Options[k].(string); return s }
	l, err := NewIdentityList(IdentityListOptions{MaxEntries: optNum(c.Options, "maxEntries"), MaxTtlSeconds: optNum(c.Options, "maxTtlSeconds"),
		DefaultTtlSeconds: optNum(c.Options, "defaultTtlSeconds"), OrgID: str("orgId"), OrderKey: str("orderKey"), OriginID: str("originId"),
		Now: func() float64 { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	arg := func(s l2l3Step, i int) string { v, _ := s.Args[i].(string); return v }
	for i, s := range c.Steps {
		clock = start + s.At
		var got any
		switch s.Op {
		case "add":
			if len(s.Args) > 1 {
				if n, ok := s.Args[1].(float64); ok {
					got = l.AddFor(arg(s, 0), n)
					break
				}
			}
			got = l.Add(arg(s, 0)) // a ttl that is not a number (a string, a bool, null) gets the default
		case "has":
			got = l.Has(arg(s, 0))
		case "remove":
			got = l.Remove(arg(s, 0))
		case "size":
			got = l.Size()
		case "snapshot":
			got = l.Snapshot()
		case "expiresAt":
			if x, ok := l.ExpiresAt(arg(s, 0)); ok {
				got = x
			}
		case "load", "loadJson":
			data := []byte(s.JSON)
			if s.Op == "load" {
				data, _ = json.Marshal(s.Args[0])
			}
			if n, err := l.Load(data); err != nil {
				got = "throws"
			} else {
				got = n
			}
		case "order":
			r := l.ApplySignedOrder(s.Body, s.Header)
			if r.OK {
				got = map[string]any{"ok": true, "applied": r.Applied}
			} else {
				got = map[string]any{"ok": false, "reason": r.Reason}
			}
		default:
			t.Fatalf("%s: unknown op %q", c.ID, s.Op)
		}
		var want any
		if err := json.Unmarshal(s.Expect, &want); err != nil {
			t.Fatal(err)
		}
		if g, w := canonJSON(t, got), canonJSON(t, want); g != w {
			t.Errorf("%s step %d (%s): got %s, want %s", c.ID, i, s.Op, g, w)
		}
	}
}

func TestIdentityListTokens(t *testing.T) {
	for _, x := range loadL2L3(t).Tokens {
		if IsIdentityToken(x.Token) != x.Accepted {
			t.Errorf("IsIdentityToken(%q) = %v, want %v", x.Token, !x.Accepted, x.Accepted)
		}
	}
}

func TestIdentityListSequences(t *testing.T) {
	f := loadL2L3(t)
	if len(f.Sequences) < 17 {
		t.Fatalf("only %d sequences", len(f.Sequences))
	}
	for _, c := range f.Sequences {
		t.Run(c.ID, func(t *testing.T) { replayL2L3(t, f.StartMs, c) })
	}
}

// TestIdentityListSequences3d replays the two W13M-3d eviction vectors (a live console-order entry is never evicted,
// on a local add or an order) from a port-local copy; delete it with go/testdata/identity-list-3d-sequences.json once
// PR #130 merges and the root conformance file carries them.
func TestIdentityListSequences3d(t *testing.T) {
	raw, err := os.ReadFile("testdata/identity-list-3d-sequences.json")
	if err != nil {
		t.Fatal(err)
	}
	var f l2l3File
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Sequences) != 2 {
		t.Fatalf("want 2 sequences, got %d", len(f.Sequences))
	}
	for _, c := range f.Sequences {
		t.Run(c.ID, func(t *testing.T) { replayL2L3(t, f.StartMs, c) })
	}
}

func TestIdentityListOrders(t *testing.T) {
	f := loadL2L3(t)
	if len(f.Orders) < 19 {
		t.Fatalf("only %d orders", len(f.Orders))
	}
	for _, c := range f.Orders {
		t.Run(c.ID, func(t *testing.T) { replayL2L3(t, f.StartMs, c) })
	}
}

// eventFromMap reads a golden event (JS null or a missing key = absent).
func eventFromMap(m map[string]any) Event {
	s := func(k string) (string, bool) { v, ok := m[k].(string); return v, ok }
	ev := Event{}
	ev.Type, _ = s("type")
	ev.Action, _ = s("action")
	ev.RuleID, ev.HasRuleID = s("ruleId")
	ev.Ref, ev.HasRef = s("ref")
	ev.IP, ev.HasIP = s("ip")
	ev.Method, _ = s("method")
	ev.Path, _ = s("path")
	ev.Country, _ = s("country")
	ev.UserAgent, _ = s("userAgent")
	if n, ok := m["asn"].(float64); ok {
		ev.ASN, ev.HasASN = int(n), true
	}
	if n, ok := m["timestamp"].(float64); ok {
		ev.Timestamp = n
	}
	if n, ok := m["expires"].(float64); ok {
		ev.Expires = &n
	}
	if id, ok := m["identity"].(map[string]any); ok {
		ai := &AvadIdentity{}
		ai.Kind, _ = id["kind"].(string)
		ai.Hash, _ = id["hash"].(string)
		ai.HashKeyID, _ = id["hash_key_id"].(string)
		ev.Identity = ai
	}
	return ev
}

func TestIdentityListResponsesToAVAD(t *testing.T) {
	f := loadL2L3(t)
	if len(f.Responses) < 5 {
		t.Fatalf("only %d responses", len(f.Responses))
	}
	for _, c := range f.Responses {
		id, _ := c.Opts["id"].(string)
		var want any
		_ = json.Unmarshal(c.Avad, &want)
		if g, w := canonJSON(t, ToAVAD(eventFromMap(c.Event), &AvadOptions{ID: id})), canonJSON(t, want); g != w {
			t.Errorf("%s: ToAVAD\n got  %s\n want %s", c.ID, g, w)
		}
	}
}

// The response golden: every case through FeedSeverity, DescribeFeedEvent, ToOCSF, ToECS and ToSIEMEvent. The one case
// whose action is JSON null is skipped: Event.Action is a Go string (it cannot carry null) and the guard never builds a
// response event without an action.
func TestResponseFeedGolden(t *testing.T) {
	raw, err := os.ReadFile("../python/tests/fixtures/response_feed_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Ev       map[string]any  `json:"ev"`
		Severity string          `json:"severity"`
		Message  string          `json:"message"`
		OCSF     json.RawMessage `json:"ocsf"`
		ECS      json.RawMessage `json:"ecs"`
		SIEM     json.RawMessage `json:"siem"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for i, r := range rows {
		if r.Ev["action"] == nil {
			continue
		}
		ran++
		ev := eventFromMap(r.Ev)
		name := fmt.Sprintf("row %d (%v)", i, r.Ev["action"])
		if g := FeedSeverity(ev); g != r.Severity {
			t.Errorf("%s: severity %q, want %q", name, g, r.Severity)
		}
		if g := DescribeFeedEvent(ev); g != r.Message {
			t.Errorf("%s: message %q, want %q", name, g, r.Message)
		}
		for _, x := range []struct {
			kind string
			got  map[string]any
			want json.RawMessage
		}{{"ocsf", ToOCSF(ev, FeedOptions{}), r.OCSF}, {"ecs", ToECS(ev, FeedOptions{}), r.ECS}, {"siem", ToSIEMEvent(ev, FeedOptions{}), r.SIEM}} {
			var want any
			_ = json.Unmarshal(x.want, &want)
			if g, w := canonJSON(t, x.got), canonJSON(t, want); g != w {
				t.Errorf("%s %s:\n got  %s\n want %s", name, x.kind, g, w)
			}
		}
	}
	if ran < 10 {
		t.Fatalf("ran %d golden rows, want at least 10", ran)
	}
}

// ---- guard wiring ----

const ilKey = "id-key-for-tests"

func ilH(v string) string { h, _ := HashIdentity(ilKey, v); return h }

// ilSession reads X-Session (info.Headers holds lower-case names when the guard built Info from a request)
func ilSession(info Info) string {
	if s := info.Headers.Get("X-Session"); s != "" {
		return s
	}
	if v := info.Headers["x-session"]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func ilIdentityOf(info Info) []string {
	if s := ilSession(info); s != "" {
		return []string{ilH(s)}
	}
	return nil
}

func ilSess(info Info) *AvadIdentity {
	if s := ilSession(info); s != "" {
		return &AvadIdentity{Kind: "session", Hash: ilH(s), HashKeyID: "k1"}
	}
	return nil
}

type ilSink struct {
	mu sync.Mutex
	l  []Event
}

func (s *ilSink) add(e Event) { s.mu.Lock(); s.l = append(s.l, e); s.mu.Unlock() }
func (s *ilSink) responses() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for _, e := range s.l {
		if e.Type == "response" {
			out = append(out, e)
		}
	}
	return out
}

func ilList(t *testing.T, o IdentityListOptions) *IdentityList {
	t.Helper()
	l, err := NewIdentityList(o)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func ilRouteGuard(mod func(*Options)) *Guard {
	o := Options{Mode: Block, Decoys: ctDecoys(), RateLimit: &RateLimit{Off: true}, Hints: Bool(false)}
	mod(&o)
	return New(o)
}

func ilSessHeaders(s string) map[string]string { return ctWho(map[string]string{"X-Session": s}) }

func ilPanics(f func()) (msg string) {
	defer func() {
		if e := recover(); e != nil {
			msg = fmt.Sprint(e)
		}
	}()
	f()
	return ""
}

func TestIdentityListGuardOffByDefaultAndMisconfiguration(t *testing.T) {
	l := ilList(t, IdentityListOptions{})
	if m := ilPanics(func() { New(Options{Quarantine: &Quarantine{}}) }); !strings.Contains(m, "IdentityList") {
		t.Errorf("Quarantine without a list: panic %q", m)
	}
	if m := ilPanics(func() { New(Options{Quarantine: &Quarantine{}, IdentityList: l, EventIdentity: ilSess}) }); !strings.Contains(m, "QuarantineIdentity") {
		t.Errorf("Quarantine without QuarantineIdentity (EventIdentity never quarantines): panic %q", m)
	}
	g := ilRouteGuard(func(o *Options) { o.IdentityList = l; o.IdentityOf = ilIdentityOf })
	g.Decide(ctInfo("198.51.100.1", "/admin/backup.zip", ilSessHeaders("A")))
	if l.Size() != 0 {
		t.Error("no quarantine without Options.Quarantine")
	}
}

func TestIdentityListCrossGuardQuarantineAndRelease(t *testing.T) {
	l := ilList(t, IdentityListOptions{OriginID: "app"})
	var ev ilSink
	app := ilRouteGuard(func(o *Options) {
		o.IdentityList, o.IdentityOf, o.Quarantine, o.QuarantineIdentity, o.OnEvent = l, ilIdentityOf, &Quarantine{Seconds: 600}, ilSess, ev.add
	})
	if d := app.Decide(ctInfo("198.51.100.2", "/admin/backup.zip", ilSessHeaders("A"))); d.Respond == nil || d.Respond.Status != 404 {
		t.Fatalf("decoy route answer %+v", d.Respond)
	}
	if !l.Has(ilH("A")) {
		t.Fatal("the decoy toucher's verified session is not on the list")
	}
	q := ev.responses()
	exp, _ := l.ExpiresAt(ilH("A"))
	if len(q) != 1 || q[0].Action != "identity_quarantine" || q[0].Identity == nil || q[0].Identity.Hash != ilH("A") || q[0].Expires == nil || *q[0].Expires != exp {
		t.Fatalf("quarantine response event %+v", q)
	}
	if a := ToAVAD(q[0], nil); a["class"] != "response" || a["signal"] != "response.identity_quarantine" {
		t.Errorf("ToAVAD %v", a)
	}
	other := New(Options{Mode: Block, IdentityList: l, IdentityOf: ilIdentityOf, Hints: Bool(false), RateLimit: &RateLimit{Off: true}})
	if d := other.Decide(ctInfo("198.51.100.3", "/account", map[string]string{"X-Session": "A"})); d.Rule != "identity.denied" {
		t.Errorf("another guard on the same list: %+v", d)
	}
	if d := other.Decide(ctInfo("198.51.100.3", "/account", map[string]string{"X-Session": "B"})); d.Rule == "identity.denied" {
		t.Error("B is not on the list")
	}
	obs := New(Options{Mode: Observe, IdentityList: l, IdentityOf: ilIdentityOf, Hints: Bool(false)})
	if d := obs.Decide(ctInfo("198.51.100.3", "/account", map[string]string{"X-Session": "A"})); d.Respond != nil {
		t.Error("observe mode records, never refuses")
	}
	// another process: its own list, fed only by the console's signed orders (a peer snapshot is refused)
	org, okey := "org-cross", "order-key-for-cross-guard-test"
	sign := func(ts int64, body string) string {
		m := hmac.New(sha256.New, []byte(okey))
		m.Write([]byte(fmt.Sprintf("%d.%s", ts, body)))
		return fmt.Sprintf("t=%d,v1=%x", ts, m.Sum(nil))
	}
	far := ilList(t, IdentityListOptions{OriginID: "far", OrgID: org, OrderKey: okey})
	snap, _ := json.Marshal(l.Snapshot())
	if _, err := far.Load(snap); err == nil || !strings.Contains(err.Error(), "own snapshot") {
		t.Errorf("a peer snapshot must be refused: %v", err)
	}
	s0 := time.Now().Unix()
	listA := fmt.Sprintf(`{"orgId":%q,"issuedAt":%d,"identities":[{"token":%q,"ttlSeconds":600}]}`, org, s0-1, ilH("A"))
	if r := far.ApplySignedOrder(listA, sign(s0-1, listA)); !r.OK || r.Applied != 1 {
		t.Fatalf("signed order %+v", r)
	}
	g2 := New(Options{Mode: Block, IdentityList: far, IdentityOf: ilIdentityOf, Hints: Bool(false), RateLimit: &RateLimit{Off: true}})
	if d := g2.Decide(ctInfo("198.51.100.4", "/account", map[string]string{"X-Session": "A"})); d.Rule != "identity.denied" {
		t.Errorf("the console's order: %+v", d)
	}
	empty := fmt.Sprintf(`{"orgId":%q,"issuedAt":%d,"identities":[]}`, org, s0)
	if r := far.ApplySignedOrder(empty, sign(s0, empty)); !r.OK || r.Applied != 0 || far.Has(ilH("A")) {
		t.Errorf("an empty newer order releases: %+v", r)
	}
	if r := far.ApplySignedOrder(listA, sign(s0-1, listA)); r.Reason != "replay" || far.Has(ilH("A")) {
		t.Errorf("an older order never undoes a newer one: %+v", r)
	}
	// the same worker after a restart restores its own cache (same OriginID), the release included
	l.Add(ilH("C"))
	l.Remove(ilH("A"))
	saved, _ := json.Marshal(l.Snapshot())
	back := ilList(t, IdentityListOptions{OriginID: "app"})
	if n, err := back.Load(saved); err != nil || n != 1 || !back.Has(ilH("C")) || back.Has(ilH("A")) {
		t.Errorf("restart round trip: %d %v", n, err)
	}
	if _, err := back.Load(saved); err == nil || !strings.Contains(err.Error(), "not newer") {
		t.Errorf("the same copy twice: %v", err)
	}
}

func TestIdentityListSharedAcrossGoroutines(t *testing.T) {
	l := ilList(t, IdentityListOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				tok := ilH(fmt.Sprint(i, "-", j))
				l.Add(tok)
				l.Has(tok)
				if j%3 == 0 {
					l.Remove(tok)
				}
				if j%50 == 0 {
					l.Snapshot()
				}
			}
		}(i)
	}
	wg.Wait()
	if l.Size() == 0 {
		t.Error("nothing kept")
	}
}

func TestQuarantineNeedsLocalBlockMode(t *testing.T) {
	for _, mod := range []func(*Options){func(o *Options) { o.Mode = Observe }, func(o *Options) { o.AllowBlock = Bool(false) }} {
		var errs ctErrs
		l := ilList(t, IdentityListOptions{})
		g := ilRouteGuard(func(o *Options) {
			o.IdentityList, o.Quarantine, o.QuarantineIdentity, o.OnError = l, &Quarantine{}, ilSess, errs.add
			mod(o)
		})
		if errs.has("quarantine is configured but off") != 1 {
			t.Error("OnError not told that quarantine is off")
		}
		g.Decide(ctInfo("198.51.100.5", "/admin/backup.zip", ilSessHeaders("A")))
		if l.Size() != 0 {
			t.Error("quarantined outside the app's own block mode")
		}
	}
}

func TestQuarantineUsesItsOwnHookAndBrowserChecks(t *testing.T) {
	l := ilList(t, IdentityListOptions{})
	named := func(info Info) *AvadIdentity {
		return &AvadIdentity{Kind: "user", Hash: ilH("user:" + info.Headers.Get("X-User")), HashKeyID: "k1"}
	}
	verified := func(info Info) *AvadIdentity {
		return &AvadIdentity{Kind: "session", Hash: ilH("sess:" + info.Headers.Get("X-Session")), HashKeyID: "k1"}
	}
	g := ilRouteGuard(func(o *Options) {
		o.IdentityList, o.EventIdentity, o.Quarantine, o.QuarantineIdentity = l, named, &Quarantine{}, verified
	})
	g.Decide(ctInfo("198.51.100.6", "/admin/backup.zip", ctWho(map[string]string{"X-User": "victim", "X-Session": "attacker"})))
	if l.Has(ilH("user:victim")) || !l.Has(ilH("sess:attacker")) {
		t.Error("quarantine must use QuarantineIdentity, never EventIdentity")
	}
	l2 := ilList(t, IdentityListOptions{})
	g2 := ilRouteGuard(func(o *Options) { o.IdentityList, o.Quarantine, o.QuarantineIdentity = l2, &Quarantine{}, ilSess })
	g2.Decide(ctInfo("198.51.100.7", "/admin/backup.zip", map[string]string{"X-Session": "V", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"}))
	if l2.Size() != 0 {
		t.Error("a cross-site navigation must never quarantine")
	}
	var errs ctErrs
	g3 := ilRouteGuard(func(o *Options) {
		o.IdentityList, o.Quarantine, o.OnError = l2, &Quarantine{}, errs.add
		o.QuarantineIdentity = func(Info) *AvadIdentity { return &AvadIdentity{Kind: "session", Hash: "not-hex", HashKeyID: "k1"} }
	})
	g3.Decide(ctInfo("198.51.100.8", "/admin/backup.zip", ctWho(nil)))
	if l2.Size() != 0 || errs.has("QuarantineIdentity must return") != 1 {
		t.Error("a malformed answer quarantines nothing and tells OnError")
	}
}

func TestQuarantineOnHoneyReadInBlockModeOnly(t *testing.T) {
	read := func(mode Mode) int {
		l := ilList(t, IdentityListOptions{})
		g := ilRouteGuard(func(o *Options) {
			o.Mode, o.IdentityList, o.Quarantine, o.QuarantineIdentity, o.OnError = mode, l, &Quarantine{}, ilSess, func(error) {}
		})
		r := httptest.NewRequest("GET", "/api/users/9999", nil)
		for k, v := range ilSessHeaders("reader") {
			r.Header.Set(k, v)
		}
		if id, ok := g.HoneyRead("cust_9999", r, "198.51.100.9"); !ok || id != "d-record" {
			t.Fatalf("honey read %q %v", id, ok)
		}
		return l.Size()
	}
	if read(Block) != 1 || read(Observe) != 0 {
		t.Error("a honey read quarantines in block mode only")
	}
}

func TestQuarantineExpiresIsCappedByTheList(t *testing.T) {
	l := ilList(t, IdentityListOptions{MaxTtlSeconds: Num(600)})
	var ev ilSink
	g := ilRouteGuard(func(o *Options) {
		o.IdentityList, o.Quarantine, o.QuarantineIdentity, o.OnEvent = l, &Quarantine{Seconds: 86400}, ilSess, ev.add
	})
	t0 := float64(time.Now().UnixNano()) / 1e6
	g.Decide(ctInfo("198.51.100.10", "/admin/backup.zip", ilSessHeaders("A")))
	q := ev.responses()
	if len(q) != 1 || q[0].Expires == nil || *q[0].Expires < t0+599000 || *q[0].Expires > float64(time.Now().UnixNano())/1e6+600000 {
		t.Fatalf("expires not capped by the list: %+v", q)
	}
}

func TestResponseEventOnlyAfterHookSucceeded(t *testing.T) {
	for _, fail := range []bool{false, true} {
		var ev ilSink
		trap := &Trap{Keys: map[string]string{"d-canary": "stripe-live"}, OnRotate: func(string, ContainContext) error {
			if fail {
				return fmt.Errorf("rotate down")
			}
			return nil
		}}
		g := ctGuard(trap, nil, func(o *Options) { o.OnEvent = ev.add; o.OnError = func(error) {} })
		g.Decide(ctInfo("198.51.100.20", "/v1/x", map[string]string{"Authorization": "Bearer " + ctCanary}))
		settle(g)
		r := ev.responses()
		if fail && len(r) != 0 {
			t.Errorf("a failed hook took no action, yet %d response events", len(r))
		}
		if !fail && (len(r) != 1 || r[0].Action != "key_rotate" || ToAVAD(r[0], nil)["signal"] != "response.key_rotate") {
			t.Errorf("rotate response events %+v", r)
		}
	}
}

// ilFullOfOrders: a list of maxEntries 1 holding one live console-order token (signed with a test order key).
func ilFullOfOrders(t *testing.T) *IdentityList {
	t.Helper()
	l := ilList(t, IdentityListOptions{MaxEntries: Num(1), OrgID: "org-t", OrderKey: "test-order-key-not-a-secret"})
	s := int64(time.Now().Unix())
	body := `{"orgId":"org-t","issuedAt":` + strconv.FormatInt(s, 10) + `,"identities":[{"token":"` + ilH("console") + `","ttlSeconds":600}]}`
	m := hmac.New(sha256.New, []byte("test-order-key-not-a-secret"))
	m.Write([]byte(strconv.FormatInt(s, 10) + "." + body))
	if r := l.ApplySignedOrder(body, "t="+strconv.FormatInt(s, 10)+",v1="+hex.EncodeToString(m.Sum(nil))); !r.OK || r.Applied != 1 {
		t.Fatalf("order %+v", r)
	}
	return l
}

func TestQuarantineTellsOnErrorWhenTheListIsFullOfConsoleOrders(t *testing.T) {
	l := ilFullOfOrders(t)
	var errs ctErrs
	var ev ilSink
	g := ilRouteGuard(func(o *Options) {
		o.IdentityList, o.Quarantine, o.QuarantineIdentity, o.OnError, o.OnEvent = l, &Quarantine{}, ilSess, errs.add, ev.add
	})
	g.Decide(ctInfo("198.51.100.30", "/admin/backup.zip", ilSessHeaders("A")))
	if l.Has(ilH("A")) || !l.Has(ilH("console")) {
		t.Fatal("a local catch must never push out a console order")
	}
	if errs.has("identity list is full of console orders; nothing quarantined") != 1 {
		t.Error("OnError not told that nothing was quarantined")
	}
	if len(ev.responses()) != 0 {
		t.Errorf("no identity_quarantine event without a quarantine: %+v", ev.responses())
	}
}

// AUTO-SEC-W13M 22: a response event names only the verified identity the action used (quarantine: QuarantineIdentity's
// keyed hash); the telemetry EventIdentity (it may hash a client-sent, unverified id) never fills it. Other events keep
// EventIdentity.
func TestResponseEventsCarryOnlyTheVerifiedIdentity(t *testing.T) {
	telemetry := func(Info) *AvadIdentity { return &AvadIdentity{Kind: "user", Hash: ilH("telemetry"), HashKeyID: "k1"} }
	var ev ilSink
	l := ilList(t, IdentityListOptions{})
	trap := &Trap{Keys: map[string]string{"d-canary": "stripe-live"}, OnRotate: func(string, ContainContext) error { return nil }}
	g := ctGuard(trap, nil, func(o *Options) {
		o.OnEvent, o.OnError, o.EventIdentity = ev.add, func(error) {}, telemetry
		o.IdentityList, o.Quarantine, o.QuarantineIdentity = l, &Quarantine{}, ilSess
	})
	g.Decide(ctInfo("198.51.100.31", "/v1/x", map[string]string{"Authorization": "Bearer " + ctCanary, "X-Session": "S", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors"}))
	g.Decide(ctInfo("198.51.100.32", "/admin/backup.zip", ilSessHeaders("Q")))
	settle(g)
	ev.mu.Lock()
	all := append([]Event(nil), ev.l...)
	ev.mu.Unlock()
	seen := map[string]bool{}
	for _, e := range all {
		seen[e.Type+"/"+e.Action] = true
		switch {
		case e.Type == "response" && e.Action == "identity_quarantine":
			if e.Identity == nil || e.Identity.Hash == ilH("telemetry") || (e.Identity.Hash != ilH("Q") && e.Identity.Hash != ilH("S")) {
				t.Errorf("quarantine event must name the QuarantineIdentity hash: %+v", e.Identity)
			}
		case e.Type == "response":
			if e.Identity != nil {
				t.Errorf("%s response event carries an identity the action did not use: %+v", e.Action, e.Identity)
			}
		default:
			if e.Identity == nil || e.Identity.Hash != ilH("telemetry") {
				t.Errorf("%s/%s event lost its EventIdentity: %+v", e.Type, e.Action, e.Identity)
			}
		}
	}
	if !seen["response/key_rotate"] || !seen["response/identity_quarantine"] || len(seen) < 3 {
		t.Fatalf("events seen %v", seen)
	}
}

// The order-signing key never shows when a list or its options are printed (any verb, value or pointer).
func TestIdentityListNeverPrintsTheOrderKey(t *testing.T) {
	const key = "order-key-SECRET-0123456789"
	o := IdentityListOptions{OrgID: "org-t", OrderKey: key, OriginID: "app-1"}
	l := ilList(t, o)
	for _, v := range []any{l, o, &o, []any{l, o}, struct{ L *IdentityList }{l}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%d", "%x"} {
			if out := fmt.Sprintf(verb, v); strings.Contains(out, key) || strings.Contains(out, fmt.Sprintf("%x", key)) {
				t.Errorf("fmt %s of %T prints the order key: %s", verb, v, out)
			}
		}
	}
	if out := fmt.Sprint(l); !strings.Contains(out, "app-1") {
		t.Errorf("the printed list should still name its origin: %s", out)
	}
}

// Applied counts the distinct tokens of an order that are on the list, not the rows it carried.
func TestIdentityOrderAppliedCountsTokensOnTheList(t *testing.T) {
	l := ilList(t, IdentityListOptions{OrgID: "org-t", OrderKey: "test-order-key-not-a-secret"})
	s := strconv.FormatInt(time.Now().Unix(), 10)
	row := `{"token":"` + ilH("dup") + `","ttlSeconds":600}`
	body := `{"orgId":"org-t","issuedAt":` + s + `,"identities":[` + row + `,` + row + `,{"token":"not-a-token"}]}`
	m := hmac.New(sha256.New, []byte("test-order-key-not-a-secret"))
	m.Write([]byte(s + "." + body))
	if r := l.ApplySignedOrder(body, "t="+s+",v1="+hex.EncodeToString(m.Sum(nil))); !r.OK || r.Applied != 1 || l.Size() != 1 {
		t.Errorf("order with one token twice: %+v, size %d", r, l.Size())
	}
}
