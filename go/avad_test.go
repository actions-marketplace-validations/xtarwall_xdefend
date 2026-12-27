package xdefend

// AVAD 0.2 (open agent-defence spec) level 1 in the Go port: conformance/avad-cases.json (generated from avad.js)
// replayed whole, and the spec's section 8 L1 buyer test through the real guard.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

type avadCases struct {
	Spec   string `json:"spec"`
	Events map[string]struct {
		Ev   map[string]any `json:"ev"`
		Opts map[string]any `json:"opts"`
		Avad any            `json:"avad"`
	} `json:"events"`
	RandomID struct {
		Ev        map[string]any `json:"ev"`
		Opts      map[string]any `json:"opts"`
		IDPattern string         `json:"idPattern"`
	} `json:"randomId"`
	Inert []struct {
		Input string `json:"input"`
		Cap   int    `json:"cap"`
		Out   string `json:"out"`
	} `json:"inert"`
	Identity struct {
		Kind, Value, Secret, KeyID string
		Out                        AvadIdentity `json:"out"`
	} `json:"identity"`
}

func avadIdent(v any) *AvadIdentity {
	m, ok := v.(map[string]any)
	if !ok { // a typed Event cannot hold a non-object identity: absent, which the mapper drops just the same
		return nil
	}
	s := func(k string) string { x, _ := m[k].(string); return x }
	return &AvadIdentity{Kind: s("kind"), Hash: s("hash"), HashKeyID: s("hash_key_id")}
}

// avadEvent turns a vector's JSON event into a typed Event (JS null / absent = "" with the Has* flag off; a
// non-integer asn, which an int field cannot hold, = absent, which the mapper drops just the same).
func avadEvent(m map[string]any) Event {
	s := func(k string) (string, bool) { x, ok := m[k].(string); return x, ok }
	ev := Event{}
	ev.Type, _ = s("type")
	ev.Action, _ = s("action")
	ev.RuleID, ev.HasRuleID = s("ruleId")
	ev.Ref, ev.HasRef = s("ref")
	ev.Method, _ = s("method")
	ev.Path, _ = s("path")
	ev.IP, ev.HasIP = s("ip")
	ev.Country, _ = s("country")
	ev.UserAgent, _ = s("userAgent")
	ev.Reason, _ = s("reason")
	ev.DecoyKind, _ = s("decoyKind")
	ev.ReportPath, _ = s("reportPath")
	if a, ok := m["asn"].(float64); ok && a == float64(int(a)) {
		ev.ASN, ev.HasASN = int(a), true
	}
	if t, ok := m["timestamp"].(float64); ok {
		ev.Timestamp = t
	}
	if v, ok := m["identity"]; ok {
		ev.Identity = avadIdent(v)
	}
	return ev
}

func avadOpts(m map[string]any) *AvadOptions {
	o := &AvadOptions{}
	o.ID, _ = m["id"].(string)
	if v, ok := m["identity"]; ok {
		o.Identity = avadIdent(v)
	}
	return o
}

func asJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAvadVectors(t *testing.T) {
	var c avadCases
	if err := json.Unmarshal(repoFile(t, "conformance/avad-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	if c.Spec != AvadSpec || len(c.Events) < 20 {
		t.Fatalf("spec %q, %d events", c.Spec, len(c.Events))
	}
	for name, e := range c.Events {
		got := asJSON(t, ToAVAD(avadEvent(e.Ev), avadOpts(e.Opts)))
		if !reflect.DeepEqual(got, e.Avad) {
			t.Errorf("%s:\n got %v\nwant %v", name, got, e.Avad)
		}
	}
	for _, v := range c.Inert {
		if got := AvadInert(v.Input, v.Cap); got != v.Out {
			t.Errorf("AvadInert(%q, %d) = %q, want %q", v.Input, v.Cap, got, v.Out)
		}
	}
	id, err := AvadIdentityOf(c.Identity.Kind, c.Identity.Value, c.Identity.Secret, c.Identity.KeyID)
	if err != nil || *id != c.Identity.Out {
		t.Errorf("AvadIdentityOf = %+v %v, want %+v", id, err, c.Identity.Out)
	}
	re := regexp.MustCompile(c.RandomID.IDPattern)
	a := ToAVAD(avadEvent(c.RandomID.Ev), avadOpts(c.RandomID.Opts))["id"].(string)
	b := ToAVAD(avadEvent(c.RandomID.Ev), avadOpts(c.RandomID.Opts))["id"].(string)
	if !re.MatchString(a) || a == b {
		t.Errorf("random ids %q %q", a, b)
	}
}

func TestAvadL1BuyerTest(t *testing.T) {
	const canary, secret, session = "sk_live_CANARYSECRET123456", "org-hmac-secret", "sess_ALICE_RAW_TOKEN"
	mac := func(v string) string {
		h := hmac.New(sha256.New, []byte(secret))
		h.Write([]byte(v))
		return hex.EncodeToString(h.Sum(nil))
	}
	decoys := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "d-route", Path: "/admin/backup.zip"}}, Canaries: []Canary{{DecoyID: "d-canary", SHA256: CanarySHA256(canary)}}})
	var evs []Event
	g := New(Options{Decoys: decoys, Now: fixedNow(1766800000000), OnEvent: func(e Event) { evs = append(evs, e) },
		EventIdentity: func(i Info) *AvadIdentity {
			return &AvadIdentity{Kind: "session", Hash: mac(i.Headers.Get("x-session")), HashKeyID: "k2026-12"}
		}})
	h := func() http.Header {
		return http.Header{"User-Agent": {"agent/1"}, "X-Session": {session}, "Cookie": {"sid=COOKIESECRET"}}
	}
	d1 := g.Decide(Info{Method: "GET", URL: "/admin/backup.zip?token=QSSECRET", Headers: h(), IP: "203.0.113.50"})
	h2 := h()
	h2.Set("Authorization", "Bearer "+canary)
	d2 := g.Decide(Info{Method: "POST", URL: "/api/charge", Headers: h2, IP: "203.0.113.51"})
	if d1.Respond == nil || d1.Respond.Status != 404 || d2.Respond == nil || d2.Respond.Status != 401 {
		t.Fatalf("decisions %+v %+v", d1.Respond, d2.Respond)
	}
	if len(evs) != 2 {
		t.Fatalf("%d events", len(evs))
	}
	want := []struct{ signal, kind, id string }{{"decoy.route_touched", "route", "d-route"}, {"decoy.canary_used", "canary", "d-canary"}}
	for i, e := range evs {
		a := ToAVAD(e, nil)
		if a["spec"] != "avad/0.2" || a["signal"] != want[i].signal || a["class"] != "near_certain" || a["time"] != "2025-12-27T01:46:40.000Z" {
			t.Errorf("event %d: %v", i, a)
		}
		if !reflect.DeepEqual(a["decoy"], map[string]any{"kind": want[i].kind, "id": want[i].id}) {
			t.Errorf("decoy %v", a["decoy"])
		}
		hs, _ := HashIdentity(secret, session)
		if !reflect.DeepEqual(a["identity"], map[string]any{"kind": "session", "hash": hs, "hash_key_id": "k2026-12"}) {
			t.Errorf("identity %v", a["identity"])
		}
		wire, _ := json.Marshal(a)
		for _, s := range []string{canary, secret, session, "QSSECRET", "COOKIESECRET", "token=", "sid="} {
			if strings.Contains(string(wire), s) {
				t.Errorf("%q in %s", s, wire)
			}
		}
	}
}

// REVIEW-XD-PR100 MEDIUM: ';jsessionid=', '%3Btoken=' and ';token=x%2F...' in the raw target never reach the AVAD wire.
func TestAvadPathParametersNeverExported(t *testing.T) {
	var evs []Event
	g := New(Options{OnEvent: func(e Event) { evs = append(evs, e) }, OnError: func(error) {}})
	urls := []string{"/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd"}
	for _, u := range urls {
		g.Decide(Info{Method: "GET", URL: u, Headers: http.Header{"User-Agent": {"agent/1"}}, IP: "203.0.113.70"})
	}
	if len(evs) < len(urls) {
		t.Fatalf("%d events for %d requests", len(evs), len(urls))
	}
	bad := regexp.MustCompile(`(?i)SECRET|;|jsessionid|token=`)
	for _, e := range evs {
		if e.ReportPath == "" {
			t.Errorf("no ReportPath on %+v", e)
		}
		b, _ := json.Marshal(ToAVAD(e, nil))
		if bad.Match(b) {
			t.Errorf("path parameter on the wire: %s", b)
		}
	}
	var plain []Event
	g2 := New(Options{OnEvent: func(e Event) { plain = append(plain, e) }, OnError: func(error) {}})
	g2.Decide(Info{Method: "GET", URL: "/x/../etc/passwd?q=1", Headers: http.Header{}, IP: "203.0.113.80"})
	if len(plain) == 0 || plain[0].ReportPath != "" {
		t.Fatalf("a plain request keeps its shape: %+v", plain)
	}
}

func TestAvadEventIdentityOffAndBadShapes(t *testing.T) {
	decoys := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "d", Path: "/old"}}})
	run := func(fn func(Info) *AvadIdentity) (Event, int) {
		var evs []Event
		errs := 0
		g := New(Options{Decoys: decoys, EventIdentity: fn, OnEvent: func(e Event) { evs = append(evs, e) }, OnError: func(error) { errs++ }})
		if d := g.Decide(Info{Method: "GET", URL: "/old", Headers: http.Header{}, IP: "203.0.113.60"}); d.Respond == nil || d.Respond.Status != 404 {
			t.Fatalf("decoy answer changed: %+v", d.Respond)
		}
		return evs[0], errs
	}
	if ev, _ := run(nil); ev.Identity != nil || ev.DecoyKind != "route" {
		t.Errorf("off by default: %+v", ev)
	}
	for _, bad := range []func(Info) *AvadIdentity{
		func(Info) *AvadIdentity {
			return &AvadIdentity{Kind: "user", Hash: "alice@example.com", HashKeyID: "k"}
		},
		func(Info) *AvadIdentity {
			return &AvadIdentity{Kind: "user", Hash: strings.Repeat("A", 64), HashKeyID: "k"}
		},
		func(Info) *AvadIdentity { return &AvadIdentity{Kind: "user", Hash: strings.Repeat("a", 64)} },
		func(Info) *AvadIdentity { panic("boom") },
	} {
		if ev, errs := run(bad); ev.Identity != nil || errs != 1 {
			t.Errorf("bad shape kept: %+v errs=%d", ev.Identity, errs)
		}
	}
	if ev, errs := run(func(Info) *AvadIdentity { return nil }); ev.Identity != nil || errs != 0 {
		t.Errorf("nil: %+v %d", ev.Identity, errs)
	}
}
