package xdefend

import (
	"encoding/json"
	"net/http"
	"reflect"
	"testing"
)

// W13U-x5: the rising field of the console's signed pull, against the shared vectors (conformance/rising-cases.json).
// An observe rule tags a match (one more event, RuleID = the rising id); a block rule also blocks, even in observe
// mode, never with AllowBlock false; anything malformed = no rules.

type risingCases struct {
	Limits struct {
		MaxRules    int
		MaxIDLength int    `json:"maxIdLength"`
		IDPattern   string `json:"idPattern"`
	}
	Parse []struct {
		Name   string
		Input  any
		Expect []struct {
			ID     string
			Match  []string
			Action string
		}
	}
	Decide []struct {
		Name    string
		Rising  any
		Disable []string
		Options struct {
			Mode       string
			AllowBlock *bool
		}
		Request struct{ Method, URL string }
		Expect  struct {
			Status int
			Rule   *string
			Action *string
			Tags   []string
		}
	}
	Defaults struct {
		IP        string `json:"ip"`
		UserAgent string
	}
}

func sameStrs(a, b []string) bool {
	return len(a) == len(b) && (len(a) == 0 || reflect.DeepEqual(a, b))
}

func loadRising(t *testing.T) risingCases {
	var c risingCases
	if err := json.Unmarshal(repoFile(t, "conformance/rising-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Parse) < 10 || len(c.Decide) < 8 {
		t.Fatalf("rising-cases.json too small: %d / %d", len(c.Parse), len(c.Decide))
	}
	return c
}

func TestRisingLimitsMatchVectors(t *testing.T) {
	c := loadRising(t)
	if c.Limits.MaxRules != RisingMax || c.Limits.MaxIDLength != 64 || c.Limits.IDPattern != RisingIDRe.String() {
		t.Fatalf("limits %+v, port %d %q", c.Limits, RisingMax, RisingIDRe.String())
	}
}

func TestRisingParseVectors(t *testing.T) {
	for _, pc := range loadRising(t).Parse {
		got := ParseRising(pc.Input)
		want := []RisingRule{}
		for _, e := range pc.Expect {
			want = append(want, RisingRule{ID: e.ID, Match: e.Match, Action: e.Action})
		}
		if got == nil {
			got = []RisingRule{}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, want %+v", pc.Name, got, want)
		}
	}
}

func TestRisingDecideVectors(t *testing.T) {
	c := loadRising(t)
	for _, d := range c.Decide {
		rep := &fakeReporter{}
		var local []string
		o := Options{Reporter: rep, Hints: Bool(false), RateLimit: &RateLimit{Off: true}, AllowBlock: d.Options.AllowBlock,
			OnEvent: func(e Event) { local = append(local, e.Type+"|"+e.RuleID+"|"+e.Action) }}
		if d.Options.Mode != "" {
			o.Mode = Mode(d.Options.Mode)
		}
		g := New(o)
		ans := map[string]any{"rising": d.Rising}
		if d.Disable != nil {
			dis := []any{}
			for _, x := range d.Disable {
				dis = append(dis, x)
			}
			ans["disable"] = dis
		}
		rep.apply(ans)
		dec := g.Decide(Info{Method: d.Request.Method, URL: d.Request.URL, IP: c.Defaults.IP,
			Headers: http.Header{"user-agent": {c.Defaults.UserAgent}}})
		status := 200
		if dec.Respond != nil {
			status = dec.Respond.Status
		}
		wantRule := ""
		if d.Expect.Rule != nil {
			wantRule = *d.Expect.Rule
		}
		if status != d.Expect.Status || dec.Rule != wantRule {
			t.Errorf("%s: got %d %q, want %d %q", d.Name, status, dec.Rule, d.Expect.Status, wantRule)
			continue
		}
		var want, wantLocal []string
		if d.Expect.Rule != nil {
			a := *d.Expect.Action
			want = append(want, wantRule+"|"+a)
			for _, tg := range d.Expect.Tags {
				want = append(want, tg+"|"+a)
			}
			for _, w := range want {
				id, act := w[:len(w)-len(a)-1], a
				wantLocal = append(wantLocal, "rule_match|"+id+"|"+act)
			}
		}
		if got := rep.evs(); !sameStrs(got, want) {
			t.Errorf("%s: reporter events %v, want %v", d.Name, got, want)
		}
		if !sameStrs(local, wantLocal) {
			t.Errorf("%s: OnEvent %v, want %v", d.Name, local, wantLocal)
		}
	}
}

func TestRisingReplacedAndHostileValues(t *testing.T) {
	rep := &fakeReporter{}
	g := New(Options{Reporter: rep, Hints: Bool(false)})
	rule := map[string]any{"id": "g2.v1.x", "match": []any{"sqli.tautology"}, "action": "block"}
	rep.apply(map[string]any{"rising": []any{rule}})
	if r := g.Rising(); len(r) != 1 || r[0].Action != "block" {
		t.Fatalf("rising %+v", r)
	}
	// a value that is not a list clears (never the old list); the other fields still apply
	rep.apply(map[string]any{"mode": "block", "rising": "nope"})
	if r := g.Rising(); len(r) != 0 || g.Mode() != "block" {
		t.Fatalf("after hostile: %+v mode %s", r, g.Mode())
	}
	// an answer without the field keeps the list (only a pull answer carries rising: [] from the console plug-in)
	rep.apply(map[string]any{"rising": []any{rule}})
	rep.apply(map[string]any{"mode": "observe"})
	if r := g.Rising(); len(r) != 1 {
		t.Fatalf("an answer without rising changed the list: %+v", r)
	}
	// more than RisingMax entries: only the first RisingMax are read
	var many []any
	for i := 0; i < RisingMax+10; i++ {
		id := "g2.v1.r" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		many = append(many, map[string]any{"id": id, "match": []any{"sqli.tautology"}})
	}
	rep.apply(map[string]any{"rising": many})
	if r := g.Rising(); len(r) != RisingMax {
		t.Fatalf("kept %d, want %d", len(r), RisingMax)
	}
}
