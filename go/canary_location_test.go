package xdefend

// Canary locations (docs/CANARY-LOCATIONS.md) in the Go port: config-time validation, the hit / event / AVAD field, the
// mint helper, and the replay of ../conformance/canary-location-cases.json (one shared file, no per-port copy), gated
// on the capability "canaryLocation" this port advertises.

import (
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var canaryLocCaps = map[string]bool{"canaryLocation": true}

type locCanary struct {
	DecoyID  string          `json:"decoyId"`
	SHA256   string          `json:"sha256"`
	Location json.RawMessage `json:"location"`
}

type locCases struct {
	Requires  []string `json:"requires"`
	Locations []string `json:"locations"`
	Config    []struct {
		ID       string      `json:"id"`
		Canaries []locCanary `json:"canaries"`
		Refused  bool        `json:"refused"`
	} `json:"config"`
	Hits []struct {
		ID       string       `json:"id"`
		Canaries []locCanary  `json:"canaries"`
		Routes   []DecoyRoute `json:"routes"`
		Request  struct {
			Method  string            `json:"method"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			IP      string            `json:"ip"`
		} `json:"request"`
		Inspect map[string]any `json:"inspect"`
		Respond map[string]any `json:"respond"`
		Event   map[string]any `json:"event"`
		Avad    map[string]any `json:"avad"`
	} `json:"hits"`
	Mapper map[string]struct {
		Ev   map[string]any `json:"ev"`
		Opts map[string]any `json:"opts"`
		Avad any            `json:"avad"`
	} `json:"mapper"`
}

func loadLocCases(t *testing.T) *locCases {
	t.Helper()
	var c locCases
	if err := json.Unmarshal(repoFile(t, "conformance/canary-location-cases.json"), &c); err != nil {
		t.Fatalf("canary-location-cases.json: %v", err)
	}
	for _, r := range c.Requires {
		if !canaryLocCaps[r] {
			t.Skipf("requires capability not advertised: %s", r)
		}
	}
	return &c
}

// toCanaries decodes the vector canaries into the typed config. A location that is not a JSON string or null (the
// number-location case) cannot even decode into Canary.Location (*string): that is an error here, which the replay
// counts as "refused" (the typed equivalent of the JS config-time throw), never as a skip.
func toCanaries(list []locCanary) ([]Canary, error) {
	out := []Canary{}
	for _, c := range list {
		k := Canary{DecoyID: c.DecoyID, SHA256: c.SHA256}
		if len(c.Location) > 0 && string(c.Location) != "null" {
			var s string
			if err := json.Unmarshal(c.Location, &s); err != nil {
				return nil, err
			}
			k.Location = &s
		}
		out = append(out, k)
	}
	return out, nil
}

func buildLoc(routes []DecoyRoute, list []locCanary) (*DecoyGuard, error) {
	cs, err := toCanaries(list)
	if err != nil {
		return nil, err
	}
	return NewDecoysChecked(DecoyOptions{Routes: routes, Canaries: cs})
}

// evJS is a typed Event as guard.js's JSON (undefined fields dropped, null ruleId / ref kept).
func evJS(ev Event) map[string]any {
	m := map[string]any{"type": ev.Type, "action": ev.Action, "ruleId": nil, "ref": nil, "method": ev.Method, "path": ev.Path,
		"userAgent": ev.UserAgent, "timestamp": ev.Timestamp}
	if ev.HasRuleID || ev.RuleID != "" {
		m["ruleId"] = ev.RuleID
	}
	if ev.HasRef || ev.Ref != "" {
		m["ref"] = ev.Ref
	}
	if ev.HasIP || ev.IP != "" {
		m["ip"] = ev.IP
	}
	if ev.HasASN {
		m["asn"] = float64(ev.ASN)
	}
	for k, v := range map[string]string{"country": ev.Country, "decoyKind": ev.DecoyKind, "decoyLocation": ev.DecoyLocation, "reason": ev.Reason, "reportPath": ev.ReportPath} {
		if v != "" {
			m[k] = v
		}
	}
	return m
}

func hitJS(h *DecoyHit) map[string]any {
	if h == nil {
		return nil
	}
	m := map[string]any{"decoyId": h.DecoyID, "kind": h.Kind}
	if h.basic {
		m["basic"] = true
	}
	if h.Location != "" {
		m["location"] = h.Location
	}
	return m
}

func viaJSON(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestCanaryLocationOneList(t *testing.T) {
	c := loadLocCases(t)
	if !reflect.DeepEqual(c.Locations, CanaryLocations) || len(canaryLocationsGuard) != len(CanaryLocations) || len(avadPlacements) != len(CanaryLocations) {
		t.Fatalf("lists differ: %v %v", c.Locations, CanaryLocations)
	}
	for _, l := range CanaryLocations {
		if !canaryLocationsGuard[l] || !avadPlacements[l] {
			t.Fatalf("%s missing from a copy", l)
		}
	}
	js := string(repoFile(t, "client.js"))
	m := regexp.MustCompile(`const VENDOR_KEY_PREFIXES = Object\.freeze\(\[([^\]]+)\]\)`).FindStringSubmatch(js)
	var vendor []string
	for _, v := range strings.Split(m[1], ",") {
		vendor = append(vendor, strings.Trim(strings.TrimSpace(v), `"`))
	}
	if !reflect.DeepEqual(vendor, vendorKeyPrefixes) {
		t.Fatalf("vendor prefixes differ from client.js")
	}
	if regexp.MustCompile(`const B62 = "([^"]+)"`).FindStringSubmatch(js)[1] != b62 {
		t.Fatal("B62 differs from client.js")
	}
}

func TestCanaryLocationConfigVectors(t *testing.T) {
	for _, c := range loadLocCases(t).Config {
		_, err := buildLoc(nil, c.Canaries)
		if c.Refused != (err != nil) {
			t.Errorf("%s: refused=%v, err=%v", c.ID, c.Refused, err)
		}
		if err != nil && c.ID != "number-location" && !strings.Contains(err.Error(), "decoy guard: canary") {
			t.Errorf("%s: %v", c.ID, err)
		}
	}
	_, err := NewDecoysChecked(DecoyOptions{Canaries: []Canary{{DecoyID: "x", SHA256: strings.Repeat("a", 64), Location: LocationOf("desktop")}}})
	if err == nil || !strings.Contains(err.Error(), "env_file, client_bundle") {
		t.Fatalf("error must name the allowed values: %v", err)
	}
	_, err = NewDecoysChecked(DecoyOptions{Canaries: []Canary{{DecoyID: "x", SHA256: strings.Repeat("a", 64)}, {DecoyID: "y", SHA256: strings.Repeat("A", 64), Location: LocationOf("env_file")}}})
	if err == nil || !strings.Contains(err.Error(), "two different locations") {
		t.Fatalf("none vs env_file must be refused: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("NewDecoys must panic on a bad location")
		}
	}()
	NewDecoys(DecoyOptions{Canaries: []Canary{{DecoyID: "x", SHA256: "a", Location: LocationOf("")}}})
}

func TestCanaryLocationHitVectors(t *testing.T) {
	c := loadLocCases(t)
	for _, h := range c.Hits {
		decoys, err := buildLoc(h.Routes, h.Canaries)
		if err != nil {
			t.Fatalf("%s: %v", h.ID, err)
		}
		hd := http.Header{}
		for k, v := range h.Request.Headers {
			hd[k] = []string{v}
		}
		info := Info{Method: h.Request.Method, URL: h.Request.URL, Headers: hd, IP: h.Request.IP}
		if got := hitJS(decoys.Inspect(info)); !reflect.DeepEqual(viaJSON(got), viaJSON(h.Inspect)) {
			t.Errorf("%s: inspect %v, want %v", h.ID, got, h.Inspect)
		}
		var events []Event
		no := false
		g := New(Options{Mode: Block, Hints: &no, Decoys: decoys, Now: func() float64 { return 1766800000000 }, OnEvent: func(e Event) { events = append(events, e) }})
		d := g.Decide(info)
		var resp map[string]any
		if d.Respond != nil {
			resp = map[string]any{"status": float64(d.Respond.Status), "text": d.Respond.Text}
		}
		if !reflect.DeepEqual(viaJSON(resp), viaJSON(h.Respond)) {
			t.Errorf("%s: respond %v, want %v", h.ID, resp, h.Respond)
		}
		var ev *Event
		for i := range events {
			if events[i].Type == "decoy_hit" {
				ev = &events[i]
				break
			}
		}
		if ev == nil {
			if h.Event != nil {
				t.Errorf("%s: no decoy_hit event", h.ID)
			}
			continue
		}
		if got := evJS(*ev); !reflect.DeepEqual(viaJSON(got), viaJSON(h.Event)) {
			t.Errorf("%s: event %v, want %v", h.ID, got, h.Event)
		}
		if got := ToAVAD(*ev, &AvadOptions{ID: h.Avad["id"].(string)}); !reflect.DeepEqual(viaJSON(got), viaJSON(h.Avad)) {
			t.Errorf("%s: avad %v, want %v", h.ID, viaJSON(got), h.Avad)
		}
	}
}

func TestCanaryLocationMapperVectors(t *testing.T) {
	for name, m := range loadLocCases(t).Mapper {
		ev := avadEvent(m.Ev)
		// a typed Event holds only a string location: a non-string (7) cannot be carried, which the mapper drops alike
		ev.DecoyLocation, _ = m.Ev["decoyLocation"].(string)
		if got := ToAVAD(ev, avadOpts(m.Opts)); !reflect.DeepEqual(viaJSON(got), viaJSON(m.Avad)) {
			t.Errorf("%s: %v, want %v", name, viaJSON(got), m.Avad)
		}
	}
}

func TestCanaryLocationNoneHasNoKeys(t *testing.T) {
	v := "acme_NOLOC_1234567890"
	decoys := NewDecoys(DecoyOptions{Canaries: []Canary{{DecoyID: "d", SHA256: CanarySHA256(v)}}})
	info := Info{Method: "GET", URL: "/", Headers: http.Header{"authorization": {"Bearer " + v}}, IP: "203.0.113.9"}
	if h := decoys.Inspect(info); h == nil || h.Location != "" {
		t.Fatalf("hit %+v", h)
	}
	var events []Event
	New(Options{Mode: Block, Decoys: decoys, OnEvent: func(e Event) { events = append(events, e) }}).Decide(info)
	b, _ := json.Marshal(events[0])
	if strings.Contains(string(b), "DecoyLocation") || events[0].DecoyLocation != "" {
		t.Fatalf("event carries a location: %s", b)
	}
	if _, ok := ToAVAD(events[0], nil)["decoy"].(map[string]any)["placement"]; ok {
		t.Fatal("placement without a location")
	}
}

// Options.Decoys is the concrete *DecoyGuard, so a custom decoys object cannot exist in Go; a route hit with a Location
// (only constructible inside the package) and an off-list value are still checked never to reach the event.
func TestCanaryLocationCannotInject(t *testing.T) {
	// an off-list value planted straight into the decoy guard's table (bypassing config validation, only possible
	// inside the package) still never reaches the event: the guard checks its own copy of the list
	v := "acme_inject_1234567890123456"
	for _, loc := range []string{"env_file\n<script>", "ENV_FILE", "desktop"} {
		d := NewDecoys(DecoyOptions{})
		d.canaries[CanarySHA256(v)] = canaryEntry{id: "d", location: loc}
		var events []Event
		New(Options{Mode: Block, Decoys: d, OnEvent: func(e Event) { events = append(events, e) }}).Decide(Info{Method: "GET", URL: "/", Headers: http.Header{"authorization": {"Bearer " + v}}, IP: "203.0.113.7"})
		if len(events) == 0 || events[0].DecoyKind != "canary" || events[0].DecoyLocation != "" {
			t.Fatalf("%q reached the event: %+v", loc, events)
		}
	}
	// through the real guard: a decoy route never carries a location even when a canary with one is also presented
	decoys := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "r", Path: "/old"}}, Canaries: []Canary{{DecoyID: "c", SHA256: CanarySHA256("acme_x_1234567890123456"), Location: LocationOf("env_file")}}})
	var events []Event
	New(Options{Mode: Block, Decoys: decoys, OnEvent: func(e Event) { events = append(events, e) }}).Decide(Info{Method: "GET", URL: "/old", Headers: http.Header{"authorization": {"Bearer acme_x_1234567890123456"}}, IP: "203.0.113.8"})
	if len(events) == 0 || events[0].DecoyKind != "route" || events[0].DecoyLocation != "" {
		t.Fatalf("route event: %+v", events)
	}
}

func TestMintCanaries(t *testing.T) {
	acme := "acme-"
	plant, cs, err := MintCanaries([]string{"env_file", "client_bundle", "log_line"}, MintOptions{Prefix: "acme_svc_", IDPrefix: &acme})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, p := range plant {
		if !regexp.MustCompile(`^acme_svc_[0-9A-Za-z]{32}$`).MatchString(p.Value) || p.DecoyID != "acme-"+p.Location {
			t.Fatalf("plant %+v", p)
		}
		if cs[i].DecoyID != p.DecoyID || cs[i].SHA256 != CanarySHA256(p.Value) || *cs[i].Location != p.Location {
			t.Fatalf("canary %+v", cs[i])
		}
		seen[p.Value] = true
	}
	if len(seen) != 3 {
		t.Fatal("values must be distinct")
	}
	if _, c2, _ := MintCanaries([]string{"db_row"}, MintOptions{Prefix: "intk_"}); c2[0].DecoyID != "canary-db_row" {
		t.Fatal("default idPrefix")
	}
	for _, n := range []int{16, 128} {
		if p2, _, _ := MintCanaries([]string{"db_row"}, MintOptions{Prefix: "intk_", Length: n}); len(p2[0].Value) != 5+n {
			t.Fatalf("length %d", n)
		}
	}
	hit := NewDecoys(DecoyOptions{Canaries: cs}).Inspect(Info{URL: "/", Headers: http.Header{"authorization": {"Bearer " + plant[2].Value}}})
	if hit == nil || hit.DecoyID != "acme-log_line" || hit.Location != "log_line" {
		t.Fatalf("hit %+v", hit)
	}
	bad := []struct {
		locs []string
		o    MintOptions
		want string
	}{
		{nil, MintOptions{Prefix: "acme_"}, "non-empty"},
		{[]string{"desktop"}, MintOptions{Prefix: "acme_"}, "not one of"},
		{[]string{"env_file", "env_file"}, MintOptions{Prefix: "acme_"}, "listed twice"},
		{[]string{"env_file"}, MintOptions{}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: "a"}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: "abc\nsk_live_"}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: "abc\n"}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: "1abc"}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: strings.Repeat("a", 17)}, "prefix is required"},
		{[]string{"env_file"}, MintOptions{Prefix: "SK_LIVE_x"}, "real vendor key"},
		{[]string{"env_file"}, MintOptions{Prefix: "AKIAxyz"}, "real vendor key"},
		{[]string{"env_file"}, MintOptions{Prefix: "sk-anything"}, "real vendor key"},
		{[]string{"env_file"}, MintOptions{Prefix: "acme_", Length: 15}, "length"},
		{[]string{"env_file"}, MintOptions{Prefix: "acme_", Length: 129}, "length"},
		{[]string{"env_file"}, MintOptions{Prefix: "acme_", Length: -1}, "length"},
	}
	for _, b := range bad {
		if _, _, err := MintCanaries(b.locs, b.o); err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("%v %+v: %v (want %q)", b.locs, b.o, err, b.want)
		}
	}
}

// TestDecoyPresentedGuardVectors replays guard[] of ../conformance/decoy-presented-cases.json (DP-001..010): a decoy
// guard with defaults.canaries and the case's credentialHeaders inspects a GET /app with the case's headers; the hit's
// decoyId / Header / Scheme (client.js inspect(): the strongest match, a tie keeps credentialHeaders order) or no hit.
// The Go port has no decoy reporter (go/console/console.go: decoy touches are not reported), so meta[] (DP-101..108)
// has nothing to replay here.
func TestDecoyPresentedGuardVectors(t *testing.T) {
	var c struct {
		Defaults struct {
			Canaries []struct {
				DecoyID string `json:"decoyId"`
				SHA256  string `json:"sha256"`
			} `json:"canaries"`
		} `json:"defaults"`
		Guard []struct {
			ID                string            `json:"id"`
			CredentialHeaders []string          `json:"credentialHeaders"`
			Headers           map[string]string `json:"headers"`
			Hit               *struct {
				DecoyID string `json:"decoyId"`
				Header  string `json:"header"`
				Scheme  string `json:"scheme"`
			} `json:"hit"`
		} `json:"guard"`
	}
	if err := json.Unmarshal(repoFile(t, "conformance/decoy-presented-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Guard) != 10 {
		t.Fatalf("guard cases: %d, want 10", len(c.Guard))
	}
	var cs []Canary
	for _, k := range c.Defaults.Canaries {
		cs = append(cs, Canary{DecoyID: k.DecoyID, SHA256: k.SHA256})
	}
	for _, g := range c.Guard {
		d := NewDecoys(DecoyOptions{Canaries: cs, CredentialHeaders: g.CredentialHeaders})
		hd := http.Header{}
		for k, v := range g.Headers {
			hd[k] = []string{v}
		}
		hit := d.Inspect(Info{Method: "GET", URL: "/app", Headers: hd, RawHeaders: hd})
		if g.Hit == nil {
			if hit != nil {
				t.Errorf("%s: hit %+v, want none", g.ID, hit)
			}
			continue
		}
		if hit == nil {
			t.Errorf("%s: no hit, want %+v", g.ID, *g.Hit)
			continue
		}
		if hit.Kind != "canary" || hit.DecoyID != g.Hit.DecoyID || hit.Header != g.Hit.Header || hit.Scheme != g.Hit.Scheme {
			t.Errorf("%s: hit %s/%s/%s/%s, want canary/%s/%s/%s", g.ID, hit.Kind, hit.DecoyID, hit.Header, hit.Scheme, g.Hit.DecoyID, g.Hit.Header, g.Hit.Scheme)
		}
		if hit.basic != (g.Hit.Scheme == "basic") {
			t.Errorf("%s: basic %v with scheme %s", g.ID, hit.basic, hit.Scheme)
		}
	}
	// a route hit carries no header or scheme
	r := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "r", Path: "/admin-old"}}, Canaries: cs}).
		Inspect(Info{Method: "GET", URL: "/admin-old", Headers: http.Header{"x-api-key": {"ck_dp_alpha_conformance_7Qx"}}})
	if r == nil || r.Kind != "route" || r.Header != "" || r.Scheme != "" {
		t.Errorf("route hit %+v", r)
	}
}
