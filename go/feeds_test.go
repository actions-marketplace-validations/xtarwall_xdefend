package xdefend

// OnEvent (the local event sink) and the pure feed formatters (feeds.go), ported from test/defend-feeds.test.js.
// Proves: OnEvent is off by default (no sink = no behaviour change); it fires with the same minimal, PII-light fields on
// a rule match and a decoy hit; a panicking OnEvent never breaks the request (OnError is told); the event is never built
// when no sink is set; and ToOCSF / ToECS / ToSIEMEvent produce the expected shapes (checked against the shared OCSF
// 1.10.0 schema fixture).

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
)

// a sink that is safe to read after Decide returns (OnEvent is called synchronously, but -race wants the guard).
type sink struct {
	mu     sync.Mutex
	events []Event
}

func (s *sink) fn() func(Event) {
	return func(e Event) { s.mu.Lock(); s.events = append(s.events, e); s.mu.Unlock() }
}
func (s *sink) all() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

func feedReq(ip, url, method string) Info {
	if url == "" {
		url = "/"
	}
	if method == "" {
		method = "GET"
	}
	return Info{Method: method, URL: url, Headers: hdr("user-agent", "ua/1"), IP: ip}
}

func hdr(kv ...string) map[string][]string {
	h := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		h[kv[i]] = []string{kv[i+1]}
	}
	return h
}

func TestOnEventOffByDefault(t *testing.T) {
	g := New(Options{Now: fixedNow(1000)})
	d := g.Decide(feedReq("203.0.113.1", "/.env", ""))
	if d.Rule == "" {
		t.Fatal("the request should still match a rule")
	}
	if d.Respond != nil {
		t.Fatal("observe mode still lets it through")
	}
}

func TestOnEventRuleMatchMinimalFields(t *testing.T) {
	var s sink
	g := New(Options{Now: fixedNow(2000), OnEvent: s.fn()})
	d := g.Decide(Info{Method: "POST", URL: "/.env?token=SECRETQS", Headers: hdr("user-agent", "ua/2"), IP: "203.0.113.2", Body: map[string]any{"note": "BODYSECRET"}})
	_ = d
	ev := oneEvent(t, &s)
	if ev.Type != "rule_match" {
		t.Errorf("type = %q", ev.Type)
	}
	if ev.Action != "observed" {
		t.Errorf("action = %q", ev.Action)
	}
	if ev.RuleID == "" {
		t.Error("ruleId should be set")
	}
	if ev.Ref != "" {
		t.Errorf("ref = %q, want empty", ev.Ref)
	}
	if ev.Method != "POST" {
		t.Errorf("method = %q", ev.Method)
	}
	if ev.Path != "/.env" {
		t.Errorf("path = %q, want /.env (no query)", ev.Path)
	}
	if ev.IP != "203.0.113.2" {
		t.Errorf("ip = %q", ev.IP)
	}
	if ev.UserAgent != "ua/2" {
		t.Errorf("userAgent = %q", ev.UserAgent)
	}
	if ev.Timestamp != 2000 {
		t.Errorf("timestamp = %v, want the guard's clock 2000", ev.Timestamp)
	}
	blob, _ := json.Marshal(ToSIEMEvent(ev, FeedOptions{}))
	js := string(blob) + ev.Path + ev.UserAgent
	if strings.Contains(js, "SECRETQS") {
		t.Error("the query string leaked into the event")
	}
	if strings.Contains(js, "BODYSECRET") {
		t.Error("the request body leaked into the event")
	}
}

func TestOnEventBlockMode(t *testing.T) {
	var s sink
	g := New(Options{Mode: Block, Now: fixedNow(3000), OnEvent: s.fn()})
	d := g.Decide(feedReq("203.0.113.3", "/.env", ""))
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("want 403, got %+v", d.Respond)
	}
	ev := oneEvent(t, &s)
	if ev.Action != "blocked" || ev.Type != "rule_match" {
		t.Errorf("event = %+v", ev)
	}
}

func TestOnEventDecoyHit(t *testing.T) {
	var s sink
	decoys := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "d1", Path: "/admin-old"}}})
	g := New(Options{Decoys: decoys, Now: fixedNow(4000), OnEvent: s.fn()})
	d := g.Decide(feedReq("203.0.113.4", "/admin-old?x=1", ""))
	if d.Respond == nil || d.Respond.Status != 404 {
		t.Fatalf("want 404, got %+v", d.Respond)
	}
	ev := oneEvent(t, &s)
	if ev.Type != "decoy_hit" || ev.Action != "blocked" {
		t.Errorf("event = %+v", ev)
	}
	if ev.Ref != "d1" {
		t.Errorf("ref = %q, want d1", ev.Ref)
	}
	if ev.RuleID != "" {
		t.Errorf("ruleId = %q, want empty", ev.RuleID)
	}
	if ev.Path != "/admin-old" {
		t.Errorf("path = %q (no query)", ev.Path)
	}
}

func TestOnEventPanicNeverBreaksRequest(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, Now: fixedNow(6000), OnError: func(e error) { errs = append(errs, e) }, OnEvent: func(Event) { panic("boom") }})
	d := g.Decide(feedReq("203.0.113.6", "/.env", ""))
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("the request is still answered 403, got %+v", d.Respond)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "boom") {
		t.Errorf("a panicking OnEvent should reach OnError, got %v", errs)
	}
}

func TestOnEventUnsetBuildsNothing(t *testing.T) {
	var n int
	g := New(Options{Mode: Block, RateLimit: &RateLimit{Off: true}, Hints: Bool(false), Now: func() float64 { n++; return 1000 }})
	d := g.Decide(feedReq("203.0.113.8", "/.env", ""))
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("still blocks, got %+v", d.Respond)
	}
	if n != 0 {
		t.Errorf("no OnEvent: the event timestamp's clock is never read on the match path, got %d calls", n)
	}
}

func TestOnEventPanickingClockBuilderCaught(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, RateLimit: &RateLimit{Off: true}, Hints: Bool(false),
		Now: func() float64 { panic("clock boom") }, OnError: func(e error) { errs = append(errs, e) }, OnEvent: func(Event) {}})
	d := g.Decide(feedReq("203.0.113.9", "/.env", ""))
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("the 403 stands even though building the event panicked, got %+v", d.Respond)
	}
	found := false
	for _, e := range errs {
		if strings.Contains(e.Error(), "clock boom") {
			found = true
		}
	}
	if !found {
		t.Errorf("the builder panic should reach OnError, got %v", errs)
	}
}

func TestPanickingClockUnsetSinkStillBlocks(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, RateLimit: &RateLimit{Off: true}, Hints: Bool(false),
		Now: func() float64 { panic("clock boom") }, OnError: func(e error) { errs = append(errs, e) }})
	d := g.Decide(feedReq("203.0.113.10", "/.env", ""))
	if d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("no OnEvent: the clock is never read on the match path, so 403 stands, got %+v", d.Respond)
	}
}

// ---- formatters -----------------------------------------------------------------------------------------------------

func sampleEvent() Event {
	return Event{Type: "rule_match", Action: "blocked", RuleID: "sql.union", Method: "POST", Path: "/api/pay",
		IP: "203.0.113.9", ASN: 64500, Country: "US", UserAgent: "ua/9", Timestamp: 1_700_000_000_000}
}

func TestFeedSeverity(t *testing.T) {
	cases := []struct {
		ev   Event
		want string
	}{
		{Event{Type: "rule_match", Action: "observed"}, "low"},
		{Event{Type: "rule_match", Action: "blocked"}, "medium"},
		{Event{Type: "decoy_hit", Action: "blocked"}, "high"},
		{Event{Type: "slam_blocked", Action: "blocked"}, "high"},
	}
	for _, c := range cases {
		if got := FeedSeverity(c.ev); got != c.want {
			t.Errorf("FeedSeverity(%+v) = %q, want %q", c.ev, got, c.want)
		}
	}
}

func TestToOCSFRequiredAndEnvelope(t *testing.T) {
	o := ToOCSF(sampleEvent(), FeedOptions{ProductVersion: "0.1.4", RepoID: "my-app"})
	for _, k := range []string{"activity_id", "category_uid", "class_uid", "finding_info", "metadata", "severity_id", "time", "type_uid"} {
		if _, ok := o[k]; !ok {
			t.Errorf("OCSF missing required %q", k)
		}
	}
	if o["class_uid"] != 2004 || o["category_uid"] != 2 || o["type_uid"] != 200401 {
		t.Errorf("OCSF class/category/type = %v/%v/%v", o["class_uid"], o["category_uid"], o["type_uid"])
	}
	if o["time"].(float64) != 1_700_000_000_000 {
		t.Errorf("time = %v", o["time"])
	}
	if o["severity_id"] != 3 || o["severity"] != "Medium" {
		t.Errorf("a block should be Medium(3), got %v/%v", o["severity_id"], o["severity"])
	}
	if o["is_alert"] != true {
		t.Error("a block is_alert should be true")
	}
	md := o["metadata"].(map[string]any)["product"].(map[string]any)
	if md["name"] != "XDefend" || md["vendor_name"] != "Xtarwall" || md["version"] != "0.1.4" {
		t.Errorf("product envelope = %v", md)
	}
	fi := o["finding_info"].(map[string]any)["analytic"].(map[string]any)
	if fi["name"] != "sql.union" {
		t.Errorf("analytic.name = %v", fi["name"])
	}
	req := o["evidences"].([]any)[0].(map[string]any)["http_request"].(map[string]any)
	if req["http_method"] != "POST" || req["url"].(map[string]any)["path"] != "/api/pay" {
		t.Errorf("http_request = %v", req)
	}
	src := o["evidences"].([]any)[0].(map[string]any)["src_endpoint"].(map[string]any)
	if src["ip"] != "203.0.113.9" || src["autonomous_system"].(map[string]any)["number"] != 64500 {
		t.Errorf("src_endpoint = %v", src)
	}
	blob, _ := json.Marshal(o)
	if strings.Contains(string(blob), "proven") {
		t.Error("XDefend never claims proven")
	}
}

func TestToOCSFNoVersionNoField(t *testing.T) {
	o := ToOCSF(sampleEvent(), FeedOptions{})
	p := o["metadata"].(map[string]any)["product"].(map[string]any)
	if _, ok := p["version"]; ok {
		t.Error("no ProductVersion should leave out the version field")
	}
}

// The shared OCSF 1.10.0 schema fixture, loaded the way conformance_test.go reaches ../conformance.
func loadOCSFSchema(t *testing.T) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../test/fixtures/ocsf-1.10.0-detection_finding.json")
	if err != nil {
		t.Fatalf("read OCSF fixture: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestToOCSFOnlySchemaKeys(t *testing.T) {
	schema := loadOCSFSchema(t)
	top := keySet(schema["properties"].(map[string]any))
	evDefs := schema["$defs"].(map[string]any)["evidences"].(map[string]any)
	evProps := keySet(evDefs["properties"].(map[string]any))
	for _, ev := range []Event{
		{Type: "rule_match", Action: "observed", RuleID: "x.y", Method: "GET", Path: "/a", IP: "203.0.113.1", ASN: 1, Country: "US", UserAgent: "u", Timestamp: 1},
		{Type: "decoy_hit", Action: "blocked", Ref: "d1", Method: "GET", Path: "/a", Timestamp: 2},
		{Type: "slam_blocked", Action: "blocked", RuleID: "x.y", Ref: "id", Method: "POST", Path: "/b", IP: "203.0.113.2", Timestamp: 3},
	} {
		o := ToOCSF(ev, FeedOptions{})
		for k := range o {
			if !top[k] {
				t.Errorf("OCSF top-level key not in schema: %q", k)
			}
		}
		for k := range o["evidences"].([]any)[0].(map[string]any) {
			if !evProps[k] {
				t.Errorf("OCSF evidence key not in schema: %q", k)
			}
		}
	}
}

func TestToOCSFEvidenceAnyOf(t *testing.T) {
	schema := loadOCSFSchema(t)
	anyOf := schema["$defs"].(map[string]any)["evidences"].(map[string]any)["anyOf"].([]any)
	satisfies := func(e map[string]any) bool {
		for _, b := range anyOf {
			req := b.(map[string]any)["required"].([]any)
			ok := true
			for _, k := range req {
				if _, has := e[k.(string)]; !has {
					ok = false
					break
				}
			}
			if ok {
				return true
			}
		}
		return false
	}
	if !satisfies(ToOCSF(sampleEvent(), FeedOptions{})["evidences"].([]any)[0].(map[string]any)) {
		t.Error("with ip: src_endpoint should satisfy the anyOf")
	}
	for _, ev := range []Event{
		{Type: "decoy_hit", Action: "blocked", Ref: "d1", Method: "GET", Path: "/admin-old", Timestamp: 1},
		{Type: "rule_match", Action: "observed", RuleID: "x.y", Method: "GET", Path: "/a", Timestamp: 2},
	} {
		e := ToOCSF(ev, FeedOptions{})["evidences"].([]any)[0].(map[string]any)
		if !satisfies(e) {
			t.Errorf("ip-less %s: evidence needs an anyOf branch key (url), keys=%v", ev.Type, keys(e))
		}
	}
}

func TestToECS(t *testing.T) {
	e := ToECS(sampleEvent(), FeedOptions{ProductVersion: "0.1.4"})
	if e["@timestamp"] != "2023-11-14T22:13:20.000Z" {
		t.Errorf("@timestamp = %v", e["@timestamp"])
	}
	ev := e["event"].(map[string]any)
	if ev["kind"] != "alert" || ev["module"] != "xdefend" {
		t.Errorf("event = %v", ev)
	}
	if ev["type"].([]any)[0] != "denied" {
		t.Errorf("event.type = %v", ev["type"])
	}
	if e["rule"].(map[string]any)["id"] != "sql.union" {
		t.Errorf("rule.id = %v", e["rule"])
	}
	src := e["source"].(map[string]any)
	if src["ip"] != "203.0.113.9" || src["as"].(map[string]any)["number"] != 64500 || src["geo"].(map[string]any)["country_iso_code"] != "US" {
		t.Errorf("source = %v", src)
	}
	if e["http"].(map[string]any)["request"].(map[string]any)["method"] != "POST" {
		t.Errorf("http = %v", e["http"])
	}
	if e["url"].(map[string]any)["path"] != "/api/pay" {
		t.Errorf("url = %v", e["url"])
	}
	if e["user_agent"].(map[string]any)["original"] != "ua/9" {
		t.Errorf("user_agent = %v", e["user_agent"])
	}
	obs := e["observer"].(map[string]any)
	if obs["product"] != "XDefend" || obs["type"] != "waf" {
		t.Errorf("observer = %v", obs)
	}
}

func TestToECSObserved(t *testing.T) {
	s := sampleEvent()
	s.Action = "observed"
	e := ToECS(s, FeedOptions{})
	ev := e["event"].(map[string]any)
	if ev["kind"] != "event" || ev["outcome"] != "unknown" || ev["type"].([]any)[0] != "allowed" {
		t.Errorf("observed event = %v", ev)
	}
}

func TestToSIEMEvent(t *testing.T) {
	row := ToSIEMEvent(sampleEvent(), FeedOptions{ProductVersion: "0.1.4"})
	if len(row) != len(SIEMColumns) {
		t.Errorf("row has %d keys, want %d", len(row), len(SIEMColumns))
	}
	for _, c := range SIEMColumns {
		if _, ok := row[c]; !ok {
			t.Errorf("row missing column %q", c)
		}
	}
	if row["Tool"] != "XDefend" || row["ToolVersion"] != "0.1.4" || row["RuleId"] != "sql.union" {
		t.Errorf("row = %v", row)
	}
	if row["Severity"] != "Medium" || row["Method"] != "POST" || row["Path"] != "/api/pay" {
		t.Errorf("row = %v", row)
	}
	if row["SourceIp"] != "203.0.113.9" || row["Asn"] != 64500 || row["Country"] != "US" {
		t.Errorf("row = %v", row)
	}
}

// ---- helpers --------------------------------------------------------------------------------------------------------

func fixedNow(ms float64) func() float64 { return func() float64 { return ms } }

func oneEvent(t *testing.T, s *sink) Event {
	t.Helper()
	all := s.all()
	if len(all) != 1 {
		t.Fatalf("want exactly 1 event, got %d", len(all))
	}
	return all[0]
}

// body.unscanned is decided in Check (not Decide): a strict-uploads guard emits a rule_match for an opaque binary
// multipart part that it could not inspect (guard.js lines 801-813 ported to the Go middleware).
func TestOnEventBodyUnscanned(t *testing.T) {
	var s seen
	var evs sink
	png := "\x89PNG\r\n\x1a\n some-binary-bytes"
	file := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" + png + "\r\n--XB--\r\n"
	h := New(Options{Mode: Block, Hints: Bool(false), StrictUploads: true, OnEvent: evs.fn()}).Middleware(s.handler())
	w := serve(h, post("/upload", "multipart/form-data; boundary=XB", file))
	if w.Code != 403 {
		t.Fatalf("strict uploads: an opaque binary part is refused 403, got %d", w.Code)
	}
	ev := oneEvent(t, &evs)
	if ev.Type != "rule_match" || ev.RuleID != "body.unscanned" || ev.Action != "blocked" {
		t.Errorf("event = %+v, want rule_match/body.unscanned/blocked", ev)
	}
	if ev.Method != "POST" || ev.Path != "/upload" {
		t.Errorf("method/path = %q/%q", ev.Method, ev.Path)
	}
}

func keySet(m map[string]any) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A request that BOTH hits a decoy route AND carries an opaque multipart part under StrictUploads must emit ONLY the
// decoy_hit event — not also a phantom rule_match{body.unscanned,"blocked"} describing a 403 the client never got
// (the early decoy response already answered, so resp != nil). Regression for the resp==nil guard in Check.
func TestOnEventDecoyWithOpaqueUploadNoPhantomUnscanned(t *testing.T) {
	var s seen
	var evs sink
	decoys := NewDecoys(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "d1", Path: "/admin-old"}}})
	png := "\x89PNG\r\n\x1a\n some-binary-bytes"
	file := "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" + png + "\r\n--XB--\r\n"
	h := New(Options{Mode: Block, Hints: Bool(false), StrictUploads: true, Decoys: decoys, OnEvent: evs.fn()}).Middleware(s.handler())
	w := serve(h, post("/admin-old", "multipart/form-data; boundary=XB", file))
	if w.Code != 404 {
		t.Fatalf("decoy route answers 404, got %d", w.Code)
	}
	ev := oneEvent(t, &evs) // exactly 1 event, or oneEvent fails
	if ev.Type != "decoy_hit" || ev.RuleID != "" {
		t.Errorf("want a single decoy_hit (no phantom body.unscanned), got %+v", ev)
	}
}

// The SHARED golden (python/tests/fixtures/feeds_golden.json, produced from feeds.js) — the same file the Python, PHP
// and .NET ports read. Every case runs through all three formatters with the case's own options. Go maps carry no key
// order, so both sides are compared as canonical JSON (keys sorted by encoding/json): equal on every key, value,
// type and nesting. An ev field that is a JSON string — "" included — is PRESENT; null or missing is absent (JS
// null/undefined), so the `empty-ruleid` / `empty-ref` / `empty-ip` cases exercise the "" vs null split; a JSON
// number asn — 0 included — is PRESENT (HasASN), so `asn-zero` exercises JS Number.isFinite(0).
func TestFeedsMatchSharedGolden(t *testing.T) {
	raw, err := os.ReadFile("../python/tests/fixtures/feeds_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g struct {
		Columns []string `json:"columns"`
		Cases   map[string]struct {
			Ev       map[string]any  `json:"ev"`
			Opts     map[string]any  `json:"opts"`
			Severity string          `json:"severity"`
			Describe string          `json:"describe"`
			OCSF     json.RawMessage `json:"ocsf"`
			ECS      json.RawMessage `json:"ecs"`
			SIEM     json.RawMessage `json:"siem"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	if strings.Join(g.Columns, ",") != strings.Join(SIEMColumns, ",") {
		t.Errorf("SIEMColumns = %v, golden %v", SIEMColumns, g.Columns)
	}
	if len(g.Cases) < 8 {
		t.Fatalf("golden has %d cases, expected at least 8", len(g.Cases))
	}
	str := func(m map[string]any, k string) (string, bool) { s, ok := m[k].(string); return s, ok }
	canon := func(v any) string {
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
	for name, c := range g.Cases {
		ev := Event{}
		ev.Type, _ = str(c.Ev, "type")
		ev.Action, _ = str(c.Ev, "action")
		ev.RuleID, ev.HasRuleID = str(c.Ev, "ruleId")
		ev.Ref, ev.HasRef = str(c.Ev, "ref")
		ev.IP, ev.HasIP = str(c.Ev, "ip")
		ev.Method, _ = str(c.Ev, "method")
		ev.Path, _ = str(c.Ev, "path")
		ev.Country, _ = str(c.Ev, "country")
		ev.UserAgent, _ = str(c.Ev, "userAgent")
		ev.Reason, _ = str(c.Ev, "reason")
		if n, ok := c.Ev["asn"].(float64); ok {
			ev.ASN, ev.HasASN = int(n), true
		}
		if n, ok := c.Ev["timestamp"].(float64); ok {
			ev.Timestamp = n
		}
		var opts FeedOptions
		opts.ProductVersion, _ = str(c.Opts, "productVersion")
		opts.RepoID, _ = str(c.Opts, "repoId")
		if p, ok := c.Opts["product"].(map[string]any); ok {
			opts.Product.Name, _ = str(p, "name")
			opts.Product.Vendor, _ = str(p, "vendor")
			opts.Product.URL, _ = str(p, "url")
			opts.Product.Version, _ = str(p, "version")
		}
		if got := FeedSeverity(ev); got != c.Severity {
			t.Errorf("%s: severity %q, golden %q", name, got, c.Severity)
		}
		if got := DescribeFeedEvent(ev); got != c.Describe {
			t.Errorf("%s: describe %q, golden %q", name, got, c.Describe)
		}
		for _, f := range []struct {
			kind string
			got  map[string]any
			want json.RawMessage
		}{{"ocsf", ToOCSF(ev, opts), c.OCSF}, {"ecs", ToECS(ev, opts), c.ECS}, {"siem", ToSIEMEvent(ev, opts), c.SIEM}} {
			var want any
			if err := json.Unmarshal(f.want, &want); err != nil {
				t.Fatal(err)
			}
			if got, exp := canon(f.got), canon(want); got != exp {
				t.Errorf("%s %s differs from feeds.js:\n got  %s\n want %s", name, f.kind, got, exp)
			}
		}
	}
}

// Rules.md #13b parity: the synthetic body.uninspectable rule never reaches OnEvent (JS has no such rule; every other
// port sends only body.unscanned among the body.* rules). The decision itself is unchanged: 403 in block mode, the
// request passes in observe mode — identical to a guard with no OnEvent sink.
func TestOnEventBodyUninspectableEmitsNothing(t *testing.T) {
	body := "hello"
	ctype := "text/plain; charset=klingon" // an unknown charset label: uninspectable (fail closed)
	for _, mode := range []Mode{Block, Observe} {
		var plain, withSink seen
		var evs sink
		want := serve(New(Options{Mode: mode, Hints: Bool(false)}).Middleware(plain.handler()), post("/x", ctype, body))
		got := serve(New(Options{Mode: mode, Hints: Bool(false), OnEvent: evs.fn()}).Middleware(withSink.handler()), post("/x", ctype, body))
		if mode == Block && want.Code != 403 {
			t.Fatalf("block mode: an uninspectable body must be refused 403, got %d", want.Code)
		}
		if got.Code != want.Code || got.Body.String() != want.Body.String() {
			t.Errorf("mode %v: response changed by OnEvent: %d %q vs %d %q", mode, got.Code, got.Body.String(), want.Code, want.Body.String())
		}
		if withSink.calls != plain.calls {
			t.Errorf("mode %v: handler ran %d times with OnEvent, %d without", mode, withSink.calls, plain.calls)
		}
		if n := len(evs.all()); n != 0 {
			t.Errorf("mode %v: body.uninspectable emitted %d OnEvent events, want 0: %+v", mode, n, evs.all())
		}
	}
}

// The response_tripwire golden (python/tests/fixtures/tripwire_feed_golden.json, written by scripts/gen-feeds-golden.mjs
// from feeds.js): every not_scannable reason a port emits gets feeds.js's own sentence and severity (FIX-LIST-XDB #20).
func TestTripwireNotScannableSentencesMatchFeedsJs(t *testing.T) {
	raw, err := os.ReadFile("../python/tests/fixtures/tripwire_feed_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Ev       map[string]any `json:"ev"`
		Severity string         `json:"severity"`
		Message  string         `json:"message"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, r := range rows {
		reason, _ := r.Ev["reason"].(string)
		if r.Ev["action"] != "not_scannable" || reason == "scan_timeout" {
			continue
		}
		s := func(k string) string { v, _ := r.Ev[k].(string); return v }
		ev := Event{Type: s("type"), Action: s("action"), Method: s("method"), Path: s("path"), IP: s("ip"), UserAgent: s("userAgent"), Reason: reason}
		if got := DescribeFeedEvent(ev); got != r.Message {
			t.Errorf("row %d (%q): DescribeFeedEvent = %q, feeds.js %q", i, reason, got, r.Message)
		}
		if got := FeedSeverity(ev); got != r.Severity {
			t.Errorf("row %d (%q): FeedSeverity = %q, feeds.js %q", i, reason, got, r.Severity)
		}
		seen[reason] = true
	}
	for _, want := range []string{"charset", "partial", "encoding", "offload", "upgrade", "unscanned", "async"} {
		if !seen[want] {
			t.Errorf("the tripwire golden has no not_scannable %q row", want)
		}
	}
}

