package xdefend

// The opt-in identity deny-list (default OFF) and HashIdentity, ported from test/defend-identity.test.js. The guard does
// no crypto and never sees a raw identity: IdentityOf returns opaque token(s), the deny-list holds opaque tokens, a
// match answers 403 in block mode / is recorded in observe mode, it is never rate-limit-counted, and a panicking /
// hung IdentityOf fails OPEN. HashIdentity is checked against a known HMAC-SHA-256 vector (computed with node:crypto).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

const secret = "s3cr3t-key"

func tok(v string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

func idReq(ip string, h map[string][]string) Info {
	if h == nil {
		h = hdr("user-agent", "ua/1")
	}
	return Info{Method: "GET", URL: "/", Headers: h, IP: ip}
}

func TestIdentityDefaultOff(t *testing.T) {
	var calls int
	spy := func(Info) []string { calls++; return []string{"x"} }
	g1 := New(Options{Mode: Block, IdentityOf: spy})                       // no denyList
	g2 := New(Options{Mode: Block, IdentityOf: spy, DenyList: []string{}}) // empty denyList
	g3 := New(Options{Mode: Block, DenyList: []string{"x"}})               // no identityOf
	if g1.Decide(idReq("203.0.113.1", nil)).Respond != nil {
		t.Error("no denyList: should pass")
	}
	if g2.Decide(idReq("203.0.113.2", nil)).Respond != nil {
		t.Error("empty denyList: should pass")
	}
	if g3.Decide(idReq("203.0.113.3", nil)).Respond != nil {
		t.Error("no identityOf: should pass")
	}
	if calls != 0 {
		t.Errorf("identityOf should never be called while the feature is off, got %d", calls)
	}
}

func TestIdentityBlockMode(t *testing.T) {
	bad := tok("sess-leaked")
	g := New(Options{Mode: Block, DenyList: []string{bad}, IdentityOf: func(info Info) []string {
		if s := headerOf(info.Headers, "x-sess"); s != "" {
			return []string{tok(s)}
		}
		return nil
	}})
	d1 := g.Decide(Info{Method: "GET", URL: "/", Headers: hdr("x-sess", "sess-leaked"), IP: "203.0.113.4"})
	if d1.Respond == nil || d1.Respond.Status != 403 {
		t.Fatalf("a deny-listed token should answer 403, got %+v", d1.Respond)
	}
	if d1.Rule != "identity.denied" {
		t.Errorf("rule = %q, want identity.denied", d1.Rule)
	}
	if g.Decide(Info{Method: "GET", URL: "/", Headers: hdr("x-sess", "sess-ok"), IP: "203.0.113.5"}).Respond != nil {
		t.Error("another token should pass to the rules")
	}
	if g.Decide(Info{Method: "GET", URL: "/", Headers: hdr(), IP: "203.0.113.6"}).Respond != nil {
		t.Error("an absent token should pass")
	}
}

func TestIdentityObserveModeLocalOnly(t *testing.T) {
	bad := tok("user-42")
	var s sink
	g := New(Options{Now: fixedNow(9000), OnEvent: s.fn(), DenyList: []string{bad}, IdentityOf: func(Info) []string { return []string{bad} }})
	d := g.Decide(Info{Method: "POST", URL: "/account?token=QSSECRET", Headers: hdr("user-agent", "ua/9"), IP: "203.0.113.7"})
	if d.Respond != nil {
		t.Fatal("observe mode never blocks")
	}
	ev := oneEvent(t, &s)
	if ev.Type != "identity_denied" || ev.Action != "observed" {
		t.Errorf("event = %+v", ev)
	}
	if ev.RuleID != "" || ev.Ref != "" {
		t.Errorf("ruleId/ref should be empty, got %q/%q", ev.RuleID, ev.Ref)
	}
	if ev.Method != "POST" || ev.Path != "/account" {
		t.Errorf("method/path = %q/%q (path carries no query)", ev.Method, ev.Path)
	}
	if ev.IP != "203.0.113.7" || ev.UserAgent != "ua/9" || ev.Timestamp != 9000 {
		t.Errorf("event fields = %+v", ev)
	}
}

func TestIdentityRawTokenNeverLeaks(t *testing.T) {
	const raw = "super-secret-session-id"
	bad := tok(raw)
	var s sink
	g := New(Options{Mode: Block, OnEvent: s.fn(), DenyList: []string{bad}, IdentityOf: func(Info) []string { return []string{tok(raw)} }})
	g.Decide(idReq("203.0.113.8", nil))
	for _, ev := range s.all() {
		blob := ev.Type + ev.RuleID + ev.Ref + ev.Method + ev.Path + ev.IP + ev.UserAgent
		if strings.Contains(blob, raw) {
			t.Error("the raw identity leaked into an event")
		}
		if strings.Contains(blob, bad) {
			t.Error("the opaque token leaked into an event")
		}
	}
}

func TestIdentityPanicFailsOpen(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, OnError: func(e error) { errs = append(errs, e) }, DenyList: []string{"anything"},
		IdentityOf: func(Info) []string { panic("boom") }})
	d1 := g.Decide(idReq("203.0.113.10", nil))
	d1 = g.Decide(Info{Method: "GET", URL: "/.env", Headers: hdr(), IP: "203.0.113.10"})
	if d1.Respond == nil || d1.Respond.Status != 403 {
		t.Fatalf("the rule still fires (identity did not swallow it), got %+v", d1.Respond)
	}
	if d1.Rule == "" || d1.Rule == "identity.denied" {
		t.Errorf("blocked by the rule's own id, got %q", d1.Rule)
	}
	if g.Decide(idReq("203.0.113.11", nil)).Respond != nil {
		t.Error("a benign request still passes")
	}
	if len(errs) < 1 {
		t.Error("OnError should be told about the panic")
	}
}

func TestIdentityTimeoutFailsOpen(t *testing.T) {
	var errs []error
	g := New(Options{Mode: Block, IdentityTimeoutMs: Num(20), OnError: func(e error) { errs = append(errs, e) },
		DenyList: []string{"anything"}, IdentityOf: func(Info) []string { select {} }}) // never returns
	d := g.Decide(idReq("203.0.113.60", nil))
	if d.Respond != nil {
		t.Fatal("a never-returning IdentityOf does not stall or block the request")
	}
	if !anyMatch(errs, "timed out") {
		t.Errorf("OnError should be told identityOf timed out, got %v", errs)
	}
	d2 := g.Decide(Info{Method: "GET", URL: "/.env", Headers: hdr(), IP: "203.0.113.61"})
	if d2.Respond == nil || d2.Respond.Status != 403 {
		t.Fatal("the ordinary rules still run while identity is bounded out")
	}
	if d2.Rule == "identity.denied" {
		t.Error("the block is the rule's, not identity's")
	}
}

func TestIdentitySlowResolveAfterTimeoutFailsOpen(t *testing.T) {
	bad := tok("slow-bad")
	var errs []error
	g := New(Options{Mode: Block, IdentityTimeoutMs: Num(10), OnError: func(e error) { errs = append(errs, e) },
		DenyList: []string{bad}, IdentityOf: func(Info) []string { time.Sleep(200 * time.Millisecond); return []string{bad} }})
	d := g.Decide(idReq("203.0.113.62", nil))
	if d.Respond != nil {
		t.Fatal("the deny arrives too late; identity never flips the response shut")
	}
	if !anyMatch(errs, "timed out") {
		t.Errorf("OnError should be told of the timeout, got %v", errs)
	}
}

func TestIdentityTimeoutClampedFastHit(t *testing.T) {
	bad := tok("fast-bad")
	// a negative timeout clamps to the minimum (1ms); a synchronous hit still blocks at once at the default 50ms.
	g := New(Options{Mode: Block, IdentityTimeoutMs: Num(-5), DenyList: []string{bad}, IdentityOf: func(Info) []string { return []string{bad} }})
	if g.identityTimeoutMs != 1 {
		t.Errorf("IdentityTimeoutMs -5 should clamp to 1, got %v", g.identityTimeoutMs)
	}
	g2 := New(Options{Mode: Block, DenyList: []string{bad}, IdentityOf: func(Info) []string { return []string{bad} }})
	if d := g2.Decide(idReq("203.0.113.64", nil)); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("a synchronous hit at the default 50ms should block at once, got %+v", d.Respond)
	}
}

func TestIdentityBuriedTokenCaught(t *testing.T) {
	bad := tok("buried-key")
	var bulk []string
	for i := 0; i < 40; i++ {
		bulk = append(bulk, tok("noise-"+itoa(i)))
	}
	bulk = append(bulk, bad) // index 40 (> any small truncation)
	for i := 0; i < 60; i++ {
		bulk = append(bulk, tok("more-"+itoa(i)))
	}
	g := New(Options{Mode: Block, IdentityTimeoutMs: Num(5000), DenyList: []string{bad}, IdentityOf: func(Info) []string { return bulk }})
	if d := g.Decide(idReq("203.0.113.70", nil)); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("a deny-listed token past position 32 is still caught up to the scan cap, got %+v", d.Respond)
	}
}

func TestIdentityScanCapBoundExists(t *testing.T) {
	bad := tok("at-the-edge")
	// 1024 noise tokens then the bad one at index 1024 (beyond the cap) is NOT examined → not caught (fails open).
	over := make([]string, 0, 1025)
	for i := 0; i < identityScanCap; i++ {
		over = append(over, tok("n-"+itoa(i)))
	}
	over = append(over, bad) // index 1024
	gOver := New(Options{Mode: Block, IdentityTimeoutMs: Num(5000), DenyList: []string{bad}, IdentityOf: func(Info) []string { return over }})
	if d := gOver.Decide(idReq("203.0.113.72", nil)); d.Respond != nil {
		t.Errorf("a token at index 1024 is past the scan cap and must NOT be examined, got %+v", d.Respond)
	}
	// the same token at index 1023 (the last examined slot) IS caught.
	edge := append(over[:identityScanCap-1:identityScanCap-1], bad) // index 1023
	gEdge := New(Options{Mode: Block, IdentityTimeoutMs: Num(5000), DenyList: []string{bad}, IdentityOf: func(Info) []string { return edge }})
	if d := gEdge.Decide(idReq("203.0.113.73", nil)); d.Respond == nil || d.Respond.Status != 403 {
		t.Errorf("a token at index 1023 is the last examined and must be caught, got %+v", d.Respond)
	}
}

func TestIdentityFailLoud(t *testing.T) {
	assertPanics(t, "all empty strings", func() { New(Options{DenyList: []string{""}}) })
	assertPanics(t, "empty string token", func() { New(Options{DenyList: []string{"", ""}}) })
	// the legitimate default-OFF states do NOT panic
	assertNoPanic(t, "no options", func() { New(Options{}) })
	assertNoPanic(t, "empty denyList", func() { New(Options{DenyList: []string{}}) })
	assertNoPanic(t, "nil denyList", func() { New(Options{DenyList: nil}) })
	assertNoPanic(t, "valid among empties", func() { New(Options{DenyList: []string{"", "ok"}}) })
	assertNoPanic(t, "identityOf no deny", func() { New(Options{IdentityOf: func(Info) []string { return nil }, DenyList: []string{"a"}}) })
}

func TestIdentityNeverRateLimitedOrBlocked(t *testing.T) {
	bad := tok("spammer")
	g := New(Options{Mode: Block, RateLimit: &RateLimit{Matches: Num(2), PerSeconds: Num(60), HoldSeconds: Num(60)},
		DenyList: []string{bad}, IdentityOf: func(info Info) []string {
			if headerOf(info.Headers, "x-id") == "bad" {
				return []string{bad}
			}
			return nil
		}})
	for i := 0; i < 5; i++ {
		d := g.Decide(Info{Method: "GET", URL: "/", Headers: hdr("x-id", "bad"), IP: "203.0.113.20"})
		if d.Respond == nil || d.Respond.Status != 403 {
			t.Fatalf("always 403 from identity, never 429, got %+v", d.Respond)
		}
	}
	s := g.Sources()
	if s.Counting != 0 || s.Held != 0 || s.Blocked != 0 {
		t.Errorf("no rate-limit counting/holds/blocks, got %+v", s)
	}
	if g.IsBlocked("203.0.113.20") {
		t.Error("the source IP is never locked out by an identity deny")
	}
	if g.Decide(Info{Method: "GET", URL: "/", Headers: hdr(), IP: "203.0.113.20"}).Respond != nil {
		t.Error("a benign request from the same IP still passes")
	}
}

func TestIdentityNeverHintsOrNotesBeforeDeny(t *testing.T) {
	bad := tok("x")
	var buf strings.Builder
	old := hintOut
	hintOut = &buf
	defer func() { hintOut = old; hinted.Store(false) }()
	hinted.Store(false)
	g := New(Options{Mode: Block, DenyList: []string{bad}, IdentityOf: func(Info) []string { return []string{bad} }})
	g.Decide(idReq("203.0.113.80", nil))
	if buf.Len() != 0 {
		t.Errorf("an identity deny returns before hintOnce, got hint output %q", buf.String())
	}
	s := g.Sources()
	if s.Counting != 0 || s.Held != 0 || s.Blocked != 0 {
		t.Errorf("an identity deny never touches the rate-limit tables, got %+v", s)
	}
}

func TestIdentityReceivesInfo(t *testing.T) {
	var seen Info
	g := New(Options{Mode: Block, DenyList: []string{"z"}, IdentityOf: func(info Info) []string { seen = info; return nil }})
	g.Decide(Info{Method: "DELETE", URL: "/a/b?q=1", Headers: hdr("user-agent", "ua/x"), IP: "203.0.113.30"})
	if seen.Method != "DELETE" || seen.URL != "/a/b?q=1" || headerOf(seen.Headers, "user-agent") != "ua/x" {
		t.Errorf("identityOf should receive the request info, got %+v", seen)
	}
}

func TestIdentitySeveralTokens(t *testing.T) {
	badKey := tok("revoked-key")
	g := New(Options{Mode: Block, DenyList: []string{badKey}, IdentityOf: func(Info) []string { return []string{tok("ok"), tok("ok2"), badKey} }})
	if d := g.Decide(idReq("203.0.113.40", nil)); d.Respond == nil || d.Respond.Status != 403 {
		t.Fatalf("any one token on the list blocks, got %+v", d.Respond)
	}
}

func TestHashIdentity(t *testing.T) {
	a, err := HashIdentity(secret, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	// vector: node -e 'createHmac("sha256","s3cr3t-key").update("alice@example.com").digest("hex")'
	const want = "9886476f7e4e106c09fa5d339a94efdd3af6542fcb076e9162aea69549cf771e"
	if a != want {
		t.Errorf("HashIdentity = %q, want the node:crypto vector %q", a, want)
	}
	if len(a) != 64 {
		t.Errorf("sha-256 hex is 64 chars, got %d", len(a))
	}
	b, _ := HashIdentity(secret, "alice@example.com")
	if a != b {
		t.Error("stable for the same inputs")
	}
	c, _ := HashIdentity("different-secret", "alice@example.com")
	if a == c {
		t.Error("differs by secret")
	}
	if _, err := HashIdentity("", "x"); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Errorf("empty secret should error, got %v", err)
	}
	if _, err := HashIdentity(secret, ""); err == nil || !strings.Contains(err.Error(), "value") {
		t.Errorf("empty value should error, got %v", err)
	}
}

// ---- helpers --------------------------------------------------------------------------------------------------------

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func anyMatch(errs []error, sub string) bool {
	for _, e := range errs {
		if e != nil && strings.Contains(e.Error(), sub) {
			return true
		}
	}
	return false
}

func assertPanics(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: expected a panic (fail loud)", name)
		}
	}()
	f()
}

func assertNoPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if e := recover(); e != nil {
			t.Errorf("%s: unexpected panic %v", name, e)
		}
	}()
	f()
}
