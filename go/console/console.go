// Package console is the Xtarwall console plug-in for the XDefend Go guard, ported from console/console.js: the ONLY
// part of XDefend for Go that talks to the network, kept in its own package so the guard itself
// (github.com/xtarwall/xdefend/go) has no network code at all. Standard library only.
//
//	rep, err := console.New(console.Options{ConsoleURL: "https://console.example", OrgID: org, TripKey: key})
//	g := xdefend.New(xdefend.Options{Reporter: rep})
//
// A hung DNS lookup is inside each call's deadline: net/http's resolver follows the request's Client.Timeout
// (console/README.md has every port's behaviour).
//
// What it does:
//
//   - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path
//     without query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
//   - every PullSeconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
//   - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
//     the exact body, inside +-5 minutes, with the key derived from your trip key), it names your org, it is at most
//     1 MB; each field it carries (mode, toggles, block list, slam list) applies only when not older than the newest
//     answer that carried that field (a pull answer with an older field asks for one early re-pull in 1 s); anything
//     else is ignored. The guard then bounds
//     what it applies (mode, toggles, block list, and the slam list: only a guard with Trap.Slam applies it);
//   - Trap: each slam action the guard hands over (rule_slammed / slam_blocked) becomes a minimal signed event POSTed
//     to <console>/api/defend/trap, retried at most 3 times with the same event id;
//   - it never sits in the request path: every call queues work for goroutines, every send has a timeout (TimeoutMs),
//     at most MaxInFlight POSTs (events, trap events and pulls together) run at once (one slot is kept for the pull, so
//     a policy update never waits behind events or trap events; with MaxInFlight 1 the pull goes to the head of the
//     queue), repeats of one (rule, action, source key) within CoalesceMs ride along as one event with a count (at most
//     5,000 sources waiting, at most 312 of them from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32), a
//     429 / 5xx / unreachable console is retried at most 3 times with the same event id, then dropped (OnError), and at most 5,000 events + 256 trap events
//     are outstanding at once (queued, in flight or waiting to retry); events dropped at a cap reach OnError once a
//     second with a count, never on the request goroutine.
//
// It never contacts the source of a request or anyone else: the only traffic is to the console URL you configure, with
// no environment proxy and no redirect followed. The trip key stays on your server.
//
// Decoy touches are not reported by this package yet (the Go decoy guard answers them locally).
package console

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	xdefend "github.com/xtarwall/xdefend/go"
)

const (
	// DefendKeyContext: the live-defense key is HMAC-SHA256(trip key, DefendKeyContext); every event, pull, trap and
	// answer is signed with it.
	DefendKeyContext = "dh-defend-v1"
	// SignatureHeader carries "t=<unix seconds>,v1=<hex HMAC-SHA256(key, '<t>.<body>')>" on events, pulls, traps and
	// answers.
	SignatureHeader = "x-xtarwall-defend-signature"
	// ToleranceSeconds: an answer signed further than this from now is refused.
	ToleranceSeconds = 300
	// MaxAnswer: an answer body larger than this (declared or actual) is refused, never read past it.
	MaxAnswer = 1000000

	maxSources     = 5000 // coalesce entries (distinct rule|action|source) waiting
	maxPerNetwork  = 312  // of which from one network (IPv4 /24, IPv6 /48; every non-IP source one bucket), as the Python port
	maxPerWide     = 500  // and from one wide network (IPv4 /16, IPv6 /32): many /48s of one /32 cannot fill the table
	maxTraps       = 256  // trap events outstanding (queued, in flight, waiting to retry)
	eventRetries   = 3
	trapRetries    = 3
	userAgentMax   = 512
	pathMax        = 512
	methodMax      = 16
	ipMax          = 64
	countryMax     = 8
	trapCountLimit = 100000
)

var (
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	sigRe  = regexp.MustCompile(`^t=(\d{1,12}),v1=([0-9a-f]{64})$`)
)

// Options for New. ConsoleURL, OrgID and TripKey are required.
type Options struct {
	// ConsoleURL: https://<your console>; plain http only to localhost, 127.0.0.1 or [::1] (development). No user-info.
	ConsoleURL string
	// OrgID: your org's UUID (from the console).
	OrgID string
	// TripKey: base64url (unpadded accepted), at least 32 bytes (from the console).
	TripKey string
	// PullSeconds: how often a pull is started from the guard's per-request Tick (default 30, 0 = never, max 3600).
	PullSeconds *float64
	// TimeoutMs: per call (default 3000, 100..30000).
	TimeoutMs *float64
	// MaxInFlight: POSTs at once, events, trap events and pulls together (default 16, 1..256); the rest wait in one
	// FIFO. One slot is kept for the pull (events and trap events take MaxInFlight-1); with 1, the pull is queued at
	// the head. 0 = the default.
	MaxInFlight int
	// CoalesceMs: repeats of one (rule, action, source) within this ride along as a count (default 5000, 0..60000).
	CoalesceMs *float64
	// Now: the clock in milliseconds (tests). Default: the wall clock.
	Now func() float64
	// OnError is told about every report refused or dropped after its retries, every answer that failed to apply, and
	// (once a second, with a count, off the request path) events dropped at a cap. Default: the
	// guard's OnError.
	OnError func(error)
	// RoundTripper (tests, or your own transport): replaces the default transport. The client around it still has no
	// environment proxy unless your RoundTripper adds one, follows no redirect and keeps the timeout.
	RoundTripper http.RoundTripper
	// TripRelease (W13U-x6): Reporter.TripRelease sends TripBuffer releases to <console>/api/defend/trip-release.
	// Default false: TripRelease returns an error and sends nothing.
	TripRelease bool
	// TripReleaseDeadline (W13U-x6F): Reporter.TripRelease returns by this wall-clock time after the call, whatever the
	// console or the network does. Default 120 s; 100 ms to 600 s.
	TripReleaseDeadline time.Duration
	// Sleep: how a trip-release 429 retry waits (tests). Default time.Sleep.
	Sleep func(time.Duration)
}

// Reporter is the console reporter; pass it as xdefend.Options.Reporter. Safe for concurrent use.
type Reporter struct {
	org                        string
	key                        []byte
	eventURL, pullURL, trapURL string
	pullMs, coalesceMs         float64
	timeout                    time.Duration
	maxInFlight                int
	evCap                      int // slots for events and trap events: maxInFlight-1 (one kept for the pull), or 1
	client                     *http.Client
	clock                      func() float64
	userOnErr                  func(error)
	delayScale                 float64 // multiplies the retry waits (tests shrink it; the waits themselves are the JS ones)

	mu        sync.Mutex
	lastNow   float64
	sink      *xdefend.Sink
	entries   map[string]*entry
	perNet    map[string]int
	perWide   map[string]int
	inFlight  int      // events and trap events in flight (at most evCap); the pull has its own slot (maxInFlight > 1)
	waitQ     []func() // FIFO of work waiting for a slot; a finishing POST hands its slot to the head (never a busy loop)
	drops     [4]int   // events dropped since the last report (sources, one network, trap events, one wide network): OnError once a second
	dropTimer bool
	lastPull  float64
	pulling   bool
	traps     int
	running   int // goroutines and timers that have not finished (Drain)
	answerMu  sync.Mutex
	// newest: per field (mode, disable, block with its blockSeconds, slam), the signed time of the newest answer that
	// carried it (under answerMu); an answer's field older than that is never applied
	newest map[string]int64
	// one early re-pull per pull cycle after a stale pull answer (under mu)
	repulled, earlyNext bool

	// W13U-x6: TripBuffer releases (triprelease.go), one in flight at a time (releaseGate, taken with a deadline)
	tripRelease     bool
	releaseURL      string
	releaseGate     chan struct{}
	releaseDeadline time.Duration
	relCountMu      sync.Mutex
	relOut          int                   // releases outstanding (queued or in flight)
	relOutBytes     int                   // their body bytes
	relHolds        map[*relHold]struct{} // W13U-x6K (AUTO-SEC W13UX6 7, 10): the shares still held
	relNow          func() time.Time      // the hold clock (tests); nil is time.Now
	sleep           func(time.Duration)
}

type entry struct {
	k, net, wide   string
	ruleID, action string
	info           xdefend.ReportInfo
	pending        int
	retry          *batch // a batch that failed with a retryable status: re-sent as it was (same event id, count, time)
	retries        int    // failed attempts of the current batch (reset after a send the console answered)
	timer          bool
	waiting        bool    // queued in waitQ for a slot (no timer is armed meanwhile)
	sending        int     // POSTs of it in flight: never closed (deleted) meanwhile
	notBefore      float64 // the next send waits until then (the retry backoff)
	sentAt         float64
	firstAt        float64
}

// batch is one event POST: its id stays the same on every retry, so a send that timed out but landed is counted once.
type batch struct {
	id    string
	n     int
	first float64
	sent  bool // posted at least once (a retry): kept whole; an unsent batch waiting for a slot just goes back to pending
}

func clamp(v *float64, d, lo, hi float64) float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return d
	}
	return math.Max(lo, math.Min(*v, hi))
}

func decodeKey(s string) []byte {
	s = strings.TrimSpace(s)
	s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(s), "=")
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// checkURL: https only, except plain http to this machine's loopback names; no user-info.
func checkURL(raw, who, field string) (*url.URL, error) {
	bad := fmt.Errorf("%s: %s must be https://<your console>", who, field)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, bad
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return nil, fmt.Errorf("%s: %s must not carry a user name or password (user@host)", who, field)
	}
	if u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#") {
		return nil, fmt.Errorf("%s: %s must not carry a query or fragment", who, field)
	}
	host := u.Hostname()
	switch {
	case u.Scheme == "https":
		return u, nil
	case u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"):
		return u, nil
	}
	return nil, fmt.Errorf("%s: %s must be https:// (plain http:// is allowed only for localhost, 127.0.0.1 or [::1] in development); got %s://%s", who, field, u.Scheme, host)
}

// New returns a console reporter. It contacts nothing until the guard hands it work.
func New(o Options) (*Reporter, error) {
	u, err := checkURL(o.ConsoleURL, "console reporter", "ConsoleURL")
	if err != nil {
		return nil, err
	}
	if !uuidRe.MatchString(o.OrgID) {
		return nil, errors.New("console reporter: OrgID must be a UUID")
	}
	trip := decodeKey(o.TripKey)
	if len(trip) < 32 {
		return nil, errors.New("console reporter: TripKey must be at least 32 bytes (base64url, from the console)")
	}
	m := hmac.New(sha256.New, trip)
	m.Write([]byte(DefendKeyContext))
	base := strings.TrimRight(u.String(), "/")
	r := &Reporter{
		org:        o.OrgID,
		key:        m.Sum(nil),
		eventURL:   base + "/api/defend/event",
		pullURL:    base + "/api/defend/pull",
		trapURL:    base + "/api/defend/trap",
		pullMs:     clamp(o.PullSeconds, 30, 0, 3600) * 1000,
		coalesceMs: clamp(o.CoalesceMs, 5000, 0, 60000),
		clock:      o.Now,
		userOnErr:  o.OnError,
		entries:    map[string]*entry{},
		perNet:     map[string]int{},
		perWide:    map[string]int{},
		lastPull:   math.Inf(-1),
		delayScale: 1,
	}
	r.tripRelease, r.releaseURL, r.sleep = o.TripRelease, base+"/api/defend/trip-release", o.Sleep
	r.releaseGate = make(chan struct{}, 1)
	r.releaseDeadline = o.TripReleaseDeadline
	if r.releaseDeadline == 0 {
		r.releaseDeadline = 120 * time.Second
	}
	r.releaseDeadline = min(max(r.releaseDeadline, 100*time.Millisecond), 600*time.Second)
	if r.sleep == nil {
		r.sleep = time.Sleep
	}
	r.timeout = time.Duration(clamp(o.TimeoutMs, 3000, 100, 30000) * float64(time.Millisecond))
	mif := float64(o.MaxInFlight)
	if o.MaxInFlight == 0 {
		mif = 16
	}
	r.maxInFlight = int(math.Max(1, math.Min(mif, 256)))
	r.evCap = r.maxInFlight - 1
	if r.evCap < 1 {
		r.evCap = 1
	}
	if r.clock == nil {
		r.clock = func() float64 { return float64(time.Now().UnixNano()) / 1e6 }
	}
	rt := o.RoundTripper
	if rt == nil {
		rt = newTransport(r.timeout, r.maxInFlight)
	}
	r.client = &http.Client{
		Transport: rt,
		Timeout:   r.timeout,
		// a 3xx is the answer (status), never followed: the signed body goes only to the configured URL
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return r, nil
}

// newTransport: a fresh transport (never a clone of http.DefaultTransport) with no environment proxy.
func newTransport(timeout time.Duration, conns int) *http.Transport {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          conns,
		MaxIdleConnsPerHost:   conns,
		MaxConnsPerHost:       conns,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
	}
}

// ---- helpers ------------------------------------------------------------------------------------------------------

func (r *Reporter) now() float64 {
	v := r.clock()
	if !math.IsNaN(v) && !math.IsInf(v, 0) {
		r.lastNow = v
	}
	return r.lastNow
}

// stamp reads the clock under the lock (now writes lastNow).
func (r *Reporter) stamp() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now()
}

func (r *Reporter) onError(e error) {
	f := r.userOnErr
	if f == nil {
		r.mu.Lock()
		if r.sink != nil {
			f = r.sink.OnError
		}
		r.mu.Unlock()
	}
	if f == nil {
		return
	}
	defer func() { _ = recover() }()
	f(e)
}

// goRun runs f on its own goroutine, counted for Drain; a panic reaches OnError, never the process.
func (r *Reporter) goRun(f func()) {
	r.mu.Lock()
	r.running++
	r.mu.Unlock()
	go r.runCounted(f)
}

// after runs f after d, counted for Drain from now on.
func (r *Reporter) after(d time.Duration, f func()) {
	r.mu.Lock()
	r.running++
	r.mu.Unlock()
	time.AfterFunc(d, func() { r.runCounted(f) })
}

func (r *Reporter) runCounted(f func()) {
	defer func() {
		if e := recover(); e != nil {
			r.onError(fmt.Errorf("console reporter: %v", e))
		}
		r.mu.Lock()
		r.running--
		r.mu.Unlock()
	}()
	f()
}

func ms(f float64) time.Duration {
	if f <= 0 {
		return 0
	}
	return time.Duration(f * float64(time.Millisecond))
}

// cut is s cut to n UTF-16 code units at most (JS slice), never splitting a character.
func cut(s string, n int) string {
	u := 0
	for i, c := range s {
		w := 1
		if c > 0xFFFF {
			w = 2
		}
		if u+w > n {
			return s[:i]
		}
		u += w
	}
	return s
}

func uuid4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// iso is JS Date.prototype.toISOString: YYYY-MM-DDTHH:MM:SS.sssZ.
func iso(msec float64) string {
	return time.UnixMilli(int64(math.Floor(msec))).UTC().Format("2006-01-02T15:04:05.000Z")
}

// marshal is JSON.stringify: no spaces, no HTML escaping, no trailing newline.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func (r *Reporter) sign(t int64, body []byte) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(strconv.FormatInt(t, 10)))
	m.Write([]byte{'.'})
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// source is the minimal request a report carries; an empty field is left out (JS undefined), ASN 0 too.
type source struct {
	IP        string `json:"ip,omitempty"`
	ASN       int    `json:"asn,omitempty"`
	Country   string `json:"country,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path"`
}

type eventBody struct {
	V          int    `json:"v"`
	OrgID      string `json:"orgId"`
	EventID    string `json:"eventId"`
	RuleID     string `json:"ruleId"`
	Action     string `json:"action"`
	Count      int    `json:"count"`
	ObservedAt string `json:"observedAt"`
	Source     source `json:"source"`
}

type pullBody struct {
	V     int    `json:"v"`
	OrgID string `json:"orgId"`
	Kind  string `json:"kind"`
}

// trapSource: as source, but an empty path is left out too (a rule-only slam's rule_slammed has none).
type trapSource struct {
	IP        string `json:"ip,omitempty"`
	ASN       int    `json:"asn,omitempty"`
	Country   string `json:"country,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
}

type trapBody struct {
	V          int        `json:"v"`
	OrgID      string     `json:"orgId"`
	EventID    string     `json:"eventId"`
	Kind       string     `json:"kind"`
	Ref        *string    `json:"ref"`
	Count      int        `json:"count"`
	ObservedAt string     `json:"observedAt"`
	Source     trapSource `json:"source"`
}

// ---- answers --------------------------------------------------------------------------------------------------------

// applyAnswer verifies a console answer (one signature header, inside +-5 minutes, at most 1 MB, the HMAC over the
// exact body in constant time, our org) and hands the guard each field not older than the newest answer that carried
// it. Returns whether it was applied (verified, and not every field it carries dropped as older).
func (r *Reporter) applyAnswer(h http.Header, body []byte) bool {
	ok, _ := r.applyAnswerFresh(h, body)
	return ok
}

// applyAnswerFresh is applyAnswer that also tells whether a carried field was dropped as older (stale).
func (r *Reporter) applyAnswerFresh(h http.Header, body []byte) (applied, stale bool) {
	return r.applyAnswerAs(h, body, false)
}

// applyAnswerAs: pull = the answer to a pull (a verified pull answer without "rising" carries rising: [], no rules).
func (r *Reporter) applyAnswerAs(h http.Header, body []byte, pull bool) (applied, stale bool) {
	vals := h.Values(SignatureHeader)
	if len(vals) != 1 || body == nil {
		return false, false
	}
	m := sigRe.FindStringSubmatch(vals[0])
	if m == nil {
		return false, false
	}
	t, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false, false
	}
	if math.Abs(r.stamp()/1000-float64(t)) > ToleranceSeconds {
		return false, false
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > MaxAnswer {
			return false, false
		}
	}
	if len(body) > MaxAnswer {
		return false, false
	}
	if !hmac.Equal([]byte(r.sign(t, body)), []byte(m[2])) {
		return false, false
	}
	var j map[string]any
	if err := json.Unmarshal(body, &j); err != nil || j == nil {
		return false, false
	}
	if org, _ := j["orgId"].(string); org != r.org {
		return false, false
	}
	if _, has := j["rising"]; pull && !has {
		j["rising"] = []any{} // W13U-x5: a verified PULL answer without "rising" = no rising rules
	}
	r.mu.Lock()
	sink := r.sink
	r.mu.Unlock()
	// per field: never apply a field older than the newest answer that carried it (a replayed or reordered answer
	// inside the window would roll it back); the fields it carries that are not older are applied and advance; checked
	// and applied under one lock, so two answers in flight are applied in their signed order; the same signed second
	// re-applies (a re-sent answer is idempotent)
	r.answerMu.Lock()
	defer r.answerMu.Unlock()
	if r.newest == nil {
		r.newest = map[string]int64{}
	}
	ans := map[string]any{}
	carried := 0
	for _, k := range [...]string{"mode", "disable", "block", "slam", "rising"} {
		v, ok := j[k]
		if !ok {
			continue
		}
		carried++
		if n, seen := r.newest[k]; seen && t < n {
			stale = true
			continue
		}
		r.newest[k] = t
		ans[k] = v
		if bs, ok := j["blockSeconds"]; ok && k == "block" {
			ans["blockSeconds"] = bs
		}
	}
	if len(ans) > 0 && sink != nil && sink.Apply != nil {
		sink.Apply(ans)
	}
	return len(ans) > 0 || carried == 0, stale
}

// post sends one signed POST; returns its status (0 = unreachable / timed out). Never panics.
// onAnswer (pulls) is told whether a verified answer had a field dropped as older.
func (r *Reporter) post(u string, v any, onAnswer ...func(stale bool)) (status int) {
	defer func() {
		if e := recover(); e != nil {
			r.onError(fmt.Errorf("console reporter: %v", e))
			status = 0
		}
	}()
	body, err := marshal(v)
	if err != nil {
		r.onError(err)
		return 0
	}
	t := int64(math.Floor(r.stamp() / 1000))
	req, err := http.NewRequest(http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		r.onError(err)
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, "t="+strconv.FormatInt(t, 10)+",v1="+r.sign(t, body))
	res, err := r.client.Do(req)
	if err != nil {
		r.onError(fmt.Errorf("console reporter: %w", err))
		return 0
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK && res.ContentLength <= MaxAnswer {
		rb, err := io.ReadAll(io.LimitReader(res.Body, MaxAnswer+1))
		if err == nil {
			// a pull answer is known from the posted body's kind (as console.js checks kind === "pull"), never from
			// whether a caller passed onAnswer
			pb, isPull := v.(pullBody)
			if ok, stale := r.applyAnswerAs(res.Header, rb, isPull && pb.Kind == "pull"); (ok || stale) && len(onAnswer) > 0 && onAnswer[0] != nil {
				onAnswer[0](stale)
			}
		}
	}
	return res.StatusCode
}

func retryable(status int) bool { return status == 0 || status == 429 || status >= 500 }

// ---- events (coalesced per rule, action and source network key) ---------------------------------------------------

// Event reports one match: the first of a (rule, action, source) is sent at once, repeats within CoalesceMs ride along
// later as a count. Queues only; never blocks the caller.
func (r *Reporter) Event(ruleID, action string, info xdefend.ReportInfo) {
	info.IP = cut(info.IP, ipMax)
	info.Country = cut(info.Country, countryMax)
	info.UserAgent = cut(info.UserAgent, userAgentMax)
	info.Method = cut(info.Method, methodMax)
	info.Path = cut(info.Path, pathMax)
	src, nw, wd := "-", "-", "-" // every non-IP source shares one bucket in both tiers
	if keys := xdefend.SourceKeys(info.IP); keys != nil {
		// the guard's source key (/32, IPv6 /64, IPv4-mapped as IPv4), its /24 or /48 and its /16 or /32
		src, nw, wd = keys[0], keys[1], keys[2]
	}
	k := ruleID + "|" + action + "|" + src
	r.mu.Lock()
	e := r.entries[k]
	if e == nil {
		if len(r.entries) >= maxSources {
			r.dropLocked(dropSources)
			r.mu.Unlock()
			return
		}
		if r.perNet[nw] >= maxPerNetwork {
			r.dropLocked(dropNetwork)
			r.mu.Unlock()
			return
		}
		if r.perWide[wd] >= maxPerWide {
			r.dropLocked(dropWide)
			r.mu.Unlock()
			return
		}
		t := r.now()
		// created claimed (sending 1: its first batch) and with its timer flag set until that send is done
		e = &entry{k: k, net: nw, wide: wd, ruleID: ruleID, action: action, info: info, timer: true, sending: 1, sentAt: t, firstAt: t}
		r.entries[k] = e
		r.perNet[nw]++
		r.perWide[wd]++
		r.mu.Unlock()
		r.goRun(func() {
			r.send(e, &batch{id: uuid4(), n: 1, first: t})
			r.mu.Lock()
			e.timer = false
			r.mu.Unlock()
			r.schedule(e, 0) // closes the entry (or flushes what came in meanwhile) after CoalesceMs
		})
		return
	}
	e.pending++
	r.mu.Unlock()
	r.schedule(e, 0)
}

// schedule arms e's timer. Nothing while e is sending or waiting for a slot: one batch of an entry in flight at a time,
// and that send's caller schedules again once it is done.
func (r *Reporter) schedule(e *entry, minMs float64) {
	r.mu.Lock()
	if e.timer || e.waiting || e.sending > 0 {
		r.mu.Unlock()
		return
	}
	t := r.now()
	wait := math.Max(math.Max(minMs*r.delayScale, e.sentAt+r.coalesceMs-t), math.Max(e.notBefore-t, 0))
	e.timer = true
	r.mu.Unlock()
	r.after(ms(wait), func() {
		r.mu.Lock()
		e.timer = false
		r.mu.Unlock()
		r.flush(e)
	})
}

func (r *Reporter) flush(e *entry) {
	r.mu.Lock()
	if e.sending > 0 || e.waiting { // one batch of an entry in flight: its caller schedules again when it is done
		r.mu.Unlock()
		return
	}
	if e.pending <= 0 && e.retry == nil {
		if r.entries[e.k] == e {
			delete(r.entries, e.k)
			if r.perNet[e.net]--; r.perNet[e.net] <= 0 {
				delete(r.perNet, e.net)
			}
			if r.perWide[e.wide]--; r.perWide[e.wide] <= 0 {
				delete(r.perWide, e.wide)
			}
		}
		r.mu.Unlock()
		return
	}
	t := r.now()
	if t < e.notBefore { // a timer armed before a failed send fired early: keep the retry backoff
		r.mu.Unlock()
		r.schedule(e, 0)
		return
	}
	b := r.takeLocked(e, t)
	e.sending++ // claimed in the step that took b
	r.mu.Unlock()
	r.send(e, b)
	r.schedule(e, 0)
}

// takeLocked (r.mu held) is the next batch of e: the failed one as it was (same id, count and time), else what is
// pending as a new batch (a new id). Matches that came in during a retry wait go in the batch after it.
func (r *Reporter) takeLocked(e *entry, t float64) *batch {
	if b := e.retry; b != nil {
		e.retry = nil
		e.sentAt = t
		return b
	}
	b := &batch{id: uuid4(), n: e.pending, first: t}
	e.pending = 0
	e.sentAt, e.firstAt = t, t
	return b
}

// send posts n matches of e now when a slot is free; with every slot taken the matches wait in e (and e once in the
// FIFO) until a finishing POST hands its slot over (sendHeld). No timer re-arms meanwhile, so a slow console with
// CoalesceMs 0 cannot turn the waiting entries into a busy loop on r.mu (the lock Event takes on the request path).
// The caller claimed e (sending++ in the step that took b); a batch that cannot get a slot unclaims it.
func (r *Reporter) send(e *entry, b *batch) {
	r.mu.Lock()
	if r.inFlight >= r.evCap {
		e.sending--
		if b.sent {
			e.retry = b // a retry waits as it was (same id, count, time)
		} else {
			e.pending += b.n // never posted: its matches wait as pending and form the next batch
		}
		if !e.waiting {
			e.waiting = true
			r.waitQ = append(r.waitQ, func() { r.sendHeld(e) })
		}
		r.mu.Unlock()
		return
	}
	r.inFlight++
	r.mu.Unlock()
	r.postEvent(e, b)
}

// sendHeld runs with a slot handed over by release: it sends what e collected while it waited, or passes the slot on.
func (r *Reporter) sendHeld(e *entry) {
	r.mu.Lock()
	e.waiting = false
	t := r.now()
	if (e.pending <= 0 && e.retry == nil) || t < e.notBefore {
		r.mu.Unlock()
		r.release()
		r.schedule(e, 0)
		return
	}
	b := r.takeLocked(e, t)
	e.sending++
	r.mu.Unlock()
	r.postEvent(e, b)
	r.schedule(e, 0)
}

// acquire takes a slot for one POST, or queues f to run (holding the slot) when one is released; front puts f at the
// head of the FIFO (the pull with MaxInFlight 1: never behind events or trap events).
func (r *Reporter) acquire(f func(), front bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inFlight < r.evCap {
		r.inFlight++
		return true
	}
	if front {
		r.waitQ = append([]func(){f}, r.waitQ...)
	} else {
		r.waitQ = append(r.waitQ, f)
	}
	return false
}

// release ends one POST: its slot goes straight to the oldest waiting work, or back to the pool.
func (r *Reporter) release() {
	r.mu.Lock()
	if len(r.waitQ) == 0 {
		r.inFlight--
		r.mu.Unlock()
		return
	}
	f := r.waitQ[0]
	r.waitQ[0] = nil
	r.waitQ = r.waitQ[1:]
	r.running++ // counted for Drain before the lock is let go (goRun's own count would come a moment later)
	r.mu.Unlock()
	go r.runCounted(f)
}

// postEvent posts batch b of e holding a slot, then releases it; a retryable failure keeps the JS 2/4/8 s backoff and
// re-sends b as it was (same event id: a send that timed out but landed is counted once by the console).
func (r *Reporter) postEvent(e *entry, b *batch) {
	i := e.info
	n := b.n
	status := r.post(r.eventURL, eventBody{V: 1, OrgID: r.org, EventID: b.id, RuleID: e.ruleID, Action: e.action, Count: n,
		ObservedAt: iso(b.first), Source: source{IP: i.IP, ASN: i.ASN, Country: i.Country, UserAgent: i.UserAgent, Method: i.Method, Path: i.Path}})
	r.release()
	// the end of the send and its retry bookkeeping are one locked step: no other batch of e can start between them
	switch {
	case retryable(status):
		r.mu.Lock()
		e.sending--
		e.retries++
		retry := e.retries <= eventRetries
		if retry {
			b.sent = true
			e.retry = b
			// notBefore, not a timer: the first send runs with e.timer still set, so a schedule here would return early
			// and the later schedule(e, 0) would retry at once with CoalesceMs 0
			e.notBefore = r.now() + 1000*math.Pow(2, float64(e.retries))*r.delayScale
		}
		r.mu.Unlock()
		if retry {
			r.schedule(e, 0)
		} else {
			r.mu.Lock()
			e.retries = 0 // the next batch starts with its own 3 retries
			r.mu.Unlock()
			r.onError(fmt.Errorf("console reporter: event not accepted (status %d); %d dropped", status, n))
		}
	default:
		r.mu.Lock()
		e.sending--
		e.retries = 0 // answered: the next batch gets its own 3 retries
		r.mu.Unlock()
		if status != http.StatusOK {
			r.onError(fmt.Errorf("console reporter: event refused (status %d)", status))
		}
	}
}

// ---- pulls ----------------------------------------------------------------------------------------------------------

func (r *Reporter) maybePull() {
	if r.pullMs == 0 {
		return
	}
	r.mu.Lock()
	if r.pulling || r.now()-r.lastPull < r.pullMs {
		r.mu.Unlock()
		return
	}
	r.lastPull = r.now()
	r.pulling = true
	if r.earlyNext {
		r.earlyNext = false // this is the early re-pull: its own stale answer asks for none
	} else {
		r.repulled = false // a regular cycle may ask for one early re-pull again
	}
	r.mu.Unlock()
	// the pull carries policy updates: it never waits behind events or trap events an attacker can fill the queue
	// with. With MaxInFlight > 1 it has its own slot (events and trap events take MaxInFlight-1; r.pulling keeps it
	// to one); with MaxInFlight 1 it takes the shared slot or the head of the FIFO.
	reserved := r.maxInFlight > 1
	pull := func() {
		defer func() {
			r.mu.Lock()
			r.pulling = false
			r.mu.Unlock()
		}()
		if !reserved {
			defer r.release()
		}
		r.post(r.pullURL, pullBody{V: 1, OrgID: r.org, Kind: "pull"}, r.onPullAnswer)
	}
	r.goRun(func() {
		if reserved || r.acquire(pull, true) {
			pull()
		}
	})
}

// onPullAnswer: a pull answer with a field older than the newest applied (an event answer signed later won the race)
// makes the next pull due in 1 s instead of PullSeconds; once per pull cycle (never chained), so a stale console
// cannot storm.
func (r *Reporter) onPullAnswer(stale bool) {
	if !stale {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.repulled {
		return
	}
	r.repulled, r.earlyNext = true, true
	r.lastPull = math.Min(r.lastPull, r.now()-r.pullMs+math.Min(1000, r.pullMs))
}

// Tick is called by the guard on each request: it starts a pull when one is due.
func (r *Reporter) Tick() { r.maybePull() }

// Pull pulls now, whatever PullSeconds says (a pull already running counts; PullSeconds 0 = never, as JS).
func (r *Reporter) Pull() {
	if r.pullMs == 0 {
		return
	}
	r.mu.Lock()
	r.lastPull = math.Inf(-1)
	r.mu.Unlock()
	r.maybePull()
}

// ---- trap events (slam) -----------------------------------------------------------------------------------------------

// Trap sends one signed slam event (rule_slammed / slam_blocked), the same event id on every retry. Queues only.
func (r *Reporter) Trap(kind string, info xdefend.TrapInfo) {
	if kind != "rule_slammed" && kind != "slam_blocked" {
		return
	}
	r.mu.Lock()
	if r.traps >= maxTraps {
		r.dropLocked(dropTraps)
		r.mu.Unlock()
		return
	}
	r.traps++
	t := r.now()
	r.mu.Unlock()
	var ref *string
	if uuidRe.MatchString(info.Ref) {
		s := info.Ref
		ref = &s
	}
	count := info.Count
	if count < 1 {
		count = 1
	}
	if count > trapCountLimit {
		count = trapCountLimit
	}
	body := trapBody{V: 1, OrgID: r.org, EventID: uuid4(), Kind: kind, Ref: ref, Count: count, ObservedAt: iso(t),
		Source: trapSource{IP: cut(info.IP, ipMax), ASN: info.ASN, Country: cut(info.Country, countryMax), UserAgent: cut(info.UserAgent, userAgentMax),
			Method: cut(info.Method, methodMax), Path: cut(info.Path, pathMax)}}
	var attempt func(i int)
	attempt = func(i int) {
		if !r.acquire(func() { r.trapPost(attempt, body, i) }, false) { // a slot like every event
			return
		}
		r.trapPost(attempt, body, i)
	}
	r.goRun(func() { attempt(0) })
}

// trapPost posts one trap event holding a slot; a retryable failure tries again later (a new slot each time).
func (r *Reporter) trapPost(attempt func(int), body trapBody, i int) {
	status := r.post(r.trapURL, body)
	r.release()
	if retryable(status) && i < trapRetries {
		r.after(ms(1000*math.Pow(2, float64(i))*r.delayScale), func() { attempt(i + 1) })
		return
	}
	if retryable(status) {
		r.onError(errors.New("console reporter: trap event not accepted; dropped"))
	} else if status != http.StatusOK {
		r.onError(fmt.Errorf("console reporter: trap event refused (status %d)", status))
	}
	r.mu.Lock()
	r.traps--
	r.mu.Unlock()
}

const (
	dropSources = iota
	dropNetwork
	dropTraps
	dropWide
)

var dropWhy = [4]string{"too many distinct sources waiting", "too many sources waiting from one network", "too many trap events waiting",
	"too many sources waiting from one wide network"}

// dropLocked (r.mu held) counts one dropped event; the first drop of a quiet spell arms one report a second later, so a
// flood calls OnError at most once a second and never on the request goroutine.
func (r *Reporter) dropLocked(why int) {
	r.drops[why]++
	if r.dropTimer {
		return
	}
	r.dropTimer = true
	r.running++
	time.AfterFunc(time.Second, func() { r.runCounted(r.reportDrops) })
}

func (r *Reporter) reportDrops() {
	r.mu.Lock()
	d := r.drops
	r.drops = [4]int{}
	r.dropTimer = false
	r.mu.Unlock()
	for why, n := range d {
		if n > 0 {
			r.onError(fmt.Errorf("console reporter: %s; %d events dropped", dropWhy[why], n))
		}
	}
}

// ---- wiring -----------------------------------------------------------------------------------------------------------

// Attach is called once by the guard it is passed to; the guard hands over the only way to apply a verified answer.
func (r *Reporter) Attach(s xdefend.Sink) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sink != nil {
		return errors.New("console reporter: already attached to a guard (create one reporter per guard)")
	}
	if s.Apply == nil {
		return errors.New("console reporter: Attach needs a Sink with Apply")
	}
	r.sink = &s
	return nil
}

// Drain waits at most timeout for every report still queued, waiting to retry or in flight (tests; a graceful
// shutdown). true when nothing is left.
func (r *Reporter) Drain(timeout time.Duration) bool {
	end := time.Now().Add(timeout)
	for {
		r.mu.Lock()
		busy := len(r.entries) > 0 || r.inFlight > 0 || len(r.waitQ) > 0 || r.pulling || r.traps > 0 || r.running > 0
		r.mu.Unlock()
		if !busy {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

var (
	_ xdefend.Reporter     = (*Reporter)(nil)
	_ xdefend.TrapReporter = (*Reporter)(nil)
)
