// Package console is the Xtarwall console plug-in for the XDefend Go guard, ported from console/console.js: the ONLY
// part of XDefend for Go that talks to the network, kept in its own package so the guard itself
// (github.com/xtarwall/xdefend/go) has no network code at all. Standard library only.
//
//	rep, err := console.New(console.Options{ConsoleURL: "https://console.example", OrgID: org, TripKey: key})
//	g := xdefend.New(xdefend.Options{Reporter: rep})
//
// What it does:
//
//   - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path
//     without query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
//   - every PullSeconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
//   - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
//     the exact body, inside +-5 minutes, with the key derived from your trip key), it names your org, it is at most
//     1 MB and it is not older than the newest answer already applied; anything else is ignored. The guard then bounds
//     what it applies (mode, toggles, block list, and the slam list: only a guard with Trap.Slam applies it);
//   - Trap: each slam action the guard hands over (rule_slammed / slam_blocked) becomes a minimal signed event POSTed
//     to <console>/api/defend/trap, retried at most 3 times with the same event id;
//   - it never sits in the request path: every call queues work for goroutines, every send has a timeout (TimeoutMs),
//     at most MaxInFlight POSTs (events, trap events and pulls together) run at once, repeats of one (rule, action, source network key) within CoalesceMs ride along as
//     one event with a count (at most 5,000 sources waiting, at most 312 of them from one IPv4 /24 or IPv6 /48), a 429 / 5xx /
//     unreachable console is retried at most 3 times, then dropped (OnError), and at most 5,000 events + 256 trap events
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
	maxPerNetwork  = 312  // of which from one network (IPv4 /24, IPv6 /48), as the Python port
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
	// FIFO. 0 = the default.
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
}

// Reporter is the console reporter; pass it as xdefend.Options.Reporter. Safe for concurrent use.
type Reporter struct {
	org                        string
	key                        []byte
	eventURL, pullURL, trapURL string
	pullMs, coalesceMs         float64
	timeout                    time.Duration
	maxInFlight                int
	client                     *http.Client
	clock                      func() float64
	userOnErr                  func(error)
	delayScale                 float64 // multiplies the retry waits (tests shrink it; the waits themselves are the JS ones)

	mu        sync.Mutex
	lastNow   float64
	sink      *xdefend.Sink
	entries   map[string]*entry
	perNet    map[string]int
	inFlight  int      // every POST (events, trap events, pulls) holds one of the maxInFlight slots
	waitQ     []func() // FIFO of work waiting for a slot; a finishing POST hands its slot to the head (never a busy loop)
	drops     [3]int   // events dropped since the last report (sources, one network, trap events): OnError once a second
	dropTimer bool
	lastPull  float64
	pulling   bool
	traps     int
	running   int // goroutines and timers that have not finished (Drain)
	answerMu  sync.Mutex
	newestT   int64 // the signed time of the newest answer applied (under answerMu)
	hasNewest bool
}

type entry struct {
	k, net         string
	ruleID, action string
	info           xdefend.ReportInfo
	pending        int
	retries        int
	timer          bool
	waiting        bool    // queued in waitQ for a slot (no timer is armed meanwhile)
	sending        int     // POSTs of it in flight: never closed (deleted) meanwhile
	notBefore      float64 // the next send waits until then (the retry backoff)
	sentAt         float64
	firstAt        float64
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
		lastPull:   math.Inf(-1),
		delayScale: 1,
	}
	r.timeout = time.Duration(clamp(o.TimeoutMs, 3000, 100, 30000) * float64(time.Millisecond))
	mif := float64(o.MaxInFlight)
	if o.MaxInFlight == 0 {
		mif = 16
	}
	r.maxInFlight = int(math.Max(1, math.Min(mif, 256)))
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
// exact body in constant time, our org, not older than the newest applied) and hands its fields to the guard.
// Returns whether it was applied.
func (r *Reporter) applyAnswer(h http.Header, body []byte) bool {
	vals := h.Values(SignatureHeader)
	if len(vals) != 1 || body == nil {
		return false
	}
	m := sigRe.FindStringSubmatch(vals[0])
	if m == nil {
		return false
	}
	t, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return false
	}
	if math.Abs(r.stamp()/1000-float64(t)) > ToleranceSeconds {
		return false
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > MaxAnswer {
			return false
		}
	}
	if len(body) > MaxAnswer {
		return false
	}
	if !hmac.Equal([]byte(r.sign(t, body)), []byte(m[2])) {
		return false
	}
	var j map[string]any
	if err := json.Unmarshal(body, &j); err != nil || j == nil {
		return false
	}
	if org, _ := j["orgId"].(string); org != r.org {
		return false
	}
	ans := map[string]any{}
	for _, k := range [...]string{"mode", "disable", "block", "blockSeconds", "slam"} {
		if v, ok := j[k]; ok {
			ans[k] = v
		}
	}
	r.mu.Lock()
	sink := r.sink
	r.mu.Unlock()
	// never apply an answer older than the newest one applied (a replayed or reordered answer inside the window):
	// checked and applied under one lock, so two answers in flight are applied in their signed order
	r.answerMu.Lock()
	defer r.answerMu.Unlock()
	if r.hasNewest && t < r.newestT {
		return false
	}
	r.newestT, r.hasNewest = t, true
	if sink != nil && sink.Apply != nil {
		sink.Apply(ans)
	}
	return true
}

// post sends one signed POST; returns its status (0 = unreachable / timed out). Never panics.
func (r *Reporter) post(u string, v any) (status int) {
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
			r.applyAnswer(res.Header, rb)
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
	src, nw := "-", "-"
	if keys := xdefend.SourceKeys(info.IP); keys != nil {
		src, nw = keys[0], keys[1] // the guard's source key (/32, IPv6 /64, IPv4-mapped as IPv4) and its /24 or /48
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
		if nw != "-" && r.perNet[nw] >= maxPerNetwork {
			r.dropLocked(dropNetwork)
			r.mu.Unlock()
			return
		}
		t := r.now()
		e = &entry{k: k, net: nw, ruleID: ruleID, action: action, info: info, timer: true, sentAt: t, firstAt: t}
		r.entries[k] = e
		if nw != "-" {
			r.perNet[nw]++
		}
		r.mu.Unlock()
		r.goRun(func() {
			r.send(e, 1)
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

func (r *Reporter) schedule(e *entry, minMs float64) {
	r.mu.Lock()
	if e.timer || e.waiting {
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
	if e.pending <= 0 {
		if e.sending == 0 && r.entries[e.k] == e {
			delete(r.entries, e.k)
			if e.net != "-" {
				if r.perNet[e.net]--; r.perNet[e.net] <= 0 {
					delete(r.perNet, e.net)
				}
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
	n := e.pending
	e.pending = 0
	e.sentAt, e.firstAt = t, t
	r.mu.Unlock()
	r.send(e, n)
	r.schedule(e, 0)
}

// send posts n matches of e now when a slot is free; with every slot taken the matches wait in e (and e once in the
// FIFO) until a finishing POST hands its slot over (sendHeld). No timer re-arms meanwhile, so a slow console with
// CoalesceMs 0 cannot turn the waiting entries into a busy loop on r.mu (the lock Event takes on the request path).
func (r *Reporter) send(e *entry, n int) {
	r.mu.Lock()
	if r.inFlight >= r.maxInFlight {
		e.pending += n
		if !e.waiting {
			e.waiting = true
			r.waitQ = append(r.waitQ, func() { r.sendHeld(e) })
		}
		r.mu.Unlock()
		return
	}
	r.inFlight++
	e.sending++
	r.mu.Unlock()
	r.postEvent(e, n)
}

// sendHeld runs with a slot handed over by release: it sends what e collected while it waited, or passes the slot on.
func (r *Reporter) sendHeld(e *entry) {
	r.mu.Lock()
	e.waiting = false
	n := e.pending
	t := r.now()
	if n <= 0 || t < e.notBefore {
		r.mu.Unlock()
		r.release()
		r.schedule(e, 0)
		return
	}
	e.pending = 0
	e.sending++
	e.sentAt, e.firstAt = t, t
	r.mu.Unlock()
	r.postEvent(e, n)
	r.schedule(e, 0)
}

// acquire takes a slot for one POST, or queues f to run (holding the slot) when one is released.
func (r *Reporter) acquire(f func()) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inFlight < r.maxInFlight {
		r.inFlight++
		return true
	}
	r.waitQ = append(r.waitQ, f)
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

// postEvent posts n matches of e holding a slot, then releases it; a retryable failure keeps the JS 2/4/8 s backoff.
func (r *Reporter) postEvent(e *entry, n int) {
	r.mu.Lock()
	first := e.firstAt
	r.mu.Unlock()
	i := e.info
	status := r.post(r.eventURL, eventBody{V: 1, OrgID: r.org, EventID: uuid4(), RuleID: e.ruleID, Action: e.action, Count: n,
		ObservedAt: iso(first), Source: source{IP: i.IP, ASN: i.ASN, Country: i.Country, UserAgent: i.UserAgent, Method: i.Method, Path: i.Path}})
	r.release()
	r.mu.Lock()
	e.sending--
	r.mu.Unlock()
	switch {
	case retryable(status):
		r.mu.Lock()
		e.retries++
		retry := e.retries <= eventRetries
		if retry {
			e.pending += n
			// notBefore, not a timer: the first send runs with e.timer still set, so a schedule here would return early
			// and the later schedule(e, 0) would retry at once with CoalesceMs 0
			e.notBefore = r.now() + 1000*math.Pow(2, float64(e.retries))*r.delayScale
		}
		r.mu.Unlock()
		if retry {
			r.schedule(e, 0)
		} else {
			r.onError(fmt.Errorf("console reporter: event not accepted (status %d); %d dropped", status, n))
		}
	case status != http.StatusOK:
		r.onError(fmt.Errorf("console reporter: event refused (status %d)", status))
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
	r.mu.Unlock()
	pull := func() {
		defer func() {
			r.mu.Lock()
			r.pulling = false
			r.mu.Unlock()
		}()
		defer r.release()
		r.post(r.pullURL, pullBody{V: 1, OrgID: r.org, Kind: "pull"})
	}
	r.goRun(func() {
		if r.acquire(pull) { // a slot like every POST; queued (still "pulling") while all are taken
			pull()
		}
	})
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
		if !r.acquire(func() { r.trapPost(attempt, body, i) }) { // a slot like every POST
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
)

var dropWhy = [3]string{"too many distinct sources waiting", "too many sources waiting from one network", "too many trap events waiting"}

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
	r.drops = [3]int{}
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
