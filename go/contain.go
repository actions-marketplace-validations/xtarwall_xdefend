package xdefend

// CONTAIN (opt-in, OFF by default), ported from guard.js (makeContain, makeTarpit, containFor, sameOriginScript).
//
// Nothing here runs unless the app sets Options.Contain AND its OWN Mode: Block (AllowBlock not false) AND supplies the
// hook under Options.Trap. The guard only CALLS the app's own hooks; it never ends a session, rotates a key or switches
// anything off itself. No network code and no dependency.
//
// Signals: the request that ITSELF hit a decoy route, presented a canary key, or read a honey record (HoneyRead).
// Never a later request from the now-blocked source (behind a shared IP or NAT that may be another user). Each hook
// call runs on its own goroutine, never on the request path, so a stalled hook never holds back a later one; a returned
// error or a panic goes to OnError and never changes the answer. At most containLiveMax calls of EACH hook run at once
// (stalled evicts never block a rotate; past it the call is not started: failed, OnError told, retried on a later hit).
// Go cannot stop a running goroutine: give a hook that talks to a network its own deadline. A canary always rotates; it
// isolates or evicts only for a same-origin script request or a request with no browser marks (no Sec-Fetch-*, Origin,
// Upgrade-Insecure-Requests or cross-origin Referer) that also carries no ambient browser credentials (no Cookie, and
// the canary not in HTTP Basic credentials). The tarpit delays a decoy route's 404 and an already-blocked source's 403
// by one bounded wait: at most MaxConcurrent at once and at most ONE per source (keyed as the guard keys a source: an
// IPv6 address by its /64, IPv4-mapped IPv6 as IPv4; an unparsable source by its raw value), no free slot = no wait
// (fail open), and the wait ends when the request's context is done (the client hung up). Go serves each request on its
// own goroutine (no worker pool), so there is no separate sync cap here.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Identity is what Trap.Identify returns: a SERVER-VERIFIED identity only (a session your app already checked, a JWT
// whose signature you verified), never a raw header or an unverified token. "" = unknown. OnEvict gets both values
// WHOLE (never cut short); an identity with a value over IdentityMaxBytes bytes is refused (no identity: nothing evicted
// or isolated for it) and reported to OnError.
type Identity struct {
	UserID, SessionID string
}

// ContainContext is passed (by value: the hook cannot change the guard's copy) to every contain hook. Reason is
// "decoy_route", "canary_key" or "honey_record"; Path has no query string; At is the guard's clock in ms. Path is at
// most 512 characters, Source 64, Method 16, DecoyID 256; nothing from headers or bodies is passed, never the canary
// value.
type ContainContext struct {
	Reason, DecoyID, Source, Method, Path string
	At                                    float64
}

// Tarpit: DelayMs (default 5000, 0..30000) and MaxConcurrent (default 32, 1..1024). nil fields take the defaults.
type Tarpit struct {
	DelayMs, MaxConcurrent *float64
}

// Trap holds the contain hooks (Options.Trap). Leave a hook nil and it is never called.
type Trap struct {
	// Identify reads the hit request's identity: use info.Request (the *http.Request; Check, CheckWrap, Middleware and
	// HoneyRead fill it; info.Headers holds lower-case names, so read your session from the request). It must be fast
	// and synchronous; a panic = no identity (OnError told).
	Identify func(info Info) Identity
	// OnEvict ends that identity's session (decoy route and honey read: only on a same-origin script request).
	OnEvict func(id Identity, ctx ContainContext) error
	// OnRotate rotates the key you mapped in Keys for the canary presented (once per key reference per process).
	OnRotate func(keyRef string, ctx ContainContext) error
	// OnIsolate fences off the component you mapped in Components (a route decoy also needs IsolateOnRoute).
	OnIsolate func(component string, ctx ContainContext) error
	// Keys: canary decoy id -> your own key reference. Components: decoy id -> your component. At most 1,000 each,
	// values 1..256 characters.
	Keys, Components map[string]string
	// IsolateOnRoute: route decoy ids that may isolate (needs Identify; a same-origin script request with an identity).
	IsolateOnRoute []string
	// DedupeSeconds: each (hook, key) at most once per this (default 300, 10..86400). MaxPerMinute: each hook at most
	// this many calls a minute (default 30, 1..1000).
	DedupeSeconds, MaxPerMinute *float64
	// Tarpit (optional): the bounded wait on a decoy route's 404 and an already-blocked source's 403.
	Tarpit *Tarpit
	// Slam (optional, OFF by default; needs a Reporter and AllowBlock not false): a VERIFIED console answer may deny an
	// exact path + method Xtarwall proved for your org (403 in any mode), or force a rule's 403 in observe mode. Every
	// answer carrying a slam list replaces the old one ([] clears it). Needs neither Contain nor Mode: Block.
	Slam bool
	// CaseSensitivePaths: slam paths match in any case unless true.
	CaseSensitivePaths bool
}

// TarpitStats and HookStats are the counters Contain reports.
type TarpitStats struct {
	Active, Applied, Skipped, Peak int
	DelayMs                        float64
	MaxConcurrent                  int
}

// Rearmed counts calls started again over an in-flight hold older than 600 s (a hook that never returned).
// Alive is, per kind ("evict", "rotate", "isolate"), the calls really unfinished (stalled ones included); Saturated is
// true while some kind is at its alive ceiling (containAliveFactor x containLiveMax), so its new calls are not started
// until calls return (the block / tarpit / mark still applies). The same shape in every port (decision 11+12 (a)).
type HookStats struct {
	Called, Deduped, Dropped, Failed, Rearmed int
	Alive                                     map[string]int
	Saturated                                 bool
}

// ContainStats is Guard.Contain(): whether contain is on, and the tarpit's and the hooks' counters (nil when off).
type ContainStats struct {
	On     bool
	Tarpit *TarpitStats
	Hooks  *HookStats
}

const containSeenMax = 10000 // per hook: the dedupe table never grows past this (oldest key leaves first)

// containLiveMax: per hook, the calls holding a running slot; past it a call is not started (a var so tests can lower it).
var containLiveMax = 256

// containAliveFactor: per hook, goroutines really running (stalled ones whose slot the 600 s reclaim freed included)
// stay under containAliveFactor * containLiveMax; at it a hook is not started (OnError told; the block / tarpit / mark
// itself still applies: never fail open).
const containAliveFactor = 4

// containMonoBase: slot age is read as time.Since on this (a monotonic reading): a wall-clock step never frees slots.
var containMonoBase = time.Now()

func containMonoMs() float64 { return float64(time.Since(containMonoBase)) / 1e6 }

// IdentityMaxBytes: an Identity UserID / SessionID longer than this (bytes) is refused, never cut short.
const IdentityMaxBytes = 4096

func clampF(v *float64, def, lo, hi float64) float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return def
	}
	return math.Max(lo, math.Min(hi, *v))
}

// capRunes caps s at n characters (never splitting a UTF-8 sequence).
func capRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// ---- tarpit -----------------------------------------------------------------------------------------------------

type tarpit struct {
	delayMs       float64
	maxConcurrent int
	mu            sync.Mutex
	st            TarpitStats
	sources       map[string]bool // sources with a wait in progress (at most one each)
}

func newTarpit(c *Tarpit) *tarpit {
	if c == nil {
		c = &Tarpit{}
	}
	t := &tarpit{delayMs: clampF(c.DelayMs, 5000, 0, 30000), maxConcurrent: int(clampF(c.MaxConcurrent, 32, 1, 1024)), sources: map[string]bool{}}
	t.st.DelayMs, t.st.MaxConcurrent = t.delayMs, t.maxConcurrent
	return t
}

// hold waits delayMs or until ctx is done; true = a slot was used. No free slot, a source already waiting (source ""
// = not checked) or a done ctx = no wait.
func (t *tarpit) hold(ctx context.Context, source string) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if k := sourceKey(source); k != "" {
		source = k // one wait per source as the guard keys it (same /64, IPv4-mapped as IPv4); else the raw value
	}
	t.mu.Lock()
	if t.delayMs <= 0 || t.st.Active >= t.maxConcurrent || ctx.Err() != nil || (source != "" && t.sources[source]) {
		t.st.Skipped++
		t.mu.Unlock()
		return false
	}
	if source != "" {
		t.sources[source] = true
	}
	t.st.Active++
	t.st.Applied++
	if t.st.Active > t.st.Peak {
		t.st.Peak = t.st.Active
	}
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.st.Active--
		if source != "" {
			delete(t.sources, source)
		}
		t.mu.Unlock()
	}()
	tm := time.NewTimer(time.Duration(t.delayMs * float64(time.Millisecond)))
	defer tm.Stop()
	select {
	case <-tm.C:
	case <-ctx.Done():
	}
	return true
}

func (t *tarpit) stats() *TarpitStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.st
	return &s
}

// ---- hooks ------------------------------------------------------------------------------------------------------

type hookState struct {
	seen  *omap[float64]
	winAt float64
	winN  float64
}

type containHooks struct {
	trap         Trap
	keys, comps  map[string]string
	routeIsolate map[string]bool
	perMinute    float64
	dedupeMs     float64
	onErr        func(error)
	now          func() float64

	mu       sync.Mutex
	per      map[string]*hookState
	rotated  map[string]bool
	inflight map[string]*containHold // kind+"\x00"+key -> the running call's own hold (every kind)
	live     map[string]int          // per hook: calls holding a running slot now
	alive    map[string]int          // per hook: goroutines really running (-1 only when one returns; never by the reclaim)
	slotNow  func() float64          // slot age clock: monotonic unless the app injected Options.Now
	// each running call's slot: whoever deletes it frees the slot (the call's end, or the 600 s reclaim in run), so a
	// late return never frees a slot twice and stalled hooks never hold all containLiveMax for good
	slots map[*containSlot]bool
	st    HookStats
	wg    sync.WaitGroup // running containments (tests wait on it; never the request path)
}

// containHold marks one running call for its key: a second hit for that key is not started while it runs (every
// kind), until the hold is containRotatingMs old (a hook that never returns must not block the key for good). Only the
// call that took a hold frees it.
type containHold struct{ at float64 }

// containSlot is one running call's slot in live (kind, start time in ms).
type containSlot struct {
	kind string
	at   float64
}

const containRotatingMs = 600000.0

func holdKey(kind, key string) string { return kind + "\x00" + key }

type hookCall struct {
	kind, key string
	run       func() error
	then      func() // run once the hook returned without an error (a response event); nil = nobody told
}

func containTable(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		if len(out) >= 1000 {
			break
		}
		if n := utf8.RuneCountInString(v); n > 0 && n <= 256 {
			out[k] = v
		}
	}
	return out
}

func newContain(t *Trap, onErr func(error), now func() float64) *containHooks {
	c := &containHooks{trap: *t, keys: containTable(t.Keys), comps: containTable(t.Components), routeIsolate: map[string]bool{},
		perMinute: clampF(t.MaxPerMinute, 30, 1, 1000), dedupeMs: clampF(t.DedupeSeconds, 300, 10, 86400) * 1000,
		onErr: onErr, now: now, per: map[string]*hookState{}, rotated: map[string]bool{}, inflight: map[string]*containHold{}, live: map[string]int{}, alive: map[string]int{}, slots: map[*containSlot]bool{}, slotNow: containMonoMs}
	for i, d := range t.IsolateOnRoute {
		if i >= 1000 {
			break
		}
		c.routeIsolate[d] = true
	}
	if len(c.routeIsolate) > 0 && t.Identify == nil {
		onErr(errors.New("live guard: trap.IsolateOnRoute needs trap.Identify (a route isolates only for a verified identity); no route will isolate"))
	}
	for _, k := range []string{"evict", "rotate", "isolate"} {
		c.per[k] = &hookState{seen: newOmap[float64](), winAt: math.Inf(-1)}
	}
	return c
}

func (c *containHooks) has(kind string) bool {
	switch kind {
	case "evict":
		return c.trap.OnEvict != nil
	case "rotate":
		return c.trap.OnRotate != nil
	case "isolate":
		return c.trap.OnIsolate != nil
	}
	return false
}

// take applies dedupe and the per-minute cap to one hook call; true = it goes ahead (counted as called).
func (c *containHooks) take(kind, key string) bool {
	if !c.has(kind) {
		return false
	}
	t := c.now()
	c.mu.Lock()
	st := c.per[kind]
	held := c.inflight[holdKey(kind, key)]
	if (kind == "rotate" && c.rotated[key]) || (held != nil && t-held.at < containRotatingMs) {
		c.st.Deduped++
		c.mu.Unlock()
		return false
	}
	if last, ok := st.seen.get(key); ok && t-last < c.dedupeMs {
		c.st.Deduped++
		c.mu.Unlock()
		return false
	}
	if t-st.winAt >= 60000 {
		st.winAt, st.winN = t, 0
	}
	if st.winN >= c.perMinute {
		c.st.Dropped++
		c.mu.Unlock()
		c.onErr(fmt.Errorf("live guard: contain %s cap (%d a minute) reached; hook not called", kind, int(c.perMinute)))
		return false
	}
	st.winN++
	st.seen.del(key)
	if st.seen.size() >= containSeenMax {
		if k, _, ok := st.seen.first(); ok {
			st.seen.del(k)
		}
	}
	st.seen.set(key, t)
	c.inflight[holdKey(kind, key)] = &containHold{at: t}
	if held != nil {
		c.st.Rearmed++
	}
	c.st.Called++
	c.mu.Unlock()
	if held != nil {
		what := map[string]string{"rotate": "key reference", "evict": "identity"}[kind]
		if what == "" {
			what = "component"
		}
		c.onErr(fmt.Errorf("live guard: a contain %s of this %s has not returned after %d s; started again (the earlier call may still be running)", kind, what, int(math.Round((t-held.at)/1000))))
	}
	return true
}

// started stamps a call's dedupe time when its hook actually starts (not when it was queued).
func (c *containHooks) started(kind, key string) {
	t := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if st := c.per[kind]; st != nil {
		if _, ok := st.seen.get(key); ok {
			st.seen.set(key, t)
		}
	}
}

// done ends one call; hold = the hold its take made (nil = never started: freed as is). A call that outlived
// containRotatingMs and was started again never frees the newer call's hold.
func (c *containHooks) done(kind, key string, ok bool, hold *containHold) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if hk := holdKey(kind, key); hold == nil || c.inflight[hk] == hold {
		delete(c.inflight, hk)
	}
	if kind == "rotate" && ok {
		c.rotated[key] = true
	}
	if !ok {
		c.st.Failed++
	}
}

// identity calls Identify on the hit request only; a panic = no identity (OnError told). Values are kept WHOLE; one
// over IdentityMaxBytes = no identity (OnError told), never a cut-short id.
func (c *containHooks) identity(info Info) (id Identity) {
	defer func() {
		if e := recover(); e != nil {
			c.onErr(fmt.Errorf("live guard: trap.Identify: %v", e))
			id = Identity{}
		}
	}()
	r := c.trap.Identify(info)
	if len(r.UserID) > IdentityMaxBytes || len(r.SessionID) > IdentityMaxBytes {
		c.onErr(fmt.Errorf("live guard: trap.Identify returned a UserID / SessionID over %d bytes; refused (no identity used, nothing evicted or isolated)", IdentityMaxBytes))
		return Identity{}
	}
	return Identity{UserID: r.UserID, SessionID: r.SessionID}
}

// identityKey is the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (no two identities share one).
func identityKey(id Identity) string {
	h := sha256.New()
	for i, v := range []string{id.SessionID, id.UserID} {
		if i > 0 {
			h.Write([]byte{'|'})
		}
		h.Write([]byte(strconv.Itoa(len(v)) + ":" + v))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// run starts each hook call of one containment on its own goroutine: a stalled hook never holds back a later one. A
// hook with containLiveMax calls holding a slot, or containAliveFactor * containLiveMax goroutines still running, is not
// started: failed, its dedupe entry freed, OnError told (the block itself is decided before and still applies). Order:
// reclaim (count only), slot cap, alive ceiling, reserve + start, then the freed slots told once with the count.
func (c *containHooks) run(calls []hookCall) {
	for _, h := range calls {
		t := c.slotNow()
		c.mu.Lock()
		hold := c.inflight[holdKey(h.kind, h.key)] // the hold take() made just now, on this goroutine
		freed := 0
		if c.live[h.kind] >= containLiveMax { // at the cap: calls started containRotatingMs ago or more free their slots
			for s := range c.slots {
				if s.kind == h.kind && t-s.at >= containRotatingMs {
					delete(c.slots, s)
					c.live[h.kind]--
					freed++
				}
			}
		}
		reclaimed := func() {
			if freed > 0 {
				c.onErr(fmt.Errorf("live guard: %d contain %s hook call(s) have not returned after %d s; their running slots are freed (the calls may still be running)", freed, h.kind, int(containRotatingMs/1000)))
			}
		}
		var refuse error
		if c.live[h.kind] >= containLiveMax {
			refuse = fmt.Errorf("live guard: %d contain %s hooks still running; %s hook not started", containLiveMax, h.kind, h.kind)
		} else if aliveMax := containAliveFactor * containLiveMax; c.alive[h.kind] >= aliveMax {
			refuse = fmt.Errorf("live guard: %d contain %s hook calls still alive (stalled ones included); %s hook not started (the containment itself still applies)", aliveMax, h.kind, h.kind)
		}
		if refuse != nil {
			if st := c.per[h.kind]; st != nil {
				st.seen.del(h.key)
			}
			c.mu.Unlock()
			reclaimed()
			c.done(h.kind, h.key, false, hold)
			c.onErr(refuse)
			continue
		}
		c.live[h.kind]++
		c.alive[h.kind]++
		slot := &containSlot{kind: h.kind, at: t}
		c.slots[slot] = true
		c.mu.Unlock()
		reclaimed()
		c.wg.Add(1)
		go func(h hookCall, hold *containHold, slot *containSlot) {
			defer c.wg.Done()
			defer func() {
				c.mu.Lock()
				if c.slots[slot] {
					delete(c.slots, slot)
					c.live[h.kind]--
				}
				c.alive[h.kind]-- // this goroutine really returns: exactly once
				c.mu.Unlock()
			}()
			c.started(h.kind, h.key)
			ok := func() (ok bool) {
				defer func() {
					if e := recover(); e != nil {
						c.onErr(fmt.Errorf("live guard: contain %s hook panicked: %v", h.kind, e))
						ok = false
					}
				}()
				if err := h.run(); err != nil {
					c.onErr(err)
					return false
				}
				return true
			}()
			c.done(h.kind, h.key, ok, hold)
			if ok && h.then != nil {
				func() {
					defer func() {
						if e := recover(); e != nil {
							c.onErr(fmt.Errorf("xdefend: response event: %v", e))
						}
					}()
					h.then()
				}()
			}
		}(h, hold, slot)
	}
}

func (c *containHooks) stats() *HookStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.st
	s.Alive = map[string]int{"evict": c.alive["evict"], "rotate": c.alive["rotate"], "isolate": c.alive["isolate"]}
	for _, n := range s.Alive {
		if n >= containAliveFactor*containLiveMax {
			s.Saturated = true
		}
	}
	return &s
}

// ---- the signal path --------------------------------------------------------------------------------------------

func hdrLower(h http.Header, n string) string {
	if h == nil {
		return ""
	}
	v := h.Get(n)
	if v == "" {
		if vs := h[strings.ToLower(n)]; len(vs) > 0 {
			v = vs[0]
		}
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func hdrPresent(h http.Header, n string) bool {
	return len(h.Values(n)) > 0 || len(h[strings.ToLower(n)]) > 0
}

// originHost is the host[:port] of an absolute http(s) URL, the scheme's default port dropped; "" when it is not one.
func originHost(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	oh := u.Host
	if (u.Scheme == "https" && strings.HasSuffix(oh, ":443")) || (u.Scheme == "http" && strings.HasSuffix(oh, ":80")) {
		oh = oh[:strings.LastIndexByte(oh, ':')] // URL.host drops the scheme's default port
	}
	return oh
}

// browserMarked: the request looks like a browser's: any Sec-Fetch-* header, an Origin (also "null"),
// Upgrade-Insecure-Requests, or a Referer that is not this origin (one that cannot be read, or no host to compare
// with, counts as a mark).
func browserMarked(h http.Header, host string) bool {
	for _, n := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User", "Origin", "Upgrade-Insecure-Requests"} {
		if hdrPresent(h, n) {
			return true
		}
	}
	if hdrPresent(h, "Referer") {
		if host == "" {
			host = hdrLower(h, "host")
		}
		host = strings.ToLower(strings.TrimSpace(host))
		return host == "" || originHost(hdrLower(h, "referer")) != host
	}
	return false
}

// sameOriginScript: a decoy-ROUTE hit or a honey read may evict or isolate only for your own page's script calling
// your own origin (Sec-Fetch-Site same-origin, mode cors / same-origin, dest empty; without Sec-Fetch-* an Origin whose
// host is the Host header). A link, an <img>, a prefetch or a form from another site never qualifies.
func sameOriginScript(h http.Header, host string) bool {
	if site := hdrLower(h, "sec-fetch-site"); site != "" {
		m := hdrLower(h, "sec-fetch-mode")
		return site == "same-origin" && (m == "cors" || m == "same-origin") && hdrLower(h, "sec-fetch-dest") == "empty"
	}
	origin := hdrLower(h, "origin")
	if host == "" {
		host = hdrLower(h, "host")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if origin == "" || host == "" || origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	oh := u.Host
	if (u.Scheme == "https" && strings.HasSuffix(oh, ":443")) || (u.Scheme == "http" && strings.HasSuffix(oh, ":80")) {
		oh = oh[:strings.LastIndexByte(oh, ':')] // URL.host drops the scheme's default port
	}
	return oh == host
}

// pathOf is the path of a request target: no query or fragment, printable ASCII only, at most 512 characters.
func pathOf(s string) string {
	if s == "" {
		s = "/"
	}
	if l := strings.ToLower(s); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
		if u, err := url.Parse(s); err == nil {
			s = u.EscapedPath()
		} else {
			s = "/"
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if !strings.HasPrefix(s, "/") {
		s = "/"
	}
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 512; i++ {
		if s[i] >= '!' && s[i] <= '~' {
			b.WriteByte(s[i])
		}
	}
	if b.Len() == 0 {
		return "/"
	}
	return b.String()
}

// containFor runs the contain hooks for one high-confidence signal (block mode, contain on). basic: the canary came in
// HTTP Basic credentials.
func (g *Guard) containFor(reason string, info Info, decoyID, kind string, basic bool) {
	c := g.contain
	if c == nil || g.Mode() != Block || decoyID == "" {
		return
	}
	defer func() {
		if e := recover(); e != nil { // never changes the answer
			g.onError(fmt.Errorf("xdefend: contain: %v", e))
		}
	}()
	ctx := ContainContext{Reason: reason, DecoyID: capRunes(decoyID, 256), Source: capRunes(info.IP, 64),
		Method: capRunes(info.Method, 16), Path: pathOf(info.URL), At: g.stamp()}
	canary := kind == "canary"
	var calls []hookCall
	// told(action): the response event for that hook, its request fields read HERE on the request goroutine, sent only
	// once the hook SUCCEEDED (a hook that failed or panicked took no action); nil when no OnEvent sink is set
	told := func(action string) func() {
		if g.onEvent == nil {
			return nil
		}
		ev := g.buildEvent("response", action, "", "", info)
		return func() { g.responseEvent(ev) }
	}
	if canary {
		if ref := c.keys[decoyID]; ref != "" && c.take("rotate", ref) {
			calls = append(calls, hookCall{"rotate", ref, func() error { return c.trap.OnRotate(ref, ctx) }, told("key_rotate")})
		}
	}
	host := ""
	if info.Request != nil {
		host = info.Request.Host
	}
	// a canary isolates / evicts only for a same-origin script request, or a request with no browser marks that carries
	// no ambient browser credentials (no Cookie; the canary not in Basic credentials, which a browser resends on its
	// own): a cross-site page that makes the victim's browser send the canary never evicts the victim's own session
	if sameOriginScript(info.Headers, host) ||
		(canary && !basic && !hdrPresent(info.Headers, "Cookie") && !browserMarked(info.Headers, host)) {
		comp := c.comps[decoyID]
		wantIsolate := comp != "" && (kind != "route" || c.routeIsolate[decoyID])
		if wantIsolate || c.has("evict") {
			if c.trap.Identify == nil {
				if canary && wantIsolate && c.take("isolate", comp) {
					calls = append(calls, hookCall{"isolate", comp, func() error { return c.trap.OnIsolate(comp, ctx) }, told("component_isolate")})
				}
			} else {
				id := c.identity(info)
				known := id.SessionID != "" || id.UserID != ""
				if wantIsolate && (canary || known) && c.take("isolate", comp) {
					calls = append(calls, hookCall{"isolate", comp, func() error { return c.trap.OnIsolate(comp, ctx) }, told("component_isolate")})
				}
				if known {
					if k := identityKey(id); c.take("evict", k) {
						calls = append(calls, hookCall{"evict", k, func() error { return c.trap.OnEvict(id, ctx) }, told("session_kill")})
					}
				}
			}
		}
	}
	c.run(calls)
}

// Tarpit holds the answer of a Decision with Tarpit set (Decide callers on other frameworks): call it before
// answering. One bounded wait that ends early when ctx is done (pass r.Context()); source = info.IP (at most one wait
// per source; "" = not checked). false = no wait (contain off, no free slot, or that source already waiting). Check,
// CheckWrap and Middleware call it themselves.
func (g *Guard) Tarpit(ctx context.Context, source string) (held bool) {
	if g.tarpit == nil {
		return false
	}
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: tarpit: %v", e))
			held = false
		}
	}()
	return g.tarpit.hold(ctx, source)
}

// HoneyRead: your code read a row; when ref is one of the decoy guard's honey records, the reader's source is blocked
// (as a decoy hit) and the contain hooks run (when on). ip: a source address you trust ("" = the guard's own rules:
// IPOf, ProxyHops, the peer). Returns the decoy id and true, or "", false (not a honey record). Never panics.
func (g *Guard) HoneyRead(ref string, r *http.Request, ip string) (decoyID string, ok bool) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: HoneyRead: %v", e))
			decoyID, ok = "", false
		}
	}()
	if g.decoys == nil {
		return "", false
	}
	id := g.decoys.RecordOf(ref)
	if id == "" {
		return "", false
	}
	info := Info{URL: "/"}
	if r != nil {
		info = Info{Method: r.Method, URL: requestTarget(r), Headers: nodeHeaders(r.Header), RawHeaders: r.Header, Request: r}
		if g.ipOf != nil {
			info.IP = g.callIPOf(r)
		} else {
			info.IP = g.ipFrom(splitHostPort(r.RemoteAddr), strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
		}
	}
	if ip != "" && ipRe.MatchString(ip) {
		info.IP = ip
	}
	g.mu.Lock()
	added := g.blockIP(info.IP, g.blockMs)
	g.mu.Unlock()
	if !added {
		g.onError(errBlockTableFull)
	}
	g.containFor("honey_record", info, id, "record", false)
	if g.quarantineOn && g.Mode() == Block {
		g.quarantineFor(info, "record", false)
	}
	return id, true
}

// responseEvent tells OnEvent about an action the guard took (AVAD 0.2 section 6 "an owner alert"), stamped now. It
// may run on a contain hook's own goroutine (after the hook returned), so OnEvent must be safe for concurrent calls.
func (g *Guard) responseEvent(ev Event) {
	g.emit(func() Event {
		ev.Timestamp = g.stamp()
		return ev
	})
}

// identityListHit: one of the IdentityOf tokens is on the shared list. Fails open (a panic = false, OnError told).
func (g *Guard) identityListHit(tokens []string) (hit bool) {
	if g.identityList == nil {
		return false
	}
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: IdentityList: %v", e))
			hit = false
		}
	}()
	for _, t := range tokens {
		if t != "" && g.identityList.Has(t) {
			return true
		}
	}
	return false
}

// quarantineFor: QUARANTINE (block mode, Quarantine on): the keyed hash of THIS request (QuarantineIdentity) on the
// shared list, after the same browser checks evict uses, then a response event naming the token and when the list
// really lets go. Fails open: a panic or a bad shape = nothing added (OnError told); never changes the answer.
func (g *Guard) quarantineFor(info Info, kind string, basic bool) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: quarantine: %v", e))
		}
	}()
	host := ""
	if info.Request != nil {
		host = info.Request.Host
	}
	canary := kind == "canary"
	if !sameOriginScript(info.Headers, host) &&
		!(canary && !basic && !hdrPresent(info.Headers, "Cookie") && !browserMarked(info.Headers, host)) {
		return
	}
	r := g.quarantineIdentity(info)
	if r == nil {
		return
	}
	if r.Kind == "" || r.HashKeyID == "" || !IsIdentityToken(r.Hash) {
		g.onError(errors.New("live guard: QuarantineIdentity must return {Kind, Hash, HashKeyID} with Hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential); nothing quarantined"))
		return
	}
	if !g.identityList.AddFor(r.Hash, g.quarantineMs/1000) {
		// the list refuses a local catch only when every entry is a live console order (it never evicts one)
		g.onError(errors.New("xdefend: identity list is full of console orders; nothing quarantined"))
		return
	}
	exp, ok := g.identityList.ExpiresAt(r.Hash)
	if !ok {
		exp = g.stamp() + g.quarantineMs
	}
	id := *r
	g.emit(func() Event {
		ev := g.buildEvent("response", "identity_quarantine", "", "", info)
		ev.Expires = &exp
		ev.Identity = &id
		return ev
	})
}

// Contain reports whether contain is on, and the tarpit's and the hooks' counters.
func (g *Guard) Contain() ContainStats {
	s := ContainStats{On: g.contain != nil}
	if g.tarpit != nil {
		s.Tarpit = g.tarpit.stats()
	}
	if g.contain != nil {
		s.Hooks = g.contain.stats()
	}
	return s
}

// setupContain wires Options.Contain / Options.Trap at New.
func (g *Guard) setupContain(o Options) {
	t := o.Trap
	if t == nil {
		return
	}
	wants := t.Identify != nil || t.OnEvict != nil || t.OnRotate != nil || t.OnIsolate != nil || t.Tarpit != nil
	on := o.Contain && g.localMode == Block && g.allowBlock
	if wants && !on {
		g.onError(errors.New(`live guard: contain hooks / tarpit are configured but off (they need Contain: true, Mode: Block and AllowBlock not false); nothing will be called`))
		return
	}
	if !on {
		return
	}
	g.contain = newContain(t, g.onError, g.stamp)
	if o.Now != nil { // an injected clock (tests, a simulated clock) also ages the slots
		g.contain.slotNow = g.stamp
	}
	if t.Tarpit != nil {
		g.tarpit = newTarpit(t.Tarpit)
	}
}
