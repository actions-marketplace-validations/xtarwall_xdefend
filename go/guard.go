// Package xdefend is the XDefend in-app guard for Go, ported from guard.js. It has no network code: local-only by
// default; with Options.Reporter (console.New from the separate sub-package github.com/xtarwall/xdefend/go/console,
// the only code that talks to the network) matches are reported and the console's VERIFIED answers applied. Every request is checked in your own process against the rules of rules.json. In Observe mode (the
// default) a match lets the request through and records the rule; in Block mode it is answered 403, a source that keeps
// matching gets 429 for a while, and a source that touched one of your decoys gets 403 for BlockSeconds. Any error
// inside the guard lets the request through (fail open; OnError is told). Without a Reporter nothing ever leaves the process.
//
//	g := xdefend.New(xdefend.Options{Mode: xdefend.Block})
//	http.ListenAndServe(":8080", g.Middleware(mux))
//
// For anything that is not net/http, call Decide with what you know about the request.
package xdefend

import (
	"container/heap"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Mode is Observe (the default: record a match, let the request through) or Block (answer it 403).
type Mode string

const (
	Observe Mode = "observe"
	Block   Mode = "block"
)

// Info is what the guard needs to know about one request.
type Info struct {
	Method string
	// URL is the path and query exactly as the server saw it (still percent-encoded: never a decoded path), or an
	// absolute http(s) URL.
	URL string
	// Headers: http.Header, or any map with lower-case names; a name is looked up as given, in lower case and in
	// canonical form.
	Headers http.Header
	// RawHeaders (optional): the request's own headers with every value of a repeated header kept (r.Header; the
	// middleware fills it). Headers holds them joined as Node joins them, which is what the rules read; a decoy canary
	// is looked for in each raw value as well, since a Go app reads r.Header.Get (the first value) or any one of them.
	RawHeaders http.Header
	// IP is the source address; "" when unknown (nothing is then counted or blocked for it).
	IP string
	// ASN, Country (optional): source enrichment carried only on an OnEvent feed event (e.g. filled from a Cloudflare
	// request behind a proxy). The rules never read them. 0 / "" = unknown (an absent ASN, never a stray 0).
	ASN     int
	Country string
	// Body, when body inspection is on: a string or []byte (body text), a json.RawMessage (a JSON body: an object
	// or array is walked whole by the SSRF rule, as a body your app already parsed), or any other Go value (encoded
	// as encoding/json would, then read the same way). nil = no body.
	Body any
	// Request (optional): the framework's own request, handed only to a contain Trap.Identify (InfoFrom fills it).
	Request *http.Request
	// bodyUnread (InfoFrom): the body was not read whole (past MaxRead, a content encoding, an unscanned part) or was
	// read the wrong way, and an operator Disable toggle dropped that mark: a slammed body-reading rule still refuses it
	bodyUnread bool
	// lengthKnown (InfoFrom): net/http knew the body's length (r.ContentLength >= 0), whatever r.Header says
	lengthKnown bool
}

// Response is the answer the guard gives instead of your handler.
type Response struct {
	Status  int
	Text    string
	Headers map[string]string // extra headers (retry-after on a 429); the content type is always text/plain
}

// Decision is the guard's answer for one request: Respond is nil when the request goes on to your handler; Rule is
// the id of the rule that matched ("" when none).
type Decision struct {
	Respond *Response
	Rule    string
	// Tarpit (contain on): hold the answer with Guard.Tarpit(r.Context(), info.IP) before writing it (Check does it itself).
	Tarpit bool
	// forcedBody: a slammed body-reading rule covers this request, so the middleware applies the block-mode body
	// refusals (too large, encoding, unscanned) in observe mode too.
	forcedBody bool
}

// RateLimit: a source that matches Matches rules within PerSeconds is held (429) for HoldSeconds. nil fields take
// the defaults (10, 60, 60); Off turns the rate limit off.
type RateLimit struct {
	Off                              bool
	Matches, PerSeconds, HoldSeconds *float64
}

// Options for New. Every field is optional; the zero Options is observe mode with every default.
type Options struct {
	Mode Mode
	// AllowBlock: Bool(false) = never block, whatever Mode says.
	AllowBlock *bool
	// Disable: rule ids that are switched off.
	Disable []string
	// Decoys: your decoy routes and canary keys (NewDecoys). A touch answers 404 / 401 and, in block mode, blocks the
	// source for BlockSeconds.
	Decoys *DecoyGuard
	// BlockSeconds: how long a decoy toucher is blocked (default 600, 0..86400).
	BlockSeconds *float64
	RateLimit    *RateLimit
	// InspectBody: Bool(false) = never read bodies.
	InspectBody *bool
	// MaxBody: body characters the text rules read (default 16384, at most 65536). 0 = the default.
	MaxBody int
	// MaxRead: bytes the middleware reads from a JSON or form body (default rules.json guard.bodyReadCap, 102400 =
	// body-parser's 100 kB; at most 64 MiB). A body within it is parsed and a JSON object walked whole by the SSRF
	// rule; in block mode a larger one is answered 413. 0 = the default.
	MaxRead int
	// MaxUpload: bytes the middleware reads (and spools for the next handler) from a multipart body; a larger one is
	// "too-large" (413 in block mode; observe mode hands the rest to the handler uninspected). Default 25 MiB.
	MaxUpload int
	// ProxyHops: how many proxies YOU run in front of the app; X-Forwarded-For is then read that many entries from
	// the RIGHT (never the left-most entry, which any client can write). 0 (default) never reads it.
	ProxyHops int
	// IPOf: your own source-IP function for the middleware (overrides ProxyHops).
	IPOf func(r *http.Request) string
	// MaxSources: the size of the block and rate-limit tables (default 50000, 100..1000000). 0 = the default.
	MaxSources int
	// StrictUploads (default false): when a multipart body holds a part the guard cannot fully inspect (opaque binary
	// bytes it does not decode), refuse it in block mode (403, rule body.unscanned) instead of letting the upload
	// through. Default off: such a part passes un-scanned and uploads keep working. Does nothing when InspectBody is off.
	StrictUploads bool
	// FailClosedUnknownLength (default false, 0.1.10 item 21): under a slammed body-reading rule, a request body with no
	// Content-Length (chunked, or HTTP/2 with neither header) is treated as not read whole (403, rule body.unscanned):
	// code that ran before the guard may have read part of it unseen. Does nothing when InspectBody is off.
	FailClosedUnknownLength bool
	// Hints: Bool(false) = never print the one-time hint line.
	Hints *bool
	// Now: the clock in milliseconds (tests). Default: the wall clock.
	Now func() float64
	// OnError is told about errors the guard swallowed (it always fails open).
	OnError func(error)
	// OnEvent (opt-in, default nil): a LOCAL sink called once for each security-relevant event the guard produces — a
	// rule match (observe or block), a decoy hit, a body.unscanned refusal and an identity deny. It is local and must be
	// fast (push to a queue, no network); the guard still has no network code. Called synchronously from Decide/Check
	// after the decision is made, outside the guard's lock; a panic in it is reported to OnError and never changes the
	// answer. nil (the default) = nothing happens, zero overhead (no event is even built). Shape the event for a SIEM
	// with ToOCSF / ToECS / ToSIEMEvent, and ship it with your OWN network client, outside the guard.
	OnEvent func(Event)
	// IdentityOf (opt-in): return the request's opaque identity token(s) to match against DenyList — a session token, a
	// user token, an API-key token, each already hashed with HashIdentity. A JS string maps to a 1-element slice and a
	// JS object to its values; the guard does no crypto and never sees a raw identity. The deny-list feature is OFF
	// unless both IdentityOf and a non-empty DenyList are given.
	IdentityOf func(Info) []string
	// EventIdentity (opt-in, default OFF; AVAD 0.2 section 4.2, as guard.js eventIdentity): return the request's
	// identity as an already-KEYED hash (Hash = 64 lower-case hex HMAC-SHA-256 YOUR code made, e.g. AvadIdentityOf).
	// The guard does no crypto: it checks the shape and sets Event.Identity on OnEvent events (not response tripwires)
	// for ToAVAD. nil = no identity known; a panic or a wrong shape = no identity on that event (OnError told). It is
	// unrelated to the deny-list, which stays OFF unless IdentityOf and DenyList are both given.
	EventIdentity func(Info) *AvadIdentity
	// DenyList: the opaque identity tokens to block (same form as IdentityOf returns). Read once here; changing it means
	// a new guard. Empty / nil = off. A non-empty list with no valid (non-empty) token PANICS at New (fail loud): a
	// typo'd deny-list would silently leave this control off, a footgun.
	DenyList []string
	// IdentityTimeoutMs bounds how long IdentityOf may run on the request path (default 50, min 1, max 5000). A slow or
	// hung IdentityOf is raced against this timer and fails OPEN on timeout (OnError told); a request is never stalled.
	IdentityTimeoutMs *float64
	// ResponseTripwire (opt-in, default nil = off): Middleware scans the OUTGOING response for your planted
	// honey-markers; block mode refuses a response carrying one (403), observe mode records it (see tripwire.go).
	ResponseTripwire *ResponseTripwire
	// Contain (opt-in, default false): with your OWN Mode: Block (AllowBlock not false), the guard calls the hooks you
	// supply in Trap on a high-confidence signal (a decoy route, a canary key, a honey read), and holds the decoy
	// route's 404 and a blocked source's 403 in the Trap.Tarpit (see contain.go).
	Contain bool
	Trap    *Trap
	// Reporter (optional, default nil = local-only): console.New(...) from the sub-package
	// github.com/xtarwall/xdefend/go/console, the ONLY code of XDefend for Go that talks to the network. Each rule
	// match (and response tripwire hit) is handed to it as a minimal event; it applies the console's VERIFIED answers
	// (mode, the console toggles, blocks, and the slam list when Trap.Slam is on). Its calls never sit in the request
	// path. One reporter per guard (New panics when it is already attached to another).
	Reporter Reporter
	// IdentityList (opt-in, default nil = off; row 55): the SAME list from NewIdentityList handed to every guard you run.
	// An IdentityOf token on it is refused (block mode) or recorded (observe mode), exactly like DenyList; the list is
	// read live, so a console order or a quarantine from another guard applies at once. A list that panics fails OPEN.
	IdentityList *IdentityList
	// Quarantine (opt-in, default nil = off; AVAD 0.2 section 6 identity_quarantine): with an IdentityList,
	// QuarantineIdentity and your OWN Mode: Block (AllowBlock not false), the keyed hash of the request that ITSELF
	// touched a decoy route, presented a canary or read a honey record goes on the list for Quarantine.Seconds (default
	// 3600, at most 604800; the list caps it at its MaxTtlSeconds), after the same browser checks the evict hook uses.
	// A console that switches the mode to block never switches quarantine on (OnError told at New when it is off).
	// New panics when Quarantine is set without an IdentityList or without QuarantineIdentity.
	Quarantine *Quarantine
	// QuarantineIdentity: quarantine's OWN hook, never EventIdentity (which may hash a client-sent, unverified id for
	// telemetry). Return the keyed hash (Kind, Hash = 64 lower-case hex HMAC-SHA-256, HashKeyID) of a credential your
	// server VERIFIED and the client has to hold (the session token or API key value), never an id the client can name:
	// otherwise one anonymous decoy touch could lock a named user out. nil answer = nothing quarantined. As with
	// Trap.Identify, Info.Headers holds lower-case names behind Middleware and HoneyRead (read info.Headers["x-session"]).
	QuarantineIdentity func(Info) *AvadIdentity
}

// Quarantine configures Options.Quarantine: Seconds (0 = the default 3600; at most 604800).
type Quarantine struct {
	Seconds float64
}

// Bool returns a pointer to b, for the optional switches of Options (Hints: xdefend.Bool(false)).
func Bool(b bool) *bool { return &b }

// Num returns a pointer to f, for the optional numbers of Options (BlockSeconds: xdefend.Num(120)).
func Num(f float64) *float64 { return &f }

// ---- source keys ----------------------------------------------------------------------------------------------------

var (
	ipRe     = regexp.MustCompile(`^[0-9a-fA-F:.]{2,45}$`)
	v4Re     = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$`)
	mappedRe = regexp.MustCompile(`^::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$`)
)

func v4Keys(s string) []string {
	o := strings.Split(s, ".")
	return []string{s, o[0] + "." + o[1] + "." + o[2] + ".0/24", o[0] + "." + o[1] + ".0.0/16"}
}

// SourceKeys is the source key of an IP and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32 (IPv4-mapped
// IPv6 as IPv4). nil when ip is not an address.
func SourceKeys(ip string) []string {
	if !ipRe.MatchString(ip) {
		return nil
	}
	s := strings.ToLower(ip)
	if !strings.Contains(s, ":") {
		if v4Re.MatchString(s) {
			return v4Keys(s)
		}
		return nil
	}
	if m := mappedRe.FindStringSubmatch(s); m != nil {
		return v4Keys(m[1])
	}
	v := s
	if d := v4TailRe.FindStringSubmatchIndex(v); d != nil {
		o := strings.Split(v[d[2]:d[3]], ".")
		a, b, c, e := atoi(o[0]), atoi(o[1]), atoi(o[2]), atoi(o[3])
		v = v[:d[0]+1] + strconv.FormatInt(int64(a<<8|b), 16) + ":" + strconv.FormatInt(int64(c<<8|e), 16)
	}
	halves := strings.Split(v, "::")
	if len(halves) > 2 {
		return nil
	}
	head := splitNonEmpty(halves[0], ":")
	groups := head
	if len(halves) == 2 {
		rest := splitNonEmpty(halves[1], ":")
		groups = append([]string{}, head...)
		for i := 0; i < 8-len(head)-len(rest); i++ {
			groups = append(groups, "0")
		}
		groups = append(groups, rest...)
	}
	if len(groups) != 8 {
		return nil
	}
	for _, g := range groups {
		if len(g) < 1 || len(g) > 4 || !allIn(g, "0123456789abcdef") {
			return nil
		}
	}
	mapped := true
	for i, g := range groups[:6] {
		if i < 5 && strings.Trim(g, "0") != "" {
			mapped = false
		}
		if i == 5 && g != "ffff" {
			mapped = false
		}
	}
	if mapped {
		a, _ := strconv.ParseInt(groups[6], 16, 32)
		b, _ := strconv.ParseInt(groups[7], 16, 32)
		return v4Keys(fmt.Sprintf("%d.%d.%d.%d", a>>8, a&255, b>>8, b&255))
	}
	g := make([]string, 8)
	for i, x := range groups {
		n, _ := strconv.ParseInt(x, 16, 32)
		g[i] = strconv.FormatInt(n, 16)
	}
	return []string{strings.Join(g[:4], ":") + "::/64", strings.Join(g[:3], ":") + "::/48", strings.Join(g[:2], ":") + "::/32"}
}

func sourceKey(ip string) string {
	if k := SourceKeys(ip); k != nil {
		return k[0]
	}
	return ""
}

func clampOpt(v *float64, c clampSpec) float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return c.Default
	}
	return math.Max(c.Min, math.Min(*v, c.Max))
}

func clampInt(v int, c clampSpec) float64 {
	if v == 0 {
		return c.Default
	}
	return math.Max(c.Min, math.Min(float64(v), c.Max))
}

// ---- the one-time hint ------------------------------------------------------------------------------------------------

var (
	hinted  atomic.Bool
	hintOut io.Writer = os.Stderr
	ruleIDc           = regexp.MustCompile(`[^0-9A-Za-z_.:-]`)
)

func hintOnce(ruleID, action string) {
	if !hinted.CompareAndSwap(false, true) {
		return
	}
	defer func() { _ = recover() }() // a broken stderr never touches the request
	id := ruleIDc.ReplaceAllString(ruleID, "")
	if len(id) > 64 {
		id = id[:64]
	}
	what := spec.Hint.Observed
	if action == "blocked" {
		what = spec.Hint.Blocked
	}
	what = strings.ReplaceAll(what, "{id}", id)
	line := strings.ReplaceAll(strings.ReplaceAll(spec.Hint.Line, "{what}", what), "{off}", "Hints: xdefend.Bool(false)")
	fmt.Fprintln(hintOut, line)
}

// ---- insertion-ordered tables -------------------------------------------------------------------------------------------

type oentry[V any] struct {
	k string
	v V
}

// omap is a map that remembers insertion order (as a JS Map or a Python dict): set keeps an existing key's place.
type omap[V any] struct {
	l *list.List
	m map[string]*list.Element
}

func newOmap[V any]() *omap[V] { return &omap[V]{l: list.New(), m: map[string]*list.Element{}} }

func (o *omap[V]) get(k string) (V, bool) {
	if e, ok := o.m[k]; ok {
		return e.Value.(*oentry[V]).v, true
	}
	var zero V
	return zero, false
}

func (o *omap[V]) set(k string, v V) {
	if e, ok := o.m[k]; ok {
		e.Value.(*oentry[V]).v = v
		return
	}
	o.m[k] = o.l.PushBack(&oentry[V]{k, v})
}

func (o *omap[V]) del(k string) {
	if e, ok := o.m[k]; ok {
		o.l.Remove(e)
		delete(o.m, k)
	}
}

func (o *omap[V]) toEnd(k string) {
	if e, ok := o.m[k]; ok {
		o.l.MoveToBack(e)
	}
}

func (o *omap[V]) first() (string, V, bool) {
	if e := o.l.Front(); e != nil {
		x := e.Value.(*oentry[V])
		return x.k, x.v, true
	}
	var zero V
	return "", zero, false
}

func (o *omap[V]) size() int { return len(o.m) }

type window struct {
	ws, prev, cur float64
	nets          [2]string
}

type blockItem struct {
	until float64
	key   string
}

type blockHeap []blockItem

func (h blockHeap) Len() int            { return len(h) }
func (h blockHeap) Less(i, j int) bool  { return h[i].until < h[j].until }
func (h blockHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *blockHeap) Push(x interface{}) { *h = append(*h, x.(blockItem)) }
func (h *blockHeap) Pop() interface{} {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// ---- the guard ------------------------------------------------------------------------------------------------------

// Guard is the live guard. Safe for concurrent use.
type Guard struct {
	localMode               Mode
	allowBlock              bool
	hints                   bool
	rules                   []Rule
	decoys                  *DecoyGuard
	blockMs                 float64
	rlOn                    bool
	rlMatches               float64
	rlPerMs                 float64
	rlHoldMs                float64
	inspectBody             bool
	maxBody                 int
	maxRead                 int
	maxUpload               int
	tooLargeOn              bool // body.too-large, body.encoding, body.uninspectable, body.unscanned: on unless disabled
	encodingOn              bool
	uninspectOn             bool
	unscannedOn             bool
	strictUploads           bool // opt-in, default off: refuse a multipart part the guard could not fully inspect
	failClosedUnknownLength bool // opt-in, default off (0.1.10 item 21): a body with no Content-Length is unread under a slammed body rule
	proxyHops               int
	ipOf                    func(*http.Request) string
	maxSources              float64
	clock                   func() float64
	onErr                   func(error)
	onEvent                 func(Event)
	identityOf              func(Info) []string
	eventIdentity           func(Info) *AvadIdentity
	denySet                 map[string]struct{}
	identityDeny            bool
	identityTimeoutMs       float64
	trip                    *tripConfig                  // response tripwire; nil = off
	tripWarned              [tripReasonCount]atomic.Bool // the one not_scannable warning per guard per reason (tripReasonNames)
	lateWarned              atomic.Bool                  // the one late_write_refused warning per guard (a write after done, block mode)
	contain                 *containHooks                // contain hooks; nil = off
	tarpit                  *tarpit                      // contain tarpit; nil = off
	console                 consoleSide                  // reporter, verified console answers, slam (reporter.go)
	identityList            *IdentityList                // shared identity list; nil = off
	quarantineMs            float64                      // quarantine length (ms); 0 = not configured
	quarantineIdentity      func(Info) *AvadIdentity
	quarantineOn            bool // configured AND the app's own mode is block (allowBlock not false)

	mu       sync.Mutex
	lastNow  float64
	blocked  map[string]float64 // source key -> until (decoy touchers)
	bheap    blockHeap
	holds    *omap[float64]             // key -> until, insertion order = expiry order
	counts   *omap[*window]             // key -> window, least recently matched first
	nets     map[string]*omap[struct{}] // network -> its COUNTING keys, least recently matched first
	bucketT  float64
	bucketAt float64
}

// New returns a guard. It never contacts anything itself: there is no network code in this package (a Reporter you
// pass is the only part that may).
func New(o Options) *Guard {
	G := spec.Guard
	g := &Guard{
		localMode:               Observe,
		allowBlock:              o.AllowBlock == nil || *o.AllowBlock,
		hints:                   o.Hints == nil || *o.Hints,
		decoys:                  o.Decoys,
		blockMs:                 clampOpt(o.BlockSeconds, G.BlockSeconds) * 1000,
		inspectBody:             o.InspectBody == nil || *o.InspectBody,
		maxBody:                 o.MaxBody,
		proxyHops:               int(clampInt(o.ProxyHops, G.ProxyHops)),
		ipOf:                    o.IPOf,
		maxSources:              clampInt(o.MaxSources, G.MaxSources),
		strictUploads:           o.StrictUploads,
		failClosedUnknownLength: o.FailClosedUnknownLength,
		clock:                   o.Now,
		onErr:                   o.OnError,
		onEvent:                 o.OnEvent,
		blocked:                 map[string]float64{},
		holds:                   newOmap[float64](),
		counts:                  newOmap[*window](),
		nets:                    map[string]*omap[struct{}]{},
	}
	if o.Mode == Block {
		g.localMode = Block
	}
	g.trip = parseTripwire(o.ResponseTripwire)
	off := map[string]bool{}
	for _, id := range o.Disable {
		off[id] = true
	}
	g.tooLargeOn, g.encodingOn, g.uninspectOn = !off[tooLargeID], !off[encodingID], !off[uninspectableID]
	g.unscannedOn = !off[unscannedID]
	for _, r := range allRules {
		if !off[r.ID] {
			g.rules = append(g.rules, r)
		}
	}
	if o.RateLimit == nil || !o.RateLimit.Off {
		rl := o.RateLimit
		if rl == nil {
			rl = &RateLimit{}
		}
		g.rlOn = true
		g.rlMatches = clampOpt(rl.Matches, G.RateLimit.Matches)
		g.rlPerMs = clampOpt(rl.PerSeconds, G.RateLimit.PerSeconds) * 1000
		g.rlHoldMs = clampOpt(rl.HoldSeconds, G.RateLimit.HoldSeconds) * 1000
	}
	g.maxRead = o.MaxRead
	if g.maxRead <= 0 {
		g.maxRead = G.BodyReadCap
	}
	if g.maxRead > 64<<20 {
		g.maxRead = 64 << 20
	}
	g.maxUpload = o.MaxUpload
	if g.maxUpload <= 0 {
		g.maxUpload = defaultMaxUpload
	}
	if g.clock == nil {
		g.clock = func() float64 { return float64(time.Now().UnixNano()) / 1e6 }
	}
	// IDENTITY DENY-LIST (opt-in, default OFF): on only when BOTH an IdentityOf and a non-empty, valid DenyList are
	// given. The deny-list is snapshotted into a set once here. A non-empty DenyList that yields no valid token FAILS
	// LOUD — a panic, as guard.js throws at create time — because a typo'd list would silently leave this control off.
	// (Go's type system already rules out the other JS throw cases: DenyList is []string, never a bare string or a
	// Buffer, so a string-iterated-per-character or a list of numbers cannot reach here.)
	if len(o.DenyList) > 0 {
		set := make(map[string]struct{}, len(o.DenyList))
		for _, x := range o.DenyList {
			if x != "" {
				set[x] = struct{}{}
			}
		}
		if len(set) == 0 {
			panic("live guard: denyList must contain at least one non-empty string token (received a non-empty list with no valid string tokens)")
		}
		g.denySet = set
	}
	g.identityOf = o.IdentityOf
	g.eventIdentity = o.EventIdentity
	g.identityList = o.IdentityList
	if q := o.Quarantine; q != nil {
		s := 3600.0
		if q.Seconds != 0 && !math.IsNaN(q.Seconds) && !math.IsInf(q.Seconds, 0) {
			s = math.Min(604800, math.Max(1, math.Floor(q.Seconds)))
		}
		if o.IdentityList == nil {
			panic("live guard: Quarantine needs an IdentityList from NewIdentityList")
		}
		if o.QuarantineIdentity == nil {
			panic("live guard: Quarantine needs QuarantineIdentity (the keyed hash of a server-verified credential; EventIdentity is never used to quarantine)")
		}
		g.quarantineMs = s * 1000
		g.quarantineIdentity = o.QuarantineIdentity
		g.quarantineOn = g.localMode == Block && g.allowBlock
		if !g.quarantineOn {
			g.onError(errors.New(`live guard: quarantine is configured but off (it needs Mode: Block and AllowBlock not false); nothing will be quarantined`))
		}
	}
	g.identityDeny = o.IdentityOf != nil && (len(g.denySet) > 0 || g.identityList != nil)
	g.identityTimeoutMs = clampOpt(o.IdentityTimeoutMs, identityTimeout)
	g.setupContain(o)
	g.setupConsole(o)
	return g
}

// Mode is the mode in force: Observe when AllowBlock is false, else the mode of the last verified console answer (with
// a Reporter), else the Mode option.
func (g *Guard) Mode() Mode {
	if !g.allowBlock {
		return Observe
	}
	if st := g.console.state.Load(); st != nil && st.mode != "" {
		return st.mode
	}
	return g.localMode
}

// Rules is the ids of the rules in force, in match order.
func (g *Guard) Rules() []string {
	out := make([]string, len(g.rules))
	for i, r := range g.rules {
		out[i] = r.ID
	}
	return out
}

// RuleIDs is the id of every rule this version knows, in match order.
func RuleIDs() []string {
	out := make([]string, len(allRules))
	for i, r := range allRules {
		out[i] = r.ID
	}
	return out
}

func (g *Guard) onError(e error) {
	if g.onErr == nil {
		return
	}
	defer func() { _ = recover() }()
	g.onErr(e)
}

// emit hands one security event to the local OnEvent sink. When no sink is set, build is NEVER called — no event is
// allocated, no now() is read and no request field is touched, so the match path has zero overhead. The event is built
// INSIDE emit's recover, so a panic while building it (e.g. a panicking Now clock) is caught and reported to OnError and
// can never flip a decision open (the decision is already computed before emit runs). emit holds no lock, so a sink that
// re-enters the guard (IsBlocked, Sources) cannot deadlock.
func (g *Guard) emit(build func() Event) {
	if g.onEvent == nil {
		return
	}
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: onEvent: %v", e))
		}
	}()
	g.onEvent(build())
}

// stamp reads the guard's clock for an event timestamp under the lock (now() writes lastNow, which every other caller
// mutates under g.mu).
func (g *Guard) stamp() float64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.now()
}

// buildEvent is the one builder every guard event goes through: it parses the request once (no body) to recover the
// method, the path (no query) and the user-agent, applies the same PII-light cleaning guard.js applies, and stamps the
// guard's own clock. ip/asn/country ride straight from Info.
func (g *Guard) buildEvent(typ, action, ruleID, ref string, info Info) Event {
	c := newRequestContext(&info, false, g.maxBody)
	ev := Event{
		Type:      typ,
		Action:    action,
		RuleID:    ruleID,
		Ref:       ref,
		Method:    c.method,
		Path:      eventPath(c.path),
		IP:        info.IP,
		ASN:       info.ASN,
		Country:   info.Country,
		UserAgent: jsSlice(c.header("user-agent"), 512),
		Timestamp: g.stamp(),
	}
	if rawParamRe.MatchString(rawPathOf(info.URL)) { // a path parameter in the raw target: ToAVAD exports the raw-cut path
		ev.ReportPath = reportPath(info.URL)
	}
	// a "response" event (an action the guard took) names only the verified identity that action used, set by its
	// caller (quarantine: QuarantineIdentity's keyed hash); the telemetry EventIdentity, which may hash a client-sent,
	// unverified id, never fills it (AUTO-SEC-W13M 22)
	if g.eventIdentity != nil && typ != "response_tripwire" && typ != "response" {
		ev.Identity = g.identityForEvent(info)
	}
	return ev
}

// identityForEvent calls EventIdentity and keeps its answer only when it is a well-formed keyed identity.
func (g *Guard) identityForEvent(info Info) (out *AvadIdentity) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: EventIdentity: %v", e))
			out = nil
		}
	}()
	r := g.eventIdentity(info)
	if r == nil {
		return nil
	}
	if r.Kind == "" || r.HashKeyID == "" || !avadHashRe.MatchString(r.Hash) {
		g.onError(fmt.Errorf("xdefend: EventIdentity must return {Kind, Hash, HashKeyID} with Hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event"))
		return nil
	}
	cp := *r
	return &cp
}

func (g *Guard) now() float64 {
	v := g.clock()
	if !math.IsNaN(v) && !math.IsInf(v, 0) {
		g.lastNow = v
	}
	return g.lastNow
}

func (g *Guard) blockRoom(k string, until float64) bool {
	if _, ok := g.blocked[k]; ok || float64(len(g.blocked)) < g.maxSources {
		return true
	}
	t := g.now()
	for len(g.bheap) > 0 {
		top := g.bheap[0]
		if u, ok := g.blocked[top.key]; !ok || u != top.until {
			heap.Pop(&g.bheap)
			continue
		}
		if top.until <= t || top.until < until {
			heap.Pop(&g.bheap)
			delete(g.blocked, top.key)
			return true
		}
		return false
	}
	return false
}

var errBlockTableFull = fmt.Errorf("live guard: block table full of longer blocks; block not added")

// blockIP adds a block (under g.mu); false when the table is full of longer blocks and it was refused. The caller
// reports a refusal (errBlockTableFull) AFTER g.mu.Unlock(): the user's OnError never runs under the guard lock.
func (g *Guard) blockIP(ip string, ms float64) bool {
	k := sourceKey(ip)
	if k == "" || ms <= 0 {
		return true
	}
	until := g.now() + ms
	if u, ok := g.blocked[k]; ok && u >= until {
		return true
	}
	if !g.blockRoom(k, until) {
		return false
	}
	g.blocked[k] = until
	heap.Push(&g.bheap, blockItem{until, k})
	if len(g.bheap) > 4*len(g.blocked)+1024 {
		g.bheap = g.bheap[:0]
		for key, u := range g.blocked {
			g.bheap = append(g.bheap, blockItem{u, key})
		}
		heap.Init(&g.bheap)
	}
	return true
}

func (g *Guard) isBlocked(ip string) bool {
	k := sourceKey(ip)
	if k == "" {
		return false
	}
	u, ok := g.blocked[k]
	if !ok {
		return false
	}
	if u <= g.now() {
		delete(g.blocked, k)
		return false
	}
	return true
}

// IsBlocked reports whether ip's source is blocked (a decoy toucher, in block mode).
func (g *Guard) IsBlocked(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.isBlocked(ip)
}

// IsHeld reports whether ip's source is held by the rate limit (answered 429).
func (g *Guard) IsHeld(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := sourceKey(ip)
	if k == "" {
		return false
	}
	h, ok := g.holds.get(k)
	return ok && h > g.now()
}

func (g *Guard) purgeHolds(t float64) {
	for {
		k, u, ok := g.holds.first()
		if !ok || u > t {
			return
		}
		g.holds.del(k)
	}
}

func (g *Guard) uncount(k string) {
	w, ok := g.counts.get(k)
	if !ok {
		return
	}
	g.counts.del(k)
	for _, p := range w.nets {
		s, ok := g.nets[p]
		if !ok {
			continue
		}
		s.del(k)
		if s.size() == 0 {
			delete(g.nets, p)
		}
	}
}

func (g *Guard) refill(t float64) float64 {
	if g.bucketAt == 0 {
		g.bucketT, g.bucketAt = g.rlMatches, t
	}
	if t > g.bucketAt {
		g.bucketT = math.Min(g.rlMatches, g.bucketT+((t-g.bucketAt)*g.rlMatches)/g.rlPerMs)
		g.bucketAt = t
	}
	return g.bucketT
}

func (g *Guard) noteMatch(ip string) {
	keys := SourceKeys(ip)
	if !g.rlOn || keys == nil {
		return
	}
	t, k := g.now(), keys[0]
	g.purgeHolds(t)
	if h, ok := g.holds.get(k); ok {
		if h > t {
			return
		}
		g.holds.del(k)
	}
	w, ok := g.counts.get(k)
	if ok {
		g.counts.toEnd(k)
		for _, p := range w.nets {
			if s := g.nets[p]; s != nil {
				s.toEnd(k)
			}
		}
	} else {
		for i := 1; i <= 2; i++ {
			capN := spec.Guard.NetCap
			if i == 2 {
				capN = spec.Guard.WideCap
			}
			if s := g.nets[keys[i]]; s != nil && s.size() >= capN {
				if old, _, ok := s.first(); ok {
					g.uncount(old)
				}
			}
		}
		if float64(g.counts.size()+g.holds.size()) >= g.maxSources {
			if g.counts.size() == 0 {
				g.refill(t)
				g.bucketT = math.Max(0, g.bucketT-1)
				return
			}
			if old, _, ok := g.counts.first(); ok {
				g.uncount(old)
			}
		}
		w = &window{ws: t, nets: [2]string{keys[1], keys[2]}}
		g.counts.set(k, w)
		for _, p := range w.nets {
			s := g.nets[p]
			if s == nil {
				s = newOmap[struct{}]()
				g.nets[p] = s
			}
			s.set(k, struct{}{})
		}
	}
	d := t - w.ws
	if d >= 2*g.rlPerMs {
		w.prev, w.cur, w.ws = 0, 0, t
	} else if d >= g.rlPerMs {
		w.prev, w.cur, w.ws = w.cur, 0, w.ws+g.rlPerMs
	}
	w.cur++
	inside := math.Min(1, math.Max(0, 1-(t-w.ws)/g.rlPerMs))
	if w.prev*inside+w.cur >= g.rlMatches {
		g.uncount(k)
		g.holds.del(k)
		g.holds.set(k, t+g.rlHoldMs)
	}
}

func (g *Guard) limitedFor(ip string) float64 {
	if !g.rlOn {
		return 0
	}
	k := sourceKey(ip)
	if k == "" {
		return 0
	}
	t := g.now()
	if h, ok := g.holds.get(k); ok {
		if h > t {
			return h - t
		}
		g.holds.del(k)
	}
	if _, ok := g.counts.get(k); ok {
		return 0
	}
	if float64(g.holds.size()) < g.maxSources {
		return 0
	}
	g.purgeHolds(t)
	if float64(g.holds.size()) < g.maxSources {
		return 0
	}
	if tokens := g.refill(t); tokens < 1 {
		return math.Ceil(((1 - tokens) * g.rlPerMs) / g.rlMatches)
	}
	return 0
}

// Sources is the size of the guard's tables.
type Sources struct {
	Blocked, Held, Counting, Networks, HeapNodes int
	OverflowTokens                               float64
}

// Sources reports the size of the block and rate-limit tables.
func (g *Guard) Sources() Sources {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Sources{len(g.blocked), g.holds.size(), g.counts.size(), len(g.nets), len(g.bheap), g.bucketT}
}

func respond(r responseSpec) *Response { return &Response{Status: r.Status, Text: r.Text} }

// Decide decides one request. It never panics: any error inside the guard lets the request through (OnError is told).
func (g *Guard) Decide(info Info) (d Decision) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: %v", e))
			d = Decision{}
		}
	}()
	R := spec.Guard.Responses
	if rep := g.console.reporter; rep != nil {
		g.fire(rep.Tick) // queues a pull when one is due; never waits for it
	}
	blocking := g.Mode() == Block
	g.mu.Lock()
	if blocking && g.isBlocked(info.IP) {
		g.mu.Unlock()
		// TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook fires here
		return Decision{Respond: respond(R.Blocked), Tarpit: g.tarpit != nil}
	}
	wait := 0.0
	if blocking {
		wait = g.limitedFor(info.IP)
	}
	g.mu.Unlock()
	if wait > 0 {
		return Decision{Respond: &Response{Status: R.Limited.Status, Text: R.Limited.Text,
			Headers: map[string]string{R.Limited.RetryAfterHeader: strconv.Itoa(int(math.Ceil(wait / 1000)))}}}
	}
	if g.decoys != nil {
		if hit := g.inspectDecoys(info); hit != nil {
			g.mu.Lock()
			added := g.blockIP(info.IP, g.blockMs)
			g.mu.Unlock()
			if !added {
				g.onError(errBlockTableFull)
			}
			g.emit(func() Event {
				ev := g.buildEvent("decoy_hit", "blocked", "", hit.DecoyID, info)
				ev.DecoyKind = hit.Kind
				// decoyLocation only for a canary, and only a value on this file's own copy of the list (no free text)
				if hit.Kind == "canary" && canaryLocationsGuard[hit.Location] {
					ev.DecoyLocation = hit.Location
				}
				return ev
			})
			if blocking {
				reason := "canary_key"
				if hit.Kind == "route" {
					reason = "decoy_route"
				}
				g.containFor(reason, info, hit.DecoyID, hit.Kind, hit.basic)
				if g.quarantineOn {
					g.quarantineFor(info, hit.Kind, hit.basic)
				}
			}
			if hit.Kind == "route" {
				// TARPIT: decoy routes only, never a canary's 401
				return Decision{Respond: respond(R.DecoyRoute), Tarpit: blocking && g.tarpit != nil}
			}
			return Decision{Respond: respond(R.DecoyCanary)}
		}
	}
	// IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list is
	// blocked (block mode) or recorded (observe mode), after the decoy block, before the body is parsed. It never sees
	// or records the raw token (only action/method/path + the usual PII-light fields), is never rate-limit-counted,
	// never blocks the source IP, and fails OPEN: any error / timeout in IdentityOf lets the request fall through to the
	// ordinary rule checks. An identity deny stays LOCAL — it reaches only the OnEvent sink (privacy gate G2), never the
	// Reporter.
	if g.identityDeny && g.identityDeniedToken(info) {
		action := "observed"
		if blocking {
			action = "blocked"
		}
		g.emit(func() Event { return g.buildEvent("identity_denied", action, "", "", info) })
		if blocking {
			return Decision{Respond: respond(R.Blocked), Rule: "identity.denied"}
		}
		// observe mode: do NOT block; fall through to the ordinary rule checks
	}
	// SLAM (with a Reporter and Trap.Slam): a path Xtarwall proved for your org is denied (any mode); a slammed rule
	// blocks even in observe mode. Checked after the decoys and the identity deny, before the rules.
	st := g.console.state.Load()
	sl := g.activeSlams(st)
	var ctx0 *requestContext
	if len(sl) > 0 || g.console.reporter != nil {
		one := info
		one.Body = nil
		ctx0 = newRequestContext(&one, false, g.maxBody)
	}
	forcedBody, slamBody := false, false
	var sf [][]string
	slamForms := func() [][]string { // once per request, only when a slam needs it
		if sf == nil {
			sf = slamRequestFormsURL(ctx0.path, info.URL, g.console.slamCase)
		}
		return sf
	}
	if len(sl) > 0 {
		// a target a slam cannot read whole (a raw '#', or a raw path past the path cap) is refused while any slam is
		// active: never matched on a cut path, by a path slam or a forced rule (ref "": no one slam proved it)
		cut := slamUnreadable(info.URL)
		if !cut && slamAbsoluteSplit(info.URL) {
			// an absolute-form target read two ways is refused while a path slam is active
			for i := range sl {
				if sl[i].Path != "" {
					cut = true
					break
				}
			}
		}
		var sp *SlamEntry
		if !cut {
			sp = g.slamPathHit(ctx0, sl, slamForms)
		}
		if cut || sp != nil {
			ref := ""
			if sp != nil {
				ref = sp.ID
			}
			g.emit(func() Event { return g.buildEvent("slam_blocked", "blocked", "", ref, info) })
			g.trapEvent("slam_blocked", info, reportPath(info.URL), ref)
			return Decision{Respond: respond(R.Blocked)}
		}
	}
	rules := g.rules
	var forcedRules []Rule
	// a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are (W13U-x5F)
	rbAll := g.risingBlockIDs(st)
	if len(sl) > 0 {
		sr := g.slamRulesFor(ctx0, sl, slamForms)
		if len(sr) > 0 && (slamQueryLong(info.URL) || slamAbsoluteSplit(info.URL)) {
			// a slammed rule never reads a cut query: a raw query past the query cap is refused (any mode); nor an
			// absolute-form target read two ways (empty authority, '\' in the authority, WHATWG and raw paths differ)
			g.emit(func() Event { return g.buildEvent("slam_blocked", "blocked", "", "", info) })
			g.trapEvent("slam_blocked", info, reportPath(info.URL), "")
			return Decision{Respond: respond(R.Blocked)}
		}
		for _, id := range slamBodyRules {
			slamBody = slamBody || sr[id]
		}
		forcedBody = !blocking && slamBody
		if slamBody && !g.inspectBody {
			// body inspection off: the slammed body rule cannot see a body this request carries (warned once per slam,
			// never refused: that would refuse every body for the slam's lifetime)
			g.slamIneffective(info, ctx0, sl, sr)
		}
		if len(sr) > 0 {
			for _, x := range g.rules {
				if sr[x.ID] {
					forcedRules = append(forcedRules, x)
				}
			}
		}
		if len(st.off) > 0 {
			rules = nil
			for _, x := range g.rules {
				if !st.off[x.ID] || sr[x.ID] || rbAll[x.ID] {
					rules = append(rules, x)
				}
			}
		}
	} else if len(st.off) > 0 {
		rules = nil
		for _, x := range g.rules {
			if !st.off[x.ID] || rbAll[x.ID] {
				rules = append(rules, x)
			}
		}
	}
	bv, isViews := info.Body.(bodyViews)
	isViews = isViews && g.inspectBody
	// a slammed body-reading rule: a body cut at maxBody (a body handed to Decide whole, not the middleware's views,
	// which are read whole) is refused in any mode; the rule would read only its head
	bodyCut := false
	if slamBody && g.inspectBody && !isViews && info.Body != nil {
		bodyCut = newRequestContext(&info, true, g.maxBody).truncated
	}
	// InfoFrom's unread mark dropped by a Disable toggle (body.too-large off keeps large uploads working): still unread
	// for a slammed body-reading rule, refused in any mode as guard.js bodyCut does
	if slamBody && g.inspectBody && info.bodyUnread {
		bodyCut = true
	}
	// FailClosedUnknownLength on (default off): a body with no Content-Length is unread (guard.js bodyCut)
	if slamBody && g.inspectBody && g.failClosedUnknownLength && !info.lengthKnown && unknownLength(info.Headers, info.Body) {
		bodyCut = true
	}
	match := func(rs []Rule) *Rule {
		if isViews {
			// the middleware's body views: each runs through the rules whole and on its own, never joined to another
			// and cut; the first view that matches decides (one block, never counted twice)
			one := info
			one.Body = nil
			c := newRequestContext(&one, false, g.maxBody)
			if len(bv.views) == 0 {
				return matchRules(c, rs)
			}
			for _, v := range bv.views {
				c.body, c.bodyObj = wholeView(v)
				if r := matchRules(c, rs); r != nil {
					return r
				}
			}
			return nil
		}
		return matchRules(newRequestContext(&info, g.inspectBody, g.maxBody), rs)
	}
	var r *Rule
	forced := false
	if !blocking && len(forcedRules) > 0 {
		r = match(forcedRules)
		forced = r != nil
	}
	// RISING block rules (W13U-x5): tried first, as a slammed rule is, so an earlier rule's observe-only match never
	// hides them; they block in observe mode too (an org's allow-block choice), never with AllowBlock false
	if r == nil && !blocking {
		if rb := rbAll; len(rb) > 0 {
			var rr []Rule
			for _, x := range g.rules {
				if rb[x.ID] {
					rr = append(rr, x)
				}
			}
			if len(rr) > 0 {
				r = match(rr)
				forced = r != nil
			}
		}
	}
	if r == nil {
		r = match(rules)
		if r == nil && isViews && bv.uninspectable && g.uninspectOn {
			r = &uninspectableRule // after every rule: a body read the wrong way
			forced = forcedBody    // a slammed body-reading rule refuses it in observe mode too
		}
	}
	if r == nil && bodyCut {
		// the cut body under a slammed body-reading rule: 403, rule body.unscanned (as guard.js answers it)
		g.emit(func() Event { return g.buildEvent("rule_match", "blocked", unscannedID, "", info) })
		if ctx0 != nil {
			g.report(unscannedID, "blocked", info, ctx0)
		}
		return Decision{Respond: respond(R.Blocked), Rule: unscannedID, forcedBody: forcedBody}
	}
	if r == nil {
		return Decision{forcedBody: forcedBody}
	}
	// an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces (a body
	// read the wrong way, or cut at maxBody): 403, the matched rule kept and reported as observed. The middleware's
	// unread refusals (too large, encoding, unscanned) already apply whatever rule matched (check).
	bodyRefused := !blocking && !forced && r != &uninspectableRule &&
		(forcedBody && isViews && bv.uninspectable && g.uninspectOn || bodyCut)
	action := "observed"
	if blocking || forced {
		action = "blocked"
	}
	if g.console.reporter == nil && g.hints && !hinted.Load() {
		hintOnce(r.ID, action)
	}
	// OnEvent: a rule match (Ref absent, RuleID = the rule id). The synthetic body.uninspectable rule does NOT emit
	// (matching the JS oracle and the Python/JVM/PHP/.NET/Ruby/Rust ports, where among the body.* rules only
	// body.unscanned reaches OnEvent, emitted by the middleware). The decision below is unchanged. The Reporter gets
	// the same matches.
	if r != &uninspectableRule {
		rid := r.ID
		g.emit(func() Event { return g.buildEvent("rule_match", action, rid, "", info) })
		if ctx0 != nil {
			g.report(rid, action, info, ctx0)
		}
		// RISING tags (W13U-x5): one more event per rising rule that lists the matched rule, RuleID = the rising id
		for _, tag := range risingTags(st, rid) {
			tag := tag
			g.emit(func() Event { return g.buildEvent("rule_match", action, tag, "", info) })
			if ctx0 != nil {
				g.report(tag, action, info, ctx0)
			}
		}
	}
	if forced || bodyRefused {
		return Decision{Respond: respond(R.Blocked), Rule: r.ID, forcedBody: forcedBody}
	}
	if !blocking {
		return Decision{Rule: r.ID, forcedBody: forcedBody}
	}
	g.note(info.IP)
	return Decision{Respond: respond(R.Blocked), Rule: r.ID}
}

const (
	tooLargeID      = "body.too-large"
	encodingID      = "body.encoding"
	uninspectableID = "body.uninspectable"
	unscannedID     = "body.unscanned"
)

var uninspectableRule = Rule{ID: uninspectableID, Family: "evasion",
	Title: "a body the guard cannot read the way the app would (a charset that reads two ways or that this port cannot decode, a multipart body the frameworks read differently)"}

// wholeView is a body view as the rules read it, never cut at MaxBody (a view is already bounded by MaxRead).
func wholeView(v any) (string, any) {
	switch x := v.(type) {
	case string:
		return x, nil
	case jsObject, []any:
		return jsonStringify(x), x
	}
	return "", nil
}

// note counts a block-mode match for the rate limit; a failure there never turns the 403 into a pass.
func (g *Guard) note(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: rate limit: %v", e))
		}
	}()
	g.noteMatch(ip)
}

func (g *Guard) inspectDecoys(info Info) (hit *DecoyHit) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(fmt.Errorf("xdefend: decoys: %v", e))
			hit = nil
		}
	}()
	return g.decoys.Inspect(info)
}

// slamIneffective: a slammed body-reading rule covers a request carrying a body (Content-Length > 0 or
// Transfer-Encoding) while body inspection is off. ONE OnError warning per slam (by ID), never a refusal.
func (g *Guard) slamIneffective(info Info, ctx *requestContext, sl []SlamEntry, sr map[string]bool) {
	defer func() { _ = recover() }() // a warning only: never changes the answer
	if ctx == nil {
		return
	}
	has := info.Request != nil && (info.Request.ContentLength > 0 || len(info.Request.TransferEncoding) > 0)
	if !has {
		cl, err := strconv.ParseInt(strings.TrimSpace(ctx.header("content-length")), 10, 64)
		has = err == nil && cl > 0 || strings.TrimSpace(ctx.header("transfer-encoding")) != ""
	}
	if !has {
		return
	}
	c := &g.console
	var names []string
	g.mu.Lock()
	for _, s := range sl {
		if s.RuleID == "" || !sr[s.RuleID] || c.slamWarned[s.ID] {
			continue
		}
		body := false
		for _, id := range slamBodyRules {
			body = body || id == s.RuleID
		}
		if !body {
			continue
		}
		if len(c.slamWarned) >= slamSeenMax {
			c.slamWarned = map[string]bool{}
		}
		c.slamWarned[s.ID] = true
		names = append(names, s.RuleID)
	}
	g.mu.Unlock()
	if len(names) == 0 {
		return
	}
	g.onError(errorString("slam_ineffective: body inspection off: a slam on a body-reading rule (" + strings.Join(names, ", ") +
		") cannot see request bodies on this guard; only the rest of the rule (path, query) is enforced. Turn body inspection on (InspectBody) to enforce it on bodies"))
}

// unknownLength (FailClosedUnknownLength, 0.1.10 item 21; guard.js unknownLength; W11D-3 order): a Transfer-Encoding
// header = unknown, even with a Content-Length (RFC 9112); else a Content-Length counts only as ASCII digits 0-9 (space /
// tab around them allowed), anything else = unknown, with or without a body; else a non-empty body (text, bytes, a JSON
// object with a key or a non-empty array, views).
func unknownLength(h http.Header, body any) bool {
	if strings.Trim(headerOf(h, "transfer-encoding"), " \t") != "" {
		return true
	}
	if cl := strings.Trim(headerOf(h, "content-length"), " \t"); cl != "" {
		for i := 0; i < len(cl); i++ {
			if cl[i] < '0' || cl[i] > '9' {
				return true
			}
		}
		return false
	}
	switch b := body.(type) {
	case nil:
		return false
	case string:
		return b != ""
	case json.RawMessage:
		var v any
		if json.Unmarshal(b, &v) != nil {
			return len(b) > 0
		}
		switch x := v.(type) {
		case nil:
			return false
		case map[string]any:
			return len(x) > 0
		case []any:
			return len(x) > 0
		case string:
			return x != ""
		}
		return true
	case []byte:
		return len(b) > 0
	case bodyViews:
		return b.uninspectable || b.unscanned || len(b.views) > 0
	case *bodyViews:
		return b != nil && (b.uninspectable || b.unscanned || len(b.views) > 0)
	}
	return true
}
