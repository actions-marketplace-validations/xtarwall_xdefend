package xdefend

// identity_list.go: ONE opaque-token identity list that every guard you run can share, OFF by default (a port of
// identity-list.js, the reference; conformance/avad-l2-l3-cases.json is replayed on it). Nothing uses it unless you
// build one with NewIdentityList and hand the SAME *IdentityList to each guard as Options.IdentityList (with that
// guard's IdentityOf). No network code.
//
// What it holds: only keyed identity hashes, the 64 lower-case hex HMAC-SHA-256 tokens HashIdentity makes (AVAD 0.2
// section 4.2). Anything else is refused, so a raw identity can never sit on the list.
//
// Bounds (AVAD section 4.4 and section 6 identity_quarantine): at most MaxEntries tokens (the local-only entry that
// expires soonest makes room; a live console-order entry is never evicted, so with only those left a local catch is
// refused), every entry has an expiry and none lives longer than MaxTtlSeconds. A signed order from your console
// must verify (HMAC-SHA-256 over "<unix seconds>.<raw body>", header "t=<s>,v1=<hex>"), name your org, be at most
// 300 s old or ahead and be newer than the last order applied; anything else is dropped and the list keeps its last
// verified state (fail open: a broken console never empties or fills the list).
//
// Three sources, kept apart so one never wipes another: Add (a guard that caught an identity on a near-certain decoy
// trigger, or your own code), ApplySignedOrder (your console's full list; an empty list clears the console's entries
// only) and Load (THIS process's own restart cache). The ONLY cross-guard path is your console's signed order. Orders
// are sequenced per org by issuedAt (whole seconds): one at or below the last applied is a replay and is dropped.
// Snapshot / Load are a LOCAL restart cache: Load takes only a snapshot this list's own origin made, merges it (an
// empty or older copy never erases newer state) and refuses a snapshot whose generation is not above one this list
// already made or loaded. A release (Remove) keeps a tombstone for MaxTtlSeconds, so no copy made before the release
// can bring the identity back. Every method takes the list's own lock: one list is safe to share between goroutines.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"
	"unicode/utf16"
)

// IdentityListFormat is the snapshot format name every port writes and reads.
const IdentityListFormat = "xdefend-identity-list/1"

const (
	identityOrderSkewSeconds = 300
	identityMaxOrderBytes    = 4 * 1024 * 1024
	identityMaxSafeInt       = 9007199254740991
)

// IdentityListOptions configures NewIdentityList. nil numbers take the defaults: MaxEntries 10000 (1..100000),
// MaxTtlSeconds 86400 (60..604800), DefaultTtlSeconds 3600 (1..604800, never above MaxTtlSeconds). OrgID + OrderKey
// are needed only for ApplySignedOrder (OrderKey: the key that signs your console's orders, at least 16 characters;
// never the report key). OriginID names this list for its restart cache (random by default; give a stable one, unique
// per worker process, to Load the cache after a restart): 1-64 of A-Z a-z 0-9 . _ : -. Now returns ms since the epoch
// (tests); it is called under the list's lock, so it must not call back into the list.
type IdentityListOptions struct {
	MaxEntries, MaxTtlSeconds, DefaultTtlSeconds *float64
	OrgID, OrderKey, OriginID                    string
	Now                                          func() float64
}

// String prints the options without the order key (OrderKey shows as [redacted] when set).
func (o IdentityListOptions) String() string {
	key := ""
	if o.OrderKey != "" {
		key = "[redacted]"
	}
	num := func(p *float64) string {
		if p == nil {
			return "default"
		}
		return strconv.FormatFloat(*p, 'g', -1, 64)
	}
	return "xdefend.IdentityListOptions{MaxEntries: " + num(o.MaxEntries) + ", MaxTtlSeconds: " + num(o.MaxTtlSeconds) +
		", DefaultTtlSeconds: " + num(o.DefaultTtlSeconds) + ", OrgID: " + strconv.Quote(o.OrgID) + ", OrderKey: " + key +
		", OriginID: " + strconv.Quote(o.OriginID) + "}"
}

// GoString is String: %#v never prints the order key either.
func (o IdentityListOptions) GoString() string { return o.String() }

// Format prints String for every verb (%v, %+v, %#v, %s, %q, %d, %x ...), so no verb reaches the order key.
func (o IdentityListOptions) Format(f fmt.State, verb rune) { _, _ = io.WriteString(f, o.String()) }

// IdentityOrderResult is what ApplySignedOrder returns: OK with Applied (distinct tokens of the order now on the list),
// or not OK with Reason ("not_configured", "bad_body", "bad_signature", "stale", "wrong_org", "replay", "error").
type IdentityOrderResult struct {
	OK      bool
	Applied int
	Reason  string
}

// IdentitySnapshot is a LOCAL restart cache of one list (JSON-safe; times in ms since the epoch; OrderAt is the
// issuedAt of the last console order applied, nil when none). json.Marshal it to save it; Load reads that JSON back.
type IdentitySnapshot struct {
	Format     string                `json:"format"`
	Origin     string                `json:"origin"`
	Generation int64                 `json:"generation"`
	Entries    []IdentitySnapEntry   `json:"entries"`
	Removed    []IdentitySnapRemoved `json:"removed"`
	OrderAt    *float64              `json:"orderAt"`
	Orders     []IdentitySnapOrder   `json:"orders"`
}

// IdentitySnapEntry is one locally caught token in a snapshot: when it expires and when it was caught (ms).
type IdentitySnapEntry struct {
	Token   string  `json:"token"`
	Expires float64 `json:"expires"`
	At      float64 `json:"at"`
}

// IdentitySnapRemoved is one release (tombstone): when it was made and until when it is held (ms).
type IdentitySnapRemoved struct {
	Token string  `json:"token"`
	At    float64 `json:"at"`
	Until float64 `json:"until"`
}

// IdentitySnapOrder is one console-ordered token and when it expires (ms).
type IdentitySnapOrder struct {
	Token   string  `json:"token"`
	Expires float64 `json:"expires"`
}

type ilEntry struct {
	local, localAt, order float64
	seq                   uint64 // insertion order (a JS Map keeps it): ties evict the earlier entry
}

type ilTomb struct {
	at, until float64
	seq       uint64
}

// IdentityList is one shared list (NewIdentityList). Safe for concurrent use.
type IdentityList struct {
	mu          sync.Mutex
	maxEntries  int
	maxTtl      float64
	defTtl      float64
	orgID       string
	orderKey    *string // behind a pointer: a printed IdentityList value shows an address, never the key
	origin      string
	now         func() float64
	entries     map[string]*ilEntry
	tombs       map[string]*ilTomb
	seq         uint64
	lastOrderAt float64 // issuedAt of the last order applied (s); -Inf = none
	generation  int64   // the highest snapshot generation this list made or loaded
}

// String prints the list's origin and bounds, never its order key.
func (l *IdentityList) String() string {
	if l == nil {
		return "xdefend.IdentityList(nil)"
	}
	return "xdefend.IdentityList{origin: " + strconv.Quote(l.origin) + ", maxEntries: " + strconv.Itoa(l.maxEntries) + "}"
}

// GoString is String: %#v never prints the order key either.
func (l *IdentityList) GoString() string { return l.String() }

// Format prints String for every verb (%v, %+v, %#v, %s, %q, %d, %x ...), so no verb reaches the order key.
func (l *IdentityList) Format(f fmt.State, verb rune) { _, _ = io.WriteString(f, l.String()) }

// IsIdentityToken is true for a token the list accepts: 64 lower-case hex (an HMAC-SHA-256 from HashIdentity).
func IsIdentityToken(t string) bool {
	if len(t) != 64 {
		return false
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isIdentityOrigin(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

// ilClamp is identity-list.js clampInt: a finite v floored into [lo, hi], else d.
func ilClamp(v *float64, d, lo, hi float64) float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return d
	}
	return math.Min(hi, math.Max(lo, math.Floor(*v)))
}

// NewIdentityList builds one shared list. Hand the SAME list to every guard (Options.IdentityList). An OrderKey shorter
// than 16 characters or an OriginID outside 1-64 of A-Z a-z 0-9 . _ : - is an error ("" = not given).
func NewIdentityList(o IdentityListOptions) (*IdentityList, error) {
	if o.OrderKey != "" && len(utf16.Encode([]rune(o.OrderKey))) < 16 {
		return nil, errors.New("identity list: orderKey must be a string of at least 16 characters")
	}
	if o.OriginID != "" && !isIdentityOrigin(o.OriginID) {
		return nil, errors.New("identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -")
	}
	l := &IdentityList{
		maxEntries:  int(ilClamp(o.MaxEntries, 10000, 1, 100000)),
		maxTtl:      ilClamp(o.MaxTtlSeconds, 86400, 60, 604800),
		orgID:       o.OrgID,
		orderKey:    &o.OrderKey,
		origin:      o.OriginID,
		now:         o.Now,
		entries:     map[string]*ilEntry{},
		tombs:       map[string]*ilTomb{},
		lastOrderAt: math.Inf(-1),
	}
	l.defTtl = math.Min(l.maxTtl, ilClamp(o.DefaultTtlSeconds, 3600, 1, 604800))
	if l.origin == "" {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		l.origin = "o-" + hex.EncodeToString(b[:])
	}
	if l.now == nil {
		l.now = func() float64 { return float64(time.Now().UnixNano()) / 1e6 }
	}
	return l, nil
}

// Origin is this list's origin id: its snapshots carry it and Load takes only its own.
func (l *IdentityList) Origin() string { return l.origin }

func (l *IdentityList) capAt(t float64) float64 { return t + l.maxTtl*1000 }

func ilExpiry(e *ilEntry) float64 { return math.Max(e.local, e.order) }

func (l *IdentityList) purge(t float64) {
	for k, e := range l.entries {
		if e.local <= t {
			e.local, e.localAt = 0, 0
		}
		if e.order <= t {
			e.order = 0
		}
		if ilExpiry(e) == 0 {
			delete(l.entries, k)
		}
	}
	for k, x := range l.tombs {
		if x.until <= t {
			delete(l.tombs, k)
		}
	}
}

// makeRoom: room for one more token (the W13M-3d rule, identity-list.js and the Rust port): expired entries go first,
// then the entry that expires soonest among those with NO live console-order part. A live console-order entry is never
// evicted to make room (a flood of local catches must never push out a console block, and an order never pushes out
// its own tokens): when every entry is console-ordered there is no room (false) and a local catch is refused. A
// console order itself always fits (it is cleared before it is applied and takes at most MaxEntries).
func (l *IdentityList) makeRoom(t float64) bool {
	if len(l.entries) < l.maxEntries {
		return true
	}
	l.purge(t)
	if len(l.entries) < l.maxEntries {
		return true
	}
	worst, wAt, wSeq := "", math.Inf(1), uint64(math.MaxUint64)
	for k, e := range l.entries {
		if e.order != 0 {
			continue
		}
		if x := ilExpiry(e); worst == "" || x < wAt || (x == wAt && e.seq < wSeq) {
			worst, wAt, wSeq = k, x, e.seq
		}
	}
	if worst == "" {
		return false
	}
	delete(l.entries, worst)
	return true
}

// entry: the token's entry, made (after makeRoom) when it is not on the list yet; nil = no room.
func (l *IdentityList) entry(token string, t float64) *ilEntry {
	e := l.entries[token]
	if e == nil {
		if !l.makeRoom(t) {
			return nil
		}
		l.seq++
		e = &ilEntry{seq: l.seq}
		l.entries[token] = e
	}
	return e
}

// ttlOf: a finite ttl clamped into [1, maxTtl]; anything else (NaN, an infinity) gets the default.
func (l *IdentityList) ttlOf(v float64, given bool) float64 {
	if !given || math.IsNaN(v) || math.IsInf(v, 0) {
		return l.defTtl
	}
	return math.Min(l.maxTtl, math.Max(1, math.Floor(v)))
}

func (l *IdentityList) tomb(token string, at, until, t float64) {
	if old := l.tombs[token]; old != nil {
		old.at, old.until = math.Max(old.at, at), math.Max(old.until, until)
		return
	}
	if len(l.tombs) >= l.maxEntries {
		for k, x := range l.tombs {
			if x.until <= t {
				delete(l.tombs, k)
			}
		}
		if len(l.tombs) >= l.maxEntries {
			worst, w, wSeq := "", math.Inf(1), uint64(math.MaxUint64)
			for k, x := range l.tombs {
				if x.until < w || (x.until == w && x.seq < wSeq) {
					worst, w, wSeq = k, x.until, x.seq
				}
			}
			if worst != "" {
				delete(l.tombs, worst)
			}
		}
	}
	l.seq++
	l.tombs[token] = &ilTomb{at: at, until: until, seq: l.seq}
}

// honour: a release drops this list's own entry when it was caught at or before `at`; console orders stay.
func (l *IdentityList) honour(token string, at float64) {
	e := l.entries[token]
	if e == nil {
		return
	}
	if e.local != 0 && e.localAt <= at {
		e.local, e.localAt = 0, 0
	}
	if ilExpiry(e) == 0 {
		delete(l.entries, token)
	}
}

func (l *IdentityList) clearOrder() {
	for k, e := range l.entries {
		e.order = 0
		if ilExpiry(e) == 0 {
			delete(l.entries, k)
		}
	}
}

// Add puts one token on the list for DefaultTtlSeconds. false = refused (not a keyed token).
func (l *IdentityList) Add(token string) bool { return l.add(token, 0, false) }

// AddFor puts one token on the list for ttlSeconds (capped at MaxTtlSeconds; NaN or an infinity = the default). A
// release (tombstone) of that token stays; the new catch is stamped strictly after it, so it survives a reload.
func (l *IdentityList) AddFor(token string, ttlSeconds float64) bool {
	return l.add(token, ttlSeconds, true)
}

func (l *IdentityList) add(token string, ttl float64, given bool) bool {
	if !IsIdentityToken(token) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	e := l.entry(token, t)
	if e == nil {
		return false // no room: every entry is a live console order, and a local catch never pushes one out
	}
	after := 0.0
	if d := l.tombs[token]; d != nil {
		after = d.at + 1
	}
	e.local = math.Max(e.local, t+l.ttlOf(ttl, given)*1000)
	e.localAt = math.Max(e.localAt, math.Max(t, after))
	return true
}

// Has is true while the token is on the list (any source) and not expired. Never panics on its own.
func (l *IdentityList) Has(token string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[token]
	if e == nil {
		return false
	}
	if ilExpiry(e) > l.now() {
		return true
	}
	delete(l.entries, token)
	return false
}

// ExpiresAt is when the token comes off the list (ms since the epoch), and false when it is not on it.
func (l *IdentityList) ExpiresAt(token string) (float64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[token]
	if e == nil {
		return 0, false
	}
	if x := ilExpiry(e); x > l.now() {
		return x, true
	}
	return 0, false
}

// Remove takes one token off every source (your release step: AVAD section 6 "a one-step release") and keeps a
// tombstone for MaxTtlSeconds: a restart cache made before the release never brings that catch back. true = it was on
// the list.
func (l *IdentityList) Remove(token string) bool {
	if !IsIdentityToken(token) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	x := 0.0
	if e := l.entries[token]; e != nil {
		x = ilExpiry(e)
	}
	delete(l.entries, token)
	l.tomb(token, t, l.capAt(t), t)
	return x > t
}

// Size is how many tokens are on the list now (expired ones dropped first).
func (l *IdentityList) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge(l.now())
	return len(l.entries)
}

// Snapshot is a LOCAL restart cache of this list. Each call numbers its snapshot above any this list made or loaded.
func (l *IdentityList) Snapshot() IdentitySnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	l.purge(t)
	s := IdentitySnapshot{Format: IdentityListFormat, Origin: l.origin, Entries: []IdentitySnapEntry{}, Removed: []IdentitySnapRemoved{}, Orders: []IdentitySnapOrder{}}
	for token, e := range l.entries {
		if e.local > t {
			s.Entries = append(s.Entries, IdentitySnapEntry{token, e.local, e.localAt})
		}
		if e.order > t {
			s.Orders = append(s.Orders, IdentitySnapOrder{token, e.order})
		}
	}
	for token, x := range l.tombs {
		if x.until > t {
			s.Removed = append(s.Removed, IdentitySnapRemoved{token, x.at, x.until})
		}
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Token < s.Entries[j].Token })
	sort.Slice(s.Removed, func(i, j int) bool { return s.Removed[i].Token < s.Removed[j].Token })
	sort.Slice(s.Orders, func(i, j int) bool { return s.Orders[i].Token < s.Orders[j].Token })
	l.generation++
	s.Generation = l.generation
	if !math.IsInf(l.lastOrderAt, -1) {
		v := l.lastOrderAt
		s.OrderAt = &v
	}
	return s
}

// ilNum reads a JSON number the way JavaScript does: json.Number text too large for a double is an infinity (so it is
// "not a finite number"), never an error; a bool, a string or null is not a number.
func ilNum(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return 0, false
		}
		return f, true
	case float64:
		return n, true
	}
	return 0, false
}

func ilTime(v any) (float64, bool) {
	f, ok := ilNum(v)
	return f, ok && !math.IsNaN(f) && !math.IsInf(f, 0)
}

func ilCount(v any) (float64, bool) {
	f, ok := ilTime(v)
	return f, ok && f == math.Trunc(f) && f >= 0 && f <= identityMaxSafeInt
}

// ilDecode is JSON.parse with numbers kept as text (an int too large for a double is read as an infinity later).
func ilDecode(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON value")
	}
	return v, nil
}

func ilSlice(v []any, n int) []any {
	if len(v) > n {
		return v[:n]
	}
	return v
}

// Load restores this list's OWN snapshot (the JSON of a Snapshot; after a restart give the list the same OriginID).
// Bad JSON, another origin, a bad format, a missing generation or one not above every generation this list made or
// loaded (so each copy is taken at most once) = an error, nothing changed. It MERGES: nothing the list holds is erased;
// its releases drop only entries caught at or before them; an entry caught at or before a known release is skipped;
// the console part is taken only when its orderAt is newer than the last order applied here (and not more than 300 s
// ahead), skipping a token released here after that order was issued. A bad entry is skipped; an entry's `at` more
// than 300 s ahead is skipped, and a release dated after now is skipped; expiries are capped at now + MaxTtlSeconds.
// Returns how many entries were taken.
func (l *IdentityList) Load(data []byte) (int, error) {
	v, err := ilDecode(data)
	if err != nil {
		return 0, fmt.Errorf("identity list: load needs a %s snapshot: %v", IdentityListFormat, err)
	}
	snap, _ := v.(map[string]any)
	ents, isArr := snap["entries"].([]any)
	if f, _ := snap["format"].(string); snap == nil || f != IdentityListFormat || !isArr {
		return 0, fmt.Errorf("identity list: load needs a %s snapshot", IdentityListFormat)
	}
	org, _ := snap["origin"].(string)
	if !isIdentityOrigin(org) {
		return 0, errors.New("identity list: load needs a snapshot with an origin")
	}
	if org != l.origin {
		return 0, errors.New("identity list: load takes only this list's own snapshot (same OriginID); share across guards with signed console orders")
	}
	rv, hasRemoved := snap["removed"]
	removed, ok := rv.([]any)
	if hasRemoved && !ok {
		return 0, errors.New("identity list: snapshot removed must be a list")
	}
	ov, hasOrders := snap["orders"]
	orders, ok := ov.([]any)
	if hasOrders && !ok {
		return 0, errors.New("identity list: snapshot orders must be a list")
	}
	gen, ok := ilCount(snap["generation"])
	if !ok {
		return 0, errors.New("identity list: snapshot generation must be a whole number")
	}
	oa, hasOrderAt := snap["orderAt"]
	orderAt, oaOK := ilCount(oa)
	if hasOrderAt && oa != nil && !oaOK {
		return 0, errors.New("identity list: snapshot orderAt must be a whole number or null")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if gen <= float64(l.generation) {
		return 0, errors.New("identity list: snapshot is not newer than one this list already made or loaded")
	}
	t := l.now()
	type gone struct {
		token     string
		at, until float64
	}
	type take struct {
		token   string
		exp, at float64
	}
	var gs []gone
	var ts []take
	var os []take
	for _, x := range ilSlice(removed, l.maxEntries) {
		r, _ := x.(map[string]any)
		tok, _ := r["token"].(string)
		at, okAt := ilTime(r["at"])
		until, okUntil := ilTime(r["until"])
		// a release dated after now (the clock moved back) is skipped, never clamped
		if !IsIdentityToken(tok) || !okAt || !okUntil || until <= t || at > t {
			continue
		}
		gs = append(gs, gone{tok, at, math.Min(until, l.capAt(t))})
	}
	skew := float64(identityOrderSkewSeconds * 1000)
	for _, x := range ilSlice(ents, l.maxEntries) {
		r, _ := x.(map[string]any)
		tok, _ := r["token"].(string)
		exp, okExp := ilTime(r["expires"])
		at, okAt := ilTime(r["at"])
		if !IsIdentityToken(tok) || !okExp || exp <= t || !okAt || at > t+skew {
			continue
		}
		ts = append(ts, take{tok, math.Min(exp, l.capAt(t)), at})
	}
	newerOrder := oaOK && orderAt > l.lastOrderAt && orderAt <= math.Floor(t/1000)+identityOrderSkewSeconds
	if newerOrder {
		for _, x := range ilSlice(orders, l.maxEntries) {
			r, _ := x.(map[string]any)
			tok, _ := r["token"].(string)
			exp, okExp := ilTime(r["expires"])
			if !IsIdentityToken(tok) || !okExp || exp <= t {
				continue
			}
			if d := l.tombs[tok]; d != nil && orderAt*1000 <= d.at {
				continue // released here after that order was issued (seconds vs ms): stale
			}
			os = append(os, take{tok, math.Min(exp, l.capAt(t)), 0})
		}
	}
	// validated: now mutate
	l.generation = int64(gen)
	for _, g := range gs {
		l.tomb(g.token, g.at, g.until, t)
		l.honour(g.token, g.at)
	}
	n := 0
	for _, x := range ts {
		if d := l.tombs[x.token]; d != nil && x.at <= d.at {
			continue // caught before a release we know of: stale
		}
		// a cached local catch is a local catch: it never pushes out a console order (skipped when no room)
		if e := l.entry(x.token, t); e != nil {
			e.local, e.localAt = math.Max(e.local, x.exp), math.Max(e.localAt, x.at)
			n++
		}
	}
	if newerOrder {
		l.clearOrder()
		for _, x := range os {
			if e := l.entry(x.token, t); e != nil {
				e.order = math.Max(e.order, x.exp)
			}
		}
		l.lastOrderAt = orderAt
	}
	return n, nil
}

// parseOrderHeader reads "t=<1-12 ASCII digits>,v1=<64 lower-case hex>" exactly (whole string; the caller trims it
// with the JavaScript whitespace set first).
func parseOrderHeader(h string) (string, string, bool) {
	if len(h) < 2 || h[:2] != "t=" {
		return "", "", false
	}
	i := 2
	for i < len(h) && h[i] >= '0' && h[i] <= '9' {
		i++
	}
	digits := h[2:i]
	if len(digits) < 1 || len(digits) > 12 || len(h) < i+4 || h[i:i+4] != ",v1=" {
		return "", "", false
	}
	mac := h[i+4:]
	if !IsIdentityToken(mac) {
		return "", "", false
	}
	return digits, mac, true
}

// ApplySignedOrder applies your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]}
// with the header "t=<unix s>,v1=<hex HMAC-SHA-256(OrderKey, t + "." + rawBody)>". Never panics; on any failure the
// list is unchanged. The signed order is your console's word: it is applied even over a local release (tombstone).
func (l *IdentityList) ApplySignedOrder(rawBody, header string) (res IdentityOrderResult) {
	defer func() {
		if e := recover(); e != nil {
			res = IdentityOrderResult{Reason: "error"}
		}
	}()
	bad := func(r string) IdentityOrderResult { return IdentityOrderResult{Reason: r} }
	if *l.orderKey == "" || l.orgID == "" {
		return bad("not_configured")
	}
	if len(rawBody) > identityMaxOrderBytes {
		return bad("bad_body")
	}
	digits, mac, ok := parseOrderHeader(jsTrim(header))
	if !ok {
		return bad("bad_signature")
	}
	ts, _ := strconv.ParseFloat(digits, 64)
	l.mu.Lock()
	defer l.mu.Unlock()
	nowS := math.Floor(l.now() / 1000)
	if math.Abs(nowS-ts) > identityOrderSkewSeconds {
		return bad("stale")
	}
	m := hmac.New(sha256.New, []byte(*l.orderKey))
	m.Write([]byte(digits + "." + rawBody))
	want := hex.EncodeToString(m.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(mac)) {
		return bad("bad_signature")
	}
	v, err := ilDecode([]byte(rawBody))
	if err != nil {
		return bad("bad_body")
	}
	j, _ := v.(map[string]any)
	if org, isStr := j["orgId"].(string); j == nil || !isStr || org != l.orgID {
		return bad("wrong_org")
	}
	issued, ok := ilTime(j["issuedAt"])
	if !ok || issued != math.Trunc(issued) || issued != ts {
		return bad("bad_body")
	}
	if issued <= l.lastOrderAt {
		return bad("replay")
	}
	ids, ok := j["identities"].([]any)
	if !ok {
		return bad("bad_body")
	}
	t := l.now()
	type take struct {
		token string
		ttl   float64
	}
	var tk []take
	for _, x := range ilSlice(ids, l.maxEntries) {
		r, _ := x.(map[string]any)
		tok, _ := r["token"].(string)
		if !IsIdentityToken(tok) {
			continue
		}
		ttl, isNum := ilNum(r["ttlSeconds"])
		tk = append(tk, take{tok, l.ttlOf(ttl, isNum)})
	}
	l.clearOrder()
	for _, x := range tk {
		if e := l.entry(x.token, t); e != nil {
			e.order = math.Max(e.order, t+x.ttl*1000)
		}
	}
	l.lastOrderAt = issued
	// applied = the distinct tokens of this order now on the list (a duplicate or a token with no room is not counted;
	// AUTO-SEC-W13M 18, as PHP and Ruby)
	on := map[string]bool{}
	for _, x := range tk {
		if e := l.entries[x.token]; e != nil && e.order > t {
			on[x.token] = true
		}
	}
	return IdentityOrderResult{OK: true, Applied: len(on)}
}
