package xdefend

// The XDefend decoy guard, ported from client.js (as the Python port has it): decoy routes, canary keys and honey
// records, local-only. A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request
// presenting one of YOUR canary keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls
// RecordRead(ref, info) when it reads one of YOUR honey records. Pass the decoy guard as Options.Decoys and the live
// guard answers decoy touches and (in block mode) blocks the source for BlockSeconds. Nothing is ever sent anywhere.

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DecoyRoute is a path no real user ever visits.
type DecoyRoute struct{ DecoyID, Path string }

// Canary is a planted key, given as the sha256 hex of its value (CanarySHA256), never the value itself.
type Canary struct{ DecoyID, SHA256 string }

// HoneyRecord is a row no real user ever reads.
type HoneyRecord struct{ DecoyID, Ref string }

// DecoyOptions for NewDecoys.
type DecoyOptions struct {
	Routes            []DecoyRoute
	Canaries          []Canary
	Records           []HoneyRecord
	CredentialHeaders []string // default: authorization, x-api-key
	BlockSeconds      float64  // how long Report blocks a source in this decoy guard (default 0 = never; at most a day)
	Now               func() float64
	OnError           func(error)
}

// DecoyHit is a decoy touch: Kind is "route" or "canary".
type DecoyHit struct{ DecoyID, Kind string }

// DecoyGuard holds your decoys. Safe for concurrent use.
type DecoyGuard struct {
	routes   map[string]string
	canaries map[string]string
	records  map[string]string
	cred     []string
	blockMs  float64
	now      func() float64
	mu       sync.Mutex
	blocked  map[string]float64
}

// CanarySHA256 is the sha256 hex of a value: use it once to turn a planted canary value into the hash you configure.
func CanarySHA256(value string) string {
	s := sha256.Sum256([]byte(value))
	return hex.EncodeToString(s[:])
}

// NewDecoys returns a decoy guard.
func NewDecoys(o DecoyOptions) *DecoyGuard {
	d := &DecoyGuard{routes: map[string]string{}, canaries: map[string]string{}, records: map[string]string{}, blocked: map[string]float64{}, now: o.Now}
	for _, r := range o.Routes {
		d.routes[r.Path] = r.DecoyID
	}
	for _, c := range o.Canaries {
		d.canaries[strings.ToLower(c.SHA256)] = c.DecoyID
	}
	for _, r := range o.Records {
		d.records[r.Ref] = r.DecoyID
	}
	d.cred = o.CredentialHeaders
	if d.cred == nil {
		d.cred = spec.Decoys.CredentialHeaders
	}
	bs := o.BlockSeconds
	if math.IsNaN(bs) {
		bs = 0
	}
	d.blockMs = math.Max(0, math.Min(bs, spec.Decoys.BlockSecondsMax)) * 1000
	if d.now == nil {
		d.now = func() float64 { return float64(time.Now().UnixNano()) / 1e6 }
	}
	return d
}

var (
	jsWS     = `[\x09-\x0d \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]`
	bearerRe = regexp.MustCompile(`^((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))` + jsWS + `+([^\n\r\x{2028}\x{2029}]+)$`)
	basicRe  = regexp.MustCompile(`^[bB][aA][sS][iI][cC]` + jsWS + `+([A-Za-z0-9+/=]+)$`)
)

// pathOnly is the path of a request target; an absolute http(s) target (any case: Go lowercases the scheme) is its
// WHATWG path, or, for a host WHATWG rejects but Go accepts, the text after the authority (never "/").
func pathOnly(url string) string {
	s := url
	if s == "" {
		s = "/"
	}
	var p string
	if hasPrefixFold(s, "http://") || hasPrefixFold(s, "https://") {
		if ps, err := whatwgPathSearch(s); err == nil {
			p = strings.SplitN(ps, "?", 2)[0]
		} else {
			p = afterAuthority(s)
		}
	} else {
		p = s
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			p = s[:i]
		}
	}
	if p == "" {
		return "/"
	}
	return p
}

// afterAuthority is the path of "scheme://authority/path?query#frag" as Go's URL parser reads it.
func afterAuthority(s string) string {
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	i := strings.IndexAny(s, "/?#")
	if i < 0 || s[i] != '/' {
		return "/"
	}
	s = s[i:]
	if j := strings.IndexAny(s, "?#"); j >= 0 {
		s = s[:j]
	}
	return s
}

// credential is the key in one credential header value: a bearer / token value, both halves of basic, or the value.
func credential(v string) []string {
	if v == "" || jsLen(v) > 4096 {
		return nil
	}
	if m := bearerRe.FindStringSubmatch(v); m != nil {
		return []string{jsTrim(m[2])}
	}
	if m := basicRe.FindStringSubmatch(v); m != nil {
		if t, err := atob(m[1]); err == nil {
			parts := strings.Split(t, ":")
			return []string{parts[0], strings.Join(parts[1:], ":")}
		}
		return nil
	}
	return []string{jsTrim(v)}
}

// headerValues is every value of name in h (as given, lower case, or canonical).
func headerValues(h http.Header, name string) []string {
	if h == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, k := range [3]string{name, strings.ToLower(name), http.CanonicalHeaderKey(name)} {
		if !seen[k] {
			seen[k] = true
			out = append(out, h[k]...)
		}
	}
	return out
}

// credentials: the keys in every credential header, read from the joined value (Headers) and from each raw value
// (RawHeaders): "X-Api-Key: <canary>" repeated with a second value is still the canary to r.Header.Get.
func (d *DecoyGuard) credentials(info Info) []string {
	var out []string
	for _, n := range d.cred {
		out = append(out, credential(headerOf(info.Headers, n))...)
		for _, v := range headerValues(info.RawHeaders, n) {
			out = append(out, credential(v)...)
		}
	}
	kept := out[:0]
	for _, x := range out {
		if x != "" {
			kept = append(kept, x)
		}
	}
	return kept
}

// Inspect reports a decoy touch in one request (a decoy route, or a canary key in a credential header), or nil.
func (d *DecoyGuard) Inspect(info Info) *DecoyHit {
	p := pathOnly(info.URL)
	r, ok := d.routes[p]
	if !ok && len(p) > 1 && strings.HasSuffix(p, "/") {
		r, ok = d.routes[p[:len(p)-1]]
	}
	if ok {
		return &DecoyHit{DecoyID: r, Kind: "route"}
	}
	if len(d.canaries) > 0 {
		for _, c := range d.credentials(info) {
			if id, ok := d.canaries[CanarySHA256(c)]; ok {
				return &DecoyHit{DecoyID: id, Kind: "canary"}
			}
		}
	}
	return nil
}

// IsBlocked reports whether Report blocked ip in this decoy guard (BlockSeconds).
func (d *DecoyGuard) IsBlocked(ip string) bool {
	k := sourceKey(ip)
	if k == "" || d.blockMs == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	until, ok := d.blocked[k]
	if !ok {
		return false
	}
	if until <= d.now() {
		delete(d.blocked, k)
		return false
	}
	return true
}

// Report records one touch: it blocks the source locally (BlockSeconds), keyed as Guard keys a source (an IPv6
// address by its /64). Nothing is sent: it returns 0. A full table drops expired blocks, then the ones that end
// soonest; it is never wiped (the JS client wipes it, which let a source with many addresses clear every block).
func (d *DecoyGuard) Report(decoyID string, info Info) int {
	k := sourceKey(info.IP)
	if k != "" && d.blockMs > 0 {
		d.mu.Lock()
		now := d.now()
		if _, ok := d.blocked[k]; !ok && len(d.blocked) >= spec.Decoys.BlockTableMax {
			d.evict(now)
		}
		d.blocked[k] = now + d.blockMs
		d.mu.Unlock()
	}
	return 0
}

// evict makes room in a full block table (d.mu held): expired blocks go first, else the one that ends soonest.
func (d *DecoyGuard) evict(now float64) {
	soonest, first := "", 0.0
	for k, u := range d.blocked {
		if u <= now {
			delete(d.blocked, k)
			continue
		}
		if soonest == "" || u < first {
			soonest, first = k, u
		}
	}
	if len(d.blocked) >= spec.Decoys.BlockTableMax && soonest != "" {
		delete(d.blocked, soonest)
	}
}

// RecordRead: call it when your code reads a row; true (and a touch) when ref is one of your honey records.
func (d *DecoyGuard) RecordRead(ref string, info Info) bool {
	id, ok := d.records[ref]
	if !ok || id == "" {
		return false
	}
	d.Report(id, info)
	return true
}
