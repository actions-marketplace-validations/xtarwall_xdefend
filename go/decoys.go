package xdefend

// The XDefend decoy guard, ported from client.js (as the Python port has it): decoy routes, canary keys and honey
// records, local-only. A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request
// presenting one of YOUR canary keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls
// RecordRead(ref, info) when it reads one of YOUR honey records. Pass the decoy guard as Options.Decoys and the live
// guard answers decoy touches and (in block mode) blocks the source for BlockSeconds. Nothing is ever sent anywhere.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// DecoyRoute is a path no real user ever visits.
type DecoyRoute struct{ DecoyID, Path string }

// Canary is a planted key, given as the sha256 hex of its value (CanarySHA256), never the value itself. Location
// (optional, nil = none) is where it was planted, one of CanaryLocations (LocationOf("env_file")); anything else,
// "" included, is refused when the decoy guard is built. MintCanaries fills it.
type Canary struct {
	DecoyID, SHA256 string
	Location        *string
}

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

// DecoyHit is a decoy touch: Kind is "route" or "canary". Location: where the canary was planted, only when one was
// configured ("" otherwise, and always "" for a route). Header / Scheme (a canary only, "" for a route): the lowercase
// configured header name that presented the canary and how ("bearer", "token", "basic" or "plain"), as client.js
// inspect() reports them. When a request presents several canaries, the strongest match is reported (presentationRank).
type DecoyHit struct {
	DecoyID, Kind string
	Location      string
	Header        string
	Scheme        string
	// basic: the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)
	basic bool
}

// DecoyGuard holds your decoys. Safe for concurrent use.
type DecoyGuard struct {
	routes   map[string]string
	canon    map[string]string // the routes by their canonical spelling (XD042, canonicalDecoyPath)
	canaries map[string]canaryEntry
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

// NewDecoys returns a decoy guard. It panics on a config error (a canary location not on CanaryLocations, or one
// sha256 given two different locations), so a typo stops the app at start-up; NewDecoysChecked returns the error.
func NewDecoys(o DecoyOptions) *DecoyGuard {
	d, err := NewDecoysChecked(o)
	if err != nil {
		panic(err.Error())
	}
	return d
}

// NewDecoysChecked is NewDecoys returning a config error instead of panicking.
func NewDecoysChecked(o DecoyOptions) (*DecoyGuard, error) {
	d := &DecoyGuard{routes: map[string]string{}, canaries: map[string]canaryEntry{}, records: map[string]string{}, blocked: map[string]float64{}, now: o.Now}
	d.canon = map[string]string{}
	for _, r := range o.Routes {
		if err := refuseNonCanonicalRoute(r.Path); err != nil {
			return nil, err
		}
	}
	for _, r := range o.Routes {
		d.routes[r.Path] = r.DecoyID
		d.canon[canonicalDecoyPath(r.Path)] = r.DecoyID
	}
	if err := d.addCanaries(o.Canaries); err != nil {
		return nil, err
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
	return d, nil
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
	if isAbsoluteTarget(s) {
		p = absolutePathSearch(s)
		if i := strings.IndexAny(p, "?#"); i >= 0 {
			p = p[:i]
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

// credential is the key in one credential header value: a bearer / token value, both halves of basic, or the value;
// basic = it came in HTTP Basic credentials; scheme = how it was presented ("bearer" | "token" | "basic" | "plain",
// from the same match that yields the key, as client.js credentialsOf).
func credential(v string) (keys []string, basic bool, scheme string) {
	if v == "" || jsLen(v) > 4096 {
		return nil, false, ""
	}
	if m := bearerRe.FindStringSubmatch(v); m != nil {
		return []string{jsTrim(m[2])}, false, asciiLowerStr(m[1])
	}
	if m := basicRe.FindStringSubmatch(v); m != nil {
		if t, err := atob(m[1]); err == nil {
			parts := strings.Split(t, ":")
			return []string{parts[0], strings.Join(parts[1:], ":")}, true, "basic"
		}
		return nil, false, ""
	}
	return []string{jsTrim(v)}, false, "plain"
}

// asciiLowerStr folds ASCII A-Z only (client.js asciiLower; strings.ToLower would also fold the Kelvin sign and others).
func asciiLowerStr(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// browserSendable: headers a cross-site page can make a browser send without a preflight the app allows (cookies, the
// CORS-safelisted request headers), client.js BROWSER_SENDABLE.
var browserSendable = map[string]bool{"cookie": true, "accept": true, "accept-language": true, "content-language": true, "content-type": true}

// presentationRank is how strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a
// browser cannot send on its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie /
// CORS-safelisted header. The lowest rank wins; a tie keeps the first match in CredentialHeaders order.
func presentationRank(scheme, header string) int {
	if scheme == "basic" {
		return 1
	}
	if browserSendable[header] {
		return 2
	}
	return 0
}

type cred struct {
	key    string
	basic  bool
	header string // the configured header name, ASCII-lowercased
	scheme string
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
func (d *DecoyGuard) credentials(info Info) []cred {
	var out []cred
	add := func(v, header string) {
		keys, basic, scheme := credential(v)
		for _, k := range keys {
			if k != "" {
				out = append(out, cred{k, basic, header, scheme})
			}
		}
	}
	for _, n := range d.cred {
		h := asciiLowerStr(n)
		add(headerOf(info.Headers, n), h)
		for _, v := range headerValues(info.RawHeaders, n) {
			add(v, h)
		}
	}
	return out
}

// Inspect reports a decoy touch in one request (a decoy route, or a canary key in a credential header), or nil.
func (d *DecoyGuard) Inspect(info Info) *DecoyHit {
	p := pathOnly(info.URL)
	r, ok := d.routes[p]
	if !ok && len(p) > 1 && strings.HasSuffix(p, "/") {
		r, ok = d.routes[p[:len(p)-1]]
	}
	// each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
	if c := cutRawParams(p); !ok && c != p {
		r, ok = d.routes[c]
		if !ok && len(c) > 1 && strings.HasSuffix(c, "/") {
			r, ok = d.routes[c[:len(c)-1]]
		}
	}
	// the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
	if !ok {
		k := canonicalDecoyPath(p)
		r, ok = d.canon[k]
		if !ok && len(k) > 1 && strings.HasSuffix(k, "/") {
			r, ok = d.canon[k[:len(k)-1]]
		}
	}
	if ok {
		return &DecoyHit{DecoyID: r, Kind: "route"}
	}
	if len(d.canaries) > 0 {
		// every presented credential is checked and the strongest match is reported (presentationRank), so a canary also
		// sent in a header a browser cannot send on its own (x-api-key, Bearer) is never reported as its cookie / Basic copy
		var best *DecoyHit
		bestRank := 3
		for _, c := range d.credentials(info) {
			if m, ok := d.canaries[CanarySHA256(c.key)]; ok {
				if rank := presentationRank(c.scheme, c.header); rank < bestRank {
					// Location only when one was configured: an existing config (no location) gets exactly today's hit
					best = &DecoyHit{DecoyID: m.id, Kind: "canary", Location: m.location, Header: c.header, Scheme: c.scheme, basic: c.basic}
					bestRank = rank
				}
			}
		}
		if best != nil {
			return best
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

// RecordOf returns the decoy id of a honey record ("" when ref is not one); it records nothing (Guard.HoneyRead uses it).
func (d *DecoyGuard) RecordOf(ref string) string { return d.records[ref] }

// RecordRead: call it when your code reads a row; true (and a touch) when ref is one of your honey records.
func (d *DecoyGuard) RecordRead(ref string, info Info) bool {
	id, ok := d.records[ref]
	if !ok || id == "" {
		return false
	}
	d.Report(id, info)
	return true
}

// canonicalDecoyPath is XD042's ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path
// canonical form", replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the
// first RAW ';' (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "."
// segments, ".." pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "."
// or "..". %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
// refuseNonCanonicalRoute (XD042B): a decoy route whose canonical form is not the route itself is refused at config
// time: the canonical lookup would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule
// and message in all 8 ports and the front door (conformance/decoy-path-cases.json routeChecks).
func refuseNonCanonicalRoute(r string) error {
	// XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
	if r == "/" {
		return errors.New(`decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old"`)
	}
	if c := canonicalDecoyPath(r); c != r {
		return fmt.Errorf("decoy guard: route %s is not a plain path: it resolves to %s (dot segments, ';' parameters, repeated '/' and %%XX of unreserved characters are resolved before matching), so requests to %s would be trapped; configure the resolved path itself", jsonStringify(r), jsonStringify(c), jsonStringify(c))
	}
	return nil
}

func canonicalDecoyPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return p
	}
	out := []string{}
	trailing := false
	for _, raw := range strings.Split(p, "/")[1:] {
		if i := strings.IndexByte(raw, ';'); i >= 0 {
			raw = raw[:i]
		}
		seg := decodeUnreservedEscapes(raw)
		switch seg {
		case "", ".":
			trailing = true
			continue
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			trailing = true
			continue
		}
		out = append(out, seg)
		trailing = false
	}
	c := "/" + strings.Join(out, "/")
	if trailing && len(out) > 0 {
		c += "/"
	}
	return c
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func decodeUnreservedEscapes(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			h, l := unhex(s[i+1]), unhex(s[i+2])
			if h >= 0 && l >= 0 {
				v := byte(h<<4 | l)
				if (v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9') || v == '-' || v == '.' || v == '_' || v == '~' {
					b.WriteByte(v)
				} else {
					b.WriteString(s[i : i+3])
				}
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
