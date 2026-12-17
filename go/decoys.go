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

func pathOnly(url string) string {
	s := url
	if s == "" {
		s = "/"
	}
	var p string
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if ps, err := whatwgPathSearch(s); err == nil {
			p = strings.SplitN(ps, "?", 2)[0]
		} else {
			p = "/"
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

func (d *DecoyGuard) credentials(info Info) []string {
	var out []string
	for _, n := range d.cred {
		v := headerOf(info.Headers, n)
		if v == "" || jsLen(v) > 4096 {
			continue
		}
		if m := bearerRe.FindStringSubmatch(v); m != nil {
			out = append(out, jsTrim(m[2]))
			continue
		}
		if m := basicRe.FindStringSubmatch(v); m != nil {
			if t, err := atob(m[1]); err == nil {
				parts := strings.Split(t, ":")
				out = append(out, parts[0], strings.Join(parts[1:], ":"))
			}
			continue
		}
		out = append(out, jsTrim(v))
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
	if ip == "" || d.blockMs == 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	until, ok := d.blocked[ip]
	if !ok {
		return false
	}
	if until <= d.now() {
		delete(d.blocked, ip)
		return false
	}
	return true
}

// Report records one touch: it blocks the source locally (BlockSeconds). Nothing is sent: it returns 0.
func (d *DecoyGuard) Report(decoyID string, info Info) int {
	if info.IP != "" && d.blockMs > 0 {
		d.mu.Lock()
		if len(d.blocked) > spec.Decoys.BlockTableMax {
			d.blocked = map[string]float64{}
		}
		d.blocked[info.IP] = d.now() + d.blockMs
		d.mu.Unlock()
	}
	return 0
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
