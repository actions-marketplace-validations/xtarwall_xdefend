package xdefend

import (
	"strings"
	"unicode"
)

// ---- the slam DENY comparison: a superset of the one canonical form (XD031; guard.js slamReadings / slamFolds) ------
// CanonPath / SlamPath stay the ONE form every port reports. The deny check is wider on purpose, so an app that routes
// a path another plausible way can never reach a slammed route by that reading (a slam only ever denies more). A
// request is denied when ANY of its readings, under ANY of the folds, equals the slam's path under the same fold (each
// fold applied to both sides; case-sensitive slams compare the case-preserved forms only).
// Readings (case preserved): R1 = CanonPath (';params' stripped BEFORE dots resolve); R2 = dots resolved with ';params'
// KEPT as part of the segment, then params stripped from the surviving segments and empty ones dropped.
// Folds: F1 = JS toLowerCase (jsLower, the canonical form); F2 = each code point lowercased on its own (strings.ToLower);
// F3 = each code point upper- then lowercased on its own (unicode.ToUpper then unicode.ToLower: equal for every pair
// strings.EqualFold equates). Full case folding (ß = ss) is not compared: neither JS nor Go has it built in.

// jsSpace is the character class JS \s matches (RE2's \s is ASCII only), for a regexp class body.
const jsSpace = `\t\n\v\f\r \x{00A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}`

// slamFolds: the folded forms of a case-preserved canonical path: [F1, F2, F3] (case-insensitive) or [p].
func slamFolds(p string, caseSensitive bool) []string {
	if caseSensitive {
		return []string{p}
	}
	if isASCII(p) {
		l := strings.ToLower(p)
		return []string{l, l, l}
	}
	return []string{jsLower(p), strings.ToLower(p), strings.Map(func(r rune) rune { return unicode.ToLower(unicode.ToUpper(r)) }, p)}
}

// slamReadings: the case-preserved readings (R1, R2) of an already percent-decoded request path.
func slamReadings(p string) []string {
	r1 := CanonPath(p, true)
	kept := []string{}
	for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
			continue
		}
		kept = append(kept, seg)
	}
	segs := []string{}
	for _, seg := range kept {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	r2 := "/" + strings.Join(segs, "/")
	if r1 == r2 {
		return []string{r1}
	}
	return []string{r1, r2}
}

// slamRequestForms: every reading of a request path under every fold, computed ONCE per request.
func slamRequestForms(p string, caseSensitive bool) [][]string {
	rd := slamReadings(p)
	out := make([][]string, len(rd))
	for i, r := range rd {
		out[i] = slamFolds(r, caseSensitive)
	}
	return out
}

// slamFoldHit: whether a request (its readings x folds) reaches a slam's path under the same fold.
func slamFoldHit(forms [][]string, s *SlamEntry) bool {
	for _, f := range forms {
		for i := range f {
			if i < len(s.folds) && f[i] == s.folds[i] {
				return true
			}
		}
	}
	return false
}

// slamUnreadable: a raw request target a slam cannot read whole: a raw '#' anywhere (servers differ on where the path
// ends), or a raw path (absolute form handled, query removed, before decoding) longer than the path cap the rules read
// (UTF-16 units, as JS counts). While any slam is active such a request is refused, never matched on a cut path.
func slamUnreadable(url string) bool {
	if strings.IndexByte(url, '#') >= 0 {
		return true
	}
	raw := url
	if isAbsoluteTarget(raw) {
		raw = absolutePathSearch(raw)
	}
	if q := strings.IndexByte(raw, '?'); q >= 0 {
		raw = raw[:q]
	}
	return jsLen(raw) > spec.Constants.PathMax
}

// slamQueryLong: a raw query (absolute form handled, before decoding) longer than the query cap the rules read (UTF-16
// units, as JS counts). While a slammed RULE covers the request it is refused, never matched on a cut query.
func slamQueryLong(url string) bool {
	raw := url
	if raw == "" {
		raw = "/"
	}
	if isAbsoluteTarget(raw) {
		raw = absolutePathSearch(raw)
	}
	if h := strings.IndexByte(raw, '#'); h >= 0 {
		raw = raw[:h]
	}
	q := strings.IndexByte(raw, '?')
	return q >= 0 && jsLen(raw[q+1:]) > spec.Constants.QueryMax
}

// slamAbsoluteSplit: an absolute-form target a path slam cannot read one way (guard.js slamAbsoluteSplit): an empty
// authority ("http:///admin": WHATWG takes "admin" as the host, net/http routes "/admin"), a '\' in the authority, or a
// WHATWG path that differs from the raw text after the authority (each percent-decoded once, then CanonPath with case
// kept). A target the WHATWG parser rejects is read by its raw text alone, so it cannot disagree.
func slamAbsoluteSplit(url string) bool {
	if !isAbsoluteTarget(url) {
		return false
	}
	rest := url[strings.Index(url, "://")+3:]
	ai := strings.IndexAny(rest, "/?#")
	auth := rest
	if ai >= 0 {
		auth = rest[:ai]
	}
	if auth == "" || strings.IndexByte(auth, '\\') >= 0 {
		return true
	}
	after := "/"
	if ai >= 0 {
		if rest[ai] == '/' {
			after = rest[ai:]
		} else {
			after = "/" + rest[ai:]
		}
	}
	w, err := whatwgPathSearch(url)
	if err != nil {
		return false
	}
	read := func(s string) string {
		if q := strings.IndexAny(s, "?#"); q >= 0 {
			s = s[:q]
		}
		return CanonPath(lenientDecode(s), true)
	}
	return read(w) != read(after)
}

// slamBodyRules: the rules that read the request body (rules.json "procedure" names the body): a slam on one of them
// applies the block-mode body refusals in observe mode too (a body it could not read whole is refused).
var slamBodyRules = []string{"ssrf.metadata-host", "money.negative-amount"}
