package xdefend

// IPv4 / IPv6 parsing (rules.js parseV4, parseV6), the metadata-host checks, and the WHATWG URL host parser (what
// new URL("http://" + authority + "/").hostname gives, or a failure where it throws). Host mapping: UTS 46 as the
// Python port approximates it (NFKC, lower case, NFKC), from the generated idna_table.go.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

type runeRange struct{ lo, hi rune }

func inRanges(t []runeRange, r rune) bool {
	i := sort.Search(len(t), func(i int) bool { return t[i].hi >= r })
	return i < len(t) && t[i].lo <= r
}

func allIn(s string, set string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(set, s[i]) < 0 {
			return false
		}
	}
	return true
}

const decDigits = "0123456789"
const hexDigitsAll = "0123456789abcdefABCDEF"

// parseV4 reads IPv4 the way URL parsers and inet_aton do; the 32-bit value or -1.
func parseV4(s string) int64 {
	s = strings.TrimSuffix(s, ".")
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return -1
	}
	n := make([]int64, 0, 4)
	for _, p := range parts {
		switch {
		case len(p) >= 2 && len(p) <= 10 && (p[:2] == "0x" || p[:2] == "0X") && allIn(p[2:], hexDigitsAll):
			if len(p) > 2 {
				v, _ := strconv.ParseInt(p[2:], 16, 64)
				n = append(n, v)
			} else {
				n = append(n, 0)
			}
		case len(p) >= 2 && len(p) <= 12 && p[0] == '0' && allIn(p[1:], "01234567"):
			v, _ := strconv.ParseInt(p, 8, 64)
			n = append(n, v)
		case p == "0" || (len(p) >= 1 && len(p) <= 10 && p[0] >= '1' && p[0] <= '9' && allIn(p, decDigits)):
			v, _ := strconv.ParseInt(p, 10, 64)
			n = append(n, v)
		default:
			return -1
		}
	}
	last := n[len(n)-1]
	n = n[:len(n)-1]
	for _, x := range n {
		if x > 255 {
			return -1
		}
	}
	if last >= int64(1)<<(8*(4-len(n))) {
		return -1
	}
	var sum int64
	for i, x := range n {
		sum += x << (8 * (3 - i))
	}
	return sum + last
}

var v4TailRe = regexp.MustCompile(`:([0-9]{1,3}(?:\.[0-9]{1,3}){3})$`)

func isHexGroup(g string) bool { return len(g) >= 1 && len(g) <= 4 && allIn(g, hexDigitsAll) }

func splitNonEmpty(s, sep string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, sep)
}

// parseV6 reads an IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or nil.
func parseV6(s string) []int {
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) >= 2 {
		s = s[1 : len(s)-1]
	}
	if z := strings.IndexByte(s, '%'); z >= 0 {
		s = s[:z]
	}
	if jsLen(s) > 45 || strings.IndexByte(s, ':') < 0 {
		return nil
	}
	if d := v4TailRe.FindStringSubmatchIndex(s); d != nil {
		o := strings.Split(s[d[2]:d[3]], ".")
		var v [4]int
		for i, x := range o {
			v[i], _ = strconv.Atoi(x)
			if v[i] > 255 {
				return nil
			}
		}
		s = s[:d[0]+1] + strconv.FormatInt(int64(v[0]<<8|v[1]), 16) + ":" + strconv.FormatInt(int64(v[2]<<8|v[3]), 16)
	}
	halves := strings.Split(s, "::")
	if len(halves) > 2 {
		return nil
	}
	head := splitNonEmpty(halves[0], ":")
	var groups []string
	if len(halves) == 2 {
		rest := splitNonEmpty(halves[1], ":")
		if len(head)+len(rest) > 7 {
			return nil
		}
		groups = append(groups, head...)
		for i := 0; i < 8-len(head)-len(rest); i++ {
			groups = append(groups, "0")
		}
		groups = append(groups, rest...)
	} else {
		groups = head
	}
	if len(groups) != 8 {
		return nil
	}
	out := make([]int, 8)
	for i, g := range groups {
		if !isHexGroup(g) {
			return nil
		}
		v, _ := strconv.ParseInt(g, 16, 32)
		out[i] = int(v)
	}
	return out
}

func eqInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var (
	metadataNames  map[string]bool
	metadataV4     map[int64]bool
	linkLocalBase  int64
	linkLocalSize  int64
	metadataV6     []int
	metadataV6Net  []int
	metadataV6Bits int
)

// hostIgnored: the code points a URL host drops (constants.hostIgnored: what Node 24's URL parser maps to nothing).
var hostIgnored []runeRange

// stripHostIgnored is s without the hostIgnored code points (rules.js HOST_IGNORED_RE).
func stripHostIgnored(s string) string {
	if isASCII(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if inRanges(hostIgnored, r) {
			return -1
		}
		return r
	}, s)
}

func initHosts() {
	c := spec.Constants
	hostIgnored = hostIgnored[:0]
	for _, r := range c.HostIgnored {
		hostIgnored = append(hostIgnored, runeRange{r[0], r[1]})
	}
	sort.Slice(hostIgnored, func(a, b int) bool { return hostIgnored[a].lo < hostIgnored[b].lo })
	metadataNames = map[string]bool{}
	for _, n := range c.MetadataNames {
		metadataNames[n] = true
	}
	metadataV4 = map[int64]bool{}
	for _, a := range c.MetadataV4 {
		metadataV4[parseV4(a)] = true
	}
	ab := strings.SplitN(c.LinkLocalV4, "/", 2)
	bits, _ := strconv.Atoi(ab[1])
	linkLocalBase, linkLocalSize = parseV4(ab[0]), int64(1)<<(32-bits)
	metadataV6 = parseV6(c.MetadataV6)
	nb := strings.SplitN(c.MetadataV6Net, "/", 2)
	metadataV6Net = parseV6(nb[0])
	metadataV6Bits, _ = strconv.Atoi(nb[1])
}

func linkLocalV4(v int64) bool { return v >= linkLocalBase && v < linkLocalBase+linkLocalSize }

func v4Hit(v int64) bool { return v >= 0 && (linkLocalV4(v) || metadataV4[v]) }

func embeddedV4(g []int) int64 {
	zero := func(a, b int) bool {
		for _, x := range g[a:b] {
			if x != 0 {
				return false
			}
		}
		return true
	}
	v4 := int64(g[6])*65536 + int64(g[7])
	switch {
	case zero(0, 5) && g[5] == 0xFFFF:
		return v4
	case zero(0, 4) && g[4] == 0xFFFF && g[5] == 0:
		return v4
	case zero(0, 6):
		return v4
	case g[0] == 0x64 && g[1] == 0xFF9B && zero(2, 6):
		return v4
	}
	return -1
}

func inV6Net(g []int) bool {
	for bit := 0; bit < metadataV6Bits; bit += 16 {
		take, i := metadataV6Bits-bit, bit/16
		if take > 16 {
			take = 16
		}
		mask := (0xFFFF << (16 - take)) & 0xFFFF
		if g[i]&mask != metadataV6Net[i]&mask {
			return false
		}
	}
	return true
}

func hostHit(h string) bool {
	if metadataNames[h] {
		return true
	}
	if strings.HasPrefix(h, "[") {
		g := parseV6(h)
		if g == nil {
			return false
		}
		if inV6Net(g) {
			return true
		}
		return v4Hit(embeddedV4(g))
	}
	return v4Hit(parseV4(h))
}

func atoi(s string) int {
	v, _ := strconv.Atoi(s)
	return v
}

func isDecOctet(s string) bool {
	return s == "0" || (len(s) >= 1 && len(s) <= 3 && s[0] >= '1' && s[0] <= '9' && allIn(s, decDigits))
}

func embeddedHit(h string) bool {
	if h == "" || strings.HasPrefix(h, "[") {
		return false
	}
	labels := splitAny(h, ".-")
	run := 0
	for i, lab := range labels {
		if isDecOctet(lab) && atoi(lab) <= 255 {
			run++
		} else {
			run = 0
		}
		if run >= 4 {
			a, b, c, d := atoi(labels[i-3]), atoi(labels[i-2]), atoi(labels[i-1]), atoi(lab)
			if v4Hit(((int64(a)*256+int64(b))*256+int64(c))*256 + int64(d)) {
				return true
			}
		}
	}
	for _, label := range strings.Split(h, ".") {
		if jsLen(label) > 45 || (!strings.Contains(label, "--") && len(strings.Split(label, "-")) < 8) {
			continue
		}
		if label == "" || !allIn(label, "0123456789abcdef-") {
			continue
		}
		g := parseV6(strings.ReplaceAll(label, "-", ":"))
		if g == nil {
			continue
		}
		if inV6Net(g) || v4Hit(embeddedV4(g)) {
			return true
		}
	}
	return false
}

// splitAny splits s at every byte in seps (as JS split(/[.-]/)).
func splitAny(s, seps string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(seps, s[i]) >= 0 {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

var portEndRe = regexp.MustCompile(`:[0-9]{1,5}$`)

func bareHit(u string) bool {
	if pat.metadataNameText.MatchString(u) || pat.metadataLiteral.MatchString(u) {
		return true
	}
	for _, m := range pat.ipToken.FindAllStringIndex(u, -1) {
		t := u[m[0]:m[1]]
		if strings.IndexAny(t, decDigits) < 0 {
			continue
		}
		if strings.HasPrefix(t, "[") {
			if e := strings.IndexByte(t, ']'); e > 0 {
				t = t[1:e]
			} else {
				t = t[1:]
			}
		}
		if strings.Count(t, ":") >= 2 {
			g := parseV6(t)
			if g == nil {
				continue
			}
			if eqInts(g, metadataV6) {
				return true
			}
			if v4 := embeddedV4(g); v4 >= 0 && metadataV4[v4] {
				return true
			}
			continue
		}
		t = strings.TrimLeft(t, ":.")
		if loc := portEndRe.FindStringIndex(t); loc != nil {
			t = t[:loc[0]]
		}
		if strings.IndexByte(t, ':') >= 0 || (strings.IndexByte(t, '.') < 0 && !(len(t) >= 2 && strings.ToLower(t[:2]) == "0x")) {
			continue
		}
		if v4 := parseV4(t); v4 >= 0 && metadataV4[v4] {
			return true
		}
	}
	return false
}

// ---- the WHATWG URL host parser --------------------------------------------------------------------------------------

const forbiddenDomain = " #%/:<>?@[\\]^|\x7f"

// mapHost is the UTS 46 mapping as the Python port applies it: hostIgnored code points dropped, NFKC + lower case per code
// point (idnaMap), the ideographic and fullwidth full stops as '.'. NFKC composition across code points is not done
// (a composed result is never ASCII, so it can never make an IP address or a metadata name).
func mapHost(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r < 0x80:
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		case inRanges(hostIgnored, r):
			continue
		}
		m, ok := idnaMap[r]
		if !ok {
			m = string(r)
		}
		for _, x := range m {
			if x == 0x3002 || x == 0xFF0E || x == 0xFF61 {
				x = '.'
			}
			b.WriteRune(x)
		}
	}
	return b.String()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func domainToASCII(domain string) (string, bool) {
	s := mapHost(domain)
	labels := strings.Split(s, ".")
	out := make([]string, 0, len(labels))
	for _, label := range labels {
		if isASCII(label) {
			out = append(out, label) // an xn-- label passes as is (Node's URL parser does not decode it to check)
			continue
		}
		rs := []rune(label)
		for _, r := range rs {
			if r > 0x7F && inRanges(idnaBad, r) {
				return "", false
			}
		}
		if inRanges(idnaMarks, rs[0]) {
			return "", false
		}
		p, ok := punycodeEncode(rs)
		if !ok {
			return "", false
		}
		out = append(out, "xn--"+p)
	}
	return strings.Join(out, "."), true
}

// punycodeEncode is RFC 3492 encoding (the Python "punycode" codec).
func punycodeEncode(input []rune) (string, bool) {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	var out []byte
	for _, r := range input {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(128), 0, 72
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	for h < len(input) {
		m := rune(0x7FFFFFFF)
		for _, r := range input {
			if r >= n && r < m {
				m = r
			}
		}
		if int64(m-n)*int64(h+1) > int64(1<<30) {
			return "", false
		}
		delta += int(m-n) * (h + 1)
		n = m
		for _, r := range input {
			if r < n {
				delta++
			}
			if r == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, digit(q))
				bias = adapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), true
}

func endsInNumber(s string) bool {
	parts := strings.Split(s, ".")
	if parts[len(parts)-1] == "" {
		if len(parts) == 1 {
			return false
		}
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last != "" && allIn(last, decDigits) {
		return true
	}
	return len(last) >= 2 && (last[:2] == "0x" || last[:2] == "0X") && allIn(last[2:], hexDigitsAll)
}

func whatwgV4(s string) (int64, bool) {
	parts := strings.Split(s, ".")
	if parts[len(parts)-1] == "" && len(parts) > 1 {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return 0, false
	}
	nums := make([]int64, 0, 4)
	for _, p := range parts {
		if p == "" {
			return 0, false
		}
		r, set := 10, decDigits
		if len(p) >= 2 && (p[:2] == "0x" || p[:2] == "0X") {
			p, r, set = p[2:], 16, hexDigitsAll
		} else if len(p) >= 2 && p[0] == '0' {
			p, r, set = p[1:], 8, "01234567"
		}
		if p == "" {
			nums = append(nums, 0)
			continue
		}
		if !allIn(p, set) {
			return 0, false
		}
		v, err := strconv.ParseUint(p, r, 64)
		if err != nil || v > 1<<40 {
			v = 1 << 40 // too large for any part: fails below
		}
		nums = append(nums, int64(v))
	}
	for _, x := range nums[:len(nums)-1] {
		if x > 255 {
			return 0, false
		}
	}
	if nums[len(nums)-1] >= int64(1)<<(8*(5-len(nums))) {
		return 0, false
	}
	var sum int64
	for i, x := range nums[:len(nums)-1] {
		sum += x << (8 * (3 - i))
	}
	return sum + nums[len(nums)-1], true
}

// whatwgV6 is the WHATWG IPv6 parser: 8 numbers, or false.
func whatwgV6(s string) ([8]int, bool) {
	var a [8]int
	piece, compress, i, n := 0, -1, 0, len(s)
	isH := func(c byte) bool { return isHex(c) }
	if i < n && s[i] == ':' {
		if i+1 >= n || s[i+1] != ':' {
			return a, false
		}
		i += 2
		piece++
		compress = piece
	}
	for i < n {
		if piece == 8 {
			return a, false
		}
		if s[i] == ':' {
			if compress >= 0 {
				return a, false
			}
			i++
			piece++
			compress = piece
			continue
		}
		value, length := 0, 0
		for length < 4 && i < n && isH(s[i]) {
			value = value*16 + int(hexVal(s[i]))
			i++
			length++
		}
		if i < n && s[i] == '.' {
			if length == 0 {
				return a, false
			}
			i -= length
			if piece > 6 {
				return a, false
			}
			seen := 0
			for i < n {
				v4 := -1
				if seen > 0 {
					if s[i] == '.' && seen < 4 {
						i++
					} else {
						return a, false
					}
				}
				if i >= n || s[i] < '0' || s[i] > '9' {
					return a, false
				}
				for i < n && s[i] >= '0' && s[i] <= '9' {
					num := int(s[i] - '0')
					switch {
					case v4 < 0:
						v4 = num
					case v4 == 0:
						return a, false
					default:
						v4 = v4*10 + num
					}
					if v4 > 255 {
						return a, false
					}
					i++
				}
				a[piece] = a[piece]*0x100 + v4
				seen++
				if seen == 2 || seen == 4 {
					piece++
				}
			}
			if seen != 4 {
				return a, false
			}
			break
		} else if i < n && s[i] == ':' {
			i++
			if i >= n {
				return a, false
			}
		} else if i < n {
			return a, false
		}
		a[piece] = value
		piece++
	}
	if compress >= 0 {
		swaps := piece - compress
		piece = 7
		for piece != 0 && swaps > 0 {
			a[piece], a[compress+swaps-1] = a[compress+swaps-1], a[piece]
			piece--
			swaps--
		}
	} else if piece != 8 {
		return a, false
	}
	return a, true
}

func serializeV6(a [8]int) string {
	best, bestLen, cur, curLen := -1, 1, -1, 0
	for i := 0; i <= 8; i++ {
		if i < 8 && a[i] == 0 {
			if cur < 0 {
				cur, curLen = i, 0
			}
			curLen++
		} else {
			if cur >= 0 && curLen > bestLen {
				best, bestLen = cur, curLen
			}
			cur = -1
		}
	}
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < 8; {
		if i == best {
			if i == 0 {
				b.WriteString("::")
			} else {
				b.WriteString(":")
			}
			i += bestLen
			continue
		}
		b.WriteString(strconv.FormatInt(int64(a[i]), 16))
		if i < 7 {
			b.WriteByte(':')
		}
		i++
	}
	b.WriteByte(']')
	return b.String()
}

// percentDecodeUTF8 is the WHATWG percent-decode of s's bytes, then UTF-8 decode (without BOM) with replacement.
func percentDecodeUTF8(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out = append(out, hexVal(s[i+1])<<4|hexVal(s[i+2]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return utf8Decode(out, false)
}

// whatwgHost is the host part of an authority (no user-info, no port) as WHATWG serializes it; false on failure.
func whatwgHost(host string) (string, bool) {
	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") || len(host) < 2 {
			return "", false
		}
		a, ok := whatwgV6(host[1 : len(host)-1])
		if !ok {
			return "", false
		}
		return serializeV6(a), true
	}
	if host == "" {
		return "", false
	}
	ascii, ok := domainToASCII(percentDecodeUTF8(host))
	if !ok || ascii == "" {
		return "", false
	}
	for i := 0; i < len(ascii); i++ {
		if ascii[i] < 0x20 || strings.IndexByte(forbiddenDomain, ascii[i]) >= 0 {
			return "", false
		}
	}
	if endsInNumber(ascii) {
		v, ok := whatwgV4(ascii)
		if !ok {
			return "", false
		}
		return strconv.FormatInt(v>>24&255, 10) + "." + strconv.FormatInt(v>>16&255, 10) + "." +
			strconv.FormatInt(v>>8&255, 10) + "." + strconv.FormatInt(v&255, 10), true
	}
	return ascii, true
}

// whatwgAuthorityHost is new URL("http://" + authority + "/").hostname, or false where it throws.
func whatwgAuthorityHost(authority string) (string, bool) {
	rest := authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		rest = authority[at+1:]
		if rest == "" {
			return "", false
		}
	}
	inside, cut := false, len(rest)
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '[':
			inside = true
		case ']':
			inside = false
		case ':':
			if !inside {
				cut = i
			}
		}
		if cut != len(rest) {
			break
		}
	}
	host, port := rest[:cut], ""
	if cut < len(rest) {
		port = rest[cut+1:]
	}
	if host == "" {
		return "", false
	}
	if port != "" {
		if !allIn(port, decDigits) {
			return "", false
		}
		p := strings.TrimLeft(port, "0")
		if len(p) > 5 {
			return "", false
		}
		if v, _ := strconv.Atoi("0" + p); v > 65535 {
			return "", false
		}
	}
	return whatwgHost(host)
}

// ---- absolute URLs in Info.URL: what new URL(raw).pathname + .search give --------------------------------------------

const pathEncodeSet = " \"#<>?`{}"
const queryEncodeSet = " \"#<>'"

func pctEncode(s, extra string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r > 0x7E || (r < 0x80 && strings.IndexByte(extra, byte(r)) >= 0) {
			var buf [4]byte
			n := utf8.EncodeRune(buf[:], r)
			for _, c := range buf[:n] {
				b.WriteByte('%')
				b.WriteByte("0123456789ABCDEF"[c>>4])
				b.WriteByte("0123456789ABCDEF"[c&15])
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hasPrefixFold: s starts with the lower-case ASCII prefix p, ignoring ASCII case only.
func hasPrefixFold(s, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != p[i] {
			return false
		}
	}
	return true
}

var errNotHTTP = errorString("not an http(s) URL")

type errorString string

func (e errorString) Error() string { return string(e) }

// whatwgPathSearch is pathname + search of an http(s) URL; an error where new URL(raw) throws.
func whatwgPathSearch(raw string) (string, error) {
	s := strings.TrimFunc(raw, func(r rune) bool { return r <= 0x20 })
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	switch {
	case hasPrefixFold(s, "http:"):
		s = s[5:]
	case hasPrefixFold(s, "https:"):
		s = s[6:]
	default:
		return "", errNotHTTP
	}
	s = strings.TrimLeft(s, "/\\")
	end := strings.IndexAny(s, "/\\?#")
	if end < 0 {
		end = len(s)
	}
	if _, ok := whatwgAuthorityHost(s[:end]); !ok {
		return "", errorString("bad host")
	}
	s = s[end:]
	if h := strings.IndexByte(s, '#'); h >= 0 {
		s = s[:h]
	}
	pathStr, query, hasQuery := s, "", false
	if q := strings.IndexByte(s, '?'); q >= 0 {
		pathStr, query, hasQuery = s[:q], s[q+1:], true
	}
	if strings.HasPrefix(pathStr, "/") || strings.HasPrefix(pathStr, "\\") {
		pathStr = pathStr[1:]
	}
	pieces := splitAny(pathStr, "/\\")
	var path []string
	for k, piece := range pieces {
		last := k == len(pieces)-1
		switch strings.ToLower(piece) {
		case "..", ".%2e", "%2e.", "%2e%2e":
			if len(path) > 0 {
				path = path[:len(path)-1]
			}
			if last {
				path = append(path, "")
			}
		case ".", "%2e":
			if last {
				path = append(path, "")
			}
		default:
			path = append(path, pctEncode(piece, pathEncodeSet))
		}
	}
	search := ""
	if hasQuery && query != "" {
		search = "?" + pctEncode(query, queryEncodeSet)
	}
	return "/" + strings.Join(path, "/") + search, nil
}
