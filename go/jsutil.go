package xdefend

// JavaScript behaviour the rules depend on, kept on purpose (see rules/README.md): lengths in UTF-16 code units, the
// WHATWG UTF-8 decoder, lenient percent decoding, String.prototype.trim, JSON.parse with JS key order,
// JSON.stringify with JS number output, and forgiving base64 (atob). Strings stay Go UTF-8 strings; a lone surrogate
// (which JS can hold and Go cannot) is written as U+FFFD, which every shipped pattern treats the same way.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---- UTF-16 code units ---------------------------------------------------------------------------------------------

// jsLen is the length JavaScript reports: an astral character counts 2.
func jsLen(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < 0x80 {
			n++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
		i += size - 1
	}
	return n
}

// jsSlice is s.slice(0, n) in UTF-16 code units. A pair cut in two leaves a lone high surrogate in JS; Go writes U+FFFD.
func jsSlice(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s // a character never has more UTF-16 code units than UTF-8 bytes
	}
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xFFFF {
			w = 2
		}
		if units+w > n {
			if w == 2 && units+1 == n {
				return s[:i] + "\uFFFD"
			}
			return s[:i]
		}
		units += w
	}
	return s
}

// ---- the WHATWG UTF-8 decoder (each maximal invalid subpart becomes U+FFFD) ------------------------------------------

func utf8Decode(b []byte, stripBOM bool) string {
	if stripBOM && len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		b = b[3:]
	}
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	out.Grow(len(b) + 8)
	need, seen := 0, 0
	var cp rune
	lower, upper := byte(0x80), byte(0xBF)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if need == 0 {
			switch {
			case c <= 0x7F:
				out.WriteByte(c)
			case c >= 0xC2 && c <= 0xDF:
				need, cp = 1, rune(c&0x1F)
			case c >= 0xE0 && c <= 0xEF:
				if c == 0xE0 {
					lower = 0xA0
				}
				if c == 0xED {
					upper = 0x9F
				}
				need, cp = 2, rune(c&0x0F)
			case c >= 0xF0 && c <= 0xF4:
				if c == 0xF0 {
					lower = 0x90
				}
				if c == 0xF4 {
					upper = 0x8F
				}
				need, cp = 3, rune(c&0x07)
			default:
				out.WriteRune(utf8.RuneError)
			}
			continue
		}
		if c < lower || c > upper {
			need, seen, cp = 0, 0, 0
			lower, upper = 0x80, 0xBF
			out.WriteRune(utf8.RuneError)
			i-- // the byte is read again as the start of a new sequence
			continue
		}
		lower, upper = 0x80, 0xBF
		cp = cp<<6 | rune(c&0x3F)
		seen++
		if seen == need {
			out.WriteRune(cp)
			need, seen, cp = 0, 0, 0
		}
	}
	if need != 0 {
		out.WriteRune(utf8.RuneError)
	}
	return out.String()
}

// utf8Text is TextDecoder("utf-8").decode(b): a leading BOM dropped, invalid bytes as U+FFFD (maximal subparts).
func utf8Text(b []byte) string { return utf8Decode(b, true) }

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexVal(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// lenientDecode decodes every run of valid %XX as UTF-8 (TextDecoder, per run); anything else stays literal.
func lenientDecode(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			var run []byte
			for i+2 < len(s) && s[i] == '%' && isHex(s[i+1]) && isHex(s[i+2]) {
				run = append(run, hexVal(s[i+1])<<4|hexVal(s[i+2]))
				i += 3
			}
			out.WriteString(utf8Text(run))
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// isJSSpace: JS \s and the characters String.prototype.trim removes.
func isJSSpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0D, r == ' ', r == 0xA0, r == 0x1680, r >= 0x2000 && r <= 0x200A,
		r == 0x2028, r == 0x2029, r == 0x202F, r == 0x205F, r == 0x3000, r == 0xFEFF:
		return true
	}
	return false
}

func jsTrim(s string) string { return strings.TrimFunc(s, isJSSpace) }

// ---- JSON values in JS order ---------------------------------------------------------------------------------------
//
// A parsed JSON value is nil, bool, float64, string, []any or jsObject. A jsObject keeps JS property order: keys that
// are array indexes first (ascending), then the other keys in the order they were first written; a repeated key keeps
// its first place and its last value, as JSON.parse does.

type jsProp struct {
	k string
	v any
}

type jsObject []jsProp

func isArrayIndex(k string) bool {
	if k == "" || len(k) > 10 {
		return false
	}
	if k == "0" {
		return true
	}
	if k[0] < '1' || k[0] > '9' {
		return false
	}
	for i := 1; i < len(k); i++ {
		if k[i] < '0' || k[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(k, 10, 64)
	return err == nil && n < 4294967295
}

type objBuilder struct {
	idx   map[string]int
	props jsObject
}

func (o *objBuilder) set(k string, v any) {
	if o.idx == nil {
		o.idx = map[string]int{}
	}
	if i, ok := o.idx[k]; ok {
		o.props[i].v = v
		return
	}
	o.idx[k] = len(o.props)
	o.props = append(o.props, jsProp{k, v})
}

func (o *objBuilder) done() jsObject {
	var ix, rest jsObject
	for _, p := range o.props {
		if isArrayIndex(p.k) {
			ix = append(ix, p)
		} else {
			rest = append(rest, p)
		}
	}
	if len(ix) == 0 {
		if o.props == nil {
			return jsObject{}
		}
		return o.props
	}
	sort.SliceStable(ix, func(a, b int) bool {
		x, _ := strconv.ParseUint(ix[a].k, 10, 64)
		y, _ := strconv.ParseUint(ix[b].k, 10, 64)
		return x < y
	})
	return append(ix, rest...)
}

func (o jsObject) get(k string) (any, bool) {
	for _, p := range o {
		if p.k == k {
			return p.v, true
		}
	}
	return nil, false
}

var errNotJSON = errors.New("not JSON")

// jsonParse is JSON.parse: the value, or an error where JSON.parse throws.
func jsonParse(s string) (any, error) {
	b := []byte(s)
	if !json.Valid(b) {
		return nil, errNotJSON
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, err := readJSON(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errNotJSON
	}
	return v, nil
}

func readJSON(dec *json.Decoder) (any, error) {
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch x := t.(type) {
	case json.Delim:
		if x == '[' {
			arr := []any{}
			for dec.More() {
				v, err := readJSON(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return arr, nil
		}
		if x != '{' {
			return nil, errNotJSON
		}
		var o objBuilder
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kt.(string)
			if !ok {
				return nil, errNotJSON
			}
			v, err := readJSON(dec)
			if err != nil {
				return nil, err
			}
			o.set(k, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return o.done(), nil
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		if err != nil {
			var ne *strconv.NumError
			if errors.As(err, &ne) && ne.Err == strconv.ErrRange {
				return f, nil // JSON.parse gives Infinity (or 0) here
			}
			return nil, err
		}
		return f, nil
	default:
		return t, nil // string, bool, nil
	}
}

// jsNumber is Number.prototype.toString for JSON.stringify (NaN and the infinities are written null).
func jsNumber(x float64) string {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return "null"
	}
	if x == 0 {
		return "0"
	}
	sign := ""
	if x < 0 {
		sign = "-"
		x = -x
	}
	e := strconv.FormatFloat(x, 'e', -1, 64) // d.dddde+XX or e-XX, the shortest digits that read back exactly
	mant, exp := e, 0
	if i := strings.IndexByte(e, 'e'); i >= 0 {
		mant = e[:i]
		exp, _ = strconv.Atoi(e[i+1:])
	}
	digits := strings.Replace(mant, ".", "", 1)
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		digits = "0"
	}
	k, n := len(digits), exp+1
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	ee := n - 1
	es := "+" + strconv.Itoa(ee)
	if ee < 0 {
		es = "-" + strconv.Itoa(-ee)
	}
	if k == 1 {
		return sign + digits + "e" + es
	}
	return sign + digits[:1] + "." + digits[1:] + "e" + es
}

const hexdigits = "0123456789abcdef"

func jsQuote(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hexdigits[c>>4])
				b.WriteByte(hexdigits[c&15])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

// jsonStringify is JSON.stringify(v) (no spaces) for a parsed JSON value.
func jsonStringify(v any) string {
	var b strings.Builder
	writeJSON(&b, v)
	return b.String()
}

func writeJSON(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case float64:
		b.WriteString(jsNumber(x))
	case string:
		jsQuote(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(b, e)
		}
		b.WriteByte(']')
	case jsObject:
		b.WriteByte('{')
		for i, p := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			jsQuote(b, p.k)
			b.WriteByte(':')
			writeJSON(b, p.v)
		}
		b.WriteByte('}')
	default:
		b.WriteString("null")
	}
}

// toJSValue turns any Go value into a parsed JSON value the way the app's own JSON encoding sees it (map keys sorted,
// as encoding/json writes them; no HTML escaping). ok is false when it cannot be encoded.
func toJSValue(v any) (any, bool) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, false
	}
	out, err := jsonParse(strings.TrimRight(buf.String(), "\n"))
	if err != nil {
		return nil, false
	}
	return out, true
}

// ---- forgiving base64 (atob): the bytes as a Latin-1 string --------------------------------------------------------

var errBadBase64 = errors.New("bad base64")

func b64val(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+':
		return 62
	case c == '/':
		return 63
	}
	return -1
}

// atob is window.atob; an error where atob throws.
func atob(s string) (string, error) {
	var t []byte
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\t', '\n', '\f', '\r', ' ':
			continue
		}
		t = append(t, s[i])
	}
	if len(t)%4 == 0 {
		if bytes.HasSuffix(t, []byte("==")) {
			t = t[:len(t)-2]
		} else if bytes.HasSuffix(t, []byte("=")) {
			t = t[:len(t)-1]
		}
	}
	if len(t)%4 == 1 {
		return "", errBadBase64
	}
	var out []rune
	buf, bits := 0, 0
	for _, c := range t {
		v := b64val(c)
		if v < 0 {
			return "", errBadBase64
		}
		buf = (buf<<6 | v) & 0xFFFFFF
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, rune((buf>>bits)&0xFF))
		}
	}
	return string(out), nil
}
