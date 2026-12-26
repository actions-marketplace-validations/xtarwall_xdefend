package xdefend

// The shared body policy (python/xdefend/adapters.py, held by conformance/http-cases.json): every reading ("view") an
// app may take of a body, each checked whole and on its own, never joined to another view and cut.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxParts         = 1000     // Django's DATA_UPLOAD_MAX_NUMBER_FIELDS and Starlette's max_fields / max_files
	sniffBytes       = 4096     // bytes of a file part sniffed for JSON / text
	partHeaderMax    = 16384    // one multipart part's header block
	maxCharsets      = 4        // distinct charset parameters read per body (each one is a view); more = uninspectable
	defaultMaxUpload = 25 << 20 // Options.MaxUpload's default
	tooManyCharsets  = "x-xdefend-too-many-charsets"
)

var (
	jsonCTRe      = regexp.MustCompile(`(?i)^application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b`) // never application/jsonp
	formCTRe      = regexp.MustCompile(`(?i)^application/x-www-form-urlencoded\b`)
	multipartCTRe = regexp.MustCompile(`(?i)^multipart/`)
	// declared binary uploads (a hint only: the bytes are sniffed)
	binaryCTRe   = regexp.MustCompile(`(?i)^(?:(?:image|audio|video|font|model)/|application/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b)`)
	textCTRe     = regexp.MustCompile(`(?i)^(?:text/|application/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml)\b|application/x-www-form-urlencoded\b)`)
	charsetRe    = regexp.MustCompile(`(?i);[ \t\n\r\f\v]*charset[ \t\n\r\f\v]*=[ \t\n\r\f\v]*"?([^"; \t\n\r\f\v]*)`)
	boundaryRe   = regexp.MustCompile(`(?i);[ \t\n\r\f\v]*boundary[ \t\n\r\f\v]*=[ \t\n\r\f\v]*(?:"([^"]{1,200})"|([^"; \t\n\r\f\v]{1,200}))`)
	highEscapeRe = regexp.MustCompile(`%[89a-fA-F][0-9a-fA-F]`)
	ctlRe        = regexp.MustCompile(`[\x00-\x08\x0b\x0e-\x1f\x7f]`)
)

// bodyViews is what the middleware hands Decide in Info.Body: every view of the body (a string, or a parsed jsObject
// or []any), each checked whole; uninspectable = bytes the guard cannot read the way the app would (rule
// body.uninspectable: 403 in block mode, reported in observe mode, after every other rule).
type bodyViews struct {
	views         []any
	uninspectable bool
	// unscanned: a multipart part the scanner could not fully inspect (opaque binary) or a read that failed part way,
	// kept apart from StrictUploads and the body.unscanned toggle: a slammed body rule refuses it either way (Decide)
	unscanned bool
}

// viewSet keeps views in order, without empty or repeated ones.
type viewSet struct {
	list []any
	seen map[string]bool
}

func (s *viewSet) add(v any) {
	var key string
	switch x := v.(type) {
	case nil:
		return
	case string:
		if x == "" {
			return
		}
		key = "s" + x
	case jsObject, []any:
		key = "j" + jsonStringify(x)
	default:
		return
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	if !s.seen[key] {
		s.seen[key] = true
		s.list = append(s.list, v)
	}
}

// bodyKind: "binary" (a declared binary type: sniffed), "json", "form", "multipart" or "any".
func bodyKind(contentType string) string {
	ct := strings.TrimSpace(contentType)
	switch {
	case binaryCTRe.MatchString(ct):
		return "binary"
	case jsonCTRe.MatchString(ct):
		return "json"
	case formCTRe.MatchString(ct):
		return "form"
	case multipartCTRe.MatchString(ct):
		return "multipart"
	}
	return "any"
}

// bodyPlan: the body's kind, the encoding to inflate ("" for none) and "encoding" when it is in a Content-Encoding the
// guard cannot undo (any but gzip / x-gzip / deflate, and any on a multipart body): 415 in block mode.
func bodyPlan(contentType, contentEncoding string) (kind, enc, unread string) {
	kind = bodyKind(contentType)
	e := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch {
	case e == "" || e == "identity":
		return kind, "", ""
	case (e == "gzip" || e == "x-gzip" || e == "deflate") && kind != "multipart":
		return kind, e, ""
	}
	return kind, "", "encoding"
}

// inflate: a gzip / deflate body, at most max bytes (a zip bomb stops there), and whether that is all of it; ok is
// false when the bytes do not inflate, or hold more than one gzip member or trailing bytes (the app may read those).
func inflate(raw []byte, enc string, max int, complete bool) (out []byte, whole, ok bool) {
	src := bytes.NewReader(raw)
	var zr io.Reader
	switch enc {
	case "gzip", "x-gzip":
		r, err := gzip.NewReader(src)
		if err != nil {
			return nil, false, !complete && (err == io.ErrUnexpectedEOF || err == io.EOF) // a cut header: nothing yet
		}
		r.Multistream(false)
		zr = r
	case "deflate":
		r, err := zlib.NewReader(src)
		if err != nil {
			return nil, false, !complete && (err == io.ErrUnexpectedEOF || err == io.EOF)
		}
		zr = r
	default:
		return nil, false, false
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(max)+1))
	if len(out) > max {
		return out[:max], false, true
	}
	if !complete {
		if err != nil && err != io.ErrUnexpectedEOF {
			return nil, false, false
		}
		return out, false, true
	}
	if err != nil || src.Len() > 0 {
		return nil, false, false
	}
	return out, true, true
}

// formish: text that is strictly k=v(&k=v)* (prose is never a form); whitespace as Python's \s.
func formish(t string) bool {
	if t == "" {
		return false
	}
	for _, p := range strings.Split(t, "&") {
		i := strings.IndexByte(p, '=')
		if i <= 0 || strings.IndexFunc(p, pySpace) >= 0 { // a key, '=', a value ('=' allowed in it), no whitespace
			return false
		}
	}
	return true
}

// pySpace is Python's str.isspace (the \s of a str pattern).
func pySpace(r rune) bool { return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f }

// formViews: a parsed form, then (when a key repeats) the first and the last value of every key.
func formViews(d jsObject) []any {
	out := []any{d}
	repeated := false
	for _, p := range d {
		if _, ok := p.v.([]any); ok {
			repeated = true
			break
		}
	}
	if repeated {
		var first, last objBuilder
		for _, p := range d {
			if arr, ok := p.v.([]any); ok && len(arr) > 0 {
				first.set(p.k, arr[0])
				last.set(p.k, arr[len(arr)-1])
			} else {
				first.set(p.k, p.v)
				last.set(p.k, p.v)
			}
		}
		out = append(out, first.done(), last.done())
	}
	return out
}

// ---- charsets ---------------------------------------------------------------------------------------------------

// pyCodecs: the charset labels Python's codecs.lookup names (encodings.aliases plus module names) for the codecs this
// port decodes. Any other label is read as unknown: uninspectable (fail closed), where Python may decode it.
var pyCodecs = map[string]string{"1252": "cp1252", "646": "ascii", "8859": "iso8859-1", "ansi_x3.4_1968": "ascii",
	"ansi_x3.4_1986": "ascii", "ansi_x3_4_1968": "ascii", "ascii": "ascii", "cp1252": "cp1252", "cp367": "ascii",
	"cp65001": "utf-8", "cp819": "iso8859-1", "csascii": "ascii", "csisolatin1": "iso8859-1", "ibm367": "ascii",
	"ibm819": "iso8859-1", "iso646_us": "ascii", "iso8859": "iso8859-1", "iso8859_1": "iso8859-1",
	"iso_646.irv_1991": "ascii", "iso_8859_1": "iso8859-1", "iso_8859_1_1987": "iso8859-1", "iso_ir_100": "iso8859-1",
	"iso_ir_6": "ascii", "l1": "iso8859-1", "latin": "iso8859-1", "latin1": "iso8859-1", "latin_1": "iso8859-1",
	"u16": "utf-16", "u32": "utf-32", "u8": "utf-8", "unicodebigunmarked": "utf-16-be",
	"unicodelittleunmarked": "utf-16-le", "us": "ascii", "us_ascii": "ascii", "utf": "utf-8", "utf16": "utf-16",
	"utf32": "utf-32", "utf8": "utf-8", "utf8_ucs2": "utf-8", "utf8_ucs4": "utf-8", "utf_16": "utf-16",
	"utf_16_be": "utf-16-be", "utf_16_le": "utf-16-le", "utf_16be": "utf-16-be", "utf_16le": "utf-16-le",
	"utf_32": "utf-32", "utf_32_be": "utf-32-be", "utf_32_le": "utf-32-le", "utf_32be": "utf-32-be",
	"utf_32le": "utf-32-le", "utf_8": "utf-8", "utf_8_sig": "utf-8-sig", "windows_1252": "cp1252"}

// codecName is Python's codecs.lookup(label).name for the codecs above, "" otherwise.
func codecName(label string) string {
	var b strings.Builder
	punct := false
	for _, r := range strings.ToLower(label) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' {
			if punct && b.Len() > 0 {
				b.WriteByte('_')
			}
			if r < 0x80 {
				b.WriteRune(r)
			}
			punct = false
		} else {
			punct = true
		}
	}
	n := b.String()
	if c, ok := pyCodecs[n]; ok {
		return c
	}
	return pyCodecs[strings.ReplaceAll(n, ".", "_")]
}

func utf8Family(name string) bool { return name == "utf-8" || name == "utf-8-sig" || name == "ascii" }

// declaredCharsets: every charset parameter, in order, one per codec; [tooManyCharsets] past maxCharsets (never
// silently drop a reading: fail closed).
func declaredCharsets(contentType string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range charsetRe.FindAllStringSubmatch(contentType, -1) {
		e := strings.ToLower(strings.TrimFunc(m[1], pySpace))
		k := codecName(e)
		if k == "" {
			k = e
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	if len(out) > maxCharsets {
		return []string{tooManyCharsets}
	}
	return out
}

// detectEncoding is Python's json.detect_encoding: a BOM, or the NUL pattern of JSON text in UTF-16 / UTF-32.
func detectEncoding(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte{0, 0, 0xfe, 0xff}), bytes.HasPrefix(b, []byte{0xff, 0xfe, 0, 0}):
		return "utf-32"
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}), bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		return "utf-16"
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return "utf-8-sig"
	}
	if len(b) >= 4 {
		if b[0] == 0 {
			if b[1] != 0 {
				return "utf-16-be"
			}
			return "utf-32-be"
		}
		if b[1] == 0 {
			if b[2] != 0 || b[3] != 0 {
				return "utf-16-le"
			}
			return "utf-32-le"
		}
	} else if len(b) == 2 {
		if b[0] == 0 {
			return "utf-16-be"
		}
		if b[1] == 0 {
			return "utf-16-le"
		}
	}
	return "utf-8"
}

// cp1252 0x80..0x9f (0 = undefined in Python's codec: a strict decode fails).
var cp1252High = [32]rune{0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
	0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
	0x0153, 0, 0x017E, 0x0178}

const (
	decStrictPass = iota // whole body: strict, lone surrogates passed (json.loads(bytes) / surrogatepass)
	decStrict            // sniffing: strict
	decReplace           // a cut body: bad units as U+FFFD, a cut unit at the end dropped
)

// decodeAs decodes data with the codec name (not utf-8 family); ok false on an error in a strict mode. final false =
// an incomplete unit at the end is dropped (an incremental decoder's buffer).
func decodeAs(name string, data []byte, mode int, final bool) (string, bool) {
	var b strings.Builder
	switch name {
	case "iso8859-1":
		for _, c := range data {
			b.WriteRune(rune(c))
		}
		return b.String(), true
	case "cp1252":
		for _, c := range data {
			r := rune(c)
			if c >= 0x80 && c < 0xa0 {
				if r = cp1252High[c-0x80]; r == 0 {
					if mode != decReplace {
						return "", false
					}
					r = utf8.RuneError
				}
			}
			b.WriteRune(r)
		}
		return b.String(), true
	case "utf-16", "utf-16-le", "utf-16-be":
		be := name == "utf-16-be"
		if name == "utf-16" && len(data) >= 2 {
			if data[0] == 0xff && data[1] == 0xfe {
				data = data[2:]
			} else if data[0] == 0xfe && data[1] == 0xff {
				data, be = data[2:], true
			} else if !final {
				return "", false // Python's incremental utf-16 decoder: "Stream does not start with BOM"
			}
		}
		n := len(data) / 2
		if len(data)%2 != 0 && final && mode != decReplace {
			return "", false
		}
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			if be {
				u[i] = uint16(data[2*i])<<8 | uint16(data[2*i+1])
			} else {
				u[i] = uint16(data[2*i+1])<<8 | uint16(data[2*i])
			}
		}
		if !final && n > 0 && u[n-1] >= 0xd800 && u[n-1] < 0xdc00 {
			u = u[:n-1] // a high surrogate waiting for its pair
		}
		if mode == decStrict {
			for i := 0; i < len(u); i++ {
				if u[i] >= 0xd800 && u[i] < 0xdc00 && i+1 < len(u) && u[i+1] >= 0xdc00 && u[i+1] < 0xe000 {
					i++
				} else if u[i] >= 0xd800 && u[i] < 0xe000 {
					return "", false
				}
			}
		}
		return string(utf16.Decode(u)), true
	case "utf-32", "utf-32-le", "utf-32-be":
		be := name == "utf-32-be"
		if name == "utf-32" && len(data) >= 4 {
			if bytes.HasPrefix(data, []byte{0xff, 0xfe, 0, 0}) {
				data = data[4:]
			} else if bytes.HasPrefix(data, []byte{0, 0, 0xfe, 0xff}) {
				data, be = data[4:], true
			} else if !final {
				return "", false // as utf-16: no BOM
			}
		}
		if len(data)%4 != 0 && final && mode != decReplace {
			return "", false
		}
		for i := 0; i+4 <= len(data); i += 4 {
			var cp uint32
			if be {
				cp = uint32(data[i])<<24 | uint32(data[i+1])<<16 | uint32(data[i+2])<<8 | uint32(data[i+3])
			} else {
				cp = uint32(data[i+3])<<24 | uint32(data[i+2])<<16 | uint32(data[i+1])<<8 | uint32(data[i])
			}
			surrogate := cp >= 0xd800 && cp < 0xe000
			if cp > 0x10ffff || surrogate && mode == decStrict {
				if mode != decReplace {
					return "", false
				}
				cp = utf8.RuneError
			}
			b.WriteRune(rune(cp)) // a passed surrogate is written as U+FFFD (a Go string holds none)
		}
		return b.String(), true
	}
	return "", false
}

// decodeText is _decode_as: data read with the charset label as the app would (strict when whole, a cut body ends on
// a unit boundary); ok false when the label is unknown or the bytes do not decode.
func decodeText(label string, data []byte, complete bool) (string, bool) {
	name := codecName(label)
	if name == "" {
		return "", false
	}
	if utf8Family(name) {
		return utf8Text(data), true
	}
	if complete {
		return decodeAs(name, data, decStrictPass, true)
	}
	return decodeAs(name, data, decReplace, false)
}

// oneText: the text every label reads from data; ok false when two read differently or one cannot (multipart fields).
func oneText(data []byte, labels []string, complete bool) (string, bool) {
	all8 := true
	for _, l := range labels {
		if n := codecName(l); n != "utf-8" && n != "utf-8-sig" {
			all8 = false
		}
	}
	if all8 {
		return utf8Text(data), true
	}
	var first string
	for i, l := range labels {
		t, ok := decodeText(l, data, complete)
		if !ok || i > 0 && t != first {
			return "", false
		}
		first = t
	}
	return first, true
}

// textViews: every text an app may read from these bytes: UTF-8 (and UTF-8 without NULs), the encoding json.loads
// detects, every declared charset. ok false = uninspectable.
func textViews(kind string, data []byte, complete bool, contentType string) ([]string, bool) {
	var vs viewSet
	u := utf8Text(data)
	vs.add(u)
	if strings.IndexByte(u, 0) >= 0 {
		vs.add(strings.ReplaceAll(u, "\x00", ""))
	}
	if kind != "form" {
		if det := detectEncoding(data); !utf8Family(det) {
			t, ok := decodeText(det, data, complete)
			if !ok {
				return nil, false
			}
			vs.add(t)
		}
	}
	for _, e := range declaredCharsets(contentType) {
		if utf8Family(codecName(e)) {
			continue
		}
		t, ok := decodeText(e, data, complete)
		if !ok || kind == "form" && highEscapeRe.MatchString(t) {
			return nil, false
		}
		vs.add(t)
	}
	out := make([]string, len(vs.list))
	for i, v := range vs.list {
		out[i] = v.(string)
	}
	return out, true
}

// bodyViewsOf: every raw text, then (when the body is whole) each text parsed as JSON (or its first JSON value, as
// json.Decoder reads it) and as a form. ok false = uninspectable.
func bodyViewsOf(kind string, data []byte, complete bool, contentType string) ([]any, bool) {
	texts, ok := textViews(kind, data, complete, contentType)
	if !ok {
		return nil, false
	}
	var vs viewSet
	for _, t := range texts {
		vs.add(t)
	}
	if complete {
		for _, t := range texts {
			doc, err := jsonParse(t)
			switch doc.(type) {
			case jsObject, []any:
				vs.add(doc)
			default:
				if err != nil || doc == nil {
					vs.add(firstValue(t))
				}
			}
			if kind == "form" || formish(t) {
				for _, v := range formViews(parseForm(t)) {
					vs.add(v)
				}
			}
		}
	}
	return vs.list, true
}

// firstValue: the first JSON object or array in t when bytes follow it, as Go's json.Decoder reads it; nil else.
func firstValue(t string) any {
	s := strings.TrimLeft(t, " \t\r\n")
	if s == "" || s[0] != '{' && s[0] != '[' {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	v, err := readJSON(dec)
	if err != nil {
		return nil
	}
	switch v.(type) {
	case jsObject, []any:
		return v
	}
	return nil
}

// sniff: "json", "text" or "" (binary) for the bytes of a declared-binary body or a file part: BOM-, UTF-16/32- and
// whitespace-aware (whitespace only is "text": what follows may be JSON).
func sniff(data []byte) string {
	if det := detectEncoding(data); !utf8Family(det) {
		if t, ok := decodeAs(det, data, decStrict, false); ok {
			s := strings.TrimLeft(t, "\ufeff \t\r\n")
			if s == "" || s[0] == '{' || s[0] == '[' || s[0] == '"' {
				return "json"
			}
			if !ctlRe.MatchString(t) {
				return "text"
			}
		}
	}
	d := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	s := bytes.TrimLeft(d, " \t\r\n")
	if len(s) == 0 {
		return "text"
	}
	if s[0] == '{' || s[0] == '[' || s[0] == '"' {
		return "json"
	}
	// strict UTF-8, an incomplete sequence at the end allowed (an incremental decoder's buffer)
	for i := 0; i < len(d); {
		r, n := utf8.DecodeRune(d[i:])
		if r == utf8.RuneError && n <= 1 {
			if !utf8.FullRune(d[i:]) {
				break
			}
			return ""
		}
		i += n
	}
	t := strings.ToValidUTF8(string(d), "")
	if ctlRe.MatchString(t) {
		return ""
	}
	return "text"
}

// bodyInfo: the views (ok false = uninspectable) and the unread mark ("too-large" / "encoding") for the first bytes
// of a body that is not multipart (at most max + 1 of them).
// opaque: real binary bytes of a declared binary type (sniffed as neither JSON nor text): never inspected, so a slammed
// body-reading rule counts the body unread (as an opaque multipart part, and as the JVM does).
func bodyInfo(kind, enc string, data []byte, complete bool, contentType string, max int) (views []any, ok bool, unread string, opaque bool) {
	if enc != "" {
		out, whole, good := inflate(data, enc, max, complete)
		if !good {
			return nil, true, "encoding", false
		}
		data, complete = out, whole
	}
	complete = complete && len(data) <= max
	if len(data) > max {
		data = data[:max]
	}
	if !complete {
		unread = "too-large"
	}
	if len(data) == 0 {
		return nil, true, unread, false
	}
	if kind == "binary" {
		if sniff(data) == "" {
			return nil, true, "", true // real binary bytes: never inspected, never size-limited (unread for a slammed body rule)
		}
		kind = "any"
	}
	if kind == "multipart" {
		kind = "any" // no boundary: read like any body
	}
	views, ok = bodyViewsOf(kind, data, complete, contentType)
	return views, ok, unread, false
}

// qpDecode is Python's binascii.a2b_qp (quopri.decodestring): lenient, a bad '=' is kept.
func qpDecode(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		c := in[i]
		if c != '=' {
			out = append(out, c)
			i++
			continue
		}
		i++
		if i >= len(in) {
			break
		}
		switch {
		case in[i] == '\n' || in[i] == '\r':
			if in[i] != '\n' {
				for i < len(in) && in[i] != '\n' {
					i++
				}
			}
			if i < len(in) {
				i++
			}
		case in[i] == '=':
			out = append(out, '=')
			i++
		case i+1 < len(in) && isHex(in[i]) && isHex(in[i+1]):
			out = append(out, hexVal(in[i])<<4|hexVal(in[i+1]))
			i += 2
		default:
			out = append(out, '=')
		}
	}
	return out
}
