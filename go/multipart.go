package xdefend

// multipart/*: one strict streaming scanner, the same as python/xdefend/adapters.py MultipartScan (never
// mime/multipart, which reads some bodies differently from the frameworks). The app still gets the original bytes.

import (
	"bytes"
	"encoding/base64"
	"html"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	cdHeadRe  = regexp.MustCompile(`(?i)^[ \t]*form-data[ \t]*`)
	cdParamRe = regexp.MustCompile("^;[ \\t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \\t]*=[ \\t]*(?:\"([^\"\\\\]*)\"|([!#$%&'*+.^_`|~0-9A-Za-z-]+))[ \\t]*")
)

// disposition: (name, isFile, ok) from a part's Content-Disposition; ok false when it is not plain form-data every
// framework reads the same way (a backslash or quote inside a quoted value, a repeated parameter, no name, stray text).
func disposition(v string) (name string, isFile, ok bool) {
	m := cdHeadRe.FindStringIndex(v)
	if m == nil {
		return "", false, false
	}
	pos := m[1]
	params := map[string]string{}
	for pos < len(v) {
		p := cdParamRe.FindStringSubmatchIndex(v[pos:])
		if p == nil {
			return "", false, false
		}
		k := strings.ToLower(v[pos+p[2] : pos+p[3]])
		if _, dup := params[k]; dup {
			return "", false, false
		}
		if p[4] >= 0 {
			params[k] = v[pos+p[4] : pos+p[5]]
		} else {
			params[k] = v[pos+p[6] : pos+p[7]]
		}
		pos += p[1]
	}
	name, ok = params["name"]
	if !ok {
		return "", false, false
	}
	if f, has := params["filename*"]; has && !rfc2231Clean(f) {
		return "", false, false // a filename* the readers may decode differently (or not at all): fail closed
	}
	n := 0
	isFile = true
	for _, k := range []string{"filename", "filename*"} {
		if f, has := params[k]; has {
			n++
			isFile = isFile && fileName(f)
		}
	}
	return name, n > 0 && isFile, true
}

// rfc2231Clean: the filename* shape matches AND its %XX bytes decode strictly in the declared charset (utf-8 or
// us-ascii): readers that decode with replacement and readers that refuse would otherwise disagree about the name.
func rfc2231Clean(v string) bool {
	if !rfc2231Re.MatchString(v) {
		return false
	}
	parts := strings.SplitN(v, "'", 3)
	val, raw := parts[2], make([]byte, 0, len(parts[2]))
	for k := 0; k < len(val); {
		if val[k] == '%' {
			b, _ := strconv.ParseUint(val[k+1:k+3], 16, 8)
			raw = append(raw, byte(b))
			k += 3
		} else {
			raw = append(raw, val[k])
			k++
		}
	}
	if strings.EqualFold(parts[0], "us-ascii") {
		for _, c := range raw {
			if c >= 0x80 {
				return false
			}
		}
		return true
	}
	return utf8.Valid(raw)
}

// rfc2231Re: a filename* every reader decodes the same way (RFC 2231/5987: utf-8 or us-ascii, attr-chars and
// well-formed %XX escapes only); anything else makes the part uninspectable.
var rfc2231Re = regexp.MustCompile(`^(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_` + "`" + `|~-]|%[0-9A-Fa-f]{2})*$`)

// fileName: whether Django keeps a file name (sanitize_file_name: html-unescaped, the last path piece, printable
// characters only; "", "." and ".." are not names). A part is a file only when every filename parameter gives one.
func fileName(v string) bool {
	if i := strings.Index(v, "''"); i >= 0 {
		v = lenientDecode(v[i+2:]) // RFC 2231 filename*: charset'lang'value
	}
	v = strings.ReplaceAll(html.UnescapeString(v), "\\", "/")
	if i := strings.LastIndexByte(v, '/'); i >= 0 {
		v = v[i+1:]
	}
	v = strings.TrimFunc(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, v), pySpace)
	return v != "" && v != "." && v != ".."
}

type mpPart struct {
	name, cte, ct string
	file, over    bool
	raw           []byte
}

type mpField struct {
	name  string
	texts []string
}

// multipartScan: feed the whole body in order, then result. Bounded like any body: at most 2 * max bytes of the
// current part are kept, and at most max bytes IN ALL (text fields and text-looking files) are inspected; past that
// the body is "too-large". Real binary file parts are neither inspected nor counted (MaxUpload bounds them).
type multipartScan struct {
	d                []byte
	max, limit, seen int
	declared         []string
	buf              []byte
	state            string
	bad, tooLarge    bool
	unscanned        bool // a part the guard could not fully inspect (opaque binary); StrictUploads acts on it
	fields           []mpField
	docs             viewSet
	used             int
	nfields, nfiles  int
	part             *mpPart
}

// startMultipart: a scanner for this Content-Type; nil when it names no boundary (read like any body); bad when it
// names two.
func startMultipart(contentType string, max, limit int) (s *multipartScan, bad bool) {
	found := boundaryRe.FindAllStringSubmatch(contentType, -1)
	if len(found) == 0 {
		return nil, false
	}
	if len(found) > 1 {
		return nil, true
	}
	b := found[0][1]
	if b == "" {
		b = found[0][2]
	}
	var bb []byte
	for _, r := range b { // latin-1, "?" for anything else
		if r > 0xff {
			r = '?'
		}
		bb = append(bb, byte(r))
	}
	return &multipartScan{d: append([]byte("--"), bb...), max: max, limit: limit, declared: declaredCharsets(contentType), state: "start"}, false
}

func (s *multipartScan) overLimit() bool { return s.seen > s.limit }

func (s *multipartScan) feed(chunk []byte, final bool) {
	s.seen += len(chunk)
	if s.bad {
		return
	}
	s.buf = append(s.buf, chunk...)
	s.run(final)
	if final && !s.bad && s.state != "epilogue" && s.state != "after" {
		s.bad = true // the body ended inside a part (cut headers, no closing delimiter)
	}
}

func (s *multipartScan) run(final bool) {
	d, n := s.d, len(s.d)
	for !s.bad {
		switch s.state {
		case "start":
			if len(s.buf) < n+2 {
				k := len(s.buf)
				if k > n {
					k = n
				}
				if final || !bytes.HasPrefix(d, s.buf[:k]) {
					s.bad = true
				}
				return
			}
			if !bytes.HasPrefix(s.buf, d) {
				s.bad = true // a preamble: some frameworks skip it, others refuse
				return
			}
			after := s.buf[n : n+2]
			s.buf = s.buf[n+2:]
			s.next(after)
		case "headers":
			i := bytes.Index(s.buf, []byte("\r\n\r\n"))
			if i < 0 {
				if len(s.buf) > partHeaderMax || final {
					s.bad = true
				}
				return
			}
			if !s.headers(s.buf[:i]) {
				s.bad = true
				return
			}
			s.buf = s.buf[i+4:]
			s.state = "body"
		case "body":
			i := bytes.Index(s.buf, d)
			if i < 0 {
				if keep := n + 2; len(s.buf) > keep {
					s.content(s.buf[:len(s.buf)-keep])
					s.buf = append([]byte(nil), s.buf[len(s.buf)-keep:]...)
				}
				return
			}
			if i < 2 || s.buf[i-2] != '\r' || s.buf[i-1] != '\n' {
				s.bad = true // a delimiter after a bare LF / CR or inside a line: frameworks split differently
				return
			}
			if len(s.buf) < i+n+2 {
				if final {
					s.bad = true
				}
				return
			}
			s.content(s.buf[:i-2])
			s.endPart()
			after := s.buf[i+n : i+n+2]
			s.buf = s.buf[i+n+2:]
			s.next(after)
		case "epilogue":
			if len(s.buf) < 2 {
				if final && len(s.buf) > 0 {
					s.bad = true
				}
				return
			}
			if s.buf[0] != '\r' || s.buf[1] != '\n' {
				s.bad = true // bytes after the closing delimiter that are not a plain epilogue
				return
			}
			s.buf = s.buf[2:]
			s.state = "after"
		default: // "after": a plain epilogue holds no delimiter (Django keeps parsing after the close)
			if bytes.Contains(s.buf, d) {
				s.bad = true
			}
			if len(s.buf) > n {
				s.buf = append([]byte(nil), s.buf[len(s.buf)-n:]...)
			}
			return
		}
	}
}

func (s *multipartScan) next(after []byte) {
	switch string(after) {
	case "\r\n":
		s.state = "headers"
	case "--":
		s.state = "epilogue"
	default:
		s.bad = true // transport padding or anything else after a delimiter
	}
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func (s *multipartScan) headers(block []byte) bool {
	flat := bytes.ReplaceAll(block, []byte("\r\n"), nil)
	if bytes.IndexByte(flat, '\r') >= 0 || bytes.IndexByte(flat, '\n') >= 0 {
		return false
	}
	h := map[string]string{}
	for _, line := range bytes.Split(block, []byte("\r\n")) {
		if len(line) == 0 || line[0] == ' ' || line[0] == '\t' {
			return false
		}
		i := bytes.IndexByte(line, ':')
		if i < 0 {
			return false
		}
		k := strings.ToLower(latin1(line[:i]))
		if _, dup := h[k]; k == "" || k != strings.TrimFunc(k, pySpace) || dup {
			return false
		}
		h[k] = utf8Text(bytes.Trim(line[i+1:], " \t\n\r\x0b\x0c"))
	}
	name, isFile, ok := disposition(h["content-disposition"])
	cte := strings.ToLower(strings.TrimFunc(h["content-transfer-encoding"], pySpace))
	switch cte {
	case "", "7bit", "8bit", "binary", "base64", "quoted-printable":
	default:
		ok = false
	}
	if !ok {
		return false
	}
	if isFile {
		s.nfiles++
	} else {
		s.nfields++
	}
	if s.nfields > maxParts || s.nfiles > maxParts {
		return false // the app refuses the body past its limit
	}
	s.part = &mpPart{name: name, file: isFile, cte: cte, ct: h["content-type"]}
	return true
}

func (s *multipartScan) content(b []byte) {
	p := s.part
	if p == nil || len(b) == 0 {
		return
	}
	room := 2*s.max + 8 - len(p.raw)
	if room > 0 {
		k := len(b)
		if k > room {
			k = room
		}
		p.raw = append(p.raw, b[:k]...)
	}
	if len(b) > room {
		p.over = true
	}
}

func (s *multipartScan) endPart() {
	p := s.part
	s.part = nil
	if p == nil {
		return
	}
	variants := [][]byte{p.raw}
	switch p.cte {
	case "base64":
		v := make([]byte, 0, len(p.raw))
		for _, c := range p.raw {
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				v = append(v, c)
			}
		}
		if p.over {
			v = v[:len(v)/4*4]
		}
		dec, err := base64.StdEncoding.DecodeString(string(v))
		if err != nil {
			s.bad = true
			return
		}
		variants = [][]byte{dec, p.raw}
	case "quoted-printable":
		variants = [][]byte{qpDecode(p.raw), p.raw}
	}
	if p.file && !textCTRe.MatchString(strings.TrimFunc(p.ct, pySpace)) {
		head := variants[0]
		if len(head) > sniffBytes {
			head = head[:sniffBytes]
		}
		if sniff(head) == "" {
			s.unscanned = true // opaque binary bytes: a scanning blind spot (StrictUploads can refuse it)
			return             // a real binary upload: never inspected, never size-limited
		}
	}
	if p.over {
		s.tooLarge = true
	}
	var texts viewSet
	for _, v := range variants {
		// one budget for the whole body: every byte kept for a view (a decoded part AND its raw form) counts
		room := s.max - s.used
		if len(v) > room {
			s.tooLarge = true
		}
		if room <= 0 {
			break
		}
		whole := !p.over && len(v) <= room
		if len(v) > room {
			v = v[:room]
		}
		s.used += len(v)
		if p.file {
			views, ok := bodyViewsOf("any", v, whole, p.ct)
			if !ok {
				s.bad = true
				return
			}
			for _, x := range views {
				if t, isText := x.(string); isText {
					texts.add(t)
				} else {
					s.docs.add(x)
				}
			}
			continue
		}
		labels := append(append([]string{"utf-8"}, s.declared...), declaredCharsets(p.ct)...)
		t, ok := oneText(v, labels, whole)
		if !ok {
			s.bad = true
			return
		}
		texts.list = append(texts.list, t)
	}
	if len(texts.list) > 0 {
		f := mpField{name: p.name}
		for _, t := range texts.list {
			f.texts = append(f.texts, t.(string))
		}
		s.fields = append(s.fields, f)
	}
}

// result: the views (every value by name, the first and the last value of each name, the parsed JSON files) and
// whether the body was past the budget; bad = uninspectable.
func (s *multipartScan) result() (views []any, bad, tooLarge bool) {
	if s.bad {
		return nil, true, false
	}
	var vs viewSet
	if len(s.fields) > 0 {
		var all objBuilder
		most := 0
		for _, f := range s.fields {
			for _, t := range f.texts {
				all.add(f.name, t)
			}
			if len(f.texts) > most {
				most = len(f.texts)
			}
		}
		vs.add(all.done())
		for vi := 0; vi < most; vi++ {
			var first, last objBuilder
			for _, f := range s.fields {
				t := f.texts[0]
				if vi < len(f.texts) {
					t = f.texts[vi]
				}
				if _, has := first.idx[f.name]; !has {
					first.set(f.name, t)
				}
				last.set(f.name, t)
			}
			vs.add(first.done())
			vs.add(last.done())
		}
	}
	if len(s.docs.list) > 0 {
		vs.add(s.docs.list) // every parsed JSON file in one view
	}
	return vs.list, false, s.tooLarge
}

// ---- the copy of a multipart body the app is replayed from --------------------------------------------------------

const spoolMem = 1 << 20 // in memory up to 1 MiB, then in a temporary file (removed once the body is closed)

type spool struct {
	mem    []byte
	f      *os.File
	fileN  int64
	noFile bool // the temporary file failed: the rest stays in memory, in order
}

func (s *spool) write(p []byte) {
	if s.f == nil && !s.noFile && len(s.mem)+len(p) > spoolMem {
		f, err := os.CreateTemp("", "xdefend-*")
		if err != nil {
			s.noFile = true
		} else {
			s.f = f
			_ = os.Remove(f.Name()) // gone from the directory now (Unix); Close retries it elsewhere
			n, err := f.Write(s.mem)
			s.fileN = int64(n)
			s.mem = append([]byte(nil), s.mem[n:]...)
			if err != nil {
				s.noFile = true
			}
		}
	}
	if s.f != nil && !s.noFile && len(s.mem) == 0 {
		n, err := s.f.Write(p)
		s.fileN += int64(n)
		p = p[n:]
		if err != nil {
			s.noFile = true
		}
	}
	s.mem = append(s.mem, p...)
}

func (s *spool) reader() io.Reader {
	if s.f == nil {
		return bytes.NewReader(s.mem)
	}
	return io.MultiReader(io.NewSectionReader(s.f, 0, s.fileN), bytes.NewReader(s.mem))
}

func (s *spool) close() {
	if s.f != nil {
		name := s.f.Name()
		_ = s.f.Close()
		_ = os.Remove(name)
		s.f = nil
	}
}

// spooledBody is the body the next handler reads: the spooled copy, then whatever the guard left unread.
type spooledBody struct {
	io.Reader
	orig io.Closer
	sp   *spool
}

func (b *spooledBody) Close() error {
	b.sp.close()
	return b.orig.Close()
}
