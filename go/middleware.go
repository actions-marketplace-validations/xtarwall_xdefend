package xdefend

// Ready-made net/http middleware. It reads the RAW request target (never a path the server already decoded, which
// would decode twice), the headers, the source IP and, with body inspection on, the body: what a JavaScript app's
// body parser hands the JS guard (express.json() and friends), read here because Go has no parser in front.
//
// Bodies, as the JS guard sees them behind express.json() and express.urlencoded() (the reference Python port does
// the same, from rules.json guard.bodyReadCap):
//   - JSON (application/json, application/*+json; never jsonp) and urlencoded forms, chunked or not, up to MaxRead
//     bytes (default bodyReadCap, 102,400: body-parser's 100 kB): parsed, as the parsers hand them over. A JSON object
//     or array is walked whole by the SSRF rule (a URL past MaxBody is still found) and JSON.stringify of it is compact,
//     so whitespace cannot push a field past MaxBody. A form is a flat object; a repeated key, an array.
//   - a body that does not parse, or one past MaxRead, is checked as its raw text (the first MaxBody characters).
//   - gzip / deflate bodies are inflated first (as body-parser does), at most MaxRead bytes.
//   - block mode only: a JSON or form body the guard cannot read whole (past MaxRead, or a content encoding it cannot
//     undo) is answered 413 / 415, as Express's body parser answers it before the JS guard (or the app) ever runs.
//     Observe mode never answers: such a body goes on, its first MaxRead bytes checked.
//   - other types (text, multipart, binary) are not read, as in JS.
// Headers repeated in the request are joined as Node's http module joins them. The next handler always gets the body
// unchanged: every byte read is handed on, followed by the rest of the stream.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var (
	jsonTypeRe = regexp.MustCompile(`^application/(?:[!#$&^_.+0-9a-z-]*\+)?json\b`) // never application/jsonp
	formTypeRe = regexp.MustCompile(`^application/x-www-form-urlencoded\b`)
)

type bodyKind int

const (
	bodyNone bodyKind = iota
	bodyJSON
	bodyForm
)

// kindOf: the bodies an Express app's express.json() / express.urlencoded() would parse.
func kindOf(contentType string) bodyKind {
	ct := strings.ToLower(contentType)
	switch {
	case jsonTypeRe.MatchString(ct):
		return bodyJSON
	case formTypeRe.MatchString(ct):
		return bodyForm
	}
	return bodyNone
}

// parseForm is express.urlencoded() (Node querystring): a flat object, a repeated key an array, '+' a space.
func parseForm(text string) jsObject {
	var o objBuilder
	for _, piece := range strings.Split(text, "&") {
		if piece == "" {
			continue
		}
		k, v := piece, ""
		if i := strings.IndexByte(piece, '='); i >= 0 {
			k, v = piece[:i], piece[i+1:]
		}
		k, v = decParam(k), decParam(v)
		if i, ok := o.idx[k]; ok {
			if arr, isArr := o.props[i].v.([]any); isArr {
				o.props[i].v = append(arr, v)
			} else {
				o.props[i].v = []any{o.props[i].v, v}
			}
			continue
		}
		o.set(k, v)
	}
	return o.done()
}

// Node's http module: a repeated header in this list keeps its FIRST value; cookie is joined with "; ", set-cookie
// stays a list, every other repeated header is joined with ", ".
var firstOnly = map[string]bool{"age": true, "authorization": true, "content-length": true, "content-type": true, "etag": true,
	"expires": true, "from": true, "host": true, "if-modified-since": true, "if-unmodified-since": true, "last-modified": true,
	"location": true, "max-forwards": true, "proxy-authorization": true, "referer": true, "retry-after": true, "server": true,
	"user-agent": true}

func nodeHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vs := range h {
		name := strings.ToLower(k)
		switch {
		case len(vs) <= 1 || name == "set-cookie":
			out[name] = append(out[name], vs...)
		case firstOnly[name]:
			out[name] = []string{vs[0]}
		case name == "cookie":
			out[name] = []string{strings.Join(vs, "; ")}
		default:
			out[name] = []string{strings.Join(vs, ", ")}
		}
	}
	return out
}

type replayBody struct {
	io.Reader
	c io.Closer
}

func (r replayBody) Close() error { return r.c.Close() }

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// readBody reads up to max+1 bytes of r.Body and puts the body back for the next handler. It returns what it read,
// whether the whole body was read, and a read error other than EOF.
func readBody(r *http.Request, max int) ([]byte, bool, error) {
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, int64(max)+1))
	whole := err == nil && len(buf) <= max
	var rest io.Reader = orig
	if err != nil {
		rest = errReader{err}
	}
	r.Body = replayBody{io.MultiReader(bytes.NewReader(buf), rest), orig}
	if len(buf) > max {
		buf = buf[:max]
	}
	return buf, whole, err
}

func inflate(raw []byte, encoding string, max int) ([]byte, bool) {
	var zr io.Reader
	var err error
	switch encoding {
	case "gzip", "x-gzip":
		zr, err = gzip.NewReader(bytes.NewReader(raw))
	case "deflate":
		zr, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(zr, int64(max)+1))
	if len(out) > max {
		return out[:max], false
	}
	return out, err == nil
}

// splitHostPort is the host of "host:port" or "[v6]:port" (r.RemoteAddr); s itself when it has no port.
func splitHostPort(s string) string {
	if strings.HasPrefix(s, "[") {
		if e := strings.IndexByte(s, ']'); e > 0 {
			return s[1:e]
		}
		return s
	}
	if strings.Count(s, ":") == 1 {
		return s[:strings.IndexByte(s, ':')]
	}
	return s
}

// ipFrom is the source IP: the ProxyHops-th X-Forwarded-For entry from the RIGHT when ProxyHops is set, else the peer.
func (g *Guard) ipFrom(peer, xff string) string {
	if g.proxyHops > 0 {
		var parts []string
		for _, x := range strings.Split(xff, ",") {
			if x = strings.TrimSpace(x); x != "" {
				parts = append(parts, x)
			}
		}
		if len(parts) >= g.proxyHops {
			if ip := parts[len(parts)-g.proxyHops]; ipRe.MatchString(ip) {
				return ip
			}
		}
	}
	return peer
}

// InfoFrom is the request info the middleware hands to Decide: the raw target, the headers, the source IP and (with
// body inspection on) the body, which it reads and puts back for the next handler. unread is "" when the body was read
// whole or not wanted, "too-large" or "encoding" for a JSON or form body it could not read whole.
func (g *Guard) InfoFrom(r *http.Request) (info Info, unread string) {
	target := r.RequestURI
	if target == "" && r.URL != nil {
		target = r.URL.RequestURI()
	}
	info = Info{Method: r.Method, URL: target, Headers: nodeHeaders(r.Header)}
	if g.ipOf != nil {
		info.IP = g.callIPOf(r)
	} else {
		info.IP = g.ipFrom(splitHostPort(r.RemoteAddr), strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
	}
	if !g.inspectBody || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return info, ""
	}
	kind := kindOf(r.Header.Get("Content-Type"))
	if kind == bodyNone {
		return info, ""
	}
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" && enc != "gzip" && enc != "x-gzip" && enc != "deflate" {
		return info, "encoding"
	}
	if r.ContentLength > int64(g.maxRead) && g.Mode() == Block {
		return info, "too-large" // answered without reading it
	}
	raw, whole, err := readBody(r, g.maxRead)
	if err != nil {
		g.onError(err)
	}
	if enc != "" && enc != "identity" {
		var ok bool
		raw, ok = inflate(raw, enc, g.maxRead)
		whole = whole && ok
	}
	switch {
	case kind == bodyJSON && whole:
		info.Body = jsonBody(raw)
	case kind == bodyForm && whole:
		info.Body = parsedJSON{parseForm(utf8Text(raw))}
	default:
		info.Body = utf8Text(raw)
	}
	if !whole {
		return info, "too-large"
	}
	return info, ""
}

// callIPOf runs Options.IPOf; a panicking IPOf is reported and the request is still checked, without an IP (guard.js).
func (g *Guard) callIPOf(r *http.Request) (ip string) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(errorString("xdefend: IPOf: " + toString(e)))
			ip = ""
		}
	}()
	return g.ipOf(r)
}

// jsonBody: a JSON body as the app's parser would hand it to the guard (an object or array), else its text.
func jsonBody(raw []byte) any {
	text := utf8Text(raw)
	v, err := jsonParse(text)
	if err != nil {
		return text
	}
	switch v.(type) {
	case jsObject, []any:
		return parsedJSON{v}
	}
	return text
}

// parsedJSON carries a body the middleware already parsed, so Decide does not parse it again.
type parsedJSON struct{ v any }

var payloadTooLarge = &Response{Status: 413, Text: "Payload Too Large"}
var unsupportedEncoding = &Response{Status: 415, Text: "Unsupported Media Type"}

// Check decides r. When the guard answers the request it writes the answer to w and returns false; otherwise it
// returns true (with r.Body put back) and your handler runs. Use it to wire the guard into any framework.
func (g *Guard) Check(w http.ResponseWriter, r *http.Request) (pass bool) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(errorString("xdefend: middleware: " + strings.TrimSpace(strings.Split(toString(e), "\n")[0])))
			pass = true
		}
	}()
	info, unread := g.InfoFrom(r)
	d := g.Decide(info)
	resp := d.Respond
	if resp == nil && unread != "" && g.Mode() == Block {
		if unread == "encoding" {
			resp = unsupportedEncoding
		} else {
			resp = payloadTooLarge
		}
	}
	if resp == nil {
		return true
	}
	h := w.Header()
	h.Set("Content-Type", spec.Guard.Responses.ContentType)
	for k, v := range resp.Headers {
		h.Set(k, v)
	}
	w.WriteHeader(resp.Status)
	_, _ = io.WriteString(w, resp.Text)
	return false
}

func toString(e any) string {
	switch x := e.(type) {
	case error:
		return x.Error()
	case string:
		return x
	}
	return "panic"
}

// Middleware wraps a net/http handler (and so Chi, Gorilla mux, and anything that takes func(http.Handler)
// http.Handler): the guard checks every request first, and next runs only when the guard lets it through.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.Check(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}
