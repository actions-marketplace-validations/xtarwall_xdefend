package xdefend

// Ready-made net/http middleware. It reads the RAW request target (never a path the server already decoded, which
// would decode twice), the headers, the source IP and, with body inspection on, the body: what a JavaScript app's
// body parser hands the JS guard (express.json() and friends), read here because Go has no parser in front.
//
// Bodies. A Go handler decodes a body whatever its Content-Type says (json.NewDecoder(r.Body) never looks at it), so
// with body inspection on the middleware reads EVERY body except a clearly binary one:
//   - skipped (never read): image/* (but image/svg+xml, which is text), audio/*, video/*, font/*, and
//     application/octet-stream, zip, gzip, x-gzip, x-tar, x-bzip2, zstd, x-7z-compressed, x-rar-compressed, vnd.rar,
//     pdf, wasm, protobuf, x-protobuf, vnd.google.protobuf, grpc*, msgpack, x-msgpack, vnd.msgpack, cbor. Even then the
//     first 64 bytes are peeked: a body that starts like JSON ('{' or '[') or like UTF-16/32 text is read as below.
//   - every other body (JSON, forms, text, XML, multipart, a missing or unknown type), chunked or not, up to MaxRead
//     bytes (default bodyReadCap, 102,400: body-parser's 100 kB; Options.MaxRead raises it, up to 64 MiB). Every view
//     the app could take is inspected together: the body as JSON (an object or array, walked whole by the SSRF rule;
//     JSON.stringify of it is compact, so whitespace cannot push a field past MaxBody), a urlencoded form as
//     r.ParseForm reads it (a repeated key, an array), and multipart/form-data or multipart/mixed as
//     r.ParseMultipartForm reads it (each named part's value, quoted-printable undone, at most MaxRead bytes; a file
//     part's content too unless the part's own type is binary). A body that is none of these is its raw text (the
//     first MaxBody characters).
//   - gzip / deflate bodies are inflated first (net/http never inflates a request body, so the guard then sees more
//     than the app does, which is safe), at most MaxRead bytes.
//   - block mode only: a body the guard cannot read whole (past MaxRead), one in a content encoding it cannot undo,
//     or one in UTF-16 / UTF-32 (a BOM or the NUL pattern of JSON text in those encodings: encoding/json reads UTF-8
//     only, so the guard cannot read it the way the app would) is answered 413 / 415 / 415, as Express's body parser
//     answers it before the JS guard (or the app) ever runs. A legitimate body over MaxRead (an upload) is refused
//     too: raise Options.MaxRead for such routes. Observe mode never answers: such a body goes on, its first MaxRead
//     bytes checked.
// Headers repeated in the request are joined as Node's http module joins them for the rules; the raw values go in
// Info.RawHeaders too, so a decoy canary is found in any one of them. The request target is the raw target the server
// read; for an absolute-form target ("GET http://host/path") it is the path and query net/http hands the handler
// (r.URL.EscapedPath() and r.URL.RawQuery), whatever the host. The next handler always gets the body unchanged: every
// byte read is handed on, followed by the rest of the stream.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
)

var binaryTypes = map[string]bool{"application/octet-stream": true, "application/zip": true, "application/gzip": true,
	"application/x-gzip": true, "application/x-tar": true, "application/x-bzip2": true, "application/zstd": true,
	"application/x-7z-compressed": true, "application/x-rar-compressed": true, "application/vnd.rar": true,
	"application/pdf": true, "application/wasm": true, "application/protobuf": true, "application/x-protobuf": true,
	"application/vnd.google.protobuf": true, "application/msgpack": true, "application/x-msgpack": true,
	"application/vnd.msgpack": true, "application/cbor": true}

// mediaType is the lower-case type/subtype of a Content-Type value ("" when there is none).
func mediaType(contentType string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
}

// binaryType: a clearly binary body, never read (see the list above).
func binaryType(contentType string) bool {
	mt := mediaType(contentType)
	if binaryTypes[mt] || strings.HasPrefix(mt, "application/grpc") {
		return true
	}
	if mt == "image/svg+xml" {
		return false
	}
	for _, p := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(mt, p) {
			return true
		}
	}
	return false
}

// textStart: the first bytes of a body that reads as JSON or as UTF-16 / UTF-32 text, so it is read even under a
// binary type.
func textStart(b []byte) bool {
	if wideText(b) {
		return true
	}
	for _, c := range b {
		switch c {
		case ' ', '\t', '\n', '\r':
			continue
		case '{', '[', '"':
			return true
		}
		return false
	}
	return true // all whitespace so far: encoding/json skips any amount of it, so read the body
}

// wideText: a body in UTF-16 or UTF-32: a BOM, or the NUL pattern JSON text in those encodings starts with (two ASCII
// characters: 00 00 00 xx, xx 00 00 00, 00 xx 00 xx, xx 00 xx 00). encoding/json reads UTF-8 only.
func wideText(b []byte) bool {
	if len(b) >= 2 && (b[0] == 0xfe && b[1] == 0xff || b[0] == 0xff && b[1] == 0xfe) {
		return true
	}
	if len(b) < 4 {
		return false
	}
	if b[0] == 0 && b[1] == 0 && b[2] == 0xfe && b[3] == 0xff {
		return true
	}
	a := func(c byte) bool { return c >= 0x09 && c < 0x7f }
	z := func(c byte) bool { return c == 0 }
	return z(b[0]) && z(b[1]) && z(b[2]) && a(b[3]) || a(b[0]) && z(b[1]) && z(b[2]) && z(b[3]) ||
		z(b[0]) && a(b[1]) && z(b[2]) && a(b[3]) || a(b[0]) && z(b[1]) && a(b[2]) && z(b[3])
}

// add sets k, turning a repeated key into an array of its values (express.urlencoded(), r.ParseForm).
func (o *objBuilder) add(k string, v any) {
	if i, ok := o.idx[k]; ok {
		if arr, isArr := o.props[i].v.([]any); isArr {
			o.props[i].v = append(arr, v)
		} else {
			o.props[i].v = []any{o.props[i].v, v}
		}
		return
	}
	o.set(k, v)
}

// multipartFields reads a multipart body as r.ParseMultipartForm does (NextPart undoes quoted-printable): each named
// part's value, at most max bytes, a file part's content too unless its own type is binary. ok is false for a body
// that is not well-formed multipart; the caller then inspects the raw text.
func multipartFields(raw []byte, boundary string, max int) (jsObject, bool) {
	if boundary == "" {
		return nil, false
	}
	mr := multipart.NewReader(bytes.NewReader(raw), boundary)
	var o objBuilder
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			return o.done(), true
		}
		if err != nil {
			return nil, false
		}
		name := p.FormName()
		if name == "" || p.FileName() != "" && binaryType(p.Header.Get("Content-Type")) {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(p, int64(max)))
		if err != nil {
			return nil, false
		}
		o.add(name, utf8Text(b))
	}
}

// bodyValue is a body read whole, as every view the app could take of it (see the top of this file).
func bodyValue(raw []byte, contentType string, max int) any {
	text := utf8Text(raw)
	var views []any // the view the declared type names comes first, so it is the first within MaxBody
	mt := mediaType(contentType)
	switch {
	case mt == "application/x-www-form-urlencoded":
		views = append(views, parseForm(text))
	case mt == "multipart/form-data" || mt == "multipart/mixed":
		var fields jsObject
		ok := false
		if _, params, err := mime.ParseMediaType(contentType); err == nil {
			fields, ok = multipartFields(raw, params["boundary"], max)
		}
		if ok {
			views = append(views, fields)
		} else {
			views = append(views, text) // not well-formed multipart: its raw text
		}
	}
	if v, err := jsonParse(text); err == nil {
		switch v.(type) {
		case jsObject, []any:
			views = append(views, v)
		}
	}
	switch len(views) {
	case 0:
		return text
	case 1:
		if s, ok := views[0].(string); ok {
			return s
		}
		return parsedJSON{views[0]}
	}
	return parsedJSON{views}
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
		o.add(decParam(k), decParam(v))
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
// whole or not wanted, "too-large" for a body it could not read whole, "encoding" for one in a content encoding it
// cannot undo or in UTF-16 / UTF-32.
func (g *Guard) InfoFrom(r *http.Request) (info Info, unread string) {
	info = Info{Method: r.Method, URL: requestTarget(r), Headers: nodeHeaders(r.Header), RawHeaders: r.Header}
	if g.ipOf != nil {
		info.IP = g.callIPOf(r)
	} else {
		info.IP = g.ipFrom(splitHostPort(r.RemoteAddr), strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
	}
	if !g.inspectBody || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return info, ""
	}
	ct := r.Header.Get("Content-Type")
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	plain := enc == "" || enc == "identity"
	if binaryType(ct) {
		if !plain {
			return info, "" // compressed binary: net/http hands the app the compressed bytes, never text
		}
		head, _, err := readBody(r, 64)
		if err != nil {
			g.onError(err)
		}
		if !textStart(head) {
			return info, ""
		}
	}
	if !plain && enc != "gzip" && enc != "x-gzip" && enc != "deflate" {
		return info, "encoding"
	}
	if r.ContentLength > int64(g.maxRead) && g.Mode() == Block {
		return info, "too-large" // answered without reading it
	}
	raw, whole, err := readBody(r, g.maxRead)
	if err != nil {
		g.onError(err)
	}
	if !plain {
		var ok bool
		raw, ok = inflate(raw, enc, g.maxRead)
		whole = whole && ok
	}
	if wideText(raw) {
		info.Body = utf8Text(bytes.ReplaceAll(raw, []byte{0}, nil)) // observe mode: ASCII text in UTF-16 / UTF-32
		return info, "encoding"
	}
	if !whole {
		info.Body = utf8Text(raw)
		return info, "too-large"
	}
	info.Body = bodyValue(raw, ct, g.maxRead)
	return info, ""
}

// requestTarget is the raw target the server read (never a decoded path). An absolute-form target ("GET
// http://host/p?q") is the path and query net/http hands the handler, whatever its host: Go accepts hosts the WHATWG
// parser rejects (1.2.3.4.5, an IPv6 zone, '<'), so the URL text itself is never handed on.
func requestTarget(r *http.Request) string {
	t := r.RequestURI
	if t != "" && (strings.HasPrefix(t, "/") || t == "*") || r.URL == nil {
		if t == "" {
			return "/"
		}
		return t
	}
	p := r.URL.EscapedPath()
	if p == "" {
		p = r.URL.Opaque
	}
	if p == "" {
		p = "/"
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		p += "?" + r.URL.RawQuery
	}
	return p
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
