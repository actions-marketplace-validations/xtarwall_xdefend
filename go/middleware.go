package xdefend

// Ready-made net/http middleware. It reads the RAW request target (never a path the server already decoded, which
// would decode twice), the headers, the source IP and, with body inspection on, the body: what a JavaScript app's
// body parser hands the JS guard (express.json() and friends), read here because Go has no parser in front.
//
// Bodies, as the JS guard sees them behind Express's parsers:
//   - JSON (application/json, *+json), chunked or not, up to MaxRead bytes: parsed, and walked whole by the SSRF rule
//     (a URL past MaxBody is still found); the text rules read its first MaxBody characters.
//   - forms (application/x-www-form-urlencoded), text/*, XML and GraphQL: read as text (MaxBody characters); the SSRF
//     rule splits a form at '&' and %-decodes each part.
//   - gzip / deflate bodies are inflated first (as body-parser does), at most MaxRead bytes.
//   - in block mode, a JSON or form body the guard cannot read whole (over MaxRead, or a content encoding it cannot
//     undo) is answered 413 / 415 as Express's body parser answers it before the JS guard ever runs; in observe mode
//     it goes on, and its first MaxRead bytes are checked.
//   - other types (multipart, binary) are not read, as in JS.
// The next handler always gets the body unchanged: every byte read is handed on, followed by the rest of the stream.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var textTypeRe = regexp.MustCompile(`^(?:application/(?:json|[0-9A-Za-z_.+-]+\+json|x-www-form-urlencoded|graphql|xml|[0-9A-Za-z_.+-]+\+xml)|text/[0-9A-Za-z_.+-]+)$`)

type bodyKind int

const (
	bodyNone bodyKind = iota
	bodyJSON
	bodyForm
	bodyText
)

func kindOf(contentType string) bodyKind {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case !textTypeRe.MatchString(ct):
		return bodyNone
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		return bodyJSON
	case ct == "application/x-www-form-urlencoded":
		return bodyForm
	}
	return bodyText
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
	info = Info{Method: r.Method, URL: target, Headers: r.Header}
	if g.ipOf != nil {
		info.IP = g.ipOf(r)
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
	strict := kind == bodyJSON || kind == bodyForm
	if enc != "" && enc != "identity" && enc != "gzip" && enc != "x-gzip" && enc != "deflate" {
		if strict {
			return info, "encoding"
		}
		return info, ""
	}
	if strict && r.ContentLength > int64(g.maxRead) && g.Mode() == Block {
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
	default:
		info.Body = utf8Text(raw)
	}
	if strict && !whole {
		return info, "too-large"
	}
	return info, ""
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
