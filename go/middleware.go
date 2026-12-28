package xdefend

// Ready-made net/http middleware. It reads the RAW request target (never a path the server already decoded, which
// would decode twice), the headers, the source IP and, with body inspection on, the body: what a JavaScript app's
// body parser hands the JS guard (express.json() and friends), read here because Go has no parser in front.
//
// Bodies (the shared policy: python/xdefend/adapters.py, held by conformance/http-cases.json). A Go handler decodes
// a body whatever its Content-Type says (json.NewDecoder(r.Body) never looks at it), so with body inspection on every
// body is read, chunked or not, up to MaxRead bytes (default bodyReadCap, 102,400: body-parser's 100 kB), and Decide
// runs once per VIEW of it, each view whole (never joined to another view and cut at MaxBody):
//   - the raw text: UTF-8, UTF-8 without NULs, the UTF-16/32 text a BOM or the NUL pattern of JSON text names, and
//     the text of every declared charset (at most 4 distinct ones; more, or one this port cannot decode, is
//     uninspectable: this port decodes the UTF-8 family, ASCII, ISO-8859-1, windows-1252, UTF-16 and UTF-32);
//   - each text parsed as JSON (an object or array, or the first one when bytes follow it, as json.Decoder reads
//     it) and as a form (a declared form type, or text that is strictly k=v(&k=v)*): the whole form, and the first
//     and the last value of every repeated key.
//   - a declared binary type (image/, audio/, video/, font/, model/, application/octet-stream, pdf, zip, gzip,
//     x-tar, x-7z-compressed, wasm) is a hint only: the bytes read are sniffed (BOM-, UTF-16/32- and
//     whitespace-aware); a body that looks like JSON or text is read like any other, real binary bytes are never
//     inspected nor size-limited.
//   - multipart/*: scanned strictly (never mime/multipart), the WHOLE body, up to MaxUpload bytes (default 25 MiB;
//     past it "too-large"), spooled (memory up to 1 MiB, then a temporary file) and replayed to the next handler.
//     Anything the frameworks read differently makes the body uninspectable: a preamble, a delimiter not on its own
//     CRLF line, a backslash in a quoted Content-Disposition value, bytes after the closing delimiter other than a
//     CRLF epilogue, more than 1000 text fields or files, cut part headers. Text fields, and file parts (a part
//     with a non-empty sanitised file name, as Django reads it) whose first 4 KB look like JSON or text, are
//     inspected, MaxRead bytes in all; base64 / quoted-printable parts both decoded and raw.
//   - gzip / x-gzip / deflate are inflated first (at most MaxRead bytes; one gzip member, no trailing bytes); any
//     other Content-Encoding, and any on a multipart body, is not read.
//   - a body the guard could not read whole is "too-large" (past MaxRead, or a multipart body past MaxUpload) or
//     "encoding" (a Content-Encoding it cannot undo): block mode answers 413 / 415 after every rule and view,
//     observe mode only reports it. Disable "body.too-large", "body.encoding" or "body.uninspectable" to turn one off.
//   - a real binary multipart part is never inspected — a scanning blind spot. By default the upload still goes
//     through (the part passes un-scanned). With Options.StrictUploads the guard fails it closed instead: block mode
//     answers 403 (rule "body.unscanned"), observe mode reports it and never blocks. Default off, so an app that
//     accepts file uploads sees no change; it covers multipart parts only. Disable "body.unscanned" to turn it off.
// Headers repeated in the request are joined as Node's http module joins them for the rules; the raw values go in
// Info.RawHeaders too, so a decoy canary is found in any one of them. The request target is the raw target the server
// read; for an absolute-form target ("GET http://host/path") it is the path and query net/http hands the handler
// (r.URL.EscapedPath() and r.URL.RawQuery), whatever the host. The next handler always gets the body unchanged: every
// byte read is handed on, followed by the rest of the stream.

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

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

// readBody reads up to max+1 bytes of r.Body and puts the body back for the next handler. It returns what it read (at
// most max+1 bytes), whether the whole body was read (and is at most max bytes), and a read error other than EOF.
func readBody(r *http.Request, max int) ([]byte, bool, error) {
	orig := r.Body
	buf, err := io.ReadAll(io.LimitReader(orig, int64(max)+1))
	whole := err == nil && len(buf) <= max
	var rest io.Reader = orig
	if err != nil {
		rest = errReader{err}
	}
	r.Body = replayBody{io.MultiReader(bytes.NewReader(buf), rest), orig}
	return buf, whole, err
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
// body inspection on) the body's views, which it reads and puts back for the next handler. unread is "" when the body
// was read whole or not wanted, "too-large" for a body it could not read whole (past MaxRead, or a multipart body past
// MaxUpload), "encoding" for one in a content encoding it cannot undo.
func (g *Guard) InfoFrom(r *http.Request) (info Info, unread string) {
	info = Info{Method: r.Method, URL: requestTarget(r), Headers: nodeHeaders(r.Header), RawHeaders: r.Header, Request: r}
	if g.ipOf != nil {
		info.IP = g.callIPOf(r)
	} else {
		info.IP = g.ipFrom(splitHostPort(r.RemoteAddr), strings.Join(r.Header.Values("X-Forwarded-For"), ", "))
	}
	// FailClosedUnknownLength (0.1.10 item 21): net/http keeps Transfer-Encoding out of r.Header, so a body of unknown
	// length (ContentLength -1: chunked, or HTTP/2 with no Content-Length) is marked here; Decide refuses it only under a
	// slammed body-reading rule
	info.lengthKnown = r.ContentLength >= 0
	if g.failClosedUnknownLength && g.inspectBody && r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
		info.bodyUnread = true
	}
	// AUTO-SEC-W11D2 3 (W11D-4): an earlier handler drained the body and left nil / http.NoBody while the request still
	// says it has one (net/http sets ContentLength 0 for a request with no body, so any other value is a body the guard
	// never gets): unread under the option
	if g.failClosedUnknownLength && g.inspectBody && r.ContentLength != 0 && (r.Body == nil || r.Body == http.NoBody) {
		info.bodyUnread = true
	}
	if !g.inspectBody || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return info, ""
	}
	ct := r.Header.Get("Content-Type")
	kind, enc, unread := bodyPlan(ct, strings.Join(r.Header.Values("Content-Encoding"), ", "))
	var bv bodyViews
	switch {
	case unread != "":
	case kind == "multipart":
		scan, bad := startMultipart(ct, g.maxRead, g.maxUpload)
		switch {
		case bad:
			bv.uninspectable = true
		case scan == nil:
			bv, unread = g.readPlain("any", "", r, ct)
		case r.ContentLength > int64(g.maxUpload):
			unread = "too-large" // never read or spooled: the next handler reads the live stream
			if g.strictUploads && !g.tooLargeOn && g.unscannedOn {
				unread = "unscanned" // strict + body.too-large off: still fail closed, don't release an un-scanned over-cap body (F5 sibling)
			}
		default:
			bv, unread = g.readMultipart(scan, r)
		}
	case kind != "binary" && r.ContentLength > int64(g.maxRead) && g.tooLargeOn && g.Mode() == Block:
		unread = "too-large" // answered without reading it
	default:
		bv, unread = g.readPlain(kind, enc, r, ct)
	}
	if bv.views != nil || bv.uninspectable {
		info.Body = bv
	}
	// ("unscanned" is only ever set with body.unscanned on, so it needs no toggle check here)
	if unread == "too-large" && !g.tooLargeOn || unread == "encoding" && !g.encodingOn {
		unread = ""
		info.bodyUnread = true // a slammed body-reading rule still refuses it (Decide)
	}
	if bv.uninspectable && !g.uninspectOn || bv.unscanned {
		// also with StrictUploads off or body.unscanned disabled, and with no views at all: a part the guard could not
		// inspect is unread for a slammed body-reading rule
		info.bodyUnread = true
	}
	return info, unread
}

// readPlain reads up to MaxRead+1 bytes of a body that is not multipart (put back for the next handler).
func (g *Guard) readPlain(kind, enc string, r *http.Request, ct string) (bodyViews, string) {
	preParsed := formParsedBefore(r, ct)
	raw, whole, err := readBody(r, g.maxRead)
	if err != nil {
		g.onError(err)
	}
	views, ok, unread, opaque := bodyInfo(kind, enc, raw, whole, ct, g.maxRead)
	// an opaque binary plain body is unscanned (InfoFrom marks it unread for a slammed body rule); never a strict-uploads
	// refusal, which covers multipart parts only
	// a declared body that gave no bytes (an outer handler already read r.Body), a read error, a form an outer handler
	// already parsed, or a body read whole that is shorter than its known length was never (fully) scanned
	unscanned := opaque || err != nil || len(raw) == 0 && bodyDeclared(r) || preParsed || whole && shortOfLength(r, int64(len(raw)))
	return bodyViews{views: views, uninspectable: !ok, unscanned: unscanned}, unread
}

// formParsedBefore: an outer handler already parsed the form the app reads, so the bytes left in r.Body are not what
// the app acts on: a multipart form (r.MultipartForm), or an urlencoded one (r.PostForm; ParseForm reads the body only
// for that media type and sets PostForm to an empty map for every other type without reading anything, so a JSON body
// behind an r.FormValue call, or a multipart body behind a bare r.ParseForm, is still scanned as before; r.FormValue
// on a multipart body parses it and sets r.MultipartForm, which counts).
func formParsedBefore(r *http.Request, ct string) bool {
	if r.MultipartForm != nil {
		return true
	}
	if r.PostForm == nil {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	return err == nil && mt == "application/x-www-form-urlencoded"
}

// shortOfLength: a body read to its end gave fewer bytes than its known Content-Length (an outer handler read the rest
// first; net/http itself fails a short body with io.ErrUnexpectedEOF).
func shortOfLength(r *http.Request, n int64) bool {
	return r.ContentLength > 0 && n < r.ContentLength
}

// bodyDeclared: the request says it carries a body: a Content-Length other than 0 (-1 = unknown, HTTP/2 or chunked),
// a Transfer-Encoding, or a multipart form an outer handler already parsed.
func bodyDeclared(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.MultipartForm != nil
}

// readMultipart feeds the whole body (up to MaxUpload) to the scanner and a spooled copy the next handler reads,
// followed by whatever the guard left unread.
func (g *Guard) readMultipart(scan *multipartScan, r *http.Request) (bodyViews, string) {
	// recorded first: a form an outer handler already parsed is what the app reads, whatever the guard scans after it
	// (OR-ed into unscanned on every return; never into the "unscanned" marker, so StrictUploads alone is unchanged)
	preParsed := formParsedBefore(r, r.Header.Get("Content-Type"))
	orig := r.Body
	sp := &spool{}
	buf := make([]byte, 32<<10)
	var rest io.Reader = orig
	over, readErr := false, false
	var total int64
	for {
		n, err := orig.Read(buf)
		if n > 0 {
			total += int64(n)
			sp.write(buf[:n])
			scan.feed(buf[:n], false)
			if scan.overLimit() {
				over = true
				break
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			g.onError(err)
			rest = errReader{err}
			readErr = true
			break
		}
	}
	r.Body = &spooledBody{io.MultiReader(sp.reader(), rest), orig, sp}
	if over {
		// the guard stopped at MaxUpload; the rest goes to the handler uninspected
		if g.strictUploads && !g.tooLargeOn && g.unscannedOn {
			return bodyViews{unscanned: preParsed}, "unscanned" // strict + body.too-large off: fail closed, don't release the un-scanned remainder (F5 sibling)
		}
		return bodyViews{unscanned: preParsed}, "too-large"
	}
	scan.feed(nil, true)
	if scan.seen == 0 {
		// a declared body that gave no bytes (an outer handler already ran r.ParseMultipartForm / read r.Body) was
		// never scanned: unscanned, so a slammed body rule refuses it (nothing changes with no slam)
		return bodyViews{unscanned: readErr || bodyDeclared(r) || preParsed}, ""
	}
	views, bad, tooLarge := scan.result()
	// a pre-parsed form, or a body read to its end shorter than its known length (an outer handler read the first part):
	// the guard scanned only trailing bytes, so a slammed body rule refuses it
	unscanned := scan.unscanned || readErr || preParsed || !readErr && shortOfLength(r, total)
	// strict uploads: ANY part the guard could not fully inspect — an opaque binary part (scan.unscanned) OR bytes past
	// the read budget (tooLarge) — fails closed, decided here INDEPENDENTLY of body.too-large. The marker is chosen by
	// which rule is ENABLED, so the downstream enabled-state gate cannot drop the block: with body.unscanned on it is
	// "unscanned" (403); with it off the too-large signal (if any) keeps its own "too-large" answer, so disabling
	// body.unscanned does not lose a too-large block (F5 inverse). Outside strict mode the too-large outcome is unchanged.
	if g.strictUploads && !bad && (scan.unscanned || tooLarge) {
		if g.unscannedOn {
			return bodyViews{views: views, uninspectable: bad, unscanned: unscanned}, "unscanned"
		}
		// body.unscanned disabled: fall through so a too-large keeps "too-large" (and an opaque-only part releases)
	}
	if tooLarge {
		return bodyViews{views: views, uninspectable: bad, unscanned: unscanned}, "too-large"
	}
	return bodyViews{views: views, uninspectable: bad, unscanned: unscanned}, ""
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
// Check cannot see the response: with ResponseTripwire set, every request it lets through gets a not_scannable
// response_tripwire event (Reason "unscanned") and OnError is warned once; use CheckWrap (any framework) or
// Middleware for the tripwire.
func (g *Guard) Check(w http.ResponseWriter, r *http.Request) (pass bool) {
	pass, info := g.check(w, r)
	if pass && g.trip != nil && info.Method != "" {
		func() {
			defer func() { _ = recover() }() // fail open: the request still passes
			g.tripNotScannable(info, tripReasonUnscanned, "")
		}()
	}
	return pass
}

// check is Check that also hands back the request's Info (ok = it was built), for the response tripwire.
func (g *Guard) check(w http.ResponseWriter, r *http.Request) (pass bool, info Info) {
	defer func() {
		if e := recover(); e != nil {
			g.onError(errorString("xdefend: middleware: " + strings.TrimSpace(strings.Split(toString(e), "\n")[0])))
			pass = true
		}
	}()
	info, unread := g.InfoFrom(r)
	built := info
	d := g.Decide(info)
	resp := d.Respond
	// body.unscanned (strict uploads): a multipart part the guard could not fully inspect is a rule_match the Go port
	// decides HERE, not in Decide (which takes an already-parsed body). It fires in BOTH modes when no rule matched
	// (guard.js lines 801-813), only to the local OnEvent sink. unread == "unscanned" already implies StrictUploads and
	// that body.unscanned is enabled (InfoFrom drops it otherwise).
	if resp == nil && d.Rule == "" && unread == "unscanned" { // resp==nil: an early decoy/blocked-IP/held response already answered; do not also emit a phantom body.unscanned
		action := "observed"
		if g.Mode() == Block || d.forcedBody {
			action = "blocked"
		}
		g.emit(func() Event { return g.buildEvent("rule_match", action, "body.unscanned", "", info) })
		if g.console.reporter != nil {
			one := info
			one.Body = nil
			g.report(unscannedID, action, info, newRequestContext(&one, false, g.maxBody))
		}
	}
	// after every rule and view (InfoFrom drops a disabled one); a slammed body-reading rule (d.forcedBody) answers as
	// block mode does in observe mode too
	if resp == nil && unread != "" && (g.Mode() == Block || d.forcedBody) {
		switch unread {
		case "encoding":
			resp = unsupportedEncoding
		case "unscanned":
			resp = respond(spec.Guard.Responses.Blocked) // 403 Forbidden, matching body.uninspectable (an un-inspectable part)
		default:
			resp = payloadTooLarge
		}
	}
	if resp == nil {
		return true, built
	}
	if sb, ok := r.Body.(*spooledBody); ok {
		sb.sp.close() // blocked: the next handler never runs, so the spooled copy goes now
	}
	if d.Tarpit && resp == d.Respond {
		g.Tarpit(r.Context(), info.IP) // TARPIT (contain on): one bounded wait; a client that hangs up ends it and frees its slot
	}
	h := w.Header()
	h.Set("Content-Type", spec.Guard.Responses.ContentType)
	for k, v := range resp.Headers {
		h.Set(k, v)
	}
	w.WriteHeader(resp.Status)
	_, _ = io.WriteString(w, resp.Text)
	return false, built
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
//
// With the response tripwire on, a panicking handler sends nothing held and its panic propagates; a recovery middleware
// mounted OUTSIDE the guard then answers on the plain writer, and that page is never scanned (by design: the guard has
// finished). Mount your recovery middleware INSIDE the guard (its page is then scanned like any response), or make sure
// an outer one never echoes the panic value (a panic message that carries a decoy value would leave with no event).
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pass, info := g.check(w, r) // check closes the spool itself when it blocks
		if !pass {
			return
		}
		sb, _ := r.Body.(*spooledBody) // saved before next runs: a handler may wrap or replace r.Body
		if sb != nil {
			defer sb.sp.close() // a spooled multipart copy never outlives the request, even if next panics
		}
		if tw, r2, cleanup := g.tripWrap(w, r, info); tw != nil {
			finished := false
			defer func() {
				if !finished {
					tw.abort(false) // the handler panicked: nothing held is sent, what was delivered is still counted
				}
				cleanup()
			}()
			next.ServeHTTP(tw, r2)
			finished = true
			tw.finish() // not on the panic path: a panicking handler sends nothing held (leak-safe), its panic propagates
			return
		}
		next.ServeHTTP(w, r)
	})
}

// tripWrap puts the response tripwire around w (nil when it is off or the request's Info was not built): the writer the
// handler must use, the request it must see (block mode: no Range / If-Range / Accept-Charset, Accept-Encoding:
// identity) and a cleanup that removes a multipart form the handler parsed on that clone.
func (g *Guard) tripWrap(w http.ResponseWriter, r *http.Request, info Info) (*tripWriter, *http.Request, func()) {
	if g.trip == nil || info.Method == "" { // response tripwire (opt-in): only when the request's Info was built
		return nil, r, func() {}
	}
	tw := g.newTripWriter(w, info)
	tw.upReq = r.Header.Get("Upgrade") != ""
	if !tw.block {
		return tw, r, func() {}
	}
	r2 := tripRequest(r) // whole, plain bytes
	return tw, r2, func() {
		// net/http removes only the original request's multipart temp files: a form parsed on the clone is removed
		// here, on the panic path too
		if f := r2.MultipartForm; f != nil && f != r.MultipartForm {
			_ = f.RemoveAll()
		}
	}
}

// CheckWrap is Check for a framework that runs your handler on a plain http.ResponseWriter (echo, a hand-rolled router,
// any func(w, r) chain) and still wants the response tripwire: it decides r like Check and, when the request passes, returns the
// writer and request your handler must use instead of w and r, and a done func to DEFER right after (defer done()).
// done finishes the scan (a refused response is answered 403 in block mode, recorded in observe mode); on a panicking
// handler it sends nothing held, in block mode puts the header map back as it was at CheckWrap (the handler's staged
// headers are dropped; observe mode keeps them), in block mode commits a bodyless 500 on w when nothing has reached the client yet (so a crash never ends as
// an implicit empty 200; not for http.ErrAbortHandler, a client disconnect) and re-raises the panic. ALWAYS defer done when pass is true, even with the tripwire off: it also closes the
// spooled copy of a large multipart body (over 1 MiB it is a temporary file). With the tripwire off, w2 = w and r2 = r.
// When pass is false the guard has answered on w (as Check) and done does nothing. Never write to w after CheckWrap
// passes: bytes written there bypass the scan.
//
// Call done only after the handler has finished writing, error pages included: done delivers whatever the handler left
// deferred (a status set with WriteHeader and no body goes out then) and, in block mode, w2 is then FINISHED: a later
// WriteHeader, Write or Flush on it (also after a panicking handler's done) is never delivered, Write returns
// ErrWriteAfterDone, and the response gets one response_tripwire event with Action "late_write_refused" (OnError is
// warned once per guard). Mount a recovery middleware inside the guard so its page is written before done. In observe
// mode a late write is still scanned, recorded on a hit and forwarded.
//
// done must be the deferred function ITSELF (defer done()): wrapped, as in defer func() { done() }(), its recover()
// returns nil, so a panicking handler is finished like a normal return (its half-written page and staged headers go
// out under an implicit 200, no 500). On a panic unwind an OUTER recovery (echo's Recover / HTTPErrorHandler mounted
// outside the guard) keeps writing on w2: its page is refused (one late_write_refused event) and the client keeps the
// bodyless 500 done committed. Never put the plain writer w back for it: a page written on w is never scanned, and a
// recovery that prints the panic value (echo Debug, a custom error page) would deliver whatever the panic message
// carries, a decoy value included, with no event.
//
//	w := c.Response().Writer
//	pass, w2, r2, done := g.CheckWrap(w, c.Request())
//	if !pass { return nil }
//	defer done() // done ITSELF, never wrapped
//	c.Response().Writer = w2 // echo: hand the wrapped pair to the rest of the chain; never hand w back on a panic
//	c.SetRequest(r2)
//	if err := next(c); err != nil {
//		c.Error(err) // echo writes the error page now, through w2, before done scans it
//	}
//	return nil
func (g *Guard) CheckWrap(w http.ResponseWriter, r *http.Request) (pass bool, w2 http.ResponseWriter, r2 *http.Request, done func()) {
	pass, info := g.check(w, r) // check closes the spool itself when it blocks
	if !pass {
		return false, w, r, func() {}
	}
	sb, _ := r.Body.(*spooledBody) // saved now: the handler may wrap or replace r.Body
	closeSpool := func() {
		if sb != nil {
			sb.sp.close()
		}
	}
	var tw *tripWriter
	var cleanup func()
	func() {
		defer func() {
			if e := recover(); e != nil { // fail open: the request passes on the plain writer
				g.onError(errorString("xdefend: response tripwire: " + strings.TrimSpace(strings.Split(toString(e), "\n")[0])))
				tw, r2, cleanup = nil, r, func() {}
			}
		}()
		tw, r2, cleanup = g.tripWrap(w, r, info)
	}()
	var once bool
	if tw == nil { // tripwire off, or it failed open: done still closes the spooled body
		return true, w, r, func() {
			if once {
				return
			}
			once = true
			closeSpool()
		}
	}
	return true, tw, r2, func() {
		if once {
			return
		}
		once = true
		defer closeSpool()            // every path: clean, refused, and the re-raised panic
		if e := recover(); e != nil { // done is the deferred function itself, so recover sees the handler's panic
			// a crash with nothing on the wire answers a bodyless 500 (not an implicit empty 200); a client
			// disconnect (http.ErrAbortHandler) has no one to answer
			ae, _ := e.(error)
			tw.abort(!errors.Is(ae, http.ErrAbortHandler))
			cleanup()
			panic(e)
		}
		tw.finish()
		cleanup()
	}
}
