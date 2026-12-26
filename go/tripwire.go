package xdefend

// RESPONSE TRIPWIRE (opt-in, default OFF), ported from guard.js: Middleware inspects the OUTGOING response for
// operator-planted honey-markers (a canary API key, a secret-file sentinel). Block mode refuses a response that carries
// one (403 Forbidden text/plain, the original body and every staged header discarded) so a data dump never leaves the
// app; observe mode delivers the body unchanged and records a response_tripwire event. Same limits as the JS guard
// (conformance/tripwire-cases.json): each marker 8-512 characters counted as JS counts them (UTF-16 code units), at
// most 256 distinct markers, the first MaxScan bytes (default 65536, clamped to [256, 262144]) decoded as UTF-8, in the
// Content-Type charset (ISO-8859-1 / US-ASCII, windows-1252, UTF-16 and UTF-32; any other named charset is scanned as
// UTF-8 only and gets a not_scannable event when clean) and in the encoding a leading byte-order mark names (UTF-16 /
// UTF-32, LE or BE: a browser lets the BOM win over the declared charset), never buffered past that. FAIL OPEN: a panic in the wrapper delivers the original response (OnError told).
//
// Block mode defers WriteHeader and holds the body until MaxScan bytes or the handler returns, then replays the calls
// verbatim (so Content-Length and content sniffing are as before). A single write that fills the window is decided at
// once: only its head is held, and its tail streams live (nothing is ever held past MaxScan). Never silent (stricter than the JS adapter, see
// conformance expectStrict): a Flush() scans what is held first (a hit is refused, only a clean head goes live); a
// response that goes live in block mode (text/event-stream, after a clean flush) keeps being counted up to MaxScan and
// a delivered marker is recorded as "observed"; observe mode records as soon as MaxScan bytes are seen, else when the
// handler returns or panics (a client that disconnects early cannot skip it). A response with a Content-Encoding other
// than identity is passed through unscanned with a not_scannable event (Reason "encoding") EVERY time: mount
// compression OUTSIDE (before, wrapping) the guard. The encoding is read from the APP's headers before the head leaves
// the guard (its WriteHeader, Flush or first Write, in both modes), so an outer wrapper that sets Content-Encoding then
// does not switch the scan off. A clean, non-empty window in an undecodable charset (Reason "charset") or of a 206 /
// Content-Range partial body (Reason "partial": a marker may be split across ranges) also gets a not_scannable event;
// OnError is warned once per guard per reason. A response carrying X-Accel-Redirect / X-Sendfile /
// X-LiteSpeed-Location / X-Lighttpd-Send-File (non-empty) gets a not_scannable event (Reason "offload": the front
// server sends a file the guard never sees); any body the handler wrote is still scanned and refused on a hit. A 101
// Switching Protocols head, or an Upgrade request whose connection was hijacked (http.NewResponseController(w).Hijack()),
// gets one (Reason "upgrade": the socket is written directly). In block mode the handler sees the request without Range /
// If-Range / Accept-Charset (and no charset parameter in Accept) and with Accept-Encoding: identity, so the body it
// writes is whole, plain and in the server's default charset; a multipart form it parses on that request is removed
// when it returns (net/http only cleans up the original request's form). The tripwire runs in
// Middleware and CheckWrap; Check cannot see the response: with ResponseTripwire set, every request Check lets through
// gets a not_scannable event (Reason "unscanned") and OnError is warned once.

import (
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ResponseTripwire configures the response tripwire (Options.ResponseTripwire). nil, or no usable marker, = off.
type ResponseTripwire struct {
	// Markers: opaque strings that must never leave the app (each 8-512 characters, at most 256 distinct). Empty = off;
	// a non-empty list with no usable marker PANICS at New (fail loud: a typo'd list would silently leave this off).
	Markers []string
	// MaxScan: response bytes scanned (default 65536, clamped to [256, 262144]); a marker beyond it is not seen.
	MaxScan *float64
	// OnTimeout: "" / "open" / "closed"; any other value panics at New. Accepted for parity with the JS option; Go's
	// buffering never waits on a timer (as with the JS express() adapter), so it has no effect here.
	OnTimeout string
}

var (
	tripMaxScan = clampSpec{Default: 65536, Min: 256, Max: 262144}
	sseRe       = regexp.MustCompile(`(?i)^text/event-stream\b`)
)

const (
	tripMarkerMin   = 8
	tripMarkerMax   = 512
	tripMarkerCount = 256
)

type tripConfig struct {
	markers []string
	maxScan int
}

// utf16Len is JS String.length: an astral character counts 2, an invalid byte 1.
func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r == utf8.RuneError {
			n++
			continue
		}
		if r >= 0x10000 {
			n += 2 // a surrogate pair
		} else {
			n++
		}
	}
	return n
}

// parseTripwire mirrors guard.js: OnTimeout checked first, then the markers; panics where guard.js throws.
func parseTripwire(rt *ResponseTripwire) *tripConfig {
	if rt == nil {
		return nil
	}
	switch rt.OnTimeout {
	case "", "open", "closed":
	default:
		panic(`live guard: responseTripwire.onTimeout must be "open" or "closed" (got ` + strconv.Quote(jsSlice(rt.OnTimeout, 30)) + ")")
	}
	if len(rt.Markers) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var keep []string
	for _, m := range rt.Markers {
		if len(keep) >= tripMarkerCount {
			break
		}
		if n := utf16Len(m); n >= tripMarkerMin && n <= tripMarkerMax && !seen[m] {
			seen[m] = true
			keep = append(keep, m)
		}
	}
	if len(keep) == 0 {
		panic("live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)")
	}
	// floor: guard.js keeps a fractional maxScan but its byte cap is effectively floor(maxScan) (conformance cases)
	return &tripConfig{markers: keep, maxScan: int(math.Floor(clampOpt(rt.MaxScan, tripMaxScan)))}
}

// tripCount: how many distinct markers appear in the first cap bytes, decoded as UTF-8 (an invalid byte is U+FFFD).
func tripCount(buf []byte, cap int, markers []string) (n int) {
	defer func() {
		if recover() != nil {
			n = 0
		}
	}()
	if len(buf) > cap {
		buf = buf[:cap]
	}
	var sb strings.Builder
	sb.Grow(len(buf))
	for len(buf) > 0 {
		r, size := utf8.DecodeRune(buf)
		sb.WriteRune(r)
		buf = buf[size:]
	}
	text := sb.String()
	for _, m := range markers {
		if strings.Contains(text, m) {
			n++
		}
	}
	return n
}

// tripCountIn is tripCount over every decoding a browser could apply to the window: UTF-8, the Content-Type charset,
// and the UTF-16 / UTF-32 encoding a leading byte-order mark names (whatever the declared charset); a marker found in
// more than one counts once. unknown = the Content-Type names a
// charset this package cannot decode (the window was scanned as UTF-8 only).
func tripCountIn(buf []byte, cap int, markers []string, contentType string) (n int, unknown bool) {
	defer func() {
		if recover() != nil {
			n, unknown = 0, false
		}
	}()
	if len(buf) > cap {
		buf = buf[:cap]
	}
	texts := []string{tripUTF8(buf)}
	cs := ""
	if m := charsetRe.FindStringSubmatch(contentType); m != nil { // body.go's Content-Type charset pattern
		cs = strings.ToLower(strings.TrimSpace(m[1]))
	}
	switch cs {
	case "", "utf-8", "utf8":
	case "us-ascii", "ascii", "iso-8859-1", "iso8859-1", "iso_8859-1", "latin1", "l1", "cp819", "ibm819":
		texts = append(texts, singleByteText(buf, nil))
	case "windows-1252", "cp1252", "x-cp1252":
		texts = append(texts, singleByteText(buf, &cp1252))
	case "utf-16", "utf16":
		texts = append(texts, utf16Text(buf, !(len(buf) >= 2 && buf[0] == 0xFF && buf[1] == 0xFE)))
	case "utf-16be":
		texts = append(texts, utf16Text(buf, true))
	case "utf-16le":
		texts = append(texts, utf16Text(buf, false))
	case "utf-32", "utf32":
		texts = append(texts, utf32Text(buf, !(len(buf) >= 4 && buf[0] == 0xFF && buf[1] == 0xFE && buf[2] == 0 && buf[3] == 0)))
	case "utf-32be":
		texts = append(texts, utf32Text(buf, true))
	case "utf-32le":
		texts = append(texts, utf32Text(buf, false))
	default:
		unknown = true
	}
	switch {
	case len(buf) >= 4 && buf[0] == 0xFF && buf[1] == 0xFE && buf[2] == 0 && buf[3] == 0:
		// UTF-32LE, or UTF-16LE whose first character is U+0000: both readings
		texts = append(texts, utf32Text(buf, false), utf16Text(buf, false))
	case len(buf) >= 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0xFE && buf[3] == 0xFF:
		texts = append(texts, utf32Text(buf, true))
	case len(buf) >= 2 && buf[0] == 0xFE && buf[1] == 0xFF:
		texts = append(texts, utf16Text(buf, true))
	case len(buf) >= 2 && buf[0] == 0xFF && buf[1] == 0xFE:
		texts = append(texts, utf16Text(buf, false))
	}
	for _, m := range markers {
		for _, t := range texts {
			if strings.Contains(t, m) {
				n++
				break
			}
		}
	}
	return n, unknown
}

// tripUTF8: bytes as UTF-8, an invalid byte as U+FFFD (as tripCount decodes them)
func tripUTF8(buf []byte) string {
	var sb strings.Builder
	sb.Grow(len(buf))
	for len(buf) > 0 {
		r, size := utf8.DecodeRune(buf)
		sb.WriteRune(r)
		buf = buf[size:]
	}
	return sb.String()
}

// cp1252 maps windows-1252's 0x80-0x9F (0 = undefined, kept as the Latin-1 control character)
var cp1252 = [32]rune{0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178}

func singleByteText(buf []byte, high *[32]rune) string {
	var sb strings.Builder
	sb.Grow(len(buf))
	for _, b := range buf {
		r := rune(b)
		if high != nil && b >= 0x80 && b < 0xA0 && high[b-0x80] != 0 {
			r = high[b-0x80]
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func utf16Text(buf []byte, bigEndian bool) string {
	u := make([]uint16, 0, len(buf)/2)
	for i := 0; i+1 < len(buf); i += 2 {
		if bigEndian {
			u = append(u, uint16(buf[i])<<8|uint16(buf[i+1]))
		} else {
			u = append(u, uint16(buf[i+1])<<8|uint16(buf[i]))
		}
	}
	return string(utf16.Decode(u))
}

func utf32Text(buf []byte, bigEndian bool) string {
	var sb strings.Builder
	for i := 0; i+3 < len(buf); i += 4 {
		var v uint32
		if bigEndian {
			v = uint32(buf[i])<<24 | uint32(buf[i+1])<<16 | uint32(buf[i+2])<<8 | uint32(buf[i+3])
		} else {
			v = uint32(buf[i+3])<<24 | uint32(buf[i+2])<<16 | uint32(buf[i+1])<<8 | uint32(buf[i])
		}
		r := rune(v)
		if v > utf8.MaxRune || !utf8.ValidRune(r) {
			r = utf8.RuneError
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func encodedAs(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "identity" {
		return ""
	}
	return v
}

func (g *Guard) tripEvent(info Info, action string, count int) {
	g.emit(func() Event {
		ev := g.buildEvent("response_tripwire", action, "", strconv.Itoa(count), info)
		ev.HasRef = true
		return ev
	})
	// as guard.js emitTripTasks: the Reporter gets it too, with the minimal rule-match fields (never a marker or body);
	// not_scannable and late_write_refused stay local
	if g.console.reporter != nil {
		g.fire(func() {
			one := info
			one.Body = nil
			g.report("response.tripwire", action, info, newRequestContext(&one, false, g.maxBody))
		})
	}
}

// not_scannable reasons (as guard.js): a content-encoded body, a charset this package cannot decode (scanned as UTF-8
// only, nothing matched), a 206 / Content-Range partial body (a marker may be split across ranges, nothing matched).
const (
	tripReasonEncoding = iota
	tripReasonCharset
	tripReasonPartial
	tripReasonOffload   // X-Accel-Redirect / X-Sendfile / ...: the front server sends a file the guard never sees
	tripReasonUpgrade   // a 101 head or a hijacked connection: the socket is written directly
	tripReasonUnscanned // Check with ResponseTripwire set: Check cannot see the response
	tripReasonCount
)

var tripReasonNames = [tripReasonCount]string{"encoding", "charset", "partial", "offload", "upgrade", "unscanned"}

// tripOffloadHeaders hand the body to the front server (nginx, Apache, LiteSpeed, lighttpd): an offloaded file
var tripOffloadHeaders = [...]string{"X-Accel-Redirect", "X-Sendfile", "X-Litespeed-Location", "X-Lighttpd-Send-File"}

// tripNotScannable: a not_scannable event (no ref, Reason set) EVERY time a response passes unscanned; OnError is
// warned once per guard per reason (a mounting mistake should not flood the error log, but no response passes silently).
func (g *Guard) tripNotScannable(info Info, reason int, arg string) {
	if g.tripWarned[reason].CompareAndSwap(false, true) {
		var msg string
		switch reason {
		case tripReasonEncoding:
			msg = "response tripwire: a response is " + jsSlice(arg, 40) + "-encoded and was not scanned; mount your compression middleware OUTSIDE (wrapping) the guard so it scans the plaintext body (each such response gets a not_scannable event)"
		case tripReasonCharset:
			msg = "response tripwire: a response declares the charset " + jsSlice(arg, 60) + ", which cannot be decoded here; only its UTF-8 reading was scanned (each such response gets a not_scannable event)"
		case tripReasonOffload:
			msg = "response tripwire: a response carries " + arg + ", so the front server sends a file the guard never sees; only the body the handler wrote was scanned (each such response gets a not_scannable event)"
		case tripReasonUpgrade:
			msg = "response tripwire: an upgraded / hijacked connection (" + arg + ") writes to the socket directly and is not scanned (each such response gets a not_scannable event)"
		case tripReasonUnscanned:
			msg = "response tripwire: Check cannot see the response, so nothing it lets through is scanned; use CheckWrap or wrap the handler with Middleware instead (each such request gets a not_scannable event)"
		default:
			msg = "response tripwire: a 206 / Content-Range partial response was delivered with only the part seen scanned (a marker may be split across ranges; each such response gets a not_scannable event)"
		}
		g.onError(errors.New(msg))
	}
	g.emit(func() Event {
		ev := g.buildEvent("response_tripwire", "not_scannable", "", "", info)
		ev.Reason = tripReasonNames[reason]
		return ev
	})
}

// tripRequest: the request a block-mode handler sees: no Range / If-Range (a partial response could split a marker
// across requests) and Accept-Encoding: identity (a handler that compresses would hand the guard unscannable bytes).
// The original request (seen by any compression middleware outside the guard) is untouched.
func tripRequest(r *http.Request) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Header.Del("Range")
	r2.Header.Del("If-Range")
	r2.Header.Del("Accept-Charset")
	if vs := r2.Header.Values("Accept"); len(vs) > 0 {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = acceptWithoutCharset(v)
		}
		r2.Header["Accept"] = out
	}
	r2.Header.Set("Accept-Encoding", "identity")
	return r2
}

// acceptWithoutCharset drops every charset parameter from an Accept value (text/html;charset=utf-16 -> text/html).
func acceptWithoutCharset(v string) string {
	if !strings.Contains(v, ";") {
		return v
	}
	ranges := strings.Split(v, ",")
	for i, rg := range ranges {
		parts := strings.Split(rg, ";")
		keep := parts[:1]
		for _, p := range parts[1:] {
			name := p
			if eq := strings.IndexByte(p, '='); eq >= 0 {
				name = p[:eq]
			}
			if !strings.EqualFold(strings.TrimSpace(name), "charset") {
				keep = append(keep, p)
			}
		}
		ranges[i] = strings.Join(keep, ";")
	}
	return strings.Join(ranges, ",")
}

// ErrWriteAfterDone is what a block-mode tripwire writer's Write returns once the response is over: after CheckWrap's
// done ran (a panicking handler's done included), or after Middleware's handler returned. Nothing of such a write is
// sent; write the whole response (error pages included) before done runs.
var ErrWriteAfterDone = errors.New("xdefend: response tripwire: write after the response was finished (CheckWrap's done ran first): refused")

const (
	twBuffering = iota
	twPassthrough
	twBlocked
)

// tripWriter wraps the next handler's ResponseWriter for one request.
type tripWriter struct {
	w        http.ResponseWriter
	g        *Guard
	info     Info
	block    bool
	state    int
	status   int  // the handler's WriteHeader status (deferred in block mode)
	explicit bool // the handler called WriteHeader (a final, non-1xx status)
	started  bool // WriteHeader or a Write happened
	checked  bool
	reported bool        // the first MaxScan bytes were decided or recorded (once)
	unscan   bool        // a Content-Encoding body: never scanned
	csNoted  bool        // a not_scannable event for an undecodable charset or a partial body was emitted (once)
	offNoted bool        // the offload not_scannable event was emitted (once)
	upNoted  bool        // the upgrade not_scannable event was emitted (once)
	upReq    bool        // the request asked for a protocol upgrade (an Upgrade header)
	finished bool        // finish() or abort() ran: block mode is then TERMINAL (nothing later is delivered); observe keeps counting
	lateSeen bool        // the late_write_refused event was emitted (once)
	snap     http.Header // the header map when the writer was wrapped: abort puts it back while the head has not left
	held     [][]byte
	buf      []byte
}

func (g *Guard) newTripWriter(w http.ResponseWriter, info Info) *tripWriter {
	return &tripWriter{w: w, g: g, info: info, block: g.Mode() == Block, snap: w.Header().Clone()}
}

// terminal: block mode after finish / abort. A later WriteHeader, Write or Flush is never delivered (fail closed: a write
// after done could carry anything, and nothing would scan what follows it); one late_write_refused event per response and
// one OnError warning per guard.
func (t *tripWriter) terminal() bool {
	if !t.block || !t.finished {
		return false
	}
	if !t.lateSeen {
		t.lateSeen = true
		if t.g.lateWarned.CompareAndSwap(false, true) {
			t.g.onError(errors.New("response tripwire: a WriteHeader / Write / Flush after CheckWrap's done (or after the handler returned) was refused in block mode; call done only after the handler has finished writing, error pages included (each such response gets a late_write_refused event)"))
		}
		t.g.emit(func() Event { return t.g.buildEvent("response_tripwire", "late_write_refused", "", "", t.info) })
	}
	return true
}

// restoreHeaders puts the wrap-time header map back (block mode: a panicking handler's staged Content-Encoding / Length /
// Range / Type, Set-Cookie and offload headers must not reach a recovery page written on the plain writer)
func (t *tripWriter) restoreHeaders() {
	h := t.w.Header()
	for k := range h {
		delete(h, k)
	}
	for k, v := range t.snap {
		h[k] = append([]string(nil), v...)
	}
}

func (t *tripWriter) Header() http.Header { return t.w.Header() }

// Unwrap lets http.ResponseController reach the server's writer (deadlines, full duplex).
func (t *tripWriter) Unwrap() http.ResponseWriter { return t.w }

func (t *tripWriter) collect(p []byte) {
	if room := t.g.trip.maxScan - len(t.buf); room > 0 && len(p) > 0 {
		if len(p) > room {
			p = p[:room]
		}
		t.buf = append(t.buf, p...)
	}
}

// count: a live byte stream's first MaxScan bytes are counted; a delivered marker is recorded once as "observed".
func (t *tripWriter) count(p []byte) {
	if t.reported || t.unscan {
		return
	}
	t.collect(p)
	if len(t.buf) >= t.g.trip.maxScan {
		t.report()
	}
}

// report decides the window once: a marker is recorded as "observed"; a clean window is final only when it is full,
// so an empty or short window (finish before the handler wrote everything, e.g. an observe-mode write after done)
// keeps counting and a later marker is still recorded.
func (t *tripWriter) report() {
	if t.reported || t.unscan {
		return
	}
	c, unknown := t.scan()
	if c > 0 {
		t.reported = true
		t.g.tripEvent(t.info, "observed", c)
		return
	}
	if len(t.buf) >= t.g.trip.maxScan {
		t.reported = true
	}
	t.cleanButPartly(unknown)
}

// late: a write after finish is counted and the window decided at once (nothing else will run report again)
func (t *tripWriter) late(p []byte) {
	t.count(p)
	if t.finished {
		t.report()
	}
}

// scan counts the window in UTF-8 and in the response's charset (the Content-Type set so far)
func (t *tripWriter) scan() (int, bool) {
	return tripCountIn(t.buf, t.g.trip.maxScan, t.g.trip.markers, t.w.Header().Get("Content-Type"))
}

// cleanButPartly: a clean scan of a non-empty window that was not a full reading says so, once per response (as
// guard.js): a charset this package cannot decode (scanned as UTF-8 only), else a 206 / Content-Range partial body
// (only this range was seen; a marker may be split across ranges).
func (t *tripWriter) cleanButPartly(unknown bool) {
	if t.csNoted || t.unscan || len(t.buf) == 0 {
		return
	}
	if unknown {
		t.csNoted = true
		t.g.tripNotScannable(t.info, tripReasonCharset, t.w.Header().Get("Content-Type"))
	} else if t.status == http.StatusPartialContent || t.w.Header().Get("Content-Range") != "" {
		t.csNoted = true
		t.g.tripNotScannable(t.info, tripReasonPartial, "")
	}
}

// offloadCheck: an offload header with a value is one not_scannable "offload" event per response. Scanning goes on (a
// body the handler wrote is still held and refused on a hit).
func (t *tripWriter) offloadCheck() {
	if t.offNoted {
		return
	}
	h := t.w.Header()
	for _, name := range tripOffloadHeaders {
		if strings.TrimSpace(h.Get(name)) != "" {
			t.offNoted = true
			t.g.tripNotScannable(t.info, tripReasonOffload, name)
			return
		}
	}
}

// upgraded: one not_scannable "upgrade" event per response
func (t *tripWriter) upgraded(what string) {
	if !t.upNoted {
		t.upNoted = true
		t.g.tripNotScannable(t.info, tripReasonUpgrade, what)
	}
}

// firstCheck runs once, at the first write or flush: an encoded body is never scanned (a not_scannable event);
// a block-mode text/event-stream goes live (and is still counted). true = go live now.
func (t *tripWriter) firstCheck() bool {
	if t.checked {
		return false
	}
	t.checked = true
	if !t.block {
		t.offloadCheck() // observe: the head leaves now (block mode reports it in live(): a refusal never offloads)
	}
	h := t.w.Header()
	if enc := encodedAs(h.Get("Content-Encoding")); enc != "" {
		t.unscan, t.reported = true, true
		t.g.tripNotScannable(t.info, tripReasonEncoding, enc)
		return true
	}
	return t.block && sseRe.MatchString(h.Get("Content-Type"))
}

// decide: a held head with a marker is refused; a clean one goes live (still counted when the window is not full).
func (t *tripWriter) decide() {
	c, unknown := t.scan()
	if c > 0 {
		t.reported = true
		t.refuse(c)
		return
	}
	if len(t.buf) >= t.g.trip.maxScan {
		t.reported = true
	}
	t.cleanButPartly(unknown)
	t.live()
}

func (t *tripWriter) recoverTo(fn func()) {
	defer func() {
		if e := recover(); e != nil {
			t.g.onError(errors.New("xdefend: response tripwire: " + toString(e)))
		}
	}()
	fn()
}

func (t *tripWriter) failOpen(e any) {
	t.g.onError(errors.New("xdefend: response tripwire: " + toString(e)))
	t.live()
}

func (t *tripWriter) WriteHeader(code int) {
	if t.terminal() {
		return
	}
	informational := code >= 100 && code < 200
	if code == http.StatusSwitchingProtocols {
		t.recoverTo(func() { t.upgraded("101 Switching Protocols") })
	}
	if !t.block {
		// observe: decide encoded-or-not from the APP's headers before the head leaves the guard: an outer wrapper
		// (compression mounted outside, as documented) may set Content-Encoding inside this WriteHeader on bytes the
		// guard sees as plaintext, which must not switch the scan off
		if !informational {
			t.recoverTo(func() {
				if t.status == 0 {
					t.status = code // for the partial (206) check only; the head is never replayed in observe mode
				}
				t.firstCheck()
			})
		}
		t.w.WriteHeader(code)
		return
	}
	if t.state != twBuffering || informational {
		t.w.WriteHeader(code)
		return
	}
	if !t.explicit {
		t.status, t.explicit, t.started = code, true, true
	}
}

// live replays what is held and streams the rest unscanned.
func (t *tripWriter) live() {
	if t.state != twBuffering {
		return
	}
	t.state = twPassthrough
	t.offloadCheck() // the head leaves now: an offload header is reported (a refused response never offloads)
	if !t.unscan && (len(t.buf) > 0 || !t.finished) {
		// a Content-Encoding set after the first Write still reaches the client (the head was deferred): what was held
		// was scanned as plaintext, or (a Flush mid-response, even with nothing held, e.g. after an empty first Write)
		// the bytes still to come stream unscanned, so the body is not scannable and says so (never silent). Only a
		// response that finished with no body (HEAD of a precompressed asset, a 304) scanned nothing and stays quiet.
		if enc := encodedAs(t.w.Header().Get("Content-Encoding")); enc != "" {
			t.unscan, t.reported = true, true
			t.g.tripNotScannable(t.info, tripReasonEncoding, enc)
		}
	}
	if t.explicit {
		t.w.WriteHeader(t.status)
	}
	held := t.held
	t.held = nil
	for _, h := range held {
		if _, err := t.w.Write(h); err != nil {
			break
		}
	}
}

func (t *tripWriter) refuse(n int) {
	t.state = twBlocked
	t.held = nil
	h := t.w.Header()
	for k := range h {
		delete(h, k)
	}
	h.Set("Content-Type", spec.Guard.Responses.ContentType)
	t.w.WriteHeader(spec.Guard.Responses.Blocked.Status)
	_, _ = io.WriteString(t.w, spec.Guard.Responses.Blocked.Text)
	t.g.tripEvent(t.info, "blocked", n)
}

func (t *tripWriter) Write(p []byte) (n int, err error) {
	if t.terminal() {
		return 0, ErrWriteAfterDone
	}
	if !t.block {
		t.recoverTo(func() {
			t.firstCheck()
			t.late(p)
		})
		return t.w.Write(p)
	}
	switch t.state {
	case twBlocked:
		return len(p), nil // the refusal is complete: the handler's later writes are swallowed
	case twPassthrough:
		t.recoverTo(func() { t.late(p) })
		return t.w.Write(p)
	}
	heldN, goLive := 0, false
	func() {
		defer func() {
			if e := recover(); e != nil {
				t.g.onError(errors.New("xdefend: response tripwire: " + toString(e)))
				goLive = true
			}
		}()
		t.started = true
		if t.firstCheck() {
			goLive = true
			return
		}
		if len(p) == 0 {
			return
		}
		// hold only what fits the window: a write that fills it is decided now, and the rest of it goes live below
		head := p
		if room := t.g.trip.maxScan - len(t.buf); len(head) > room {
			if room < 0 {
				room = 0
			}
			head = p[:room]
		}
		t.held = append(t.held, append([]byte(nil), head...))
		heldN = len(head)
		t.collect(head)
		if len(t.buf) >= t.g.trip.maxScan {
			t.decide()
		}
	}()
	if goLive {
		t.live() // a panic, an encoded body or a block-mode event stream: what is held goes out first
	}
	if t.state != twPassthrough {
		return len(p), nil // held whole (it fit the window), or refused
	}
	tail := p[heldN:] // the held head was replayed by live(); the tail streams (a full window: already counted)
	if len(tail) == 0 {
		return len(p), nil
	}
	t.recoverTo(func() { t.late(tail) })
	n, err = t.w.Write(tail)
	return heldN + n, err
}

// Flush scans what is held first: a marker is refused (403), only a clean head goes live (and is still counted up to
// MaxScan, so a marker written after the flush is recorded as "observed"). Stricter than the JS flushHeaders rule.
func (t *tripWriter) Flush() {
	if t.terminal() || t.state == twBlocked {
		return
	}
	if !t.block {
		t.recoverTo(func() { t.firstCheck() }) // observe: the head may leave now (see WriteHeader)
	}
	if t.block && t.state == twBuffering {
		func() {
			defer func() {
				if e := recover(); e != nil {
					t.failOpen(e)
				}
			}()
			t.started = true
			if t.firstCheck() {
				t.live()
				return
			}
			t.decide()
		}()
		if t.state == twBlocked {
			return
		}
	}
	if f, ok := t.w.(http.Flusher); ok {
		f.Flush()
	}
}

// No Hijack method: this package imports no network code (net.Conn would). A WebSocket upgrade through
// http.NewResponseController(w).Hijack() reaches the server's writer via Unwrap (finish() then flags it not_scannable
// "upgrade"); a direct w.(http.Hijacker) assertion fails while the tripwire is on (mount the guard without
// ResponseTripwire on upgrade routes).

// hijacked: an Upgrade request the handler answered without writing through the guard: a zero-length Write on the
// server's writer reports http.ErrHijacked when the connection was taken over (no bytes, nothing logged); on a
// connection that was not, it only sends the implicit 200 head the server sends anyway when the handler returns.
func (t *tripWriter) hijacked() bool {
	if !t.upReq || t.started || t.upNoted {
		return false
	}
	_, err := t.w.Write(nil)
	return errors.Is(err, http.ErrHijacked)
}

// finish runs after the handler returned normally: a held response (a deferred status with or without a body) is scanned
// and refused or delivered now; observe mode records a hit. Then block mode is terminal (see terminal). (A panicking
// handler skips it: abort runs instead, nothing held is sent, the panic propagates as without the tripwire.)
func (t *tripWriter) finish() {
	t.finished = true
	defer func() {
		if e := recover(); e != nil {
			t.failOpen(e)
		}
	}()
	if !t.block || (t.state == twBuffering && !t.started) {
		t.offloadCheck() // a handler that only set the header (no body, no WriteHeader): the server sends the head now
	}
	if t.state != twBlocked {
		if t.hijacked() {
			t.upgraded("a hijacked connection")
			return
		}
	}
	if !t.block || t.state == twPassthrough {
		t.report() // observe mode, or a block-mode response that went live: a delivered marker is recorded
		return
	}
	if t.state != twBuffering || !t.started {
		return
	}
	t.decide()
}

// abort runs when the handler panicked (http.ErrAbortHandler on a client disconnect included): nothing held is sent;
// bytes already delivered (observe mode, or live) are counted, so an early disconnect cannot skip the event. In block
// mode, while the head has not left, the header map goes back to its wrap-time snapshot (the handler's staged headers
// are dropped); observe mode is transparent and keeps them (CORS, request id ... reach an outer recovery's 500). In
// block mode the writer is then terminal: a recovery middleware's page written through w2 is never delivered (mount it
// inside the guard); a page an OUTER recovery writes on the plain writer is never scanned (it must not echo the panic
// value). Observe mode keeps scanning and forwarding late chunks.
//
// commit500 (CheckWrap's done only, never for http.ErrAbortHandler): in block mode with NOTHING on the wire yet, a
// bodyless 500 is committed on the underlying writer after the header map is restored, so a crash (whose recovery page
// through w2 is refused) never ends as an implicit empty 200. Middleware passes false: its outer recovery holds the
// plain writer and answers there.
func (t *tripWriter) abort(commit500 bool) {
	t.finished = true
	t.recoverTo(func() {
		if t.block && t.state == twBuffering {
			t.held, t.buf = nil, nil
			t.restoreHeaders()
			if commit500 {
				t.w.Header().Del("Content-Length") // bodyless: a wrap-time length must not make the client wait
				t.w.WriteHeader(http.StatusInternalServerError)
			}
			return
		}
		if !t.block || t.state == twPassthrough {
			t.report()
		}
	})
}
