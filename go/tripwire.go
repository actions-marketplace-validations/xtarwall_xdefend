package xdefend

// RESPONSE TRIPWIRE (opt-in, default OFF), ported from guard.js: Middleware inspects the OUTGOING response for
// operator-planted honey-markers (a canary API key, a secret-file sentinel). Block mode refuses a response that carries
// one (403 Forbidden text/plain, the original body and every staged header discarded) so a data dump never leaves the
// app; observe mode delivers the body unchanged and records a response_tripwire event. Same limits as the JS guard
// (conformance/tripwire-cases.json): each marker 8-512 characters counted as JS counts them (UTF-16 code units), at
// most 256 distinct markers, the first MaxScan bytes (default 65536, clamped to [256, 262144]) decoded as UTF-8 and
// never buffered past that. FAIL OPEN: a panic in the wrapper delivers the original response (OnError told).
//
// Block mode defers WriteHeader and holds the body until MaxScan bytes or the handler returns, then replays the calls
// verbatim (so Content-Length and content sniffing are as before). Never silent (stricter than the JS adapter, see
// conformance expectStrict): a Flush() scans what is held first (a hit is refused, only a clean head goes live); a
// response that goes live in block mode (text/event-stream, after a clean flush) keeps being counted up to MaxScan and
// a delivered marker is recorded as "observed"; observe mode records as soon as MaxScan bytes are seen, else when the
// handler returns or panics (a client that disconnects early cannot skip it). A response with a Content-Encoding other
// than identity is passed through unscanned with a not_scannable event EVERY time (OnError warned once per guard):
// mount compression OUTSIDE (before, wrapping) the guard. In block mode the handler sees the request without Range /
// If-Range and with Accept-Encoding: identity, so the body it writes is whole and scannable. The tripwire runs in
// Middleware only; Check cannot see the response.

import (
	"errors"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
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
}

// tripNotScannable: a not_scannable event (no ref) EVERY time a response passes unscanned; OnError is warned once per
// guard (a mounting mistake should not flood the error log, but no response passes silently).
func (g *Guard) tripNotScannable(info Info, enc string) {
	if g.tripWarned.CompareAndSwap(false, true) {
		g.onError(errors.New("response tripwire: a response is " + jsSlice(enc, 40) + "-encoded and was not scanned; mount your compression middleware OUTSIDE (wrapping) the guard so it scans the plaintext body (each such response gets a not_scannable event)"))
	}
	g.emit(func() Event { return g.buildEvent("response_tripwire", "not_scannable", "", "", info) })
}

// tripRequest: the request a block-mode handler sees: no Range / If-Range (a partial response could split a marker
// across requests) and Accept-Encoding: identity (a handler that compresses would hand the guard unscannable bytes).
// The original request (seen by any compression middleware outside the guard) is untouched.
func tripRequest(r *http.Request) *http.Request {
	r2 := r.Clone(r.Context())
	r2.Header.Del("Range")
	r2.Header.Del("If-Range")
	r2.Header.Set("Accept-Encoding", "identity")
	return r2
}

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
	status   int  // a deferred explicit WriteHeader
	explicit bool // the handler called WriteHeader
	started  bool // WriteHeader or a Write happened
	checked  bool
	reported bool // the first MaxScan bytes were decided or recorded (once)
	unscan   bool // a Content-Encoding body: never scanned
	held     [][]byte
	buf      []byte
}

func (g *Guard) newTripWriter(w http.ResponseWriter, info Info) *tripWriter {
	return &tripWriter{w: w, g: g, info: info, block: g.Mode() == Block}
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

func (t *tripWriter) report() {
	if t.reported || t.unscan {
		return
	}
	t.reported = true
	if c := tripCount(t.buf, t.g.trip.maxScan, t.g.trip.markers); c > 0 {
		t.g.tripEvent(t.info, "observed", c)
	}
}

// firstCheck runs once, at the first write or flush: an encoded body is never scanned (a not_scannable event);
// a block-mode text/event-stream goes live (and is still counted). true = go live now.
func (t *tripWriter) firstCheck() bool {
	if t.checked {
		return false
	}
	t.checked = true
	h := t.w.Header()
	if enc := encodedAs(h.Get("Content-Encoding")); enc != "" {
		t.unscan, t.reported = true, true
		t.g.tripNotScannable(t.info, enc)
		return true
	}
	return t.block && sseRe.MatchString(h.Get("Content-Type"))
}

// decide: a held head with a marker is refused; a clean one goes live (still counted when the window is not full).
func (t *tripWriter) decide() {
	if c := tripCount(t.buf, t.g.trip.maxScan, t.g.trip.markers); c > 0 {
		t.reported = true
		t.refuse(c)
		return
	}
	if len(t.buf) >= t.g.trip.maxScan {
		t.reported = true
	}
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
	if !t.block || t.state != twBuffering || (code >= 100 && code < 200) {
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
	if !t.block {
		t.recoverTo(func() {
			t.firstCheck()
			t.count(p)
		})
		return t.w.Write(p)
	}
	switch t.state {
	case twBlocked:
		return len(p), nil // the refusal is complete: the handler's later writes are swallowed
	case twPassthrough:
		t.recoverTo(func() { t.count(p) })
		return t.w.Write(p)
	}
	goLive, done, appended := false, false, false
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
			done = true
			return
		}
		t.held = append(t.held, append([]byte(nil), p...))
		appended = true
		t.collect(p)
		if len(t.buf) >= t.g.trip.maxScan {
			t.decide()
		}
		done = true
	}()
	if done && !goLive {
		return len(p), nil
	}
	t.live()
	if appended {
		return len(p), nil // this write was already held and has just been replayed
	}
	t.recoverTo(func() { t.count(p) })
	return t.w.Write(p)
}

// Flush scans what is held first: a marker is refused (403), only a clean head goes live (and is still counted up to
// MaxScan, so a marker written after the flush is recorded as "observed"). Stricter than the JS flushHeaders rule.
func (t *tripWriter) Flush() {
	if t.state == twBlocked {
		return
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
// http.NewResponseController(w).Hijack() reaches the server's writer via Unwrap; a direct w.(http.Hijacker) assertion
// fails while the tripwire is on (mount the guard without ResponseTripwire on upgrade routes).

// finish runs after the handler returned normally: a held response is scanned and refused or delivered; observe mode
// records a hit. (A panicking handler skips it: nothing held is sent, the panic propagates as without the tripwire.)
func (t *tripWriter) finish() {
	defer func() {
		if e := recover(); e != nil {
			t.failOpen(e)
		}
	}()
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
// bytes already delivered (observe mode, or live) are counted, so an early disconnect cannot skip the event.
func (t *tripWriter) abort() {
	t.recoverTo(func() {
		if !t.block || t.state == twPassthrough {
			t.report()
		}
	})
}
