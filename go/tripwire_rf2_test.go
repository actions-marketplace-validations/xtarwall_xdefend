package xdefend

// RF-2 (REVIEW-XD-PR47): a leading BOM wins over the declared charset; offload headers, upgraded / hijacked
// connections and Check with ResponseTripwire set are never silent (not_scannable with a Reason).

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reasons(evs []Event) string {
	var out []string
	for _, e := range evs {
		s := e.Action
		if e.Reason != "" {
			s += ":" + e.Reason
		}
		if e.Action != "not_scannable" {
			s += "/" + e.Ref
		}
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func encodeUTF32BE(s string) []byte {
	var out []byte
	for _, r := range s {
		out = append(out, byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
	}
	return out
}

func TestTripwireBOMOverridesTheDeclaredCharset(t *testing.T) {
	text := "<p>" + gMark + "</p>"
	bodies := map[string][]byte{
		"utf-16le": encodeUTF16(text, false, true),
		"utf-16be": encodeUTF16(text, true, true),
		"utf-32le": append([]byte{0xFF, 0xFE, 0, 0}, encodeUTF32LE(text)...),
		"utf-32be": append([]byte{0, 0, 0xFE, 0xFF}, encodeUTF32BE(text)...),
	}
	for name, body := range bodies {
		for _, ct := range []string{"text/html; charset=utf-8", "text/html", "text/html; charset=iso-8859-1"} {
			for _, mode := range []Mode{Block, Observe} {
				var evs []Event
				var errs []error
				res := tripServe(tripGuard(mode, &evs, &errs, nil), 200, map[string]string{"Content-Type": ct},
					[][]byte{body}, nil, "/x", "ua")
				want, wantEv := 403, "blocked/1"
				if mode == Observe {
					want, wantEv = 200, "observed/1"
				}
				if res.StatusCode != want || reasons(evs) != wantEv {
					t.Fatalf("%s as %q (%v): status %d events %q", name, ct, mode, res.StatusCode, reasons(evs))
				}
			}
		}
	}
	// a clean BOM body passes; a BOM not at the start is not a BOM
	if n, _ := tripCountIn(encodeUTF16("clean page", false, true), 4096, []string{gMark}, "text/html"); n != 0 {
		t.Fatal("clean BOM body counted")
	}
	if n, _ := tripCountIn(append([]byte("x"), encodeUTF16(gMark, false, true)...), 4096, []string{gMark}, ""); n != 0 {
		t.Fatal("a BOM after the first byte is not sniffed")
	}
}

func TestTripwireOffloadHeadersAreNotScannable(t *testing.T) {
	for _, hdr := range []string{"X-Accel-Redirect", "X-Sendfile", "X-LiteSpeed-Location", "X-Lighttpd-Send-File"} {
		for _, mode := range []Mode{Block, Observe} {
			for _, writeHead := range []bool{false, true} {
				var evs []Event
				var errs []error
				g := tripGuard(mode, &evs, &errs, nil)
				h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set(hdr, "/protected/report.pdf")
					if writeHead {
						w.WriteHeader(200)
					}
				}))
				for i := 0; i < 2; i++ {
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, httptest.NewRequest("GET", "/download", nil))
					if rec.Code != 200 || rec.Header().Get(hdr) == "" {
						t.Fatalf("%s %v: the offload response is delivered (%d)", hdr, mode, rec.Code)
					}
				}
				if reasons(evs) != "not_scannable:offload,not_scannable:offload" {
					t.Fatalf("%s %v head=%v: events %q", hdr, mode, writeHead, reasons(evs))
				}
				if len(errs) != 1 || !strings.Contains(errs[0].Error(), "front server") || strings.Contains(errs[0].Error(), "/protected") {
					t.Fatalf("%s: warned once, never the path: %v", hdr, errs)
				}
			}
		}
	}
	// a body the handler wrote is still scanned: block refuses, observe records
	for _, mode := range []Mode{Block, Observe} {
		var evs []Event
		var errs []error
		res := tripServe(tripGuard(mode, &evs, &errs, nil), 200, map[string]string{"X-Sendfile": "/f"},
			[][]byte{[]byte("x " + gMark)}, nil, "/x", "ua")
		want, wantEv := 403, "blocked/1" // refused: never reaches the front server (as guard.js)
		if mode == Observe {
			want, wantEv = 200, "not_scannable:offload,observed/1"
		}
		if res.StatusCode != want || reasons(evs) != wantEv {
			t.Fatalf("%v: status %d events %q", mode, res.StatusCode, reasons(evs))
		}
		// an empty value is no offload
		evs = nil
		tripServe(tripGuard(mode, &evs, &errs, nil), 200, map[string]string{"X-Accel-Redirect": " "}, [][]byte{[]byte("ok")}, nil, "/x", "ua")
		if len(evs) != 0 {
			t.Fatalf("empty offload header: %q", reasons(evs))
		}
	}
}

// hijackedRW: the server's writer after http.NewResponseController(w).Hijack(): every Write reports ErrHijacked
type hijackedRW struct{ *httptest.ResponseRecorder }

func (h hijackedRW) Write(p []byte) (int, error) { return 0, http.ErrHijacked }

func TestTripwireUpgradeAndHijackAreNotScannable(t *testing.T) {
	for _, mode := range []Mode{Block, Observe} {
		var evs []Event
		var errs []error
		g := tripGuard(mode, &evs, &errs, nil)
		// a 101 head
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusSwitchingProtocols)
		})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/ws", nil))
		if reasons(evs) != "not_scannable:upgrade" {
			t.Fatalf("%v 101: %q", mode, reasons(evs))
		}
		// an Upgrade request whose connection was hijacked (nothing written through the guard)
		evs = nil
		req := httptest.NewRequest("GET", "/ws", nil)
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Connection", "Upgrade")
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(hijackedRW{httptest.NewRecorder()}, req)
		if reasons(evs) != "not_scannable:upgrade" || len(errs) != 1 {
			t.Fatalf("%v hijack: %q %v", mode, reasons(evs), errs)
		}
		// an Upgrade request answered normally, and a plain request that writes nothing: no event
		evs = nil
		rec := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(hijackedRW{httptest.NewRecorder()}, httptest.NewRequest("GET", "/", nil))
		if len(evs) != 0 || rec.Code != 200 {
			t.Fatalf("%v: no upgrade, no event: %q %d", mode, reasons(evs), rec.Code)
		}
	}
}

func TestTripwireCheckIsNeverSilent(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	for i := 0; i < 3; i++ {
		if !g.Check(httptest.NewRecorder(), httptest.NewRequest("GET", "/page?token=SECRET", nil)) {
			t.Fatal("Check still lets a clean request through")
		}
	}
	if reasons(evs) != "not_scannable:unscanned,not_scannable:unscanned,not_scannable:unscanned" {
		t.Fatalf("one event per request: %q", reasons(evs))
	}
	if evs[0].Path != "/page" || len(errs) != 1 || !strings.Contains(errs[0].Error(), "Middleware") {
		t.Fatalf("path without query, warned once naming Middleware: %+v %v", evs[0], errs)
	}
	// a request Check answers itself (a refusal) gets no unscanned event; Middleware never emits it
	evs = nil
	if g.Check(httptest.NewRecorder(), httptest.NewRequest("GET", "/.env", nil)) {
		t.Fatal("a decoy-ish path is refused in block mode")
	}
	for _, e := range evs {
		if e.Reason == "unscanned" {
			t.Fatalf("refused request flagged unscanned: %q", reasons(evs))
		}
	}
	evs = nil
	tripServe(g, 200, nil, [][]byte{[]byte("ok")}, nil, "/x", "ua")
	if len(evs) != 0 {
		t.Fatalf("Middleware: %q", reasons(evs))
	}
	// no tripwire: Check emits nothing
	var evs2 []Event
	g2 := New(Options{Mode: Block, Hints: Bool(false), OnEvent: func(e Event) { evs2 = append(evs2, e) }})
	g2.Check(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if len(evs2) != 0 {
		t.Fatalf("tripwire off: %q", reasons(evs2))
	}
}

// XD021: CheckWrap is the Check path with the response tripwire: positive (block refuses), quiet twin (clean body, no
// event), over-budget (a marker past maxScan is delivered unseen, never held), observe, panic and Check-only.
func TestTripwireCheckWrap(t *testing.T) {
	run := func(g *Guard, body string, path string) (*httptest.ResponseRecorder, bool) {
		rec := httptest.NewRecorder()
		pass, w2, r2, done := g.CheckWrap(rec, httptest.NewRequest("GET", path, nil))
		if !pass {
			return rec, false
		}
		func() {
			defer done()
			if r2.Header.Get("Accept-Encoding") == "" && g.Mode() == Block {
				t.Fatalf("block mode: the handler must see Accept-Encoding: identity")
			}
			w2.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w2, body)
		}()
		return rec, true
	}
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	rec, pass := run(g, "dump: "+gMark+" end", "/x")
	if !pass || rec.Code != 403 || strings.Contains(rec.Body.String(), gMark) || actions(evs) != "blocked/1" {
		t.Fatalf("positive: pass=%v code=%d body=%q events=%s", pass, rec.Code, rec.Body.String(), actions(evs))
	}
	evs = nil
	rec, _ = run(g, "all quiet here", "/x")
	if rec.Code != 200 || rec.Body.String() != "all quiet here" || len(evs) != 0 {
		t.Fatalf("quiet twin: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	evs = nil
	g2 := tripGuard(Block, &evs, &errs, Num(256))
	long := strings.Repeat("a", 300) + gMark
	rec, _ = run(g2, long, "/x")
	if rec.Code != 200 || rec.Body.String() != long || len(evs) != 0 {
		t.Fatalf("over budget: code=%d len=%d events=%s", rec.Code, rec.Body.Len(), actions(evs))
	}
	evs = nil
	g3 := tripGuard(Observe, &evs, &errs, nil)
	rec, _ = run(g3, gMark, "/x")
	if rec.Code != 200 || rec.Body.String() != gMark || actions(evs) != "observed/1" {
		t.Fatalf("observe: code=%d events=%s", rec.Code, actions(evs))
	}
	for _, e := range evs {
		if e.Reason == "unscanned" {
			t.Fatalf("CheckWrap must not report unscanned")
		}
	}
	// a request the guard answers: pass false, done is a no-op
	evs = nil
	rec, pass = run(g, "x", "/.env")
	if pass || rec.Code == 200 {
		t.Fatalf("decoy path should be answered by the guard: pass=%v code=%d", pass, rec.Code)
	}
	// panic: nothing held is sent and the panic propagates
	rec = httptest.NewRecorder()
	_, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/y", nil))
	func() {
		defer func() {
			if recover() == nil {
				t.Fatalf("the handler's panic must propagate through done")
			}
		}()
		defer done()
		_, _ = io.WriteString(w2, "held "+gMark)
		panic("boom")
	}()
	if strings.Contains(rec.Body.String(), gMark) {
		t.Fatalf("panic path leaked held bytes")
	}
	// tripwire off: the same pair comes back
	plain := New(Options{Mode: Block, Hints: Bool(false)})
	rec = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/z", nil)
	_, w3, r3, _ := plain.CheckWrap(rec, req)
	if w3 != http.ResponseWriter(rec) || r3 != req {
		t.Fatalf("tripwire off: CheckWrap must hand back w and r unchanged")
	}
}
