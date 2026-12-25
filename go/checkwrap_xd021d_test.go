package xdefend

// XD021D (REVIEW-AUTO-XD021 items 9-11 + the 13:34 dispatcher decision): after CheckWrap's done (and after a panicking
// handler's done) the block-mode writer is TERMINAL: a later WriteHeader / Write / Flush is never delivered (Write
// returns ErrWriteAfterDone) and one "late_write_refused" event is recorded per response; observe mode scans late chunks,
// records a hit and forwards them as before. done itself delivers any deferred status / body first, and abort restores
// the header map as it was when the writer was wrapped. Supersedes the late-write tests of XD021B item 1 and XD021C
// items 6-7.

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func doneThen(t *testing.T, g *Guard, handler func(w http.ResponseWriter)) (*httptest.ResponseRecorder, http.ResponseWriter) {
	t.Helper()
	rec := httptest.NewRecorder()
	pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/late", nil))
	if !pass {
		t.Fatalf("the request must pass")
	}
	handler(w2)
	done()
	return rec, w2
}

// lateAll tries every way to send after done: WriteHeader, Write (clean and marker), an empty Write, Flush
func lateAll(t *testing.T, w2 http.ResponseWriter) {
	t.Helper()
	w2.Header().Set("Content-Type", "text/plain")
	w2.WriteHeader(500)
	for _, p := range []string{"Internal Server Error", "dump " + gMark, ""} {
		n, err := w2.Write([]byte(p))
		if n != 0 || !errors.Is(err, ErrWriteAfterDone) {
			t.Fatalf("a write after done must be refused: n=%d err=%v", n, err)
		}
	}
	w2.(http.Flusher).Flush()
}

func TestCheckWrapBlockWriterTerminalAfterDone(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)

	// the handler wrote nothing (echo before the example fix): every late call is dropped, one event
	rec, w2 := doneThen(t, g, func(http.ResponseWriter) {})
	lateAll(t, w2)
	if rec.Body.Len() != 0 || rec.Code == 500 || rec.Flushed || actions(evs) != "late_write_refused/" {
		t.Fatalf("block, late calls after an empty done: code=%d body=%q flushed=%v events=%s", rec.Code, rec.Body.String(), rec.Flushed, actions(evs))
	}
	if evs[0].Type != "response_tripwire" || evs[0].HasRef || evs[0].Ref != "" {
		t.Fatalf("late_write_refused event shape: %+v", evs[0])
	}

	// a response that went live short of the window: the late marker is not delivered (was: delivered + observed)
	evs = nil
	rec, w2 = doneThen(t, g, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "part one ") })
	if rec.Body.String() != "part one " {
		t.Fatalf("done must deliver the held body: %q", rec.Body.String())
	}
	if _, err := io.WriteString(w2, gMark); !errors.Is(err, ErrWriteAfterDone) {
		t.Fatalf("late marker after a live response: err=%v", err)
	}
	if rec.Body.String() != "part one " || actions(evs) != "late_write_refused/" {
		t.Fatalf("block, live then late marker: body=%q events=%s", rec.Body.String(), actions(evs))
	}

	// a refused (403) response: later calls are dropped too, the 403 stands
	evs = nil
	rec, w2 = doneThen(t, g, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "leak "+gMark) })
	lateAll(t, w2)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), gMark) || strings.Contains(rec.Body.String(), "Internal") || actions(evs) != "blocked/1,late_write_refused/" {
		t.Fatalf("block, refused then late: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}

	// OnError is warned once per guard, not per late write
	n := 0
	for _, e := range errs {
		if strings.Contains(e.Error(), "after CheckWrap's done") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("one OnError warning per guard for late writes, got %d: %v", n, errs)
	}
}

// done delivers whatever the handler left deferred (status and body) before the writer goes terminal: a handler that
// set a status and returned gets that status on the wire (XD021C's late-bodyless-head residual, normal path)
func TestCheckWrapDoneDeliversDeferredStatus(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	for _, c := range []struct {
		name string
		h    func(w http.ResponseWriter)
		code int
		body string
	}{
		{"500 only", func(w http.ResponseWriter) { w.WriteHeader(500) }, 500, ""},
		{"204", func(w http.ResponseWriter) { w.WriteHeader(204) }, 204, ""},
		{"304", func(w http.ResponseWriter) { w.WriteHeader(304) }, 304, ""},
		{"Content-Length 0", func(w http.ResponseWriter) { w.Header().Set("Content-Length", "0"); w.WriteHeader(503) }, 503, ""},
		{"201 + body", func(w http.ResponseWriter) { w.WriteHeader(201); _, _ = io.WriteString(w, "made") }, 201, "made"},
		{"empty write", func(w http.ResponseWriter) { w.WriteHeader(418); _, _ = w.Write(nil) }, 418, ""},
	} {
		evs = nil
		rec, w2 := doneThen(t, g, c.h)
		if rec.Code != c.code || rec.Body.String() != c.body || len(evs) != 0 {
			t.Fatalf("%s: code=%d body=%q events=%s", c.name, rec.Code, rec.Body.String(), actions(evs))
		}
		w2.WriteHeader(200) // terminal: the status already on the wire stays
		if rec.Code != c.code {
			t.Fatalf("%s: a late WriteHeader changed the status to %d", c.name, rec.Code)
		}
	}
}

// a panicking handler's done: nothing held is sent, the header map is restored to its wrap-time snapshot (staged
// Content-Encoding / Length / Range / Type, Set-Cookie and offload headers are gone, a pre-set header keeps its value)
// and the block-mode writer is terminal
func TestCheckWrapAbortRestoresHeadersAndIsTerminal(t *testing.T) {
	var evs []Event
	var errs []error
	panicked := func(g *Guard, handler func(w http.ResponseWriter)) (*httptest.ResponseRecorder, http.ResponseWriter) {
		rec := httptest.NewRecorder()
		rec.Header().Set("X-Request-Id", "r-1")
		rec.Header().Set("Cache-Control", "no-store")
		pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/boom", nil))
		if !pass {
			t.Fatalf("the request must pass")
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("done must re-raise the handler's panic")
				}
			}()
			defer done()
			handler(w2)
			panic("boom")
		}()
		return rec, w2
	}
	stage := func(w http.ResponseWriter) {
		h := w.Header()
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", "99")
		h.Set("Content-Range", "bytes 0-98/200")
		h.Set("Content-Type", "application/json")
		h.Set("Set-Cookie", "sid=secret")
		h.Set("X-Accel-Redirect", "/internal/file")
		h.Set("Cache-Control", "public, max-age=600")
		h.Del("X-Request-Id")
	}
	clean := func(name string, rec *httptest.ResponseRecorder) {
		h := rec.Header()
		for _, k := range []string{"Content-Encoding", "Content-Length", "Content-Range", "Content-Type", "Set-Cookie", "X-Accel-Redirect"} {
			if h.Get(k) != "" {
				t.Fatalf("%s: abort left the staged header %s: %q", name, k, h.Get(k))
			}
		}
		if h.Get("X-Request-Id") != "r-1" || h.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: abort must restore the wrap-time headers: %v", name, h)
		}
	}

	g := tripGuard(Block, &evs, &errs, nil)
	// a staged head with a deferred status (a Content-Encoding head goes live at its first Write, so none here)
	rec, w2 := panicked(g, func(w http.ResponseWriter) {
		stage(w)
		w.WriteHeader(201)
	})
	if rec.Body.Len() != 0 || rec.Code == 201 || len(evs) != 0 {
		t.Fatalf("block: a panicking handler sends nothing held: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	clean("block, staged head", rec)
	// a held body under staged headers
	rec, _ = panicked(g, func(w http.ResponseWriter) {
		stage(w)
		w.Header().Del("Content-Encoding")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "half written profile")
	})
	if rec.Body.Len() != 0 || rec.Code == 201 || len(evs) != 0 {
		t.Fatalf("block: a panicking handler sends nothing held: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	clean("block, held body", rec)
	rec, w2 = panicked(g, stage)
	lateAll(t, w2) // a recovery middleware writing through w2 after done: dropped
	// XD021E: done committed a bodyless 500 (nothing was on the wire); the late page itself is still refused
	if rec.Body.Len() != 0 || rec.Code != 500 || actions(evs) != "late_write_refused/" {
		t.Fatalf("block, late page after a panic: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}

	// observe: SUPERSEDED by XD021F (REVIEW-XD-PR78 finding 8): observe mode is transparent, so a panicking handler's
	// staged headers are KEPT (as on main; block mode alone restores the snapshot); late chunks are still scanned,
	// forwarded and a hit recorded once
	evs = nil
	og := tripGuard(Observe, &evs, &errs, nil)
	rec, w2 = panicked(og, func(w http.ResponseWriter) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
		w.Header().Set("Cache-Control", "public, max-age=600")
	})
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example" || rec.Header().Get("Cache-Control") != "public, max-age=600" {
		t.Fatalf("observe: abort must keep the staged headers: %v", rec.Header())
	}
	_, _ = io.WriteString(w2, "panic dump: "+gMark)
	_, _ = io.WriteString(w2, " again "+gMark)
	if !strings.Contains(rec.Body.String(), gMark) || actions(evs) != "observed/1" {
		t.Fatalf("observe, late marker after a panic: body=%q events=%s", rec.Body.String(), actions(evs))
	}
}

// observe mode is unchanged after done: late chunks are scanned, forwarded and a hit recorded once
func TestCheckWrapObserveLateWritesForwarded(t *testing.T) {
	var evs []Event
	var errs []error
	og := tripGuard(Observe, &evs, &errs, nil)
	rec, w2 := doneThen(t, og, func(http.ResponseWriter) {})
	if _, err := io.WriteString(w2, "dump "+gMark); err != nil {
		t.Fatalf("observe: a late write is forwarded: %v", err)
	}
	_, _ = io.WriteString(w2, " again "+gMark)
	if rec.Body.String() != "dump "+gMark+" again "+gMark || actions(evs) != "observed/1" {
		t.Fatalf("observe, late marker: body=%q events=%s", rec.Body.String(), actions(evs))
	}
	evs = nil
	_, w2 = doneThen(t, og, func(http.ResponseWriter) {})
	_, _ = io.WriteString(w2, "all quiet")
	if len(evs) != 0 {
		t.Fatalf("observe, late clean write: events=%s", actions(evs))
	}
}

// Middleware shares the writer: a write from a goroutine the handler left running after it returned is dropped in
// block mode
func TestMiddlewareBlockWriterTerminalAfterReturn(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	var kept http.ResponseWriter
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kept = w
		_, _ = io.WriteString(w, "ok")
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if _, err := io.WriteString(kept, gMark); !errors.Is(err, ErrWriteAfterDone) {
		t.Fatalf("a write after the handler returned: err=%v", err)
	}
	if rec.Body.String() != "ok" || actions(evs) != "late_write_refused/" {
		t.Fatalf("middleware, late write: body=%q events=%s", rec.Body.String(), actions(evs))
	}
}

func TestFeedLateWriteRefused(t *testing.T) {
	ev := Event{Type: "response_tripwire", Action: "late_write_refused", Method: "GET", Path: "/late"}
	if s := FeedSeverity(ev); s != "info" {
		t.Fatalf("late_write_refused severity: %s", s)
	}
	if d := DescribeFeedEvent(ev); !strings.Contains(d, "after") || strings.Contains(d, "marker(s)") {
		t.Fatalf("late_write_refused description: %q", d)
	}
}
