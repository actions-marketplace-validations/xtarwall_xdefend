package xdefend

// XD021C (REVIEW-AUTO-XD021 items 6-7): a late WriteHeader after done never sends the head on an empty window (the next
// Write / Flush decides head + first chunk together), and a panicking handler's held state never reaches a late page.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func lateWriter(t *testing.T, g *Guard) (*httptest.ResponseRecorder, http.ResponseWriter) {
	t.Helper()
	rec := httptest.NewRecorder()
	pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/late", nil))
	if !pass {
		t.Fatalf("the request must pass")
	}
	done() // the handler returned without writing
	return rec, w2
}

// item 6: a late WriteHeader(500) then Write(marker) is refused (403 + blocked), never a live 500 that leaks the marker
func TestCheckWrapLateWriteHeaderThenMarker(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)

	rec, w2 := lateWriter(t, g)
	w2.WriteHeader(500)
	if rec.Code == 500 || rec.Body.Len() != 0 || len(evs) != 0 {
		t.Fatalf("late WriteHeader(500) alone must stay deferred: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	_, _ = io.WriteString(w2, "error page: "+gMark)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), gMark) || actions(evs) != "blocked/1" {
		t.Fatalf("late WriteHeader(500) + marker: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}

	// a clean late page keeps its status: head + first chunk decided together
	evs = nil
	rec, w2 = lateWriter(t, g)
	w2.Header().Set("Content-Type", "text/plain")
	w2.WriteHeader(500)
	_, _ = io.WriteString(w2, "Internal Server Error")
	if rec.Code != 500 || rec.Body.String() != "Internal Server Error" || len(evs) != 0 {
		t.Fatalf("late WriteHeader(500) + clean page: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}

	// a late WriteHeader then Flush: the flush decides (empty window, clean) and the head goes
	rec, w2 = lateWriter(t, g)
	w2.WriteHeader(502)
	w2.(http.Flusher).Flush()
	if rec.Code != 502 {
		t.Fatalf("late WriteHeader(502) + Flush: code=%d", rec.Code)
	}

	// a head that can carry no body goes at once: 204, 304, Content-Length: 0
	for _, c := range []struct {
		code int
		cl0  bool
	}{{204, false}, {304, false}, {500, true}} {
		rec, w2 = lateWriter(t, g)
		if c.cl0 {
			w2.Header().Set("Content-Length", "0")
		}
		w2.WriteHeader(c.code)
		if rec.Code != c.code {
			t.Fatalf("late bodyless WriteHeader(%d, cl0=%v): code=%d", c.code, c.cl0, rec.Code)
		}
	}

	// firstCheck first: a late encoded head is not_scannable and goes live (never held)
	evs = nil
	rec, w2 = lateWriter(t, g)
	w2.Header().Set("Content-Encoding", "gzip")
	w2.WriteHeader(500)
	if rec.Code != 500 || len(evs) != 1 || evs[0].Action != "not_scannable" || evs[0].Reason != "encoding" {
		t.Fatalf("late encoded WriteHeader(500): code=%d events=%s", rec.Code, actions(evs))
	}
}

// item 7: a write after a panicking handler's done: block mode drops what the handler held (bytes, status, flags) so a
// late error page is decided on its own; observe mode keeps counting what was delivered.
func TestCheckWrapLateWriteAfterPanic(t *testing.T) {
	var evs []Event
	var errs []error
	panicked := func(g *Guard, handler func(w http.ResponseWriter)) (*httptest.ResponseRecorder, http.ResponseWriter) {
		rec := httptest.NewRecorder()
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
	g := tripGuard(Block, &evs, &errs, nil)

	// block: the panicking handler held a 201 and a secret-free half page; a recovery middleware writes a clean 500 page
	rec, w2 := panicked(g, func(w http.ResponseWriter) {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "half written profile")
	})
	if rec.Body.Len() != 0 || len(evs) != 0 {
		t.Fatalf("block: a panicking handler sends nothing held: body=%q events=%s", rec.Body.String(), actions(evs))
	}
	w2.Header().Set("Content-Type", "text/plain")
	w2.WriteHeader(500)
	_, _ = io.WriteString(w2, "Internal Server Error")
	if rec.Code != 500 || rec.Body.String() != "Internal Server Error" || len(evs) != 0 {
		t.Fatalf("block, late page after a panic: code=%d body=%q events=%s (the held 201 and half page must be dropped)", rec.Code, rec.Body.String(), actions(evs))
	}

	// block: the late page carries a marker: refused at once (abort set finished: never held forever)
	evs = nil
	rec, w2 = panicked(g, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "partial") })
	_, _ = io.WriteString(w2, "panic dump: "+gMark)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), gMark) || strings.Contains(rec.Body.String(), "partial") || actions(evs) != "blocked/1" {
		t.Fatalf("block, late marker after a panic: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}

	// block: a late clean write after a panicking handler that wrote nothing is delivered now (not held)
	evs = nil
	rec, w2 = panicked(g, func(http.ResponseWriter) {})
	_, _ = io.WriteString(w2, "Internal Server Error")
	if rec.Body.String() != "Internal Server Error" || len(evs) != 0 {
		t.Fatalf("block, late clean write after a panic: body=%q events=%s", rec.Body.String(), actions(evs))
	}

	// observe: what the panicking handler delivered is counted with the late page; a marker is recorded once
	evs = nil
	og := tripGuard(Observe, &evs, &errs, nil)
	rec, w2 = panicked(og, func(w http.ResponseWriter) { _, _ = io.WriteString(w, "partial ") })
	if len(evs) != 0 {
		t.Fatalf("observe: a clean partial body is no event: %s", actions(evs))
	}
	_, _ = io.WriteString(w2, "panic dump: "+gMark)
	_, _ = io.WriteString(w2, " again "+gMark)
	if !strings.Contains(rec.Body.String(), gMark) || actions(evs) != "observed/1" {
		t.Fatalf("observe, late marker after a panic: body=%q events=%s", rec.Body.String(), actions(evs))
	}
}
