package xdefend

// XD021F (REVIEW-XD-PR78): the echo recipe keeps w2 on a panic unwind (an outer recovery's page is refused, the client
// keeps done's bodyless 500); observe mode keeps a panicking handler's staged headers (abort restores the wrap-time
// header map in block mode only); a Content-Encoding set after the first Write is reported when the held head goes live.

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// finding 1: the documented echo recipe (no plain-writer hand-back). An outer recovery that echoes the panic value
// writes on w2: refused, one late_write_refused event, and the client gets done's bodyless 500.
func TestXD021FOuterRecoveryKeepsW2(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := w       // echo's c.Response().Writer
		defer func() { // outer Recover (echo Debug: the error text is the panic value), on whatever writer the chain holds
			if e := recover(); e != nil {
				cur.WriteHeader(500)
				_, _ = fmt.Fprintf(cur, "panic: %v", e)
			}
		}()
		pass, w2, _, done := g.CheckWrap(w, r)
		if !pass {
			return
		}
		defer done()
		cur = w2 // c.Response().Writer = w2, and never handed back
		_, _ = io.WriteString(w2, "partial page")
		panic("row " + gMark)
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 500 || len(b) != 0 || actions(evs) != "late_write_refused/" {
		t.Fatalf("outer recovery on w2: status=%d body=%q events=%s", res.StatusCode, b, actions(evs))
	}
}

// finding 8: Middleware in OBSERVE mode, a handler that panics before writing: the staged CORS / request-id / cache
// headers reach the outer recovery's 500 (as on main); block mode still restores the wrap-time map.
func TestXD021FObserveAbortKeepsStagedHeaders(t *testing.T) {
	for _, mode := range []Mode{Observe, Block} {
		var evs []Event
		var errs []error
		g := tripGuard(mode, &evs, &errs, nil)
		inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
			w.Header().Set("X-Request-Id", "r-9")
			panic("boom")
		})
		guarded := g.Middleware(inner)
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if recover() != nil {
					rec.WriteHeader(500)
				}
			}()
			guarded.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
		}()
		got := rec.Header().Get("Access-Control-Allow-Origin") + "|" + rec.Header().Get("X-Request-Id")
		if mode == Observe && got != "https://app.example|r-9" {
			t.Fatalf("observe: staged headers must reach the outer recovery's 500: %q", got)
		}
		if mode == Block && got != "|" {
			t.Fatalf("block: abort restores the wrap-time header map: %q", got)
		}
		if rec.Code != 500 || len(evs) != 0 {
			t.Fatalf("%v: code=%d events=%s", mode, rec.Code, actions(evs))
		}
	}
}

// finding 4: a Content-Encoding set AFTER the first Write (block mode defers the head, so it reaches the client): the
// compressed bytes were scanned as plaintext, so the response gets a not_scannable "encoding" event, never silence.
func TestXD021FLateContentEncodingReported(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, strings.Repeat("secret "+gMark+" ", 50))
	_ = zw.Close()

	// via done (the held head goes live at finish)
	rec := httptest.NewRecorder()
	pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/x", nil))
	if !pass {
		t.Fatal("pass")
	}
	_, _ = w2.Write(gz.Bytes())
	w2.Header().Set("Content-Encoding", "gzip")
	done()
	if len(evs) != 1 || evs[0].Action != "not_scannable" || evs[0].Reason != "encoding" {
		t.Fatalf("late Content-Encoding via done: code=%d events=%v", rec.Code, evs)
	}

	// via Flush (the held head goes live mid-response)
	evs = nil
	rec = httptest.NewRecorder()
	pass, w2, _, done = g.CheckWrap(rec, httptest.NewRequest("GET", "/x", nil))
	if !pass {
		t.Fatal("pass")
	}
	_, _ = w2.Write(gz.Bytes()[:20])
	w2.Header().Set("Content-Encoding", "gzip")
	w2.(http.Flusher).Flush()
	_, _ = w2.Write(gz.Bytes()[20:])
	done()
	if len(evs) != 1 || evs[0].Action != "not_scannable" || evs[0].Reason != "encoding" {
		t.Fatalf("late Content-Encoding via Flush: events=%v", evs)
	}

	// quiet twin: a bodyless encoded head (HEAD of a precompressed asset, a 304) scanned nothing as plaintext: silent
	evs = nil
	rec = httptest.NewRecorder()
	pass, w2, _, done = g.CheckWrap(rec, httptest.NewRequest("GET", "/x", nil))
	if !pass {
		t.Fatal("pass")
	}
	w2.Header().Set("Content-Encoding", "gzip")
	w2.WriteHeader(200)
	done()
	if len(evs) != 0 || rec.Code != 200 {
		t.Fatalf("bodyless encoded head: code=%d events=%v", rec.Code, evs)
	}

	// a plain body with no Content-Encoding stays silent
	evs = nil
	rec = httptest.NewRecorder()
	pass, w2, _, done = g.CheckWrap(rec, httptest.NewRequest("GET", "/x", nil))
	if !pass {
		t.Fatal("pass")
	}
	_, _ = io.WriteString(w2, "hello")
	done()
	if len(evs) != 0 || rec.Body.String() != "hello" {
		t.Fatalf("plain body: body=%q events=%s", rec.Body.String(), actions(evs))
	}
}

// XD021G (automatic review on XD021F): an empty first Write runs the first-write check before Content-Encoding is set,
// and a Flush then sends the head live with an empty buffer. The encoded bytes that follow stream unscanned (block mode
// fails open once live, as documented), so the response must get a not_scannable "encoding" event, never silence.
func TestXD021GEmptyWriteThenEncodingThenFlush(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, strings.Repeat("secret "+gMark+" ", 50))
	_ = zw.Close()

	// block mode only: in observe mode the empty Write already sent the head (net/http commits it), so a later
	// Content-Encoding never reaches the client and the bytes really are identity bytes (scanned as such)
	for _, mode := range []Mode{Block} {
		var evs []Event
		var errs []error
		g := tripGuard(mode, &evs, &errs, nil)
		rec := httptest.NewRecorder()
		pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/x", nil))
		if !pass {
			t.Fatal("pass")
		}
		_, _ = w2.Write(nil)
		w2.Header().Set("Content-Encoding", "gzip")
		w2.(http.Flusher).Flush()
		_, _ = w2.Write(gz.Bytes())
		done()
		if len(evs) != 1 || evs[0].Action != "not_scannable" || evs[0].Reason != "encoding" {
			t.Fatalf("mode %v: empty Write, Content-Encoding, Flush, gzip Write: events=%s", mode, actions(evs))
		}
		// the documented behaviour: once live the encoded body is delivered unchanged (fail open, with the event)
		if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), gz.Bytes()) || rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("mode %v: code=%d body len=%d enc=%q", mode, rec.Code, rec.Body.Len(), rec.Header().Get("Content-Encoding"))
		}
	}

	// quiet twin: empty Write, Content-Encoding, then done with no Flush and no body (HEAD of a precompressed asset, a
	// 304): the response finished bodyless, nothing was scanned as plaintext or streamed unscanned: silent
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	rec := httptest.NewRecorder()
	_, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("HEAD", "/x", nil))
	_, _ = w2.Write(nil)
	w2.Header().Set("Content-Encoding", "gzip")
	done()
	if len(evs) != 0 || rec.Code != 200 {
		t.Fatalf("bodyless encoded head via done: code=%d events=%s", rec.Code, actions(evs))
	}
}
