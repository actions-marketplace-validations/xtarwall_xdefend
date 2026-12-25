package xdefend

// XD021E (REVIEW-AUTO-XD021 item 12 + the 13:53 dispatcher decision): when CheckWrap's done runs on a panicking handler
// in block mode with NOTHING yet on the wire, it commits a bodyless 500 on the underlying writer before the writer goes
// terminal, so a crash (whose recovery page through w2 is refused) never ends as an implicit empty 200. Not for
// http.ErrAbortHandler (a client disconnect), not on the Middleware path (its outer recovery holds the plain writer),
// not in observe mode, and not when the head already left. A handler that writes nothing and returns normally keeps
// net/http's normal 200; a late page after done stays refused.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// headCounter records every WriteHeader the guard sends on the underlying writer
type headCounter struct {
	*httptest.ResponseRecorder
	heads []int
}

func (h *headCounter) WriteHeader(code int) {
	h.heads = append(h.heads, code)
	h.ResponseRecorder.WriteHeader(code)
}

func panicThroughDone(t *testing.T, g *Guard, w http.ResponseWriter, val any, handler func(w http.ResponseWriter)) http.ResponseWriter {
	t.Helper()
	pass, w2, _, done := g.CheckWrap(w, httptest.NewRequest("GET", "/crash", nil))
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
		panic(val)
	}()
	return w2
}

func TestCheckWrapPanicCommits500(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)

	// nothing written: a bodyless 500, once
	hc := &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, "boom", func(http.ResponseWriter) {})
	if len(hc.heads) != 1 || hc.heads[0] != 500 || hc.Body.Len() != 0 {
		t.Fatalf("panic, nothing written: heads=%v body=%q", hc.heads, hc.Body.String())
	}
	// a held body under a deferred status and staged headers: still a bodyless 500, staged headers dropped, no
	// Content-Length that would make the client wait for a body
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, "boom", func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "42")
		w.Header().Set("Set-Cookie", "sid=secret")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, "half written "+gMark)
	})
	if len(hc.heads) != 1 || hc.heads[0] != 500 || hc.Body.Len() != 0 {
		t.Fatalf("panic, held body: heads=%v body=%q", hc.heads, hc.Body.String())
	}
	if hc.Header().Get("Content-Length") != "" || hc.Header().Get("Set-Cookie") != "" {
		t.Fatalf("panic, held body: staged headers reached the 500: %v", hc.Header())
	}
	// a late recovery page through w2 stays refused: the client keeps the bodyless 500
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	evs = nil
	w2 := panicThroughDone(t, g, hc, "boom", func(http.ResponseWriter) {})
	w2.WriteHeader(503)
	if _, err := io.WriteString(w2, "Internal Server Error"); err == nil {
		t.Fatalf("a recovery page through w2 after done must be refused")
	}
	if len(hc.heads) != 1 || hc.heads[0] != 500 || hc.Body.Len() != 0 || actions(evs) != "late_write_refused/" {
		t.Fatalf("late page after panic: heads=%v body=%q events=%s", hc.heads, hc.Body.String(), actions(evs))
	}
	// an error panic value that is not ErrAbortHandler commits too
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, io.ErrUnexpectedEOF, func(http.ResponseWriter) {})
	if len(hc.heads) != 1 || hc.heads[0] != 500 {
		t.Fatalf("panic with an error value: heads=%v", hc.heads)
	}
}

func TestCheckWrapPanicNo500(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)

	// a client disconnect: nobody to answer
	hc := &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, http.ErrAbortHandler, func(http.ResponseWriter) {})
	if len(hc.heads) != 0 {
		t.Fatalf("ErrAbortHandler: heads=%v", hc.heads)
	}
	// the head already left (a live response): no second head
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, "boom", func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, strings.Repeat("clean ", 20000)) // past MaxScan: goes live
	})
	if len(hc.heads) != 0 || hc.Code != 200 || hc.Body.Len() == 0 { // the implicit 200 went out with the first live bytes
		t.Fatalf("live then panic: heads=%v code=%d", hc.heads, hc.Code)
	}
	// a refused (403) response then a panic: no second head
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, g, hc, "boom", func(w http.ResponseWriter) {
		_, _ = io.WriteString(w, "dump "+gMark)
		w.(http.Flusher).Flush()
	})
	if len(hc.heads) != 1 || hc.heads[0] != 403 {
		t.Fatalf("refused then panic: heads=%v", hc.heads)
	}
	// observe mode: unchanged (nothing committed by the guard)
	og := tripGuard(Observe, &evs, &errs, nil)
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	panicThroughDone(t, og, hc, "boom", func(http.ResponseWriter) {})
	if len(hc.heads) != 0 {
		t.Fatalf("observe panic: heads=%v", hc.heads)
	}
	// the Middleware path: the outer recovery holds the plain writer, the guard commits nothing
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	func() {
		defer func() { _ = recover() }()
		g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })).ServeHTTP(hc, httptest.NewRequest("GET", "/crash", nil))
	}()
	if len(hc.heads) != 0 {
		t.Fatalf("middleware panic: heads=%v", hc.heads)
	}
	// a handler that writes nothing and returns normally: the guard commits nothing (net/http's normal 200)
	hc = &headCounter{ResponseRecorder: httptest.NewRecorder()}
	pass, _, _, done := g.CheckWrap(hc, httptest.NewRequest("GET", "/quiet", nil))
	if !pass {
		t.Fatalf("the request must pass")
	}
	done()
	if len(hc.heads) != 0 {
		t.Fatalf("quiet handler: heads=%v", hc.heads)
	}
}

// end to end on a real server: an outer recovery (echo's Recover, any framework's) writes its page through w2 after
// done; before XD021E the client got an empty 200
func TestCheckWrapPanicClientSees500(t *testing.T) {
	var evs []Event
	var errs []error
	g := tripGuard(Block, &evs, &errs, nil)
	serve := func(restore bool) *http.Response {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := w       // what an echo-style context holds
			defer func() { // the outer recovery
				if recover() != nil {
					cur.WriteHeader(500)
					_, _ = io.WriteString(cur, "recovered")
				}
			}()
			pass, w2, _, done := g.CheckWrap(w, r)
			if !pass {
				return
			}
			defer done()
			if restore { // the echo example: give the plain writer back when a panic unwinds
				defer func() {
					if e := recover(); e != nil {
						cur = w
						panic(e)
					}
				}()
			}
			cur = w2
			panic("handler bug")
		}))
		defer srv.Close()
		res, err := http.Get(srv.URL + "/crash")
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		return res
	}
	res := serve(false)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 500 || len(body) != 0 {
		t.Fatalf("recovery through w2: status=%d body=%q", res.StatusCode, body)
	}
	res = serve(true)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 500 || string(body) != "recovered" {
		t.Fatalf("echo restore: status=%d body=%q", res.StatusCode, body)
	}
}
