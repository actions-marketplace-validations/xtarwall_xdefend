package xdefend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 0.1.10 item 21 (W11D-2): FailClosedUnknownLength through the middleware. net/http keeps Transfer-Encoding out of
// r.Header, so the adapter marks a body of unknown length (ContentLength -1) itself.
func TestFailClosedUnknownLengthMiddleware(t *testing.T) {
	run := func(on bool, cl int64, slam bool) int {
		rep := &fakeReporter{}
		g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), RateLimit: &RateLimit{Off: true}, FailClosedUnknownLength: on})
		if slam {
			rep.apply(map[string]any{"slam": []any{map[string]any{"id": "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", "seconds": 3600, "ruleId": "money.negative-amount", "method": "POST"}}})
		}
		r := httptest.NewRequest("POST", "/pay", strings.NewReader(`{"amount":5}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.9:1234"
		r.ContentLength = cl
		if cl < 0 {
			r.TransferEncoding = []string{"chunked"}
		}
		w := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(w, r)
		return w.Code
	}
	if c := run(false, -1, true); c != 200 {
		t.Fatalf("off by default: %d", c)
	}
	if c := run(true, -1, true); c != 403 {
		t.Fatalf("chunked under a slammed body rule: %d, want 403", c)
	}
	if c := run(true, -1, false); c != 200 {
		t.Fatalf("no slam: %d", c)
	}
	if c := run(true, 12, true); c != 200 {
		t.Fatalf("with a Content-Length: %d", c)
	}
}

// W11D-4 (AUTO-SEC-W11D2 3): an earlier handler drained the body and left http.NoBody (or nil) with the request's
// ContentLength unchanged: unread under the option only; a bodyless request (ContentLength 0) is never refused
func TestFailClosedUnknownLengthDrainedBody(t *testing.T) {
	run := func(on bool, cl int64, nilBody bool) int {
		rep := &fakeReporter{}
		g := New(Options{Reporter: rep, Trap: &Trap{Slam: true}, Hints: Bool(false), RateLimit: &RateLimit{Off: true}, FailClosedUnknownLength: on})
		rep.apply(map[string]any{"slam": []any{map[string]any{"id": "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", "seconds": 3600, "ruleId": "money.negative-amount", "method": "POST"}}})
		r := httptest.NewRequest("POST", "/pay", nil)
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.9:1234"
		r.ContentLength = cl
		r.Body = http.NoBody
		if nilBody {
			r.Body = nil
		}
		w := httptest.NewRecorder()
		g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })).ServeHTTP(w, r)
		return w.Code
	}
	for _, cl := range []int64{-1, 12} {
		for _, nb := range []bool{false, true} {
			if c := run(true, cl, nb); c != 403 {
				t.Fatalf("drained (cl %d, nil %v) under the option: %d, want 403", cl, nb, c)
			}
			if c := run(false, cl, nb); c != 200 {
				t.Fatalf("drained (cl %d, nil %v) option off: %d, want 200 (unchanged)", cl, nb, c)
			}
		}
	}
	if c := run(true, 0, false); c != 200 {
		t.Fatalf("a bodyless request: %d", c)
	}
}
