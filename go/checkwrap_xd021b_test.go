package xdefend

// XD021B (REVIEW-AUTO-XD021 items 1-2): CheckWrap's writer after done, and the spooled multipart body on every pass path.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// item 1: a write to w2 after done() is scanned and, in block mode, refused or delivered at once (never held); in observe
// mode an empty window at done does not stop the count.
func TestCheckWrapWriteAfterDone(t *testing.T) {
	var evs []Event
	var errs []error
	start := func(g *Guard) (*httptest.ResponseRecorder, http.ResponseWriter) {
		rec := httptest.NewRecorder()
		pass, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/late", nil))
		if !pass {
			t.Fatalf("the request must pass")
		}
		done() // the handler returned without writing (echo before the example fix: the error page comes after done)
		return rec, w2
	}
	g := tripGuard(Block, &evs, &errs, nil)

	// block: a late marker is refused now
	rec, w2 := start(g)
	_, _ = io.WriteString(w2, "error page: "+gMark)
	if rec.Code != 403 || strings.Contains(rec.Body.String(), gMark) || actions(evs) != "blocked/1" {
		t.Fatalf("block, late marker: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	// block: a late clean write is delivered now (not held forever)
	evs = nil
	rec, w2 = start(g)
	w2.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w2, "Internal Server Error")
	if rec.Body.String() != "Internal Server Error" || len(evs) != 0 {
		t.Fatalf("block, late clean write: code=%d body=%q events=%s", rec.Code, rec.Body.String(), actions(evs))
	}
	// block: a late WriteHeader stays deferred (SUPERSEDED by XD021C item 6: sending it on an empty window let a later
	// Write(marker) stream live); the next Write, even an empty one, decides and sends it
	rec, w2 = start(g)
	w2.WriteHeader(500)
	if rec.Code == 500 {
		t.Fatalf("block, late WriteHeader: the head left before anything decided it")
	}
	_, _ = w2.Write(nil)
	if rec.Code != 500 {
		t.Fatalf("block, late WriteHeader + empty Write: code=%d", rec.Code)
	}
	// block: a response that went live short of the window, then a late marker: delivered (the head left), recorded
	evs = nil
	rec = httptest.NewRecorder()
	_, w2, _, done := g.CheckWrap(rec, httptest.NewRequest("GET", "/late", nil))
	_, _ = io.WriteString(w2, "part one ")
	done()
	_, _ = io.WriteString(w2, gMark)
	if actions(evs) != "observed/1" {
		t.Fatalf("block, live then late marker: body=%q events=%s", rec.Body.String(), actions(evs))
	}

	// observe: an empty window at done keeps counting; the late marker is recorded once
	evs = nil
	og := tripGuard(Observe, &evs, &errs, nil)
	rec, w2 = start(og)
	_, _ = io.WriteString(w2, "dump "+gMark)
	_, _ = io.WriteString(w2, " again "+gMark)
	if rec.Body.String() != "dump "+gMark+" again "+gMark || actions(evs) != "observed/1" {
		t.Fatalf("observe, late marker: body=%q events=%s", rec.Body.String(), actions(evs))
	}
	// observe: a late clean write is not an event
	evs = nil
	_, w2 = start(og)
	_, _ = io.WriteString(w2, "all quiet")
	if len(evs) != 0 {
		t.Fatalf("observe, late clean write: events=%s", actions(evs))
	}
}

// item 2: a multipart body over 1 MiB is spooled to a temporary file; done closes it on every pass path
func TestCheckWrapClosesSpooledBody(t *testing.T) {
	var body strings.Builder
	body.WriteString("--BOUNDARY\r\nContent-Disposition: form-data; name=\"notes\"\r\nContent-Type: text/plain\r\n\r\n")
	body.WriteString(strings.Repeat("plain words ", (1<<20)/12+4096))
	body.WriteString("\r\n--BOUNDARY--\r\n")
	upload := body.String()
	var evs []Event
	var errs []error
	big := func(mode Mode, trip bool) *Guard {
		o := Options{Mode: mode, Hints: Bool(false), MaxRead: 4 << 20, OnEvent: func(e Event) { evs = append(evs, e) },
			OnError: func(e error) { errs = append(errs, e) }}
		if trip {
			o.ResponseTripwire = &ResponseTripwire{Markers: []string{gMark}}
		}
		return New(o)
	}
	cases := []struct {
		name   string
		g      *Guard
		panics bool
	}{
		{"block", big(Block, true), false},
		{"block, panic", big(Block, true), true},
		{"observe", big(Observe, true), false},
		{"tripwire off", big(Block, false), false},
	}
	for _, c := range cases {
		req := httptest.NewRequest("POST", "/upload", strings.NewReader(upload))
		req.Header.Set("Content-Type", "multipart/form-data; boundary=BOUNDARY")
		rec := httptest.NewRecorder()
		pass, w2, r2, done := c.g.CheckWrap(rec, req)
		if !pass {
			t.Fatalf("%s: the upload must pass (code %d %q)", c.name, rec.Code, rec.Body.String())
		}
		sb, ok := req.Body.(*spooledBody)
		if !ok || sb.sp.f == nil {
			t.Fatalf("%s: the upload was not spooled to a temporary file, the test proves nothing", c.name)
		}
		func() {
			defer func() {
				if r := recover(); (r != nil) != c.panics {
					t.Fatalf("%s: panic %v", c.name, r)
				}
			}()
			defer done()
			n, _ := io.Copy(io.Discard, r2.Body)
			if n != int64(len(upload)) {
				t.Fatalf("%s: the handler read %d of %d bytes", c.name, n, len(upload))
			}
			_, _ = io.WriteString(w2, "stored")
			if c.panics {
				panic("boom")
			}
		}()
		if sb.sp.f != nil {
			t.Fatalf("%s: done left the spooled temporary file open", c.name)
		}
	}
}
