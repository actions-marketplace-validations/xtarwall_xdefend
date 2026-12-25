package xdefend

// XD021B (REVIEW-AUTO-XD021 items 1-2): CheckWrap's writer after done, and the spooled multipart body on every pass path.

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

// item 1 (TestCheckWrapWriteAfterDone: a late write delivered or refused at once) is SUPERSEDED by XD021D (the 13:34
// dispatcher decision): the block-mode writer is terminal after done, so a late write is never delivered. Its
// replacement: checkwrap_xd021d_test.go (TestCheckWrapBlockWriterTerminalAfterDone, TestCheckWrapObserveLateWritesForwarded).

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
