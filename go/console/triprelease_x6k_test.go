package console

// W13U-x6K (AUTO-SEC W13UX6 7-10): the Go port of x6H items 7 and 8 (console/console.js makeTripRelease, tripRowPath)
// and the round's items 9 and 10.

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// a reporter whose first `hang` posts hang (ignoring the request's context) until open() is called; later posts reach f
func trHangN(t *testing.T, f *trFake, deadline time.Duration, hang int) (*Reporter, func()) {
	gate := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(gate) }) }
	t.Cleanup(open)
	var mu sync.Mutex
	n := 0
	rt := trRT(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		n++
		k := n
		mu.Unlock()
		if k <= hang {
			<-gate
			return nil, io.EOF
		}
		return http.DefaultTransport.RoundTrip(req)
	})
	r, err := New(Options{ConsoleURL: f.srv.URL, OrgID: org, TripKey: tripKey, PullSeconds: new(float64), TripRelease: true,
		TripReleaseDeadline: deadline, RoundTripper: rt, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	return r, open
}

func trOut(r *Reporter) (int, int) {
	r.relCountMu.Lock()
	defer r.relCountMu.Unlock()
	return r.relOut, r.relOutBytes
}

func trWaitOut(t *testing.T, r *Reporter, n int) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, b := trOut(r)
		if c == n && (n != 0 || b == 0) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("outstanding %d (%d bytes), want %d", c, b, n)
		}
	}
}

// 8 releases one after another whose posts hang: each gives up at the deadline
func trEightHung(t *testing.T, r *Reporter) {
	t.Helper()
	for i := 1; i <= 8; i++ {
		t0 := time.Now()
		if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("call %d: want deadline, got %v", i, err)
		}
		if el := time.Since(t0); el > 2*time.Second {
			t.Fatalf("call %d took %v", i, el)
		}
	}
}

func trRefusedAtOnce(t *testing.T, r *Reporter, why string) {
	t.Helper()
	t0 := time.Now()
	if _, _, _, err := r.TripRelease(trRelease()); err == nil || !strings.Contains(err.Error(), "outstanding") {
		t.Fatalf("%s: want outstanding, got %v", why, err)
	}
	if el := time.Since(t0); el > 150*time.Millisecond {
		t.Fatalf("%s: took %v, want at once", why, el)
	}
}

// item 7: an abandoned post keeps its slot (count and bytes) until the post returns, so late posts cannot pass the caps
func TestX6KItem7AbandonedPostKeepsItsSlotUntilItReturns(t *testing.T) {
	f := newTrFake(t, 200)
	r, open := trHangN(t, f, 300*time.Millisecond, 8)
	trEightHung(t, r)
	trRefusedAtOnce(t, r, "9th")
	open()
	trWaitOut(t, r, 0)
	if id, _, _, err := r.TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("after the hangs return: %q %v", id, err)
	}
}

// item 10: a post that never returns is reclaimed (lazily, at the next release) after deadline + client timeout + 5 s;
// its late return never takes the counts below zero
func TestX6KItem10NeverReturningPostReclaimedAfterTheBound(t *testing.T) {
	f := newTrFake(t, 200)
	const deadline = 300 * time.Millisecond
	r, open := trHangN(t, f, deadline, 8)
	var mu sync.Mutex
	skew := time.Duration(0)
	r.relNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(skew) }
	trEightHung(t, r)
	trRefusedAtOnce(t, r, "9th")
	mu.Lock()
	skew = 12 * time.Second // short of 300 ms + 15 s + 5 s for every hold (the 8 calls take about 2.4 s)
	mu.Unlock()
	trRefusedAtOnce(t, r, "before the bound")
	mu.Lock()
	skew = deadline + 15*time.Second + 5*time.Second + 100*time.Millisecond
	mu.Unlock()
	if id, _, _, err := r.TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("after the bound: %q %v", id, err)
	}
	trWaitOut(t, r, 0)
	open() // the 8 posts return late, after their reclaim
	time.Sleep(300 * time.Millisecond)
	if c, b := trOut(r); c != 0 || b != 0 {
		t.Fatalf("after the late returns: outstanding %d (%d bytes), want 0", c, b)
	}
	if id, _, _, err := r.TripRelease(trRelease()); err != nil || id != "r-1" {
		t.Fatalf("next: %q %v", id, err)
	}
}

// items 8 and 9: row.path is decoded once, then cut at the first ';', '?' or '#' left (raw, encoded or nested); a raw
// request-target and its decoded form agree; pathCut counts the rows whose cut dropped a later segment
func TestX6KItem8And9RowPathDecodedOnceThenCut(t *testing.T) {
	for _, c := range []struct {
		in, want string
		cut      bool
	}{
		{"/a;x=1/b", "/a", true}, {"/a%3Bx/b", "/a", true}, {"/a%3bx/b", "/a", true}, {"/a%2Fb;c", "/a/b", false},
		{"/a%253Bsecret/S3CR3T", "/a", true}, {"/a%25253Bx/S3CR3T", "/a", true},
		{"/a%3Ftoken=S3CR3T", "/a", false}, {"/a%253Ftoken=S3CR3T", "/a", false}, {"/a%23token=S3CR3T", "/a", false},
		{"/a%2523token=S3CR3T", "/a", false}, {"/a%3Ftoken=x/S3CR3T", "/a", true},
		{"https://h.example/a%3Bx/b?q=1", "/a", true}, {"/admin", "/admin", false}, {"", "/", false}, {"/%41", "/A", false},
	} {
		if got, cut := tripRowPath(c.in); got != c.want || cut != c.cut {
			t.Errorf("%q: got %q cut %v, want %q cut %v", c.in, got, cut, c.want, c.cut)
		}
	}
	for _, p := range [][2]string{{"/a;x=1/b", "/a;x=1/b"}, {"/a%3Bx/b", "/a;x/b"}, {"/a%2Fb;c", "/a/b;c"},
		{"/a%3Ftoken=S3CR3T", "/a?token=S3CR3T"}, {"/a%23token=S3CR3T", "/a#token=S3CR3T"}} {
		if a, _ := tripRowPath(p[0]); a != func() string { b, _ := tripRowPath(p[1]); return b }() {
			t.Errorf("raw %q and decoded %q differ", p[0], p[1])
		}
	}
	f := newTrFake(t, 200)
	rel := trRelease()
	rel.Rows = []any{trRow("path", "/a;x=1/b"), trRow("path", "/a%3Bx/b"), trRow("path", "/a%2Fb;c"), trRow("path", "/a%253Bx/S3CR3T"),
		trRow("path", "/a%3Ftoken=S3CR3T"), trRow("path", "/a%253Ftoken=S3CR3T"), trRow("path", "/a%23token=S3CR3T")}
	id, dropped, pathCut, err := trReporter(t, f, true, nil).TripRelease(rel)
	if err != nil || id != "r-1" || dropped != 0 || pathCut != 3 {
		t.Fatalf("got %q dropped %d pathCut %d %v, want pathCut 3", id, dropped, pathCut, err)
	}
	if b := string(f.hits[0].body); strings.Contains(b, "S3CR3T") || strings.Contains(strings.ToLower(b), "%3b") {
		t.Fatalf("body leaks: %s", b)
	}
	want := []string{"/a", "/a", "/a/b", "/a", "/a", "/a", "/a"}
	for i, row := range trSentRows(t, f) {
		if row["path"] != want[i] {
			t.Errorf("row %d path %v, want %s", i, row["path"], want[i])
		}
	}
}
