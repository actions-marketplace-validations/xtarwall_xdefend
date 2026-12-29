package console

import (
	"strings"
	"testing"
)

// W13U-x6L (AUTO-SEC W13UX6 item 11): the same table in console.js, Python, Go and Rust: a hidden byte (NUL, LF, space,
// a control, non-ASCII) between '%' and the hex digits is stripped BEFORE the cut, and any '%' left after the one decode
// cuts the path; the secret never reaches the body.
var x6lPaths = []string{"/a%25%003Btoken=S3CR3T/x", "/a%25%0A3Ftoken=S3CR3T", "/a%\u20ac3Btoken=S3CR3T", "/a%25%003F", "/a%25%0A3B", "/a%253%2546", "/a%25%003Bx/S3CR3T", "/a%25%203Ftoken=S3CR3T", "/a%25%013Ftoken=S3CR3T", "/a%25%C3%A93ftoken=x"}

func TestX6LItem11PathStrippedBeforeTheCutThenCutAtAnyRemainingPercent(t *testing.T) {
	cuts := 0
	for i, p := range x6lPaths {
		got, cut := tripRowPath(p)
		wantCut := i == 0 || i == 6
		if got != "/a" || cut != wantCut {
			t.Errorf("%q: got %q cut %v, want \"/a\" cut %v", p, got, cut, wantCut)
		}
		if cut {
			cuts++
		}
	}
	f := newTrFake(t, 200)
	rel := trRelease()
	rel.Rows = nil
	for _, p := range x6lPaths {
		rel.Rows = append(rel.Rows, trRow("path", p))
	}
	id, dropped, pathCut, err := trReporter(t, f, true, nil).TripRelease(rel)
	if err != nil || id != "r-1" || dropped != 0 || pathCut != 2 || cuts != 2 {
		t.Fatalf("got %q dropped %d pathCut %d (direct %d) %v, want pathCut 2", id, dropped, pathCut, cuts, err)
	}
	if b := string(f.hits[0].body); strings.Contains(b, "S3CR3T") {
		t.Fatalf("body leaks: %s", b)
	}
	for i, row := range trSentRows(t, f) {
		if row["path"] != "/a" {
			t.Errorf("row %d path %v, want /a", i, row["path"])
		}
	}
}
