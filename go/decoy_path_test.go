package xdefend

// XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
// from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or none) as JavaScript.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDecoyPathCasesAllAgree(t *testing.T) {
	var c struct {
		Routes []DecoyRoute `json:"routes"`
		Cases  [][2]*string `json:"cases"`
	}
	if err := json.Unmarshal(repoFile(t, "conformance/decoy-path-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	d := NewDecoys(DecoyOptions{Routes: c.Routes})
	bad := 0
	for _, k := range c.Cases {
		want := ""
		if k[1] != nil {
			want = *k[1]
		}
		got := ""
		if h := d.Inspect(Info{Method: "GET", URL: *k[0]}); h != nil {
			got = h.DecoyID
		}
		if got != want {
			bad++
			if bad <= 20 {
				t.Errorf("%q: want %q got %q", *k[0], want, got)
			}
		}
	}
	if bad > 0 || len(c.Cases) < 5000 {
		t.Fatalf("%d of %d disagree", bad, len(c.Cases))
	}
}

func TestCanonicalDecoyPathNeverDecodesStructure(t *testing.T) {
	for in, want := range map[string]string{"//wp-backup/;x": "/wp-backup/", "/x/%2e%2e/../a": "/a", "/a%2Fb%5Cc\\d%3Be": "/a%2Fb%5Cc\\d%3Be", "/%2561": "/%2561", "/a%": "/a%", "/a%6": "/a%6"} {
		if got := canonicalDecoyPath(in); got != want {
			t.Errorf("%q: want %q got %q", in, want, got)
		}
	}
}

// XD042B: a route that is not already canonical is refused at config time, exactly as client.js decides (routeChecks)
func TestDecoyRouteChecksAgree(t *testing.T) {
	var c struct {
		RouteChecks [][2]json.RawMessage `json:"routeChecks"`
	}
	if err := json.Unmarshal(repoFile(t, "conformance/decoy-path-cases.json"), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.RouteChecks) < 40 {
		t.Fatalf("only %d routeChecks", len(c.RouteChecks))
	}
	for _, k := range c.RouteChecks {
		var path string
		var refused bool
		if json.Unmarshal(k[0], &path) != nil || json.Unmarshal(k[1], &refused) != nil {
			t.Fatalf("bad entry %s", k[0])
		}
		_, err := NewDecoysChecked(DecoyOptions{Routes: []DecoyRoute{{DecoyID: "d-check", Path: path}}})
		if refused && (err == nil || !strings.HasPrefix(err.Error(), "decoy guard: route "+jsonStringify(path)+" ")) {
			t.Errorf("%q: want refused, got %v", path, err)
		}
		if !refused && err != nil {
			t.Errorf("%q: want accepted, got %v", path, err)
		}
	}
}
