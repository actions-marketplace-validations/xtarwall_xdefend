package xdefend

// XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
// from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or none) as JavaScript.

import (
	"encoding/json"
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
