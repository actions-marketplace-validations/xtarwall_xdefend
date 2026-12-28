// Tests for the Go function wrappers (gcp, azure) over a real net/http server: the Functions Framework (Go) and an
// Azure custom handler both hand the wrapped http.HandlerFunc a plain net/http request. No network beyond 127.0.0.1.
package frontgo

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xtarwall/xdefend/front/go/azure"
	"github.com/xtarwall/xdefend/front/go/gcp"
	"github.com/xtarwall/xdefend/front/go/internal/fwd"
	xdefend "github.com/xtarwall/xdefend/go"
)

const ssrf = `{"url": "http://169.254.169.254/latest/meta-data/"}`

type seen struct {
	paths []string
	last  *http.Request
	body  string
}

func server(t *testing.T, wrap func(http.HandlerFunc, *xdefend.Options) http.HandlerFunc) (*httptest.Server, *seen) {
	s := &seen{}
	h := wrap(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.paths, s.last, s.body = append(s.paths, r.URL.Path), r, string(b)
		_, _ = w.Write([]byte("ran"))
	}, &xdefend.Options{Mode: xdefend.Block})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, s
}

func do(t *testing.T, method, url, body string, hdr map[string]string) int {
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode
}

func check(t *testing.T, name string, wrap func(http.HandlerFunc, *xdefend.Options) http.HandlerFunc, xff, want string) {
	srv, s := server(t, wrap)
	if c := do(t, "GET", srv.URL+"/hello", "", map[string]string{"X-Forwarded-For": xff, "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "https"}); c != 200 {
		t.Fatalf("%s: pass got %d", name, c)
	}
	if got := s.last.Header.Get("X-Forwarded-For"); got != want {
		t.Fatalf("%s: function saw X-Forwarded-For %q, want %q", name, got, want)
	}
	if s.last.Header.Get("X-Forwarded-Host") != "" || s.last.Header.Get("X-Forwarded-Proto") != "https" {
		t.Fatalf("%s: forwarding headers not rewritten: %v", name, s.last.Header)
	}
	big := `{"name":"` + strings.Repeat("x", 70000) + `"}`
	if c := do(t, "POST", srv.URL+"/hello", big, map[string]string{"Content-Type": "application/json"}); c != 200 || s.body != big {
		t.Fatalf("%s: a body was not handed on whole (status %d, %d bytes)", name, c, len(s.body))
	}
	n := len(s.paths)
	for _, p := range []string{"/.env", "/item?id=1+UNION+SELECT+null%2Cnull"} {
		if c := do(t, "GET", srv.URL+p, "", nil); c != 403 {
			t.Fatalf("%s: %s got %d, want 403", name, p, c)
		}
	}
	if c := do(t, "POST", srv.URL+"/hello", ssrf, map[string]string{"Content-Type": "application/json"}); c != 403 {
		t.Fatalf("%s: a cloud-metadata URL in a JSON body got %d, want 403", name, c)
	}
	if len(s.paths) != n {
		t.Fatalf("%s: the function ran for a blocked request: %v", name, s.paths[n:])
	}
}

func TestGCP(t *testing.T) {
	check(t, "gcp", gcp.WithXDefend, "198.51.100.7, 203.0.113.9", "203.0.113.9")
	check(t, "gcp no header", gcp.WithXDefend, "", "127.0.0.1")
}

func TestAzure(t *testing.T) {
	check(t, "azure", azure.WithXDefend, "198.51.100.7:1234, 203.0.113.9:51234", "203.0.113.9")
	check(t, "azure v6", azure.WithXDefend, "[2001:db8::1]:443", "2001:db8::1")
}

func TestRightMost(t *testing.T) {
	cases := []struct {
		xff  string
		hops int
		want string
	}{
		{"1.1.1.1, 2.2.2.2", 1, "2.2.2.2"}, {"1.1.1.1, 2.2.2.2", 2, "1.1.1.1"}, {"2.2.2.2", 2, "9.9.9.9"},
		{"not-an-ip", 1, "9.9.9.9"}, {"1.1.1.1", 0, "9.9.9.9"}, {"2.2.2.2:80", 1, "2.2.2.2"},
	}
	for _, c := range cases {
		if got := fwd.RightMost(c.xff, c.hops, "9.9.9.9:5555"); got != c.want {
			t.Fatalf("RightMost(%q, %d) = %q, want %q", c.xff, c.hops, got, c.want)
		}
	}
}
