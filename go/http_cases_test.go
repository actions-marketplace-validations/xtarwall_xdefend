package xdefend

// conformance/http-cases.json: whole HTTP requests, parsed from their raw bytes by http.ReadRequest (as net/http's
// server parses them), through Middleware. block = the status the client gets in block mode (200 = the handler ran,
// and it got the body unchanged); observe = whether the guard reports a rule (or an unread body) in observe mode.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type httpCase struct {
	ID       string         `json:"id"`
	About    string         `json:"about"`
	Method   string         `json:"method"`
	Target   string         `json:"target"`
	Headers  [][2]string    `json:"headers"`
	Body64   string         `json:"body64"`
	Chunked  bool           `json:"chunked"`
	Block    int            `json:"block"`
	Observe  bool           `json:"observe"`
	Options  map[string]any `json:"options"`
	Requires []string       `json:"requires"`
}

// caps are the capabilities this port's adapter advertises; a case requiring one it does not is skipped (see
// conformance/README.md). strictUploads is implemented here.
var caps = map[string]bool{"strictUploads": true, "disableRules": true}

// opts turns a case's options into New's Options (only the keys this port reads).
func (c httpCase) opts(mode Mode) Options {
	o := Options{Mode: mode, Hints: Bool(false)}
	if v, ok := c.Options["strictUploads"].(bool); ok {
		o.StrictUploads = v
	}
	if d, ok := c.Options["disable"].([]any); ok {
		for _, x := range d {
			if s, ok := x.(string); ok {
				o.Disable = append(o.Disable, s)
			}
		}
	}
	return o
}

func loadHTTPCases(t *testing.T) []httpCase {
	var f struct {
		Cases []httpCase `json:"cases"`
	}
	if err := json.Unmarshal(repoFile(t, "conformance/http-cases.json"), &f); err != nil {
		t.Fatalf("http-cases.json: %v", err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("http-cases.json: no cases")
	}
	return f.Cases
}

// wire is the request as sent: request line, headers in order (repeats kept), then the body (chunked when asked).
func (c httpCase) wire(body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", c.Method, c.Target)
	for _, h := range c.Headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	if c.Chunked {
		for i := 0; i < len(body); i += 4096 {
			j := i + 4096
			if j > len(body) {
				j = len(body)
			}
			fmt.Fprintf(&b, "%x\r\n", j-i)
			b.Write(body[i:j])
			b.WriteString("\r\n")
		}
		b.WriteString("0\r\n\r\n")
	} else {
		b.Write(body)
	}
	return b.Bytes()
}

func (c httpCase) request(t *testing.T, body []byte) *http.Request {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(c.wire(body))))
	if err != nil {
		t.Fatalf("%s: http.ReadRequest: %v", c.ID, err)
	}
	r.RemoteAddr = "203.0.113.9:5000"
	return r
}

func TestHTTPCases(t *testing.T) {
	for _, c := range loadHTTPCases(t) {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			for _, r := range c.Requires {
				if !caps[r] {
					t.Skipf("requires capability not advertised: %s", r)
				}
			}
			body, err := base64.StdEncoding.DecodeString(c.Body64)
			if err != nil {
				t.Fatalf("body64: %v", err)
			}

			// block mode, through Middleware
			var got []byte
			ran := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ran = true
				got, _ = io.ReadAll(r.Body)
				w.WriteHeader(200)
			})
			w := httptest.NewRecorder()
			New(c.opts(Block)).Middleware(next).ServeHTTP(w, c.request(t, body))
			if w.Code != c.Block {
				t.Errorf("block: got %d, want %d (%s)", w.Code, c.Block, c.About)
			}
			if ran && !bytes.Equal(got, body) {
				t.Errorf("block: the handler got %d bytes, want the %d sent", len(got), len(body))
			}

			// observe mode: what the guard reports, and the body handed on unchanged
			g := New(c.opts(Observe))
			r := c.request(t, body)
			info, unread := g.InfoFrom(r)
			d := g.Decide(info)
			if d.Respond != nil {
				t.Errorf("observe: answered %d", d.Respond.Status)
			}
			if reported := d.Rule != "" || unread != ""; reported != c.Observe {
				t.Errorf("observe: reported %v (rule %q, unread %q), want %v (%s)", reported, d.Rule, unread, c.Observe, c.About)
			}
			if rest, _ := io.ReadAll(r.Body); !bytes.Equal(rest, body) {
				t.Errorf("observe: the handler would get %d bytes, want the %d sent", len(rest), len(body))
			}
		})
	}
}
