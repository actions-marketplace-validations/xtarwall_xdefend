// Package fwd holds what the Go function wrappers share: the guard's options from the environment, the client IP from
// X-Forwarded-For read from the right, and the forwarding-header rewrite (front/shared.js CLIENT_FORWARDING).
package fwd

import (
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"

	xdefend "github.com/xtarwall/xdefend/go"
)

// ClientForwarding: client-written forwarding headers, removed before the function runs.
var ClientForwarding = []string{"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-ssl",
	"x-forwarded-scheme", "x-forwarded-server", "x-forwarded-prefix", "x-forwarded-uri", "x-original-forwarded-for", "x-real-ip", "x-client-ip",
	"x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip", "x-azure-clientip", "x-azure-socketip",
	"x-original-host", "x-host", "x-original-url", "x-rewrite-url", "front-end-https", "x-url-scheme"}

// Options fills what the caller left empty from XDEFEND_MODE and XDEFEND_DISABLE, and sets IPOf to the hops-th
// X-Forwarded-For entry from the right (port dropped), else the socket peer.
func Options(o *xdefend.Options, hops int) xdefend.Options {
	var opts xdefend.Options
	if o != nil {
		opts = *o
	}
	if opts.Mode == "" {
		if strings.EqualFold(strings.TrimSpace(os.Getenv("XDEFEND_MODE")), "block") {
			opts.Mode = xdefend.Block
		} else {
			opts.Mode = xdefend.Observe
		}
	}
	if opts.Disable == nil {
		for _, s := range strings.Split(os.Getenv("XDEFEND_DISABLE"), ",") {
			if s = strings.TrimSpace(s); s != "" {
				opts.Disable = append(opts.Disable, s)
			}
		}
	}
	if opts.IPOf == nil {
		opts.IPOf = func(r *http.Request) string { return RightMost(strings.Join(r.Header.Values("X-Forwarded-For"), ","), hops, r.RemoteAddr) }
	}
	return opts
}

// HopsFromEnv: XDEFEND_TRUST_PROXY (0..10), else def.
func HopsFromEnv(def int) int {
	v := strings.TrimSpace(os.Getenv("XDEFEND_TRUST_PROXY"))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	if n > 10 {
		return 10
	}
	return n
}

// RightMost: the hops-th X-Forwarded-For entry from the right without a port ("ip:port", "[v6]:port"), when it is an
// IP; else the peer's address. hops <= 0 = the peer.
func RightMost(xff string, hops int, peer string) string {
	if hops > 0 {
		var parts []string
		for _, p := range strings.Split(xff, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		if len(parts) >= hops {
			e := parts[len(parts)-hops]
			if h, _, err := net.SplitHostPort(e); err == nil {
				e = h
			}
			e = strings.Trim(e, "[]")
			if net.ParseIP(e) != nil {
				return e
			}
		}
	}
	if h, _, err := net.SplitHostPort(peer); err == nil {
		return h
	}
	return peer
}

// Rewrite removes every client forwarding header (X-Forwarded-Proto kept: the platform's) and sets X-Forwarded-For
// and X-Real-IP to ip, so the function agrees with the guard.
func Rewrite(r *http.Request, ip string) {
	for _, n := range ClientForwarding {
		if n != "x-forwarded-proto" {
			r.Header.Del(n)
		}
	}
	if ip != "" {
		r.Header.Set("X-Forwarded-For", ip)
		r.Header.Set("X-Real-IP", ip)
	}
}

// Wrap: the guard's own middleware (bodies read and put back, the shared body policy) around fn, then the rewrite.
func Wrap(fn http.HandlerFunc, opts xdefend.Options) http.HandlerFunc {
	ipOf := opts.IPOf
	g := xdefend.New(opts)
	return g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		func() {
			defer func() { _ = recover() }() // fail open
			Rewrite(r, ipOf(r))
		}()
		fn(w, r)
	})).ServeHTTP
}
