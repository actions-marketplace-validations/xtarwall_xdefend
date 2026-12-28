// Package gcp: XDefend for Google Cloud Functions / Cloud Run functions in Go (the Functions Framework calls an
// http.HandlerFunc).
//
//	import xdgcp "github.com/xtarwall/xdefend/front/go/gcp"
//	func init() { functions.HTTP("Hello", xdgcp.WithXDefend(hello, nil)) }   // XDEFEND_MODE=block in the environment
//
// A match in block mode is answered by the guard and your function never runs; bodies are read by the Go port's own
// middleware and put back. Client IP: the RIGHT-most X-Forwarded-For entry (Google's front end appends the caller);
// set ProxyHops 2 behind an external Application Load Balancer, or XDEFEND_TRUST_PROXY; IPOf overrides. Your function
// gets the request with every client forwarding header removed (X-Forwarded-Proto kept) and X-Forwarded-For /
// X-Real-IP set to that IP.
package gcp

import (
	"net/http"

	"github.com/xtarwall/xdefend/front/go/internal/fwd"
	xdefend "github.com/xtarwall/xdefend/go"
)

// WithXDefend wraps fn. o may be nil (mode from XDEFEND_MODE, rules off from XDEFEND_DISABLE).
func WithXDefend(fn http.HandlerFunc, o *xdefend.Options) http.HandlerFunc {
	hops := fwd.HopsFromEnv(1)
	if o != nil && o.ProxyHops > 0 {
		hops = o.ProxyHops
	}
	return fwd.Wrap(fn, fwd.Options(o, hops))
}
