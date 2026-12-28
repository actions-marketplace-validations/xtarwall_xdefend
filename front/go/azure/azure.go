// Package azure: XDefend for Azure Functions in Go (a custom handler: your own HTTP server, with
// "enableForwardingHttpRequest": true in host.json so the Functions host forwards the request as HTTP).
//
//	import xdaz "github.com/xtarwall/xdefend/front/go/azure"
//	http.HandleFunc("/api/hello", xdaz.WithXDefend(hello, nil))
//	http.ListenAndServe(":"+os.Getenv("FUNCTIONS_CUSTOMHANDLER_PORT"), nil)
//
// A match in block mode is answered by the guard and your handler never runs. Client IP: Azure's front end appends the
// caller to X-Forwarded-For as "ip:port": the RIGHT-most entry, port dropped (IPOf overrides). Your handler gets the
// request with every client forwarding header removed (X-Forwarded-Proto kept) and X-Forwarded-For / X-Real-IP set.
package azure

import (
	"net/http"

	"github.com/xtarwall/xdefend/front/go/internal/fwd"
	xdefend "github.com/xtarwall/xdefend/go"
)

// WithXDefend wraps fn. o may be nil (mode from XDEFEND_MODE, rules off from XDEFEND_DISABLE).
func WithXDefend(fn http.HandlerFunc, o *xdefend.Options) http.HandlerFunc {
	return fwd.Wrap(fn, fwd.Options(o, 1))
}
