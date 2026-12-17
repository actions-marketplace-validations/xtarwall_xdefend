package xdefend_test

import (
	"fmt"
	"net/http"

	xdefend "github.com/xtarwall/xdefend/go"
)

// The ready-made middleware: net/http, Chi (r.Use(g.Middleware)) and Gorilla mux (r.Use(g.Middleware)) take it as is.
func ExampleGuard_Middleware() {
	g := xdefend.New(xdefend.Options{Mode: xdefend.Block})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "hello") })
	handler := g.Middleware(mux) // http.ListenAndServe(":8080", handler)
	_ = handler
}

// Decide works for anything that is not net/http: hand it what you know about the request.
func ExampleGuard_Decide() {
	g := xdefend.New(xdefend.Options{Mode: xdefend.Block, Hints: xdefend.Bool(false)})
	d := g.Decide(xdefend.Info{Method: "GET", URL: "/.env", IP: "203.0.113.5"})
	if d.Respond != nil {
		fmt.Println(d.Respond.Status, d.Respond.Text, d.Rule)
	}
	// Output: 403 Forbidden probe.secret-file
}
