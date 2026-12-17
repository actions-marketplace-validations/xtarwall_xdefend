package main

import (
	"net/http"

	xdefend "github.com/xtarwall/xdefend/go"
)

func main() {
	g := xdefend.New(xdefend.Options{Mode: xdefend.Block})
	http.ListenAndServe(":8080", g.Middleware(http.NewServeMux()))
}
