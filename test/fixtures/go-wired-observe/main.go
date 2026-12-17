package main

import (
	"net/http"

	"github.com/xtarwall/xdefend/go"
)

func main() {
	g := xdefend.New(xdefend.Options{})
	http.ListenAndServe(":8080", g.Middleware(http.NewServeMux()))
}
