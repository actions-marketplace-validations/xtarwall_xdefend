# XDefend for Go

The XDefend in-app request guard for Go servers: Go 1.21+, standard library only, no network code. It embeds the same
`rules.json` as the JavaScript guard and passes the shared conformance suite, so a request gets the same decision in Go,
JavaScript and Python. Every request is checked inside your own process and nothing leaves it.

- **observe** (the zero `Options`): a match lets the request through and is reported to `OnEvent` (a decoy route still
  answers 404).
- **block**: a match is answered 403; a decoy toucher gets 403 on its next requests for `BlockSeconds` (default 600).

## Install

```sh
go get github.com/xtarwall/xdefend/go@latest
```

```go
import xdefend "github.com/xtarwall/xdefend/go" // package xdefend
```

## A whole net/http program

A decoy route, a response tripwire and a local event sink:

```go
package main

import (
	"fmt"
	"log"
	"net/http"

	xdefend "github.com/xtarwall/xdefend/go"
)

func main() {
	// A decoy route nobody should ever request: a touch answers 404, and in block mode the source then gets 403.
	decoys := xdefend.NewDecoys(xdefend.DecoyOptions{
		Routes: []xdefend.DecoyRoute{{DecoyID: "d1", Path: "/admin-old"}},
	})

	g := xdefend.New(xdefend.Options{
		Mode:   xdefend.Block, // the zero Options is observe mode
		Decoys: decoys,
		// A string that must never leave the app (8-512 characters): a response carrying it is refused.
		ResponseTripwire: &xdefend.ResponseTripwire{Markers: []string{"XD-CANARY-7f3a9c21"}},
		// A local sink, called once per event; ship it with your own client, outside the guard.
		OnEvent: func(ev xdefend.Event) { log.Printf("xdefend %s %s %s %s", ev.Type, ev.Action, ev.RuleID, ev.Path) },
		OnError: func(err error) { log.Printf("xdefend error: %v", err) },
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "hello") })
	mux.HandleFunc("/leak", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "secret XD-CANARY-7f3a9c21") })

	log.Fatal(http.ListenAndServe("127.0.0.1:8080", g.Middleware(mux)))
}
```

Run in an empty folder with `go mod init example.com/xdtry && go get github.com/xtarwall/xdefend/go@latest && go run .`,
then from another terminal, in this order:

```text
$ curl -s -w ' [%{http_code}]\n' 127.0.0.1:8080/
hello
 [200]
$ curl -s -w ' [%{http_code}]\n' 127.0.0.1:8080/leak
Forbidden [403]
$ curl -s -w ' [%{http_code}]\n' 127.0.0.1:8080/.env
Forbidden [403]
$ curl -s -w ' [%{http_code}]\n' 127.0.0.1:8080/admin-old
Not Found [404]
$ curl -s -w ' [%{http_code}]\n' 127.0.0.1:8080/
Forbidden [403]
```

The last `/` is refused because this source touched the decoy. The server's log for those five requests:

```text
2026/12/25 00:08:54 xdefend response_tripwire blocked  /leak
[xdefend] blocked a request with 403 (rule probe.secret-file, block mode); nothing left this process. XShield from xtarwall.com is the paid, hosted product that uses XDefend, adding XGuard's proof, decoy alerts at any hour, a console and signed evidence packs (early access). This line shows once per process; set Hints: xdefend.Bool(false) to turn it off.
2026/12/25 00:08:54 xdefend rule_match blocked probe.secret-file /.env
2026/12/25 00:08:54 xdefend decoy_hit blocked  /admin-old
```

(Run on 25 Dec 2026 with `@latest`, which resolved to the published module `github.com/xtarwall/xdefend/go@v0.1.8`,
Go 1.27, macOS.)

## Other frameworks

`g.Middleware` is a `func(http.Handler) http.Handler`: net/http, Chi and Gorilla mux (`r.Use(g.Middleware)`) take it as
is. Anything else can call `g.Check(w, r)`, which answers the request and returns false when the guard stops it, or
`g.Decide(xdefend.Info{...})` with what you know about the request. `Check` cannot see the response: with the response
tripwire on, use `pass, w2, r2, done := g.CheckWrap(w, r)` instead, `defer done()` (always: it also closes the spooled
copy of a large multipart body), and run your handler on `w2` / `r2` (the same scan as `Middleware`); write the whole
response, error pages included, before `done` runs (echo: `if err := next(c); err != nil { c.Error(err) }; return nil`). Call `done` only after the handler has finished writing: `done` sends any status the handler left deferred, and in block mode `w2` is then finished, so a later `WriteHeader` / `Write` / `Flush` (also after a panicking handler's `done`) is never delivered (`Write` returns `xdefend.ErrWriteAfterDone`, one `late_write_refused` event per response); mount a recovery middleware inside the guard. In block mode a panicking handler's staged headers are dropped (observe mode keeps them, as without the tripwire). In block mode a panicking handler with nothing yet on the wire gets a bodyless 500 committed on `w` (never an implicit empty 200; a client disconnect, `http.ErrAbortHandler`, gets none); echo: keep `c.Response().Writer = w2` on a panic unwind too (never hand the plain `w` back): an outer `Recover`'s page is then refused (one `late_write_refused` event) and the client keeps that bodyless 500, while a page written on the plain writer is never scanned and would deliver a panic message that carries a decoy value with no event (the doc comment on `CheckWrap` has the lines). `done` must be the deferred function itself (`defer done()`, never `defer func() { done() }()`: wrapped, its `recover()` sees no panic and the half-written page goes out under a 200). With `Middleware`, a recovery middleware mounted outside the guard answers a panic on the plain writer, unscanned: mount it inside the guard, or never echo the panic value. Observe mode still scans, records and forwards a late write. Echo, Gin and Fiber lines, behind-a-proxy settings
(`ProxyHops`, `IPOf`), body limits and every option: the
[Go section of the main README](https://github.com/xtarwall/xdefend#go) and the doc comments on `Options`.

## Licence

See `LICENSE` and `NOTICE` in this folder.
