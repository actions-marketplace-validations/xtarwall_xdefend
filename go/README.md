# XDefend for Go

The XDefend in-app request guard for Go servers: Go 1.21+, standard library only, no network code. It embeds the same
`rules.json` as the JavaScript guard and passes the shared conformance suite, so a request gets the same decision in Go,
JavaScript and Python. Every request is checked inside your own process; without a console reporter (below) nothing
leaves it.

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
`g.Decide(xdefend.Info{...})` with what you know about the request. `Check` cannot see the response (known limit, by
design: it returns its decision before the handler runs and never holds the `ResponseWriter`; with the option set every
request it lets through gets a not_scannable event with reason `"unscanned"` and one `OnError` warning, never a silent
pass, `TestTripwireCheckIsNeverSilent`; `OnTimeout` has no effect, the scan is bounded by `MaxScan` bytes): with the response
tripwire on, use `pass, w2, r2, done := g.CheckWrap(w, r)` instead, `defer done()` (always: it also closes the spooled
copy of a large multipart body), and run your handler on `w2` / `r2` (the same scan as `Middleware`); write the whole
response, error pages included, before `done` runs (echo: `if err := next(c); err != nil { c.Error(err) }; return nil`). Call `done` only after the handler has finished writing: `done` sends any status the handler left deferred, and in block mode `w2` is then finished, so a later `WriteHeader` / `Write` / `Flush` (also after a panicking handler's `done`) is never delivered (`Write` returns `xdefend.ErrWriteAfterDone`, one `late_write_refused` event per response); mount a recovery middleware inside the guard. In block mode a panicking handler's staged headers are dropped (observe mode keeps them, as without the tripwire). In block mode a panicking handler with nothing yet on the wire gets a bodyless 500 committed on `w` (never an implicit empty 200; a client disconnect, `http.ErrAbortHandler`, gets none); echo: keep `c.Response().Writer = w2` on a panic unwind too (never hand the plain `w` back): an outer `Recover`'s page is then refused (one `late_write_refused` event) and the client keeps that bodyless 500, while a page written on the plain writer is never scanned and would deliver a panic message that carries a decoy value with no event (the doc comment on `CheckWrap` has the lines). `done` must be the deferred function itself (`defer done()`, never `defer func() { done() }()`: wrapped, its `recover()` sees no panic and the half-written page goes out under a 200). With `Middleware`, a recovery middleware mounted outside the guard answers a panic on the plain writer, unscanned: mount it inside the guard, or never echo the panic value. Observe mode still scans, records and forwards a late write. Echo, Gin and Fiber lines, behind-a-proxy settings
(`ProxyHops`, `IPOf`), body limits and every option: the
[Go section of the main README](https://github.com/xtarwall/xdefend#go) and the doc comments on `Options`.

## Canary locations (optional)

A canary may carry where it was planted, from a closed list (`env_file, client_bundle, html_comment, api_response,
db_row, log_line, config_repo, ci_secret`; `xdefend.CanaryLocations`), in `Canary.Location` (a `*string`, nil = none;
`xdefend.LocationOf("env_file")`). Anything else, `""` included, is a config error: `NewDecoys` panics at start-up,
`NewDecoysChecked` returns the error. A hit then carries `Location`, the `decoy_hit` event `DecoyLocation`, and
`ToAVAD` writes `decoy.placement`. A canary hit also carries `Header` (the lowercase configured header that presented
it) and `Scheme` (`bearer`, `token`, `basic` or `plain`); with several canaries presented, the strongest match is
reported (a header a browser cannot send on its own beats Basic, which beats a cookie or CORS-safelisted header; a tie
keeps the `CredentialHeaders` order). `MintCanaries` makes one distinct value per place (the prefix is required, and never
a real vendor key shape such as `sk_live_` or `AKIA`):

```go
plant, canaries, err := xdefend.MintCanaries([]string{"env_file", "client_bundle"}, xdefend.MintOptions{Prefix: "acme_svc_"}) // Length 32 (16..128)
// plant: []PlantedCanary{DecoyID, Location, Value} -> plant each value, then throw this list away
decoys := xdefend.NewDecoys(xdefend.DecoyOptions{Canaries: canaries}) // DecoyID, SHA256, Location: no values
```

`Canary` gained a field, so an unkeyed literal `Canary{"id", hash}` no longer compiles: write `Canary{DecoyID: "id",
SHA256: hash}`. The full guide: [docs/CANARY-LOCATIONS.md](../docs/CANARY-LOCATIONS.md).

## Contain hooks and tarpit (opt-in, default OFF)

The same feature as the JS package's [Contain](../README.md#contain-opt-in-off-by-default): the guard only calls your
own code, on a high-confidence signal, and never ends a session, rotates a key or switches anything off by itself.

```go
g := xdefend.New(xdefend.Options{
	Mode: xdefend.Block, Contain: true, Decoys: decoys,
	Trap: &xdefend.Trap{
		Identify: func(i xdefend.Info) xdefend.Identity { // server-verified only: a session your app already checked
			s := sessions.FromRequest(i.Request)
			return xdefend.Identity{UserID: s.UserID, SessionID: s.ID}
		},
		OnEvict:    func(id xdefend.Identity, c xdefend.ContainContext) error { return sessions.Destroy(id.SessionID) },
		OnRotate:   func(keyRef string, c xdefend.ContainContext) error { return secrets.Rotate(keyRef) }, // never the canary value
		OnIsolate:  func(component string, c xdefend.ContainContext) error { return flags.Disable(component) },
		Keys:       map[string]string{"d-stripe": "stripe-live"},
		Components: map[string]string{"d-cust": "customers-api"},
		Tarpit:     &xdefend.Tarpit{DelayMs: xdefend.Num(3000), MaxConcurrent: xdefend.Num(16)},
	},
})
// a honey record is a row no real user reads: tell the guard when your code reads one
g.HoneyRead(customerID, r, "")
```

- **Three switches, all needed:** `Contain: true`, your own `Mode: Block` with `AllowBlock` not false, and the hook.
  Hooks configured without the other two call nothing (`OnError` told once, at `New`).
- **Same signals as JS, three rules stricter** (the canary browser gate, whole identities, one tarpit wait per
  source; the JS package gets them next): the request that itself hit a decoy route, presented a canary key, or read a honey record;
  never a later request from the blocked source. A route hit or a honey read evicts or isolates only on a same-origin
  script request (`Sec-Fetch-*`, or an `Origin` whose host is the request's `Host`) with an identity; a route isolates
  only when listed in `IsolateOnRoute`. A canary always rotates, but it evicts or isolates only on a same-origin script
  request, or on a request with no browser marks at all (no `Sec-Fetch-*`, `Origin`, `Upgrade-Insecure-Requests` or
  `Referer` from another origin: a server-side client) that also carries no ambient browser credentials (no `Cookie`
  header, and the canary not sent as HTTP Basic credentials, which a browser resends on its own), so a cross-site page
  that makes a victim's browser send the canary never ends the victim's own session. Dedupe per
  (hook, key) for `DedupeSeconds` (default 300, 10-86400; evict keyed on a SHA-256 of the length-prefixed whole session
  and user ids, stamped when the hook starts), rotate once per key per process, each hook at most `MaxPerMinute`
  (default 30, 1-1000).
- **What each hook gets:** `Identity{UserID, SessionID}` ("" = unknown) **whole**, never cut short (your revocation
  gets the real id; a value over `IdentityMaxBytes` = 4096 bytes is refused, nothing is evicted or isolated for it, and
  `OnError` is told), the key reference or component you mapped, and a `ContainContext{Reason, DecoyID, Source, Method,
  Path, At}` by value (`Path` without its query and at most 512 characters, `Source` 64, `Method` 16, `DecoyID` 256). `Identify` gets the `Info` with
  `Info.Request` set by `Check`, `CheckWrap`, `Middleware` and `HoneyRead` (`Info.Headers` uses lower-case names: read
  the session from the request).
- **Off the request path, each hook on its own:** every hook call runs on its own goroutine, so a stalled hook never
  holds back a later one; a returned error or a panic goes to `OnError` and never changes the answer. At most 256 calls
  of each hook run at once (stalled evicts never block a rotate); past that the call is not started, counted failed,
  its dedupe entry freed (a later hit retries) and `OnError` told. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock. A call still running 600 s after it started frees its
  slot (`OnError` told; the goroutine keeps running), so stalled hooks never stop containment for good. Go cannot stop
  a running goroutine: give a hook that calls a network its own deadline.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `OnError`); the block / tarpit / mark still applies. `Contain().Hooks` (`Alive`, `Saturated`) shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Tarpit:** `Trap.Tarpit` holds a decoy route's 404 and an already-blocked source's 403 (never a canary's 401, a
  rule's 403 or a 429) for `DelayMs` (default 5000, at most 30000), with at most `MaxConcurrent` waiting (default 32,
  at most 1024) and at most **one waiting request per source**, keyed as the guard keys a source (an IPv6 address by
  its /64, an IPv4-mapped IPv6 address as IPv4); with every slot taken the answer goes out at once.
  `Check`, `CheckWrap` and `Middleware` hold it on a timer that stops when `r.Context()` is done (the client hung up).
  Go serves every request on its own goroutine (no worker pool), so unlike Python's WSGI there is no separate sync
  cap. With `Decide` yourself: when `Decision.Tarpit` is set, call `g.Tarpit(r.Context(), info.IP)` before writing
  the answer.
- `g.Contain()` returns whether contain is on and the tarpit's and hooks' counters. No network code, no dependency.

## Shared identity list and quarantine (opt-in, default OFF)

One opaque-token identity list that every guard you run can share, the Go port of the JavaScript `createIdentityList`
(it replays the shared vectors `conformance/avad-l2-l3-cases.json`: tokens, 18 list sequences, 19 signed orders, 5
AVAD response mappings). Nothing changes unless you build a list and hand the SAME `*IdentityList` to each guard:

```go
list, err := xdefend.NewIdentityList(xdefend.IdentityListOptions{
    OrgID: "your-org", OrderKey: os.Getenv("XDEFEND_ORDER_KEY"), // only for signed console orders
    OriginID: "web-1",                                           // stable and unique per worker: restores its cache
})
g := xdefend.New(xdefend.Options{
    Mode: xdefend.Block, Decoys: decoys, IdentityList: list,
    IdentityOf: func(i xdefend.Info) []string { return []string{sessionTokenHash(i)} },
    Quarantine: &xdefend.Quarantine{Seconds: 3600},
    QuarantineIdentity: func(i xdefend.Info) *xdefend.AvadIdentity { return verifiedSessionHash(i) },
})
```

- **What it holds:** only keyed hashes (64 lower-case hex, `HashIdentity`); anything else is refused. At most
  `MaxEntries` tokens (default 10000), none longer than `MaxTtlSeconds` (default 86400, at most 604800). A token
  that needs room evicts the local catch that expires soonest and never a token your console ordered: when only
  console orders are left, `Add` returns false (quarantine tells `OnError`). Safe to share between goroutines (one
  lock per list).
- **Refusing:** an `IdentityOf` token on the list is refused in block mode (403, rule `identity.denied`) and recorded
  in observe mode, like `DenyList`. A list that panics fails open.
- **Across guards:** your console's signed order is the ONLY cross-guard path. `ApplySignedOrder(rawBody, header)`
  checks the header `t=<unix s>,v1=<hex HMAC-SHA-256(OrderKey, t + "." + rawBody)>` (constant-time), your org, a 300 s
  window and refuses a replay (an `issuedAt` at or below the last one applied), so an older order never undoes a newer
  one. On any failure the list keeps its last verified state. The signed order wins over an earlier local release.
- **Restart cache:** `Snapshot()` (json.Marshal it) and `Load(json)` restore THIS list after a restart: only its own
  `OriginID`, merged (an empty or older copy erases nothing), each copy at most once (its `generation`), and a release
  (`Remove`) keeps a tombstone for `MaxTtlSeconds` so no older copy brings the identity back.
- **Quarantine** (AVAD 0.2 section 6 `identity_quarantine`): with `Quarantine`, `QuarantineIdentity` and your OWN
  `Mode: Block` (`AllowBlock` not false), the request that itself touched a decoy route, presented a canary or read a
  honey record (`HoneyRead`) goes on the list, after the same browser checks the evict hook uses. A console switching
  the mode to block never turns it on (`OnError` is told at `New`). `QuarantineIdentity` must hash a credential your
  server verified and the client has to hold (the session token or API key value), never an id the client can name:
  otherwise one anonymous decoy touch could lock out a named user. `EventIdentity` is never used to quarantine.
  `New` panics when `Quarantine` is set without a list or without `QuarantineIdentity`.
- **Response events:** every action the guard took reaches `OnEvent` as `Type: "response"` (`session_kill`,
  `key_rotate`, `component_isolate` once that contain hook returned without an error; `identity_quarantine` with
  `Expires` and the listed `Identity`). A response event names only the verified identity the action used (the
  `QuarantineIdentity` hash on `identity_quarantine`); the telemetry `EventIdentity` never fills it. They may arrive on a hook's goroutine, so `OnEvent` must be safe for concurrent
  calls. `ToAVAD` maps them to AVAD class `response` (`AvadResponses`), and `ToOCSF` / `ToECS` / `ToSIEMEvent` format
  them as High alerts (golden `python/tests/fixtures/response_feed_golden.json`, 10 of its 11 cases: the one whose
  action is JSON null cannot be a Go `Event`).

## Console reporting and slam (opt-in, default OFF)

The guard package has no network code. Reporting to an XShield console comes from the sub-package
`github.com/xtarwall/xdefend/go/console` (same module, same `go get`), the ONLY Go code of XDefend that talks to the
network; the guard defines the `xdefend.Reporter` interface and never imports it.

```go
import (
	xdefend "github.com/xtarwall/xdefend/go"
	"github.com/xtarwall/xdefend/go/console"
)

rep, err := console.New(console.Options{ConsoleURL: "https://<your console>", OrgID: orgID, TripKey: tripKey})
if err != nil {
	log.Fatal(err)
}
g := xdefend.New(xdefend.Options{Reporter: rep, Trap: &xdefend.Trap{Slam: true}}) // Slam is optional
```

- **What is sent:** each rule match (and response tripwire hit, and `body.unscanned` refusal) as a minimal signed event
  to `<console>/api/defend/event`: rule id, action, count, method, path without its query, IP / ASN / country, user
  agent (512 characters), time. Never a body, a query string, a cookie, a session or any other header. An identity
  deny is never reported (it stays on `OnEvent`). A signed pull goes to `<console>/api/defend/pull` every
  `PullSeconds` (default 30; 0 = never), started from the guard's per-request tick; `g.Pull()` pulls now.
- **TripBuffer releases** (`Options.TripRelease`, default off): `Reporter.TripRelease(rel)` POSTs `{v:1, orgId,
  kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256, source:{ip, asn, country}}, rows}` (nothing else) to
  `<console>/api/defend/trip-release` with the org id (lower case) in `x-xtarwall-defend-org` and the signature over the
  exact body bytes. A 429 is retried up to 3 times after its `retryAfterSeconds`; a 401 means the trip key was rotated
  (re-pull it). It returns the release id only when the console recorded it (with the malformed rows dropped and
  `pathCut`, the rows whose path lost a later segment to the `;`/`?`/`#` cut after its one decode) and an error otherwise.
- **Signed both ways:** every call carries `x-xtarwall-defend-signature: t=<unix s>,v1=<hex HMAC-SHA256>` with the key
  HMAC-SHA256(trip key, `"dh-defend-v1"`). An answer is applied only when its one signature header verifies over the
  EXACT body bytes (constant-time compare), it was signed within 300 seconds of now, it is at most 1,000,000 bytes
  (declared and read), it names your org; each field it carries (mode, toggles, block list, slam list) applies only when it is not
  older than the newest answer that carried that field (a replayed or reordered answer inside the window never rolls a
  field back; the same answer re-sent re-applies the same state; a pull answer with an older field asks for one early
  re-pull in 1 s, never chained).
- **What an answer may change:** the mode (`observe` / `block`; never block with `AllowBlock: xdefend.Bool(false)`), the
  console toggles (`money.negative-amount` only), at most 1,000 blocked IPs for 1 s .. a day (default 600 s), and the
  slam list when `Trap.Slam` is on. Applied from the reporter's goroutine without a data race (`go test -race`).
- **Slam** (`Trap.Slam: true`, off by default; never with `AllowBlock` false): a verified answer may deny the EXACT
  canonical path and the one method Xtarwall proved for your org (`HEAD` counts as `GET`; never the paths below it;
  `/`, wildcards, queries and fragments are refused) with a 403 in any mode, or force a slammed rule's 403 in observe
  mode. Paths match in any case unless `Trap.CaseSensitivePaths`; the deny also takes the other plausible readings
  (`;params` kept while dots resolve; the raw path with each segment's `;params`, raw or encoded `%3B` / `%253B`, cut
  before decoding, so `/admin;%2Fx` reaches a slam on `/admin`; `strings.ToLower` and `EqualFold`-style case beside JS `toLowerCase`; a raw `#` or
  a raw path past 4,096 characters is refused while any slam is active; an absolute-form target read two ways, such as
  `http:///admin`, while a path slam is). The path the `Reporter` gets (events, trap events) is built from the raw target
  with `;params` cut before decoding (`/a;token=x%2FS3CR3T/.env` is `/a/.env`); `OnEvent` keeps the decoded path. A declared
  binary body of opaque bytes (`application/octet-stream` that sniffs as neither JSON nor text) counts as unread under a
  slammed body-reading rule (403), as an opaque multipart part does. A rule slam holds only for its method (and
  its path, when it names one); a slammed body-reading rule (`ssrf.metadata-host`, `money.negative-amount`) answers a
  body too large, in an unknown encoding, uninspectable or unscanned (strict uploads) with block mode's 413 / 415 / 403
  in observe mode too, even when another rule matched observe-only (that rule stays `Decision.Rule`); a body handed to
  `Decide` and cut at `MaxBody` under such a slam is refused in any mode (403, `body.unscanned`), and a raw query past
  8,192 characters is refused while a slammed rule covers the request. A body the middleware did not read whole stays
  unread for such a slam even when a `Disable` toggle (`body.too-large`, `body.encoding`, `body.unscanned`,
  `body.uninspectable`) turned off its own answer: 403 in any mode. With `InspectBody: Bool(false)` a slammed
  body-reading rule cannot see request bodies (only its path and query half applies); the guard never refuses every body
  for that, it tells `OnError` once per slam: `slam_ineffective: body inspection off ...`. Every answer carrying a slam list replaces the old
  one (`[]` clears it). Each slam applied (`rule_slammed`) and each request a slam blocked (`slam_blocked`, also an
  `OnEvent` event) is sent to `<console>/api/defend/trap`, at most one a minute per (kind, source, slam) with a count.
  `g.Slam()` lists the slams in force; `conformance/slam-cases.json` (recorded from the JavaScript guard) is replayed
  in the tests.
- **Never in the request path:** every send runs on its own goroutine with a timeout (`TimeoutMs`, default 3000,
  100..30000), at most `MaxInFlight` POSTs at once, events, trap events and pulls together (default 16, 1..256; the
  rest wait in one queue, so at most `MaxInFlight` answers of up to 1 MB are read at once; events and trap events take
  `MaxInFlight - 1` slots and the pull keeps the last one, so a flood of events never delays a policy update; with
  `MaxInFlight` 1 the pull goes to the head of the queue); repeats of one (rule, action, source) within
  `CoalesceMs` (default 5000) ride along as one event with a count, keyed as the guard keys a source (an IPv6 address by
  its /64, IPv4-mapped as IPv4); at most 5,000 sources wait, at most 312 of them from one IPv4 /24 or IPv6 /48 and 500
  from one IPv4 /16 or IPv6 /32; at most
  256 trap events are outstanding; a 429 / 5xx / unreachable console is retried at most 3 times (events 2, 4, 8 s;
  trap events 1, 2, 4 s; both with the same event id, so a send that timed out but landed is counted once), then dropped with `OnError`; events dropped at a cap reach `OnError`
  once a second with a count, never on the request goroutine. A slow or dead console never delays a
  decision. `g.Drain(timeout)` waits for what is still queued (tests, a graceful shutdown).
- **Only to your console:** `http.Client` on its own transport with no environment proxy (`Proxy: nil`) and no redirect
  followed (`CheckRedirect` returns `http.ErrUseLastResponse`); `ConsoleURL` must be https (plain http only to
  localhost, 127.0.0.1 or [::1]) with no user name or password. The trip key stays on your server.
- **Not yet in Go:** decoy touches are answered locally but not reported to a console (the JavaScript and Python decoy
  reporters do that).

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either. A body with a Content-Length that gives the guard no bytes at all is unread (refused under a slammed body-reading rule).

**`Options{FailClosedUnknownLength: true}`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

## Exporters: OTLP logs and syslog over TLS (opt-in, default OFF)

`github.com/xtarwall/xdefend/go/console` sends the guard's events to an OpenTelemetry collector or a syslog server,
the same way as the JavaScript and Python exporters. Nothing is sent unless you build one and push from `OnEvent`:

```go
otlp, err := console.NewOtlpLogExporter(console.OtlpOptions{Endpoint: "https://collector:4318/v1/logs",
	Headers: map[string]string{"Authorization": "Bearer " + token}})
sys, err := console.NewSyslogExporter(console.SyslogOptions{Host: "siem.example"}) // RFC 5424 over TLS, port 6514
opts.OnEvent = func(ev xdefend.Event) { otlp.Push(ev); sys.Push(ev) }
defer otlp.Close()
```

- A bounded queue (`MaxQueue`, default 1000): `Push` never blocks; a full queue drops the new event (counted in
  `Stats()`, `OnError` told at most once a second). One send at a time; a failed batch is dropped, never retried.
- Egress only to the endpoint you give: redirects are refused, `HTTP_PROXY` and `HTTPS_PROXY` are ignored, the
  certificate is always verified (`RootCAs` for a private CA) and plain http or TCP is accepted only for localhost,
  127.0.0.1 or ::1.
- By default a record carries only type, action, ruleId, method, path, ip, timestamp, expires and identity.hash, with the
  path cut from the raw target (`ReportPath`). Errors name the host only, never a header, a token or a query string.
- `FormatSyslog` gives the same bytes as the JavaScript `formatSyslog` for the shared test records (strings, field names and severities); number formatting and a false or missing type can still differ.

## Licence

See `LICENSE` and `NOTICE` in this folder.
