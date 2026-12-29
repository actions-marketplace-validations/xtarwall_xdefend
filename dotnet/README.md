# Xtarwall.XDefend for .NET

The XDefend guard inside ASP.NET Core apps: the same rules and the same answers as the JavaScript, Python, Go and JVM
guards (`conformance/cases.json`, 100%), checked on raw HTTP bytes through a real Kestrel (`conformance/http-cases.json`).
Observe mode by default (a match is reported, the request goes on); block mode answers 403 / 429 / 404 / 401 / 413 / 415
itself. An error inside the guard never lets a request through silently: it is answered 403 in block mode and reported
as `body.uninspectable` in observe mode (`OnError` is told). No network code (console reporting is a separate, opt-in
plug-in: see below).

Targets .NET 8, .NET 10 (LTS) and .NET 11. Package id `Xtarwall.XDefend`, on NuGet (or build from `dotnet/`):

```sh
dotnet add package Xtarwall.XDefend
```

```csharp
using Xtarwall.XDefend;
using Xtarwall.XDefend.AspNetCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddXDefend(o => o.Mode(Mode.Block)
    .Decoys(DecoyGuard.Builder().Route("d1", "/admin-old").IgnoreCase(true).Build()));  // one guard, put first in the pipeline by itself; IgnoreCase because ASP.NET routes case-insensitively
var app = builder.Build();
app.MapPost("/orders", (Order o) => Results.Ok(o));    // the JSON body the guard inspected
app.Run();

record Order(string Item, int Qty);                    // your request type
```

Tested with minimal APIs (`HttpContext`, `[FromForm]`, a JSON body parameter), MVC controllers (`[FromForm]`,
`IFormFile`, `[FromBody]`, `[RequestFormLimits]`), an authentication handler reading a form callback, and WebSockets. Razor Pages and anything else on the ASP.NET Core pipeline read the same `Request.Body` and
`IFormFeature`, but are not covered by a test yet.

`AddXDefend` registers one guard (its block and rate-limit tables are shared by every request) and a startup filter
that puts it at the very start of the pipeline, before the routing, authentication and authorization `WebApplication`
adds by itself. Remote-authentication callbacks that read the form (OpenID Connect `form_post`, WS-Federation, SAML),
401 / 403 answers from authorization, decoys and the rate limit all see the guard first. `app.UseXDefend()` is optional
after `AddXDefend` (a request is never inspected or decided twice). Without `AddXDefend`, `app.UseXDefend(o => ...)`
adds the guard where it is called: call it before `UseRouting` and `UseAuthentication`.

## What the app reads

- `Request.Body` is every byte the guard read, then the rest of Kestrel's stream: the app reads the bytes the guard
  inspected (JSON input formatters, `ReadFromJsonAsync`, `StreamReader`).
- The form (`Request.Form`, `ReadFormAsync`, `[FromForm]`, `IFormFile`) is the guard's own parse of the bytes it read
  whole: urlencoded pairs decoded as the guard decoded them (UTF-8, `+` as space, every value of a repeated key), and the
  multipart parts as the guard's strict scanner read them (the same boundary, the same file-or-field decision, file
  bytes served from the guard's spooled copy). ASP.NET never parses the form a second time.
- A form the guard could not read whole and inspect (over `MaxRead` / `MaxUpload`, uninspectable, a Content-Encoding)
  makes `Request.Form`, `ReadFormAsync` and the form feature's `Form` throw `InvalidDataException` (MVC's
  `RequestFormLimitsFilter` never mistakes it for "not read yet", so ASP.NET's own parser is never put back).
- The form is built on its first read with ASP.NET's form limits: `FormOptions`, then the endpoint's
  `[RequestFormLimits]` / `IFormOptionsMetadata` (value count, key and value length, multipart body length, boundary
  length, part header count and length). Past one, it throws `InvalidDataException` with ASP.NET's own message. Limits
  only tighten: the guard never reads past `MaxRead` (102,400 bytes) or `MaxUpload` (25 MiB), whatever an endpoint allows.
  A form read before routing (by middleware placed ahead of `UseRouting`) gets the global `FormOptions` only.
- The body is read asynchronously: a slow client holds no thread, and synchronous I/O stays as the app configured it.
  In block mode `BodyReadSeconds` (default 300; 0 = only Kestrel's minimum data rate) is the longest the guard waits
  for the next bytes: a body that stalls that long is answered 408, a slow but steady upload is never cut.
- A body with `Content-Encoding: gzip` or `deflate` is inspected twice: the inflated text and the raw bytes as they
  arrive (ASP.NET never inflates a request body by itself, so `Request.Body` is the encoded bytes unless you add
  `UseRequestDecompression`). Its form is refused. Other encodings are 415 in block mode.
- WebSocket and other upgrade requests carry no body and are passed through without a read.
- A multipart part that sends both `filename` and `filename*` naming different files is refused (ASP.NET prefers
  `filename*`, the guard's scanner `filename`). A quoted boundary holding a backslash is uninspectable, so an app that
  streams multipart itself (`new MultipartReader(boundary, Request.Body)`) cannot split the parts differently; take the
  boundary from the same `Content-Type` value.
- Request trailers (chunked HTTP/1.1, HTTP/2, `Request.GetTrailer`) are not inspected: do not trust them as input.
- `Request.Form["q"].ToString()` joins a repeated key with `,`; the guard inspects every value and the whole body.
- The form is decoded as UTF-8 (the reading the guard inspected), whatever charset the request declares.
- `HttpContext.Items["xdefend.reported"]` holds the rule the guard reported (also in observe mode).

## Options

`Mode`, `AllowBlock`, `Disable`, `Decoys` (`DecoyGuard.Builder()`), `BlockSeconds`, `RateLimit` / `RateLimitOff`,
`InspectBody`, `MaxBody`, `MaxRead`, `MaxUpload`, `BodyReadSeconds`, `ProxyHops` (X-Forwarded-For read from the right, only
for proxies you run), `IpOf`, `MaxSources`, `Hints`, `OnError`. Behind a reverse proxy, set `ProxyHops` (or `IpOf`):
otherwise every client has the proxy's address and the block and rate-limit tables treat them as one source. The guard
runs before `UseForwardedHeaders`, so it reads the peer and `X-Forwarded-For` itself. On a Unix socket there is no peer
address: without `ProxyHops` / `IpOf` nothing is blocked or rate-limited by source (rules still answer 403). The core without ASP.NET: `XDefend.Create(options).Decide(Info.Of("GET",
"/.env").Ip("203.0.113.5"))`.

Regexes run on .NET's linear-time `RegexOptions.NonBacktracking` engine; the patterns it cannot read are small code checks,
as in the Go port. Tests: `dotnet test` in `dotnet/`.

## Decoy routes and case (ASP.NET: turn IgnoreCase on)

ASP.NET routes case-insensitively, so `/ADMIN-OLD` reaches the handler for `/admin-old`, while a decoy route matches with
its case kept by default (as in JavaScript). For an ASP.NET app turn on `DecoyGuard.Builder().IgnoreCase(true)` (XD045, the
same as JavaScript's `ignoreCase`): a decoy route then also matches when only ASCII `A-Z` case differs, in any spelling
the canonical form resolves, and on the path ASP.NET routes on. No Unicode case mapping (`/ADMİN-OLD` stays a miss): `IgnoreCase` folds `A-Z` only (the same as JavaScript), while ASP.NET routing uses `OrdinalIgnoreCase`, which also folds letters like `É`/`é`. So keep decoy routes ASCII: a non-ASCII decoy route misses a `/CAFÉ` spelling that ASP.NET still routes to its handler. The
route `/` is refused at `Build()` (it would trap the homepage).

```csharp
DecoyGuard decoys = DecoyGuard.Builder().Route("d1", "/admin-old").IgnoreCase(true).Build();
```

## Canary locations (optional)

A canary can say where it was planted, so a hit names the place that leaked (docs/CANARY-LOCATIONS.md).
`DecoyGuard.Builder().Canary(id, sha256, "env_file")` takes one of `DecoyGuard.CANARY_LOCATIONS` (`env_file`,
`client_bundle`, `html_comment`, `api_response`, `db_row`, `log_line`, `config_repo`, `ci_secret`; null = none);
anything else, or one sha256 given two different locations, makes `Build()` throw `ArgumentException` at start-up. A hit
then carries `Location`, the `decoy_hit` event `DecoyLocation` (JSON `decoyLocation`) and `Avad.ToAvad`
`decoy.placement`. No location = exactly the output of before.

```csharp
// once, in a setup script: one distinct value per place; the prefix is required and never a real vendor key shape
DecoyGuard.Minted m = DecoyGuard.MintCanaries(new[] { "env_file", "client_bundle" }, "acme_svc_");
// m.Plant: DecoyId, Location, Value to put in place (shown once); m.Canaries: DecoyId, Sha256, Location
DecoyGuard decoys = DecoyGuard.Builder().Canaries(m.Canaries).Build();
```

## Contain hooks and tarpit (opt-in, default off)

Opt-in, off by default: nothing runs unless contain is on, the guard's OWN mode is block (allow-block not false) and
you supply the hook. The guard only CALLS your code; it never ends a session, rotates a key or switches anything off
itself. Same rules as the JS / Python / Go guards:

- **Signals:** only the request that itself hit a decoy route, presented a canary key, or read a honey record
  (`honeyRead`). Never a later request from the blocked source (behind NAT that may be someone else).
- **Hooks:** `identify` (a SERVER-VERIFIED identity only; read your session cookie, the guard runs before your session
  layer), `onEvict`, `onRotate` (the key you mapped in `keys` for that canary; once per key per process, a failed
  rotate is retried later), `onIsolate` (the component you mapped in `components`; a route decoy also needs
  `isolateOnRoute`). A route hit or a honey read evicts / isolates only for your own page's same-origin script. A
  canary always rotates; it evicts / isolates only for a same-origin script or a request with no browser marks
  (Sec-Fetch-*, Origin, Upgrade-Insecure-Requests, a cross-origin Referer) and no ambient browser credentials (Cookie,
  the canary in HTTP Basic), so a cross-site page cannot make a victim's browser evict the victim.
- **Identities** reach `onEvict` whole; a value over 4096 UTF-8 bytes is refused (reported). The evict dedupe key is
  SHA-256 of the length-prefixed values, the same key as Python's.
- **Limits:** each (hook, key) at most once per `dedupeSeconds` (300); each hook at most `maxPerMinute` (30) calls a
  minute; at most 256 calls of EACH hook running at once (stalled evicts never block a rotate; a call still running 600 s after it started frees its slot, onError told, so stalled hooks never stop containment for good); a hook that cannot be
  started is counted failed, its dedupe entry freed and `onError` told. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock. A rotate still in flight after 600 s no longer
  holds its key (`onError` told): a new canary may rotate it again. Every hook runs on its own, never on the request
  path; an error goes to `onError` and never changes the answer.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `OnError`); the block / tarpit / mark still applies. `ContainStats()["hooks"]` (also counting the synchronous-thread ceiling and its evict / isolate share) shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Tarpit:** a decoy route's 404 and an already-blocked source's 403 wait `delayMs` (5000, 0..30000) first, at most
  `maxConcurrent` (32) at once and at most ONE per source (an IPv6 address by its /64, IPv4-mapped as IPv4); no free
  slot = no wait (fail open). A canary's 401 is never delayed.

```csharp
var guard = XDefend.Create(new Options().Mode(Mode.Block).Decoys(decoys).Contain(true)
    .Trap(new Trap()
        .Identify(info => sessions.Verify(info.Headers.TryGetValue("cookie", out var c) ? c : null)) // Trap.Id or null
        .OnEvict(async (id, ctx, ct) => await sessions.RevokeAsync(id.SessionId, ct))
        .OnRotate(async (keyRef, ctx, ct) => await vault.RotateAsync(keyRef, ct))
        .Keys(new Dictionary<string, string> { ["stripe-canary"] = "stripe-live" })
        .Tarpit()));
string decoy = guard.HoneyRead(rowRef, info);   // your data layer read a row
```

.NET specifics: each async hook runs on `Task.Run` with a `CancellationToken` that is cancelled after `HookTimeoutMs`
(30000); the call is then counted failed and `OnError` told (a slow rotate keeps its once-only mark until its task
really ends, or for at most 600 s). Sync `Action` overloads exist for every hook; they cannot see the token, so they
cannot be cancelled: each runs on its own dedicated thread (never the shared ThreadPool) and at most 32 sync hooks run
at once per guard, 8 of them kept for rotate (sync evict + isolate together at most 24, so stalled ones never block a
rotate), past which a call is counted failed, its dedupe entry freed and `OnError` told. Prefer the
async overloads for anything that can hang. `Info.FrameworkRequest` is the `HttpContext` under the
middleware. The ASP.NET Core middleware awaits the tarpit itself; `HttpContext.RequestAborted` ends the wait and frees
its slot. Other hosts: `await guard.TarpitAsync(source, aborted)` when `Decision.Tarpit` is true. `guard.ContainStats()`
returns the counters.

## Response tripwire (opt-in, default off)

Plant a marker that must never leave the app (a canary API key in a config row, a sentinel line in a secret file) and
the middleware scans each outgoing response for it. Block mode answers 403 Forbidden (text/plain, every header the app
set removed) instead of a response that carries one; observe mode delivers it and records a `response_tripwire` event
(`Ref` = how many distinct markers were found, never a marker or a body byte).

```csharp
builder.Services.AddXDefend(o => o.Mode(Mode.Block).ResponseTripwire(new[] { "CANARY_7f3a9b2c4d" }));
```

- Limits (shared with every port, `conformance/tripwire-cases.json`): each marker 8-512 characters (UTF-16 units), at
  most 256 distinct; the first `maxScan` bytes (default 65536, clamped to [256, 262144]) are searched as UTF-8 and, when
  Content-Type names another charset .NET decodes (UTF-16, UTF-32, ISO-8859-1, and the legacy code pages such as
  windows-1252 or shift_jis, read without registering a provider for your app), in that charset too. A UTF-16 label
  other than an explicit "utf-16le" is read both little- and big-endian. A body that starts with a byte-order mark is
  also read in the encoding the BOM names (UTF-16LE/BE, UTF-32LE/BE), whatever charset is declared or when none is, as
  a browser lets the BOM win over the label. Null or an empty
  list is off; a list with no usable marker, or an `onTimeout` other than "open" / "closed", throws at `XDefend.Create`.
- Every way the app writes a body is scanned: `Response.Body`, `Response.BodyWriter` (minimal APIs, `WriteAsJsonAsync`,
  `Results.Text`), `SendFileAsync` (read through the tripwire) and `CompleteAsync`; error pages written by an exception
  handler inside the guard too, and an error or status-code page re-executed by `UseExceptionHandler` /
  `UseStatusCodePagesWithReExecute` mounted OUTSIDE the guard (it gets a fresh tripwire; the request is never inspected
  twice). Block mode holds at most `maxScan` bytes, then refuses or releases them;
  `StartAsync` is deferred until that decision (ASP.NET calls it before every `Response.WriteAsync`). While the body is
  held, `Response.Clear()` (the exception handler's first step) drops what is held. When the app throws, nothing held is
  sent (Kestrel answers 500).
- An explicit `Response.Body.FlushAsync()` scans what is held first: a marker is refused, a clean head goes live and the
  rest is still counted (a delivered marker is recorded as "observed"). A text/event-stream response goes live at once
  and is counted the same way. A serializer that flushes `Response.Body` mid-body (a large JSON written to the stream)
  decides at that flush; `BodyWriter` flushes are not treated as app flushes.
- In block mode the app sees the request without Range / If-Range / Accept-Charset, without any charset parameter in
  `Accept` (quoted values kept whole; if "charset" survives anywhere the app gets `*/*`), and with `Accept-Encoding: identity`.
  The client's own values are put back just before the first byte leaves the guard (the held body released, a clean
  flush, an event stream, the 403) or when the app returns, whichever is first, so a compression middleware OUTSIDE
  the guard sees the client's own Accept-Encoding. After a body went live the app reads the client's values too.
- In block mode the app's `Response.OnStarting` callbacks run (last registered first) only when the response is not
  refused: the 403 never carries the Set-Cookie or other headers such a callback would add. Callbacks registered by
  middleware OUTSIDE (before) the guard still run on every response, the 403 included.
- Never silent: a response with a Content-Encoding other than identity or an upgraded connection (101) is delivered
  unscanned with a `not_scannable` event every time (`OnError` is warned once per guard per reason). Every
  `not_scannable` event carries `Event.Reason`: `encoding`, `charset`, `partial`, `offload` or `upgrade` (at most one
  such event per response). A charset .NET cannot decode
  is still held and scanned as UTF-8 and Latin-1 (a marker is refused); a clean, non-empty one gets one
  `not_scannable` event, and so does a clean, non-empty 206 / Content-Range part (a marker may be split across ranges;
  block mode hides Range from the app, so it only sees a 206 the app makes up itself). Put `UseResponseCompression` OUTSIDE
  (before) the guard; in observe mode a compression middleware inside the guard makes every compressed response
  not_scannable.
- A delivered response carrying a non-empty `X-Accel-Redirect`, `X-Sendfile`, `X-LiteSpeed-Location` or
  `X-Lighttpd-Send-File` header gets a `not_scannable` event (reason `offload`): the front server sends a file the guard
  never sees. Whatever body the app wrote is still scanned first, and a marker in it is refused (the 403 drops the header).
- FAIL OPEN: an error inside the tripwire delivers the response (`OnError` told). `onTimeout` has no effect (the
  middleware never waits on a timer).

## Console reporting and slam (opt-in, default off)

The core package has NO network code. To report to the Xtarwall console and apply its verified answers, plug in a
reporter: `new Options().Reporter(r)`, where `r` is an `IReporter`: your own, or `ConsoleReporter` from the separate
package `Xtarwall.XDefend.Console` (in this repo under `src/Xtarwall.XDefend.Console`, not published to NuGet yet; the
only XDefend code for .NET that talks to the network, see below). The guard hands it
each rule match as a minimal `ReportInfo` (ip, asn, country, user agent, method, and the path without query or
`;params`; never a body, query, cookie or other header), calls `Tick()` on every request so it can start a pull, and
gives it, once, a `ReporterSink` whose `Apply` takes an answer the reporter already verified. The guard bounds every
field again: `mode` (never block with `AllowBlock(false)`), `disable` (console toggles only), `block` (at most 1,000
addresses for `blockSeconds`, 1..86,400, default 600) and `slam`.

```csharp
var guard = XDefend.Create(new Options()
    .Reporter(myReporter)              // IReporter; also ITrapReporter to get slam actions
    .Trap(new Trap().Slam(true)));     // SLAM: default off
```

**Slam** (only with a reporter and `Trap.Slam(true)`, never with `AllowBlock(false)`): a path or rule Xtarwall proved
for your org is denied. The EXACT path with its one method (HEAD hits a GET slam) is answered 403 in any mode, compared
over every reading of the request (decoded path, each `PathView`, the raw path with `;params` cut before decoding) and
every case fold (JS `toLowerCase`, per code point, upper-then-lower; `Trap.CaseSensitivePaths(true)` compares as sent);
never the paths below it. A slammed rule blocks in observe mode too; a slammed body-reading rule
(`money.negative-amount`, `ssrf.metadata-host`) also refuses, in observe mode, a body the guard could not read whole
(413 / 415 / 403 as block mode answers it). While a slam is active a target it cannot read whole (a raw `#`, a raw path
past the path cap) is refused. `guard.Slam()` shows the slams in force, `guard.ConsoleDisabled()` the console toggles,
`guard.Pull()` / `guard.Drain(ms)` reach the reporter, and `guard.Local` is true without one.

Rising rules (as guard.js and every port; `conformance/rising-cases.json` replayed whole in `RisingTests`): the `rising`
list of a verified pull answer. A request a listed guard rule matches is reported once more under the rising rule id
(`g2.v1.<slug>`). A rule whose action is exactly `block` also blocks it (403, observe mode too), never with
`.AllowBlock(false)`. A block rule also covers a guard rule the org switched off in the console, in observe and block
mode alike (as a slam does). One matched request gets at most 8 rising tags (`RisingCore.TAGS_MAX`, the first ones in
the list). Each pull replaces the list; a pull without the field, a value that is not a list, an id that does
not fit `g2.v1.<slug>` (at most 64 characters) and guard rules this version does not ship all mean no rule.
`guard.Rising()` returns the rules in force (`RisingCore.Parse` is the same read).

### The console plug-in: `Xtarwall.XDefend.Console`

```csharp
using Xtarwall.XDefend.Console;

var console = new ConsoleReporter(new ConsoleSettings {
    ConsoleUrl = "https://console.example", OrgId = orgUuid, TripKey = tripKey });   // from the console
var guard = XDefend.Create(new Options().Reporter(console).Trap(new Trap().Slam(true)));

var decoys = new DecoyReporter(new DecoySettings { ReportUrl = reportUrl, OrgId = orgUuid, TripKey = tripKey });
// a decoy_hit event carries the decoded path: everything from its first ';' is cut before it is sent
// it also carries the request's Sec-Fetch-Site / Sec-Fetch-Mode (known values only) and, for a canary, the presenting
// header + scheme, all sent as the trip's `request` (the console tells a coerced browser from a script by them)
new Options().OnEvent(e => decoys.Trip(e));   // or decoys.Trip(decoyId, new DecoyTouch { Ip = .., Url = rawTarget, .. })
```

- `ConsoleReporter` signs each event, pull (every `PullSeconds`, default 30, 0 = never) and trap event with
  HMAC-SHA256 under a key derived from the trip key (`x-xtarwall-defend-signature: t=..,v1=..`). An answer (on any 200)
  reaches the guard only when its one signature header verifies over the exact body bytes (constant time), inside
  +-300 s, at most 1,000,000 bytes declared and read, for your org; each field (mode, disable, block with blockSeconds,
  slam) applies only when not older than the newest answer that carried it, and a pull answer with an older field asks
  for one early re-pull in 1 s.
- Never in the request path: every call queues async work. At most `MaxInFlight` POSTs (default 16): events and trap
  events share all but one slot in one FIFO with slot hand-off, and the pull keeps the last slot, so a console that
  stalls event POSTs never delays the pull. Repeats of one (rule, action, source key: IPv6 by its /64) within
  `CoalesceMs` (default 5 s) ride along as a count; at most 5,000 sources waiting, 312 per IPv4 /24 or IPv6 /48, 500 per
  /16 or /32; one batch of an entry in flight; 429 / 5xx / unreachable retried 3 times (2, 4, 8 s) with the same event
  id; at most 256 trap events waiting (retries 1, 2, 4 s, same id); drops reach `OnError` at most once a second.
- `DecoyReporter` signs each touch with the raw trip key (`x-xtarwall-signature`); repeats of one (decoy, source key)
  within 5 s are not sent again (5,000 / 312 / 500, non-IP sources never coalesced; past a full table a touch goes out
  uncoalesced at 2/s per network, 50/s in all, with a 10/s reserve for a quiet network); 256 outstanding, 16 per /24 |
  /48, 25 per /16 | /32, the last 16 kept for a network with none open; 4 retries within 20 s (Retry-After honoured).
- `HttpTransport` (the default): `SocketsHttpHandler` with `UseProxy = false` and `AllowAutoRedirect = false` (no
  environment proxy; a 3xx is the answer), one deadline over the whole exchange including the answer body (a console that
  trickles its body is cut off at `TimeoutMs`, default 3 s), at most 1 MB + 1 byte read. Pass your own `ITransport` to
  replace it. Settings are checked: https only (plain http only to localhost / 127.0.0.1 / [::1]), no user-info, an org
  UUID, a trip key of at least 32 bytes; `Attach` refuses a second guard.
- Needs the core with the `IReporter` API and the `Event` request fields (`Xtarwall.XDefend` 0.1.13 or later).

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either.

**`.FailClosedUnknownLength(true)`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

## Exporters: OTLP logs and syslog over TLS (opt-in, default OFF)

`Xtarwall.XDefend.Console.Exporters` (in the Xtarwall.XDefend.Console package) sends the guard's events to an
OpenTelemetry collector or a syslog server, the same way as the JavaScript, Python, Go, Ruby and JVM exporters. No new
dependency (HttpClient, Socket, SslStream). Nothing is sent unless you build one and push from `OnEvent`:

```csharp
var otlp = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://collector:4318/v1/logs",
    Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer " + token } });
var sys = Exporters.Syslog(new SyslogExporterOptions { Host = "siem.example" }); // RFC 5424 over TLS, port 6514
var guard = XDefend.Create(new Options().OnEvent(ev => { otlp.Push(ev); sys.Push(ev); }));
// at shutdown: otlp.Close(); sys.Close();
```

- A bounded queue (`MaxQueue`, default 1000) and one background sender thread: `Push` never blocks; a full queue drops
  the new event (counted in `Stats`, `OnError` told at most once a second). A failed batch is dropped, never retried.
- Egress only to the endpoint you give: no proxy, redirects never followed, the certificate and host name always
  verified and plain http or TCP accepted only for localhost, 127.0.0.1 or ::1. `CaCertificates` trusts a private CA for
  that exporter only (never the system trust).
- One total deadline (`Timeout`, default 5 s): the OTLP request including connect and TLS, and the syslog connect,
  handshake and write (the socket is closed when it passes). The collector's response body is never read.
- By default a record carries only type, action, ruleId, method, path, ip, timestamp, expires and identity.hash, with the
  path cut from the raw target (`ReportPath`). Your `Describe`, `Severity` and `Fields` functions get that cut path as
  their second argument: use it, not `ev.Path`. Errors name the host only, never a header, a token or a query string.
- `Exporters.FormatSyslog` gives the same bytes (UTF-8) as the JavaScript `formatSyslog` for the same record.

## Events and the identity deny-list (both opt-in, default off)

### OnEvent: one event per security decision

`OnEvent` is a local callback the guard calls once for each `rule_match`, `decoy_hit`, `identity_denied` or
`response_tripwire` (when the response tripwire is on), with a small
`Event` (type, action, rule id or decoy id, method, path without the query string, source IP, optional ASN and country,
User-Agent cut to 512 characters, timestamp). It never carries a request body. The guard never sends it anywhere: shape
it with the pure `Feeds` formatters and ship it with your own client.

```csharp
var guard = XDefend.Create(new Options()
    .Mode(Mode.Block)
    .OnEvent(ev =>
    {
        // OCSF 1.10.0 Detection Finding, ECS, or a flat SIEM row; each is a plain dictionary for System.Text.Json
        string json = JsonSerializer.Serialize(Feeds.ToOcsf(ev, new Feeds.FeedOptions { RepoId = "my-app" }));
        myQueue.Enqueue(json); // your own shipping code, outside the guard
    }));
```

`Feeds.ToOcsf`, `Feeds.ToEcs` and `Feeds.ToSiemEvent` give the same keys, key order and values as the JavaScript,
Python, Go and JVM formatters (tested against one shared golden file). Set the optional ASN and country with
`Info.Asn(...)` / `Info.Country(...)`. A sink that throws is reported to `OnError` and never changes the answer. Without
`OnEvent` nothing is built.

### IdentityOf + DenyList: block known-bad identities

Hash each identity value you want to deny (a revoked API key, a banned user id) with `Identity.HashIdentity(secret, value)`
and pass the tokens as `DenyList`. `IdentityOf` returns the tokens for one request, hashed the same way:

```csharp
string secret = LoadSecretFromYourStore();
var deny = revokedKeys.Select(k => Identity.HashIdentity(secret, k));
var guard = XDefend.Create(new Options()
    .Mode(Mode.Block)
    .DenyList(deny)
    .IdentityOf((info, ct) => info.HeaderValues("x-api-key")       // every value of a repeated header
        .Where(v => !string.IsNullOrEmpty(v))                        // an empty "X-Api-Key:" line must not throw
        .Select(v => Identity.HashIdentity(secret, v)).ToArray()));
```

- Off unless both `IdentityOf` and a non-empty `DenyList` are set. A denied request gets 403 (rule `identity.denied`)
  in block mode and an `identity_denied` event in both modes; observe mode then runs the ordinary rules.
- Everything stays in the process: the guard compares opaque tokens, does no crypto itself and never records a token.
- `IdentityOf` runs on a bounded worker thread for at most `IdentityTimeoutMs` (default 50, 1 to 5000). A throw or a
  timeout lets the request through to the ordinary rules and calls `OnError`; on a timeout the `CancellationToken` is
  cancelled, so honour it. When every worker is busy it runs on the request thread with no timeout, so the deny-list is never skipped; keep
  `IdentityOf` fast and local (an in-memory or cached lookup).
- Read `Info.HeaderValues(name)` for any header that can repeat: `Info.Headers` holds the joined form (`"A, B"`).
- At most 1024 returned values are examined per request: return the value your app authenticates with first.
- Skip empty values before hashing (`HashIdentity("")` throws, and a throw lets the request through).

## Shared identity list, quarantine and response events (opt-in, off by default)

`IdentityList` is one list of keyed identity hashes (64 lower-case hex, from `Identity.HashIdentity`) that every guard you run can share. Hand the same list to each guard with `Options.IdentityList(list)` next to `IdentityOf`: a listed identity is refused like a `DenyList` entry. The list is thread safe (one lock), never holds a raw identity, caps every entry at `MaxTtlSeconds` and takes your console's signed orders with `ApplySignedOrder(rawBody, header)` (HMAC-SHA-256, 300 s window, replay refused, constant-time compare). A local catch never pushes out a live console-ordered identity: when the list is full of those, the catch is refused and `OnError` is told. `SnapshotJson()` / `Load(json)` are a restart cache for this process only (same `OriginId`).

`Options.Quarantine(true)` (or `Quarantine(seconds)`) with `QuarantineIdentity(info => new AvadIdentity(kind, hash, keyId))` puts the keyed hash of a server-verified credential on the list when that request itself touched a decoy route, presented a canary or read a honey record. It runs only in your own `Mode.Block` with `AllowBlock`, with the same browser checks the evict hook uses; the guard refuses to build without the list or the hook. Every action the guard takes (session_kill, key_rotate, component_isolate, identity_quarantine) reaches `OnEvent` as a `response` event once its hook succeeded. Its request fields are read on the request thread when the action is taken (the hook's thread only stamps the time), and it names only the identity the action used: the token a quarantine put on the list, while a session_kill, key_rotate or component_isolate event carries no identity and never the `EventIdentity` telemetry value; `Avad.ToAvad` maps it to class `response` and the feed formatters write it as a High alert.

Tested against `conformance/avad-l2-l3-cases.json` (12 tokens, 18 sequences, 19 orders, 5 responses) and 10 of the 11 rows in `python/tests/fixtures/response_feed_golden.json` (the row with a null action is skipped: `Event.Action` is a string).
