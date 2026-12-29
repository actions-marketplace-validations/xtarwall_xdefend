# XDefend for Ruby

The XDefend in-app guard for Ruby: the same rules and the same decisions as the JavaScript reference, in your own
process, with no network code. Ruby 3.1 or newer, standard library only (Rack is used when your app has it). It embeds
`lib/xdefend/rules.json` (generated from the JavaScript rules) and passes the whole shared conformance suite
(`conformance/cases.json`, and `conformance/http-cases.json` as raw bytes over a socket to Puma running the middleware).

```ruby
# Gemfile (or: gem install xdefend)
gem "xdefend"

# or from this repository
gem "xdefend", git: "https://github.com/xtarwall/xdefend", glob: "ruby/*.gemspec"
```

## Rack (tested: Puma, Rack 2.2 and 3.x, Ruby 3.1 and the latest stable)

```ruby
# config.ru
require "xdefend"
use XDefend::Rack, mode: :block     # default :observe: report, never block
run MyApp
```

In observe mode (the default) a matching request goes through and is only recorded; the one exception is a decoy
route, which the guard still answers `404` itself.

**Decoys and events.** A decoy route is a path no page of yours links to; its first touch is answered an ordinary
`404`, and in block mode the source that touched it gets `403` on its next requests (`block_seconds`, default 600).
`on_event` gets one small Hash per security decision (never a body or a query string):

```ruby
# config.ru
require "xdefend"
EVENTS = Queue.new
use XDefend::Rack, mode: :block,
    decoys: XDefend.decoys(routes: [{ "decoyId" => "d1", "path" => "/admin-old" }]), # also: canaries:, records:
    on_event: ->(ev) { EVENTS << ev }                    # local and fast; ship events from your own code
run MyApp
```

## Rails (tested in CI: a real Rails app behind Puma)

```ruby
# config/application.rb
require "xdefend"
config.middleware.insert_before 0, XDefend::Rack, mode: :block
```

## Sinatra (tested in CI)

```ruby
class App < Sinatra::Base
  use XDefend::Rack, mode: :block
end
```

Hanami, Roda and any other Rack app take it the same way (`use XDefend::Rack`); only Rack itself, Rails and Sinatra
are run in CI.

## The core, without Rack

```ruby
guard = XDefend.create(mode: :block, hints: false)
guard.decide({ "method" => "GET", "url" => "/item?id=1' OR 1=1--", "headers" => {}, "ip" => "203.0.113.9" })
# => {"respond"=>{"status"=>403, "text"=>"Forbidden"}, "rule"=>"sqli.tautology"}
```

Options (snake_case; the JavaScript camelCase names are accepted too): `mode` (`:observe` / `:block`), `allow_block`,
`disable` (rule ids), `decoys` (`XDefend.decoys(routes:, canaries:, records:)`), `block_seconds`, `rate_limit`
(`{matches:, per_seconds:, hold_seconds:}` or `false`), `inspect_body`, `max_body`, `max_read` (102,400),
`max_upload` (25 MiB), `proxy_hops`, `ip_of` (a callable given the Rack env), `max_sources`, `hints`, `now`, `on_error`.

## Bodies

The shared body policy (the same as the Python and Go ports): every body is read up to `max_read` bytes and checked as
several views, each whole and on its own (UTF-8, every declared charset, UTF-16/32 by BOM or null pattern, JSON, the
first JSON value, the form, the first and last value of a repeated key); gzip / deflate are inflated (bounded); any
other Content-Encoding answers 415 in block mode; a body past `max_read` answers 413; multipart is parsed strictly and
whole and anything frameworks read differently is `body.uninspectable` (403 in block mode, reported in observe mode).

Rack-specific, so the guard inspects what the app's parser produces:

- `rack.input` is replaced with a rewindable stream over exactly the bytes the guard read (spooled to a temporary file
  past 1 MiB, removed when the guard answers or once the response body is closed), so Rails and Rack parse those
  bytes. Reading stops at `max_read` + 1 bytes (a multipart body: `max_upload` + 1): block mode answers 413 without
  reading the rest; observe mode hands the app the unread rest through the same stream (a rewind never repeats bytes).
- Every query string and form body is also read by `Rack::QueryParser` with `&` and with `&;` as separators (Rack 2
  splits on `;`, Rack 3 does not) and nested keys are flattened: `?a=1;amount=-5`, `?order[amount][]=-5` and
  `?amount%5B%5D=-5` are checked as `amount=-5`. A structure deeper than the guard walks (Rack's `param_depth_limit`
  + 4) is `body.uninspectable`, never dropped (this answer needs body inspection on, the default).
- A multipart body is parsed with the boundary the installed Rack takes (`Rack::Multipart::Parser.parse_boundary`):
  when the guard's own reading differs, is missing or was cut at 200 characters, the body is `body.uninspectable`. It
  is also read by `Rack::Multipart` and its text fields are a view.
- `Content-Encoding: gzip` / `deflate`: Rack, Rails and Sinatra never inflate a request body, so besides the inflated
  text the guard reads the RAW bytes the way Rack's form parser does (a gzip header comment or file name can carry
  `&amount=-5&`).
- A JSON body is also read by Ruby's JSON parser (it accepts `/* comments */` that JS `JSON.parse` refuses).
- Regexes run with a per-match timeout on Ruby 3.2+; a timeout is answered as `body.uninspectable`, never a silent pass,
  also when an app-wide `Regexp.timeout` fires inside the adapter or the decoy checks.
  Ruby 3.1 has no regex timeout; the patterns stay linear there (the shared timing cases pass).

Known differences from JavaScript, by design: a JS lone surrogate becomes U+FFFD (as in Go); JSON bodies nested deeper
than 1,000 levels are checked as text only (Ruby's JSON parser recurses on the C stack); a declared `utf-8-sig` charset
(a Python codec name, not a Ruby encoding) is uninspectable.

## Canary locations (optional)

A canary may carry where it was planted, from a closed list (`env_file, client_bundle, html_comment, api_response,
db_row, log_line, config_repo, ci_secret`; `XDefend::CANARY_LOCATIONS`). Anything else (a typo, upper case, `""`, a
number, a Symbol) raises when the decoy guard is built; no `location` behaves exactly as before. A hit then carries
`"location"`, the `decoy_hit` event `"decoyLocation"`, and `XDefend.to_avad` writes `decoy.placement`.
`XDefend.mint_canaries` makes one distinct value per place (the prefix is required, and never a real vendor key shape
such as `sk_live_` or `AKIA`):

```ruby
out = XDefend.mint_canaries(%w[env_file client_bundle], prefix: "acme_svc_", id_prefix: "acme-") # length: 32 (16..128)
# out["plant"]: [{decoyId, location, value}] -> plant each value, then throw this list away
decoys = XDefend.decoys(canaries: out["canaries"]) # [{decoyId, sha256, location}], no values
```

The full guide: [docs/CANARY-LOCATIONS.md](../docs/CANARY-LOCATIONS.md).

## Events for a SIEM (opt-in, off by default)

`on_event:` is called inline, once per security event, with a small Hash: `type` (`rule_match`, `decoy_hit`,
`identity_denied`), `action` (`observed` / `blocked`), `ruleId`, `ref`, `method`, `path` (no query string), `ip`, `asn`,
`country`, `userAgent` and `timestamp` (ms). Never a body, a query or another header. Every string in it is valid UTF-8,
cut to 512 characters. Among the `body.*` answers only `body.unscanned` is sent. In block mode one request gives at
most one event; in observe mode an `identity_denied` event can be followed by a `rule_match` for the same request
(the same as the JavaScript version). An early answer (a blocked or rate-limited source) gives none. A sink that raises is reported to `on_error` and
never changes the answer. Keep it fast: queue the event and ship it from your own code.

```ruby
guard = XDefend.create(mode: :block, on_event: ->(ev) { EVENTS << ev })   # EVENTS: your own Queue

XDefend.to_ocsf(ev, product_version: "0.1.4", repo_id: "my-app")   # OCSF 1.10.0 Detection Finding
XDefend.to_ecs(ev)                                                 # Elastic Common Schema
XDefend.to_siem_event(ev)                                          # a flat row, columns in XDefend::SIEM_COLUMNS
```

The three formatters only shape a Hash; they have no network code. Their output is tested byte for byte against the
same fixture the JavaScript and Python versions use (`test/fixtures/feeds_golden.json`).

## Identity deny-list (opt-in, off by default)

Refuse a request whose identity (a revoked API key, a session, a user id) is on a list you keep. The guard never does
crypto and never sees the raw value: you hash both sides with `XDefend.hash_identity(secret, value)` (HMAC-SHA-256, the
same token as the JavaScript and Python helpers) and `identity_of` returns the token(s) for a request. It is on only
when both `identity_of:` and a non-empty `deny_list:` are given.

```ruby
hasher = XDefend::Identity::Hasher.new(ENV.fetch("XDEFEND_ID_SECRET"))   # inspect / to_s never show the secret
# the value your app authenticates with, read exactly the way your app reads it (here the whole header, which is what
# Rack's env["HTTP_X_API_KEY"] gives; an app that takes the last comma piece must return that piece here instead)
auth_key = ->(info) { (info["headers"] || {})["x-api-key"] }
guard = XDefend.create(
  mode: :block,
  deny_list: revoked_keys.map { |k| hasher.call(k) },
  identity_of: ->(info) {
    [*auth_key.call(info), *XDefend.header_values(info, "x-api-key")] # the authenticated value FIRST, then the rest
      .grep(String).map { |k| k.b.strip }.reject(&:empty?).uniq       # bytes: never raises; skip empty (call("") raises)
      .first(XDefend::IDENTITY_SCAN_CAP).map { |k| hasher.call(k) }   # values past the 1,024 cap are not examined
  },
  on_event: ->(ev) { EVENTS << ev }
)
```

- A denied request is answered 403 in block mode (`"rule" => "identity.denied"`); in observe mode it is recorded and
  goes on to the ordinary checks. It is never counted against the source's rate limit and never blocks the source.
- `identity_of` runs inline in the request, so keep it local and fast (a hash, a lookup in memory). If it raises, the
  request goes on to the ordinary checks and `on_error` is told. `identity_timeout_ms` is accepted for the same
  option set as the other ports but does not interrupt `identity_of`.
- `identity_of` may return a String, an Array of Strings or a Hash; at most 1,024 values
  (`XDefend::IDENTITY_SCAN_CAP`) are examined per request and the rest are silently not examined. That is why the
  example puts the value your app authenticates with first: an attacker who pads a header with 1,100 junk pieces
  cannot push it past the cap. Skip empty values before hashing: `hasher.call("")` raises, and a raise in
  `identity_of` skips the deny check for that request.
- `XDefend.header_values(info, name)` returns every value of a header, at most 1,024 of them (so hashing each one costs
  at most 1,024 HMACs per request). Puma joins a repeated header into one value with `", "` before Rack sees it, so it
  returns the joined value and then each comma-separated piece. A value that itself contains a comma is only seen
  whole. It never raises on invalid UTF-8. Do not use it for a cookie (it splits on `,`, not `;`): parse the cookie
  with your app's own parser and hash the value your app authenticates with.
- Through the Rack adapter, header values reach `identity_of` Latin-1 decoded (as in the JavaScript and Python
  versions): a non-ASCII `jörg` arrives as `jÃ¶rg`, so its hash never equals `hash_identity(secret, "jörg")`. Keep
  identities ASCII, or re-encode first: `k.encode("ISO-8859-1").force_encoding("UTF-8")`.
- The deny is sent to `on_event` only, never to a console reporter, so nothing about it is sent over the network. The
  event never holds the token.
- `Guard#inspect` shows callables as `[callable]` and the deny-list only as a count.

## One identity list across guards, and quarantine (opt-in, off by default)

`XDefend.create_identity_list` builds ONE list of opaque identity tokens (the 64 lower-case hex keyed hashes that
`XDefend.hash_identity` makes; anything else is refused). Hand the SAME list to every guard in the process as
`identity_list:` with that guard's `identity_of:`: a token on it is refused in block mode and recorded in observe mode,
the same way as `deny_list`. A list that raises fails open (`on_error` is told).

```ruby
LIST = XDefend.create_identity_list(origin_id: "web-1", org_id: "org_123", order_key: ENV["XDEFEND_ORDER_KEY"])
guard = XDefend.create(mode: :block, decoys: decoys, identity_list: LIST, identity_of: id_of,
                       quarantine: { seconds: 3600 }, quarantine_identity: verified_session_hash)
LIST.apply_signed_order(raw_body, header) # => {"ok"=>true, "applied"=>n} or {"ok"=>false, "reason"=>...}
```

- **Quarantine** puts the keyed hash of the request that itself touched a decoy route, presented a canary or read a
  honey record on the list for `seconds` (default 3600; the list caps it). It needs `quarantine_identity:` (its own hook:
  the keyed hash of a credential your server verified and the client has to hold, such as the session token; never an
  id the client can name; `event_identity` is never used), the guard's own `mode: :block` and `allow_block` not false.
  A console that switches the mode to block never turns it on; configured but off tells `on_error`.
- **Your console's signed order is the only way the list is shared across processes.** `apply_signed_order` checks the
  HMAC-SHA-256 header `t=<unix s>,v1=<hex>`, your org, a 300 s window and a strictly newer `issuedAt`; anything else is
  dropped and the list keeps its last verified state.
- **`snapshot` / `load` are this process's own restart cache:** `load` takes only a snapshot with this list's
  `origin_id`, merges it (an empty or older copy erases nothing) and refuses a generation it already made or loaded.
  `remove` keeps a release for `max_ttl_seconds`, so no older copy brings a released identity back.
- **Bounds:** at most `max_entries` tokens (default 10000), none lives past `max_ttl_seconds` (default 86400). A local
  catch never pushes out an identity your console's order holds: at the cap it is refused (`add` returns false). A console
  order that needs room pushes out local-only catches first (soonest expiry first), never another identity of the same
  order, and `applied` counts the identities it put on the list.
- **Threads and forks:** one Mutex per list. A forked worker (Puma, Unicorn) gets a new Mutex and, unless `origin_id`
  was given, a new origin; give each worker its own `origin_id` when you use the restart cache.
- **Response events:** every action the guard took (`session_kill`, `key_rotate`, `component_isolate`,
  `identity_quarantine`) goes to `on_event` as `{"type" => "response", "action" => ...}` once it succeeded (a hook that
  raised took no action). `XDefend.to_avad` maps it to AVAD `class: "response"`; the SIEM formatters write it as a High
  alert with its expiry and keyed hash.

Tested: `test/test_identity_list.rb` replays every vector in `conformance/avad-l2-l3-cases.json` (tokens, 18 sequences
including the raw JSON `loadJson` cases, 19 signed orders, 5 AVAD responses) and the feeds.js response golden byte for
byte.

## Response tripwire (opt-in, default OFF)

Plant markers that must never leave the app (a canary API key, a honey row); `XDefend::Rack` looks for them in the
OUTGOING response:

```ruby
use XDefend::Rack, mode: :block, response_tripwire: { markers: ["CANARY_7f3a9b2c4d", "HONEY_ROW_51e0aa"] }
```

Same option and limits as the JavaScript guard (conformance/tripwire-cases.json; `responseTripwire` / `maxScan` /
`onTimeout` spellings work too): each marker 8-512 characters, at most 256 distinct, `max_scan` bytes scanned (default
65536, clamped to 256-262144), `on_timeout` "open"/"closed" accepted for parity (no timer here). Block mode holds the
body's parts until `max_scan` bytes or its end, then answers a marker with 403 `Forbidden` (text/plain, none of the
app's headers, the app's body closed) or releases them and streams the rest; a `to_path` (file) body has its file's
head read instead. Observe mode delivers the body unchanged and records a `response_tripwire` event (`on_event`) as
soon as `max_scan` bytes went out, else when the body is closed or its iteration raises (a client that disconnects).
The event has method, path without query, ip, user-agent and the count of markers found; never a marker or body byte.

Never silent: a response the guard cannot (fully) scan is delivered with a `not_scannable` event every time, with a
`reason` (`on_error` is warned once per guard per reason): `encoding` (a Content-Encoding other than identity: mount
`Rack::Deflater` OUTSIDE the guard), `stream` (a Rack 3 streaming body, `call(stream)`), `upgrade` (a full hijack via
`env["rack.hijack"]`, a response `rack.hijack` header, or a 101), `offload` (a non-empty `X-Sendfile` /
`X-Accel-Redirect` / `X-LiteSpeed-Location` / `X-Lighttpd-Send-File` response header: the front server sends a file the
guard never sees; any body the guard holds is still scanned and a block-mode hit is refused, which drops the header),
`charset` and `partial` (below). A block-mode text/event-stream is delivered live and still counted (a marker =
"observed"). A body in another charset (Content-Type `charset=`) is searched in it as well as UTF-8 (a UTF-16 / UTF-32
label without a byte order both little- and big-endian); a body that starts with a byte-order mark (UTF-8, UTF-16LE/BE,
UTF-32LE/BE) is also searched in the encoding the BOM names, whatever charset is declared (browsers let the BOM win); a
body in a charset Ruby cannot decode is still searched as UTF-8 (a marker is refused / recorded) and, when clean, gets
a `charset` event; a clean 206 / Content-Range body gets a `partial` event, as in JS. In block mode the app sees no
`HTTP_RANGE`, `HTTP_IF_RANGE` or `HTTP_ACCEPT_CHARSET`, no charset parameter in `HTTP_ACCEPT`, and
`HTTP_ACCEPT_ENCODING=identity`; every env key changed is put back in an `ensure` after the inner app returns, so a
`Rack::Deflater` mounted OUTSIDE the guard still sees the client's `Accept-Encoding` and compresses (tested). An
env-driven sendfile offload (`sendfile.type`, `X-Sendfile-Type`) is off while the inner app runs, so a `Rack::Sendfile`
INSIDE the guard leaves the file body for the scan (the env is restored afterwards, so a `Rack::Sendfile` OUTSIDE the
guard, as Rails mounts it, still offloads the already-scanned file). A `Rack::Sendfile` inside the guard with a
variation set in its constructor cannot be turned off: those responses get the `offload` event. When the app's body
raises while block mode holds it, what it gave first is scanned: a marker is refused (the error goes with the refused
body), a clean head is delivered and the error raised after it. Fails open. Residuals: Rack has no flush, so nothing
goes out early in block mode except an event stream; an exception the app raises is not a response (mount error pages,
e.g. `ActionDispatch::ShowExceptions`, INSIDE the guard so they are scanned); what a hijacked socket carries is never
seen (only flagged).

## Contain hooks and tarpit (opt-in, default off)

The guard only calls your code; it never ends a session, rotates a key or switches anything off by itself. The same
rules as the JavaScript, Python and Go packages ([root README, Contain](../README.md#contain-opt-in-off-by-default));
what follows is how they look in Ruby and where Ruby differs.

```ruby
guard = XDefend.create(
  mode: :block,          # switch 1: your own block mode
  contain: true,         # switch 2: contain on (the literal true)
  decoys: XDefend.decoys(routes: [{ "decoyId" => "d-backup", "path" => "/admin/backup.zip" }],
                         canaries: [{ "decoyId" => "d-stripe", "sha256" => ENV.fetch("CANARY_STRIPE_SHA256") }],
                         records: [{ "decoyId" => "d-cust", "ref" => "cust_9999" }]),
  trap: {                # switch 3: the hooks you supply (snake or camel case, String or Symbol keys)
    # the guard runs before Rails' session middleware: read and verify the session cookie yourself (server-verified only)
    identify: ->(env) { { user_id: nil, session_id: MySessions.verified_id(env["HTTP_COOKIE"]) } },
    on_evict: ->(identity, _ctx) { MySessions.destroy(identity["session_id"]) if identity["session_id"] },
    on_rotate: ->(key_ref, _ctx) { Secrets.rotate(key_ref) },        # "stripe-live", never the canary value
    on_isolate: ->(component, _ctx) { Flags.disable(component) },    # "customers-api"
    keys: { "d-stripe" => "stripe-live" },
    components: { "d-cust" => "customers-api" },
    tarpit: { delay_ms: 3000 }
  },
  on_error: ->(e) { Rails.logger.warn(e) }
)
use XDefend::Rack, guard     # Rails: config.middleware.insert_before 0, XDefend::Rack, guard

# a honey record is a row no real user ever reads: tell the guard when your code reads one
# (pass the Rack env: it is read as XDefend::Rack reads it, the source by the guard's own proxy_hops / ip_of)
guard.honey_read(params[:id], request.env)
```

- **Signals and gate, as everywhere.** A decoy route hit or a honey read evicts or isolates only on a same-origin script
  request that carries an identity from `identify`. A canary always rotates; it evicts or isolates only for a
  same-origin script request, or for a request with no browser marks (no `Sec-Fetch-*`, `Origin`,
  `Upgrade-Insecure-Requests` or cross-origin `Referer`) and no ambient browser credentials (no `Cookie`, the canary
  not in HTTP Basic credentials).
- **What each hook gets.** `on_evict(identity, ctx)`: `{"user_id", "session_id"}` passed whole (over 4,096 bytes:
  refused, `on_error` told). `ctx` is a frozen `{"reason", "decoy_id", "source", "method", "path", "at"}`. `identify`
  gets the Rack env (`XDefend::Rack`) or the `request:` you pass to `decide` / `honey_read`.
- **Hooks run on their own threads**, never on the request path: a stalled hook never holds back a later one, at most
  256 calls of each hook run at once (stalled evicts never block a rotate; a call still running 600 s after it started frees its slot, onError told, so stalled hooks never stop containment for good), and a call that cannot start is counted
  failed, frees its dedupe entry and goes to `on_error`. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock. A Ruby thread cannot be stopped safely, so there is no hook
  time limit: give your hook its own timeout. Dedupe (default 300 s; evict keyed by a SHA-256 of the whole identity),
  rotate once per process, and at most `max_per_minute` calls of each hook a minute (default 30). A rotate thread that
  has not returned holds its key reference for at most 600 s; after that the next canary starts the rotate again
  (`on_error` told) and the earlier thread's late end never frees the new call's hold.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `on_error`); the block / tarpit / mark still applies. `contain["hooks"]` shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **The tarpit is a bounded `sleep` on the server thread** before a decoy route's 404 or an already-blocked source's
  403 (default 5,000 ms, at most 30,000). Each wait holds a Puma thread, so at most **1** waits at once unless you set
  `max_concurrent` yourself (at most 1,024); at most one waiting request per source (an IPv6 source by its /64); no
  wait on a single-threaded server (`rack.multithread` false); with every slot taken the answer goes out at once. Rack
  gives no hang-up signal, so a wait always runs its full `delay_ms`. Outside Rack: a decision with `"tarpit" => true`
  means `guard.tarpit(source: ip, multithread: true)` before answering.
- `guard.contain` returns `{"on", "tarpit", "hooks"}` with the counters; `guard.drain_contain` waits for running hooks
  (tests, a graceful shutdown).

## Console reporting and slam (opt-in: the separate gem xdefend-console)

The guard gem has no network code (a test scans `lib/` and what `require "xdefend"` loads). Reporting to an Xtarwall
console is the separate gem `xdefend-console` (`ruby/console/`, see its README), passed in as `reporter:`:

```ruby
require "xdefend/console"
reporter = XDefend::Console::Reporter.new(console_url: "https://<your console>", org_id: "<org uuid>", trip_key: ENV["XTARWALL_TRIP_KEY"])
guard = XDefend.create(mode: :observe, reporter: reporter, trap: { slam: true })
```

- A reporter gets each rule match (and body.unscanned, and response tripwire hits as `response.tripwire`) with only
  ip / asn / country / user agent / method / path; the path is built from the raw target with the query and every
  `;params` cut (`/a;token=x%2FS3CR3T/.env` is reported as `/a/.env`). An identity deny never reaches it.
- It applies only answers it verified, through the guard's sink: the console mode (`allow_block: false` still wins),
  its toggles (console toggles only), at most 1,000 blocks for 1 s .. a day, and with `trap: { slam: true }` the slam
  list. `guard.pull`, `guard.drain(timeout)`, `guard.slam`, `guard.console_disabled`, `guard.local`.
- Slam (as guard.js and every port; `conformance/slam-cases.json` replayed whole): a path slam denies the EXACT path and
  method (HEAD hits a GET slam) under every reading (decoded, `;params` kept or cut, both raw `;params` readings) and
  fold (JS toLowerCase incl. İ and final sigma, per code point, upper-then-lower), in any mode; a slammed rule is forced
  in observe mode; a target a slam cannot read whole is refused: a raw `#` or a path past the cap while any slam is active, a query
  past the cap while a slammed rule covers the request, an absolute form read two ways under a path slam or a slammed rule. Under a slammed body rule (money.negative-amount, ssrf.metadata-host) observe
  mode applies the block-mode body refusals: too large (413), an encoding (415), a body cut at max_body or too deep or
  cyclic, an opaque binary body or part, a read error, a body already consumed or shorter than its Content-Length
  (403 body.unscanned), also when an operator toggle dropped that answer. `trap: { case_sensitive_paths: true }` keeps
  case. Trap events (`rule_slammed` once per slam, `slam_blocked`) are coalesced one per (kind, source, slam) a minute.
- Rising rules (as guard.js and every port; `conformance/rising-cases.json` replayed whole): the `rising` list of a
  verified pull answer. A request a listed guard rule matches is reported once more under the rising rule id
  (`g2.v1.<slug>`). A rule whose action is exactly `block` also blocks it (403, observe mode too), never with
  `allow_block: false`. A block rule also covers a guard rule the org switched off in the console, in observe and block
  mode alike (as a slam does). One matched request gets at most 8 rising tags (`XDefend::RISING_TAGS_MAX`, the first
  ones in the list). Each pull replaces the list; a pull without the field, a value that is not a list, an id that
  does not fit `g2.v1.<slug>` (at most 64 characters) and guard rules this version does not ship all mean no rule.
  `guard.rising` returns the rules in force.

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either.

**`fail_closed_unknown_length: true`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

Where `rack.input` reports a position (Puma, WEBrick), that position decides under the option instead of the headers: a body an earlier reader drained or partly read (position above 0, no length) is of unknown length and a genuinely empty one is not. This assumes no middleware before the guard replaces `rack.input` with a fresh empty IO after reading the body, so mount the guard before body parsers. An input with no position (Rack::Lint, Rack::RewindableInput, Unicorn/Falcon-style streams) keeps the header rule.

## Tests

```sh
cd ruby && bundle install && bundle exec ruby -Ilib -e 'Dir["test/test_*.rb"].sort.each { |f| require File.expand_path(f) }'
bundle exec ruby -Ilib test/frameworks/test_rails.rb && bundle exec ruby -Ilib test/frameworks/test_sinatra.rb
```

`test/http-cases-ruby.json` lists any `http-cases.json` case the Rack server cannot match, with the reason and its proof.
