# XDefend for Rust

The XDefend in-app request guard for Rust web servers, ported from the JavaScript reference (`guard.js`, `rules.js`)
through the Go port. No network code in this crate (console reporting is the opt-in crate `xdefend-console`; a test greps `src/` for sockets and
clients; `#![forbid(unsafe_code)]`). Observe mode (the default) records a match and lets the request through; block
mode answers 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets
403 for `block_seconds`. Any error inside the guard lets the request through (fail open; `on_error` is told).

MSRV: Rust 1.80. The core depends on `regex` only (`getrandom` comes in with the `mint` feature, for `mint_canaries`); the adapters are optional features.

```sh
cargo add xdefend --features axum   # or: tower, actix
cargo add axum tokio --features tokio/full
cargo add tower-layer               # the quick start below uses tower_layer::Layer
```

## axum, hyper, anything on tower (feature `tower`; with axum, feature `axum`)

Wrap the whole app, so the guard sees the raw request target and every byte of the body before any extractor, and
serve it with the peer address (`features = ["axum"]` reads axum's `ConnectInfo<SocketAddr>`):

```rust
use std::sync::Arc;
use tower_layer::Layer; // brings .layer(app) into scope
use xdefend::{DecoyGuard, DecoyOptions, DecoyRoute, Mode, Options};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // optional: a decoy route, a path no page of yours links to
    let decoys = Arc::new(DecoyGuard::new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "d1".into(), path: "/admin-old".into() }],
        ..Default::default()
    }));
    let options = Options {
        mode: Mode::Block, // default Mode::Observe: record matches, never answer them
        decoys: Some(decoys),
        // optional: one small event per security decision, local only
        on_event: Some(Arc::new(|e: &xdefend::Event| println!("{} {} {}", e.kind, e.action, e.path))),
        ..Default::default()
    };
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "hello" }));
    let guarded = xdefend::tower::XDefendLayer::new(options).layer(app); // wrap the whole Router
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // with the peer address, so rate limiting and decoy blocking work
    axum::serve(
        listener,
        axum::ServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<std::net::SocketAddr>(guarded),
    )
    .await?;
    Ok(())
}
```

A probe such as `GET /?file=../../../../etc/passwd` is answered `403`; a decoy route's first touch is an ordinary `404`, and in block mode the source that touched it gets `403` on its next requests. Observe mode still answers a decoy route `404` itself (a `decoy_hit` event) but never blocks the toucher.

- **The source IP:** without one, rate limiting (429) and decoy blocking cannot work. The guard then tells `on_error`
  once (or prints it once when `hints` is on) and sets `Report::ip_unknown`. Serve with
  `into_make_service_with_connect_info` and feature `axum`, insert a `SocketAddr` yourself, or pass `ip_of`.
- **Placement:** never `Router::route_layer(..)` (the fallback, so every unmatched path and every decoy, is never
  wrapped) and never a layer inside `Router::nest` (the prefix is stripped before the guard). With feature `axum`, a
  guard that finds itself inside a Router reads the path from `OriginalUri` and tells `on_error` once.

The inner service gets every byte the guard read, then the rest of the stream, so `Form`, `Json`, `Bytes` and
`Multipart` read exactly what the guard read. A multipart part counts as a file only when multer (what axum's
`Multipart` uses) and the guard agree; otherwise the body is uninspectable (403 in block mode). What the guard saw is
in the request extensions as `xdefend::Report`. The source IP is a `core::net::SocketAddr` in the extensions, axum's
`ConnectInfo<SocketAddr>` (feature `axum`), or your own `ip_of` function; X-Forwarded-For is read only with `proxy_hops`.

**Bodies the sniff calls binary are still read as text.** Content-Type is a hint only, and Rust apps read multipart
parts by NAME (axum's `field.text()` decodes any bytes lossily; actix's `MultipartForm` picks the reader from the
struct field, not the file name), so every text such a reader could make of a binary body or a binary file part is
inspected: lossy UTF-8 (and without NULs), the BOM / UTF-16 / UTF-32 reading and each declared charset, after leading
controls and whitespace (a URL parser drops them), up to `max_read` bytes per body or part. Binary bodies and parts
are never "too-large" unless the bytes the guard reads are nothing but such padding. This is stricter than the
Node guard (a deliberate deviation).

**Deep JSON** (up to 10,000 levels) is parsed, cloned and dropped without recursion, so it never overflows a worker's
stack (a stack overflow aborts the process; tested on a 256 KiB stack).

**A blocked request** is answered after draining only the body that has already arrived (at most 4 MiB and 1024
frames, never waiting on a client that trickles), then the HTTP/1 connection is closed. Multipart bodies are spooled
to a temporary file that only the server's user can read (0600, unlinked at once on Unix); all spools in the process
together are capped at 1 GiB, past which a body is "too-large" as at `max_upload`.

## actix-web (feature `actix`)

```rust
let guard = xdefend::actix::XDefend::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() });
HttpServer::new(move || App::new().wrap(guard.clone()).service(index)).bind(("0.0.0.0", 8080))?.run().await
```

The payload is replayed with `set_payload`; multipart file-vs-field follows actix-web's own ContentDisposition parser.
Whether a request has a body is read from the payload (an HTTP/2 body has no Content-Length and no Transfer-Encoding).
With `Options::response_tripwire` set, the same middleware scans every response it wraps, streaming bodies included
(`HttpResponse::streaming`, `body(..)`, any `MessageBody`), with the rules below: block mode holds chunks until
`max_scan` bytes or the end (never more; a clean sized body keeps its Content-Length), observe mode and a
`text/event-stream` are counted as they go. Mount `Compress` OUTSIDE it: `.wrap(guard.clone()).wrap(Compress::default())`
(actix runs the last `wrap` first).

## Anything else

Call `XDefend::decide(&Info)` with what you know about the request, or drive `Inspection` (the framework-neutral
middleware both adapters use): `Inspection::new(guard, head, reader)`, `feed(chunk)`, `finish(ended, read_error)`,
then hand the app `into_replay()` followed by the rest of the body.

## Events for your log pipeline (opt-in)

`Options::on_event` is a local callback, called once for each security event the guard produces: a rule match
(observe or block), a decoy hit, a `body.unscanned` refusal under `strict_uploads`, and an identity deny. It runs after
the decision, outside the guard's lock; a panic in it goes to `on_error` and never changes the answer. With no
`on_event` (the default) no event is built. An event carries the type, action, rule or decoy id, method, path (no query
string), source IP, the optional `Info::asn` / `Info::country` you fill, the User-Agent (cut to 512) and a timestamp:
never a body. One request gives at most one event when the guard answers early: a decoy hit gives one, a blocked source gives
none; `body.too-large`,
`body.encoding` and `body.uninspectable` answers are not events.

Header values reach `identity_of` as Latin-1 text (each byte one character), as in the other ports, so hash a
non-ASCII identity the same way when you build the deny-list.

`to_ocsf` (OCSF 1.10.0 Detection Finding), `to_ecs` (Elastic Common Schema) and `to_siem_event` (a flat row with the
columns of `SIEM_COLUMNS`) shape an event; `JsValue::to_json` turns the result into JSON text. Their output is the
same, byte for byte, as the JavaScript core's `feeds.js` (tested against its golden file). Sending it anywhere is your
code's job, with your own client: this crate has no network code.

```rust
use std::sync::Arc;
let (tx, rx) = std::sync::mpsc::channel::<String>();
let tx = std::sync::Mutex::new(tx);
let guard = xdefend::XDefend::new(xdefend::Options {
    on_event: Some(Arc::new(move |e: &xdefend::Event| {
        let _ = tx.lock().unwrap().send(xdefend::to_ocsf(e, &xdefend::FeedOptions::default()).to_json());
    })),
    ..Default::default()
});
// a worker of yours reads rx and ships each line
```

## Identity deny-list (opt-in)

Block a request whose identity (an API key, a session, a user id) is on a deny-list you hold locally. The guard never
sees a raw identity and does no crypto on the request path: `identity_of` returns opaque tokens made with
`IdentityKey::hash` (HMAC-SHA-256 under your secret; the same token as `hashIdentity` in the JavaScript core), and
`deny_list` holds tokens made the same way. Both must be set, or the feature stays off. A deny answers 403 with rule
`identity.denied` in block mode and is recorded (then the ordinary checks run) in observe mode; it is never counted for
rate limiting, never blocks the source IP, and reaches only `on_event`.

```rust
use std::sync::Arc;
let key = Arc::new(xdefend::IdentityKey::new("a-secret-only-you-hold").unwrap());
let deny_list = vec![key.hash("revoked-api-key").unwrap()];
let k = key.clone();
let guard = xdefend::XDefend::new(xdefend::Options {
    mode: xdefend::Mode::Block,
    deny_list,
    identity_of: Some(Arc::new(move |info: &xdefend::Info| {
        // header_values: every value of a repeated header separately. Skip empty values (hashing "" is an error, and
        // an error lets the request through), and put the value your app authenticates with first.
        Ok(info.header_values("x-api-key").into_iter().filter(|v| !v.is_empty()).filter_map(|v| k.hash(v).ok()).collect())
    })),
    ..Default::default()
});
```

- `identity_of` runs inline on the request's thread for every request (never skipped under load); keep it fast and
  local. An `Err` or a panic lets the request go on to the ordinary checks, and `on_error` is told (without the value).
- At most 1,024 returned values are examined (`IDENTITY_SCAN_CAP`), stopping at the first denied token; empty values
  are skipped and still count. `Info::header_values` returns at most 1,024 values.
- `IdentityKey`'s Debug output is redacted. A non-empty `deny_list` with no non-empty token panics in `XDefend::new`.
- The list is read once; to change it, build a new guard.

## Shared identity list and quarantine (opt-in, default OFF)

One opaque-token identity list that every guard you run can share, the Rust port of the JavaScript `createIdentityList`
(it replays the shared vectors `conformance/avad-l2-l3-cases.json`: 12 tokens, 18 list sequences, 19 signed orders, 5
AVAD response mappings). Nothing changes unless you build a list and hand the SAME `Arc<IdentityList>` to each guard:

```rust,ignore
let list = Arc::new(IdentityList::new(IdentityListOptions {
    org_id: Some("your-org".into()),
    order_key: std::env::var("XDEFEND_ORDER_KEY").ok(), // only for signed console orders
    origin_id: Some("web-1".into()),                    // stable and unique per worker: restores its cache
    ..Default::default()
})?);
let guard = XDefend::new(Options {
    mode: Mode::Block,
    decoys: Some(decoys),
    identity_list: Some(list.clone()),
    identity_of: Some(Arc::new(|i: &Info| Ok(session_token_hash(i).into_iter().collect()))),
    quarantine: Some(Quarantine { seconds: Some(3600.0) }),
    quarantine_identity: Some(Arc::new(|i: &Info| verified_session_hash(i))),
    ..Default::default()
});
```

- **What it holds:** only keyed hashes (64 lower-case hex, `hash_identity`); anything else is refused. At most
  `max_entries` tokens (default 10000), none longer than `max_ttl_seconds` (default 86400, at most 604800). A local
  catch that needs room evicts the local catch that expires soonest and never a token your console ordered: when only
  console orders are left, `add` returns false (quarantine tells `on_error`). Safe to share between threads (one lock
  per list).
- **Refusing:** an `identity_of` token on the list is refused in block mode (403, rule `identity.denied`) and recorded
  in observe mode, like `deny_list`. A list that panics fails open.
- **Across guards:** your console's signed order is the ONLY cross-guard path. `apply_signed_order(raw_body, header)`
  checks the header `t=<unix s>,v1=<hex HMAC-SHA-256(order_key, t + "." + raw_body)>` (constant-time), your org, a 300 s
  window and refuses a replay (an `issuedAt` at or below the last one applied), so an older order never undoes a newer
  one. On any failure the list keeps its last verified state. The signed order wins over an earlier local release.
- **Restart cache:** `snapshot()` (a `JsValue`: `.to_json()` it) and `load(&json)` restore THIS list after a restart:
  only its own `origin_id`, merged (an empty or older copy erases nothing), each copy at most once (its `generation`),
  and a release (`remove`) keeps a tombstone for `max_ttl_seconds` so no older copy brings the identity back.
- **Quarantine** (AVAD 0.2 section 6 `identity_quarantine`): with `quarantine`, `quarantine_identity` and your OWN
  `Mode::Block` (`allow_block` not false), the request that itself touched a decoy route, presented a canary or read a
  honey record (`honey_read`) goes on the list, after the same browser checks the evict hook uses. A console switching
  the mode to block never turns it on (`on_error` is told at `XDefend::new`). `quarantine_identity` must hash a
  credential your server verified and the client has to hold (the session token or API key value), never an id the
  client can name: otherwise one anonymous decoy touch could lock out a named user. `event_identity` is never used to
  quarantine. `XDefend::new` panics when `quarantine` is set without a list or without `quarantine_identity`.
- **Response events:** every action the guard took reaches `on_event` as kind `"response"` (`session_kill`,
  `key_rotate`, `component_isolate` once that contain hook returned `Ok`; `identity_quarantine` with `expires` and the
  listed `identity`). A response event names only the verified identity the action used (the `quarantine_identity`
  hash on `identity_quarantine`); the telemetry `event_identity` never fills it. They may arrive on a hook's thread. `to_avad` maps them to AVAD class `response`
  (`AVAD_RESPONSES`), and `to_ocsf` / `to_ecs` / `to_siem_event` format them as High alerts (golden
  `python/tests/fixtures/response_feed_golden.json`, 10 of its 11 cases: the one whose action is JSON null cannot be a
  Rust `Event`).

## Response tripwire (opt-in, tower layer)

Plant a marker that must never leave the app (a canary API key in a config row, a sentinel line in a secret file) and
the tower layer scans each outgoing response for it. Block mode answers 403 Forbidden (text/plain, every header your
app set removed) instead of a response that carries one; observe mode delivers it and records a `response_tripwire`
event (`ref` = how many distinct markers were found, never a marker or a body byte).

```rust
let o = xdefend::Options {
    mode: xdefend::Mode::Block,
    response_tripwire: Some(xdefend::ResponseTripwire { markers: vec!["CANARY_7f3a9b2c4d".into()], ..Default::default() }),
    ..Default::default()
};
// the scan needs the tripwire layer: XDefendLayer::new(o).tripwire() (or XDefendTripLayer::new(o))
let guarded = xdefend::tower::XDefendLayer::new(o).tripwire().layer(app);
```

- Build the layer with `.tripwire()` (or `xdefend::tower::XDefendTripLayer`). Its service's response body must be a
  `xdefend::tower::ResponseBody`: axum's `Body` (enable feature `axum`), or http-body-util's `BoxBody` / `UnsyncBoxBody`
  with `Bytes` data (the guard answers in it and re-wraps a scanned body around it). The plain `XDefendLayer::new` keeps
  taking any `From<String>` body (`String`, `Full<Bytes>`, axum's `Body`) and never scans: with the option set, every
  response it serves gets a `not_scannable` event (and `on_error` one warning naming `.tripwire()`).
- Limits (shared with every port, `conformance/tripwire-cases.json`): each marker 8-512 characters as JavaScript counts
  them (UTF-16 units), at most 256 distinct; the first `max_scan` bytes (default 65536, clamped to [256, 262144]) of the
  body are searched as UTF-8, and also decoded from a windows-1252 / ISO-8859-1 or UTF-16 charset named in Content-Type,
  and from the encoding a leading byte-order mark names (UTF-16LE/BE, UTF-32LE/BE), whatever charset is declared
  (browsers let the BOM win).
  An empty list is off; a list with no usable marker, or an `on_timeout` other than "open" / "closed", panics at
  `XDefend::new`.
- Block mode holds the body frames until `max_scan` bytes or the end of the body, then answers: the response head is
  sent only after that decision (a clean head keeps its Content-Length). A text/event-stream response goes live at once
  and is still counted (a delivered marker is recorded as "observed"); any other long-lived stream is held until
  `max_scan` bytes or its end, so serve streams as text/event-stream or on a guard without the tripwire. A body error
  after a held marker is still refused; after a clean head, the head is delivered and then the error.
- In block mode your handler sees the request without Range / If-Range / Accept-Charset, without any charset parameter
  in Accept, and with `Accept-Encoding: identity`, so the body it writes is whole and scannable.
- Never silent: a response with a Content-Encoding other than identity, or a 101 upgrade, is delivered unscanned with a
  `not_scannable` event every time. Every not_scannable event carries `Event::reason`: `encoding`, `charset`,
  `partial`, `offload`, `upgrade` or `unscanned` (the plain tower layer); `on_error` is warned once per
  guard per reason. A response with a non-empty `X-Accel-Redirect`, `X-Sendfile`, `X-LiteSpeed-Location` or
  `X-Lighttpd-Send-File` header hands a file to the front server that the guard never sees: it gets one not_scannable
  event (reason `offload`), and the body the layer holds is still scanned (a block-mode hit is refused, which drops the
  header). A charset the crate cannot decode (for example
  Shift_JIS) is still searched as UTF-8 (a hit is refused or recorded) and a clean, non-empty body then gets a
  `not_scannable` event; so does a clean 206 / Content-Range partial body (a marker may be split across ranges). A
  UTF-16 label other than an explicit `utf-16le` is read both little- and big-endian. Mount compression OUTSIDE (wrapping) the layer; in observe mode a compression layer inside the guard makes
  every compressed response not_scannable.
- Observe mode records a delivered marker as soon as `max_scan` bytes passed, else at the end of the body, on a body
  error, or when the body is dropped (a client that disconnects early cannot skip it).
- FAIL OPEN: an error inside the tripwire delivers the original response (`on_error` told).
- The actix-web middleware runs the same tripwire (the tower `.tripwire()` rules above: holding, event streams, reasons,
  hidden request headers), and also scans the page actix renders for an inner service's `Err` (`e.error_response()`:
  rendered once, and exactly the scanned rendering is delivered: a marker is refused 403 with a blocked event, observe mode records it, a clean error keeps its page). **Error type change:** with the tripwire on, that `Err` reaches middleware outside the guard as `xdefend::actix::Replayed` (the scanned page) or `xdefend::actix::Blocked` (refused), so `e.as_error::<MyErr>()` no longer matches directly; use `xdefend::actix::original_error(&e).as_error::<MyErr>()` (works with the tripwire on or off) or `cause()` on either type, and never render the cause again (that page is unscanned). **Streaming in block mode:** a streaming body that is not `text/event-stream` is held until `max_scan` bytes arrived or the stream ended, so a long-poll, NDJSON progress feed or token stream sent as `application/json` sends no head until then (as the tower layer always did); serve such routes as `text/event-stream`, or without the tripwire. Known limit: the `on_timeout` option has no effect (the crate never waits on a timer; the tower and actix scans are bounded by `max_scan` bytes).

## Contain hooks and tarpit (opt-in, default off)

Opt-in, off by default: nothing runs unless contain is on, the guard's OWN mode is block (allow-block not false) and
you supply the hook. The guard only CALLS your code; it never ends a session, rotates a key or switches anything off
itself. Same rules as the JS / Python / Go guards:

- **Signals:** only the request that itself hit a decoy route, presented a canary key, or read a honey record
  (`honey_read`). Never a later request from the blocked source (behind NAT that may be someone else).
- **Hooks:** `identify` (a SERVER-VERIFIED identity only; read your session cookie, the guard runs before your session
  layer), `on_evict`, `on_rotate` (the key you mapped in `keys` for that canary; once per key per process, a failed
  rotate is retried later), `on_isolate` (the component you mapped in `components`; a route decoy also needs
  `isolate_on_route`). A route hit or a honey read evicts / isolates only for your own page's same-origin script. A
  canary always rotates; it evicts / isolates only for a same-origin script or a request with no browser marks
  (Sec-Fetch-*, Origin, Upgrade-Insecure-Requests, a cross-origin Referer) and no ambient browser credentials (Cookie,
  the canary in HTTP Basic), so a cross-site page cannot make a victim's browser evict the victim.
- **Identities** reach `on_evict` whole; a value over 4096 UTF-8 bytes is refused (reported). The evict dedupe key is
  SHA-256 of the length-prefixed values, the same key as Python's.
- **Limits:** each (hook, key) at most once per `dedupe_seconds` (300); each hook at most `max_per_minute` (30) calls a
  minute; at most 256 calls of EACH hook running at once (stalled evicts never block a rotate; a call still running 600 s after it started frees its slot, onError told, so stalled hooks never stop containment for good); a hook that cannot be
  started is counted failed, its dedupe entry freed and `on_error` told. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock. A rotate still in flight after 600 s no longer
  holds its key (`on_error` told): a new canary may rotate it again. Every hook runs on its own, never on the request
  path; an error goes to `on_error` and never changes the answer.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `on_error`); the block / tarpit / mark still applies. `contain().hooks` (`alive: AliveStats`, `saturated`) shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Tarpit:** a decoy route's 404 and an already-blocked source's 403 wait `delay_ms` (5000, 0..30000) first, at most
  `max_concurrent` (32) at once and at most ONE per source (an IPv6 address by its /64, IPv4-mapped as IPv4); no free
  slot = no wait (fail open). A canary's 401 is never delayed.

```rust
let guard = XDefend::new(Options {
    mode: Mode::Block, decoys: Some(decoys), contain: true,
    trap: Some(Trap {
        identify: Some(Arc::new(|info: &Info| sessions_verify(info.header_values("cookie")))), // Option<Identity>
        on_evict: Some(Arc::new(|id: &Identity, _ctx: &ContainContext| revoke(id))),         // -> Result<(), String>
        on_rotate: Some(Arc::new(|key_ref: &str, _ctx: &ContainContext| rotate(key_ref))),
        keys: HashMap::from([("stripe-canary".into(), "stripe-live".into())]),
        tarpit: Some(Tarpit::default()),
        ..Default::default()
    }),
    ..Default::default()
});
let decoy = guard.honey_read(row_ref, &info); // your data layer read a row
```

Rust specifics: each hook runs on its own `std::thread` (the core needs no async runtime); Rust cannot stop a running
thread, so give a network hook its own deadline. The tower layer (axum) and the actix middleware hold the tarpitted
answer with tokio's timer (both already run on tokio; the optional `tokio` dependency comes with those features); a
client that hangs up drops the future, which ends the wait and frees its slot. Not on a tokio runtime = no wait (fail
open). Other servers: hold `guard.tarpit_permit(source)` for `permit.delay` when `Decision::tarpit` is true (dropping it
frees the slot). `guard.contain()` returns the counters. **Public API change (crate 0.5.0):** new fields
`Decision::tarpit`, `Options::contain` / `Options::trap` and `DecoyHit::basic`; code that builds these structs with a
struct literal (no `..Default::default()`) or destructures them exhaustively must add the field (why the crate
moved from 0.4 to 0.5).

## Console reporting and slam (opt-in)

The crate has no network code. To report to an Xtarwall console, plug in a `Reporter` (the separate crate
`xdefend-console`, which holds the only XDefend for Rust code that talks to the network) with `Options::reporter`:

- it gets each rule match as a `ReportInfo` (ip, asn, country, user agent, method, and a path built from the raw target
  with the query and every `;params` cut): never a body, a query, a cookie or another header. Identity denies stay
  local (`on_event` only).
- it applies only answers it verified (signature, time window, org) through the `Sink` it was attached with; the guard
  bounds every field again: mode observe or block, only the console toggles switched off, at most 1,000 blocks for
  1 s .. a day. `XDefend::mode()` is then the console's mode (always observe with `allow_block: false`).
- `Trap { slam: true, ..Default::default() }` (with a reporter, `allow_block` not false) also applies the console's
  slam list: a slammed path (exact, its one method; HEAD hits a GET slam) answers 403 in any mode, a slammed rule
  blocks in observe mode too, and under a slammed body rule a body the guard could not read whole is refused.
  `XDefend::slam()` lists the slams in force; `case_sensitive_paths: true` compares paths case-sensitively.

Your own reporter implements `attach`, `event`, `tick`, `pull`, `drain` (and optionally `trap`); every call must return
at once (queue the work for your own thread or task). The ready-made one is `xdefend_console::ConsoleReporter`
(rust/console, see its README); it also has `DecoyReporter` for signed decoy-touch reports.

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either.

**`fail_closed_unknown_length: true`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

**A body consumed before the guard (list 57), per adapter.** actix-web: actix-http hands every HTTP/2 request a
payload, even one whose HEADERS frame ended the stream, so a missing payload on HTTP/2 means an earlier middleware took
it; with the option on it is refused under a slammed body rule whatever the headers say, unless a `Content-Length: 0`
declares no body (`tests/actix_drained.rs`). On HTTP/1.x a request with no Content-Length and no Transfer-Encoding has
no body (RFC 9112), so the header rule is exact there. tower / axum / hyper, on HTTP/2 or later: hyper's `Incoming`
proves an empty body with an exact `size_hint` of 0 (an HTTP/2 HEADERS frame that ended the stream), so a body that
ended before the guard read it WITHOUT that proof (a drained HTTP/2 `Incoming` passed on) is refused under the option
whatever the headers say, unless a `Content-Length: 0` declares no body (`tests/tower_drained.rs`). On HTTP/1.x the
tower adapter keeps the header rule alone, as actix does. A body that does prove 0 keeps the header rule (an ended
body with a Content-Length over 0, or with a Content-Type and neither length header, is unread), because a layer that
read the body and passed on an empty one (`Body::empty()`, an empty `Full`) gives the same proof. A second xdefend
guard nested inside the first (a global layer plus a `route_layer`) sees the proof only when the original body gave
it. Known limits:
- A layer that reads the body and passes on an empty one, outside the tower guard, on HTTP/2 with neither header,
  passes; mount the guard outermost.
- A body-size limit between a draining layer and the guard forges the proof: `http_body_util::Limited` (what
  tower-http's `RequestBodyLimitLayer` wraps a request in when it has no Content-Length) reports an exact size hint of
  0 once its budget is spent, whatever the inner body says. A drained HTTP/2 body of exactly the limit then looks empty
  and passes. No body-level fix exists (a spent `Limited` cannot be told from a truly empty body): mount the guard
  outside any `RequestBodyLimitLayer`, or outermost. axum's `DefaultBodyLimit` is not affected (it limits at
  extraction, it does not wrap the body). Pinned in `tests/tower_drained.rs`.
- The cost under the option, on HTTP/2: a body that ends without proving 0 makes a genuinely empty request look
  consumed, so it is refused while a body rule is slammed (the same trade W11D-6 accepted for the servlet path). Such
  bodies: a wrapper outside the guard that forwards `is_end_stream` but not `size_hint` (`http_body_util::MapFrame`),
  and base bodies such as `lambda_http`'s `Body::Empty`. On HTTP/1.x they are never refused for this.

## Canary locations (optional)

A canary can say where it was planted, so a hit names the place that leaked (docs/CANARY-LOCATIONS.md). `Canary {
location: Some("env_file".into()), .. }` takes one of `CANARY_LOCATIONS` (`env_file`, `client_bundle`, `html_comment`,
`api_response`, `db_row`, `log_line`, `config_repo`, `ci_secret`); anything else, or one sha256 given two different
locations, is refused when the decoy guard is built (`DecoyGuard::new` panics, `DecoyGuard::try_new` returns the error).
A hit then carries `location`, the `decoy_hit` event `decoy_location` (JSON `decoyLocation`) and `to_avad`
`decoy.placement`. No location = exactly the output of before.


`mint_canaries` needs the `mint` feature (`xdefend = { version = "…", features = ["mint"] }`): it pulls the OS random
source, so it is off by default and the core still builds for `wasm32-unknown-unknown`.
```rust
// once, in a setup script: one distinct value per place; prefix is required and never a real vendor key shape
let m = xdefend::mint_canaries(&["env_file", "client_bundle"], &xdefend::MintOptions { prefix: Some("acme_svc_".into()), ..Default::default() })?;
// m.plant: (decoy_id, location, value) to put in place, shown once; m.canaries: (decoy_id, sha256, location) for DecoyOptions
```

## Tests

`cargo test --all-features` runs `conformance/cases.json` (every request, sequence and vector), the http cases of
`conformance/http-cases.json` through a real axum server and a real actix-web server on 127.0.0.1 (raw bytes over a
socket), and the body tests. Cases where a Rust stack reads a body differently from Node are listed, with the reason
and the proving test, in `tests/http-cases-rust.json`.
