# XDefend for Rust

The XDefend in-app request guard for Rust web servers, ported from the JavaScript reference (`guard.js`, `rules.js`)
through the Go port. Local only: no reporter, no console, no network code (a test greps `src/` for sockets and
clients; `#![forbid(unsafe_code)]`). Observe mode (the default) records a match and lets the request through; block
mode answers 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets
403 for `block_seconds`. Any error inside the guard lets the request through (fail open; `on_error` is told).

MSRV: Rust 1.80. The core depends on `regex` only; the adapters are optional features.

## axum, hyper, anything on tower (feature `tower`; with axum, feature `axum`)

Wrap the whole app, so the guard sees the raw request target and every byte of the body before any extractor, and
serve it with the peer address (`features = ["axum"]` reads axum's `ConnectInfo<SocketAddr>`):

```rust
use tower_layer::Layer;
let app = axum::Router::new().route("/", axum::routing::post(handler));
let guarded = xdefend::tower::XDefendLayer::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() })
    .layer(app);
axum::serve(
    listener,
    axum::ServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<std::net::SocketAddr>(guarded),
)
.await?;
```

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

## Anything else

Call `XDefend::decide(&Info)` with what you know about the request, or drive `Inspection` (the framework-neutral
middleware both adapters use): `Inspection::new(guard, head, reader)`, `feed(chunk)`, `finish(ended, read_error)`,
then hand the app `into_replay()` followed by the rest of the body.

## Tests

`cargo test --all-features` runs `conformance/cases.json` (every request, sequence and vector), the http cases of
`conformance/http-cases.json` through a real axum server and a real actix-web server on 127.0.0.1 (raw bytes over a
socket), and the body tests. Cases where a Rust stack reads a body differently from Node are listed, with the reason
and the proving test, in `tests/http-cases-rust.json`.
