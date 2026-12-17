# XDefend for Rust

The XDefend in-app request guard for Rust web servers, ported from the JavaScript reference (`guard.js`, `rules.js`)
through the Go port. Local only: no reporter, no console, no network code (a test greps `src/` for sockets and
clients; `#![forbid(unsafe_code)]`). Observe mode (the default) records a match and lets the request through; block
mode answers 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets
403 for `block_seconds`. Any error inside the guard lets the request through (fail open; `on_error` is told).

MSRV: Rust 1.80. The core depends on `regex` only; the adapters are optional features.

## axum, hyper, anything on tower (feature `tower`)

Wrap the whole app, so the guard sees the raw request target and every byte of the body before any extractor:

```rust
use tower_layer::Layer;
let app = axum::Router::new().route("/", axum::routing::post(handler));
let guarded = xdefend::tower::XDefendLayer::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() })
    .layer(app);
axum::serve(listener, axum::ServiceExt::<axum::extract::Request>::into_make_service(guarded)).await?;
```

The inner service gets every byte the guard read, then the rest of the stream, so `Form`, `Json`, `Bytes` and
`Multipart` read exactly what the guard read. A multipart part counts as a file only when multer (what axum's
`Multipart` uses) and the guard agree; otherwise the body is uninspectable (403 in block mode). What the guard saw is
in the request extensions as `xdefend::Report`. The source IP is a `core::net::SocketAddr` in the extensions, or your
own `ip_of` function; X-Forwarded-For is read only with `proxy_hops`.

## actix-web (feature `actix`)

```rust
let guard = xdefend::actix::XDefend::new(xdefend::Options { mode: xdefend::Mode::Block, ..Default::default() });
HttpServer::new(move || App::new().wrap(guard.clone()).service(index)).bind(("0.0.0.0", 8080))?.run().await
```

The payload is replayed with `set_payload`; multipart file-vs-field follows actix-web's own ContentDisposition parser.

## Anything else

Call `XDefend::decide(&Info)` with what you know about the request, or drive `Inspection` (the framework-neutral
middleware both adapters use): `Inspection::new(guard, head, reader)`, `feed(chunk)`, `finish(ended, read_error)`,
then hand the app `into_replay()` followed by the rest of the body.

## Tests

`cargo test --all-features` runs `conformance/cases.json` (every request, sequence and vector), the http cases of
`conformance/http-cases.json` through a real axum server and a real actix-web server on 127.0.0.1 (raw bytes over a
socket), and the body tests. Cases where a Rust stack reads a body differently from Node are listed, with the reason
and the proving test, in `tests/http-cases-rust.json`.
