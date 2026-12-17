# XDefend for Rust

The XDefend in-app request guard for Rust web servers, ported from the JavaScript reference (`guard.js`, `rules.js`)
through the Go port. Local only: no reporter, no console, no network code (a test greps `src/` for sockets and
clients; `#![forbid(unsafe_code)]`). Observe mode (the default) records a match and lets the request through; block
mode answers 403, a source that keeps matching gets 429 for a while, and a source that touched one of your decoys gets
403 for `block_seconds`. Any error inside the guard lets the request through (fail open; `on_error` is told).

Status: work in progress on branch `anywhere-rust-1217` (see the pull request for what is tested).
