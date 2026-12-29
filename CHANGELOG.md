# Changelog

## Unreleased

## 0.1.13 (29 December 2026)
- Release: core 0.1.13 on npm, JSR, PyPI, RubyGems, Packagist, Maven Central, NuGet and Go (`go/v0.1.13`, then the front-door module `front/go/v0.1.13`, whose `go.mod` now requires `github.com/xtarwall/xdefend/go v0.1.13`). 0.1.12 was a quiet partial release (npm, JSR, Packagist, Go only); registries that never got 0.1.12 go straight from their last version to 0.1.13.
- Rust: core `xdefend` 0.7.0 ships now (it was set for 0.1.12 but never published; crates.io still serves 0.6.0). It adds `Sink::is_live` and carries the API breaks listed under 0.1.12; `xdefend-console` 0.1.0 (first upload) needs `xdefend` 0.7.0, so publish the core crate first.
- Consoles: npm `@xtarwall/xdefend-console` 0.1.4 and Maven `com.xtarwall:xdefend-console` 0.1.1 (both set for 0.1.12, not published then); PyPI, RubyGems, NuGet and crates.io consoles stay 0.1.0 for their first upload. Ruby, PHP, JVM and .NET console core floors move to 0.1.13 (CI keeps the floor at the core version).
- The AWS Lambda front-door entry `@xtarwall/xdefend/front/aws-lambda` ships on npm only; it is not on JSR.
- Package homepage is now https://xtarwall.com/defend/ (npm, JSR via npm, PyPI, crates.io, RubyGems, NuGet, Maven, Composer).
- `xdefend login` (W13Y-2a) in the JavaScript console plug-in (`npx @xtarwall/xdefend-console login`, new bin `xdefend`, `login.js`) and the Python one (`python -m xdefend_console login`, script `xdefend`): links this terminal's sign-in approval to your Xtarwall console account with the device flow. POSTs only `{"product":"xdefend"}`, prints the sign-in page and the code to type there (never a link carrying the code), polls every interval (5 s more after each slow_down) until approved, expired or unknown, then prints the console's notice and Privacy Policy link. Reads no machine identity and stores nothing. Off-line, and a console where sign-in is not open yet (404), end with a plain message. Console: `XDEFEND_CONSOLE_URL` (default `https://console.xtarwall.com`). The guard packages gain no network code.
- Rising rules fix round (REVIEW-XD-PR136; JavaScript, Python, Go, Rust): a rising block rule covers a rule switched off in the console in block mode too, as in observe mode (it was weaker in the stricter mode); at most 8 rising tags per matched request (`RISING_TAGS_MAX`); the Go and Rust console plug-ins know a pull answer from the posted body's kind, never from the answer callback; Rust pins JSON duplicate keys to the last one (as JSON.parse). Three new decide vectors in `conformance/rising-cases.json` (`disable`, `limits.maxTagsPerRequest`).
- Rising rules from the signed console pull (JavaScript, Python, Go and Rust guards and console plug-ins; Ruby, JVM and .NET in the line below; shared vectors `conformance/rising-cases.json`): the pull's `rising` list (the org's shared-brain rising attack types, each naming the guard rules that see it) is read only after the answer verified. A rule tags a match of a listed guard rule with one more event whose rule id is the rising id; a rule whose action is exactly `block` also blocks such a request in observe mode, never with `allowBlock: false`. Anything that is not a list, a pull answer without the field, an id that does not fit `g2.v1.<slug>` (at most 64 characters) and match ids the guard does not ship all mean no rule. `guard.rising()` (Python `guard.rising()`) shows the list in force.
- Ruby, JVM and .NET: rising rules from the signed console pull, the same rules as the JavaScript guard (shared vectors `conformance/rising-cases.json` replayed in each port): a rule tags a match of a listed guard rule with one more event; a rule whose action is exactly `block` also blocks it in observe mode, never with allow-block off; the console plug-in forwards `rising` and a verified pull answer without it means no rules. `guard.rising` (Ruby), `guard.rising()` (JVM) and `guard.Rising()` (.NET) show the list in force. With the fix round above: a rising block rule covers a rule switched off in the console in both modes and at most 8 rising tags per matched request (`XDefend::RISING_TAGS_MAX`, `Rising.TAGS_MAX`, `RisingCore.TAGS_MAX`); the decide vectors pass the case's `disable` list.
- PHP console plug-in: the same opt-in exporters in `XDefend\Console\Exporters` (OTLP/HTTP logs with ext-curl, syslog RFC 5424 over TLS with ext-openssl; refuses to construct without the extension, push only queues, one deadline per flush, fork safe, the answer body never read, a private CA only for its own connection, serverAuth required). Same syslog bytes as JavaScript. Tested against local endpoints. Fix round (REVIEW-XD-PR135): after a failed send the collector is marked down for every PHP worker (APCu, else a 0600 temp file) and events are dropped at once for `backoffMs` (30 s doubling to 5 min, one worker retries), so a dead or blackholed collector no longer holds an FPM worker per request; caFile replaces the trusted CAs (no `openssl.capath` or compiled-in CA folder next to it); OTLP checks the deadline per record while formatting; LiteSpeed finishes the response before the flush; a push after close, the shutdown flush or the exporter's destructor (a `response` event from PHP's final output flush) is counted as dropped and told.
- Rust: OTLP/HTTP logs and syslog RFC 5424 over TLS exporters in xdefend-console behind the opt-in cargo feature `exporters` (default off, so neither crate gains a dependency by default; rustls + webpki-roots at the versions ureq already uses): `exporters::otlp_log_exporter`, `syslog_exporter`, `format_syslog`, the same rules as the JVM ones above and the same syslog bytes as the JavaScript golden. CI runs `cargo test --features exporters`.
- .NET: OTLP/HTTP logs and syslog RFC 5424 over TLS exporters in Xtarwall.XDefend.Console (`Exporters.Otlp`, `Exporters.Syslog`, `Exporters.FormatSyslog`), no new dependency, the same rules as the JVM ones above and the same syslog bytes as the JavaScript golden.
- JVM: OTLP/HTTP logs and syslog RFC 5424 over TLS exporters in the console artifact (`com.xtarwall.xdefend.console.Exporters`: `otlp`, `syslog`, `formatSyslog`), JDK only: off until built, bounded drop-never-block queue, no proxy, redirects never followed, TLS and host name always verified (a private CA trusted by that exporter only), plain transport only to loopback, one total deadline on every request, connect and write, the response body never read, the cut report path, no secrets in errors, the same syslog bytes as the JavaScript golden.
- Ruby: OTLP/HTTP logs and syslog RFC 5424 over TLS exporters in the console gem (`require "xdefend/console/exporters"`; `XDefend::Console::Exporters.otlp` / `.syslog` / `.format_syslog`), the same rules and the same syslog bytes as the JavaScript ones.
- Go: OTLP/HTTP logs and syslog RFC 5424 over TLS exporters in `go/console` (`NewOtlpLogExporter`, `NewSyslogExporter`, `FormatSyslog`), the same rules as the JavaScript and Python ones: off until built, bounded drop-never-block queue, redirects refused, no environment proxy, TLS always verified, plain transport only to loopback, the cut report path, no secrets in errors, the same syslog bytes as the JavaScript golden. Out-of-range timestamps fall back to the push time.
- AVAD L2/L3 runner wired for every port (W13U-x2): `scripts/avad-port.mjs <port>` runs the Go, Rust, PHP, Ruby, JVM and .NET identity-list and contain tests with `XDEFEND_AVAD_REPORT` set (each replay records a vector only after its last check passed) and each port's CI job runs `node scripts/avad-conformance.mjs --ports "" --port <port>=...`, which fails closed. The checklist names each port's tests; README gives each port's count (none claims L2 or L3).
- JVM and .NET (review of the identity list round): a `response` event is built on the request thread when the action is taken, and the contain hook's thread only stamps the time and emits it, so it never reads a request the server has already recycled; a response event names only the verified identity the action used (the token a quarantine put on the list) and `session_kill`, `key_rotate` and `component_isolate` events carry none, never the `eventIdentity` telemetry value; a signed console order is checked (HMAC, JSON) outside the list's lock, so an identity lookup never waits behind one; .NET `IdentityList.Options.OrderKey` can be set but not read from outside the library (not serialized, hidden from the debugger). A signed order's `applied` counts the distinct tokens of the order now on the list (a token listed twice counts once), as JavaScript, Python, PHP and Ruby; both ports replay the shared `conformance/avad-l2-l3-cases.json` in full (including order-duplicate-token) and the regenerated response feed golden, with no port-local copy.
- JVM and .NET: shared identity list (`IdentityList`), quarantine via its own `quarantineIdentity` hook (local block mode only), `response` events after a contain hook succeeded, AVAD response class and feed response rows; a local catch never evicts a live console order. Off by default.

- Fix round for PR #130 (REVIEW-XD-PR130): the AVAD L2/L3 runner fails closed (a port asked for that gives no report, a port missing a vector or named test, or an unknown port exits 1) and checks level claims in every README.md per port and per level, whitespace-normalised and in any wording. A signed order's `applied` counts the distinct tokens on the list in JavaScript and Python too (new shared vector `order-duplicate-token`). PHP and Ruby response events no longer take the `eventIdentity` telemetry hash (only `identity_quarantine` carries its verified token). The JavaScript OTLP exporter sends through its own node:http(s) agent: no env proxy, certificate checks on whatever NODE_TLS_REJECT_UNAUTHORIZED says, response body never read.
- Response events (JavaScript + Python reference): a `response` event carries only the verified identity the action used. `identity_quarantine` names the `quarantineIdentity` token it put on the list; `session_kill`, `key_rotate` and `component_isolate` carry no identity, because the `eventIdentity` telemetry hash may come from a client-sent id. Other events keep the opt-in telemetry identity. The shared response feeds golden is updated to match.
- Exporters (JavaScript + Python): every formatter, the default ones and your `describe` / `severity` / `fields`, gets the path cut from the raw request target (`reportPath`), so a path parameter such as `;jsessionid=...` never reaches a SIEM; your event object is not changed.
- Python console plug-in: the same opt-in exporters in `xdefend_console.exporters` (OTLP/HTTP logs, syslog RFC 5424 over TLS; same queue, TLS and egress rules, same syslog bytes as JavaScript). Tested against local endpoints.
- Console plug-in: opt-in network exporters `@xtarwall/xdefend-console/exporters` (off by default): OpenTelemetry logs over OTLP/HTTP and syslog RFC 5424 over TLS (certificate always verified). Bounded queue that drops and never blocks, no retries, no redirects, plain http / TCP only to loopback, errors name the host only. Tested against local endpoints.
- AVAD 0.2 L2/L3 conformance runner: `conformance/avad-l2-l3-checklist.json` maps every L2 and L3 MUST to shared vectors, named tests and documentation per port; `node scripts/avad-conformance.mjs` runs JavaScript and Python (other ports plug in with `--port <name>=<command>`), grants a level only when every MUST holds and fails when README.md claims more. Today JavaScript and Python meet 13 of 22: L2 and L3 are not claimed. New shared vector `seq-order-entry-cap`. Docs: load the restart cache before accepting orders; a timed-out JavaScript hook sends no response event (a Python sync hook has no time limit).
- Identity list (JavaScript + Python): a local catch never evicts a live console-order entry. At the cap, expired entries go first, then the soonest-expiring entry with no live console order; when every entry is console-ordered the new local catch is refused (`add` returns false) and the guard tells `onError` / `on_error`. A console order still makes room over local catches. New shared vector `seq-local-full-keeps-orders`.
- PHP: the shared identity list (`IdentityList::create`: signed console orders, restart cache; under PHP-FPM / mod_php / `php -S` it lives in one record of the guard's shared store, file or APCu, so every worker shares it, at most 1000 tokens), guard options `identityList`, `quarantine` and `quarantineIdentity` (off by default), response events after a hook succeeded, AVAD `class: "response"` and the response feed rows; replays `conformance/avad-l2-l3-cases.json` and the response feed golden. A catch or a release the shared store did not keep is reported (`add` false, no quarantine event; `remove` null); `print_r`, `var_dump` and exception traces never show the order key.
- PHP + Ruby: a console order that needs room pushes out local-only catches first (soonest expiry first), never another identity of the same order; `applied` counts the identities on the list. Ruby list times are whole ms.
- Ruby: the shared identity list (`XDefend.create_identity_list`: signed console orders, local restart cache, Mutex, fork-safe), guard options `identity_list`, `quarantine` and `quarantine_identity` (off by default), response events after a hook succeeded, AVAD `class: "response"` and the response feed rows; replays `conformance/avad-l2-l3-cases.json` and the response feed golden.
- JavaScript + front door: one opaque-token identity list shared by every guard (`createIdentityList`, guard options `identityList` and `quarantine`, both off by default; signed console orders, snapshot / load, entry cap and lifetime cap), response events for every contain action and quarantine (`type: "response"`, mapped by `toAvad` to AVAD `class: "response"`), shared vectors `conformance/avad-l2-l3-cases.json`. Row 55 (other ports: next card).
- JavaScript identity list hardening (before any release of the list): quarantine needs its own `quarantineIdentity` hook (the keyed hash of a server-verified credential; `eventIdentity` is never used to quarantine) and the guard's own block mode (a console switching to block never turns it on; configured but off tells `onError`); quarantine also fires on a honey read; its event names the listed token and the real expiry (`list.expiresAt`). Snapshots carry only the list's own catches with `origin` and catch time plus its releases; `remove()` keeps a bounded tombstone that `load()` honours; `load()` needs an origin and keeps one slot per origin. Response events go out only after the hook succeeded.
- Python: the same identity list (`create_identity_list`, thread-safe, the JavaScript snapshot wire format), guard options `identity_list`, `quarantine` and `quarantine_identity` (off by default, same rules as JavaScript), response events after a contain hook succeeded and on quarantine, `to_avad` class `response` (`AVAD_RESPONSES`); replays `conformance/avad-l2-l3-cases.json`.
- Identity list simplified (JavaScript + Python, before any release; AUTO-SEC-W13M 4-7): peer-to-peer snapshot merging is gone. The only cross-guard path is your console's signed order (`applySignedOrder`: HMAC, org, 300 s window, replay refusal), sequenced per org by `issuedAt` so an older order never undoes a newer one. `snapshot()` / `load()` are now a local restart cache: `load()` takes only this list's own `origin` (another origin throws; give `originId` to restore after a restart), merges instead of replacing (an empty or older copy erases nothing), and refuses a `generation` not above one the list already made or loaded. The snapshot also carries the last console order (`orderAt`, `orders`) so the replay refusal survives a restart. A release keeps its tombstone for `maxTtlSeconds` (not the removed entry's ttl); a re-add keeps the tombstone and is stamped strictly after it; a cached release dated after now is skipped, never clamped (it never removes a catch made since). `IDENTITY_LIST_LIMITS.maxPeers` is removed. Vectors: 9 peer sequences retired (ids never reused), 9 new sequences and 1 new order case (a ttl too large for a double).
- Python identity list (AUTO-SEC-W13M 8-10): fork-safe (a forked worker gets a new lock, so a lock held by another thread at fork time never deadlocks the child, and a new origin unless `origin_id` was given; an `origin_id` must be unique per worker); a number too large for a double is "not a number" (the JavaScript reading) instead of an OverflowError, and `load()` validates the whole snapshot before changing anything. New vectors: `seq-load-oversized-int` (raw JSON text, replay op `loadJson`) and `order-oversized-int-ttl`.
- Feeds (JavaScript + Python, AUTO-SEC-W13M 11): the guard's `response` events (an action it took) now format as High alerts: OCSF `is_alert` true with `unmapped.expires` and `unmapped.identity` (the keyed hash), ECS `event.kind` alert / `event.type` denied with `xdefend.response` (action, expiry, keyed hash), and a sentence that names the action. Golden: `python/tests/fixtures/response_feed_golden.json` (11 cases; an expiry outside years 1970-9999 is dropped), written by `scripts/gen-feeds-golden.mjs`.
- Identity list (JavaScript + Python, AUTO-SEC-W13M 12): `load()` skips a cached console-order row when this list released that token after the order was issued (tombstone `at` >= `orderAt` * 1000; seconds against milliseconds), so a stale cache never revives a released identity. New vector `seq-remove-then-load-order`.
- Go: the same identity list (`NewIdentityList`: one lock per list, the JavaScript snapshot JSON, signed console orders only, local restart cache; replays `conformance/avad-l2-l3-cases.json` in full), guard options `IdentityList`, `Quarantine` and `QuarantineIdentity` (off by default, same rules as JavaScript; `New` panics on a quarantine without a list or its own hook), `type "response"` events after a contain hook succeeded and on quarantine (`Event.Expires`), `ToAVAD` class `response` (`AvadResponses`) and response events as High alerts in `ToOCSF` / `ToECS` / `ToSIEMEvent` (response golden 10 of 11: a null action is not a Go `Event`).
- Rust: the same identity list (`IdentityList::new`: one lock per list, the JavaScript snapshot JSON, signed console orders only, local restart cache; replays `conformance/avad-l2-l3-cases.json` in full), guard options `identity_list`, `quarantine` and `quarantine_identity` (off by default, same rules as JavaScript; `XDefend::new` panics on a quarantine without a list or its own hook), kind `"response"` events after a contain hook returned `Ok` and on quarantine, `to_avad` class `response` (`AVAD_RESPONSES`) and response feed rows (golden, 10 of 11 cases). Room is never made by evicting a live console-order entry: with only console orders left a new local catch is refused (07:16 decision; the same rule as identity-list.js on the W13M-3d branch, whose vectors seq-local-full-keeps-orders and seq-order-entry-cap pass on Rust). New public items (`Event::expires`, three `Options` fields, `Quarantine`, `IdentityList`): the release needs a crate minor bump. Go: `QuarantineIdentity` doc names the lower-case header keys.
- Go + Rust (PR #129 review): a live console-order entry is never evicted, on a local add or an order (Go now matches identity-list.js and Rust; both replay the shared `conformance/avad-l2-l3-cases.json` in full, including seq-local-full-keeps-orders, seq-order-entry-cap and order-duplicate-token, and the regenerated response feed golden); Go quarantine tells `OnError` when the list is full of console orders; response events (`key_rotate`, `component_isolate`, `session_kill`) no longer carry the telemetry `EventIdentity` / `event_identity`: a response event names only the verified identity the action used (`identity_quarantine`: the `QuarantineIdentity` hash; AUTO-SEC-W13M 22); `Applied` / `applied` counts the distinct tokens of an order now on the list (AUTO-SEC-W13M 18); a printed Go `IdentityList` or `IdentityListOptions` never shows the order key (any `fmt` verb).

- Python and PHP: a trustworthy "no body" signal for `fail_closed_unknown_length` / `failClosedUnknownLength` (roadmap
  row 78, list 57). On HTTP/1.0 and 1.1 (WSGI `SERVER_PROTOCOL`, ASGI `http_version`, PHP `SERVER_PROTOCOL` from
  `$_SERVER`, the Symfony / Laravel server bag or the PSR-7 server params, matched exactly) a request with neither
  Content-Length nor Transfer-Encoding has no body (RFC 9112), and in PHP a seekable PSR-7 body is read from its first
  byte, so a genuinely empty POST with a `Content-Type` is no longer refused under the option. With no signal (HTTP/2 and
  3, a drained non-seekable PSR-7 stream) the `Content-Type` rule stays; the first ASGI `receive()` and PSR-7
  `getSize() === 0` are not trusted (a Starlette middleware that streamed the body, and a pipe-backed stream, look the
  same as an empty request). Option off: nothing changes. Real-server captures (gunicorn, uvicorn, hypercorn ASGI and
  WSGI, hypercorn with a draining Starlette middleware, `php -S`) replayed in CI; per-server table in both READMEs.
- Python, same option: no HTTP/1 signal from ASGI event translators that hard-code `http_version` `1.1` (Mangum on AWS
  Lambda: a scope with `aws.*` keys; the Azure Functions ASGI bridge: `azure_functions.*` keys), so a drained h2 body
  behind them is still refused under the option. READMEs: the HTTP/1 premise is qualified (a server that parsed the
  framing), Go-fronted PHP hosts (RoadRunner, FrankenPHP) and Lambda WSGI bridges are covered, and adversarial captures
  (no length header, bytes after the headers) show every Python server hands the app 0 bytes and `php -S` refuses it.
- Rust actix-web, `fail_closed_unknown_length` (XDEFEND list 57): a body an earlier middleware took on HTTP/2 is now
  refused under a slammed body rule whatever the headers say, unless a `Content-Length: 0` declares no body
  (actix-http always hands an HTTP/2 request a payload, so a missing one means it was consumed); before, an HTTP/2
  client that sent neither Content-Type nor Transfer-Encoding passed. Rust tower / axum, same option, on HTTP/2 or
  later: a body that ended before the guard read it without an exact size hint of 0 (a drained HTTP/2 `Incoming`
  passed on; hyper gives an empty request that proof) is refused the same way, unless a `Content-Length: 0` declares
  no body. A body that proves 0 (a tower body), HTTP/1.x on both adapters and the option off keep the header rule. The
  JVM generic path keeps the header rule: the servlet API has no signal that tells a drained body from an empty one
  (`rust/README.md`, `jvm/README.md` say why).
- Rust tower: the guard's own `ReplayBody` now carries the original body's exact-0 size hint, so a second xdefend guard
  nested inside the first no longer refuses a genuinely empty request under the option (never derived from "the
  replay ended", so a drained body is not laundered past an inner guard). The tower "consumed" check runs on HTTP/2 or
  later only, so a base body that ends without proving 0 (`lambda_http`'s `Body::Empty`) no longer makes an empty
  HTTP/1 request look consumed.
- Known limit (Rust tower, list 57): a body-size limit between a draining layer and the guard forges the exact-0 proof
  (`http_body_util::Limited`, as tower-http's `RequestBodyLimitLayer` uses, reports exact 0 once its budget is spent),
  so a drained HTTP/2 body of exactly the limit passes. Mount the guard outside any `RequestBodyLimitLayer`, or
  outermost (axum's `DefaultBodyLimit` is not affected). Pinned in `rust/tests/tower_drained.rs`.
- Docs (response tripwire residuals, Go / Rust / JVM / Worker): each remaining limit is written as a known limit with
  why and the test that pins it (Go `Check` is never silent, JVM async goes live with `async`, the Worker's
  `onTimeout` open / closed choice and its `scan_timeout` event).
- Front door: Python and Go wrappers for Google Cloud Functions and Azure Functions (`front/python/xdefend_gcp.py`,
  `xdefend_azure.py`; Go module `github.com/xtarwall/xdefend/front/go`, packages `gcp` and `azure`), on the ports' own
  guards. Tested through the Python Functions Framework, azure-functions' request types and a net/http server (CI job
  `function-wrappers`); not yet run on real cloud accounts.
- Front door: agent honeytokens on the proxy (off unless `XDEFEND_HONEYTOKEN_SECRET` is set). `xdefend-front
  mint-honeytoken openai|anthropic` mints a fake AI-model API key carrying an HMAC tag under your secret; a request
  presenting one (any header or the target) is answered 401 with the vendor's bad-key answer, never forwarded, and
  logged as one `decoy_hit` line with the caller's fingerprint (header order, client/SDK headers, HTTP version, TLS facts,
  JA4 from a header you trust, connection timing), never the key. Real-shaped keys we did not mint pass untouched.
  The scan also runs on WebSocket upgrade handshakes (`Authorization`, OpenAI Realtime's `Sec-WebSocket-Protocol`:
  401, never tunnelled), reads the credential inside `Authorization: Basic`, decodes each `%XX` escape of the target on
  its own, and a kept fingerprint header that carries the key is logged as `[redacted]`. The Python function wrappers
  refuse `response_tripwire` (they never see the response).
- Front door: the AWS Lambda adapter ships in the npm package (`@xtarwall/xdefend/front/aws-lambda`, with types, and
  `@xtarwall/xdefend/front/aws-lambda/forwarder`); `import "@xtarwall/xdefend"` still loads no network code. CI runs
  `withXDefend`, the origin forwarder and Lambda@Edge from the packed tarball inside AWS's Lambda Node.js 22 runtime
  image with the Runtime Interface Emulator (`scripts/front-lambda-rie.sh`; no AWS account).
- Ruby and PHP live guards report decoy hits (roadmap row 79, list 58): the Ruby and PHP decoy guards take an opt-in
  `reporter` (`XDefend::Console::DecoyReporter` / `XDefend\Console\DecoyReporter`, or any object with `trip`; default
  none = local-only, as before), and with a console reporter on the live guard every decoy hit is reported, a canary with
  `presentedHeader` / `presentedScheme`, as the JavaScript and Python guards do. A decoy route hit that also presents a
  canary is now reported as both (route, then canary) in Ruby, PHP and Python, with the route's 404 unchanged; new
  `canary_of` / `canaryOf` on the decoy guard; shared vectors `conformance/decoy-route-canary-cases.json` (RC-001..007,
  new file). The route is always reported first and a canary check that fails reaches onError / on_error; a honey
  record read is reported too, only with a console reporter. The other ports adopt it later. `php/README.md` console snippet fixed (it now builds every object it uses).

## 0.1.12 (28 December 2026)

Core 0.1.12 in every registry. Rust: core `xdefend` 0.7.0 (adds `Sink::is_live`; new pub fields on `HookStats`,
`DecoyHit` and `DecoyTouch`, the new `Trap::hook_timeout_ms` field and `Event` becoming `#[non_exhaustive]` are API
breaks, listed below); `xdefend-console` needs `xdefend` 0.7.0. JVM: the console plug-in calls new core API
(`ReportInfo.withRequest`, `Event.fetchSite()`), so publish the core 0.1.12 first; Maven `com.xtarwall:xdefend-console`
is 0.1.1 and needs the core 0.1.12. .NET: `Xtarwall.XDefend.Console` reads the new `Event` request fields and needs
`Xtarwall.XDefend` 0.1.12. The Ruby and PHP console plug-ins need the core 0.1.12 (CI keeps their floor at the core
version). The npm console plug-in `@xtarwall/xdefend-console` is 0.1.4.

- Known limit (decoy reporters, XDEFEND list 54): JVM and Go have no wide-network (/16 | /32) bucket yet (no windowless
  path, list item 20); the other six ports have it.
- Known limit (`failClosedUnknownLength`, XDEFEND list 57): with no container signal for "already at end of body before
  the first read", the JVM generic servlet path, Python, PHP and Rust still use the request headers to tell a body an
  earlier reader drained from a genuinely empty one of unknown length. Ruby Rack uses the input's position where it has
  one.
- Known limit (decoys, XDEFEND list 58): the Ruby and PHP live guards never send a canary or decoy hit to a reporter
  (a wrapper calls `DecoyGuard.presented(info, hit)` and the reporter's `trip`; telemetry only, nothing is let through),
  and a request that hits a decoy route and also presents a canary is reported as a route hit only. Docs: the PHP README
  console snippet now creates the `$decoyGuard` it uses.

- W12B (0.1.10 items 56, 57). PHP console: a console answer reaches the guard only after its watermark write is
  confirmed (two-phase); a store write failing after the update ran, or a store failing before it, applies nothing and
  tells `onError`. The apply itself runs under the pull record's lock and only for the fields whose stored watermark is
  still that answer's time, so two workers can never leave an older policy applied after a newer one (W12B-2). PHP file store: a reader that misses a record and its moved-aside copy while the record's lock file
  exists waits for the writer (LOCK_SH, within the read lock budget) and reads again; still busy = unusable (told),
  never a silent "no record". Ruby Rack, `fail_closed_unknown_length`: where `rack.input` reports its position (Puma,
  WEBrick, StringIO / Tempfile inputs), the position before the guard reads decides alone: a body an earlier reader
  drained (pos > 0) is of unknown length even with no Content-Type, and a genuinely empty one (pos 0) is no longer
  refused for carrying a Content-Type; a form Rack already parsed still counts; an input with no position keeps the
  header rule (mount the guard before body parsers: the signal assumes nothing before it replaced `rack.input`). The other ports keep the header rule (no trustworthy "nothing was ever read" signal: see the PR).
- Decoys, all 8 ports (W12A, the engine follow-up from engine #42, W11I-2 / W11I-3): a canary hit now names the header
  that presented it and its scheme (`header`, `scheme`: `bearer` | `token` | `basic` | `plain`; `basic` and `location`
  are kept), and the strongest match wins (a header a browser cannot send on its own > Basic > cookie or a
  CORS-safelisted header; a tie keeps `credentialHeaders` order), so a canary also sent as a cookie or Basic copy is
  never reported as that weaker copy. Where a guard hands canary hits to a decoy reporter it now passes them as
  `presentedHeader` / `presentedScheme`: JS live guard + `express()` / `worker()`, Python live guard, JVM and .NET
  `decoy_hit` events (`DecoyReporter.trip(Event)`; every JVM and .NET `decoy_hit`, route, canary and honey record, also
  carries the allowlisted Sec-Fetch-Site / Sec-Fetch-Mode: .NET `FetchSite` / `FetchMode`, JVM `fetchSite()` / `fetchMode()`), Rust
  `DecoyTouch::from_hit`. JS, Python, Ruby and PHP export `presented(info, hit)` for wrappers that call `inspect()`
  then report (the Ruby and PHP live guards never report a hit; Go has no decoy reporter). Every decoy reporter's trip
  body carries `request` (`fetchSite`, `fetchMode` from the request's Fetch-Metadata, `presentedHeader`,
  `presentedScheme`; known values only, left out when empty), which the
  console seals and reads for its block / review verdict; a console without it still accepts the trip. New shared
  vectors `conformance/decoy-presented-cases.json` (DP-001..010, DP-101..108). Hit shape note: code that compares a
  canary hit for exact equality sees the two new keys. Release note: new public fields (Rust `DecoyHit`, `DecoyTouch`)
  need a minor bump of the Rust core and console; the JVM console calls new core API (`ReportInfo.withRequest`,
  `Event.fetchSite()`), so the core is released first and the console's `xdefend.version` raised to it.
- Decoy reporters, Rust, Ruby, PHP and .NET (W12A, XDEFEND list 54): the wide-network buckets of item 22 (JS + Python
  since W11B-3): touches sent without a window are also bounded per IPv4 /16 | IPv6 /32 (10 a second, burst 20, checked
  first), a network is quiet only when its /16 | /32 is quiet too, and one /16 | /32 takes at most 1 a second of the
  quiet reserve; they replay DU-001 / DU-002. JVM and Go have no windowless path yet (list item 20).
- Known limit (decoy reporters, REVIEW-XD-PR115-R2, XDEFEND list 55): the quiet reserve is shared, so about 10 or more
  /16s (or /32s) taking turns, each within its own 1 a second, can still use up the whole 10 a second reserve while a
  flood keeps the global bucket empty. Only decoy telemetry is affected; a further step (a share per /8 or ASN) is not
  planned.

- JVM (W11D-5, REVIEW-XD-PR118 findings 2 + 3, AUTO-SEC-W11D2 5): a declared body that arrives short (fewer bytes than its
  Content-Length: a stream an earlier reader drained) is now marked unread BY DEFAULT, as in the 7 other ports, so a
  slammed body-reading rule refuses it (403); before, only with `failClosedUnknownLength(true)`. The servlet filter no
  longer lets a request through uninspected when an earlier filter called `getReader()` (`getInputStream()` throws
  IllegalStateException): the body is marked consumed (new `XDefend.Request.bodyConsumed()`), unread for a slammed
  body rule when a length was declared, and under `failClosedUnknownLength` when none was, on the consumed mark alone
  (W11D-6: no Content-Type / Transfer-Encoding test, since HTTP/2 needs neither; refusing a genuinely empty consumed
  POST is the cost the option opts into), and the first such throw is told to `onError` and logged once per filter. On
  the generic path (a stream that gave 0 bytes, no length) the header heuristic stays and now reads EVERY Content-Type
  value, not only the first. A Request with no body stream and a declared length over 0 is unread the same way.
- PHP (W11D-5, REVIEW-XD-PR118 finding 1, AUTO-SEC-W11D2 6): with a client `Content_Length` header (HTTP_CONTENT_LENGTH)
  present, the Symfony / Laravel / PSR-15 adapters take content-length only from the real CONTENT_LENGTH (or drop it),
  whichever key the framework folded last; a forged length can no longer hide a drained declared body.

- Contain stats (every port, W11A-5 (c), AUTO-SEC-W11A items 11 + 12, decision (a)): the hooks stats gain `alive` (per
  kind: evict, rotate, isolate; calls really unfinished, stalled ones included) and `saturated` (true while a kind is at
  its alive ceiling of 4 x the slot max, so its new calls are not started until calls return; the block / tarpit / mark
  still applies). JS `contain().hooks.alive` / `.saturated` (typed in index.d.ts), Python / Ruby / JVM / .NET / PHP
  `"alive"` / `"saturated"` keys, Go `HookStats.Alive` / `.Saturated`, Rust `HookStats::alive` (new `AliveStats`) /
  `::saturated` (new pub fields: part of the planned 0.7.0 note). PHP reports 0 / false (no hook call outlives the
  after-response run). Every README gains the line "hooks must use I/O timeouts; past 4 x the slot max still-running
  calls that hook kind is not started until calls return; the block / tarpit / mark still applies".
- Contain (.NET, W11A-5 (a), AUTO-SEC-W11A item 14): synchronous evict / isolate threads get their own alive share,
  AliveFactor x (SyncMax - SyncRotateReserve), so stalled ones reclaimed every 600 s can no longer fill the sync alive
  ceiling and refuse a sync rotate; AliveFactor x SyncMax stays the overall bound.
- Contain (PHP, W11A-5 (b), AUTO-SEC-W11A item 15): a queued call counts as superseded only when another live call holds
  its key (or it was rotated); a re-arming call refused at a full queue no longer leaves the older queued call of that
  key skipped (its hook ran zero times): the dropped hold is set again and the hook runs once.
- Rust (W11A-5 (d)): regression test for AUTO-SEC-W11A item 13 with no injected clock (`Options::now = None`).

- Contain (PHP, W11A-4, AUTO-SEC-W11A items 2-4, items 4 + 15): rotate runs once (the 'rotd' mark is written before
  the 'rot' hold is released, and take() re-checks it after winning 'rot'); a queued evict / isolate holds its claim
  60 s (Contain::QUEUED_TTL), extended to 600 s when the hook starts (new SharedState::extend()), and onError is told
  when an in-flight claim suppresses a hit past the dedupe window; the in-process hold stores its owner and start time
  and re-arms after 600 s (counted 'rearmed', onError; a replaced queued call is skipped); owned claim release is
  atomic under a short APCu lock (CLAIM_LOCK_BUDGET_NS / CLAIM_LOCK_TTL) and tarpit slot claims (tps: / tpn:) carry
  owner tokens; the shutdown function is registered once per process (was once per guard). notStarted() takes an
  optional owner.
- Contain (every port, W11A items 2 + 5): evict and isolate now take the same in-flight hold rotate had, so a hook
  still running past `dedupeSeconds` is not started again for the same identity or component (PHP: an owned
  pool-wide claim with the 600 s TTL, every kind). A hold older than 600 s re-arms (onError told) and the hooks stats
  gain one counter with the same name in every port: `rearmed` (PHP reports 0: an expired pool-wide claim is dropped
  by the store's TTL, unseen by the next worker). Go's rotate mark gains the 600 s stale bound the other ports had.
  Rust: `HookStats` gains the pub field `rearmed` (a struct-literal break; part of the next crate minor, 0.7.0: 0.6.0 already shipped with core 0.1.11).
- Contain (JS, W11A item 3): a timed-out hook keeps its running slot until its promise settles or, at most, until the
  600 s reclaim below frees it (was: the slot was freed at the timeout, so stalled promises could pile up unbounded).
- Contain (every port with a running-call cap: JS, Python, Go, JVM, .NET, Ruby, Rust; W11A-2, AUTO-SEC-W11A item 1):
  a hook call still running 600 s after it started frees its running slot (onError told once per call: "a contain
  <kind> hook has not returned after 600 s; its running slot is freed"), so 256 stalled hooks can no longer stop
  containment of that kind for good (fail-open). The call itself keeps running; a late return never frees a slot twice.
  PHP has no running-call cap (hooks run after the response in the same worker): unchanged.
- Contain (JS, Python, Go, Ruby, JVM, .NET, Rust; W11A-3, AUTO-SEC-W11A items 5-10): a hard ceiling on hook calls
  really still running, which the 600 s reclaim never lowers: at most 4 x 256 (1,024) per hook, stalled ones whose slot
  was freed included (.NET also: at most 4 x SyncMax unfinished synchronous hook threads). Past it the hook is not
  started (counted failed, onError: "1024 contain <kind> hook calls still alive (stalled ones included); <kind> hook
  not started (the containment itself still applies)"); the block / tarpit / mark still applies, so containment never
  fails open. Freed slots are now told ONCE per start with the count ("N contain <kind> hook call(s) have not returned
  after 600 s; their running slots are freed"), after the start decision; Ruby releases a reservation on every path
  (ensure + started flag: a raising on_error, throw or Thread#kill never leaks a slot). Slot age (and Rust's hook
  timeout sweep) runs on a monotonic clock (performance.now, time.monotonic, time.Since, CLOCK_MONOTONIC,
  System.nanoTime, Stopwatch, Instant) unless the app injects its own `now`.
- Contain (Rust, W11A-2 item 6): hook timeout. New `Trap::hook_timeout_ms` (default 30000, 10..300000): a hook call
  still running past it is reported once (`on_error`) and counted failed, checked lazily on each later containment
  (a thread cannot be stopped: it keeps running; its late return counts nothing). `Trap` gains a pub field: a
  struct-literal break for code that builds `Trap { .. }` without `..Default::default()`; part of the next crate minor.
- Contain (JVM, W11A items 6 + 8): settle vs timeout is decided once (no double-counted failure); the hook's timeout
  task is cancelled when the hook ends; the timeout's onError and the async tarpit completion no longer run on the
  shared timer thread. (.NET: the same single-state decision; ContainTests run in a non-parallel collection.)

- Docs: JVM README states the Tomcat `//`-merge assumption for decoy path views; .NET README says to keep decoy routes ASCII (`IgnoreCase` folds `A-Z` only, ASP.NET `OrdinalIgnoreCase` also folds `É`/`é`) and the ASP.NET quick-start now sets `IgnoreCase(true)` (XD048).
- .NET: `DecoyGuard.Builder().IgnoreCase(true)` (XD045), JavaScript's `ignoreCase` for the decoy routes: ASCII `A-Z`
  folded only, off by default; turn it on for an ASP.NET app (ASP.NET routes case-insensitively, so `/ADMIN-OLD` missed
  the decoy `/admin-old`). New `ignoreCaseCases` in `conformance/decoy-path-cases.json` (insert only), replayed by JS and .NET.
- **Breaking for some configs: the decoy route `/` is refused at start-up** (XD045, all 8 ports and the front door's
  `XDEFEND_DECOY_ROUTES`): it trapped every visitor of the homepage; the error starts `decoy guard: route "/" is the site root`.
- **Breaking for some configs: a decoy route that is not a plain path is now refused at start-up** (XD042B, all 8 ports
  and the front door's `XDEFEND_DECOY_ROUTES`). With the canonical lookup below, such a route trapped a different path:
  `/..;/`, `/%2e%2e` and `/;` resolved to `/` (the homepage: every visitor got a `404` and, in block mode, was blocked;
  this was already true in JavaScript before XD042), `/.;/admin` to `/admin`. Building the guard now throws (Go:
  `NewDecoysChecked` returns the error, `NewDecoys` panics; Rust: `try_new` returns it, `new` panics) with a message naming
  the route, when its canonical form is not the route itself: a `.` or `..` segment, a raw `;` parameter (`/admin;x`,
  `/admin-old;jsessionid=ABC`), a repeated `/` (`//admin`, `/admin//`, `//`) or an encoded unreserved character
  (`/%61dmin`, `/admin%2Dold`, `/%2E`). A config that listed such a route and used to start will now stop: replace the
  route with the path it resolves to (the error says which). One trailing `/` (`/wp-backup/`), `%2F`, `%5C`, `\`, `%3B`
  and dots inside a segment (`/.env`) are unchanged. Every port replays the new `routeChecks` list in
  `conformance/decoy-path-cases.json` (generated from `client.js`).
- JVM: the servlet filter's path views keep `%2F` and `%5C` encoded, so `/admin%2Fbackup.zip` is no longer a hit on the
  decoy `/admin/backup.zip` on JVM (it already was not in every other port; Tomcat refuses `%2F` by default). The JVM now
  replays all decoy-path cases with those views too.
- README Decoys: a decoy must never shadow a real file or route on the upstream (an upstream that decodes `%2F`, `%5C` or
  `\` itself, such as nginx `$uri`, IIS or Symfony, would serve that path for a spelling the front door forwards).
- Decoy routes match in ONE canonical spelling in all 8 ports and the front door (XD042; spec: "Decoy path canonical form"
  in `conformance/README.md`). After the exact and the cut lookup, the raw path's canonical form is looked up: these now
  reach a decoy in JS, Python, Go, Rust, PHP, Ruby, JVM and .NET alike (before, only JS and the front door, or none):
  - `//admin-old`, `///admin-old//` (repeated slashes);
  - `/x/../admin-old`, `/./admin-old`, `/../admin-old`, `/x/..;/admin-old` (dot segments, never above the root);
  - `/%61dmin-old`, `/admin%2Dold`, `/x/%2e%2e/admin-old` (unreserved escapes, decoded once);
  - `//admin-old;x`, `/x;y/../admin-old` (a raw `;` parameter with the above);
  - `//wp-backup/;x`, `/x/../wp-backup/;x`, `/wp-backup/.` on a decoy that ends in `/` (review PR #107 MEDIUM: the slash
    survives the `;x` cut).
- Never a decoy hit in any port (vectors pin it): `%2F`, `%5C` and `\` read as `/` (`/admin-old%2F`, `/x%2F..%2Fadmin-old`,
  `/admin%5Cbackup.zip`), `%3B` as a separator inside the canonical form (`//admin-old%3Bx`, `/x/..%3B/admin-old`), a
  double escape (`/%2561dmin-old`), a case change (`/admin-%4Fld`). **Changed for JS and the front door:** they used to read
  `%2F`, `%5C` and `\` as `/` (`/wp-admin-old%2f` was a decoy hit); they no longer do. The front door keeps
  `/ADMIN-OLD%3Bx` (cut, then case-folded) and still answers any dot segment `400` before the decoy lookup.
- `ignoreCase` (JS, front door) folds ASCII A-Z only (it used `toLowerCase`, which also mapped `İ` and the Kelvin sign).
- A decoy route with a path parameter (`/admin-old;jsessionid=ABC`) already hit in PHP and Python since PR #103 (vector
  r0410); new vectors r0426-r0461 in `conformance/cases.json`, and `conformance/decoy-path-cases.json` (7,918 generated
  spellings, `node scripts/gen-decoy-path-cases.mjs`) replayed by every port.

- JSR: `avad.js` (imported by `index.js` since the AVAD mapper) is now in `jsr.json`'s publish list; without it the JSR
  package of 0.1.11 could not be published (npm already shipped it through `package.json` `files`).
- PHP file shared store (0.1.10 items 7 + 14, W11D): a write never renames a file OVER the record any more. ext4
  (default `auto_da_alloc`) flushes a file renamed over another first, which made a decoy hit take 7-9 ms (tail past
  100 ms) on NVMe-disk Linux VMs. The record is moved aside (`…-r-<xx>.json.old`), the temp file renamed in to the free
  name and the old one unlinked; a reader in between reads the moved-aside record, and a `.old` left by a killed writer
  is cleared by the next write. The APCu backend's counter file still renames over (README says so).
  `bench/latency/php_decoy_write.php` times it; the Latency bench job runs it for the base branch and the PR on one runner.
- JavaScript Express (0.1.10 item 20, W11D): an empty `{}` with no `req._body` is unread even when the stream has ended
  (busboy, multer or a manual read consumed it, then the JSON parser left `{}`), so a slammed body-reading rule refuses it
  (403) instead of counting it read-and-empty. A declared body of 1-2 bytes (Express 5's literal `{}`) still counts as read.
- Docs (0.1.10 item 21, W11D): every port's README says to mount the guard outermost; a chunked body that earlier code
  partly read cannot be detected by an in-app guard.

- **Rust: `Event` is now `#[non_exhaustive]`** (0.1.10 list item 29; a break, part of the next crate minor, 0.7.0). More
  fields can then land without breaking a build. Outside the crate, `Event { .. }` no longer compiles, not even with
  `..Default::default()`: build one with the new `Event::new(kind, action)` (or `Event::default()`) and set the pub
  fields. Reading the fields, and the events the guard hands `on_event`, are unchanged. A `compile_fail` doctest pins it.
- Go (API note, W11A-5 (c), REVIEW-XD-PR114-R2): `HookStats` gained a map field (`Alive`), so two `HookStats` values can
  no longer be compared with `==` (a compile error for code that did); compare the fields you need.
- Docs: `docs/RELEASE-RUNBOOK.md`, the release publish order (0.1.10 list items 10, 19, 53). In every ecosystem the core
  goes out first and its console second. Maven `xdefend-console` keeps its own version line and starts at 0.1.0. The
  next Rust core is 0.7.0, which adds `Sink::is_live` once #115 lands, and `xdefend-console`'s dependency is raised to
  it before the console crate is published.
- Known limits (contain hooks; W11A-5 LOWs, REVIEW-XD-PR114-R2; not fixed, none fails open: the block / tarpit / mark
  always applies):
  - PHP: the in-process hold's 600 s re-arm age is read from the `now` clock (wall time), not `hrtime`. A clock jump can
    re-arm a hold early or late. The hold is per worker, and the pool-wide claim keeps its own store TTL.
  - .NET / JVM: when the slot clock throws, the slot's start is set to +infinity, so the 600 s reclaim never frees that
    slot. It is held until its call returns, as before W11A. The alive ceiling (4 x the slot max) still bounds it.
  - Ruby: if the starting thread is killed (`Thread#kill`) between spawning the hook thread and releasing it, the
    reservation is returned (`ensure`), but the spawned thread stays parked on its gate with no slot. This is a leaked
    idle thread, not a leaked slot, and it needs an app that kills its own request threads mid-start.
  - Python: an async hook is checked against the caps and counted in two separate lock sections, with `create_task` in
    between. Threads starting the same kind at the same moment can overshoot the cap by at most their own number.
  - PHP: a hold that is set again after a refused re-arm (W11A-5 (b)) does not restore its dedupe stamp. A hit on the
    same key inside `dedupeSeconds` can run the hook a second time, in sequence. Evict is idempotent, and rotate stays
    guarded by `rotated` / 'rotd'.
- Front-door image (0.1.10 list item 28, REVIEW-XD-PR99 LOWs): a release is also tagged `:<major>.<minor>` (`:0.1`),
  and the READMEs say to pin `:0.1` once it exists (`:0` follows every 0.x release, and under 0.x a minor may break). The
  `HEALTHCHECK` probes `XDEFEND_HOST` when it names one host (a container IP, `::1`, an IPv6-only bind: the container
  reported unhealthy before), else `127.0.0.1`. The image workflow's pull-request paths now list every file the image
  copies in (`front/**`, the library files, `package.json`, `LICENSE`, `NOTICE`), so such a PR gets the arm64 build and
  smoke too. New `front/test/image.test.js` (in `npm run test:front`) checks all three without Docker.
  `front/test/package.test.js` now starts the installed `xdefend-front` by its own shebang on POSIX.
- Correction to the 0.1.11 note on `release-front-image.yml`: besides a `vX.Y.Z` tag, a maintainer's manual run
  (`workflow_dispatch` with `push` ticked) from any other ref also pushes, but only `:dev-<short sha>` (never
  `:<version>`, `:0.1` or `:0`).

- Console reporters (W11B item 22, JS + Python identical): the decoy reporter's windowless rate gets a per-IPv4-/16 or
  IPv6-/32 bucket, checked first, and a quiet reserve that knows about wide networks, so one wide network can no longer
  spend the whole share. Python ASGI: a body shorter than its `Content-Length` is left unscanned (multipart and plain),
  as WSGI and Go already did.
- Decoy reporters, quiet reserve per wide network (W11B-3, review of item 22; JS + Python, shared vectors
  `conformance/decoy-uncoalesced-cases.json` DU-001 / DU-002): one IPv4 /16 or IPv6 /32 takes at most 1 quiet-reserve
  touch a second (bucket 1/s, burst 1). A wide network paced at a touch every ~110 ms, each from a fresh /24 or /48,
  stays "quiet" (its 10/s wide bucket refills between touches) and used to take every one of those touches from the
  reserve; now 3 of 30.
- Rust console reporter docs (W11B-3): on a config reload, drop the old guard before building the new one (README and
  the `ConsoleReporter` doc comment). Python DNS bullet in the six console READMEs brought up to date with W11B-2.
- Console reporters, hung DNS lookup (W11B item 13): the Python console transport bounds the system resolver by the
  call's one deadline (bounded lookup threads); the JS decoy reporter ends each attempt at `timeoutMs` even when `fetch`
  ignores its signal. Every console README states its port's real behaviour on a hung lookup (Rust and Ruby are not
  bounded; PHP only with an async resolver).
- Console reporters, Python DNS slots (W11B-2, AUTO-SEC-W11B 1): calls to the same (host, port) share one in-flight
  lookup, a call waits for a lookup slot up to its deadline (it used to fail at once), and one name holds at most 2 of
  the 4 slots; the policy pull also has one reserved slot of its own. A burst of reports to a slow but healthy resolver
  no longer makes the policy pull fail, and names the resolver hangs on (decoy `report_url`s) cannot take the slots the
  console's pull needs.
- .NET console reporters (W11B item 25): any `ITransport` is bounded at timeout + 1 s (then status 0); `HttpTransport`
  is `IDisposable`. JVM README documents the custom `Transport` contract.
- Rust console reporter (W11B item 23, W11B-2 AUTO-SEC-W11B 2): a reporter re-attaches to a new guard once its old guard
  is dropped (a config reload no longer panics; new core `Sink::is_live`). On re-attach its first tick pulls at once, so
  the new guard gets the console's mode, blocks and slams back without waiting a pull interval; the per-field signed-time
  floor is kept, and an answer that reached no live guard no longer sets it.

## 0.1.11 (27 December 2026)

Core 0.1.11 in every registry; the Rust crate is 0.6.0 (`Canary`, `DecoyHit` and `Event` gained a field, `mint` feature).
The Rust console crate now depends on xdefend 0.6.0. Maven `com.xtarwall:xdefend-console` starts at 0.1.0; the npm
console plug-in `@xtarwall/xdefend-console` is 0.1.3. The front door (`xdefend-front` command and the GHCR image) ships
from this release.

- **Canary locations in every library port** (Python, Go, Rust, PHP, Ruby, Java/Kotlin, .NET, as the JavaScript reference;
  the front door has no canary locations yet: its `XDEFEND_CANARY_KEYS` canaries carry none): the
  optional canary `location`, refused at config time (unknown, wrong case, empty, non-string, one sha256 with two
  locations); `decoyLocation` on the decoy_hit event and `decoy.placement` in the AVAD mapper, only for a listed canary
  location; a mint helper (`mint_canaries` / `MintCanaries` / `mintCanaries`, prefix required, real vendor key shapes
  refused, CSPRNG with rejection sampling, the value never stored). Each port replays
  `conformance/canary-location-cases.json`, now advertised for all eight ports. No location = unchanged output. API
  note: Go `Canary` gained a field (a release note: unkeyed literals must name it). Rust `Canary` / `DecoyHit` / `Event`
  gained a field, so existing Rust struct literals stop compiling: the next Rust release is 0.6.0. Rust `mint_canaries`
  is behind the new `mint` feature (off by default; the core still builds for wasm32-unknown-unknown).

- **Canary locations (JavaScript reference).** `createDecoyGuard({ canaries: [{ decoyId, sha256, location }] })`: an
  optional `location` from a closed list (`env_file`, `client_bundle`, `html_comment`, `api_response`, `db_row`,
  `log_line`, `config_repo`, `ci_secret`; `CANARY_LOCATIONS`). An unknown, wrong-case, empty or non-string location,
  or one sha256 given two different locations, is refused at config time, never at request time. The hit
  (`location`), the onEvent event (`decoyLocation`) and `toAvad` (`decoy.placement`, an optional AVAD 0.2 §4.1 field)
  carry it. `mintCanaries(locations, { prefix, idPrefix, length })` mints one distinct value per location and returns the
  values to plant apart from the sha256-only config. No location = unchanged hit, event and AVAD output. The answer
  (401), the contain hooks and the console report are unchanged. JS-only vectors are in
  `conformance/canary-location-cases.json` (`node scripts/gen-canary-location-cases.mjs`, gated
  `requires: ["canaryLocation"]`); `cases.json` and `avad-cases.json` are unchanged. Design:
  `docs/CANARY-LOCATIONS.md`.

- **AVAD 0.2 level 1 in the .NET package** (the last port; the #100 and #102 review fixes from the start). `Avad.ToAvad(Event)`
  (an insertion-ordered `AvadEvent`, `ToJson()`), `Avad.Inert`, `Identity.AvadIdentity` (record `AvadIdentity`),
  `Options.EventIdentity`, and `Event.DecoyKind` (`route`, `canary`, `honey`) / `ReportPath` (cut from the raw target before
  decoding; any failure there gives "/", never the decoded path) / `Identity`. The hook is synchronous and off by default
  (the deny-list stays off): a throw, a Task / ValueTask / IAsyncEnumerable (never awaited or enumerated), or a wrong shape
  gives no identity and one onError; the event is still delivered. `AvadTests` replays `conformance/avad-cases.json` in place.

- **Ruby: a canary given as a Struct or any object with the readers works again (review PR #106).** The location check
  assumed a Hash, so a `Struct.new(:decoyId, :sha256)` canary raised `NoMethodError` when the guard was built. A canary
  is now a Hash (string or symbol keys) or any object answering `decoyId` and `sha256` (`location` read when it answers
  it); anything else is refused at config time with an `ArgumentError` that says so.

- **JS decoy guard: an ENCODED parameter is cut but never re-spelled (review PR #103).** After the `;`/`%3B` cut,
  `client.js` looked the cut path up again through its spelling canonicalisation, so ANY encoded `%3B` parameter combined
  with a re-spelling (`//`, `..`, `%XX`, `%2F`, `\`) was a decoy hit in JS only — for example `/x/..%3Bfoo/admin-old`,
  `//admin-old%3Bx`, `/x/../admin-old%3Bx`, `/%61dmin-old%3Bx`, `/admin-old%2F%3Bx`. The `%3B`-cut path is now looked up
  as it is (case-folded only with `ignoreCase`, so the front door still matches `/ADMIN-OLD%3Bx`), as in the other 7
  ports; those five examples are pinned in `conformance/cases.json` (r0421-r0425). A RAW `;` parameter is still cut and
  then re-spelled in JS, also for a decoy ending in `/` (`//wp-backup/;x`; review PR #107). The other ports were not given the JS
  spelling canonicalisation: it decodes `%2F` and reads `\` as `/`, which can turn a real path into a decoy path on
  stacks where those are literal characters (Express, Go net/http, Rails), so it stays JS and front door only (a raw
  `;` on a re-spelled path, such as `//admin-old;x`, still hits in JS through it).

- **Decoy routes match when asked for with a path parameter, in every port.** `/admin-old;jsessionid=x`,
  `/admin-old%3Bjsessionid=x` (any case, also `%253B`) and `/wp-backup/;x` now reach their decoy: each raw path segment is
  cut at `;` or an encoded one before an exact route lookup (the same cut as `reportPath`; JS also matches its
  other spellings on the raw path, see above). A real file whose name has `;` right after a decoy path now counts as a
  decoy hit (README "Decoys"). Look-alikes such as
  `/admin-old.bak;x`, `/admin-oldx%3Bx` or `/x;y/admin-old` never match. JS: `%3B` was a "reserved escape" in
  `client.js` and did not match; it now does, as everywhere else. New vectors in `conformance/cases.json` (r0410-r0420).

- **AVAD 0.2 level 1 in the PHP, Ruby and Java/Kotlin packages** (as JS, Python, Go and Rust in #100, with that PR's review fixes from
  the start). PHP: `XDefend\Avad::toAvad`, `Identity::avadIdentity`, option `eventIdentity`. Ruby: `XDefend.to_avad`,
  `XDefend.avad_identity`, option `event_identity` / `eventIdentity`. JVM: `Avad.toAvad(Event)`, `Identity.avadIdentity` (record
  `AvadIdentity`), `Options.eventIdentity`, and `Event.decoyKind()` / `reportPath()` / `identity()`. Decoy events gain `decoyKind` (`route`, `canary`;
  PHP and JVM honey reads `honey`); an event whose raw target carries a path parameter gains `reportPath` (cut from the raw
  target; `toAvad` exports it); with `eventIdentity` set, events (not response tripwires) carry `identity`. The hook is
  synchronous and off by default: a throw, a non-array / non-Hash answer (a Generator, Fiber, Thread, Enumerator or
  promise is never run, joined or awaited) or a wrong shape gives no identity and one onError. All three ports replay
  `conformance/avad-cases.json`.

- **AVAD 0.2 level 1 events: no path parameter on the wire, no crash from an async identity hook (PR #100 fix round).**
  - When the raw request target carries a path parameter (`;jsessionid=…`, `%3Btoken=…`, `;token=x%2F…`), every guard
    event (JS, Python, Go, Rust) gets `reportPath` / `report_path` / `ReportPath`, cut from the raw target as the console
    reporter gets it; `toAvad` exports it instead of the decoded `path`, and cuts each segment at `;` and `%3B` too.
    Ordinary events keep their shape. Six new vectors in `conformance/avad-cases.json`.
  - JS: a promise returned by `eventIdentity` is consumed (a rejection no longer becomes an unhandled rejection that
    stops Node); onError is told once and the event goes out without identity. The docs now show the synchronous
    `createHmac` pattern for this hook.
  - Rust: `Event` has three new public fields on this branch (`decoy_kind`, `identity`, `report_path`). Code that builds
    `Event { … }` without `..Default::default()` must add them.

- **The front door is publishable: an npm command and a container image (W8A).** Nothing is published until the next
  tagged release.
  - npm: `@xtarwall/xdefend` now carries the reverse proxy and forward-auth as the `xdefend-front` command
    (`npx -p @xtarwall/xdefend xdefend-front`, `XDEFEND_FRONT_MODE=proxy|auth`, settings by environment variables as
    before). The `files` list adds the eight front-door files it runs and front/README.md; tests, the cloud adapters and
    the Dockerfile stay out. `import "@xtarwall/xdefend"` never loads them, so the library still has no network code.
    New `front/test/package.test.js`: `npm pack`, an offline install of the tarball into an empty folder, then the
    command in block mode in front of a 127.0.0.1 app (health 200, an ordinary request passes, `/.env` and a SQL
    injection probe 403 and never reach the app, clean stop on SIGTERM). Runs in the Front door workflow on Node 20/22/24.
  - Image: front/proxy/Dockerfile moves to `node:24-slim` pinned by its multi-arch digest, removes npm / npx / corepack
    from the image, and adds OCI labels. `scripts/front-image-smoke.sh` is the one smoke test for pull requests and
    releases: user `node`, no package manager, `--read-only --cap-drop ALL --security-opt no-new-privileges`, the
    HEALTHCHECK reports healthy, block-mode answers, blocked requests never reach the app, clean stop.
  - New workflow `release-front-image.yml` (the XWatch image pattern): on a pull request it builds and smokes linux/amd64
    and linux/arm64 on native runners; only on a `vX.Y.Z` tag that matches package.json (never the moving `v1` tag) it
    pushes each platform by digest, smokes that digest, joins them into `ghcr.io/xtarwall/xdefend-front:<version>` and
    `:0`, attests it, and never overwrites a released version.
- **Console reporting + slam in the PHP core (XD039; Composer `xtarwall/xdefend`, needs 0.1.11).** Still no network
  code in `php/src` (a test scans it for sockets, curl and URL reads, and for any use of the console package).
  - `'reporter' => $r` takes an `XDefend\Reporter` (attach / event / trap / tick / pull / drain): each rule match as a
    PII-light array (path from the raw target, every raw or encoded `;params` cut) and answers applied only through
    its `XDefend\Sink` after the reporter verified them, bounded again (mode, console toggles, at most 1,000 blocks
    for 1 s .. a day in their own table, never under the shared store's decoy-block caps, and with `'trap' => ['slam' => true]` the slam list). New: `pull()`, `drain()`, `slam()`,
    `consoleDisabled()`, `local()`. `consoleUrl` / `orgId` / `tripKey` / `fetch` stay refused; `trap.slam` is no
    longer refused.
  - Slam as guard.js and the Go / JVM / Rust / Ruby ports, `conformance/slam-cases.json` replayed whole; folds from a
    V8 case table (`php/resources/case.txt`, `gen-case.mjs`), so `php -n` folds İ and final sigma as JS does. Any
    rule-engine error while a slammed rule covers the request is 403 whatever the toggles; an unbuilt request too.
  - Under a slammed body rule observe mode applies the block-mode body refusals (413 / 415 / 403), also for a body cut
    at maxBody, nested past 10,000 or cyclic, an opaque binary body or part, a short body or no input (new adapter mark
    `bodyUnread`), and when an operator toggle dropped that answer. body.unscanned and response tripwire hits reach
    the reporter too; an identity deny never does.
  - Console state is carried across requests (PHP-FPM / mod_php / CGI) through the shared store (one `console`
    record, merged per field under its lock, with a 7-day life); console blocks have their own table (checked next to
    the decoy blocks, never in a source's record, never using its room; a local block is always exported), and a slam
    keeps its raw path so a reload never decodes it twice. A path slam also covers the front controller
    (`/index.php/admin`, dot segments and `%2e%2e` resolved first, the rest after every `*.php` segment). The shared
    store refuses a record over 256 KB instead of storing one that reads back empty. Without a store there `onError`
    is told once.
  - New Composer package **`xtarwall/xdefend-console` 0.1.0** (php/console, needs `xtarwall/xdefend` >= 0.1.11 and
    ext-curl; not on Packagist yet): `XDefend\Console\Reporter` and `DecoyReporter`, sent at shutdown after the
    response within one deadline; no proxy, no redirect, http/https only, identity encoding, 1 MB cut; reserved pull
    slot; pull gate, watermarks, coalescing windows, retries (same event id) and drop counts in the shared store under
    its lock, so PHP-FPM never pulls or POSTs on every request (a store that fails or a pull record that cannot be
    read means no pull and no answer applied, never a pull per request). The event and decoy records stay under
    their byte budget (each network a byte share as well as a row share; the decoy retry queue counted in bytes;
    decoyId cut at 128). CI checks the console's declared core floor.

- **Console reporting + slam in the Ruby core (XD038; gem `xdefend`, needs 0.1.11).** Still no network code in the gem
  (a test scans `lib/` and what `require "xdefend"` loads).
  - `reporter:` takes an object with attach / event / tick / pull / drain (optional trap): it gets each rule match as a
    PII-light Hash (path from the raw target, every `;params` cut; a target rebuilt from PATH_INFO without REQUEST_URI
    is cut at its first `;`) and applies only answers it verified through its sink (mode, console toggles, at most 1,000
    blocks for 1 s .. a day, and with `trap: { slam: true }` the slam list). New: `pull`, `drain`, `slam`,
    `console_disabled`; `local` is false with a reporter. `console_url` / `org_id` / `trip_key` on the guard are refused.
  - Slam as guard.js and the Go / JVM / Rust ports: readings R1/R2 plus both raw `;params` readings, folds F1
    (JS toLowerCase, İ and final sigma) / F2 / F3, EXACT path + method (HEAD hits a GET slam), a slammed rule forced in
    observe mode, unreadable targets refused while a slam is active, `rule_slammed` once per id, trap events one per
    (kind, source, slam) a minute, drops told once a second. `conformance/slam-cases.json` is replayed whole.
  - Under a slammed body rule observe mode applies the block-mode body refusals (413 / 415 / 403), also for a body cut
    at max_body, too deep or cyclic, an opaque binary body or multipart part, a read error, a body already consumed or
    shorter than its Content-Length, and when an operator toggle dropped that answer. body.unscanned and response
    tripwire hits (rule `response.tripwire`) reach the reporter too; an identity deny never does.
- **New gem `xdefend-console` 0.1.0 (ruby/console, XD038): the console plug-in for the Ruby guard, the only XDefend for
  Ruby code that talks to the network.** Depends on `xdefend` >= 0.1.11 (publish the core first; CI checks the
  console's core dependency is not older than ruby/lib/xdefend/version.rb).
  - `XDefend::Console::Reporter`: signed events / pulls / trap events, answers applied only when the one signature
    header verifies over the exact body (constant time), inside +-300 s, at most 1 MB declared and actual, for our org;
    per-field watermarks and one early re-pull; coalescing per (rule, action, guard source key) with the two-tier share
    (5,000 / 312 per /24|/48 / 500 per /16|/32); max_in_flight - 1 slots for events and trap events in one FIFO with
    hand-off, the pull on its own thread and slot (tested with a stalled event transport); one batch per entry, retries
    keep the event id; drops told once a second off the request path.
  - `XDefend::Console::DecoyReporter`: windows 5,000 / 312 / 500, outstanding 256 / 16 / 25 + 16 quiet slots,
    uncoalesced touches 2/s per network (burst 4), 50/s in all, 10/s quiet reserve; 4 retries within 20 s.
  - Net::HTTP with no proxy, no redirects, Accept-Encoding identity and ONE deadline over the whole call incl. the body
    (a watchdog closes the socket; loopback trickle test). A forked child starts with fresh locks and empty queues.

- **Console reporting + slam in the Rust core (XD037; crate `xdefend`, needs 0.6.0: new public fields on `Options` and
  `Trap`).** Still no network code in the crate (a test scans `src/` and the dependencies).
  - `Options::reporter` takes a `Reporter` (attach / event / tick / pull / drain, optional trap): it gets each rule
    match as a PII-light `ReportInfo` (path from the raw target, every `;params` cut) and applies only answers it
    verified through its `Sink` (mode, console toggles, at most 1,000 blocks for 1 s .. a day, and with `Trap::slam`
    the slam list). New: `XDefend::pull`, `drain`, `slam`, `console_disabled`, `local`; `canon_path`, `slam_path`.
  - Slam as guard.js and the Go / JVM / .NET ports: readings R1/R2 of the decoded path plus both raw `;params`
    readings, folds F1 (JS toLowerCase, İ and final sigma) / F2 / F3, EXACT path + method (HEAD hits a GET slam), a
    slammed rule forced in observe mode, unreadable targets (raw `#`, path or query past the cap, absolute form read
    two ways) refused while a slam is active; `rule_slammed` once per id; trap events one per (kind, source, slam) a
    minute with a count, drops told once a second. `conformance/slam-cases.json` is replayed whole.
  - Under a slammed body rule (money.negative-amount, ssrf.metadata-host) observe mode applies the block-mode body
    refusals: a body cut at max_body or too deep to stringify (403 body.unscanned), too large (413), an encoding
    (415), and an opaque binary body, a read error, a declared body that gave no bytes or one shorter than its
    Content-Length, also when an operator toggle dropped that answer. body.unscanned (strict uploads) and response
    tripwire hits (rule `response.tripwire`) reach the reporter too; an identity deny never does.
  - Also public for the console plug-in: `JsValue::parse` / `JsValue::stringify` (JS JSON.parse / JSON.stringify) and
    `report_path` (the reported path from a raw target).
- **New crate `xdefend-console` 0.1.0 (rust/console, XD037B): the console plug-in for the Rust guard, the only XDefend
  for Rust code that talks to the network.** Depends on the core with the `Reporter` API (publish `xdefend` 0.6.0
  first; CI checks the console's core dependency is not older than rust/Cargo.toml).
  - `ConsoleReporter` (`Options::reporter`): signed events / pulls / trap events (HMAC-SHA256 with the key derived from
    the trip key), answers applied only when the one signature header verifies over the exact body, inside +-300 s,
    at most 1 MB declared and actual, for our org; per-field watermarks (mode, disable, block + blockSeconds, slam) and
    one early re-pull after a stale pull answer; coalescing per (rule, action, guard source key) with the two-tier
    share (5,000 / 312 per /24|/48 / 500 per /16|/32); max_in_flight - 1 slots for events and trap events in one FIFO
    with slot hand-off and the last slot kept for the pull; one batch per entry in flight; retries (2/4/8 s; traps
    1/2/4 s) keep the event id; drops told to on_error once a second off the request thread.
  - `DecoyReporter`: one signed touch report (raw trip key, path from the raw target without query or `;params`) per
    (decoy, source key) window; outstanding 256 / 16 per /24|/48 / 25 per /16|/32 with the last 16 slots for a quiet
    network; uncoalesced touches rate-bounded (2/s burst 4 per network, 50/s in all, 10/s quiet reserve); at most 4
    retries within 20 s (Retry-After honoured, jitter), at most 100 waiting.
  - `HttpTransport` (ureq + rustls, builds on Rust 1.80): no environment proxy, no redirect followed, one deadline over
    the whole exchange including the answer body (a trickling body is cut off; loopback test), at most 1 MB + 1 byte
    read. Your own `Transport` can replace it.

- **Path parameters read from the raw target (XD035; JavaScript, Python and Go, parity with the JVM fixes of PR #92).**
  - Slam: a request is also read from its RAW path with each segment's `;params` cut before percent-decoding (a raw
    `;` or an encoded `%3B` / `%3b`, also nested `%253B`; only a raw `/` ends a segment), so `/admin;%2Fx` reaches a
    slam on `/admin` as a servlet container routes it (it used to read `/admin/x`). A slam only ever denies more.
    New conformance case `raw-params-encoded-slash` in `conformance/slam-cases.json`.
  - Reported paths (reporter events, trap events, response tripwire events, decoy touches) are built from the raw
    target: query and fragment cut, capped, `;params` cut per raw segment (incl. encoded `;`), decoded, decoded `;`
    cut. A `jsessionid` or a token inside a parameter is never sent: `/a;token=x%2FS3CR3T/.env` is reported as
    `/a/.env`. The local `onEvent` / `on_event` feed is unchanged (the decoded request path).
  - Slam, a second raw reading (XD035B): each raw segment cut at a literal `;` only (an encoded `%3B` stays in the
    segment), decoded once, then read with dots resolved while a decoded `;` is kept, and unioned with the other
    readings. `/api/x/..%3B/../../admin;%2Fx` now reaches a slam on `/api/admin`, and `/a%3Bb%2F..%2Fadmin;%2Fx` one on
    `/admin` (JavaScript, Python, Go; conformance cases `raw-params-literal-dots`, `raw-params-literal-encoded-dots`).
    Reported paths keep the broader cut.
  - Python: when the server gives no raw target (WSGI without `RAW_URI` / `REQUEST_URI`, ASGI without `raw_path`, the
    tripwire's fallback info, Django under such a server) the adapter rebuilds the url from the already-decoded path
    and marks it (`info["url_decoded"]`); reported paths and decoy touch paths then cut everything from the first `;`
    (an encoded `/` inside a parameter is already a `/` there), so `/a;token=x%2FS3CR3T/.env` is reported as `/a`, never
    `/a/S3CR3T/.env`. gunicorn (`RAW_URI`) and uvicorn (`raw_path`) give the raw target, as before.
- **Opaque plain bodies under a slammed body rule (Go, Python).** A declared binary body of opaque bytes (for example
  `application/octet-stream` with control bytes, which sniffs as neither JSON nor text) counts as unread under a slammed
  body-reading rule (403), as an opaque multipart part already did and as the JVM does. Without a slam nothing changes
  (still never inspected, never size-limited, and never a strict-uploads refusal).
- **A plain body that could not be read counts as unread under a slammed body rule (Python WSGI and Django).** A body
  read that raised, or a reader that got nothing while the request declares a body (`Content-Length` over 0 or any
  `Transfer-Encoding`, for example a chunked body without `wsgi.input_terminated`, or a POST an earlier Django
  middleware already read), is marked unscanned, so a slammed body-reading rule refuses it (403). Without a slam
  nothing changes.
- **A declared multipart body that gives no bytes counts as unread under a slammed body rule (XD035C; Python, Go).**
  When an earlier layer already consumed the stream (a Django middleware above XDefend that read `request.POST`, a WSGI
  layer that drained `wsgi.input`, an outer ASGI middleware that hands on an empty final message, a Go handler that ran
  `r.ParseMultipartForm` or `io.ReadAll(r.Body)` before `g.Middleware`), the guard scans zero bytes of a body the
  request declares (`Content-Length` over 0, any `Transfer-Encoding`; in Go a `ContentLength` other than 0, so HTTP/2's
  unknown length too, or `r.MultipartForm` already set); it is now marked unscanned (plain bodies too, in ASGI and Go), so a slammed body-reading rule refuses it (403) instead of
  passing the view the cached parse. Django: when `request.POST` / `FILES` (or the raw stream) was read first the body
  is not re-read; when `request.body` was read first, the bytes Django kept are scanned. Without a slam nothing
  changes. The JavaScript Express guard already marks a body no parser consumed (`req.body` undefined) as unread, and
  the front adapters read the raw request themselves.
- **A form parsed before the guard, or a body shorter than its declared length, counts as unread under a slammed body
  rule (XD035D; Go, Python).** Go: when an outer handler already parsed the form the app reads (`r.MultipartForm` set,
  or `r.PostForm` set on an `application/x-www-form-urlencoded` body) the guard would scan only the bytes left behind
  (a trailing second multipart past the parser's buffer), so the body is now marked unscanned; also when a body read
  to its end gives fewer bytes than a known `ContentLength` (an outer handler read the first part). An outer
  `r.ParseForm` on any body that is not urlencoded, or `r.FormValue` on one that is neither urlencoded nor multipart
  (a JSON body behind a method-override middleware, say), reads nothing and only sets an empty `PostForm`, so such a
  body is still scanned as before. Python WSGI / Django: a multipart stream that ends before its `CONTENT_LENGTH` is
  unscanned too (plain bodies already counted a short read as not whole). Without a slam nothing changes,
  `StrictUploads` alone included.
- **Decoy touches sent without a window are rate-bounded, and the last outstanding slots wait for quiet networks
  (XD035D; console.js, `xdefend-console`).** A touch sent uncoalesced because the window table (or its network's share)
  is full now takes a token: 2 a second per IPv4 /24 | IPv6 /48 (burst 4) and 50 a second in all (burst 50); once the
  global bucket is empty, 10 a second (burst 10) are kept for a quiet network's first touch (no window, none open, no
  recent uncoalesced touch). Past that it is dropped and counted (`onError` once a second: "too many uncoalesced
  reports [from one network]"). The last 16 of the 256 outstanding slots take only a touch from a network with none
  open, so a flood of /32s cannot take every slot from a quiet network.
- **Decoy reporters coalesce and share (console.js, `xdefend-console` for Python).** Repeats of one (decoy, source key)
  within `coalesceMs` / `coalesce_ms` (default 5000, 0 = every touch) are not sent again; at most 5,000 pairs in that
  window, 312 per IPv4 /24 or IPv6 /48 and 500 per /16 or /32 (XD035C: past that the touch is sent without coalescing,
  so a flood of sources cannot hide a new source's first touch; XD035D bounds the rate of such touches, see above); at most 16 reports outstanding per /24 | /48 and 25 per
  /16 | /32 within the 256 total (also with coalescing off); a non-IP source is never coalesced with another; a report
  that got no answer frees its pair. **Suppression is by design:** a repeated touch of the same decoy by the same source
  inside the window is not reported again (the console already has it, and the source is blocked locally either way).
  Touches dropped at a cap reach `onError` at most once a second with a count, never from inside `trip()` (the request
  path); the old per-touch `onError` on the outstanding and retry-wait caps is gone.
- **New package `Xtarwall.XDefend.Console` 0.1.0 (dotnet/src/Xtarwall.XDefend.Console, XD036 part 2): the console
  plug-in for the .NET guard, the only XDefend code for .NET that talks to the network.** Needs the core with the
  `IReporter` API (the .NET core is now 0.1.11 in the tree; publish `Xtarwall.XDefend` 0.1.11 first. CI fails when the core version is
  below the console's floor or the packed console nupkg depends on an older core).
  - `ConsoleReporter` (`Options.Reporter`): signed events / pulls / trap events, answers applied only when the one
    signature header verifies over the exact body, inside +-300 s, at most 1 MB declared and read, for our org;
    per-field watermarks and one early re-pull; coalescing per (rule, action, guard source key) with the two-tier share
    (5,000 / 312 / 500); MaxInFlight - 1 slots for events and trap events in one FIFO with slot hand-off and the last
    slot kept for the pull (async sends: a stalled event POST never delays the pull; test); one batch per entry; retries
    keep the event id; drops told once a second off the request path. A trap event's ref is JSON null when no one slam
    proved it, and an empty path is left out (as console.js).
  - `DecoyReporter`: raw-trip-key signed touch reports, path from the raw target without query or `;params` (a decoded
    `decoy_hit` path is cut at its first ';'); windows 5,000 / 312 / 500, outstanding 256 / 16 / 25 with 16 quiet slots,
    uncoalesced touches rate-bounded (2/s burst 4, 50/s, 10/s quiet reserve), 4 retries within 20 s.
  - `HttpTransport`: `UseProxy = false`, `AllowAutoRedirect = false`, one deadline over the whole exchange including
    the answer body (loopback trickle test), at most 1 MB + 1 byte read.
- **.NET core fixes (XD036 review):** `XDefend.ReportPath(target)` is public (decoy touch paths); a declared plain or
  multipart body that gave no bytes (an outer layer consumed the stream) or ended short of its Content-Length counts as
  unread under a slammed body rule (403, as Go and Python); a one-element list in a console number reads as JS
  `Number([x])` (`[true]` is NaN, `[[5]]` is 5).
- **.NET: console reporting and slam in the core (XD036, part 1).** `Xtarwall.XDefend` gains `IReporter`
  (`Attach` / `Event` / `Tick` / `Pull` / `Drain`, optional `ITrapReporter.Trap`), `ReporterSink`, `ReportInfo`,
  `TrapInfo`, `Options.Reporter`, `Trap.Slam` and `Trap.CaseSensitivePaths`, and applies verified console answers as
  the JVM / Go / JS guards do: mode (never block with AllowBlock false), console toggles only, at most 1,000 blocks for
  consoleBlockSeconds (JS `Number()` for the value), and the slam list (parse bounds, every reading and fold; F1 is JS
  `toLowerCase` written out, with İ to i + U+0307 and the final sigma, because .NET's `ToLowerInvariant` has neither,
  and F2/F3 use the Unicode simple mapping for İ / ı, which .NET's invariant casing leaves unchanged), unreadable-target
  and absolute-form refusals, a slam method limits its rule, observe-mode body refusals under a slammed body-reading rule
  (a cut or unreadable body, a body left unread by a disabled body.* toggle, an opaque binary body or multipart part, a
  part-way read failure), `slam_ineffective` once per slam, trap events coalesced one per (kind, source, slam) a minute
  with drops told once a second. Paths sent to the reporter are built from the raw target with `;params` cut before
  decoding (raw or encoded `;`). A response tripwire hit is reported as rule `response.tripwire`. With a reporter,
  `body.unscanned` reaches it once per request even with no `OnEvent` sink. `Js.fromJava` stops at a too-deep stack
  (a deep or cyclic parsed body is read as unreadable, never a crash). Still no network code: a test asserts the core
  references no networking assembly and names no networking type. `conformance/slam-cases.json` is replayed whole.
- **JVM: console reporting and slam in the core (XD034, part 1).** `com.xtarwall:xdefend` gains the `Reporter` interface
  (`attach` / `event` / `tick` / `pull` / `drain`, optional `TrapReporter.trap`), `Options.reporter`, `Trap.slam` and
  `Trap.caseSensitivePaths`, and applies verified console answers exactly as guard.js / go/reporter.go do: mode (never
  block with allowBlock false), console toggles only, at most 1,000 blocks for consoleBlockSeconds, and the slam list
  (parse bounds, every reading and fold with JS-identical lower case incl. İ and final sigma, unreadable-target
  refusals, a slam method limits its rule, observe-mode body refusals under a slammed body-reading rule incl. a body
  the adapter left unread or an opaque multipart part, `slam_ineffective` once per slam, trap events coalesced with
  drops told once a second). Still no network code: a test asserts the core never imports the console plug-in and
  opens no sockets. `conformance/slam-cases.json` is replayed whole (116 slam paths, 104 decisions). A slam also reads
  every decoded path view and the raw path with `;params` cut before decoding (`/admin;%2Fx` hits a `/admin` slam);
  paths sent to the reporter drop `;params`; an opaque binary body is unread under a slammed body-reading rule. A slam
  also reads the raw path with each raw segment cut at a raw or encoded `;` (`%3B` in any case, nested `%253B`) before
  decoding (`/admin%3B%2Fx` hits a `/admin` slam, as guard.js), and the paths sent to the reporter are cut the same way
  (`/a%3Btoken=x%2FS3CR3T/.env` is sent as `/a/.env`).
- **JVM: the `xdefend-console` artifact (XD034, part 2).** New Maven artifact `com.xtarwall:xdefend-console`
  (`jvm/console/`, depends on `com.xtarwall:xdefend`; JDK `java.net.http` only, no proxy, no redirects): signed events,
  pulls and trap events; answers verified exactly as console.js / go/console (one signature header, ±300 s, 1 MB declared
  and actual, HMAC over the exact body in constant time, own bounded JSON, org check) with per-field watermarks and one
  early re-pull; coalescing on the guard source key with the two-tier network share (312 per /24 or /48, 500 per /16
  or /32), maxInFlight-1 event slots plus a reserved pull slot, FIFO slot hand-off, one batch per entry in flight,
  retries keep the event id, drops told once a second; one deadline over the whole exchange incl. the body (a console
  that stalls the body after its headers fails the POST at the timeout and frees the slot); `DecoyReporter` for decoy
  touches (repeats of one decoy and source coalesce within `coalesceMs`, the same two-tier network share, one IPv4 /24 or
  IPv6 /48 holds at most 1/16 of the 256 outstanding and 100 waiting-to-retry reports and one /16 or /32 at most 1/10, at
  any `coalesceMs`; a non-IP source is keyed on its own fields, never coalesced with another; drops counted under the
  lock and told once a second from its own thread; the touch's path is cut at the first `;`). Paths sent to the console are built from the RAW
  target: `;params` are cut per raw segment before decoding, so an encoded `/` inside a param never leaks. Tests with a
  fake transport and one loopback server; built and tested in the CI jvm job. **Publish order:** the core `xdefend` release that
  carries the `Reporter` interface (0.1.11; 0.1.10 on Maven Central has none) first, then `xdefend-console`, whose pom
  names that core (`xdefend.version` 0.1.11; CI fails when it is older than `jvm/pom.xml`'s version).

## 0.1.10 (26 December 2026)

The JavaScript package `@xtarwall/xdefend` (npm, JSR) and the Python, JVM, .NET and Ruby packages move to 0.1.10; Go is
tagged `go/v0.1.10` (the `go/console` package is in the same module) and the PHP split `v0.1.10`. The Rust crate moves to
**0.5.0**: the contain hooks and tarpit added public fields (`Decision::tarpit`, `Options::contain` / `Options::trap`,
`DecoyHit::basic`), so code that builds these structs with a struct literal or destructures them exhaustively must add
them. New on PyPI: `xdefend-console` 0.1.0, the Python console plug-in, which needs `xdefend>=0.1.10` (published after the
core). The JavaScript console plug-in `@xtarwall/xdefend-console` stays 0.1.2 on npm in this release: its console.js
changes below ship with its next version.

- **Console reporters: caps, pull priority and parity (XD032), in JavaScript, Python and Go.**
  - Two-tier network share in every port: at most 312 waiting sources per IPv4 /24 or IPv6 /48 AND 500 per IPv4 /16
    or IPv6 /32 (both counts kept on the entry), so many /48s of one /32 cannot fill the 5,000-source table; every
    non-IP source is one bucket (Go now counts it like Python).
  - Pull priority in every port: the one pull keeps its own slot (events and trap events share `maxInFlight - 1`), so
    a queue full of events or trap events on a slow console never delays a policy update; with `maxInFlight` 1 the
    pull takes the head of the queue. Total POSTs in flight stay within `maxInFlight`.
  - Event retries keep their event id, count and time (a send that timed out but landed is counted once; matches that
    came in meanwhile go in the next event), and the retry count resets after the console answers, in every port.
  - console.js and Python now match Go's queue: one FIFO with a slot hand-off when the in-flight cap is full (in
    console.js no timer re-arm: with `coalesceMs` 0 and a slow console the old console.js re-armed a zero timer without
    pause; Python never busy-looped there and moved to the same FIFO for parity), trap events and
    pulls inside the cap and started off the request path, and events dropped at a cap reported to `onError` at most
    once a second with a count (never on the request path). The guards' trap-source table (guard.js, Python guard.py)
    reports its drops at most once a second with a count too, as Go's does.
  - console.js follow-ups from the Python port: coalescing on the guard's source key (IPv6 by /64, IPv4-mapped as
    IPv4; `sourceKeys` copied so the plug-in keeps no runtime dependency, a test holds it equal to the core's), newest
    answer only (the compare, the record and the apply run in one synchronous step after the async signature check, so
    an older answer that finishes later is ignored), source strings cut in events and decoy touches (64/8/512/16/512),
    and at most 256 decoy touches outstanding (queued, in flight or retrying, counted from the call).
  - CI now runs the console plug-in's tests (`console/`, against this checkout's guard) on Node 20, 22 and 24.
  - (XD032B) One batch of an entry in flight at a time, in every port: with `coalesceMs` shorter than the console's
    answer time two batches of one source could be in flight, and when both failed the second overwrote the first's
    retry, losing its count silently. Now flush and schedule wait for the batch in flight (claimed in the step that took
    it, ended with its retry bookkeeping in one locked step in Go and Python), and its completion schedules again.
  - (XD032B) Newest answer only is now per field, in every port: mode, toggles, the block list (with its seconds) and
    the slam list each keep the signed time of the newest answer that carried them, so an event answer carrying only a
    block list never makes a later-arriving, earlier-signed pull lose its mode or slam list. A pull answer with a field
    dropped as older asks for one early re-pull (1 s; once per pull cycle, never chained).
  - (XD032B, console.js on Cloudflare Workers) `event()`, `trap()` and `tick()` return the work they started, the slot
    hand-off to the next queued report included, so `waitUntil` holds it; a queued report's promise settles when it is
    sent or dropped (it resolved at once before). Each in-flight slot is a lease: a POST whose promise never settles (a
    request context that ended, a fetch that ignores its signal) loses its slot after `timeoutMs` + 1 s, the slot goes
    to the head of the queue and the lost send is retried with its event id. A coalescing timer overdue by more than
    that never fired (a frozen isolate): the next event of that source flushes it within its own call, and `tick()` and
    a full source table sweep such entries (at most once a second), so they cannot hold their place forever.
  - (XD032C, console.js on Cloudflare Workers, REVIEW-XD-PR90 findings 1-4) A timer armed in a request that ended may
    never fire; the reporter no longer leaks or stalls on one:
    - it keeps no promise of its own timers (the old background set held one never-settling promise per closed source,
      about 370 B each, until the isolate hit its memory limit); a dead entry timer is cleared and its promise settled,
      and a closed entry drops its timer and promises;
    - `drain(timeoutMs = 5000)` watches the reporter's state instead of awaiting promises, runs the sweep while it
      waits, and resolves `true` when idle or `false` at its deadline (it could hang forever on a dead timer or a POST
      that never settles), as Python's and Go's `drain` take a timeout;
    - a trap event's retry is kept as data with its due time: a live timer sends it, and when that timer died the next
      `trap()`, `tick()` or full-table sweep does, so 256 dead retries no longer hold the trap cap (every later trap
      event was dropped); a full trap cap sweeps first;
    - the drop report's due time is kept and each drop re-arms its timer for that time from its own call; a drop or
      sweep at or past the due time reports the count (drops after one dead timer never reached `onError` again);
    - a pull or event answer that applies a slam returns the `rule_slammed` trap events it started (guard.js
      `applyConsole`), and the call's promise holds them, so `waitUntil` keeps them;
    - a fractional `maxInFlight` rounds down (1.5 = 1, the pull shares the one slot), as Python does.
- **Unread bodies, REVIEW-AUTO-XD031 items 13-15.** Express: an HTTP/2 request (no Content-Length or Transfer-Encoding)
  whose stream did not end with its headers carries a body, so one no parser consumed is unread under a slammed body
  rule. Python and Go: a multipart part the scanner could not inspect (opaque binary; in Python also a body read that
  failed part way, in Go a read error) is kept apart from `strict_uploads` / `StrictUploads` and the `body.unscanned`
  toggle, so a slammed body-reading rule refuses it (403) with strict uploads off or `body.unscanned` disabled, also
  when it is the only part; without a slam nothing changes. Go: the unreachable `"unscanned"` toggle check is removed.
- **Contain fixes before 0.1.10 (XDefend 0.1.10 list items 1, 9 MEDIUM and 12), in .NET, PHP and Python.** .NET:
  `XDefendMiddleware` no longer holds the inspection (the multipart body spool, a temporary file past 1 MiB, and the
  head / replay views) during a tarpit wait; it takes the tarpit flag and the source, releases the inspection, then
  waits and writes the answer, as the JVM and Rust ports do. PHP: the pool-wide in-flight rotate claim (APCu) now
  carries a random owner token (`SharedState::claim($name, $ttl, $owner)` / `release($name, $owner)`), so a worker whose
  rotate hook ran past `ROTATING_TTL` (600 s) never frees the claim another worker took since; an unowned claim is
  released by name as before. Python: `Tarpit` and `Contain` get fresh locks and in-flight counts (tarpit waits, the
  sources waiting, running hook slots) in a forked child (`os.register_at_fork`, as the guard and decoy locks already
  do), so a lock or slot held by a thread at a gunicorn / uwsgi preload fork never stalls contain in the child; dedupe
  entries, rotated keys and in-flight rotate holds stay as the parent left them.

- **Slam fix round 4 (review of PR #89), in JavaScript, Python and Go.** The built-in Worker (`workerInspectBody` on)
  now marks a body still content-encoded (anything but `identity`), in a charset other than UTF-8 / ASCII, with two
  charset parameters or with two Content-Type values as unread, so a slammed body-reading rule refuses a gzip or
  UTF-16 JSON body (403) instead of reading it as junk UTF-8; it reads at most `maxBody` + 1 bytes and drops NULs as
  front/shared.js `bodyText` does. The checks are front/shared.js `bodyText`'s (front/ is not in the published package,
  so the library keeps its own copy; a test holds the two in step). Express: a request with a body (Content-Length > 0
  or Transfer-Encoding) that no parser consumed (`req.body` undefined, as in Express 5 or with the guard mounted
  before the parser, or Express 4's empty `{}` with no `req._body` and the stream not ended) is marked unread, so a
  slammed body-reading rule refuses it. Python and Go: a body the adapter did not read whole (past the read cap, a
  content encoding, an unscanned part, or read the wrong way) is refused (403) under a slammed body-reading rule even
  when the operator disabled `body.too-large`, `body.encoding`, `body.unscanned` or `body.uninspectable`, as the JS
  front door does. All three: with body inspection off (the built-in Worker's default, `inspectBody: false`,
  `inspect_body=False`, `InspectBody: Bool(false)`, a front adapter with its inspection off) a slam on a body-reading
  rule cannot see request bodies; the guard now tells `onError` / `on_error` / `OnError` once per slam
  (`slam_ineffective: body inspection off ...`) when such a slam covers a request that carries a body, and never
  refuses every body for it. front/shared.js `decideViews`' slammed-rules-only pass no longer runs the reporter tick,
  the decoy check or the identity deny-list again (one `identity_denied` event per request).

- **Slam fix round 3 (XD031 review items 5-9), in JavaScript, Python and Go, with new `conformance/slam-cases.json`
  cases.** (HIGH) A body the guard cannot read as text now counts as unread, so a slammed body-reading rule refuses it
  (403, rule `body.unscanned`) instead of reading an empty body: a parsed body that cannot be written as JSON (a cycle,
  nesting deeper than the stack, a `BigInt`, a throwing `toJSON`; in Python a cycle, whole adapter views
  included; in Go a value `encoding/json` refuses: a cycle, a channel, a func) and, in JavaScript and
  Python, raw bytes (`Buffer`, any typed array, `DataView`, `ArrayBuffer`; `bytes`, `bytearray`, `memoryview`). Go reads
  `[]byte` as text, as before. Python's `js_number` writes an integer past the double range as `null`, as JSON.stringify
  writes Infinity. (HIGH) front/: every adapter now passes `info.bodyTruncated` to the guard (set by `bodyGate`, which
  every adapter calls before `decideViews`) when the rules will not read the body whole: past `maxBody` (its own flag,
  `bodyText(...).cut`, so a duplicate header recorded first cannot mask it), still content-encoded, a charset the
  runtime cannot decode, or two Content-Type values. Under a slammed body-reading rule the guard refuses such a body in
  any mode (403; the front door's own 413 / 415 still answer it in block mode unless the operator opted out), so a
  gzip or UTF-7 body no longer passes a slam in observe mode. (HIGH) front/: `decideViews` no longer stops at an
  observe-only match of another rule while slammed rules cover the request: the views not read yet are tried against
  the slammed rules only (403 if one matches; the observe match is not decided or reported again). Python and Go try
  the slammed rules on every view first already. A slammed RULE now also refuses an absolute-form target read two ways
  (empty authority, `\` in the authority, WHATWG and raw paths differ), as a path slam does
  (`abs-empty-authority-rule-slam` is now 403). The built-in Worker (`guard.worker`, `workerInspectBody` on) marks a
  body it did not read whole (not JSON, a Content-Length past `maxBody`, text past `maxBody`, a broken stream), so a
  slammed body-reading rule refuses it rather than wave it on.
- **Slam fix round (XD031 review items 1-4), in JavaScript, Python and Go, with new `conformance/slam-cases.json`
  cases.** (HIGH) A slammed body-reading rule's forced body refusal in observe mode now applies even when another,
  observe-only rule matched the same request (for example a query or path hitting an unrelated rule): the request gets
  the refusal (403 for an unscanned / uninspectable body; Python and Go keep 413 / 415 for too large / encoding), the
  matched rule stays the decision's rule and is reported once, as observed. A body cut at `maxBody` (16,384 UTF-16
  units by default; a body handed to `decide` whole, never an adapter's views, which are read whole) under a slammed
  body-reading rule is refused in any mode, strict uploads or not (403, rule `body.unscanned`, or the other rule that
  matched); `requestContext` now reports `truncated`. A slammed rule never reads a cut query: while one covers the
  request, a raw query past the 8,192-character cap is refused (403, `slam_blocked`, `ref` null). While a path slam is
  active, an absolute-form target read two ways is refused the same way: an empty authority (`http:///admin`, which the
  WHATWG parser reads as host `admin`, path `/`), a `\` in the authority, or a WHATWG path that differs from the raw
  text after the authority (both read percent-decoded and canonicalised, so `http://h/x/../admin` still matches
  normally). front/: `decideViews` refuses an unscanned body held back from the view loop when a view matched another
  rule observe-only under a slammed body-reading rule (front reaches slam only through `guardOptions` with a reporter
  and `trap`), deciding and reporting the match once.
- **Slam hardening in every port with slam (JavaScript, Python, Go), recorded in `conformance/slam-cases.json`.** The
  reported canonical form (`slamPath` / `slam_path` / `SlamPath`) is unchanged; the DENY comparison is now a superset,
  so an app that routes a path another plausible way cannot slip past a slam: a request is denied when any of its
  readings (`;params` stripped before dots resolve, as before, or kept while they resolve: `/a/..;/../b` and `/a/;/../b`
  now reach a slam on `/a/b`) equals the slam's path under any fold (JS `toLowerCase`; each character lowercased on its
  own, as Go's `strings.ToLower`; each character upper- then lowercased, as `EqualFold` equates). Four old decision
  cases now deny (`dotted-i-request`, `dotted-i-slam`, `final-sigma-not-medial`, `medial-sigma-not-final`); none that
  denied lets through. While any slam is active, a raw `#` in the target or a raw path past the 4,096-character
  cap is refused (403, a `slam_blocked` trap event with `ref` null) instead of being matched on a cut path. An entry's
  method now holds for its rule (a rule slam forces the rule only for that method; an entry with a path and a rule
  denies only when path, method and rule all match, no longer as two wider slams). A slammed body-reading rule
  (`ssrf.metadata-host`, `money.negative-amount`) applies block mode's body refusals in observe mode (too large 413,
  encoding 415, uninspectable 403, strict-uploads unscanned 403; each only when that refusal is switched on). Python's
  `slam_path` now refuses exactly JS `\s` (U+FEFF too; no longer U+001C..U+001F or U+0085) and counts UTF-16 units;
  Go's slam regexps use the JS whitespace class (RE2 `\s` is ASCII only).
- **Go: console reporting and slam (opt-in), as in JavaScript and Python (roadmap p23, part 2).** A new sub-package
  `github.com/xtarwall/xdefend/go/console` in the same module (standard library only) is the only Go code that talks to
  the network: `console.New` (signed events to `/api/defend/event`, signed pulls to `/api/defend/pull`, slam trap events
  to `/api/defend/trap`) with the JS fields, header, key derivation (`dh-defend-v1`), 300-second window, 1 MB answer
  cap, constant-time HMAC over the exact body bytes, org check, and a verified answer older than the newest one applied
  ignored; goroutines with timeouts, at most 16 in flight, coalescing on the guard's source key (at most 5,000 sources,
  312 per IPv4 /24 or IPv6 /48), at most 256 trap events outstanding, 3 retries, an `http.Client` with no environment
  proxy and no redirect followed. The guard (still no network code; `nonet_test.go` unchanged) gains the
  `xdefend.Reporter` interface (+ optional `xdefend.TrapReporter`), `Options.Reporter`, verified answers applied
  race-clean (mode, console toggles, at most 1,000 blocks, the slam list), `Trap.Slam` / `Trap.CaseSensitivePaths`
  (exact canonical path + method, `HEAD` as `GET`, a slammed rule forces its 403 in observe mode, never with
  `AllowBlock` false, `[]` clears), `slam_blocked` `OnEvent` events, `rule_slammed` / `slam_blocked` trap events (one a
  minute per source and slam), `g.Pull()`, `g.Drain()`, `g.Slam()`, `g.ConsoleDisabled()`, `xdefend.CanonPath`,
  `xdefend.SlamPath`. Response tripwire hits and `body.unscanned` refusals are reported too; an identity deny never is;
  the hint line is not printed with a reporter. Replays `conformance/slam-cases.json`. Decoy touches are not reported
  from Go yet.
- **Go console and slam, review round on the same PR:** with `CoalesceMs` 0 and every in-flight slot taken, waiting
  events no longer re-arm a zero timer in a loop (one CPU core and the request-path lock): they wait in one FIFO and a
  finishing POST hands its slot to the oldest; a first send that fails keeps its 2 s backoff with `CoalesceMs` 0 too;
  trap events and pulls now hold the same `MaxInFlight` slots as events, so at most `MaxInFlight` replies (1 MB each)
  are buffered at once; dropped events (too many sources, one network's share, too many trap events) reach `OnError`
  once a second with a count, never once per request on the request goroutine; the guard reports block-table refusals
  after releasing its lock (once per console answer), so a slow or re-entrant `OnError` cannot stall or deadlock
  requests, and a full trap-source table (5,000 a minute) tells `OnError` at most once a second with a count. `xdefend.CanonPath` / `SlamPath` lowercase exactly as JavaScript's `toLowerCase` (U+0130 to "i" + U+0307,
  and the final-sigma rule), on both the slam and the request side; `conformance/slam-cases.json` gains slamPath and
  decision cases for both rules (Python's `str.lower()` already agreed). Letters newer than a runtime's Unicode tables
  still follow that runtime (JS on Node 20 and 24 differ there too).
- **Python: console reporting and slam (opt-in), as in JavaScript (roadmap p23, part 1).** A new separate distribution
  `xdefend-console` (`python/console/`, package `xdefend_console`, standard library only) is the only Python code that
  talks to the network: `create_console_reporter` (signed events to `/api/defend/event`, signed pulls to
  `/api/defend/pull`, slam trap events to `/api/defend/trap`) and `create_decoy_reporter` (signed decoy touches to
  `report_url`), with the JS fields, headers, key derivation (`dh-defend-v1`), 5-minute window, 1 MB answer cap,
  coalescing, retries and bounds; work runs on a background sender started on first use (and again after a fork), no
  environment proxy, no redirect. The guard (`xdefend`, still no network code) now takes `reporter=` and applies only a
  verified answer (mode, console toggles, at most 1,000 blocks, the slam list); the decoy guard takes `reporter=`.
  Slam: `trap={"slam": True}` (and `case_sensitive_paths`), exact canonical path and the one proven method (`HEAD` as
  `GET`), a slammed rule forces its 403 in observe mode, never with `allow_block=False`, `[]` clears, `rule_slammed` /
  `slam_blocked` trap events (one a minute per source and slam), `guard.trap()`, `guard.pull()`, `guard.drain()`. An
  identity deny is never reported. `console_url`, `org_id`, `trip_key` and `fetch` on the guard are still refused.
- **Python console plug-in, hardened (review round on the same PR):** decoy touches are capped at 256 outstanding
  (queued + in flight + retrying; past that dropped with `on_error`); every source string in events, trap events and
  decoy touches is cut before serialising (ip 64, country 8, user agent 512, method 16, path 512); events coalesce on
  the guard's source key (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4), and one IPv4 /24 or IPv6 /48 may hold
  at most 312 of the 5,000 waiting sources; a forked child (gunicorn / uwsgi preload) gets fresh locks and empty queues
  (`os.register_at_fork`), so a lock held at the fork or a pull marked running can no longer stall the worker; a
  verified answer whose signed time is older than the newest one already applied is ignored (no rollback by a replayed
  or reordered answer inside the 5-minute window).
- **Python, final review round on the same PR:** the guard's and the decoy guard's locks are replaced in a forked child
  too (`os.register_at_fork`, core, still no network code), so a reporter worker that held the guard's lock while it
  applied a block list at the fork can no longer hang every block-mode `decide()` in a preloaded worker; the console
  plug-in's `timeout_ms` is now one deadline for the whole call, reading the answer included (as `AbortSignal.timeout`
  in JS), not a per-read timeout; a failed first send of an event keeps its 2/4/8 s backoff (as JS); a worker thread
  that cannot be started (thread limit) is reported to `on_error` and retried, and never stops the sender; the decoy
  reporter checks `org_id` as a UUID. **Publish order:** `xdefend-console` needs `xdefend>=0.1.10`, so bump and publish
  the core `xdefend` 0.1.10 first, then `xdefend-console` 0.1.0.
- **`conformance/slam-cases.json`** (new, `conformance/test/gen-slam-cases.mjs`, checked in CI): slamPath on tricky inputs and
  trap.slam decisions recorded from the JavaScript guard; the Python port replays it.

- **Java / Kotlin, .NET and Rust: contain hooks and the bounded tarpit (opt-in, off by default), ported from the Python
  and Go guards with every contain review rule (#24 part 3).** The same three switches, signals, hooks (identify,
  evict, rotate, isolate; keys, components, isolate-on-route), same-origin script gate, canary browser gate (a canary
  always rotates; evict / isolate only for a same-origin script or an unmarked request with no Cookie and the canary
  not in Basic credentials), whole identities (4096 UTF-8 bytes, refused not cut; the evict dedupe key is the Python
  SHA-256 of the length-prefixed values, pinned by the same test vectors in all three suites), dedupe 300 s, a rotate
  marked in flight before identify runs app code and always started or released, per-kind running caps of 256, hooks
  run independently (a JVM daemon thread with a timeout + interrupt, a .NET `Task.Run` whose `CancellationToken` is
  cancelled at the timeout, a Rust `std::thread`), and a start failure is counted failed with its dedupe entry freed.
  `honeyRead` / `HoneyRead` / `honey_read` on each guard. Tarpit: one wait per source key (/64, IPv4-mapped); the
  Servlet filter (Spring Boot too) waits sync at most `tarpitSyncMax` at once (default 1, hard max 8; `maxConcurrent`
  sizes async waits only and never raises it), Ktor / coroutines use
  `tarpitAsync` (a cancellable `CompletableFuture`), the ASP.NET Core middleware awaits it with `RequestAborted`, the
  Rust tower / actix adapters with tokio's timer (a dropped future frees the slot). **Rust public API change:** new
  fields `Decision::tarpit`, `Options::contain` / `Options::trap`, `DecoyHit::basic` (breaking for struct literals;
  the next crate release should be 0.5.0) and an optional `tokio` dependency (time) enabled by the `tower` / `actix`
  features. JVM: `Decision.tarpit()`, `DecoyGuard.Hit.basic`, `Info.request()`; .NET: `Decision.Tarpit`,
  `DecoyGuard.Hit.Basic`, `Info.FrameworkRequest` (all additive).
  Review fixes (PR #85): .NET sync `Action` hooks run on their own dedicated thread (never the shared ThreadPool, so a
  hung revocation call cannot starve request processing) with at most 32 sync hooks running at once per guard, 8 of
  them kept for rotate so stalled sync evict / isolate hooks (together at most 24) never block a rotate (over =
  counted failed, dedupe entry freed, `OnError` told); JVM `Trap.tarpitSyncMax(n)` is the sync Servlet cap, separate
  from `maxConcurrent`; in all three ports a rotate's in-flight mark expires after 600 s (as PHP's `ROTATING_TTL`), so a
  hung rotate no longer blocks its key for the life of the process (`onError` told; its late end never clears the newer
  mark). Rust: a panicking `Options::now` clock no longer unwinds out of `contain_for`; `Inspection::finish` has its
  rustdoc back.

- **Python and Go: contain hooks and the bounded tarpit (opt-in, off by default), ported from the JS package with stricter rules (part of #24).**
  The same three switches (contain on, the app's own block mode with blocking allowed, the hook supplied), the same
  signals (the request that itself hit a decoy route, presented a canary key, or read a honey record), the same hooks
  (identify, evict, rotate, isolate; `keys`, `components`, `isolate_on_route`), the same-origin script gate for routes
  and honey reads, dedupe (default 300 s, rotate once per process) and per-hook minute caps (default 30). Each hook call
  runs on its own (thread / task / goroutine), never on the request path, so a stalled hook never holds back a later
  one; a raise, error or panic goes to `on_error` / `OnError`; at most 256 calls of each hook run at once (stalled evicts
  never block a rotate), and a Python `async def` hook is cancelled after 30 s. A canary always rotates but evicts or
  isolates only on a same-origin script request, or on a request with no browser marks (no `Sec-Fetch-*`, `Origin`,
  `Upgrade-Insecure-Requests` or cross-origin `Referer`) and no ambient browser credentials (no `Cookie`, the canary
  not in HTTP Basic credentials), so a cross-site page cannot make a victim's browser end the victim's session. Identities reach `on_evict` / `OnEvict` whole (over 4,096
  bytes: refused, `on_error` told); the evict dedupe key is a SHA-256 of the length-prefixed values, stamped when the
  hook starts. A call that cannot start (Python: a thread / task that cannot start or a task cancelled before it ran;
  both: the hook's running limit reached) marks the call failed and frees its dedupe entry. The tarpit
  holds a decoy route's 404 and an already-blocked source's 403 only (default 5,000 ms, at most 30,000; at most 32 at
  once, at most 1,024; at most one waiting request per source, an IPv6 source keyed by its /64); with every slot taken the answer goes out at once. Python: `contain=True`,
  `trap={...}`, `guard.honey_read`, `guard.tarpit(cancel, source, multithread)` / `await guard.tarpit_async(disconnected, source)`, `guard.contain()`;
  WSGI and Django under WSGI wait on the worker thread, so sync waits are at most 1 at once unless `max_concurrent` is
  set explicitly, and none on a single-threaded server (`wsgi.multithread` false); Django's async path awaits on the
  loop, ASGI sleeps on the event loop and stops on `http.disconnect`. Go: `Options.Contain`, `Options.Trap`,
  `Decision.Tarpit`, `Guard.Tarpit(ctx, source)`, `Guard.HoneyRead`,
  `Guard.Contain()`; `Check`, `CheckWrap` and `Middleware` hold the answer and stop when `r.Context()` is done.
  The JS package now follows the same rules and Ruby and PHP have them too (entries below). JVM, .NET, Rust and the
  front door do not have contain yet. `conformance/cases.json` is unchanged: contain
  never changes a status.

- **JavaScript: contain catches up with the Python and Go ports (part of #24).** A canary always rotates but evicts or
  isolates only for a same-origin script request, or a request with no browser marks (no `Sec-Fetch-*`, `Origin`,
  `Upgrade-Insecure-Requests` or cross-origin `Referer`) and no ambient browser credentials (no `Cookie`, the canary
  not in HTTP Basic credentials); `createDecoyGuard().inspect()` now answers `basic: true` for a canary that came in
  Basic credentials. The identity reaches `onEvict` whole (it was cut at 256 characters; over 4,096 UTF-8 bytes:
  refused, `onError` told; an id that is not a string or number: reported once), and the evict dedupe key is the same
  SHA-256 of the length-prefixed values as the other ports, stamped when the hook starts. At most 256 calls of each
  hook run at once (stalled evicts never block a rotate; a call past that is not started, counted failed and frees its
  dedupe entry), and a hook promise not settled after `trap.hookTimeoutMs` (default 30,000) is counted failed and frees
  its slot. The tarpit holds at most one request per source (an IPv6 source by its /64); `guard.tarpit(signal, source)`
  takes the source (`express()` and `worker()` pass it).
- **Ruby: contain hooks and the bounded tarpit (opt-in, off by default; part of #24).** The same switches
  (`contain: true`, your own `mode: :block`, the hook under `trap:`), signals, browser gate, whole identities with the
  same SHA-256 evict key, dedupe, rotate once per process and per-hook minute caps as the other ports.
  `XDefend.create(trap:)` is accepted now (it was refused as a console option; `trap: { slam: }` still is). Each hook
  call runs on its own thread (at most 256 of each hook at once; a call that cannot start is counted failed and frees
  its dedupe entry); a Ruby thread cannot be stopped safely, so there is no hook time limit. `guard.honey_read(ref,
  info, request:)`, `guard.tarpit(source:, multithread:)`, `guard.contain`, `guard.drain_contain`;
  `DecoyGuard#inspect_request` answers `"basic" => true` for a canary in HTTP Basic credentials and `record_of(ref)`
  names a honey record. `XDefend::Rack` (Rails and Sinatra ride on it) hands `identify` the Rack env and sleeps the
  tarpit on the server thread: at most 1 at once unless `max_concurrent` is set, one per source key, none when
  `rack.multithread` is false.

- **PHP: contain hooks and the bounded tarpit (opt-in, off by default; part of #24).** The same three switches
  (`'contain' => true`, the app's own `'mode' => 'block'` with `allowBlock` not false, the hook under `'trap'`), the
  same signals, hooks (`identify`, `onEvict`, `onRotate`, `onIsolate`; `keys`, `components`, `isolateOnRoute`, snake
  case also read), browser gate (the Basic flag now comes from the decoy guard), whole identities (over 4,096 bytes:
  refused) with the same SHA-256 evict key, dedupe (default 300 s, a key reference rotated once) and per-hook minute
  caps (default 30). PHP has no threads, so the hooks run AFTER the response, in the order rotate, isolate, evict, each
  in its own try/catch (`\Throwable` to `onError`): in a shutdown function after `fastcgi_finish_request()` /
  `litespeed_finish_request()`, in Laravel's `terminate()`, on Symfony's `kernel.terminate`, or when a long-running
  PSR-15 app calls `$guard->runContain()`. A stalled hook holds the hooks after it and the worker. The rotate is queued
  (and the after-response run registered) before `identify` runs app code. PHP-FPM builds the guard afresh per request,
  so with the APCu shared store dedupe, caps and rotate-once hold across requests (names hashed); without it they hold
  per request only (told once). The tarpit (a decoy route's 404, an already-blocked source's 403) counts its waits and
  keeps one wait per source key through the APCu store (slots with a TTL, so a killed worker frees its slot): at most 1
  at once across the pool unless `maxConcurrent` is set; no APCu = no wait unless `maxConcurrent` is set (then per
  process); never under `php -S`. New: `$guard->tarpit()`, `$guard->runContain()`, `$guard->honeyRead($ref, $info)`,
  `$guard->contain()`, `DecoyGuard::recordOf()`; `decide()` adds `'tarpit' => true` only when the tarpit is on.
- **Ruby, Python and JS contain fixes (REVIEW-AUTO-XD026).** Ruby and Python start the rotate before `identify` runs
  app code, so a raise outside `StandardError` / `Exception` or a `throw` (Sinatra `halt`) there never skips the rotate
  or leaves its key marked rotating, and anything taken but not started is freed. JS keeps a timed-out rotate's key
  reserved until the hook settles (a late success marks it rotated; a late failure frees it for a retry).
- **Contain fix round (REVIEW-XD-PR84).** JS, Ruby and Python: an in-flight rotate holds its key reference for at most
  600 s (as PHP's `ROTATING_TTL`); after that the next canary starts it again (`onError` told: the earlier call may
  still be running), and a call frees only its own hold, so the stale call's late end never frees the new one. Ruby
  and Python take and start the rotate inside the block that frees a taken-but-not-started call. PHP: each guard
  registers its after-response shutdown function once (a long-running worker calling `runContain()` after every
  response no longer adds one per contained request); without the APCu store under PHP-FPM / mod_php / CGI /
  LiteSpeed the tarpit is off even with `maxConcurrent`, and `onRotate` / `onIsolate` are not called unless
  `trap` `allowUnshared` => true (evict still runs), told once; a tarpit wait tries at most 8 pool slots from a random
  start (never `maxConcurrent` claims); the dedupe table drops its oldest entry without renumbering numeric keys; an
  APCu minute cap that cannot be counted is told once. A contain test now runs against real APCu on the `php-apcu`
  job. Docs: the JS running limit is 256 calls not yet timed out (a timed-out promise keeps running); the PHP
  `identify` example looks the session up instead of trusting the raw cookie; APCu 5.1.22+ and
  `apc.use_request_time=0`; Laravel needs the guard bound as a singleton for `terminate()`; `prepend.php` cannot carry
  hooks.
## 0.1.9 (25 December 2026)

The JavaScript package `@xtarwall/xdefend` (npm, JSR) and the Python, JVM, .NET and Ruby packages move to 0.1.9; Go is tagged
`go/v0.1.9` and the PHP split `v0.1.9`. The Rust crate moves to **0.4.0**, not 0.3.3: with `response_tripwire` set, an
inner service's `Err` now reaches outer actix-web middleware as `xdefend::actix::Replayed` or `xdefend::actix::Blocked`
(see the actix entry below), so a `cargo update` under `^0.3` could silently stop an existing `as_error::<MyErr>()` match.

- **PHP shared store, APCu: tested against the real extension, and a replay counter.** The APCu backend had only run
  against a stand-in; it now runs against APCu itself (locally APCu 5.2 on PHP 8.5; a new CI job `php-apcu` on PHP 8.2
  and the latest PHP), including a `php -S` run where each request starts with fresh PHP state. Each record now has a
  freshness counter, kept outside APCu (a `0600` file per record in the store folder beside the HMAC key, raised under
  the record's file lock BEFORE the blob is stored; APCu holds only a copy), and each blob carries its count inside its
  MAC, so while that file reads no two blobs of a record share a count (also when a counter write fails on a full
  temp folder) and an older
  valid blob copied back over a record is treated as empty and reported once to `onError` (was: trusted again), even
  when the older APCu counter is put back with it; the next write replaces it. Limits: someone who can write APCu can
  still wipe or lock the records (why APCu is for single-app PHP-FPM masters only); a counter file that exists but
  cannot be read fails closed (that record reads as empty and is not written, told once; removing the file resets it);
  a write APCu refuses after its count is raised leaves that record empty until the next write, and a worker killed in
  between loses that record's blocks and holds for good (a caught replay is reported and reads as empty, like a wipe:
  consistency and a report, not resistance to unblocking); upgrade with an FPM reload, not by swapping files under a
  running pool (mixed 0.1.8/0.1.9 workers read each other's records as empty); a counter file removed by a temp-folder cleaner restarts the count from the APCu copy (taken only as a
  whole number below 10^15; at 1 if that is gone too), after which an older blob can be trusted again. Reads follow
  one rule: a reader that is not sure (a write in flight, a counter file caught mid-rename) never reads an active
  block as gone; it settles under the record's lock (shared, non-blocking, ~1 ms of retries), and only there reports
  a replay or an unreadable counter; with the lock busy the whole time it reads the newest MAC-valid blob at one count
  below the counter (the last committed), so a blocked caller stays blocked while its own record is rewritten (a
  real-APCu stress test: 4 writer processes, 4 readers, 10 000 reads, not one open; the head before this failed 534 of
  them). The limit this leaves: during such a busy spell a copy of exactly the previous blob put back by an APCu writer
  can be read, so a block added by the latest write can read as not there for that moment (it needs both an APCu
  co-tenant and a busy lock). Upgrade: a record's 0.1.8 blob is read against the APCu
  counter until its first 0.1.9 write (a missing counter file never counts as 0; a missing or out-of-range APCu copy
  is reference 0, so any 0.1.8 blob that passes its MAC is read); that write starts the file above
  both counts and switches the record to a new MAC no 0.1.8 blob passes. A write APCu refuses (memory full) is now
  reported once to `onError`
  and the store stays on (was: lost silently; found while reviewing the real-extension path, not by a failing run).
- **PHP Laravel / Symfony in long-lived workers (Octane, Swoole, RoadRunner): a trusted-proxy list no longer carries
  across requests.** A list set during one request after XDefend ran (Laravel's `TrustProxies` with `'*'` trusts that
  caller's address) stayed in Symfony's process static and was used to judge the next request: a caller that touched a
  decoy with a forged `X-Forwarded-For` on its second request was not blocked. The adapters now judge the next request
  with the list they saw before it was set, and put the app's own list back right after; a list set at boot or before
  XDefend is untouched. A request that ends in an exception with no response no longer leaves its list for the next
  one either (the Symfony subscriber also closes on `kernel.finish_request`; an error that skips even that, such as a
  rethrown `TypeError`, leaves the scope open and the next request is judged with the list XDefend saw when the failed
  one entered). A list a listener before XDefend sets per request (the proxy the request came through) is always that
  request's list, also after such an error (the Symfony subscriber notes the list at the start of `kernel.request`).
  Limit: a list changed after XDefend's exit (`kernel.terminate`, Laravel's `terminate()`) still carries over. Tested
  with several requests in one process, not in a running Octane server.
- **JVM: the Spring Boot 3 and Ktor 3 examples now run in real apps, in CI.** `examples/jvm/spring-boot/` (embedded
  Tomcat) wires the README's `FilterRegistrationBean` as written; `examples/jvm/ktor/` (Netty) wires the README's
  interceptor. Each has a smoke test over real HTTP (no mocks) in block and observe mode: attack probe, clean `200`,
  multipart within limits, decoy; Spring also the response tripwire on a page, on the `/error` page (ERROR dispatch) and
  on a `DeferredResult` (ASYNC dispatch: refused with `403`). New workflow `jvm-examples` (JDK 21). README: the Spring
  snippet is no longer "a sketch"; the Ktor sketch did not compile on Ktor 3 (`call` in an interceptor needs
  `import io.ktor.server.application.*`) and is replaced by the tested one, which also reads the TCP peer
  (`request.local`, not `origin`), sends the answer's headers and content type, and says what Ktor does not cover (the
  guard does not read the body itself; no response tripwire outside the Servlet filter).
- **Response tripwire, Go `CheckWrap` (new):** the response tripwire on the `Check` path, for echo, hand-rolled routers
  and any `func(w, r)` chain (`pass, w2, r2, done := g.CheckWrap(w, r)`, `defer done()`). In block mode `w2` is finished
  after `done` (a later write is refused with `ErrWriteAfterDone` and one `late_write_refused` event); a panicking
  handler with nothing on the wire gets a bodyless 500. The echo recipe keeps `c.Response().Writer = w2` on a panic: an
  outer `Recover`'s page is refused and the client keeps the 500 (a page written on the plain writer is never scanned and
  must never echo the panic value). `done` must be deferred directly (`defer done()`, never wrapped). With `Middleware`,
  a recovery mounted OUTSIDE the guard answers a panic on the plain writer, unscanned: mount it inside, or never echo the
  panic value. Observe mode keeps a panicking handler's staged headers (block mode alone restores the wrap-time map). A
  `Content-Encoding` set after the first Write (block mode defers the head, so it reaches the client) now gets a
  not_scannable `encoding` event instead of passing silently.
- **Response tripwire, Rust actix-web (new):** the middleware runs the tripwire (streaming bodies, `max_scan`, the
  not_scannable reasons) and scans the page actix renders for an inner service's `Err`. **Type change:** with the
  tripwire on, that `Err` reaches outer middleware as `xdefend::actix::Replayed` or `xdefend::actix::Blocked`; use
  `xdefend::actix::original_error(&e).as_error::<MyErr>()` (or `cause()`) to reach the original error.
- **Response tripwire, Django async (new):** under ASGI an async `StreamingHttpResponse` is held in block mode and
  counted in observe mode (the request half and sync scans run off the event loop).
- **Streaming-head delay (actix and Django ASGI, block mode):** a streaming body that is not `text/event-stream` is now
  held until `max_scan` bytes (64 KiB by default) arrived or the stream ended, as the tower, ASGI and WSGI adapters
  always did; before, it went out at once with a not_scannable event. A long-poll, NDJSON progress feed or token stream
  sent as `application/json` therefore sends no head until then: serve it as `text/event-stream` or without the
  tripwire. `on_timeout` still has no effect there (a time-bounded hold is planned).
- **PHP `prepend.php`: a bad setting is logged once, not on every request.** A bad `XDEFEND_DECOYS` entry (or a bad
  response-tripwire setting) was written to the error log on every request, flooding FPM logs. It is now written once per
  process and, with the shared store, once per 24 h across requests and workers (a marker file in the store folder, as
  the store's own warnings). With the shared store off it is still logged, once per process. The feature stays off and
  the request guard still runs, as before.
- **PHP `prepend.php`: a bad `XDEFEND_DECOYS` entry is skipped on its own.** One bad entry (no leading `/`, `/` alone,
  whitespace or a control character, `?` or `#`, over 2048 bytes) used to switch off every decoy route; now only that
  entry is skipped and the valid ones stay on (`/admin-old,/,bad entry` keeps `/admin-old`). The error-log message
  (once, as above) names the skipped entry numbers, never their text. Over 256 entries, the first 256 stay on and the
  rest are skipped, said in the same message (was: all decoys off). `Globals::decoysFromEnv()` no longer throws: it
  takes an optional second argument that receives the message.
- **PHP shared store: repeat-match windows, crowdedness first.** When a network is at its window share, it now drops
  its own oldest window that is below the `matches` threshold, and only if it has none, its window at the threshold
  closest to falling below it (was: its oldest, even one answering 429). A family's full window half drops from its most
  crowded network, windows at the threshold counted, by the same rule inside it; a less crowded network's window never
  goes while a more crowded one exists, no table grows past its cap, and a new source is always counted. The shared
  store's safety-net trim ranks the same way. So a flood inside a /24 or /16 (or /48, /32) no longer resets a source's
  429 there while a below-threshold window can go, and a lone visitor's count and 429 survive an attacker with 1 to 20
  /16s or /32s (tested, with the REVIEW-XD-PR72 repro tests still passing). The guarantee holds below `FAMILY_CAP`
  (32) distinct networks: when a half holds one window in each of 32 /16s or /32s (31 attacker networks plus the
  visitor's), every network ties and windows go oldest first, as in 0.1.7, so the visitor's count or 429 outlasts 24
  more attacker requests and is reset within 32 (a regression test at 30, 31 and 32 networks, IPv4 and IPv6;
  REVIEW-XD-019C's tie case). Trade-off: a crowding network's own windows at the threshold can go to make room for
  another network's new source.
- **PHP: `XDefend::sharedAddress()` answers the same on every supported PHP (8.2+).** PHP 8.2's
  `FILTER_FLAG_NO_RES_RANGE` calls the IPv6 documentation prefix `2001:db8::/32`, ORCHID `2001:10::/28` and the
  unallocated `5f::/16` and `3ff3::/16` reserved, and PHP 8.3+ do not. And PHP's IPv6 parser (every version) rewrites
  the first 96 bits of any address written with a dotted IPv4 tail to `::ffff:`, which 8.3+ call reserved and 8.2 does
  not, so `2a01:600::90.90.90.90` was shared on 8.3+ and public on 8.2 while its hex spelling `2a01:600::5a5a:5a5a`
  was public on both. `sharedAddress()` now judges every IPv6 address in its full hex spelling, so a dotted tail answers
  as the same address in hex, and pins all four ranges plus the deprecated IPv4-compatible `::/96` as shared (none is
  routed on the internet, so no real visitor is affected). Whether a peer is carried over no longer depends on the
  PHP build (PHP's `ext/filter` source read for 8.2, 8.3 and 8.5; CI runs 8.2 and the latest).
- **Go README:** `go get github.com/xtarwall/xdefend/go@latest` (no pinned version), and the sample program's output
  re-run against the published `v0.1.8`.
- **JVM response tripwire: async servlets stay held.** `startAsync()` now returns the guard's `AsyncContext`, so block
  mode holds the response through the async cycle: `complete()` decides what is held first (a marker is refused with
  the 403), as do a full window and a flush; a timeout or an I/O error decides what is held, and in block mode the
  response is then terminal (as Go after `done`): a timeout page written after it is refused with one
  `late_write_refused` event, never delivered (observe mode records it when the cycle completes) (was: what was held went live at `startAsync()`
  with a `not_scannable` `async` event). The same holds for a write that lands after `complete()` decided and before the
  container completes (block: refused with `late_write_refused`; observe: counted until the cycle completes). An async
  `dispatch()`, non-blocking output and an async context the guard did not hand out still go live with that event, and
  such a response is never made terminal by a timeout (a timeout page answered by a dispatch is delivered and counted).
  The response's reset, error, redirect and header methods now run on its monitor (async threads).
- **PHP PSR-15 response tripwire: non-seekable bodies scanned.** A non-seekable body is scanned without a StreamFactory
  (was: `not_scannable` `stream`); a non-seekable `text/event-stream` goes live and is counted as it is read (a
  delivered marker = `observed`); a stream that pauses before `maxScan` is waited on briefly in block mode (at most
  50 ms), and one still paused gets a `not_scannable` `stream` event in block mode and has the rest of its window
  counted; a non-readable body or a read that throws is `not_scannable` `stream` (a seekable body is rewound and read
  once more first), but a marker in the head read before the throw is refused with the 403 in block mode (`observed` in
  observe mode).

## 0.1.8 (24 December 2026)

The JavaScript package `@xtarwall/xdefend` (npm, JSR) and the Python, JVM, .NET and Ruby packages move to 0.1.8; Go is tagged
`go/v0.1.8` and the PHP split `v0.1.8`. The Rust crate moves to **0.3.2** (no public API change: only the embedded rules
version changed). The changes below are PHP-only, plus docs.

- **PHP shared store: a third default folder.** When both temp-folder defaults are refused (on a shared host another
  local user can pre-create them: their names are guessable), the store uses `~/.cache/xdefend` in the PHP user's own
  home (from `posix_getpwuid()`, else `$HOME`), checked the same way (ours, `0700`, not a symlink), and never when that
  home is, holds or sits under the web server's document root (the store and its key could be served; the store is then
  off with the `NO_FOLDER` outcome of 0.1.7). Tested with one
  temp default open to others and the other a symlink (XD-REVIEW2 finding 4).
- **PHP shared store: small network shares only when a family's half is nearly full, with a ceiling below that.** The
  per-network block and hold shares (4 per /16 or /32, 2 per /24 or /48 in a record) apply in full once that family's
  half holds 24 of its 32 slots (3/4). Below that, a wide network may go past its 4 only while the half's wide networks
  together hold fewer than 3 past theirs, so a rotating /48 in an otherwise quiet record carries up to 7 blocks (was 2)
  and **filling a family's half still takes 8 or more distinct /16s or /32s** (the XD-REVIEW2 finding 1 bar; tested
  with a greedy flood of blocks and of holds). Still never evicts a live block or hold and never blocks a network as a
  whole; the two-network flood test of XD-REVIEW2 finding 1 still passes (fresh IPv4 and third-/32 decoy touchers are
  403 on their next request). Repeat-match windows are unchanged from 0.1.7.
- **PHP `prepend.php`: decoy routes from the environment.** `XDEFEND_DECOYS=/admin-old,/wp-login.php` (exact paths,
  comma-separated; `/` alone is refused, as it would block every home-page visitor); a bad entry is written to the error
  log and leaves only the decoy routes off. Tested under
  `php -d auto_prepend_file=prepend.php -S` (404 on the decoy, 403 on that source's next request).

## 0.1.7 (24 December 2026)

The JavaScript package `@xtarwall/xdefend` (npm, JSR) and the Python, JVM, .NET and Ruby packages move to 0.1.7; Go is tagged
`go/v0.1.7` and the PHP split `v0.1.7`. The Rust crate moves to **0.3.1** (no public API change since 0.3.0: only
`rust/README.md` and the embedded rules version changed).

- **PHP: decoy blocks and rate limits now hold across requests (shared store).** Under PHP-FPM, mod_php, CGI, LiteSpeed
  and `php -S` every request starts with fresh state, so a decoy toucher was never blocked on its next request and the
  429 hold never built. The guard now keeps those tables in small JSON record files in a per-user `0700` folder under
  `sys_get_temp_dir()` (files `0600`; written as a temp file, byte-checked and `rename()`d under a lock file; layout in
  the review-fix entry below):
  source keys HMAC-hashed under a random key in a `0600` file beside it, no body / path / header / secret, expired
  entries dropped on every write, at most 16384 live entries per table in all (64 per record; caps never evict, see below). A corrupt, unreadable or oversized record is treated as
  empty (`onError` told once) and replaced on the next write; a symlinked, foreign or open folder or file or any other
  I/O error reaches `onError` and the guard carries on with per-process state (fail open). APCu only by opt-in
  (`backend => 'apcu'` or `XDEFEND_SHARED_STATE=apcu`; safe only with a single-tenant FPM pool): MACed blob, key never in
  APCu, owner-token lock, TTL covering block / hold ends and repeat-match windows. A block or hold is never persisted for
  an ambiguous source (with `proxyHops` 0 and no `ipOf`: the peer, `REMOTE_ADDR`, is private / loopback / link-local /
  unique-local / CGNAT or in a published CDN edge range (a static list dated 2026-12-24 in `XDefend::EDGE_V4` /
  `EDGE_V6`), IPv4-mapped IPv6 judged as its IPv4; headers are never judged, so a public peer adding
  `X-Forwarded-For` / `Forwarded` is still blocked next request, and `onError` is told once "forwarding headers seen
  from a public peer: set proxyHops or ipOf"; with `proxyHops` > 0, a fallback to the peer because `X-Forwarded-For`
  has too few entries is persisted only for a public peer; the info carries `ipSource` = `xff` / `peer` / `ipOf`):
  the in-request answer is unchanged and `onError` is told once ("shared block skipped: set proxyHops or ipOf").
  Laravel / Symfony with `proxyHops` 0: a peer (`REMOTE_ADDR`) in an EXPLICIT trusted-proxy list (named addresses /
  ranges) keys and persists the block on `getClientIp()` (one visitor behind a hosted load balancer is blocked, not all;
  the proxy with no client address is never kept); a CATCH-ALL list (`0.0.0.0/0`, `::/0`, Laravel `'*'` / `'**'`, a
  `REMOTE_ADDR` entry, i.e. the caller's own bare address; name a single proxy as `/32` to be explicit) persists only
  only when `getClientIp()` equals the peer and no forwarding header at all is sent (any `X-Forwarded-*`, including
  `-Proto` / `-Host` / `-Port` alone, any `Forwarded`, `X-Real-IP` or another client-address header; keyed on the
  normalised peer), and any other is kept nowhere, not even in memory:
  with catch-all trust and a forwarding header, cross-request blocking and rate limiting are off by design (`onError`
  once, on the first such request: "catch-all trusted proxies: cross-request blocking off; set proxyHops or ipOf");
  an explicit list whose resolved client is itself a shared address (CDN edge, CGNAT, private) is kept nowhere either;
  other peers are judged and keyed on `REMOTE_ADDR`, never `getClientIp()`. The Laravel README registers the
  middleware AFTER `TrustProxies` (`->append(...)`, was `->prepend(...)`, which under FPM ran before any proxy was
  trusted); registered before it, forwarding headers from a private / edge peer with nothing trusted are reported once
  ("register XDefend after TrustProxies or set proxyHops/ipOf"). On by
  default in those SAPIs, off under plain CLI; option `sharedState` (`false`, `true`, or `backend` / `dir` /
  `namespace`), env `XDEFEND_SHARED_STATE` (`0` / `1` / `file` / `apcu`) / `XDEFEND_SHARED_STATE_DIR` for `prepend.php`.
  Tested under `php -S` (decoy 404 then 403 on the next request, 429 after repeated matches, observe never blocks,
  `false` keeps the old behaviour, two visitors behind one proxy with `proxyHops` 0 are not blocked) and in unit tests
  (corrupt-store recovery, ambiguous sources, a public peer with a forged `X-Forwarded-For`, IPv4-mapped peers, CDN
  edge peers and near misses, `proxyHops` 2 with one `X-Forwarded-For` entry, the peer-keyed block under a forged client
  ip, plus Symfony and Laravel behind explicitly trusted public and private proxies (A blocked, B 200) and catch-all
  trusted proxies with a forged `X-Forwarded-For`, `X-Forwarded-For: <peer>, <attacker>`, `Forwarded` or `X-Real-IP`
  (no shared block, no cross-user block, also in one long-lived guard, reported on the first
  request), an explicitly trusted private load balancer with a CDN edge / CGNAT / private resolved client (kept
  nowhere), and Laravel's own `TrustProxies` before and after the middleware in `php/tests/FrameworkTest.php`, the APCu path against an in-process stand-in: APCu itself is not loaded in
  the test PHP) in `php/tests/SharedStateTest.php`.
- **PHP shared store: second review fixes (PR #68).** (1) Each record is split by address family: 32 blocks, holds and
  repeat-match windows for IPv4 and 32 for IPv6, and within a family one /16 or /32 holds at most 4 and one /24 or /48
  at most 2. Before, two networks could fill every record (two free tunnel /48s in two /32s, about 30 decoy requests a
  second), and after that no new decoy block from any source, IPv4 included, carried over to the next request. Now a
  family's half needs 8 or more distinct /16s or /32s to fill, and an IPv6 flood never touches IPv4 carry-over (tested
  with no forced record: two /48s flood every record; fresh IPv4 touchers and fresh touchers in a third /32 are all 403
  on their next request; this test fails on the old shares). Network keys carry a `4.` / `6.` family tag outside the
  HMAC. The hostile timing test (under 2 ms median, every record full) is unchanged and passes. (2) README and the
  `SharedState` docblock: use APCu only when the whole PHP-FPM master (every pool) serves this one app; APCu is shared
  by all pools of a master. (3) An `X-Forwarded-For` entry with a port (`1.2.3.4:56789`, `[2001:db8::1]:443`) is read
  as its address (before, it silently turned off cross-request blocking with a misleading "shared address" reason).
- **PHP shared store: fixes from an independent review (PR #68).** (1) A busy store never holds a request: the state is
  256 small record files (APCu: one key per record, own TTL), picked by the HMAC of a source's own address (IPv4 /32,
  IPv6 /64, never a network), each with its own lock taken non-blocking with backoff within about 1 ms after a rule
  match and about 25 ms after a decoy touch (still busy: the change is kept for this request only, told once); a request reads one record, a change rewrites one, and a change that cannot alter anything (a match with
  `rateLimit => false`, a source already blocked) writes nothing; with every record full a clean request and a decoy hit
  each stay well under 2 ms (median, tested; 0.22 ms / 0.63 ms measured with 64 entries per table). The key file is
  read under a shared lock. (2) One rule for every store cap: a record holds at most 64 live blocks, holds and
  repeat-match windows, split by family with small per-network shares (see the second review fixes above); a live block or hold is never evicted and no
  network is ever blocked as a whole: at a cap the NEW block or hold is not carried over (`onError` once: "store cap reached for
  a network"). So no flood can unblock itself or anyone else, or lock out a shared network (tested: 5000 /64s of one
  /48, then 5000 addresses of one IPv4 /16, all forced into one record: the first blocks stay, another /56 or /48 is
  not blocked; 100 touchers of one /24; 65 held sources of one /16). A decoy block refused at a cap takes no lock and
  rewrites nothing (tested: same record inode and bytes, no wait behind a held lock). Repeat-match windows are counts,
  not blocks: a full window table drops a network's own oldest window at its share, else the most crowded network's
  oldest, so a new source is always counted. A source whose 429 hold is refused at a cap keeps its own repeat-match
  window and gets 429 itself while that window is at the threshold (`Retry-After` = when it drops below); there is no
  record- or network-wide bucket, so a full table never limits an unrelated clean source (tested). Long-lived
  servers keep the guard.js tables. (3) Amazon CloudFront and Fastly edges join Cloudflare's in `EDGE_V4` / `EDGE_V6` (from
  ip-ranges.json services CLOUDFRONT + CLOUDFRONT_ORIGIN_FACING and api.fastly.com/public-ip-list, 2026-12-24); the
  README warns that behind any other CDN or hosted load balancer `proxyHops` or `ipOf` must be set. (4) With `proxyHops`,
  an `X-Forwarded-For` client that is itself a shared address (CDN edge, CGNAT, private) is never persisted (an
  intranet / VPN app with private clients sets `ipOf`), and is not kept in memory by a long-lived guard either. (5) Report-once holds across requests (a 24 h marker file in
  the store folder). (6) Temp files left by killed workers are swept after 5 minutes; the default namespace is the app
  root above `vendor/` (release-directory deploys: set `namespace`). (7) A refused default folder (pre-created by
  another local user) falls back to a second default, then tells `onError` once to set `XDEFEND_SHARED_STATE_DIR`.
  Two header checks: catch-all trust turns carry-over off for ANY forwarding header (`X-Forwarded-Proto` / `-Host` /
  `-Port` alone too: a load balancer is in front), and so does the Laravel order report; the public-peer note
  ("forwarding headers seen from a public peer") looks at client-address headers only.
- **READMEs (from a stranger install of 0.1.6 from every registry):** the npm Express and Worker quick starts lead with
  the local-only form (the console plug-in is a separate install); every port README shows a decoy route and `onEvent`;
  the Rust quick start lists `axum`, `tokio` and `tower-layer` and is a whole program; the JVM section has its imports,
  a plain-servlet embedded Jetty 12 example, `onEvent` / `responseTripwire` / `DecoyGuard.builder()` in the options, and
  ships in the jar as `META-INF/README.md`; .NET's `OnEvent` list names `response_tripwire`; observe mode names decoy
  routes as the one thing the guard still answers itself (404). Every new snippet was run.

## 0.1.6 — 2026-12-24

The JavaScript package `@xtarwall/xdefend` (npm, JSR) and the Python, JVM, .NET and Ruby packages move to 0.1.6; Go is tagged
`go/v0.1.6` and the PHP split `v0.1.6`. The Rust crate moves to **0.3.0** (an API change: `Options` gained the public field
`response_tripwire`, `Event` gained `reason`, and the new `XDefendTripLayer`; crates.io already holds 0.2.0).

- **Response tripwire (JavaScript): `worker()` event order on an offloaded response in observe mode.** An offloaded
  response (`X-Sendfile` / `X-Accel-Redirect` / ...) whose own body carries a marker now gives the `not_scannable`
  (`offload`) event first and then the `observed` one, as `express()` and the shared case `observe-offload-hit` do; the
  shared offload cases now also run against `worker()` in `test/defend-tripwire.test.js`.
- **Front door: trap settings.** The reverse proxy (`front/proxy`) now takes decoy routes (`XDEFEND_DECOY_ROUTES`),
  canary keys (`XDEFEND_CANARY_KEYS` or `_FILE`, hashed at start, never logged), honey records (`XDEFEND_HONEY_RECORDS`:
  the app names a served honey record in a response header the proxy strips), strict uploads
  (`XDEFEND_STRICT_UPLOADS`: a body the rules could not fully read is refused whatever its `Content-Type` says), the source block length and repeat-source limits (`XDEFEND_BLOCK_SECONDS`,
  `XDEFEND_REPEAT_LIMIT`) and the response tripwire (`XDEFEND_TRIPWIRE_MARKERS` or `_FILE`, `XDEFEND_TRIPWIRE_MAX_SCAN`,
  `XDEFEND_TRIPWIRE_ON_TIMEOUT=open|closed`; the library's own scan, upstream asked for `identity` encoding and the whole
  response, a block-mode scan bound of 1 s after which the held bytes are scanned and the rest refused (`closed`) or
  delivered and still scanned live up to `maxScan` (`open`, the default: a marker found then cuts the response and drops
  the upstream); a refused response drops the upstream instead of reading it to the end). Strict uploads judge the bytes:
  a client charset counts only on a text type, and controls or a binary signature make a body unscanned; a real rule hit
  in any body view wins over `body.unscanned`. Forward-auth takes decoys, canary keys, block
  seconds and repeat limits, and refuses the body / response settings. Every value is checked at start; a bad one stops
  the server with a message that never carries a key or a marker. All off unless set. The Lambda, Cloud Functions and
  Azure Functions wrappers (and Lambda@Edge, through `opts.env`) read decoy routes, canary keys, block seconds and repeat
  limits and refuse the tripwire, honey records and strict uploads by name; the Cloudflare Worker reads the same plus the
  response tripwire (the library's Worker scan) and refuses honey records, strict uploads and `*_FILE`. One pure parser
  (`front/traps-core.js`) checks them for every adapter.
- **Front door: review fixes (PR #48).** Decoy routes match any spelling an upstream may route to the same handler
  (percent-decoded unreserved characters and `%2F`, `//`, `;params`, `.` / `..`, `\`, case, a trailing `/`; the library's
  `createDecoyGuard` gains this canonical match, with case folded only under the new `ignoreCase` option, which the front
  door turns on). A mistyped `id=sha256:` canary, a marker longer than `XDEFEND_TRIPWIRE_MAX_SCAN` (counted in UTF-8 bytes),
  a misspelt trap setting name and a honey header the traffic needs (`authorization`, `cookie`, `content-length`, ...)
  stop the server. `XDEFEND_DECOY_ROUTES_FILE` and `XDEFEND_HONEY_RECORDS_FILE` are read. The tripwire's mode follows
  the guard per request in the proxy and the Worker; the proxy finds markers in UTF-16 / UTF-32 and declared non-UTF-8
  bodies, scans SSE live, never releases a held-back tail while the client is not reading, logs observe-mode hits at a
  full window or an abort, and with `closed` refuses (`502`) SSE, an unknown charset or a content-encoding it cannot
  read. The Worker drops `Range` / `If-Range`, asks for `identity`, refuses a `206` in block mode and takes
  `opts.tripwire` beside `opts.guard`; Lambda@Edge reads `XDEFEND_MODE`, `XDEFEND_DISABLE` and the body settings from
  `opts.env`.
- **Response tripwire: last parity fixes.** Python: a request body that fails to read (a reset client) no longer skips
  the tripwire in ASGI, WSGI or Django (the request info is kept; the body is left uninspected, or refused as
  `body.unscanned` under strict uploads), and an info that fails to build falls back to method, path and IP; a declared
  charset whose codec raises on the body keeps the UTF-8 reading (a marker there still counts) and flags `charset`.
  JVM: block mode reports an `offload` header on `sendError`, `sendRedirect` and async responses (header set before or
  after `doFilter` returns). .NET runs the shared `offload` vectors.
- **Feeds: a sentence for every not_scannable reason.** `describeFeedEvent` now names `encoding`, `unscanned`, `async`
  and `file` (beside `charset`, `partial`, `offload`, `upgrade`); Python, Go, JVM and .NET match it, checked against
  `python/tests/fixtures/tripwire_feed_golden.json`, which `scripts/gen-feeds-golden.mjs` now writes from feeds.js.
- **Docs:** the README lists every not_scannable reason and which runtime emits it, the BOM sniff per runtime, Go
  `Check`'s `unscanned` event, the JVM `Event.reason()`, and the JVM quick start registers the filter for
  `DispatcherType.ERROR` (with the ERROR-dispatch warning's limits).
- **Docs:** install lines point at the registries; all eight runtimes are released.
- **Response tripwire in every runtime (opt-in, default off).** Python (ASGI, WSGI, Django), Go (`Middleware`), the JVM
  (`XDefendFilter`), PHP (plain PHP, PSR-15, Laravel, Symfony), Ruby (`XDefend::Rack`), Rust (tower layer) and .NET
  (`AddXDefend`) now take the same `responseTripwire` option as JavaScript, with the same limits (markers 8-512
  characters, at most 256; `maxScan` default 65536, clamped `[256, 262144]`, never buffered past it), block = 403 /
  observe = deliver + `response_tripwire` event, fail open, and the same minimal event (never a body byte or a marker).
  Every port runs the shared vectors in `conformance/tripwire-cases.json`. Never silent: a response that cannot be scanned
  gets a `not_scannable` event every time (`onError` warned once per guard); block mode hands the app the request without
  `Range` / `If-Range` / `Accept-Charset` and with `Accept-Encoding: identity`; mount compression OUTSIDE the guard.
  The front door (`front/`) takes them too, proxy mode only (`XDEFEND_TRIPWIRE_MARKERS` / `_FILE`, `_MAX_SCAN`,
  `_ON_TIMEOUT`; see front/README.md). README "Response tripwire" now lists, per runtime, how to turn it
  on, what is scanned and what is left.
- **PHP, Ruby and Rust tripwire: review fixes.** A body starting with a byte-order mark is also read in the encoding the
  mark names (PHP reads `FF FE 00 00` as UTF-32LE and as UTF-16LE); a delivered response with an offload header
  (`X-Accel-Redirect` / `X-Sendfile` / `X-LiteSpeed-Location` / `X-Lighttpd-Send-File`) gets a `not_scannable` event
  with reason `offload`, its own body still scanned; block mode removes charset parameters from `Accept`; events carry
  `reason` (PHP `stream` / `buffer`, Ruby `stream` / `upgrade`, Rust `upgrade` / `unscanned`, besides the shared ones).
  The three runners now run the shared `offload` vectors and PHP / Ruby assert their exact skip count. PHP: a Symfony /
  Laravel `StreamedResponse` is scanned (its callback runs in the guard's buffer; block mode holds the first `maxScan`
  bytes) and judged by the headers and status it has when the callback runs; after a refusal later output is discarded
  (the body is exactly `Forbidden`, no tail); headers staged after the first write (charset, `Content-Encoding`,
  offload) count at the decision; PHP and Ruby flag a clean 206 / `Content-Range` body `partial`. Ruby: block mode
  restores the request env after the app, so an outer `Rack::Deflater` keeps compressing; a Rack hijack is `upgrade`.
- **Event order, every runtime:** in observe mode an offloaded response whose own body carries a marker gives the
  `not_scannable` (`offload`) event first, then `observed`, as guard.js `express()` (new shared vector
  `observe-offload-hit`; PHP, the Django adapter and .NET used to emit `observed` first).
- **Feeds:** `feeds.js` describes the `stream` and `buffer` reasons; every port's formatter now has feeds.js's sentence
  for every `not_scannable` reason (PHP, Ruby and Rust used the generic sentence for all but `charset` / `partial`), and
  the PHP, Ruby and Rust feeds tests read `python/tests/fixtures/tripwire_feed_golden.json` like Go, JVM, .NET and Python.
- **Go and JVM:** a clean 206 / Content-Range response body gets a `not_scannable` event (reason "partial"), as in JS.
- **Go and JVM observe mode:** the content encoding is read from the app's headers before the head leaves the guard
  (`WriteHeader` / `Flush` / `flushBuffer`), so compression mounted outside the guard no longer marks plaintext bodies
  `not_scannable`.
- **Go:** `Event.Reason` is `"encoding"`, `"charset"` or `"partial"` on a `not_scannable` tripwire event; `OnError` is
  warned once per guard per reason.
- **Python:** a clean, non-empty 206 / `Content-Range` body gets a `not_scannable` event with reason `"partial"` in
  ASGI, WSGI and Django, both modes (a marker in it still blocks / is observed; an undecodable charset wins, as in
  guard.js). `not_scannable` events now carry `reason` after `ref`, as in JS (`encoding` / `charset` / `partial`, plus
  the Python-only `file` / `async` / `unscanned`); the Python runner advertises `charset` and `partial`, so those shared
  vectors now run. `feeds.py` describes the `charset` and `partial` reasons as feeds.js does.
- **JVM:** one decision event per response, as guard.js: an observe-mode `sendError(sc, msg)` after a committed body
  that carried a marker no longer adds a second `observed` event (after the commit the container never sends `msg`, so
  it is not counted).
- **Rust:** the response tripwire is `XDefendLayer::new(o).tripwire()` / `XDefendTripLayer` (its service's body must be
  a `xdefend::tower::ResponseBody`: axum's `Body` with feature `axum`, or http-body-util's `BoxBody` / `UnsyncBoxBody`).
  `XDefendLayer` keeps its `R: From<String>` response-body bound, so `String` and `Full<Bytes>` tower services compile
  again; a plain layer with the option set gives each response a `not_scannable` event and one `on_error` warning
  naming `.tripwire()`. axum's `Body` implements `ResponseBody` only with feature `axum`; the `axum-core` dependency is
  removed. An undecodable charset is scanned as UTF-8 (`not_scannable` when clean and non-empty); UTF-16 labels other
  than `utf-16le` are read both ways; a clean 206 / `Content-Range` response is `not_scannable` (guard.js parity).
  Version note: crates.io already has 0.2.0 (checked 24 Dec 2026); `Options` gained the public field
  `response_tripwire`, so the crate is released as 0.3.0.
- **Response tripwire (JavaScript): PR #47 review fixes.** (1) A body that starts with a byte-order mark is also read in
  the encoding the mark names (UTF-16LE / UTF-16BE / UTF-32LE / UTF-32BE), whatever the declared charset or with none:
  a UTF-16 body labelled `charset=utf-8` used to leave in block mode with no event (a browser lets the BOM win). (2) A
  delivered response with a non-empty `X-Accel-Redirect`, `X-Sendfile`, `X-LiteSpeed-Location` or
  `X-Lighttpd-Send-File` header gets a `not_scannable` event with `reason: "offload"` in `express()` and `worker()`
  (the front server sends a file the guard never saw); any body the app wrote is still scanned and a marker in it is
  refused. (3) Pinned: in block mode a `writeHead()` after the head left throws `ERR_HTTP_HEADERS_SENT` as in plain
  Node; while the response is held the last `writeHead()` wins. Shared vectors: `conformance/tripwire-cases.json` gains
  BOM cases (`requires: ["bom"]`) and offload cases (`requires: ["offload"]`); a port runs them once it advertises the
  capability. `feeds.js` describes the `offload` and `upgrade` reasons; `npm test` now runs the generator's `--check`.
- **Response tripwire (JavaScript): review fixes.** (1) With `compression()` mounted OUTSIDE the guard (the README's own
  setup), `express()` no longer mistakes the outer layer's `Content-Encoding: gzip` for the app's: the app's
  content-encoding is snapshotted once, just before the head or the first byte leaves the guard, and only that snapshot
  decides `not_scannable` / `encoding` (an app-set encoding is still flagged). (2) Block mode keeps the last
  `writeHead(...)` headers for lookups after the response went live, so a content-type (SSE, charset) or content-range
  declared only via `writeHead` is still read after a flush. (3) Charset parameters are removed from `Accept` by parsing
  media ranges and parameters (quoted-string aware, one helper for `express()` and `worker()`); a leftover `charset`
  anywhere gives the app `Accept: */*`. README: Latin-1 / Shift_JIS scanning is now tested (Node), the "headers already
  sent" case is tested, and `req.rawHeaders` / `req.headersDistinct` are documented as unchanged.
- **Response tripwire (JavaScript): never silent, matching the ports.** `guard.js` `express()` and `worker()` now give
  the conformance `expectStrict` answers (the shared vectors' `expect` equals `expectStrict`; the generator fails if they
  drift). (a) A `not_scannable` event goes to `onEvent` for **every** response that cannot be scanned, with a new
  `reason` (`encoding` / `charset` / `partial`, beside `scan_timeout`); the `onError` warning stays once per guard per
  reason. (b) Block mode: `flushHeaders()` scans what is held first (a marker written before the flush is refused, only
  a clean head goes live); a response that goes live early (SSE, a clean flush) keeps being counted up to `maxScan` and a
  delivered marker is recorded as `observed`; a marker in a response whose headers were already sent is recorded as
  `observed`. (c) Block mode: the app sees no `Range` / `If-Range` / `Accept-Charset`, no charset parameter in `Accept`
  and `Accept-Encoding: identity` (express: the shared `req.headers` is restored before the head, a write, a flush or the
  end leaves the guard, so an outer `compression()` still sees the client's value; worker: a new `Request`); a clean 206
  / `Content-Range` body gets a `not_scannable` event (`reason: "partial"`). (d) The body is scanned in its declared
  charset as well as UTF-8 (a BOM-less `utf-16` both endians); an undecodable charset with a clean body gets a
  `not_scannable` event (`reason: "charset"`). (e) Observe mode records at a full `maxScan` window, at end, or when the
  response closes (a client disconnect no longer skips it). Worker: an SSE is no longer skipped — it is returned at once
  and its clone scanned in `waitUntil` (a delivered marker = `observed`). Fail-open default and the Worker timeout rule
  (scan the buffered bytes first) unchanged. `feeds.js` describes the new reasons; `index.d.ts` `reason` widened. New
  shared vectors (`requires: ["charset"]` / `["partial"]`, skipped by ports that do not advertise them) and `{ hex }`
  chunks for non-UTF-8 bodies.
- **Response tripwire: a Worker scan timeout now scans the bytes already buffered first.** Previously a slow dump that
  timed out was reported as `scan_timeout` even when its buffered part already carried a honey-marker (security-review
  finding, MEDIUM). Now a marker in the buffered bytes is a normal hit (block mode 403, observe mode `observed`, the usual
  hit event); only a clean partial falls through to `scan_timeout` (open/closed per `onTimeout`, unchanged). `feeds.js`
  now says a timeout checked "only the first N of M bytes", never "no marker was seen".
- **Response tripwire: a Worker scan timeout is no longer silent, and can fail closed.** The Worker block-mode scan is
  time-bounded (1 s) and still **fails open by default** (a slow scan never takes a site down), but **every** timeout now
  emits a `response_tripwire` event to the local `onEvent` sink with `reason: "scan_timeout"`, `bytesScanned`, `limit`
  (the `maxScan`) and `timeoutMs` (previously only the first timeout per guard was reported, and an observe-mode timeout
  not at all). New option **`responseTripwire.onTimeout: "open" | "closed"`** (default `"open"`): `"closed"` refuses a
  timed-out response with the same 403 as a hit (event action `blocked`, `ref: null`). Any other value throws at create
  time. Timeout events go to `onEvent` only, never the console reporter; `feeds.js` renders them as Informational
  (delivered) / Low (refused), never as a marker leak. Observe mode never blocks; `express()` has no time-bounded scan,
  so `onTimeout` does not apply there.
- **Response tripwire (opt-in, default off): refuse an outgoing response that carries a planted honey-marker.** A new
  `createLiveGuard` option `responseTripwire: { markers, maxScan? }` inspects the OUTGOING response for operator-planted
  markers — a canary API key, a secret-file sentinel — and, in **block** mode, refuses the response in flight (`403
  Forbidden`, the original body discarded) so a data dump carrying a marker never leaves the app; in **observe** mode the
  body is sent unchanged and a new `response_tripwire` event is recorded. The feature is **off** unless `markers` yields
  at least one usable marker; `markers` is a snapshot iterable of opaque strings (**not** a bare string), each **8-512
  chars** (a short marker is a footgun — in block mode a 1-char marker would 403 almost every response, so a non-empty
  list with no usable marker **throws** at create time). The scan is **bounded** by `maxScan` bytes (default 65536,
  clamped `[256, 262144]`); the response is **never buffered past `maxScan`**, so a long or streaming response is scanned
  only up to that many bytes — a marker beyond it, in a response header, or in a JSON-escaped body is not seen. In
  **Express / Connect / node:http** (`express()`) block mode buffers the body up to `maxScan` behind the original
  `writeHead` / `write` / `end` (replayed verbatim on a miss, so content-length framing is preserved) and switches to a
  live pass-through once `maxScan` is reached or on `flushHeaders()` / a `text/event-stream` body (so SSE never stalls);
  observe mode never buffers and adds no latency. In a **Cloudflare Worker** (`worker()`) the handler's `Response` is
  scanned through a **clone** (the original is never read, so fail-open returns it intact), block-mode hit cancels the
  body and answers 403, observe mode returns the response at once and scans in `waitUntil`. **Fail-OPEN everywhere:** any
  wrapper / scan error delivers the original response untouched (onError told), a response whose headers were already
  flushed is delivered, and the tripwire never drops or corrupts a legitimate response, never buffers unbounded, and adds
  nothing when off. The event (`response_tripwire`, action observed/blocked) carries only the minimal PII-light fields —
  method, path (no query), IP / ASN / country, user agent, a timestamp, and the **count** of distinct markers found as
  `ref` — never the response body and never a marker value, and goes to both the local `onEvent` sink and the console
  `reporter` (the pure `feeds.js` formatters recognise it). **No new dependency and no network code:** the whole feature
  lives in `guard.js`, which still imports only `rules.js`; the package stays zero-dependency and zero-network. Default
  off, so an app that sets nothing sees no change. Note: markers derived from `client.js` canaries are not auto-included —
  `client.js` holds only the sha256 hashes, never the raw canary values a response body would contain, so operator-
  supplied markers are the core. Block-mode hardening of the new wrapper: a refused (403) response now swallows any later
  `write()` / `end()` the handler makes (no write-after-end crash, their callbacks still fire); a raw-node SSE stream
  declared only through `writeHead(200, { "Content-Type": "text/event-stream" })` is recognised and streamed live (no
  stall); a **content-encoded** body (`gzip` / `br` / `deflate`, detected from the live or deferred headers in Node) is passed through **unscanned** with a one-time `not_scannable` warning (on `onError`
  and the local `onEvent` sink, never the console reporter) instead of being scanned as ciphertext — mount the guard after
  your compression middleware. In a Worker the body is always scanned as read (the runtime decodes it), so nothing in the
  body's first bytes can switch the scan off; a body still compressed when read simply does not match. The Worker block-mode scan is **time-bounded** so a stream that never closes (a
  long-poll / endless NDJSON) is delivered unscanned rather than hanging the response.
- **Feeds golden: explicit `""` ref / ip and asn 0 are pinned; Go, JVM and .NET keep asn 0 like JS.** Three new cases (`empty-ref`, `empty-ip`, `asn-zero`) in the shared feeds golden, now WRITTEN by `scripts/gen-feeds-golden.mjs` from feeds.js / identity.js (`--check` exits 1 on drift; test/defend-feeds.test.js fails when the Python master or the PHP / Ruby copy drifts; the PHP copy, which had lagged, now carries every case). feeds.js reads `Number.isFinite(asn)`, so an explicit 0 now reaches `autonomous_system` / `source.as` / `Asn` in Go (new `Event.HasASN`, `json:",omitempty"`, zero value unchanged), the JVM (package-private `Event.of` takes an `Integer` asn) and .NET (internal `int?` constructor); a guard-built event still reads 0 as absent, so no decision or live event changes. Python, PHP, Ruby and Rust already matched.

## 0.1.5 — 2026-12-19

The JavaScript package `xdefend` (npm, JSR) moves to 0.1.5; the per-language ports keep their own package versions until each is published to its registry (the Rust crate should go out as 0.2.0: `Info` and `Options` gained public fields).

- **Go + JVM feeds match the shared golden; Go emits only body.unscanned.** Both formatters now keep an explicit `""` ruleId / ref / ip apart from absent where feeds.js reads `??` (Go: new `Event.HasRuleID` / `HasRef` / `HasIP` flags, zero value unchanged; JVM: package-private `Event.of` with JS null semantics), the JVM keeps an explicit `""` product field, `productVersion("")` and `repoId("")` like JS (Go's FeedProduct / FeedOptions still read `""` as "use the default"), and both test suites read `python/tests/fixtures/feeds_golden.json` directly (every case, incl. `empty-ruleid`; the JVM-only copy is gone). The Go guard no longer sends the synthetic `body.uninspectable` rule to `OnEvent` (decision unchanged), matching every other port.
- **Rust port of the feeds sink and the identity deny-list (both opt-in, default OFF).** `Options::on_event` (one
  PII-light `Event` per security event, built only when set, outside the lock, a panicking sink never changes the
  answer), `to_ocsf` / `to_ecs` / `to_siem_event` / `SIEM_COLUMNS` byte-for-byte identical to `feeds.js` (tested against
  `python/tests/fixtures/feeds_golden.json`, empty-ruleid and ip-less cases included), `IdentityKey` / `hash_identity`
  (HMAC-SHA-256 on the crate's own SHA-256, no new dependency, redacted Debug), and `identity_of` + `deny_list` with
  `Info::header_values` (every value of a repeated header, capped at 1,024). `identity_of` runs inline (never skipped,
  fails open on `Err` or panic); the 1,024-value examined-count bound as in the JS core; an identity deny stays local.
- **.NET port of the feeds sink and the identity deny-list (both opt-in, default OFF).** `Options.OnEvent` + `Event` + `Feeds` (`ToOcsf`, `ToEcs`, `ToSiemEvent`, byte-for-byte with the shared golden), and `Options.IdentityOf` / `DenyList` / `IdentityTimeoutMs` + `Identity.HashIdentity` + `Info.HeaderValues(name)`, bounded workers with an inline fallback, cancellation on timeout and exactly-once slot release; local only.
- **JVM port of the feeds sink and the identity deny-list (both opt-in, default OFF).** The Java guard now takes an
  `onEvent` callback (`Options.onEvent`, a `Consumer<Event>`), called inline with the same minimal, PII-light
  `Event` shape as the JS core — no body, no query — on a `rule_match`, a `decoy_hit` and an `identity_denied` (and, at
  the servlet/adapter layer, a strict-uploads `body.unscanned`). Added `com.xtarwall.xdefend.Feeds` (`toOcsf`, `toEcs`,
  `toSiemEvent`, `feedSeverity`, `describeFeedEvent`, `SIEM_COLUMNS`) producing OCSF 1.10.0 / ECS / flat-SIEM rows
  byte-for-byte identical to `feeds.js` (proven against a node-generated golden fixture), and
  `com.xtarwall.xdefend.Identity.hashIdentity` (HMAC-SHA-256 via `javax.crypto`, JDK stdlib only — no new dependency).
  An opt-in `denyList` / `identityOf` / `identityTimeoutMs` blocks a request whose opaque identity token is on the
  operator's local deny-list — fails open, the 1,024-value examined-count bound, whole-token compare, fail-loud on a bad
  list, never rate-limit-counted, and delivered via `onEvent` only (no network path exists in the JVM port). A slow or
  hung synchronous `identityOf` is bounded on a worker thread capped by a 64-permit set; a timeout or start failure
  releases its permit so the deny-list can never silently fail open forever. When every permit is busy, `identityOf`
  runs inline on the request thread (no timer, JS/Python sync parity) instead of being skipped, so load can never
  switch the deny-list off; a timed-out worker is interrupted so a cooperative hang frees its slot. `Info` gains
  `headerValues(String)` (every value of a repeated header, kept separate, filled from the servlet `getHeaders`):
  `identityOf` should read it for a header that can repeat, since a servlet app authenticates with the first value
  while `headers()` holds the Node-joined form. No Maven dependency added; default-off
  behaviour is unchanged. `Info` gains optional `asn` / `country` source enrichment carried only on a feed event.
- **PHP port of the feeds sink and the identity deny-list (both opt-in, default OFF).** The PHP guard now takes an
  `onEvent` callable (called inline with the same minimal, PII-light event shape as the JS core — no body, no query),
  plus `XDefend\Feeds` (`toOcsf`, `toEcs`, `toSiemEvent`, `feedSeverity`, `describeFeedEvent`, `SIEM_COLUMNS`) producing
  OCSF 1.10.0 / ECS / flat-SIEM rows byte-for-byte identical to `feeds.js` (proven against a node golden in
  `php/tests/fixtures/feeds_golden.json`, ip-less cases included), and `XDefend\Identity::hashIdentity` (HMAC-SHA-256 via
  PHP's `hash_hmac`, no new dependency). An opt-in `denyList` / `identityOf` / `identityTimeoutMs` blocks a request whose
  opaque identity token is on the operator's local deny-list — fails open, the 1,024-value examined-count bound,
  whole-token compare, fail-loud on a bad list, never rate-limit-counted, never blocks the IP, and delivered via
  `onEvent` only (no network path exists in the PHP port). PHP has no async/threads, so `identityOf` is called
  synchronously (`identityTimeoutMs` accepted for parity, unused). Among the synthetic body rules only `body.unscanned`
  reaches `onEvent`; an early decoy / blocked-IP answer never emits a phantom event (one request = one event). No
  dependencies added, no network code; default-off behaviour is unchanged. Hardened in review: every event string is
  valid UTF-8 after truncation (an invalid-UTF-8 User-Agent can no longer make the SIEM row's `json_encode` fail),
  `hashIdentity` and the guard's options carry `#[\SensitiveParameter]` and the guard has a redacting `__debugInfo`
  (the HMAC secret never reaches a stack trace or a dump), and with `body.encoding` disabled an oversized form POST
  is still `body.too-large` instead of passing uninspected.

- **Ruby port of the feeds sink and the identity deny-list (both opt-in, default OFF).** `on_event:`, `XDefend.to_ocsf` / `to_ecs` / `to_siem_event` (byte-for-byte the feeds golden), `XDefend.hash_identity` + `Identity::Hasher` (redacted inspect), `deny_list:` / `identity_of:` (inline, fails open, the 1,024-value scan bound, `on_event` only) and `XDefend.header_values` for repeated headers (at most 1,024 values, so hashing each costs at most 1,024 HMACs; never raises on invalid UTF-8); `Identity::Hasher` precomputes its HMAC pads and refuses `Marshal.dump`; the README `identity_of` hashes the value the app authenticates with first and skips empty values; event strings valid UTF-8; no dependencies added.
- **Python port of the feeds sink and the identity deny-list (both opt-in, default OFF).** The Python guard now takes
  an `on_event` callback (called inline with the same minimal, PII-light event shape as the JS core — no body, no
  query), plus `xdefend.feeds` (`to_ocsf`, `to_ecs`, `to_siem_event`, `feed_severity`, `describe_feed_event`,
  `SIEM_COLUMNS`) producing OCSF 1.10.0 / ECS / flat-SIEM rows byte-for-byte identical to `feeds.js`, and
  `xdefend.identity.hash_identity` (HMAC-SHA-256, stdlib only). An opt-in `deny_list` / `identity_of` /
  `identity_timeout_ms` blocks a request whose opaque identity token is on the operator's local deny-list — fails open,
  the 1,024-value examined-count bound, whole-token compare, fail-loud on a bad list, never rate-limit-counted, and
  delivered via `on_event` only (no network path exists in the Python port). A synchronous `identity_of` is the
  supported path; a coroutine is driven on a bounded worker thread (asyncio is not importable in this no-network
  package). No dependencies added; default-off behaviour is unchanged.

- **Contain hooks (opt-in, off by default): end session, rotate key, isolate, bounded tarpit.** With `contain: true`,
  your own `mode: "block"` and a hook you supply under `trap`, the JS guard calls `onEvict(identity, ctx)`,
  `onRotate(keyRef, ctx)` and `onIsolate(component, ctx)` on a high-confidence signal only: the request that itself hit
  a decoy route, presented a canary key, or read a honey record (new `guard.honeyRead(ref, req)`, with the decoy
  guard's new `recordOf(ref)`). `identify(req)` (yours) supplies `{ userId, sessionId }`; `trap.keys` and
  `trap.components` map decoy ids to your own key references and component names (the canary value is never passed).
  Hooks are never awaited on the request path, a hook error goes to `onError` and never changes the answer, and each
  hook is deduped per key (`dedupeSeconds`, default 300; evict per identity; rotate once per key reference per
  process) and capped per minute (`maxPerMinute`, default 30). `trap.tarpit` delays a decoy route's 404 and an already-blocked source's 403 by one bounded wait
  (`delayMs` default 5,000, max 30,000; `maxConcurrent` default 32, max 1,024; fail open; a client that hangs up frees
  its slot). The guard never ends a session, rotates a key or switches anything off itself; a console answer can never
  arm contain. A decoy-ROUTE hit or a honey read (either of which another site can make a user's browser send, cookies
  included) evicts or isolates only on a same-origin script request (Sec-Fetch-Site / Origin) carrying an identity
  from `identify` (which must return a server-verified identity, synchronously); a route isolates only if listed in
  `trap.isolateOnRoute`. In a Worker, hook tasks go to `waitUntil` before the tarpit delay. `honeyRead` resolves
  the source IP one way for every request shape: a trusted `{ ip }` you pass, then `ipOf`, and `cf-connecting-ip`
  only on a guard running as a Worker. Default off, so an app that sets nothing sees no change: every conformance answer is unchanged. No new
  dependency and no network code. JavaScript package only; the language ports follow.
- **Identity deny-list (opt-in, default off): block an inbound request by identity token, in-process.** Two new
  `createLiveGuard` options block a request from a known-bad identity — a leaked session, a banned user id, a revoked
  API key — before your handler runs: `identityOf(info)` returns the request's opaque identity token(s), and `denyList`
  is the iterable of opaque tokens to block (stored as a `Set`, O(1) membership). The feature is **off** unless both are
  given and the list is non-empty. The guard does **no crypto and never sees a raw identity**: the operator supplies
  already-opaque tokens on both sides. A match answers `403 Forbidden` in block mode and is only recorded (a new
  `identity_denied` event through the local `onEvent` sink; never the raw token) in observe mode; a hit is never
  rate-limit-counted and never locks the source IP out. An identity deny stays **local** — unlike a rule match or a
  decoy touch it is **never** sent to the console / `reporter` (nothing about an identity leaves the process, pending the
  privacy review). `identityOf` runs in the request path and may be async and may return a string, an array, or an object
  of string values; a throw or rejection fails **open** (reported to `onError`, the request falls through to the ordinary
  rules). A promise it returns is **bounded** by `identityTimeoutMs` (default 50 ms, clamped `[1, 5000]`) so a hung
  callback cannot stall the request — a timeout is treated as no identity (fail open). Deny-set membership is tested
  **during** iteration (short-circuit) over a **bounded** scan, so a deny-listed token is caught regardless of its
  position up to the bound rather than skipped by a reordered, bulk-hashing `identityOf`. A **non-empty** `denyList` that
  yields no valid string token **throws** at create time (fail loud, not a silently-off control). `denyList` is read once
  at create time. A new, separate `identity.js`
  (exported as `hashIdentity`, **not** imported by the guard) turns an identity value into the opaque token with
  `HMAC-SHA-256(secret, value)` over the Web Crypto global (Node 20+ and Workers), so a low-entropy id or email cannot
  be recovered by hashing candidates. **Local only — no new dependency and no network code:** the deny-list is operator
  config, the guard neither fetches it nor reports identities anywhere, and `guard.js` / `rules.js` / `client.js` stay
  zero-dependency and zero-network. Default off, so an app that sets nothing sees no change.
- **Feeds: `onEvent` sink + pure OCSF / ECS / SIEM formatters, for a SIEM / SOAR / identity provider.** A new `onEvent`
  option on `createLiveGuard` is a local callback the guard calls once for each security-relevant event it already
  produces — a rule match (observe or block), a decoy / canary hit, a slam block — in local-only mode and with a
  console reporter alike. It gets the SAME minimal, PII-light fields the console reporter is given (rule id, action,
  method, path **without** its query, IP / ASN / country, user agent, a timestamp) — never a request body and never a
  query string. It is fire-and-forget (never in the request path; a Worker's `waitUntil` keeps it alive), a throw or a
  rejection in it reaches `onError` and never the request, and it adds **no network code** to the guard: the package is
  still zero-dependency and zero-network. Default off — an app that sets no `onEvent` sees no change and queues nothing.
  A new `feeds.js` (exported from the package) adds the **pure** formatters `toOcsf` (OCSF 1.10.0 Detection Finding,
  matched to the envelope `@xtarwall/xwatch` ships), `toEcs` (Elastic Common Schema) and `toSiemEvent` (a flat
  Sentinel-style row reusing XWatch's column names), plus `feedSeverity` / `describeFeedEvent` / `SIEM_COLUMNS`. They do
  no I/O. **Shipping events to a SIEM / Splunk HEC / Microsoft Sentinel / a SOAR / an identity provider is the host
  app's own job, with the host app's own network client** — see `examples/feeds/` for a bounded, batched recipe.
- **Go port: feeds (`OnEvent` + OCSF / ECS / SIEM formatters) and the identity deny-list.** The `go/` guard gains the two
  opt-in, default-off features above, faithful to the JS core and proven by native Go tests (`go/feeds_test.go`,
  `go/identity_test.go`), standard library only — no new dependency, no network code. `Options.OnEvent func(Event)` is a
  local sink called once per security-relevant event (rule match, decoy hit, `body.unscanned`) with the same PII-light
  fields (no body, no query); nil (the default) is zero overhead. `ToOCSF` / `ToECS` / `ToSIEMEvent` (plus `FeedSeverity`
  / `DescribeFeedEvent` / `SIEMColumns`) are pure, producing shapes identical to `feeds.js`. `IdentityOf func(Info)
  []string` + `DenyList []string` block a request from a known-bad identity (`403`, rule `identity.denied`) before the
  handler runs, recorded only via `OnEvent` in observe mode, never over any feed; `HashIdentity(secret, value)` is
  HMAC-SHA-256 (`crypto/hmac`), byte-for-byte the JS token. A hostile `IdentityOf` is run on its own goroutine and raced
  against `IdentityTimeoutMs` (default 50 ms), failing OPEN on timeout / panic / error; the examined-token scan keeps the
  JS core's 1024 bound and compares tokens whole; a bad `DenyList` panics at `New` (fail loud). Go's `IdentityOf` is
  synchronous (no promises), so unlike JS every call is raced through the timeout. Default off — an app that sets none of
  these sees no change (the conformance suite is unchanged).
- **Open-source verifier for the signed record and evidence trace packs (`verify/`).** `node verify/xtarwall-verify.mjs
  <export.json> --pubkey <org.pub.pem>` checks an Xtarwall ledger export offline: seq 1..n, every link and hash (v1,
  v2 and compacted v2 records), every Ed25519 signature, the export's org, and optional checkpoints (`--checkpoint`:
  signed, linked in order, and the chain must reach each head, so a shortened chain fails). Orgs with rotated keys pass
  their key list with `--root <ledger-root.pub.pem>`: every key must be root-endorsed and the ring head must match.
  `... trace <pack.json | dir>` checks an evidence trace pack: its domain-separated entry chain, completeness (header,
  close count, head), custody fields, and the ledger records inside it; `--export` also proves the pack is sealed in
  the org's ledger. Without `--pubkey` a pack is reported INTACT ONLY, never PASS. Exit 0 = PASS, 1 = FAIL, 2 = usage;
  `--json` for machine output. One file, `node:crypto` only, no network; not shipped in the npm package. Fixtures were
  made with Xtarwall's real signers and throwaway keys (`verify/test/fixtures/README.md`); `npm run test:verify`.

- **`strictUploads` (opt-in, default off): fail closed on an un-inspectable multipart part.** A multipart body can carry
  a part the guard cannot fully inspect — opaque binary bytes it does not decode, or bytes past the read budget
  (`maxRead` / `maxBody`). By default the upload keeps working: the part passes un-scanned (the documented 0.1.4
  behaviour, unchanged). With `strictUploads: true` (JS core and Cloudflare Worker), `strict_uploads=True` (Python) or
  `Options.StrictUploads` (Go), block mode refuses such a request with `403 Forbidden` in every adapter — the JavaScript
  core and the Python and Go middleware, the same answer the guard gives for an un-inspectable body — while observe mode
  only records it (rule `body.unscanned`, never blocked, never rate-limit-counted). Default off, so an app that sets
  nothing sees no change.
  It covers multipart parts only (a non-multipart declared-binary body is not refused) and does nothing when body
  inspection is off. No new dependency and no network code. Implemented in the JS core, Python and Go; the JVM, PHP,
  Ruby, .NET, Rust and front-door ports follow in a later wave.
- **Conformance capability gating.** `conformance/http-cases.json` cases may now carry `options` (passed to the guard
  the runner builds) and `requires` (capabilities the port must advertise); a case requiring a capability a runner does
  not advertise is skipped, not failed, so a port can turn a behaviour on later without changing the shared cases. New
  `strictUploads` cases (an opaque binary part, an over-budget part, and a strict-off control) exercise it.

## 0.1.4 — 2026-12-17

### @xtarwall/xdefend 0.1.4 (the npm / JSR package)

- **One design for request bodies: every reading of a body is checked whole and on its own.** The guard inspects a
  raw-text view of the entire body (bounded by `maxBody`) as its own view, alongside the parsed views (JSON, including
  a leading `json.Decoder`-style first value, form and multipart fields), and never concatenates-then-cuts. Delimiter,
  `filename`/`filename*` and epilogue tricks can no longer hide bytes from the raw view; a `filename*` that is not
  RFC 2231 and a backslash in a multipart boundary are treated as a disagreement and refused.
- **Wide-charset JSON is read the way the app reads it**, and a negative amount hidden inside a repeated or array-valued
  key (`amount`, `price`, `quantity`, …) is caught by the money rule.
- **Absolute-form request targets** (`GET http://host/path …`) are reduced to the path the app routes by (WHATWG
  `pathname`, else the text after the authority), in both the guard and the decoy client, so a rule cannot be dodged by
  sending an absolute URL.
- **Decoy client:** a full block table now drops the block that ends soonest instead of wiping every block.
- **Rules as data.** The JavaScript rules are the one source of truth and are exported to `rules/rules.json` (and the
  copies bundled with each language port) by `scripts/export-rules.mjs`; a shared conformance suite
  (`conformance/cases.json`) holds the JavaScript guard's answer for every fixture, so every port is held to the same
  decisions. No behaviour of the shipped JS changed beyond the body-handling fixes above; still no network code and no
  dependencies.

### Protect any server, in any language (in this repository — not in the npm or JSR package)

- **Front door.** A reverse proxy (`front/`) puts the guard in front of any upstream in any language, with a block-mode
  proxy image, plus **forward-auth** mode for nginx (`auth_request`), Traefik (`forwardAuth`), Caddy (`forward_auth`)
  and Envoy (`ext_authz`): exact-match of the proxy's own headers, with underscore twins denied.
- **Language ports (each a separate package, not yet on its own registry).** The same guard and the same answers as the
  JavaScript package, checked against the shared conformance suite: **Python** (`python/`, PyPI), **Go**
  (`go/`, net/http middleware, module tag), **Java + Kotlin** (`jvm/`, Servlet filter + WebFlux, Maven Central),
  **PHP** (`php/`, PSR-15 / Laravel / Symfony / WordPress, Packagist), **Ruby** (`ruby/`, Rack / Rails / Sinatra,
  RubyGems), **Rust** (`rust/`, tower Layer for axum/hyper + actix-web middleware, crates.io) and **.NET**
  (`dotnet/`, ASP.NET Core middleware, NuGet). Each port carries its own version (`0.1.3`) and publishes to its own
  registry under the maintainer's accounts.
- **Rust multipart fix:** a multipart boundary that is present but unparsable is now treated as uninspectable (`403`)
  instead of being read as plain text.

`@xtarwall/xdefend-console` stays at `0.1.2` (unchanged).

## 0.1.3

### @xtarwall/xdefend 0.1.3

- **New default output: one local hint line (on unless `hints: false`).** In local-only mode (no reporter), the first rule match a
  process records (observe) or the first request it blocks (block mode) logs one line through `console.info`: what
  happened, and what XShield from xtarwall.com adds. Once per process (a Worker: once per isolate), never per request,
  never with a reporter; the line holds the rule id and the mode only, never request data, and a console that throws is
  ignored. A guard with `hints: false` does not use up the line. Typings: `hints?: boolean`.
- No other behaviour changes; still no network code and no dependencies.

### XDefend check GitHub Action (new; in this repository, not in the npm or JSR package)

- `uses: xtarwall/xdefend@v1`: a static, offline CI check of the checked-out repo. It reports whether
  `@xtarwall/xdefend` is installed, whether a guard is wired in (Express / Connect `app.use`, a `node:http` handler, a
  Worker's `fetch`), the mode it starts in and whether decoys are set, in a job summary table with annotations.
  `require: none | installed | wired | block` decides when it fails the job (default: report only); a mode it cannot
  read statically is "could not read", never a guess. `tips: false` hides the closing XShield / XDefeat block.
- Built for untrusted pull-request content: linear-time reading (no backtracking regex over a file), limits on files,
  bytes, folder entries, guards and mounts, and a 60-second budget; a scan a limit stops is "partial" and never meets
  `require`. Tests, fixtures and examples are not read; a mount counts only in the guard's own file or a file that
  imports it from there; `guard.decide()` is not counted as a mount. Repo text cannot forge workflow commands
  (`::` or `##[`), and the summary and annotations are capped. `ignore` input, `partial` output.
- A self-test workflow runs the action on five fixtures (`test/fixtures`); `npm test` runs the scanner tests,
  including 1 MB adversarial files with a time limit.

`@xtarwall/xdefend-console` stays at 0.1.2 (unchanged).

## 0.1.2 (both packages)

### @xtarwall/xdefend 0.1.2

- **Slam (new, off by default).** `createLiveGuard({ trap: { slam: true } })` lets a verified console answer deny a
  path, or switch on a shipped rule, that Xtarwall proved for your organisation: `403` even in observe mode. Slam is
  off unless you set `trap.slam`; it only blocks a path Xtarwall proved for your org. Never with `allowBlock: false`;
  at most 100 at once; each for at most a day per answer; `"/"`, wildcards, query strings, unknown rules and malformed
  entries are refused; paths compare in one canonical form (`trap.caseSensitivePaths` for case-sensitive routes).
- A slam blocks its exact path only, never the paths below it, and only the one method it carries (`HEAD` counts as
  `GET`); a slam without a method is refused. The path clean-up is the same `slamPath` the Xtarwall engine uses.
- Every answer carrying a slam list replaces the list; an empty list (`slam: []`) clears every slam.
- Each slam applied and each request a slam blocked is handed to the reporter's optional `trap()` as a minimal event.
- `guard.trap()` returns `{ slam, slams }`. Typings: `trap` option, `Slam`, `LiveReporter.trap?`, `ConsoleAnswer.slam`.
- No other behaviour changes; still no network code and no dependencies.

### @xtarwall/xdefend-console 0.1.2

- Passes a verified answer's `slam` list to the guard untouched (it never creates a slam).
- New `trap(kind, info)`: sends `rule_slammed` and `slam_blocked` events, signed, to `<consoleUrl>/api/defend/trap`
  (at most 256 waiting, at most 3 retries with the same event id); other kinds are ignored. `drain()` waits for them.
- devDependency `@xtarwall/xdefend` ^0.1.2 (the tests need the slam-capable guard).

## 0.1.1

- Console and decoy report URLs must be https (plain http only for localhost, 127.0.0.1 or [::1]; user-info refused).
- SSRF rule catches metadata addresses embedded in URL hosts and restores the literal metadata-address check.

## 0.1.0

- Core with no network code; console reporting moved to the `@xtarwall/xdefend-console` plug-in.
