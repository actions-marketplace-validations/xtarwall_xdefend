# xdefend-console

The Xtarwall console plug-in for the [XDefend](https://crates.io/crates/xdefend) Rust guard. It is the ONLY part of
XDefend for Rust that talks to the network; the guard crate itself has no network code.

```toml
[dependencies]
xdefend = "0.6"
xdefend-console = "0.1"
```

```rust,no_run
use std::sync::Arc;
let rep = xdefend_console::ConsoleReporter::new(xdefend_console::ConsoleOptions {
    console_url: "https://console.example".into(),          // https; plain http only to localhost / 127.0.0.1 / [::1]
    org_id: "00000000-0000-4000-8000-000000000000".into(),  // your org's UUID
    trip_key: std::env::var("XTARWALL_TRIP_KEY").unwrap(),   // base64url, at least 32 bytes; stays on your server
    ..Default::default()
})
.unwrap();
let guard = xdefend::XDefend::new(xdefend::Options {
    reporter: Some(Arc::new(rep)),
    trap: Some(xdefend::Trap { slam: true, ..Default::default() }), // optional: apply the console's slam list
    ..Default::default()
});
# let _ = guard;
```

One reporter per live guard. On a config reload, keep the same reporter (an `Arc`) and drop the old guard BEFORE
building the new one: the reporter then re-attaches to the new guard, whose first tick pulls the console's mode, blocks
and slams at once. Building the new guard while the old one is still alive panics with "live guard: console reporter:
already attached to a live guard" (it fails loudly; no guard runs without its reporter).

## What it sends, and what it accepts

- Each rule match: a signed event to `<console>/api/defend/event` with only `v, orgId, eventId, ruleId, action, count,
  observedAt, source{ip, asn, country, userAgent, method, path}`. The path comes from the raw target with the query and
  every `;params` cut. Never a body, query, cookie, session or other header. Every string is cut to its cap (ip 64,
  country 8, userAgent 512, method 16, path 512).
- Every `pull_seconds` (default 30; 0 = never): a signed pull to `<console>/api/defend/pull`.
- Each slam action (`rule_slammed` / `slam_blocked`): a signed event to `<console>/api/defend/trap`.
- TripBuffer releases (`ConsoleOptions::trip_release`, default off): `reporter.trip_release(&rel)` POSTs
  `{v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256, source:{ip, asn, country}}, rows}`
  (nothing else) to `<console>/api/defend/trip-release` with the org id (lower case) in `x-xtarwall-defend-org` and the
  signature over the exact body bytes. A 429 is retried up to 3 times after its `retryAfterSeconds`; a 401 means the trip
  key was rotated (re-pull it). It returns the release id only when the console recorded it and an error otherwise.
- Signature: header `x-xtarwall-defend-signature: t=<unix s>,v1=<hex HMAC-SHA256(K, "<t>.<body>")>`, with
  K = HMAC-SHA256(trip key, `"dh-defend-v1"`).
- Answers: any 200 may carry one. It is applied only when there is exactly one signature header, it is signed within
  300 s of now, the declared and actual length are at most 1,000,000 bytes, the HMAC over the exact bytes verifies
  (constant time), the JSON parses, and `orgId` is yours. Each field (mode, disable, block with blockSeconds, slam)
  applies only when its signed time is not older than the newest answer that carried that field. A pull answer with an
  older field asks for one early re-pull in 1 s, once per cycle. The guard bounds every field again.

## Bounds

- It never runs in the request path: the guard's calls only queue work for the reporter's own threads.
- Each POST has one deadline (`timeout_ms`, default 3000, 100..30000) over connecting, TLS, sending, the response head
  and the answer body. The only exception is host name resolution, which the system resolver does not let anything
  interrupt.
- No environment proxy is used, no redirect is followed, and at most 1 MB + 1 byte of an answer is read.
- At most `max_in_flight` POSTs at once (default 16, 1..256). Events and trap events share `max_in_flight - 1` slots in
  one FIFO; a finishing POST hands its slot to the oldest waiting work. The last slot is kept for the pull (with 1, the
  pull goes to the head of the FIFO).
- Repeats of one (rule, action, source key) within `coalesce_ms` (default 5000, 0..60000) ride along as one event with
  a count. The source key is the guard's: IPv4 as is, IPv6 by its /64, IPv4-mapped as IPv4, every non-IP source `-`.
- At most 5,000 sources waiting, at most 312 of them from one IPv4 /24 or IPv6 /48 and 500 from one /16 or /32. Each
  entry has one batch in flight at a time.
- A 429, 5xx or unreachable console is retried at most 3 times (2, 4, 8 s) with the SAME event id, then dropped
  (`on_error`).
- Trap events: at most 256 outstanding, retried 3 times (1, 2, 4 s) with the same id.
- Drops at a cap reach `on_error` at most once a second, with a count, never on the request thread.

## Decoy touches

`DecoyReporter` sends one signed report per decoy touch to the report URL from your decoy mint response. It signs with
header `x-xtarwall-signature` and the RAW trip key. The body is `v, orgId, decoyId, tripId, observedAt, source`, then
an optional `request` object (left out when empty): the request's `fetchSite` / `fetchMode` (Sec-Fetch-Site /
Sec-Fetch-Mode, known values only) and, for a canary, `presentedHeader` / `presentedScheme` (the header and scheme that
presented it, from `DecoyHit::header` / `scheme`).

```rust,no_run
# let info = xdefend::Info::default();
let decoys = xdefend_console::DecoyReporter::new(xdefend_console::DecoyOptions {
    report_url: "https://console.example/api/decoys/report".into(),
    org_id: "00000000-0000-4000-8000-000000000000".into(),
    trip_key: std::env::var("XTARWALL_TRIP_KEY").unwrap(),
    ..Default::default()
})
.unwrap();
// where your decoy guard reports a hit (`hit` from DecoyGuard::inspect; from_hit adds a canary's header + scheme):
// decoys.trip(&hit.decoy_id, &xdefend_console::DecoyTouch::from_hit(&info, &hit));
decoys.trip("decoy-id", &xdefend_console::DecoyTouch::from_info(&info));
```

Caps:

- Repeats of one (decoy, source key) within `coalesce_ms` (default 5000) are not sent again. At most 5,000 such pairs
  are held, 312 per /24 or /48 and 500 per /16 or /32.
- At most 256 reports outstanding, 16 per /24 or /48 and 25 per /16 or /32. The last 16 slots go only to a network with
  none open.
- A touch past a full window table is sent uncoalesced, rate-bounded: 10/s (burst 20) per /16 or /32 (checked first),
  2/s (burst 4) per /24 or /48, 50/s in all, plus a 10/s reserve for a quiet network's first touch (its /16 or /32
  quiet too), of which one /16 or /32 takes at most 1/s.
- At most 4 retries within 20 s, honouring Retry-After, with the same trip id. At most 100 reports wait to retry.

## Tests

`cargo test` runs the reporter against a fake transport (no socket) and the default transport against loopback servers
on 127.0.0.1: a trickling body cut off at the deadline, a redirect not followed, the environment proxy ignored, the 1 MB
cap. Nothing ever contacts a real console.

Licence: Apache-2.0.

## A hung DNS lookup and the whole-call deadline, per port

The system resolver (`getaddrinfo`) takes no timeout, so each port's real behaviour is stated here:

- **JS**: the built-in `fetch` rejects at `timeoutMs` (`AbortSignal.timeout`), though Node's lookup thread stays busy
  until the resolver returns. The decoy reporter also races each attempt against `timeoutMs`, and the console
  reporter's slots are leases reclaimed after `timeoutMs` + 1 s, so a `fetch` that ignores its signal never holds a
  slot. Bounded.
- **Python**: calls to the same (host, port) share one in-flight lookup; a call waits for a lookup slot up to its own
  deadline, and stops waiting for the lookup at that deadline (status 0). One name holds at most 2 of the 4 shared
  slots, and the policy pull has one reserved slot of its own (at most 5 lookup threads), so names a resolver hangs
  on cannot take the slot the pull needs. Bounded.
- **Go**: `net/http`'s resolver follows the request's `Client.Timeout`. Bounded.
- **.NET**: `HttpTransport`'s cancellation token covers the lookup, and the reporter bounds every transport,
  a custom `ITransport` included, at `timeoutMs` + 1 s. Bounded.
- **JVM**: the default transport waits at most `timeoutMs` for the whole exchange, lookup included; the
  `HttpClient` thread may stay busy until the resolver returns. Bounded for the caller.
- **Rust**: `ureq` resolves with the system resolver, which the deadline cannot interrupt: a hung lookup holds that
  sender thread until the resolver returns. NOT bounded.
- **PHP**: curl's `CURLOPT_TIMEOUT_MS` covers the lookup only when libcurl has an asynchronous resolver (threaded or
  c-ares; `curl_version()['features'] & CURL_VERSION_ASYNCHDNS`, true in most builds). A build with the synchronous
  resolver blocks until the resolver returns. Bounded only with an asynchronous resolver.
- **Ruby**: `Net::HTTP`'s `open_timeout` does not reliably interrupt `getaddrinfo` (Ruby 3.3 made name resolution
  interruptible; not tested here): a hung lookup can hold that sender thread until the resolver returns. NOT bounded.

## Exporters: OTLP logs and syslog over TLS (cargo feature `exporters`, default OFF)

`xdefend-console = { version = "...", features = ["exporters"] }` adds `xdefend_console::exporters`, which sends the
guard's events to an OpenTelemetry collector (`otlp_log_exporter`, OTLP/HTTP JSON through ureq) or a syslog server
(`syslog_exporter`, RFC 5424 over TLS with rustls, port 6514), the same way as the JavaScript, Python, Go, Ruby, JVM
and .NET exporters. Without the feature nothing of it is compiled in. Nothing is sent unless you build one and call
`push(&ev)` from `on_event`; `close()` (or drop) at shutdown.

- A bounded queue (`max_queue`, default 1000) and one sender thread: `push` never blocks; a full queue drops the new
  event (counted in `stats()`, `on_error` told at most once a second). A failed batch is dropped, never retried.
- Egress only to the endpoint you give: no environment proxy, redirects never followed, the certificate and host name
  always verified (the webpki roots, or ONLY your private CA through `ca_pem`) and plain http or TCP accepted only for
  localhost, 127.0.0.1 or ::1.
- One total deadline (`timeout_ms`, default 5000): the OTLP request, and the syslog connect, handshake and write (the
  socket is shut down when it passes). The collector's response body is never read.
- By default a record carries only type, action, ruleId, method, path, ip, timestamp, expires and identity.hash;
  formatters see the path cut from the raw target (`report_path`). Errors name the host only.
- `format_syslog` gives the same bytes as the JavaScript `formatSyslog` for the same record.
