# xdefend-console (Ruby)

The Xtarwall console plug-in for the XDefend Ruby guard (gem `xdefend`): the ONLY XDefend for Ruby code that talks to the
network, kept in its own gem so the guard has no network code at all. Standard library only (Net::HTTP, OpenSSL HMAC,
JSON), Ruby 3.1+.

```ruby
require "xdefend/console"

reporter = XDefend::Console::Reporter.new(console_url: "https://<your console>", org_id: "<org uuid>",
                                          trip_key: ENV.fetch("XTARWALL_TRIP_KEY"))
use XDefend::Rack, XDefend.create(mode: :observe, reporter: reporter, trap: { slam: true })
```

- **Reporter** (`reporter:` on `XDefend.create`, one per guard): each rule match becomes a minimal signed event (rule id,
  action, count, method, path without query or `;params`, IP / ASN / country, user agent, time; never a body, query,
  cookie or other header) to `<console>/api/defend/event`; a signed pull every `pull_seconds` (30; 0 = never); each slam
  action to `<console>/api/defend/trap`. An answer is applied only when its signature (HMAC-SHA256 with the key derived
  from your trip key) verifies over the exact body, inside +-300 s, at most 1 MB, for your org; each field (mode,
  disable, block, slam) only when not older than the newest answer that carried it. Slams apply only with
  `trap: { slam: true }`. Options: `pull_seconds`, `timeout_ms` (3000), `max_in_flight` (16), `coalesce_ms` (5000),
  `on_error`, `now`, `transport`.
- **DecoyReporter**: `trip(decoy_id, {"ip", "headers", "method", "url", ...})` from your decoy route or canary check
  sends a signed touch to `report_url` (retries within 20 s, coalesced per decoy and source, bounded per network).
  Give it to the decoy guard (`XDefend.decoys(routes:, canaries:, reporter: decoy_reporter)`) and, with a console
  `Reporter` on the live guard, every decoy hit is reported by the guard itself: a canary with `presented` (the header +
  scheme that presented it) and the request's Sec-Fetch-Site / Sec-Fetch-Mode; a decoy route hit that also presents a
  canary is reported as both (the answer stays 404). Your own check outside the guard calls
  `reporter.trip(hit["decoyId"], XDefend::DecoyGuard.presented(info, hit))`.
- Never in the request path: the guard's calls only queue work for background threads; bounded queues, coalescing and
  per-network shares (5,000 sources, 312 per /24 | /48, 500 per /16 | /32); the pull never waits behind events. No
  environment proxy, no redirects, one deadline (`timeout_ms`) over each whole call (only DNS is left to the system
  resolver: see the last section). Pre-forking servers (Puma cluster, Unicorn): a forked child starts with empty queues.

Requires the core gem with the reporter API (`xdefend` >= 0.1.12). Apache-2.0.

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

## Exporters: OTLP logs and syslog over TLS (opt-in, default OFF)

`require "xdefend/console/exporters"`, then `x = XDefend::Console::Exporters.otlp(endpoint: "https://collector:4318/v1/logs")`
or `XDefend::Console::Exporters.syslog(host: "siem.example")` (RFC 5424 over TLS, port 6514) and call `x.push(ev)` from
`on_event`; `x.close` at shutdown. The same rules as the JavaScript exporters: a bounded queue that drops instead of
blocking, redirects refused, no environment proxy, the certificate always verified (`ca_file` for a private CA), plain
transport only to loopback, only allow-listed fields with the cut report path, and errors that name the host only.
Each send (name lookup, connect, TLS handshake, write and, for OTLP, the status line; the response body is never read) has
one total deadline (`timeout_ms`, default 5000). `flush` and `close` each return within twice that plus half a second;
`close` then stops the sender and counts what is still queued as dropped. A `ca_file` is the
only trust for that exporter and never joins OpenSSL's process-wide default store. Fork safe: a Puma or Unicorn worker
forked after the exporter was built gets its own queue and sender thread, its own connection (the parent's TLS session is
left alone) and its own pid as the syslog PROCID.
