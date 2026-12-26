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
- Never in the request path: the guard's calls only queue work for background threads; bounded queues, coalescing and
  per-network shares (5,000 sources, 312 per /24 | /48, 500 per /16 | /32); the pull never waits behind events. No
  environment proxy, no redirects, one deadline (`timeout_ms`) over each whole call (only DNS is left to the system
  resolver). Pre-forking servers (Puma cluster, Unicorn): a forked child starts with empty queues.

Requires the core gem with the reporter API (`xdefend` >= 0.1.11). Apache-2.0.
