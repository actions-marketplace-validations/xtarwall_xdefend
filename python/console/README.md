# XDefend console plug-in for Python (xdefend-console)

The optional console plug-in for [XDefend for Python (`xdefend`)](https://pypi.org/project/xdefend/). It is **the only
part of XDefend for Python that talks to the network**: it signs and sends the guard's events, decoy touches and slam
events to your Xtarwall console, pulls the console's signed answers, and hands the guard only the answers whose
signature verifies. A port of `@xtarwall/xdefend-console` (`console/console.js`): the same endpoints, fields, headers,
bounds and retries. Pure Python 3.9+, standard library only. Licence: Apache-2.0.

```sh
pip install xdefend xdefend-console
```

`xdefend-console` needs `xdefend>=0.1.10`. **Publish order:** bump and publish the core `xdefend` 0.1.10 first, then
`xdefend-console` 0.1.0 (published the other way round, `pip install xdefend-console` cannot resolve its dependency).

```python
from xdefend import create_guard, create_decoy_guard
from xdefend_console import create_console_reporter, create_decoy_reporter

decoys = create_decoy_guard(routes=[{"decoyId": "<decoy id>", "path": "/admin-old"}], reporter=create_decoy_reporter(
    report_url="https://<your console>/...", org_id="<org uuid>", trip_key="<trip key>"))
guard = create_guard(mode="observe", trap={"slam": True}, decoys=decoys, reporter=create_console_reporter(
    console_url="https://<your console>", org_id="<org uuid>", trip_key="<base64url, server-side only>"))
```

Pass the decoy guard to `create_guard(decoys=...)`: its routes are checked only there, and a decoy touch reaches
`report_url` only from a guard that also has a console reporter (as in JavaScript).

- `console_url` / `report_url` must be `https://` (plain `http://` only for `localhost`, `127.0.0.1`, `[::1]`); no user
  name or password in the URL. `org_id` is a UUID; `trip_key` at least 32 bytes (base64url). One reporter per guard.
- **Events** to `<console_url>/api/defend/event` (rule id, `observed`/`blocked`, count, method, path without query, IP,
  ASN, country, user agent, time), at most one per rule and source every `coalesce_ms` (5 s) with a count (the source
  is the guard's source key: an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4; at most 5,000 sources waiting, at
  most 312 of them from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32; a retry keeps its event id);
  **pulls** to
  `/api/defend/pull` every `pull_seconds` (30; 0 = never); **trap events** (`rule_slammed`, `slam_blocked`) to
  `/api/defend/trap`, at most 256 waiting, 3 retries with the same event id; **decoy touches** to `report_url`, signed
  with the trip key in `x-xtarwall-signature`, at most 4 retries within about 20 s, at most 100 waiting to retry and
  256 outstanding (queued + in flight + retrying); past that a touch is dropped. Repeats of one (decoy, source) within
  `coalesce_ms` (5000; 0 = every touch) are not sent again (the console already has that touch); at most 5,000 (decoy,
  source) pairs in that window, 312 from one IPv4 /24 or IPv6 /48 and 500 from one /16 or /32 (past that a touch is
  sent without coalescing, rate-bounded: 2/s per /24 | /48 with a burst of 4, 50/s in all with a burst of 50, plus
  10/s kept for a quiet network's first touch, at most 1/s of them per /16 | /32, dropped past that;
  known limit: ~10+ /16s taking turns can still use up the shared reserve, decoy telemetry only); at most 16 outstanding from one /24 | /48 and 25
  from one /16 | /32 (with `coalesce_ms` 0 too), the last 16 of the 256 slots only for a network with none open; a non-IP source is never coalesced with
  another. Drops reach `on_error` at most once a second with a count, from the sender thread (never the request
  thread). The touch path is built from the raw target with `;params` (raw or encoded `%3B` / `%253B`) cut before
  decoding: `/a;token=x%2FS3CR3T/.env` is sent as `/a/.env`. Every source string is cut
  before it is sent: ip 64, country 8, user agent 512, method 16, path 512 characters.
- **TripBuffer releases** (`trip_release=True`, default off): `reporter.trip_release(release)` POSTs
  `{v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256, source:{ip, asn, country}}, rows}`
  (nothing else) to `<console>/api/defend/trip-release` with the org id (lower case) in `x-xtarwall-defend-org` and the
  signature over the exact body bytes. A 429 is retried up to 3 times after its `retryAfterSeconds`; a 401 means the trip
  key was rotated (re-pull it). It returns `{"releaseId": ...}` only when the console recorded the release and raises
  otherwise. Off, it raises and sends nothing.
- **Answers** apply only when `x-xtarwall-defend-signature` verifies (HMAC-SHA256 over the exact body, within 5 minutes,
  key `HMAC-SHA256(trip key, "dh-defend-v1")`), the body is at most 1 MB, it names your org; each field it carries (mode,
  toggles, block list with its seconds, slam list) applies only when its signed time is not older than the newest
  answer that carried that field (a replayed or reordered older answer never rolls a field back, and an event answer
  carrying only a block never makes a later-arriving pull lose its mode or slam list). A pull answer with an older field
  asks for one early re-pull (1 s; never chained).
- It never sits in the request path: work goes to a background sender (started on first use and again after a fork),
  and a forked child (gunicorn / uwsgi preload) starts with fresh locks and empty queues,
  every call has one deadline for the whole call, reading the answer included, as `AbortSignal.timeout` in JS
  (`timeout_ms`, 3 s; decoy 5 s; a hung DNS lookup included: see the last section), at most `max_in_flight` (16) run at once: events
  and trap events share `max_in_flight - 1` slots in one queue (a finishing call hands its slot to the next; nothing
  spins while the console is slow) and the pull keeps the last one, so a flood of events never delays a policy update
  (with `max_in_flight=1` the pull goes to the head of the queue); a `429`/`5xx`/unreachable console is retried at most
  3 times then dropped (`on_error`); events dropped at a cap reach `on_error` once a second with a count, never on the
  request thread. No environment proxy; redirects are not
  followed. `transport=` takes your own `(url, headers, body, timeout_s) -> (status, headers, body)` (tests use a fake).

Tests: `python -m pytest` in `python/` runs them with the guard (`tests/test_console.py`, a fake console that checks
every signature, plus one loopback server for the real timeout).

## Link this terminal's sign-in approval (`xdefend login`)

`npx @xtarwall/xdefend-console login` (Python: `python -m xdefend_console login`, or the `xdefend` command of the
xdefend-console dist) links this terminal's sign-in approval to your Xtarwall console account in the browser, with a device code. Nothing is stored on this machine. It prints the sign-in page and
a short code to type there (never a link that carries the code), waits while you approve it in the browser, then prints
the console's notice and the Privacy Policy link. It sends only the product name: no email, git config, host name, user
name or anything else about your machine, and it stores nothing on disk. The console is `https://console.xtarwall.com`
unless `XDEFEND_CONSOLE_URL` says otherwise (https only; plain http just for localhost, 127.0.0.1 or [::1]). Exit codes:
`0` approved and linked, `1` not linked (sign-in not open yet, the code expired or was not valid, too many tries), `2` off-line,
error or bad arguments. The reporters never import `login.py`.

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

## Network exporters (opt-in, off by default)

`xdefend_console.exporters` ships the guard's events to your log pipeline; nothing is sent until you build an exporter
and call `push(ev)` from the guard's `on_event`. `create_otlp_log_exporter(endpoint, headers=...)` posts OpenTelemetry
logs (OTLP/HTTP JSON) to the exact URL you give, redirects refused. `create_syslog_exporter(host, port=6514, ca_file=...)`
sends syslog RFC 5424 over TLS (RFC 5425 framing) with the certificate always verified; plain TCP (`tls=False`) only to
localhost, 127.0.0.1 or ::1. Both keep a bounded queue (`max_queue`, default 1000): `push` never blocks or raises, a full
queue drops the new event (counted in `stats`, `on_error` told at most once a second) and a failed send drops its batch
(no retry). Errors name the host only. Records match the JavaScript exporter (`console/exporters.js`); pass
`describe=describe_feed_event, severity=feed_severity, fields=to_siem_event` from `xdefend.feeds` for richer records.

Three cloud exporters use the same queue: `create_security_hub_exporter(region, account_id, credentials=...)` (AWS
Security Hub `BatchImportFindings`, ASFF, signed with SigV4 by `sign_v4`, tested against the published AWS SigV4 test
vectors), `create_google_scc_exporter(source, service_account=...)` (Google Security Command Center findings, API v2,
token from the OAuth 2.0 service account flow; RS256 is signed in pure Python because the standard library has no
RSA, byte for byte equal to OpenSSL) and `create_sentinel_exporter(endpoint, dcr_immutable_id, stream_name, tenant_id,
client_id, client_secret)` (Microsoft Sentinel through the Azure Monitor Logs Ingestion API, client credentials).
Credentials and keys come only from you (a dict, the key JSON text or a callable for rotating AWS keys; never a file
path or an environment variable). Each talks only to the token host and the API host fixed when you build it, with
redirects refused, environment proxies ignored and certificates always verified. A failed token request is not
repeated for 30 seconds. Each request has one overall deadline (`timeout_ms`; the name lookup is not bounded by it).
Field names become valid property keys and columns (letters, digits and underscores, a letter first; `identity.hash`
becomes `identity_hash`). One Security Command Center finding refused with a 4xx does not drop the rest of the batch,
and a Sentinel batch is split into requests under 1 MB (only a single record over 1 MB is dropped and counted). Errors
name the host and the HTTP status only. Same records and rules as the JavaScript exporters; see `console/README.md`.
