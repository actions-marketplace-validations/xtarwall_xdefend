# XDefend console plug-in (@xtarwall/xdefend-console)

The optional console plug-in for [XDefend (`@xtarwall/xdefend`)](https://www.npmjs.com/package/@xtarwall/xdefend), the
in-app request guard. It is **the only part of XDefend that talks to the network**: it signs and sends the guard's
events and decoy touches to your Xtarwall Shield console, pulls the console's signed answers, and hands the guard only
the answers whose signature verifies.

Plain JavaScript, no dependencies, Web Crypto and `fetch`. One source file (`console.js`) plus a re-exporting
`index.js`. Licence: Apache-2.0. Homepage: <https://xtarwall.com/security/>.

## Why a separate package

Least privilege. The guard decides every request locally and needs no network, so `@xtarwall/xdefend` has no network
code at all: on its own it can never send your data anywhere. Reporting is a separate capability you opt into by
installing this package and passing it in (dependency injection). The code that talks to the network is this one
file, which you can audit on its own, pin, or leave out.

## Use

```sh
npm install @xtarwall/xdefend @xtarwall/xdefend-console
```

```js
import { createLiveGuard, createDecoyGuard } from "@xtarwall/xdefend";
import { createConsoleReporter, createDecoyReporter } from "@xtarwall/xdefend-console";

const guard = createLiveGuard({
  mode: "observe",
  reporter: createConsoleReporter({
    consoleUrl: process.env.XTARWALL_CONSOLE_URL,   // https://<your console>
    orgId: process.env.XTARWALL_ORG_ID,             // UUID
    tripKey: process.env.XTARWALL_TRIP_KEY,         // base64url, at least 32 bytes; server-side only
  }),
});

const decoys = createDecoyGuard({
  routes: [{ decoyId: "<decoy id>", path: "/admin-old" }],
  reporter: createDecoyReporter({ reportUrl: process.env.XTARWALL_REPORT_URL, orgId: process.env.XTARWALL_ORG_ID, tripKey: process.env.XTARWALL_TRIP_KEY }),
});
```

All three of `consoleUrl`, `orgId` and `tripKey` are required; an empty or malformed value throws. One reporter
serves one guard (a second `attach` throws).

`consoleUrl` and `reportUrl` must be `https://`. Plain `http://` is accepted only when the host is `localhost`,
`127.0.0.1` or `[::1]` (local development); any other `http://` URL throws when the reporter is created, because
events, pulls, answers and decoy reports carry signed telemetry that must not cross a network in the clear.

## What it sends, and what it accepts

- **Events** (`createConsoleReporter`): per match, at most one event per rule and source every `coalesceMs` (default
  5 s; repeats ride along as a count), POSTed to `<consoleUrl>/api/defend/event`: the rule id, `observed` or
  `blocked`, a count, the method, the path **without the query string**, the source IP (and ASN and country on a
  Worker), the user agent and the time. No body, no query string, no cookies, no other headers.
- **Pull**: every `pullSeconds` (default 30; `0` = never), a signed request to `<consoleUrl>/api/defend/pull`.
- **TripBuffer releases** (`tripRelease: true`, default off): `reporter.tripRelease(release)` is the `send` of an
  engine TripBuffer. It POSTs `{v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256,
  source:{ip, asn, country}}, rows}` (nothing else) to `<console>/api/defend/trip-release` with the org id (lower case) in
  `x-xtarwall-defend-org` and the signature over the exact body bytes. A 429 is retried up to 3 times after its
  `retryAfterSeconds`; a 401 means the trip key was rotated (re-pull it). It resolves `{ releaseId }` only when the
  console recorded the release and rejects otherwise, so the buffer keeps its rows. Off, it rejects and sends nothing.
- **Answers**: applied only if the `x-xtarwall-defend-signature` header verifies (HMAC-SHA256 over the exact body,
  within 5 minutes, with the key `HMAC-SHA256(trip key, "dh-defend-v1")`), the answer names your organization, and then
  each field it carries (mode, toggles, block list with its seconds, slam list) applies only when its signed time is
  not older than the newest answer that carried that field (a replayed or reordered older answer never rolls a field
  back; the same signed second re-applies; a pull answer with an older field asks for one early re-pull in 1 s, never
  chained). Anything else is ignored, so nobody else can use your console URL to switch your guard to block mode or get a user
  blocked. The guard bounds what it applies even then (a mode of `observe` or `block`, only the console-switchable
  rules, at most 1,000 blocks per answer, each at most a day).
- **Slams**: an answer's `slam` list is passed to the guard untouched; this plug-in never creates one. Slam is off
  unless you set `trap.slam`; it only blocks a path Xtarwall proved for your org (see the Slam section of
  `@xtarwall/xdefend`'s README).
- **Trap events**: each slam applied (`rule_slammed`) and each request a slam blocked (`slam_blocked`) that the guard
  hands over, POSTed to `<consoleUrl>/api/defend/trap`: the kind, the slam id, a count, the source IP (and ASN and
  country on a Worker), the user agent, the method, the path and the time; never a session, user or credential
  reference. At most 256 waiting, each retried at most 3 times with the same event id. Other kinds are ignored.
- **Decoy touches** (`createDecoyReporter`): ids, time and the request's IP / ASN / country / user agent / method /
  path, POSTed to `reportUrl` with an `x-xtarwall-signature` HMAC; retried with backoff on `429`/`5xx` (at most 4
  retries within about 20 seconds, at most 100 waiting to retry and 256 outstanding: queued, in flight or retrying,
  re-signed with the same trip id), then dropped with `onError`. Repeats of one (decoy, source) within `coalesceMs`
  (default 5000, 0 = every touch) are not sent again: the console already has that source's touch of that decoy (an
  IPv6 source by its /64). At most 5,000 (decoy, source) pairs are held in that window, at most 312 from one IPv4 /24 or
  IPv6 /48 and 500 from one /16 or /32 (past that a touch is sent without coalescing, so a flood of sources cannot hide
  a new source's first touch; such touches are rate-bounded: 2 a second per /24 | /48 with a burst of 4, 50 a second in
  all with a burst of 50, plus 10 a second kept for a quiet network's first touch, at most 1 a second of them per
  /16 | /32, and dropped past that; known limit (REVIEW-XD-PR115-R2): the quiet reserve is shared, so about 10 or more /16s (or /32s) taking turns, each
  under its own 1 a second, can still use up the whole 10 a second reserve while a flood keeps the global bucket empty;
  only decoy telemetry is affected (the decoy answer and any local block never depend on it).); at most 16
  reports outstanding from one /24 | /48 and 25 from one /16 | /32 (also with `coalesceMs` 0), and the last 16 of the
  256 slots only for a network with none open. A source that is not an IP is never coalesced with another. Touches dropped at a cap
  reach `onError` at most once a second with a count, never from inside `trip()`. A trip also carries `request` (W12A):
  the request's `Sec-Fetch-Site` / `Sec-Fetch-Mode` and, for a canary, the lowercase header that presented it and its
  scheme (`presentedHeader` / `presentedScheme` on the `req`, set by the decoy guard), known values only, left out when
  empty. The path is built from the raw
  request target with each segment's `;params` (raw `;` or encoded `%3B` / `%253B`) cut before decoding, so a
  `jsessionid` or a token in a parameter never leaves your server (`/a;token=x%2FS3CR3T/.env` is sent as `/a/.env`).

Every source string is cut before it is sent, in events, trap events and decoy touches: ip 64, country 8, user agent
512, method 16, path 512 characters.

It never sits in the request path: every call has a timeout (`timeoutMs`, default 3 s); at most `maxInFlight` (16)
POSTs run at once, events, trap events and pulls together: events and trap events share `maxInFlight - 1` slots in one
queue (a finishing POST hands its slot to the next; no timer spins while the console is slow) and the pull keeps the
last one, so a flood of events never delays a policy update (with `maxInFlight: 1` the pull goes to the head of the
queue). Repeats of one (rule, action, source) within `coalesceMs` ride along as one event with a count, keyed as the
guard keys a source (an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4); at most 5,000 sources wait, at most 312 of
them from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32. An event the console refuses with
`429`/`5xx` is retried at most 3 times with the same event id (a send that timed out but landed is counted once), and
any failure is reported to `onError` (the guard's, unless you pass one); events dropped at a cap reach `onError` once a
second with a count. It never contacts the source of a request or anyone else.

On Cloudflare Workers, `event()`, `trap()` and `tick()` return the work they started, so `ctx.waitUntil` holds it
(a pull or event answer that applies a slam also holds its `rule_slammed` trap events). A timer armed in a request that
ended may never fire; the reporter keeps no promise of its own timers and keeps their due times as data, so the next
event, trap event, `tick()` or full-table check sends what a dead timer would have sent (an entry's batch or close, a
trap event's retry, the drop report). `drain(timeoutMs = 5000)` (tests, a graceful shutdown) resolves `true` when
nothing is left, `false` at its deadline.

## Link this terminal's sign-in approval (`xdefend login`)

`npx @xtarwall/xdefend-console login` (Python: `python -m xdefend_console login`, or the `xdefend` command of the
xdefend-console dist) links this terminal's sign-in approval to your Xtarwall console account in the browser, with a device code. Nothing is stored on this machine. It prints the sign-in page and
a short code to type there (never a link that carries the code), waits while you approve it in the browser, then prints
the console's notice and the Privacy Policy link. It sends only the product name: no email, git config, host name, user
name or anything else about your machine, and it stores nothing on disk. The console is `https://console.xtarwall.com`
unless `XDEFEND_CONSOLE_URL` says otherwise (https only; plain http just for localhost, 127.0.0.1 or [::1]). Exit codes:
`0` approved and linked, `1` not linked (sign-in not open yet, the code expired or was not valid, too many tries), `2` off-line,
error or bad arguments. `login.js` is not imported by `index.js`, so the reporters never load it.

## Tests

```sh
npm install --no-save @xtarwall/xdefend
npm test
```

The guard tests (`test/defend-guard.test.js`) run the guard with this plug-in against a fake console that checks every
signature: block and observe, signed and unsigned answers, decoys, the rate-limit invariants under floods, the console
being down or hanging, and that the guard bounds whatever a reporter hands it. The slam tests
(`test/defend-slam.test.js`) check that only a signed answer reaches a `trap.slam` guard, the refused cases (forged
signature, slam off, `allowBlock: false`, `"/"`, wildcards, queries, unknown rules), the canonical path form, expiry
and the one-day cap, and the trap events.

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through a GitHub security advisory.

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

`@xtarwall/xdefend-console/exporters` ships the guard's events to your log pipeline. Nothing is sent until you build an
exporter and call `push(ev)` from the guard's `onEvent`.

- `createOtlpLogExporter({ endpoint, headers })`: OpenTelemetry logs over OTLP/HTTP (JSON) to the exact URL you give
  (`https://collector:4318/v1/logs`). Redirects are refused, so events never go anywhere else.
- `createSyslogExporter({ host, port, ca })`: syslog RFC 5424 over TLS (RFC 5425 framing, port 6514). The certificate is
  always verified; pass `ca` for a private CA. Plain TCP (`tls: false`) only to localhost, 127.0.0.1 or ::1.

Both keep a bounded queue (`maxQueue`, default 1000): `push` never blocks or throws, a full queue drops the new event
(counted in `stats`, `onError` told at most once a second) and a failed send drops its batch (no retry, so a dead
collector never grows memory). Errors name the host only, never a header value, token or event. By default a record
carries an allow-list of fields (type, action, rule, decoy, method, path, ip, times, keyed identity hash); pass the
formatters of `@xtarwall/xdefend` for richer records. Plain http only to loopback hosts, as for the console URL.

```js
import { createLiveGuard, describeFeedEvent, feedSeverity, toSiemEvent } from "@xtarwall/xdefend";
import { createOtlpLogExporter } from "@xtarwall/xdefend-console/exporters";
const otlp = createOtlpLogExporter({ endpoint: "https://collector.internal:4318/v1/logs", headers: { authorization: `Bearer ${process.env.OTLP_TOKEN}` },
  describe: describeFeedEvent, severity: feedSeverity, fields: toSiemEvent, onError: console.error });
const guard = createLiveGuard({ onEvent: (ev) => otlp.push(ev) });
```

### Cloud security services

Three more exporters send the same records to cloud security services. Each is off until you build it and uses the
same bounded queue, so `push` never blocks and a failed send is dropped, never retried.

- `createSecurityHubExporter({ region, accountId, credentials })`: AWS Security Hub `BatchImportFindings` with
  findings in the AWS Security Finding Format (ASFF), at most 100 per request. Requests are signed with AWS Signature
  Version 4 inside this package (no AWS SDK); the signer `signV4` is exported and tested against the published AWS
  SigV4 test vectors. `credentials` is `{ accessKeyId, secretAccessKey, sessionToken }` or a function returning that
  (for keys that rotate). Findings Security Hub refuses (`FailedCount`) are counted as failed.
- `createGoogleSccExporter({ source: "organizations/ORG/sources/SRC", serviceAccount })`: Google Security Command
  Center, one `findings.create` (API v2, location `global` by default) per event. The access token comes from the
  OAuth 2.0 service account flow (an RS256 JWT sent to `https://oauth2.googleapis.com/token`). Pass the key JSON
  itself (object or text); a file path is refused and the key's own `token_uri` is ignored. One finding refused with a
  4xx (400, 409, 413 and the like) counts as one failed event and the rest of the batch still goes; a 401, 403, 429,
  5xx, network error or the batch deadline stops the batch (the rest counted as failed, never retried).
- `createSentinelExporter({ endpoint, dcrImmutableId, streamName, tenantId, clientId, clientSecret })`: Microsoft
  Sentinel through the Azure Monitor Logs Ingestion API (a data collection rule and its stream, api-version
  2023-01-01). The token comes from the Microsoft Entra client credentials flow. Records carry `TimeGenerated`,
  `Severity`, `Message` and the event fields with column-safe names (`identity.hash` becomes `identity_hash`). A batch
  is split into requests under 1 MB (the API limit); only a single record over 1 MB on its own is dropped and counted.
  A failed request stops the batch: it and the requests after it count as failed (never retried).

What holds for all three:

- Credentials and keys come only from you. Nothing is read from environment variables, files or instance metadata.
- Each one talks to two hosts fixed when you build it: the token host (`tokenUrl` or `authority`; none for AWS) and
  the API host (`endpoint`). Redirects are refused, environment proxies are ignored and certificates are always
  verified (`NODE_TLS_REJECT_UNAUTHORIZED=0` changes nothing). Plain http only to localhost, 127.0.0.1 or [::1].
- Tokens are cached until a minute before they expire. A failed token request is not repeated for 30 seconds. A 401
  drops the cached token so the next batch asks for a new one.
- Field names become valid property keys and columns: only letters, digits and underscores, a letter first (else an
  `f_` prefix), at most 255 characters for Security Command Center and 45 for Sentinel; a name that clashes with one
  already used gets `_2`, `_3` and so on, so nothing is overwritten.
- Errors name the host and the HTTP status only, never a key, a token or a response body.
- Tests use local fake endpoints only; no test calls a real cloud service. The request shapes follow the published
  API references (Security Hub BatchImportFindings, Security Command Center v2 findings.create and the Logs
  Ingestion API tutorial).

```js
import { createSecurityHubExporter } from "@xtarwall/xdefend-console/exporters";
const hub = createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111",
  credentials: async () => myCredentialStore.current(), onError: console.error });
const guard = createLiveGuard({ onEvent: (ev) => hub.push(ev) });
```
