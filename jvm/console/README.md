# XDefend console plug-in for the JVM (`com.xtarwall:xdefend-console`)

The optional plug-in that connects the XDefend JVM guard (`com.xtarwall:xdefend`) to your Xtarwall console. It is the
ONLY XDefend JVM code that talks to the network; the guard itself has none. JDK only (`java.net.http`), Java 17+.
**It needs `com.xtarwall:xdefend` 0.1.12 or later** (0.1.11 brought the `Reporter` interface; 0.1.12 adds
`ReportInfo.withRequest` and `Event.fetchSite()` / `fetchMode()`, which the plug-in calls, so pin the core at 0.1.12+ if
you declare it yourself).

```xml
<dependency>
  <groupId>com.xtarwall</groupId>
  <artifactId>xdefend-console</artifactId>
  <version>0.1.1</version>
</dependency>
```

```java
import com.xtarwall.xdefend.*;
import com.xtarwall.xdefend.console.Console;

Console console = new Console(new Console.Settings()
        .consoleUrl(System.getenv("XTARWALL_CONSOLE_URL"))
        .orgId(System.getenv("XTARWALL_ORG_ID"))
        .tripKey(System.getenv("XTARWALL_TRIP_KEY")));   // keep the trip key on your server
XDefend guard = XDefend.create(new Options().reporter(console).trap(new Trap().slam(true)));
```

One `Console` per guard (a second guard is refused). Settings: `consoleUrl` (https; plain http only to localhost,
127.0.0.1 or [::1]; no user-info, query or fragment), `orgId` (UUID), `tripKey` (base64url, at least 32 bytes),
`pullSeconds` (30; 0 = never; max 3600), `timeoutMs` (3000; 100..30000), `maxInFlight` (16; 1..256), `coalesceMs`
(5000; 0..60000), `onError` (default: the guard's onError), `transport` (your own HTTP stack, or a fake in tests), `now`.

## What it sends, and nothing else

| Call | URL | Body |
|---|---|---|
| event | `<console>/api/defend/event` | `v, orgId, eventId, ruleId, action, count, observedAt, source{ip, asn, country, userAgent, method, path}` |
| pull | `<console>/api/defend/pull` | `v, orgId, kind:"pull"` |
| trap | `<console>/api/defend/trap` | `v, orgId, eventId, kind (rule_slammed / slam_blocked), ref, count, observedAt, source{...}` |

Each is signed: `x-xtarwall-defend-signature: t=<unix s>,v1=<hex HMAC-SHA256(K, "<t>.<body>")>` with
K = HMAC-SHA256(trip key, `"dh-defend-v1"`). The path never carries a query or `;params`; never a body, cookie, session
or other header. Strings are cut before sending (ip 64, country 8, user agent 512, method 16, path 512). No system or
environment proxy, no redirect followed: the signed telemetry goes only to the console URL you configured.

## What it accepts

Any 200 (event, pull or trap) may carry an answer. It reaches the guard ONLY when exactly one signature header matches
`t=<1..12 digits>,v1=<64 hex>`, `|now - t| <= 300 s`, the declared and actual length is at most 1,000,000 bytes (a larger
declared body is never read), the HMAC over the EXACT body bytes verifies (constant time), the JSON parses (the
plug-in's own bounded parser: at most 64 levels) and `orgId` is yours. Per field (`mode`, `disable`, `block` with
`blockSeconds`, `slam`) the newest signed `t` of an answer that carried it wins: an older field is dropped, the others
apply, checked and applied under one lock; the same `t` re-applies. A pull answer with a dropped field makes the next
pull due in 1 s, once per pull cycle. The guard then bounds every field again.

## Never in the request path

Every guard call only queues work for the plug-in's daemon threads. At most `maxInFlight` POSTs run at once, one slot
kept for the pull (events and trap events share the rest in one FIFO, a finishing POST hands its slot to the head; with
`maxInFlight(1)` the pull goes to the head of the queue). Repeats of one (rule, action, source key: IPv4, IPv6 /64,
IPv4-mapped as IPv4) within `coalesceMs` ride along as one event with a count; at most 5,000 sources wait, at most 312
from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32 (all non-IP sources one bucket). One batch of an
entry is in flight at a time; a 429 / 5xx / unreachable console is retried at most 3 times (2, 4, 8 s) with the SAME
event id and count, then dropped. Trap events: at most 256 outstanding, 3 retries (1, 2, 4 s), same event id. Drops at a
cap reach onError at most once a second with a count. `guard.drain(ms)` waits for what is queued (graceful shutdown).
The default transport puts ONE deadline (`timeoutMs`) over the whole exchange, the body included: a console that sends
its headers and then stalls the body fails that POST at the timeout (retryable), so it never holds a slot or the next
pull. A body that is not wanted (not a 200, or a declared length past the cap) is never read.
A custom `Transport` must honour its `timeout` itself: the reporter calls it on its own thread and cannot cut a
blocking call off (the .NET reporter, whose transport is a Task, gives up at `timeoutMs` + 1 s).

## Decoy touches

The JVM decoy guard answers a touch locally and emits a `decoy_hit` event; `DecoyReporter` reports it to the
`reportUrl` the console gave you (signed with the raw trip key, `x-xtarwall-signature`), retried at most 4 times within
20 s (Retry-After honoured), the same trip id each attempt, at most 256 outstanding and 100 waiting to retry; one IPv4
/24 or IPv6 /48 holds at most 1/16 of each (16 outstanding, 6 waiting) and one IPv4 /16 or IPv6 /32 at most 1/10 (25,
10), at any `coalesceMs`, so one network on a slow console never crowds out the others. Repeats of one (decoy, source key)
within `coalesceMs` (5000; 0..60000; 0 = every touch) are not sent again; at most 5,000 (decoy, source) pairs are held in
that window, at most 312 from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32. A source that is not an
IP address is keyed on its own ip, ASN, country and user agent (different ones are never coalesced together) and counts
as one network in every share. A report carries a `request` object only when there is something in it: the known
Sec-Fetch-Site / Sec-Fetch-Mode values and, for a canary, the header and scheme that presented it (the event's
`fetchSite()`, `fetchMode()`, `presentedHeader()`, `presentedScheme()`; `ReportInfo.withRequest(...)` when you call
`trip(decoyId, info)` yourself). The path is cut at the query and at the first `;` (the event's path is decoded, so
nothing of a param is sent). Drops at any cap reach onError once a second with a count, from the reporter's own
thread (never the request thread):

```java
DecoyReporter decoys = new DecoyReporter(new DecoyReporter.Settings().reportUrl(url).orgId(org).tripKey(key));
new Options().decoys(DecoyGuard.builder().route("old-admin", "/old-admin").build()).onEvent(decoys::trip);
```

## Exporters: OTLP logs and syslog over TLS (opt-in, default OFF)

`com.xtarwall.xdefend.console.Exporters` sends the guard's events to an OpenTelemetry collector or a syslog server, the
same way as the JavaScript, Python, Go and Ruby exporters. JDK only (java.net.http, javax.net.ssl), no new dependency.
Nothing is sent unless you build one and push from `onEvent`:

```java
Exporters.Exporter otlp = Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://collector:4318/v1/logs")
        .header("Authorization", "Bearer " + token));
Exporters.Exporter sys = Exporters.syslog(new Exporters.SyslogOptions().host("siem.example")); // RFC 5424 over TLS, port 6514
XDefend guard = XDefend.create(new Options().onEvent(ev -> { otlp.push(ev); sys.push(ev); }));
// at shutdown: otlp.close(); sys.close();
```

- A bounded queue (`maxQueue`, default 1000) and one daemon sender thread: `push` never blocks; a full queue drops the
  new event (counted in `stats()`, `onError` told at most once a second). One send at a time; a failed batch is dropped,
  never retried.
- Egress only to the endpoint you give: no proxy of any kind, redirects never followed, the certificate and host name
  always verified and plain http or TCP accepted only for localhost, 127.0.0.1 or ::1. `ca(pem)` trusts a private CA
  for that exporter only (never the JVM default trust). `otlp` refuses to build when
  `jdk.internal.httpclient.disableHostnameVerification` is set.
- One total deadline (`timeoutMs`, default 5000): the OTLP request including connect and TLS, and the syslog connect,
  handshake and write (the socket is closed when it passes). The collector's response body is never read.
- By default a record carries only type, action, ruleId, method, path, ip, timestamp, expires and identity.hash, with the
  path cut from the raw target (`reportPath()`). Your `describe`, `severity` and `fields` functions get that cut path as
  their second argument: use it, not `ev.path()`. Errors name the host only, never a header, a token or a query string.
- `Exporters.formatSyslog` gives the same bytes (UTF-8) as the JavaScript `formatSyslog` for the same record.

## Build and test

`mvn install` in `jvm/` first (the guard), then `mvn verify -Dxdefend.version=<the version in jvm/pom.xml>` here (as
CI does, so the build always uses the guard you just installed). The pom's `xdefend.version` names the core release
this artifact is published against; CI fails when it is older than `jvm/pom.xml`'s version. Tests use a fake transport (no socket) and one
loopback server (real timeout, a body that stalls after the headers, no redirect, no proxy, the 1 MB cap). Licence: Apache-2.0.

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
