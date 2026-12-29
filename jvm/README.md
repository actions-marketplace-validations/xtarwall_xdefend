# XDefend for Java / Kotlin

The same guard and the same answers for JVM servers, in this artifact (source: `jvm/` in github.com/xtarwall/xdefend): Java 17+, one small dependency (RE2/J, so every rule
runs in linear time), no network code. It embeds `rules.json` and passes the whole shared conformance suite
(`conformance/cases.json` and `conformance/http-cases.json`), so a request gets the same decision as in JavaScript,
Python and Go. Local-only by default; the console side (the `Reporter` interface, verified console answers and slam)
is in the core, still with no network code (see "Console reporting and slam" below).

On Maven Central as `com.xtarwall:xdefend`:

```xml
<dependency>
  <groupId>com.xtarwall</groupId>
  <artifactId>xdefend</artifactId>
  <version>0.1.13</version>
</dependency>
```

```kotlin
implementation("com.xtarwall:xdefend:0.1.13") // Gradle
```

Or build it from `jvm/` with `mvn install`.

A Jakarta Servlet 6 `Filter` puts it in front of an app built on the Servlet API (tested through the Servlet API on
Java 17 and 21). The Servlet API is `provided` scope: your container supplies it (Jetty 12 ee10, Tomcat 10.1+, any
Servlet 6 container). A whole app on embedded Jetty 12, run as written:

```java
import com.xtarwall.xdefend.*;                     // XDefend, Options, Mode, DecoyGuard, Event
import com.xtarwall.xdefend.servlet.XDefendFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.EnumSet;
import java.util.List;
import org.eclipse.jetty.ee10.servlet.FilterHolder;  // org.eclipse.jetty.ee10:jetty-ee10-servlet 12.x
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;

public class Main {
  public static void main(String[] args) throws Exception {
    XDefend guard = XDefend.create(new Options()
        .mode(Mode.BLOCK)                                               // default OBSERVE: record, never answer
        .decoys(DecoyGuard.builder().route("d1", "/admin-old").build()) // optional: a path no page links to
        .responseTripwire(List.of("AKIA_CANARY_7f3a9b2c4d"))           // optional: refuse a response carrying it
        .onEvent(e -> System.out.println(e.type() + " " + e.action() + " " + e.path()))); // optional, local only

    ServletContextHandler ctx = new ServletContextHandler();
    // first in the chain, and on ERROR / ASYNC dispatches too (error pages pass the filter and the tripwire)
    ctx.addFilter(new FilterHolder(new XDefendFilter(guard)), "/*",
        EnumSet.of(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC));
    ctx.addServlet(new ServletHolder(new HttpServlet() {
      @Override
      protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setContentType("text/plain");
        res.getWriter().print("hello");
      }
    }), "/");

    Server server = new Server(8080);
    server.setHandler(ctx);
    server.start();
    server.join();
  }
}
```

`GET /?file=../../../../etc/passwd` is answered `403`; a page that writes `AKIA_CANARY_7f3a9b2c4d` is refused with
`403`; a decoy route's first touch is an ordinary `404` and the source that touched it gets `403` on its next requests
(block mode). Spring Boot 3, the same filter (run in a real Spring Boot 3.4 app on embedded Tomcat:
`examples/jvm/spring-boot/` in the repo, whose smoke test runs in CI):

```java
@Bean
FilterRegistrationBean<XDefendFilter> xdefend() {
    var f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)))
        .defaultCharset("UTF-8")                                                   // as CharacterEncodingFilter sets it
        .multipartConfig(new MultipartConfigElement("", 1L << 20, 10L << 20, 0)); // your spring.servlet.multipart limits
    var r = new FilterRegistrationBean<>(f);
    r.setOrder(Ordered.HIGHEST_PRECEDENCE);
    r.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC); // error pages pass the filter too
    return r;
}
```

The smoke test drives that app over real HTTP in block and observe mode: an attack probe is refused (block) or recorded
(observe), a clean request is `200`, a multipart upload within the limits reaches the controller as a `MultipartFile`
(served from the guard's spooled copy) and an attack in one of its fields is refused, a page that writes the marker is
refused with `403`, so is Spring Boot's `/error` page when it repeats the marker (ERROR dispatch), and a decoy route
blocks its source. Async: a `DeferredResult` is written on an ASYNC dispatch, which passes the filter again, so a marker
in it is refused with `403` too (the REQUEST pass first records a `not_scannable` `async` event when the async cycle
starts). Not covered there: `ResponseBodyEmitter` / `SseEmitter` streams and WebFlux (not a Servlet filter).

Decoy routes and the servlet path: the filter's path views merge repeated `/` before resolving dot segments, as Tomcat does,
so `/wp-backup//..` is `/`, not `/wp-backup/`. On Jetty 9.4 or Undertow a spelling like `/wp-backup//..` may still route to
the decoy path; for XDefend it is a miss there (never a false trap). Jetty 10+ and 12 reject it with `400`.

Register the filter for `DispatcherType.ERROR` (and `ASYNC`) as well as `REQUEST`, as above (or
`@WebFilter(dispatcherTypes = {REQUEST, ERROR, ASYNC})`): a container error page runs on an ERROR dispatch, and the
response tripwire scans it only when the filter sees that dispatch.

Async servlets: `request.startAsync()` (and `startAsync(req, res)` with a response that wraps the guard's) returns the
guard's `AsyncContext`, so block mode still holds the response: `complete()` decides what is held before the container
completes (a marker is refused with the 403, a clean body goes out), a full `maxScan` window or a flush decides at once,
and a timeout or an I/O error decides what is held (in block mode that decision is final once anything went live:
output that follows, such as a timeout page your listener writes after the guard's, is refused with one
`late_write_refused` event, never delivered; with nothing held it stays held for `complete()`; observe mode counts it
and records it when the cycle completes), as does a cycle completed another way. The same holds after `complete()`: a
write that lands before the container finishes the completion (another thread, or code after `complete()`) is refused
with one `late_write_refused` event in block mode, and counted until the cycle completes in observe mode. A response
the guard already let go live (after a `dispatch()`, non-blocking output or a second async cycle) is never made final
by a timeout, so a timeout page answered by a dispatch is delivered and still counted. What it cannot hold goes live with a
`not_scannable` event (reason `async`): an async `dispatch()` (what is held is decided first; with the filter
registered for ASYNC the dispatched response is scanned again by a nested wrapper, not tested on a real container),
non-blocking output (`setWriteListener`), and an async context the
guard did not hand out (`TripwireAsyncXd022Test`). Known limit, and why: a `dispatch()` runs outside this filter call;
non-blocking output is written only when the container's `isReady()` says so, and holding it would break that contract
and stall the app's write loop; an async context the app started on its own wrappers writes past the guard's wrapper.
Each is delivered with the event every time (fail open, never silent). There is no reactive (WebFlux) adapter.

The filter reads the raw request target (and the path the container routes on: `;params` stripped, decoded, dot
segments resolved), every header value, the peer address (or the `proxyHops`-th `X-Forwarded-For` entry from the right;
or your own `ipOf`) and the body under the shared body policy (every view an app may read, each checked whole; 413 past
`maxRead`, 415 for an encoding it cannot undo, strict multipart). Your app reads exactly what the guard inspected:
`getInputStream` and `getReader` give the original bytes; the form parameters of a urlencoded POST are parsed from the
bytes the guard read whole; the parts of a multipart body (and its fields as parameters) are the parts the guard's own
scanner read, served from its spooled copy. A body it could not read whole and inspect gives the query parameters only,
and `getParts` throws `IllegalStateException`, as a container does past its limits. The body charset is fixed when the
request arrives (the Content-Type charset, else `defaultCharset`, else ISO-8859-1 as the Servlet spec says) and the guard
reads the body in it too; `setCharacterEncoding` later accepts only that charset or UTF-8. A filter cannot read your
servlet's multipart config, so pass the same limits to `multipartConfig` (`null` = none: `getParts` throws).

Anything else (Ktor, Vert.x, Micronaut, a gateway) calls `decide` itself. In Ktor 3 (Netty), as run in
`examples/jvm/ktor/` (this block is its `Readme.kt`, compiled and smoke-tested in CI):

```kotlin
import com.xtarwall.xdefend.*
import io.ktor.http.*
import io.ktor.server.application.*   // in Ktor 3 `call` inside an interceptor is an extension imported from here
import io.ktor.server.request.*
import io.ktor.server.response.*

fun Application.xdefend() {   // call it from your module, before routing
    val guard = XDefend.create(Options().mode(Mode.BLOCK))
    intercept(ApplicationCallPipeline.Plugins) {
        val r = call.request
        // the TCP peer (r.local), not r.origin: origin trusts X-Forwarded-For once the ForwardedHeaders plugin is installed
        val info = Info.of(r.httpMethod.value, r.uri).ip(r.local.remoteAddress)
        r.headers.forEach { name, values -> info.headerValues(name, values) }
        guard.decide(info).respond()?.let {
            it.headers().forEach { (name, value) -> call.response.header(name, value) } // Retry-After on a 429
            call.respondText(it.text(), ContentType.parse(Response.contentType()), HttpStatusCode.fromValue(it.status()))
            finish()
        }
    }
}
```

The smoke test proves, on the real Netty server: an attack probe is refused (block) or recorded (observe), a clean request
is `200`, a route that suspends and answers on another thread is guarded the same way (the interceptor decides before
it runs), a decoy route blocks its source, and a handler that reads a JSON body (`.jsonBody(text)`) or the fields of a
multipart upload it parsed with Ktor (`.parsedBody(fields)`) and asks the guard again refuses an attack in them; an
upload within limits is `200`. Not covered in Ktor: the guard does not read the request body itself (no shared body
policy: no `413` / `415`, no strict multipart scan; the app parses the body and hands the guard what it parsed), and the
response tripwire runs only in the Servlet filter.

`decide` with no body checks the target and headers; pass `.jsonBody(text)` or `.body(text)` when you have the body.
Options mirror the JavaScript ones (`mode`, `allowBlock`, `disable`, `decoys` (`DecoyGuard.builder().route(id, path)
.canary(id, sha256).record(id, ref).build()`), `blockSeconds`, `rateLimit`, `inspectBody`, `maxBody`, `maxRead`,
`maxUpload`, `proxyHops`, `ipOf`, `maxSources`, `hints`, `now`, `onError`, `onEvent`, `responseTripwire`). A
guard is safe to share between threads. Tests: `mvn verify` in `jvm/`.

Full guide (front door, response tripwire per runtime, decoys, feeds): https://github.com/xtarwall/xdefend#java--kotlin
Licence: Apache-2.0.

## Canary locations (optional)

A canary can say where it was planted, so a hit names the place that leaked (docs/CANARY-LOCATIONS.md).
`DecoyGuard.builder().canary(id, sha256, "env_file")` takes one of `DecoyGuard.CANARY_LOCATIONS` (`env_file`,
`client_bundle`, `html_comment`, `api_response`, `db_row`, `log_line`, `config_repo`, `ci_secret`; null = none);
anything else, or one sha256 given two different locations, makes `build()` throw `IllegalArgumentException` at
start-up. A hit then carries `location`, the `decoy_hit` event `decoyLocation()` and `Avad.toAvad` `decoy.placement`.
No location = exactly the output of before. A canary hit also carries `header` (the lowercase configured header that
presented it) and `scheme` (`bearer`, `token`, `basic` or `plain`); with several canaries presented, the strongest match
is reported (a header a browser cannot send on its own beats Basic, which beats a cookie or CORS-safelisted header; a tie
keeps the `credentialHeaders` order). The `decoy_hit` event carries `presentedHeader()` / `presentedScheme()` (a canary)
and the known `fetchSite()` / `fetchMode()` (Sec-Fetch-Site / Sec-Fetch-Mode) for the console plug-in's DecoyReporter.

```java
// once, in a setup script: one distinct value per place; the prefix is required and never a real vendor key shape
DecoyGuard.Minted m = DecoyGuard.mintCanaries(List.of("env_file", "client_bundle"), "acme_svc_");
// m.plant: decoyId, location, value to put in place (shown once); m.canaries: decoyId, sha256, location
DecoyGuard decoys = DecoyGuard.builder().canaries(m.canaries).build();
```

## Console reporting and slam (opt-in, default off)

The core has no network code. It defines the `Reporter` interface (`attach` / `event` / `tick` / `pull` / `drain`, plus
the optional `TrapReporter.trap`) that a console plug-in implements; the plug-in is a separate artifact, so this one never
talks to the network. With a reporter set (`new Options().reporter(r)`):

- every rule match goes to `event(ruleId, action, ReportInfo)` with the minimal fields only (ip, asn, country,
  user-agent cut to 512, method, path without the query); never a body, query, cookie, session or other header. An
  identity deny stays local (onEvent only), never the reporter. The one-time hint line is not printed.
- the reporter hands the guard each VERIFIED console answer through the `Reporter.Sink` it got at `attach` (verifying the
  signature, time window, org and the newest answer per field is the reporter's job). The guard bounds every field again:
  `mode` (observe / block; never block with `allowBlock(false)`), `disable` (console toggles only), `block` (at most
  1,000 addresses for `blockSeconds`, 1..86,400, default 600) and `slam`.
- **slam** (only with `new Trap().slam(true)`, never with `allowBlock(false)`): at most 100 entries, each a uuid id,
  1 s..1 day, a known rule id and/or a path (refused: `/`, a wildcard, a query, a fragment, whitespace, over 256), one
  method (HEAD stored as GET). Every answer carrying `slam` replaces the list (`[]` clears). Checked after decoys and the
  identity deny, before the rules: the EXACT path (any reading and case fold, JS-identical lower case; `caseSensitivePaths`
  to compare case) with its method is answered 403 in any mode (`slam_blocked`); a slammed rule blocks in observe mode
  too. While a slam is active a target it cannot read whole (a raw `#`, a path past the path cap; a query past the query
  cap or an absolute-form target read two ways under a slammed rule) is refused. A slammed body-reading rule
  (`money.negative-amount`, `ssrf.metadata-host`) refuses a body it could not read whole in observe mode too (413 / 415 /
  403 from `answer`, `body.unscanned` for a cut or unreadable body); with body inspection off it is warned about once per
  slam (`slam_ineffective`), never refused.
- trap events (`rule_slammed` once per slam id, `slam_blocked`) go to `TrapReporter.trap`, one per (kind, source, slam)
  a minute with a count, at most 5,000 sources a minute (drops reach onError at most once a second).
- rising rules (as guard.js and every port; `conformance/rising-cases.json` replayed whole in `RisingTest`): the
  `rising` list of a verified pull answer. A request a listed guard rule matches is reported once more under the rising
  rule id (`g2.v1.<slug>`). A rule whose action is exactly `block` also blocks it (403, observe mode too), never with
  `allowBlock(false)`. A block rule also covers a guard rule the org switched off in the console, in observe and block
  mode alike (as a slam does). One matched request gets at most 8 rising tags (`Rising.TAGS_MAX`, the first ones in the
  list). Each pull replaces the list; a pull without the field, a value that is not a list, an id that
  does not fit `g2.v1.<slug>` (at most 64 characters) and guard rules this version does not ship all mean no rule.
  `guard.rising()` returns the rules in force.
- `guard.slam()`, `guard.consoleDisabled()`, `guard.local()`, `guard.pull()` and `guard.drain(ms)` read and drive it.

`conformance/slam-cases.json` (written from the JS guard) is replayed whole in `ReporterTest`, with a test that the core
never imports the console plug-in and opens no sockets.

**The console plug-in** is the separate artifact `com.xtarwall:xdefend-console` (`jvm/console/`, package
`com.xtarwall.xdefend.console`, JDK `java.net.http` only, no proxy, no redirects; it needs this core at 0.1.12 or later:
`Reporter` since 0.1.11, `ReportInfo.withRequest` and `Event.fetchSite()` since 0.1.12):
`XDefend.create(new Options().reporter(new Console(new Console.Settings().consoleUrl(url).orgId(org).tripKey(key))))`.
It signs events, pulls and trap events, verifies console answers (one signature header, ±300 s, 1 MB, HMAC over the
exact body, your org, the newest signed answer per field), coalesces on the guard's source key with the two-tier network
share, keeps one slot for the pull, and reports decoy touches with `DecoyReporter` (`onEvent(decoys::trip)`). Reported
paths never carry `;params`. Guide: [console/README.md](console/README.md).

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either.

**`failClosedUnknownLength(true)`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

**A body consumed before the guard (list 57).** The Servlet filter knows when an earlier filter called `getReader()`
(its `getInputStream()` then throws): that consumed mark alone decides under the option. A body an earlier filter read
whole through `getInputStream()` leaves no mark, and the servlet API has no signal that tells it from a body that was
empty from the start: `ServletInputStream.isFinished()` is true for both (Tomcat's HTTP/2 stream answers it from the
stream state, the same for a request whose HEADERS frame ended the stream and for a drained one), and in Tomcat (source
read 29 Dec) the HTTP/2 length is -1 for both; Jetty and Undertow were not checked. So the generic path keeps the header rule: no length, no bytes and a Content-Type or
Transfer-Encoding = unknown length. Known limit: an HTTP/2 body drained that way and sent with neither header passes;
put the filter first in the chain so nothing reads the body before it.

## Contain hooks and tarpit (opt-in, default off)

Opt-in, off by default: nothing runs unless contain is on, the guard's OWN mode is block (allow-block not false) and
you supply the hook. The guard only CALLS your code; it never ends a session, rotates a key or switches anything off
itself. Same rules as the JS / Python / Go guards:

- **Signals:** only the request that itself hit a decoy route, presented a canary key, or read a honey record
  (`honeyRead`). Never a later request from the blocked source (behind NAT that may be someone else).
- **Hooks:** `identify` (a SERVER-VERIFIED identity only; read your session cookie, the guard runs before your session
  layer), `onEvict`, `onRotate` (the key you mapped in `keys` for that canary; once per key per process, a failed
  rotate is retried later), `onIsolate` (the component you mapped in `components`; a route decoy also needs
  `isolateOnRoute`). A route hit or a honey read evicts / isolates only for your own page's same-origin script. A
  canary always rotates; it evicts / isolates only for a same-origin script or a request with no browser marks
  (Sec-Fetch-*, Origin, Upgrade-Insecure-Requests, a cross-origin Referer) and no ambient browser credentials (Cookie,
  the canary in HTTP Basic), so a cross-site page cannot make a victim's browser evict the victim.
- **Identities** reach `onEvict` whole; a value over 4096 UTF-8 bytes is refused (reported). The evict dedupe key is
  SHA-256 of the length-prefixed values, the same key as Python's.
- **Limits:** each (hook, key) at most once per `dedupeSeconds` (300); each hook at most `maxPerMinute` (30) calls a
  minute; at most 256 calls of EACH hook running at once (stalled evicts never block a rotate; a call still running 600 s after it started frees its slot, onError told, so stalled hooks never stop containment for good); a hook that cannot be
  started is counted failed, its dedupe entry freed and `onError` told. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock. A rotate still in flight after 600 s no longer
  holds its key (`onError` told): a new canary may rotate it again. Every hook runs on its own, never on the request
  path; an error goes to `onError` and never changes the answer.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `onError`); the block / tarpit / mark still applies. `contain().get("hooks")` shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Tarpit:** a decoy route's 404 and an already-blocked source's 403 wait `delayMs` (5000, 0..30000) first, at most
  `maxConcurrent` (32) at once and at most ONE per source (an IPv6 address by its /64, IPv4-mapped as IPv4); no free
  slot = no wait (fail open). A canary's 401 is never delayed.

```java
XDefend guard = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys).contain(true)
    .trap(new Trap()
        .identify(info -> sessions.verify(info.headers().get("cookie")))   // -> Trap.Id or null
        .onEvict((id, ctx) -> sessions.revoke(id.sessionId()))
        .onRotate((keyRef, ctx) -> vault.rotate(keyRef))
        .keys(Map.of("stripe-canary", "stripe-live"))
        .tarpit()));
String decoy = guard.honeyRead(rowRef, info);   // your data layer read a row
```

Java specifics: each hook runs on its own daemon thread; after `hookTimeoutMs` (30000) a still-running hook is counted
failed, `onError` told and the thread interrupted (Java cannot stop a thread that ignores interrupts: give a network
hook its own deadline; a slow rotate keeps its once-only mark until it really ends, or for at most 600 s). `Info.request()` is the
`HttpServletRequest` under the filter. **Servlet (and Spring Boot, which registers the same `Filter`)**: the filter
holds the tarpitted answer with a SYNC wait that occupies a container thread, so at most `tarpitSyncMax` wait at once
(default 1, at most 8; `maxConcurrent` sizes the async waits only and never raises it); an interrupt ends it. **Ktor / coroutines / reactive**: call
`guard.tarpitAsync(source)` (a `CompletableFuture<Boolean>`; `await()` it from kotlinx-coroutines-jdk8, cancelling the
coroutine cancels the future and frees the slot) when `Decision.tarpit()` is true. `guard.contain()` returns the
counters.

## Shared identity list, quarantine and response events (opt-in, off by default)

`IdentityList` is one list of keyed identity hashes (64 lower-case hex, from `Identity.hashIdentity`) that every guard you run can share. Hand the same list to each guard with `Options.identityList(list)` next to `identityOf`: a listed identity is refused like a `denyList` entry. The list is thread safe (one lock), never holds a raw identity, caps every entry at `maxTtlSeconds` and takes your console's signed orders with `applySignedOrder(rawBody, header)` (HMAC-SHA-256, 300 s window, replay refused, constant-time compare). A local catch never pushes out a live console-ordered identity: when the list is full of those, the catch is refused and `onError` is told. `snapshot()` / `load(json)` are a restart cache for this process only (same `originId`).

`Options.quarantine(true)` (or `quarantine(seconds)`) with `quarantineIdentity(info -> new AvadIdentity(kind, hash, keyId))` puts the keyed hash of a server-verified credential on the list when that request itself touched a decoy route, presented a canary or read a honey record. It runs only in your own `Mode.BLOCK` with `allowBlock`, with the same browser checks the evict hook uses; the guard refuses to build without the list or the hook. Every action the guard takes (session_kill, key_rotate, component_isolate, identity_quarantine) reaches `onEvent` as a `response` event once its hook succeeded. Its request fields are read on the request thread when the action is taken (the hook's thread only stamps the time), and it names only the identity the action used: the token a quarantine put on the list, while a session_kill, key_rotate or component_isolate event carries no identity and never the `eventIdentity` telemetry value; `Avad.toAvad` maps it to class `response` and the feed formatters write it as a High alert.

Tested against `conformance/avad-l2-l3-cases.json` (12 tokens, 18 sequences, 19 orders, 5 responses) and 10 of the 11 rows in `python/tests/fixtures/response_feed_golden.json` (the row with a null action is skipped: `Event.action()` is a String).
