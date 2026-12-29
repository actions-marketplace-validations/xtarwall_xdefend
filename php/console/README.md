# xtarwall/xdefend-console

The Xtarwall console plug-in for the XDefend PHP guard (`xtarwall/xdefend`): the only XDefend package for PHP with
network code. `XDefend\Console\Reporter` sends signed, minimal rule-match events and pulls the console's answers
(mode, toggles, blocks, slams), applied only after their signature, time window and org verify;
`XDefend\Console\DecoyReporter` sends signed decoy touch reports.

Requires `xtarwall/xdefend` >= 0.1.12, PHP 8.2+ and ext-curl. Usage, caps, the shared-store behaviour under PHP-FPM
and the note for long-running servers: the "Console reporting and slam" section of the core README
(https://github.com/xtarwall/xdefend/blob/main/php/README.md).

Tests: `php tests/run.php` (the core checkout next to this folder; one loopback `php -S` server for the curl tests).

## Exporters: OTLP logs and syslog over TLS (opt-in)

`XDefend\Console\Exporters` sends the guard's events to your own collector. It is off until you build one and push
events into it:

```php
$otlp = XDefend\Console\Exporters::otlp(['endpoint' => 'https://collector.example:4318/v1/logs', 'headers' => ['authorization' => 'Bearer ...']]);
$sys = XDefend\Console\Exporters::syslog(['host' => 'siem.example', 'caFile' => '/etc/ssl/private-ca.pem']);
$guard = XDefend\XDefend::create(['onEvent' => static function (array $ev) use ($otlp, $sys): void {
    $otlp->push($ev);
    $sys->push($ev);
}]);
```

- **OTLP/HTTP JSON logs** (needs ext-curl): POST to the exact endpoint, https only (plain http only to localhost,
  127.0.0.1 or [::1]). No proxy from the environment, no redirect, certificate and name always verified (`caFile` for a
  private CA; it then replaces the trusted CAs for that request) and the answer body is never read.
- **syslog RFC 5424 over TLS** (needs ext-openssl; RFC 5425 octet counting, port 6514): certificate, name and the
  serverAuth purpose are always verified. `caFile` replaces the trusted CAs for that connection (no system store and no
  `openssl.capath` folder next to it) and never joins the default trust. Plain TCP (`'tls' => false`) only to loopback.
- **Fail closed**: without the extension it needs, an exporter refuses to construct with a clear error. It never falls
  back to plaintext.
- **Never blocks the request**: `push()` only queues (bounded by `maxQueue`, default 1000; a full queue drops the new
  event and tells `onError` at most once a second). Sending happens in `flush()`, `close()` or at shutdown (after the
  response under PHP-FPM and LiteSpeed; mod_php and other SAPIs hold the response until that flush ends, up to
  `timeoutMs`, so call `flush()` yourself where that matters). One flush runs under ONE deadline (`timeoutMs`, default 5000) over every connect, handshake,
  write and close. A failed batch is dropped and counted, never retried. `stats()` gives queued, sent, dropped and failed.
- **Collector down (read this under PHP-FPM)**: each request sends its own events at shutdown, so a dead collector
  would hold every worker that pushed an event for up to `timeoutMs` (twice with both exporters), and attackers can
  trigger events. After a failed send the exporter marks that host down for every worker (APCu when it is enabled,
  else a 0600 file in the temp dir) and drops events at once, counted as failed and told to `onError`, for
  `backoffMs` (default 30000, doubling per failure up to 5 minutes; 0 turns it off). Then one worker retries and a
  send that works clears the mark. Under FPM also set a lower `timeoutMs` (about 1000).
- **Late events are counted**: a push after `close()` or after the shutdown flush is dropped, counted and told to
  `onError`. A `response` event raised by PHP's final output flush is sent only when an earlier event already started
  the shutdown flush under PHP-FPM (which finishes the response first); otherwise it is dropped, counted and told.
- **Long-running servers** (RoadRunner, Swoole, a CLI worker): PHP has no timer and shutdown never comes, so call
  `flush()` after each request or on your own timer. Otherwise the queue fills and drops.
- **Fork safe**: after a fork the child drops the queue it inherited and sends only its own events. No socket outlives
  a flush, so a child never inherits one.
- **Allow-listed fields** by default (type, action, ruleId, decoyId, method, path, ip, timestamp, expires,
  identity.hash). Pass `describe`, `severity` and `fields` callables for your own shapes; they see the path cut from the
  raw target (`reportPath`). Errors name the host only.
- The syslog bytes are the JavaScript exporter's, byte for byte (tested against `console/exporters.js` with node).
  The host name is looked up by the system resolver, which takes no timeout: DNS is not covered by `timeoutMs`. Use an
  IP address or a local resolver for a hard bound.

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
