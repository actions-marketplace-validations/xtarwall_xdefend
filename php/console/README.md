# xtarwall/xdefend-console

The Xtarwall console plug-in for the XDefend PHP guard (`xtarwall/xdefend`): the only XDefend package for PHP with
network code. `XDefend\Console\Reporter` sends signed, minimal rule-match events and pulls the console's answers
(mode, toggles, blocks, slams), applied only after their signature, time window and org verify;
`XDefend\Console\DecoyReporter` sends signed decoy touch reports.

Requires `xtarwall/xdefend` >= 0.1.11, PHP 8.2+ and ext-curl. Usage, caps, the shared-store behaviour under PHP-FPM
and the note for long-running servers: the "Console reporting and slam" section of the core README
(https://github.com/xtarwall/xdefend/blob/main/php/README.md).

Tests: `php tests/run.php` (the core checkout next to this folder; one loopback `php -S` server for the curl tests).

## A hung DNS lookup and the whole-call deadline, per port

The system resolver (`getaddrinfo`) takes no timeout, so each port's real behaviour is stated here:

- **JS**: the built-in `fetch` rejects at `timeoutMs` (`AbortSignal.timeout`), though Node's lookup thread stays busy
  until the resolver returns. The decoy reporter also races each attempt against `timeoutMs`, and the console
  reporter's slots are leases reclaimed after `timeoutMs` + 1 s, so a `fetch` that ignores its signal never holds a
  slot. Bounded.
- **Python**: each lookup runs on one of at most 4 lookup threads; the call stops waiting at its deadline (status 0).
  With all 4 held by a hung resolver, a lookup fails at once. Bounded.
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
