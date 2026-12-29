# XDefend for PHP

The XDefend in-app request guard for PHP 8.2+, with the same decisions as the JavaScript guard (`conformance/cases.json`,
100%). No dependencies, no network code: every request is checked in your own PHP process and nothing leaves it (an optional
console reporter, a separate package, is the only part that sends anything).

- **observe** (the default): a match lets the request through and is recorded (one exception: a request to a decoy
  route is still answered 404 by the guard; the toucher is never blocked in observe mode).
- **block**: a match is answered 403; a source that keeps matching gets 429; a decoy toucher gets 403 for `blockSeconds`;
  a body past `maxRead` gets 413, an unknown `Content-Encoding` 415.
- Decoy routes (404), canary keys (401) and honey records (`DecoyGuard::recordRead`).

## Turn it on

```sh
composer require xtarwall/xdefend
```

**Any PHP app, zero code change (WordPress, legacy apps, any front controller).** One php.ini, `.user.ini` or FPM pool line:

```ini
auto_prepend_file = /path/to/vendor/xtarwall/xdefend/prepend.php
```

Options come from the environment (`XDEFEND_MODE=block`, `XDEFEND_DISABLE=rule.a,rule.b`, `XDEFEND_HINTS=0`,
`XDEFEND_PROXY_HOPS=1`, `XDEFEND_MAX_READ`, `XDEFEND_MAX_UPLOAD`, decoy routes `XDEFEND_DECOYS=/admin-old,/wp-login.php`
(exact paths, comma-separated, not `/` alone; a touch answers 404 and, with the shared store, that source's next request 403; a bad
entry is skipped on its own and named in the error log, once, while the valid entries stay on; at most 256, the first 256 kept), and the response tripwire below:
`XDEFEND_TRIPWIRE_MARKERS` or `XDEFEND_TRIPWIRE_MARKERS_FILE`, `XDEFEND_TRIPWIRE_MAX_SCAN`; under FPM set them with
`env[XDEFEND_MODE] = block` in the pool).
Tested: `tests/PhpParserTest.php` starts `php -d auto_prepend_file=php/prepend.php -S …` with an app that holds no XDefend code.

**Or the first line of `index.php`:**

```php
require __DIR__ . '/vendor/autoload.php';          // or require 'path/to/xdefend/php/src/autoload.php';
\XDefend\Globals::guard(['mode' => 'block']);      // answers 403 / 429 / 413 / 415 / 404 / 401 itself, then exit
```

With a decoy route and an event sink (a decoy's first touch is an ordinary 404; in block mode the source that touched
it gets 403 on its next requests, across PHP-FPM / mod_php / `php -S` requests through the shared store below; behind a proxy set `proxyHops` or `ipOf`):

```php
\XDefend\Globals::guard([
    'mode'    => 'block',
    'decoys'  => ['routes' => [['decoyId' => 'd1', 'path' => '/admin-old']]],  // or a \XDefend\DecoyGuard
    'onEvent' => function (array $ev): void { error_log('xdefend ' . $ev['type'] . ' ' . $ev['action']); }, // local only
]);
```

Trying it from localhost or a LAN? Test with a public client address, or wire `onError`: a private peer or private
`X-Forwarded-For` address is treated as shared, so the decoy still answers 404 but the block does not carry to the next
request (`onError` says `shared block skipped: set proxyHops or ipOf`; details under the store below).

**PSR-15 (Slim, Mezzio, any PSR-15 pipeline).** Needs `psr/http-server-middleware`:

```php
$f = new \Nyholm\Psr7\Factory\Psr17Factory();     // any PSR-17 factory
$app->add(new \XDefend\Psr15\Middleware(\XDefend\XDefend::create(['mode' => 'block']), $f, $f));
```

**Laravel.** Bind the guard and register the middleware AFTER `TrustProxies`:

```php
// a service provider
$this->app->singleton(\XDefend\XDefend::class, fn () => \XDefend\XDefend::create(['mode' => 'block']));
// bootstrap/app.php (Laravel 11+): append puts it after the framework's TrustProxies
->withMiddleware(fn ($m) => $m->append(\XDefend\Laravel\Middleware::class))
// Laravel 10: app/Http/Kernel.php $middleware, listed after \App\Http\Middleware\TrustProxies::class
```

Registered before `TrustProxies` (`prepend`), nothing is trusted yet under FPM, so every visitor behind a private or
CDN edge proxy arrives from the proxy's address; the middleware then tells `onError` once `register XDefend after
TrustProxies or set proxyHops/ipOf` (tested with Laravel's own `TrustProxies` in both orders).

**Symfony.** A `kernel.request` subscriber at priority 256 (before the router and the firewall):

```yaml
# config/services.yaml
XDefend\XDefend:
    factory: ['XDefend\XDefend', 'create']
    arguments: [{ mode: block }]
XDefend\Symfony\RequestSubscriber: ~   # autoconfigure tags it kernel.event_subscriber
```

**Core, for anything else:** `\XDefend\XDefend::create($options)->decide($info)` with
`$info = ['method' => …, 'url' => raw path?query, 'headers' => [lower-case name => value], 'ip' => …, 'body' => string or parsed]`
returns `['respond' => null | ['status', 'text', 'headers'?], 'rule' => null | id]`.

Options (as in JS, camelCase): `mode`, `allowBlock`, `disable`, `decoys` (a `DecoyGuard` or its options array), `blockSeconds`, `rateLimit`
(`['matches', 'perSeconds', 'holdSeconds']` or `false`), `inspectBody`, `maxBody`, `maxRead` (102,400), `maxUpload`
(25 MB), `ipOf`, `proxyHops`, `maxSources`, `hints`, `now`, `onError`, `onEvent`, `responseTripwire`, `denyList` +
`identityOf`, `strictUploads`, and PHP's own `sharedState` (below).

### What is tested and what is not

| Entry point | Tested how |
|---|---|
| `XDefend::decide` | `conformance/cases.json`, every request, sequence and vector |
| `Globals::guard` + `prepend.php` | `conformance/http-cases.json` over raw sockets into `php -S` (PHP's real parser), plus the PHP-parser tests |
| PSR-15 `Middleware` | nyholm/psr7 requests through `process()` |
| Symfony `RequestSubscriber` | a real `HttpKernel` + `EventDispatcher` handling `Request::create(...)` |
| Laravel `Middleware` | `Illuminate\Http\Request` objects through `handle()` (illuminate/http); a full Laravel app kernel is not booted in CI |

Not tested in a real worker runtime, so a **sketch**: Laravel Octane, RoadRunner, Swoole, FrankenPHP worker mode.

**Trusted proxies in a worker:** Symfony keeps the trusted-proxy list in a process static, so in a long-lived worker a
list set during one request (Laravel's `TrustProxies` running after XDefend; with `'*'` it trusts that caller's own
address) would still be there for the next request. The Laravel middleware and the Symfony subscriber judge the next request with the list they saw before
it was set, so every request is judged as a fresh
PHP-FPM request would be; the app's own list is put back as soon as XDefend has judged the request, so the app never
sees a list XDefend chose. A list set at boot (Symfony's `framework.trusted_proxies`) or by `TrustProxies` running
before XDefend is never changed. The same holds when a request ends in an exception with no response (the Symfony
subscriber also closes its scope on `kernel.finish_request`; after an error that skips even that, such as a `TypeError`
the kernel rethrows, the next request is judged with the list XDefend saw when the failed one entered). A list that a
listener running BEFORE XDefend sets for each request (say, the proxy the request came through) is always taken as that
request's list: the Symfony subscriber notes the list at the very start of `kernel.request` (priority `PHP_INT_MAX`), so
a list set in between is never mistaken for a leftover, also after such an error. **Limit:** a list changed after
XDefend's exit (in `kernel.terminate`, a response listener below priority -1024, or Laravel's `terminate()`) is not
seen and still carries over to the next request; set it in `kernel.request` or in middleware instead. Tested with
several requests in one process (`tests/FrameworkTest.php`, "octane"),
not in a running Octane or RoadRunner server. Register XDefend after `TrustProxies` either way (see Laravel below).

**Worker runtimes (one PHP process serves many requests):** use the PSR-15, Symfony or Laravel adapter, which decide on
the request object they are handed. `prepend.php` runs once per worker boot, not per request, so it guards nothing
there. `Globals::guard()` keeps its decision in `$_SERVER['XDEFEND_DECISION']`, never in a process static, so a second
call in the same request (`prepend.php` and then `index.php`) returns the first decision, and a runtime that resets
`$_SERVER` per request (FrankenPHP) gets a fresh one. Call it inside your request loop, never once at boot.

**Errors fail closed.** A throw while reading the request (a key PHP objects cannot hold, a broken stream, a parser error)
or inside the decision itself is `body.uninspectable`: 403 in block mode, reported in observe mode, and `onError` is told.
Only an `XDefend` that cannot be created at all (bad options) lets requests through.

**Authorization on the zero-code path** is read as Symfony's `ServerBag` reads it: `HTTP_AUTHORIZATION`, else
`REDIRECT_HTTP_AUTHORIZATION` (Apache + PHP-FPM rewrites), else `PHP_AUTH_USER` / `PHP_AUTH_PW` (mod_php Basic, rebuilt as
`Basic …`), else `PHP_AUTH_DIGEST`. The decoy canaries are checked in every one of them.

**PUT / PATCH bodies and `request_parse_body()` (PHP 8.4+), with `prepend.php` or `Globals::guard()`:** the guard reads
`php://input` to inspect the body, and PHP then gives `request_parse_body()` nothing (`[[], []]`): any read of
`php://input`, and any earlier `request_parse_body()` call, uses up what that function parses, and PHP has no way to put it
back. `php://input` itself still holds an urlencoded body. So an app that parses PUT / PATCH with `request_parse_body()`
should use the Symfony, Laravel or PSR-15 adapter instead of the zero-code path, or read `php://input`. Nothing reaches the
app uninspected either way (tested in `FixRoundTest`).

**JSON keys starting with `\0`:** JavaScript parses `{"\u0000": 1}`, PHP objects cannot hold such a key, so such a raw
JSON body is `body.uninspectable` (403 in block mode). Keys in forms, multipart and parsed bodies that start with `\0` are
inspected (written `\0…` in the views).

**Decoy blocks and rate limits across requests: the shared store (on by default where requests start fresh).**
Under PHP-FPM, mod_php, CGI, LiteSpeed and `php -S` every request starts with fresh PHP state, so the guard keeps its
decoy-block and repeat-match tables in a store shared by every worker of the app: by default **256 small JSON record
files** in a per-user folder under `sys_get_temp_dir()` (`xdefend-<uid>`, made `0700`, every file `0600`). A source's
record is picked by the HMAC of its own address (its IPv4 /32 or IPv6 /64, never a network), so one network's sources
spread over every record, a request reads one small record and a change rewrites one. A writer takes that record's own
lock file with a non-blocking `flock` retried with backoff for about 1 ms after a rule match and about 25 ms after a decoy
touch (a record still busy then: the change is kept for this request only and `onError` is told once; a busy store
never holds a request longer than that), writes a temp file in the same folder, checks every byte landed, moves the
record aside (`…-r-<xx>.json.old`), renames the temp file to the record's name and unlinks the old one, so a reader
sees the old record or the new one, never half of one (a reader that comes in between the two renames reads the
moved-aside record). Since 0.1.10 the file store never renames a file OVER an existing one: ext4 (its default
`auto_da_alloc`) flushes a file renamed over another before the rename, and on NVMe-disk Linux VMs (some cloud VM
types, some GitHub runners) that made a decoy hit take 7-9 ms, tail past 100 ms, while clean requests were unaffected.
A rename to a free name and an unlink are metadata only. The APCu backend below still renames its small per-record
freshness-counter file over the old one on every write, so on such a VM it can show the same stall on writes: the file
backend is the one to use there. A request that cannot change anything (a match with
`rateLimit => false`, a source already blocked) writes nothing. With every record full, a clean request and a decoy hit
each take well under 2 ms (median of 21 fresh guards in `tests/SharedStateTest.php`; 0.22 ms and 0.63 ms on the test
Mac with 64 entries per table in every record). So a decoy route's first touch is
answered `404` and the NEXT request from that source gets `403` for `blockSeconds`, and a source that keeps matching gets
`429` with `Retry-After`, exactly as in the JS guard (tested under `php -S`, separate requests, in
`tests/SharedStateTest.php`). Under plain CLI (RoadRunner, Swoole, ReactPHP workers, tests) it is off by default: the
guard object lives across requests there and already keeps the tables.

- **Behind a proxy, set `proxyHops` or `ipOf` (upgrade note for 0.1.6 users: the shared store is new).** A block or
  429 hold is written to the shared store only when the source is unambiguous. With `proxyHops` at 0 and no `ipOf`, the
  guard judges the PEER (`REMOTE_ADDR`) only, never headers: it never persists one when the peer is private, loopback,
  link-local, unique-local, CGNAT (`100.64.0.0/10`) or in a published CDN edge range (Cloudflare, Amazon CloudFront
  and Fastly, from each vendor's published list: a static list, dated 2026-12-24, in `XDefend::EDGE_V4` / `EDGE_V6`;
  IPv4-mapped IPv6 such as `::ffff:10.0.0.5` is judged as its IPv4; the IPv6 documentation prefix `2001:db8::/32`, ORCHID
  `2001:10::/28`, the unallocated `5f::/16` and `3ff3::/16` and the old IPv4-compatible `::/96` count as shared on every
  PHP 8.2+, where PHP's own reserved list changed at 8.3, and an IPv6 address written with a dotted IPv4 tail is judged
  as the same address in hex), because that is
  a proxy it was not told about and every visitor shares the proxy's address, so one decoy touch would block them all.
  A public peer is always persisted by its address, whatever `X-Forwarded-For` or `Forwarded` say, so a direct visitor
  cannot dodge the block by adding them; when they are there, `onError` is told once `forwarding headers seen from a
  public peer: set proxyHops or ipOf`. With `proxyHops` > 0, an entry with a port (`1.2.3.4:56789`, as Azure App
  Service sends, or `[2001:db8::1]:443`) is read as its address; a request with fewer `X-Forwarded-For` entries than
  `proxyHops` falls back to the peer, and that is persisted only for a public peer (`onError`: `fewer X-Forwarded-For
  entries than proxyHops and the peer is not public`), and the address `proxyHops` picks from `X-Forwarded-For` is
  never kept, not even in memory by a long-lived guard, when it is itself a shared address (a CDN edge, CGNAT or private
  hop in front of the proxy you counted; `onError`: `the X-Forwarded-For client is a shared address`): raise `proxyHops` to count that hop too, or,
  for an intranet / VPN app whose real clients have private addresses, set `ipOf`. The request info says where the address came from in
  `ipSource` (`xff`, `peer` or `ipOf`). The answer to a skipped request is unchanged (decoy
  `404`, probe `403`); only the carry-over to the next request is skipped, and `onError` is told `shared block
  skipped: set proxyHops or ipOf` (once a day across requests: a marker file in the store folder; once per process
  without a store). So behind a proxy or load balancer, set `proxyHops` (or `ipOf`), or decoy blocks and 429 holds will
  not carry across requests.

  > **Behind any other CDN or a hosted load balancer, you must set `proxyHops` or `ipOf`.** Only Cloudflare,
  > CloudFront and Fastly edges are recognised (they publish their ranges). Behind Akamai, Azure Front Door, Google
  > Cloud's load balancer, Bunny, a cloud load balancer with public addresses or any other edge that publishes no list,
  > the edge's public address is taken as the visitor: one decoy touch blocks, and repeated matches hold, every visitor
  > on that edge.

   Laravel / Symfony with `proxyHops` 0: when
  the peer (`REMOTE_ADDR`) is one of your trusted proxies and the list NAMES them (addresses or ranges, e.g.
  `203.0.113.0/24`), the block is keyed on `getClientIp()`, the client behind the proxy, and persisted (two visitors
  behind one hosted load balancer: the one who touched a decoy is blocked, the other is not); a request from that proxy
  with no client address is never kept (`onError`: `a trusted proxy sent no client address`). When the list trusts ANY
  caller (`0.0.0.0/0`, `::/0`, Laravel `'*'` / `'**'`, or a `REMOTE_ADDR` entry: the last two put the caller's own
  address in the list at request time, so a single proxy named as a bare address reads the same; name it as a range
  such as `203.0.113.10/32`), `getClientIp()` is whatever `X-Forwarded-For` says. **So with catch-all trust and any
  forwarding header, cross-request blocking and rate limiting are OFF, by design:** a request that carries one (any
  `X-Forwarded-*`, including `X-Forwarded-Proto` / `-Host` / `-Port` alone, which mean a load balancer is in front, any
  `Forwarded`, `X-Real-IP`, `X-Original-Forwarded-For`, `CF-Connecting-IP`, `True-Client-IP`, `X-Client-IP`,
  `X-Cluster-Client-IP`, `Fastly-Client-IP`) or whose `getClientIp()` differs
  from the peer is never kept, not even in memory, and `onError` is told once, on the first such request:
  `catch-all trusted proxies: cross-request blocking off; set proxyHops or ipOf`. Each request is still answered on its
  own (decoy `404`, probe `403`). A forged header can then neither dodge a block nor put one on another visitor, and
  there is no peer-keyed counter instead (it would rate-limit every user behind a public load balancer). A request
  with no forwarding header is judged and keyed on the peer as above. When the list NAMES your proxies and the
  client it resolves is itself a shared address (a CDN edge, CGNAT or private hop you did not trust), the block is
  kept nowhere either (`onError`: `the client behind your trusted proxy is a shared address`): trust that hop too.
  Peers that are not trusted proxies are judged as above. So with catch-all trust, set `proxyHops` (or `ipOf`) to get
  cross-request blocking back.
- **What is in it:** per source, when its decoy block ends, when its 429 hold ends, and its repeat-match window. Never a
  body, path, header, token or marker. Source keys (the IP and its /24 and /16, or /64 /48 /32) are stored as
  HMAC-SHA-256 under a random key made on first use (`random_bytes`) and kept in a `0600` file beside the store, so the
  store does not list visitor addresses. Every write drops expired entries. **Caps never evict a block or a hold:** a
  record holds at most 64 live blocks, 64 live 429 holds and 64 repeat-match windows (16384 / 256), **split by address
  family**: 32 of each for IPv4 and 32 for IPv6, so an IPv6 flood can never use up IPv4 carry-over (or the reverse).
  A wide network (an IPv4 /16, an IPv6 /32) gets 4 blocks or holds in a family's half (1/8 of it). Below 3/4 of the
  half (24 of 32) it may go past 4 only while the half's wide networks together hold fewer than 3 past their 4, so one
  rotating /48 in an otherwise quiet record carries up to 7 blocks. From 3/4 on, no wide network gets a NEW one past 4
  and no IPv4 /24 or IPv6 /48 past 2 (1/16). **The bar: filling a family's half always takes 8 or more distinct /16s
  or /32s** (7 networks hold at most 7 x 4 + 3 = 31 of 32; tested with a greedy flood of blocks and of holds, and: one
  /48 floods, a lone /48 in another /32 still gets its block). A live block or hold is never pushed out to make room and a
  network is never blocked as a whole: at a cap the NEW block or hold is not carried over (the request is still
  answered; `onError` is told once: `store cap reached for a network`), and a decoy block refused at a cap takes no lock
  and writes nothing. So a flood can neither unblock itself or anyone else nor lock out a shared network (tested: 5000
  /64s of one /48, then 5000 addresses of one IPv4 /16, all forced into one record, leave the first blocks in place and
  block no other /56 or /48). A flood that does fill a family's half only stops NEW blocks in that family and record
  from carrying over; it never turns carry-over off for the other family (tested with no forced record: two /48s in
  two /32s flood every record, and fresh IPv4 decoy touchers and fresh touchers in a third /32 are all still 403 on
  their next request). Repeat-match windows are only counts, so a family's full window half makes room, and a new
  source is always counted: a network at its share drops one of its OWN windows (its oldest below the `matches`
  threshold, else its window at the threshold closest to falling below it), and a full half drops from that family's
  most crowded network, windows at the threshold counted, the same way inside it. A less crowded network's window never
  goes while a more crowded one exists, so a lone visitor's count (or its 429) survives an attacker flooding from up
  to 20 /16s or /32s (tested with 1 to 20). The guarantee holds below `FAMILY_CAP` (32) distinct networks: once a
  half holds one window in each of 32 different /16s or /32s (31 attacker networks plus the visitor's), every
  network is as crowded as the visitor's and windows go oldest first, as in 0.1.7, so the visitor's count or 429
  outlasts 24 more attacker requests and is reset within 32 (tested at 30, 31 and 32 networks, IPv4 and IPv6).
  A source whose 429 hold is refused at a cap keeps its own repeat-match window, so that source (and only it) still
  gets 429 while its window is at the `matches` threshold, with `Retry-After` set to when it drops below. There is no
  shared bucket for a record or a network: a full hold table never turns away an unrelated clean visitor.
- **Never turns the guard off:** a record file over 256 KiB, empty (a record is never written empty, so an empty one is
  what an OS crash can leave of a delayed-allocation write), unreadable or corrupt is treated as empty (`onError` told
  once a day) and the next write replaces it. A temp file left by a worker killed mid-write is swept after 5 minutes. If
  the default folder is refused (on a shared host another local user can pre-create `/tmp/xdefend-<your uid>`), a
  second default (`xdefend-<uid>-<hash of the app root>`) is used, then `~/.cache/xdefend` in your own home folder
  (from `posix_getpwuid()`, else `$HOME`), which no other user can create, each checked the same way (the home one
  never when that home is, holds or sits under the document root, where the store and its key could be served); if all are
  refused (for example a `www-data` home you cannot write), `onError` is told to set
  `XDEFEND_SHARED_STATE_DIR` (or the `dir` option): once per process, so once per request under FPM, as there is no
  folder to keep a marker in. A store folder that is a symlink, not ours or open to others, a symlinked
  or foreign store file, or any other I/O error reaches `onError`, and the guard carries on with per-process state for
  that request. The store never turns a pass into a block by failing.
- **APCu, by opt-in only:** `'sharedState' => ['backend' => 'apcu']` (or `XDEFEND_SHARED_STATE=apcu` with
  `prepend.php`). APCu memory belongs to the PHP-FPM master and is shared by **every pool** that master forks, pools
  running as other users included, so **use APCu only when the whole PHP-FPM master (every pool) serves this one app**.
  A co-tenant in another pool cannot forge a blob or get anyone blocked (the MAC key is in your `0600` file), but it can
  delete or lock your records and so turn carry-over off (an older blob it puts back is not trusted: see the freshness counter and its limits). One APCu key per record (256 at most, picked as for the files), each with its own TTL and its own lock. Each
  blob is MACed (HMAC-SHA-256, bound to its record) with the key from the `0600` file (the key is never put in APCu),
  so a tampered entry is treated as empty; it is written only while this request holds the lock (a random owner token,
  released only by its owner, tried for about 1 ms after a match and about 25 ms after a decoy touch; if it stays busy the change is kept for this request only and
  `onError` is told once);
  its TTL covers every block and hold end and every repeat-match window (window start + 2 x `perSeconds`). Each record
  also has a **freshness counter**, kept OUTSIDE APCu: a small `0600` file per record in the store folder beside the
  key. Every write first raises it (under the record's file lock, which an APCu writer cannot take) and only then
  stores the blob, which carries that count inside its MAC, so while its counter file reads no two blobs of a record
  share a count, even when a counter write fails (a full or unwritable temp folder stores nothing). A blob below the file's count (an older valid
  blob written back, even together with an older APCu counter, which is only a copy) is treated as empty, `onError` is
  told once, as for a failed MAC, and the next write replaces it. **How a read decides (one rule):** a reader that is
  not sure never reads an active block as gone. A blob at or above its counter, or no blob at all, is read at once.
  Anything else (a blob below its counter, a failed MAC, a counter file caught mid-rename) may be a write in flight,
  which holds the record's lock from raising the count to storing the blob (encoded and MACed beforehand), so the
  reader tries for that lock (shared, non-blocking) and reloads for about 1 ms. With the lock taken no write is in
  flight and the load under it is the answer: a blob below the counter is reported as a replay and read as empty, a
  counter file that still does not read (an I/O error, or not a count of at most 18 digits) fails closed (that record
  reads as empty, is not written and `onError` is told once; remove the file to reset it). With the lock busy the
  whole time, the reader takes the newest blob that passed its MAC at one count below the counter (the last committed
  one), or any such blob while the counter file would not read, so a block stays in force while its own record is
  rewritten; nothing is reported then. Tested by a stress run against real APCu: 4 writer processes rewrite one
  blocked record (about 1 000 writes) while 4 readers decide 10 000 times; not one read finds the block gone and no
  replay or counter report appears. **Limits:** someone who can write APCu can still wipe or lock your records
  (treated as empty / store busy); while a record's lock stays busy for a reader's whole ~1 ms, a copy of exactly the
  previous blob put back by an APCu writer can be read during that spell, so a block or hold added by the latest
  write can read as not there for that moment (it needs both an APCu co-tenant and a busy lock; no live block the
  current blob lacks comes back, since blocks and holds end only by their time); a write that APCu refuses after its count is
  raised leaves that record empty until the next write, and a worker killed between the two steps loses that record's
  state for good (its blocks and holds: reported once as a replay, and the next write starts from an empty record). A
  replay that a reader catches is reported and the record reads as empty: the same result as a wipe, which an APCu
  writer can always cause, so the counter gives consistency and a report, not resistance to unblocking; and a counter file removed from the folder (a temp-folder cleaner, or the reset above) makes its
  record's blob fail the MAC check (reported) until the next write, which restarts the count from the APCu copy (used
  only as a whole number below 10^15, else ignored): if that copy is gone as well (APCu restarted, or deleted by an
  APCu writer),
  the count restarts at 1 and an older blob of that record captured before can be trusted again. **Upgrading from 0.1.8:** until a record's first 0.1.9 write (no counter file yet), its 0.1.8 blob is read
  against the APCu counter, as 0.1.8 did (a missing file never counts as 0; the copy is used only as a whole number
  below 10^15; a missing or out-of-range copy is reference 0, so any 0.1.8 blob that passes its MAC is read, as an
  APCu writer could get by setting the copy anyway; never below a blob count the same read has already verified); during
  that one first write a reader that finds the lock busy for its whole ~1 ms reads the record as empty (its 0.1.8 blob
  no longer passes once the counter file exists); that write starts the file above both the
  APCu counter and the blob's count, and from then on blobs carry a new MAC (`v3`) that no 0.1.8 blob passes. A record
  written by 0.1.7 or earlier (no count) is read until that first write. Upgrade with a PHP-FPM reload (or restart), not
  by swapping files under a running pool: 0.1.8 and 0.1.9 workers sharing APCu read each other's records as empty, and
  the next write drops their blocks. APCu itself clears its memory on every FPM reload and when it runs full (with the
  default `apc.ttl=0`, the whole cache), which drops all records: blocks and holds then start again from nothing. If APCu refuses a write (memory full),
  `onError` is told once, the store stays on and the change is kept for that request only.
  Tested against the real extension (APCu 5.2 locally; CI job `php-apcu` on PHP 8.2 and the latest PHP with
  `apc.enable_cli=1`): the store tests, the replay counter, the concurrent stress run above, an expired lock left by a killed worker, and a `php -S` run
  where every request starts with fresh PHP state (decoy 404 then 403, the 429 hold). The rest of
  `tests/SharedStateTest.php` also runs against an in-process stand-in for APCu.
  Asking for APCu when the extension is not loaded is refused at start.
- **Options:** `'sharedState' => false` turns it off (per-process state only, the old behaviour); `true` turns it on
  under CLI too; `['backend' => 'auto'|'file'|'apcu', 'dir' => '/path', 'namespace' => 'my-app']` picks the backend
  (`auto` = the file), the folder of the file store and the key, and which store (default: one per app, named from the
  app root above `vendor/`, so every worker of one app shares it). **Release-directory deploys** (Deployer, Envoyer,
  Capistrano: a new `releases/<n>/` folder per deploy) get a new app root, so a new store, on every deploy: set
  `'namespace' => 'my-app'` there to keep blocks across deploys. With `prepend.php`: `XDEFEND_SHARED_STATE=0` (off), `1` (on), `file`
  or `apcu`, and `XDEFEND_SHARED_STATE_DIR=/path`. `$guard->sharedState()` says which backend is in use (`file`, `apcu`
  or `null`).
- **Not shared:** the overflow token bucket used only when `maxSources` is full, and decoy blocks made by
  `DecoyGuard::recordRead()` (honey records) when you call it yourself. On several servers each host has its own store.

## Canary locations (optional)

A canary may carry where it was planted, from a closed list (`env_file, client_bundle, html_comment, api_response,
db_row, log_line, config_repo, ci_secret`; `DecoyGuard::CANARY_LOCATIONS`). Anything else (a typo, upper case, `''`, a
number or a bool) throws when the decoy guard is built; no `location` behaves exactly as before. A hit then carries
`location`, the `decoy_hit` event `decoyLocation`, and `Avad::toAvad` writes `decoy.placement`.
`DecoyGuard::mintCanaries` makes one distinct value per place (the prefix is required, and never a real vendor key
shape such as `sk_live_` or `AKIA`):

```php
$out = XDefend\DecoyGuard::mintCanaries(['env_file', 'client_bundle'], ['prefix' => 'acme_svc_', 'idPrefix' => 'acme-']); // length 32 (16..128)
// $out['plant']: [decoyId, location, value] -> plant each value, then throw this list away
$decoys = new XDefend\DecoyGuard(['canaries' => $out['canaries']]); // [decoyId, sha256, location], no values
```

The full guide: [docs/CANARY-LOCATIONS.md](../docs/CANARY-LOCATIONS.md).

## SIEM / SOAR feeds and the identity deny-list (both opt-in, default OFF)

Two optional extras, ported from the JS core (and matching the Go and Python ports). Both are OFF unless you ask for
them, add **no dependency and no network code**, and are **local** — the guard still never calls out.

**`onEvent` — a local event sink.** Pass a callable; the guard hands it one small, PII-light array for each security
event (a rule match, a decoy touch, an identity deny), **never a body and never a query string**. Shipping it anywhere
is your app's job, done with your own client, outside the guard. `src/Feeds.php` turns one event into the shape a SIEM /
SOAR reads — `Feeds::toOcsf()` (OCSF 1.10.0 Detection Finding), `Feeds::toEcs()` (Elastic Common Schema) and
`Feeds::toSiemEvent()` (a flat Sentinel-style row) — byte-identical to the JS core (proven against a node golden in
`tests/fixtures/feeds_golden.json`). A throwing `onEvent` never breaks the request (it reaches `onError`).

```php
$queue = [];
$guard = XDefend\XDefend::create([
    'mode'    => 'block',
    'onEvent' => function (array $ev) use (&$queue): void {
        // local and fast only: buffer it here, then let YOUR shipper send it later, outside the guard. No network here.
        $queue[] = XDefend\Feeds::toSiemEvent($ev, ['productVersion' => $myAppVersion]);
    },
]);
```

**`denyList` + `identityOf` — the identity deny-list.** Block a request whose identity token is on your own local list.
The guard does no crypto and never sees a raw identity: `Identity::hashIdentity($secret, $value)` (HMAC-SHA-256 via PHP's
`hash_hmac`, no new dependency) turns a session id / user id / revoked key into an opaque token; `identityOf(info)`
returns the token(s) for the request in the **same** form the list holds. A hit answers 403 (rule `identity.denied`) in
block mode, or is recorded via `onEvent` and let through in observe mode. It is **never** rate-limit-counted and never
blocks the source IP. A throwing `identityOf` **fails open** (the request falls through to the ordinary rules; `onError`
is told). At most `IDENTITY_SCAN_CAP` (1024) returned tokens are examined, and tokens are compared whole.

```php
$deny = [XDefend\Identity::hashIdentity($secret, 'revoked-session-id')];
$guard = XDefend\XDefend::create([
    'mode'       => 'block',
    'denyList'   => $deny,
    'identityOf' => fn (array $info) => ($info['headers']['x-session'] ?? '') !== ''
        ? XDefend\Identity::hashIdentity($secret, $info['headers']['x-session']) : null,
]);
```

Not 1:1 with the async ports (by design): PHP has no async/threads, so **`identityOf` is called synchronously** — keep
it fast and local. `identityTimeoutMs` is accepted and clamped for parity but is never used (there is no timeout race);
an `identityOf` that blocks forever would block the request, so do not do that. These options take **callables**, so they
cannot be configured through `prepend.php` / the `XDEFEND_*` environment variables — build the guard explicitly with
`XDefend\Globals::guard(XDefend\XDefend::create([... 'onEvent' => ...]))`.

## One identity list across guards, and quarantine (opt-in, default OFF)

`IdentityList::create()` builds ONE list of opaque identity tokens (the 64 lower-case hex keyed hashes that
`Identity::hashIdentity` makes; anything else is refused). Hand it to every guard as `'identityList'` with that guard's
`'identityOf'`: a token on it is refused in block mode and recorded in observe mode, the same way as `'denyList'`. A
list that throws fails open (`onError` is told).

```php
use XDefend\IdentityList;
use XDefend\XDefend;

$list = IdentityList::create(['orgId' => 'org_123', 'orderKey' => getenv('XDEFEND_ORDER_KEY')]);
$guard = XDefend::create(['mode' => 'block', 'decoys' => $decoys, 'identityList' => $list, 'identityOf' => $idOf,
    'quarantine' => ['seconds' => 3600], 'quarantineIdentity' => $verifiedSessionHash]);
$list->applySignedOrder($rawBody, $header); // ['ok' => true, 'applied' => n] or ['ok' => false, 'reason' => ...]
```

- **Shared-nothing PHP:** under PHP-FPM, mod_php, CGI, LiteSpeed and `php -S` every request starts fresh, so the list
  lives in the same shared store the guard uses for decoy blocks (`'sharedState'`: the locked file backend by default,
  APCu by opt-in; give the list and the guard the same value). It is ONE record of its own (`identity-list`, beside the
  256 source records, never read by a decoy or rule lookup). Every change is a read-modify-write of that record under its
  exclusive lock, which is this port's list lock; `has()` reads it without a lock (a reader sees the old record or the
  new one, never half of one). So a catch made by one worker is refused by every other worker on its next request, and
  a release reaches them all. One list per store (per app, or per `namespace`): every worker shares it and its origin.
  A record is capped at 256 KB, so a list in the store holds at most `IdentityList::SHARED_MAX_ENTRIES` (1000) tokens
  and as many releases (`maxEntries` above that is lowered, `onError` told). The store failing (busy past its lock budget,
  an unusable record) fails open: the change is kept in that request only, `onError` is told, and an unusable record
  reads as empty until the next write replaces it; a catch the store did not keep returns false (no quarantine event),
  a release it did not keep returns `null` (not `false`, which means not listed: every worker still blocks it, so send
  the release again) and an order it did not keep returns `reason: store`, so your console sends it again. The record lives as long as its
  latest entry or release (and at least `maxTtlSeconds` after an order, so a replay stays refused and an older restart
  cache never brings back what a clearing order removed). `snapshot()` and `load()` against a failing store keep what
  they did in that request only. One identity check on a full
  shared list costs about 0.9 ms (one read for every token `identityOf` returns). A local catch never pushes out an
  identity your console's order holds: at the cap it is refused and `onError` told. A console order that needs room pushes
  out local-only catches first (soonest expiry first), never another identity of the same order, and `applied` counts the
  identities it put on the list. Under plain CLI (RoadRunner, Swoole, workers, tests) there is no
  store unless you ask for one, and the list is that process's own, in memory.
- **Quarantine** puts the keyed hash of the request that itself touched a decoy route, presented a canary or read a
  honey record on the list for `seconds` (default 3600; the list caps it). It needs `'quarantineIdentity'` (its own
  hook: the keyed hash of a credential your server verified and the client has to hold, such as the session token; never
  an id the client can name; `eventIdentity` is never used), the guard's own `'mode' => 'block'` and `allowBlock` not
  false. A console that switches the mode to block never turns it on; configured but off tells `onError`.
- **Your console's signed order is the only way the list is shared across machines.** `applySignedOrder` checks the
  HMAC-SHA-256 header `t=<unix s>,v1=<hex>`, your org, a 300 s window and a strictly newer `issuedAt`; anything else is
  dropped and the list keeps its last verified state.
- **`snapshot()` / `load()`** are the list's own restart cache (needed only for an in-memory list): `load()` takes only a
  snapshot with this list's origin, merges it (an empty or older copy erases nothing) and refuses a generation it already
  made or loaded. `remove()` keeps a release for `maxTtlSeconds`, so no older copy brings a released identity back.
- **Response events:** every action the guard took (`session_kill`, `key_rotate`, `component_isolate`,
  `identity_quarantine`) goes to `onEvent` as `['type' => 'response', 'action' => ...]` once it succeeded (a hook that
  threw took no action). `Avad::toAvad` maps it to AVAD `class: "response"`; the feed formatters write it as a High alert
  with its expiry and keyed hash.

Tested: `tests/IdentityListTest.php` replays every vector in `conformance/avad-l2-l3-cases.json` (tokens, 18 sequences
including the raw JSON `loadJson` cases, 19 signed orders, 5 AVAD responses) and the feeds.js response golden, and runs
the list across fresh objects on the file store (a full list included) and, in the CI `php-apcu` job, on APCu.

## Response tripwire (opt-in, default OFF)

Plant markers that must never leave the app (a canary API key in a config file, a honey row in a table); the guard
looks for them in the OUTGOING response:

```php
XDefend::create(['mode' => 'block', 'responseTripwire' => ['markers' => ['CANARY_7f3a9b2c4d', 'HONEY_ROW_51e0aa']]]);
```

Same option and limits as the JavaScript guard (conformance/tripwire-cases.json): each marker 8-512 characters, at most
256 distinct, `maxScan` bytes scanned (default 65536, clamped to 256-262144), `onTimeout` "open"/"closed" accepted for
parity (PHP never waits on a timer). Block mode answers a response that carries a marker with 403 `Forbidden`
(text/plain, none of the app's headers); observe mode delivers it and records a `response_tripwire` event (onEvent).
The event has method, path without query, ip, user-agent and the count of markers found; never a marker or body byte.
Never silent: a response the guard could not scan gets a `not_scannable` event every time, with a `reason`:
`encoding`, `charset`, `partial`, `offload`, `stream` (a body the guard cannot read where it sits) or `buffer` (the
output buffer was removed by the app, or could not start). The `onError` warning is once per guard per reason.

With `prepend.php` (no code change) the tripwire is turned on from the environment, with the front door's rules:
`XDEFEND_TRIPWIRE_MARKERS=CANARY_7f3a9b2c4d,HONEY_ROW_51e0aa` (comma-separated) or `XDEFEND_TRIPWIRE_MARKERS_FILE=/path`
(one marker per line; blank lines and `#` lines skipped; at most 1 MiB; use the file for a marker with a comma), not
both; each marker at least 8 characters and at most 512 bytes in UTF-8, at most 256; `XDEFEND_TRIPWIRE_MAX_SCAN` a
whole number from 256 to 262144 (default 65536), only with markers, no shorter than the longest marker. Markers are
never logged. A bad tripwire setting is written to PHP's error log (the variable and entry number, never a marker)
and leaves only the tripwire off: the request guard keeps running. Tested in `tests/TripwireTest.php` (parsing, each
refusal, and a marked page answered 403 under `php -d auto_prepend_file=prepend.php -S`).

| Where | How it sees the body | Residual |
|---|---|---|
| plain PHP: `Globals::guard(['responseTripwire' => ...])` first in index.php, or `prepend.php` with `XDEFEND_TRIPWIRE_MARKERS[_FILE]` | an output-buffer handler started after the request check: block mode holds up to `maxScan` bytes (and so the headers), `ob_flush()` scans what is held first, `ob_clean()` discards it, error and `exit` output included; a text/event-stream goes live and is still counted | `getallheaders()` still shows the client's Range / Accept-Encoding (the guard rewrites `$_SERVER` only); a plain `flush()` without `ob_flush()` does not release held bytes in block mode (only an event stream goes out early); an app that REMOVES the guard's buffer before the request ends (`ob_end_clean()`, `ob_get_clean()`, `ob_end_flush()`, or the download idiom `while (ob_get_level()) ob_end_clean(); readfile($f);`, which still ends: the buffer stays removable) sends what follows straight out, unscanned, with a `not_scannable` event ("the output buffer was removed by the app"); what was delivered before is recorded first (observe), and `ob_end_flush()` first decides on what is held (a hit is refused; a second, outer buffer then discards everything the app writes after the refusal, so the 403 body stays exactly `Forbidden`; only an app that removes every buffer after a refusal writes the rest straight out). Use PSR-15 / Laravel / Symfony for download routes. Not counted as a removal: an `ob_end_flush()` inside a shutdown function (WordPress's `wp_ob_end_flush_all()`; tested), and `fastcgi_finish_request()` (the response is complete; detected from the call stack, not covered by the `php -S` tests). A Symfony / Laravel app run through `prepend.php` WITHOUT `fastcgi_finish_request` (mod_php, `php artisan serve`) closes every buffer in `Response::send()`, so each such response gets a not_scannable event: use their middleware there |
| PSR-15 `Middleware` | reads the first `maxScan` bytes of the handler's response body (rewound, or joined back) | a non-seekable body is scanned with no StreamFactory (the read head joined to the unread rest); a non-seekable text/event-stream goes live (block mode too) and its first `maxScan` bytes are counted as the emitter reads them (a delivered marker = observed, recorded at the window, eof, close, or when the stream is destroyed); a stream that pauses before `maxScan` is waited on briefly in block mode (at most 50 ms), and one still paused is decided on its head with a not_scannable (`stream`) event in block mode, the rest of the window counted the same way; a non-readable body, or one whose read throws, is not_scannable (`stream`) (a seekable body is rewound and read once more first) (a marker in the head read before the throw is refused in block mode, observed in observe mode); mount error middleware INSIDE the guard so error pages are scanned |
| Laravel `Middleware`, Symfony `RequestSubscriber` | the Response before it is sent (a BinaryFileResponse's file head too); Symfony checks last on kernel.response | a `StreamedResponse` (`streamDownload`, `StreamedJsonResponse`, CSV exports) has its callback run inside the same output buffers as plain PHP: block mode holds the first `maxScan` bytes and refuses before anything is sent, observe mode counts; a callback that removes the guard's buffer gets the plain-PHP `buffer` event; tested by calling `sendContent()` in the framework tests, not over a real server |

In block mode the app sees no `Range`, `If-Range` or `Accept-Charset`, no charset parameter in `Accept`, and
`Accept-Encoding: identity`, so the body is whole and plain. A body in another charset (Content-Type `charset=`) is
searched in that charset as well as UTF-8 (a UTF-16 label without a byte order, e.g. `utf-16`, both little- and
big-endian); a body that starts with a byte-order mark (UTF-8, UTF-16LE/BE, UTF-32LE/BE) is also searched in the
encoding the BOM names, whatever charset is declared (browsers let the BOM win); a body in a charset PHP cannot decode is
still searched as UTF-8 (a marker is refused / recorded) and, when clean, delivered with a not_scannable event; a
Content-Encoding other than identity (mount `ob_gzhandler` / compression OUTSIDE the guard) is delivered with a
not_scannable event. A 206 / Content-Range partial body the app produces itself is scanned like any other and, when
clean, gets a not_scannable event (reason `partial`), as in JS. A response with a non-empty offload header
(`X-Accel-Redirect`, `X-Sendfile`, `X-LiteSpeed-Location`, `X-Lighttpd-Send-File`) hands a file to the front server
that the guard never sees: it gets a not_scannable event (reason `offload`); any body the app wrote is still scanned
and a block-mode hit is refused (the 403 drops the offload header). Fails open: an error inside the tripwire delivers
the response.

## Contain hooks and tarpit (opt-in, default off)

The guard only calls your code; it never ends a session, rotates a key or switches anything off by itself. The same
rules as the other packages ([root README, Contain](../README.md#contain-opt-in-off-by-default)); all three switches
are needed: `'contain' => true` (the literal `true`), your own `'mode' => 'block'` (with `allowBlock` not false), and
the hook under `'trap'`.

```php
$guard = XDefend\XDefend::create([
    'mode' => 'block',
    'contain' => true,
    'decoys' => ['routes' => [['decoyId' => 'd-route', 'path' => '/admin/backup.zip']],
                 'canaries' => [['decoyId' => 'd-canary', 'sha256' => XDefend\DecoyGuard::canarySha256('sk_live_canary...')]],
                 'records' => [['decoyId' => 'd-record', 'ref' => 'cust_9999']]],
    'sharedState' => ['backend' => 'apcu'],   // PHP-FPM / mod_php: needed for rotate, isolate and the tarpit (below)
    'trap' => [
        // a SERVER-VERIFIED identity only, never a raw cookie value: the guard runs before your session middleware, so
        // look the cookie up in your own session store and return the id only for a session that exists and is valid
        'identify' => function ($request): array {
            $s = MySessions::findValid($_COOKIE['app_session'] ?? null); // null unless the store knows it and it is live
            return ['userId' => $s?->userId, 'sessionId' => $s?->id];
        },
        'onEvict' => fn (array $who, array $ctx) => Sessions::revoke($who['sessionId']),
        'onRotate' => fn (string $keyRef, array $ctx) => Keys::rotate($keyRef),
        'onIsolate' => fn (string $component, array $ctx) => Flags::off($component),
        'keys' => ['d-canary' => 'stripe-live'],        // canary decoy id -> your own key reference
        'components' => ['d-record' => 'customers-api'], // decoy id -> your own component name
        'tarpit' => ['delayMs' => 5000],
    ],
]);
```

- **When hooks run.** PHP has no threads, so every hook runs AFTER the response: in a shutdown function after
  `fastcgi_finish_request()` (PHP-FPM) or `litespeed_finish_request()`, in Laravel's `terminate()` (the middleware is
  terminable), on Symfony's `kernel.terminate`. In the order rotate, isolate, evict, each in its own
  `try/catch (\Throwable)` (a throw goes to `onError`, never to the visitor). **A stalled hook holds the hooks after it
  and the PHP worker**: give each hook its own short timeout. Under a long-running PSR-15 runtime (RoadRunner, Swoole,
  FrankenPHP worker mode) a shutdown function runs only when the worker exits: call `$guard->runContain()` after
  sending each response. The shutdown function is registered once per PROCESS and runs every guard that still has hook
  calls waiting (a guard built per request in Octane / RoadRunner adds no shutdown function of its own; it is held only
  until its calls have run). Still build the guard once per worker (a singleton) in a long-running runtime.
- **Laravel: bind the guard as a singleton** (as in the Laravel setup above). Laravel resolves a terminable middleware
  again from the container to call `terminate()`; with the guard bound as a singleton that second middleware holds the
  same guard and runs its queued hooks. Without the binding there is no contain configuration at all (the container
  builds a default observe-mode guard). Octane: the singleton lives for the worker, which is what you want.
- **`prepend.php` cannot carry hooks.** Hooks are PHP callables, which the `XDEFEND_*` environment variables cannot
  hold: build the guard in code (`Globals::guard([... 'contain' => true, 'trap' => [...]])` first in index.php, or a
  framework adapter).
- **What `identify` gets.** The framework request (PSR-7, Laravel or Symfony request); plain PHP gets the guard's
  request info (`$_COOKIE` / `$_SESSION` are yours to read).
- **Signals and the gate.** Only the request that itself hit a decoy route, presented a canary key, or read a honey
  record (`$guard->honeyRead($ref, $info)`; the reader's source is resolved as `decide()` resolves it). A canary always
  rotates; it isolates or evicts only for a same-origin script request, or a request with no browser marks and no
  ambient browser credentials (no `Cookie`, the canary not in HTTP Basic credentials). A route hit or a honey read acts
  only on a same-origin script request carrying a verified identity.
- **Identities** reach `onEvict` whole; a `userId` / `sessionId` over 4,096 bytes is refused (`onError` told). The
  evict dedupe key is a SHA-256 of the length-prefixed values. Dedupe per hook and key (`dedupeSeconds`, default 300),
  a key reference is rotated once (a failed rotate may run again), at most `maxPerMinute` (default 30) calls per hook a
  minute. PHP-FPM / mod_php build the guard afresh per request, so these hold across requests only with the APCu shared
  store (names hashed, never your references or identities). An in-flight call holds its key across the pool for at
  most 600 s (a worker killed mid-hook never blocks it for good); a queued evict / isolate holds it only 60 s until its
  hook starts, and a hit held back by another worker's call past `dedupeSeconds` is told to `onError`. "Rotated" is
  recorded only when the hook returned, and before the in-flight claim is freed (no gap for a second rotate). In one
  process a hold older than 600 s is started again (counted as `rearmed`, told to `onError`). Owned claims (in-flight,
  tarpit slots) are freed only by their owner, under a short per-name APCu lock.
- **Saturation (every port the same):** hooks must use I/O timeouts (a stalled hook holds the hooks after it in this request's after-response run). Other ports stop starting a hook kind past 4 x 256 still-running calls (the block / tarpit / mark still applies); `contain()['hooks']` carries the same `alive` (per kind) and `saturated` keys, always 0 / false in PHP because no hook call outlives the request's after-response run.
- **Without APCu under PHP-FPM / mod_php / CGI / LiteSpeed** (many processes, a fresh guard per request), rotate-once,
  dedupe and the caps cannot hold, so a leaked canary sent in a loop would rotate your real key on every request:
  `onRotate` and `onIsolate` are **not called** there unless you set `'allowUnshared' => true` under `'trap'` (you accept
  that they may run on every such request); `onEvict` still runs (ending a session twice is harmless), with dedupe
  per request only. The tarpit is off there (next item). `onError` is told once. A single long-running process
  (RoadRunner, Swoole, FrankenPHP worker mode, a CLI worker) keeps the rules in the guard object and is not affected.
- **APCu version and settings.** APCu 5.1.22 or later (the first release for PHP 8.2, this package's minimum; the
  `$ttl` argument of `apcu_inc()` the minute cap relies on came in 5.1.12) and `apc.use_request_time=0` (the default):
  with `1`, APCu judges every TTL by the request's start time, which in a long-running worker is the worker's start, so
  the in-flight, dedupe and tarpit claims would look like they never expire. If APCu cannot count the minute cap,
  `onError` is told once and the cap holds per process.
- **Tarpit.** `decide()` adds `'tarpit' => true` (only when the tarpit is on) to a decoy route's 404 and an
  already-blocked source's 403; the adapters then wait once (`$guard->tarpit()`) before sending it. Every wait occupies a
  PHP worker and a cap per process caps nothing under FPM, so the wait count and one wait per source key (an IPv6
  address by its /64, IPv4-mapped as IPv4) go through the APCu store: at most 1 at once across the pool unless you set
  `maxConcurrent` (at most 1,024); a slot carries a TTL, so a worker killed mid-wait frees it, and a wait tries at most
  8 slots (from a random start) before it gives up. Without APCu under PHP-FPM / mod_php / CGI / LiteSpeed the tarpit
  is **off**, even with `maxConcurrent` (a cap per process caps nothing there: every parallel decoy hit would hold its
  own worker); in a single long-running process without APCu there is no wait unless you set `maxConcurrent` (then it
  caps that process). Never under `php -S`. No free slot = no wait.
- `$guard->contain()` returns `['on', 'tarpit', 'hooks']` (counters). No network code is added.

## Console reporting and slam (opt-in, needs a reporter)

The core package still has **no network code** (a test scans `src/` for any socket, curl or URL read). With
`'reporter' => $r` (any `XDefend\Reporter`: attach / event / trap / tick / pull / drain) the guard hands each rule
match to that object as a PII-light array (`ip`, `asn`, `country`, `userAgent` <= 512, `method`, `path`: built from the
raw target with the query and every raw or encoded `;params` cut; never a body, query, cookie or other header) and
applies only answers the reporter verified and handed back through its `XDefend\Sink`, bounded again: `mode`
(`observe` / `block`; never block with `allowBlock => false`), the console toggles in `disable`, at most 1,000
`block` addresses for 1 s .. a day (in their own table, also with a shared store: the store's decoy-block caps never
apply to them and they never use its room), and, only with `'trap' => ['slam' => true]`, the slam list. `consoleUrl`,
`orgId`, `tripKey` and `fetch` on the guard are refused: they belong to the network plug-in
`xtarwall/xdefend-console` (php/console, not on Packagist yet; see below). New methods: `pull()`, `drain($seconds)`, `slam()`,
`consoleDisabled()`, `local()`.

- **Slam** (as guard.js and the Go / JVM / Rust / Ruby ports; `conformance/slam-cases.json` is replayed whole): a
  proven path + method (HEAD hits a GET slam) is denied in any mode, compared over every reading (R1/R2 and both raw
  `;params` readings) under the folds F1 (JS `toLowerCase`, İ and final sigma) / F2 / F3; the folds come from
  `resources/case.txt` (V8's case data, written by `resources/gen-case.mjs`), so they need no mbstring or intl. A
  slammed rule blocks in observe mode too. While any slam is active a raw `#` or a path past the cap is refused;
  while a slammed rule (or path slam) covers the request a query past the cap or an absolute form read two ways is
  refused, and so is any rule-engine error (403 whatever the toggles say). `rule_slammed` goes once per id and trap
  events one per (kind, source, slam) a minute with a count. `'caseSensitivePaths' => true` under `trap` compares
  case-preserved paths.
- **Body refusals under a slammed body rule** (`money.negative-amount`, `ssrf.metadata-host`): observe mode applies
  the block-mode answers (413 / 415 / 403), and a body no rule could read whole is 403 `body.unscanned` in any mode: a
  body past `maxBody`, nested past 10,000 or cyclic, an opaque binary body or multipart part, a body shorter than its
  Content-Length or with no input, and a mark an operator toggle dropped. With body inspection off a slammed body rule
  is never a refusal; `onError` is told once per slam. Without a slam nothing changes.
- **Per-request PHP:** under PHP-FPM / mod_php / CGI the guard is built afresh per request, so console state (mode,
  toggles, slams; blocks like decoy blocks) is carried to later requests through the shared store (`sharedState`,
  APCu or a folder: one locked `console` record, merged per field, kept 7 days). Without a store there, `onError` is told once that console answers
  hold for the request that pulled them only.
- **Front controllers:** a path slam on `/admin` also covers `/index.php/admin`, `/a.php/../index.php/admin`
  (`%2e%2e` too) and `/x.php/index.php/admin`: after dot segments are resolved and `;params` cut, the path after EVERY
  `*.php` segment of every reading is read too, as Symfony / Laravel `getPathInfo()`, plain `PATH_INFO` and nginx
  `try_files` route it.

### xtarwall/xdefend-console (php/console): the network plug-in

```php
$reporter = new XDefend\Console\Reporter(['consoleUrl' => 'https://<your console>', 'orgId' => '<uuid>', 'tripKey' => '<base64url>']);
$decoyReporter = new XDefend\Console\DecoyReporter(['reportUrl' => 'https://<your console>/...', 'orgId' => '<uuid>', 'tripKey' => '<base64url>']);
$out = XDefend\DecoyGuard::mintCanaries(['env_file'], ['prefix' => 'acme']); // plant $out['plant'] values, then throw them away
$decoyGuard = new XDefend\DecoyGuard([
    'routes' => [['decoyId' => 'd-old-admin', 'path' => '/admin-old']],
    'canaries' => $out['canaries'],
    'reporter' => $decoyReporter, // opt-in: without it the decoy guard answers locally and sends nothing
]);
$guard = XDefend\XDefend::create(['reporter' => $reporter, 'decoys' => $decoyGuard, 'trap' => ['slam' => true], 'sharedState' => true]);
// with a console reporter the live guard reports every decoy hit itself: a canary with DecoyGuard::presented() (the
// header + scheme that presented it) and the request's Sec-Fetch-Site / Sec-Fetch-Mode, so the console can tell a
// coerced browser from a script; a decoy route hit that also presents a canary is reported as both (the answer stays 404)
```

Requires `xtarwall/xdefend` >= 0.1.13 and ext-curl. The guard's calls only queue; the reporter sends at **shutdown,
after the response** (`fastcgi_finish_request()` first under PHP-FPM, `litespeed_finish_request()` under LiteSpeed;
`'finishRequest' => false` turns that off), within ONE deadline (`timeoutMs`, default 3 s, over connect, TLS and the
whole answer). curl never uses a proxy (http_proxy / https_proxy / ALL_PROXY ignored), never follows a redirect, speaks
http / https only, asks for identity encoding and cuts an answer past 1 MB. The pull has its own slot: a stalled event
POST never delays sending it (its answer is applied when that round's sends end, within `timeoutMs`). Answers apply only when the signature verifies over the exact bytes, inside +-300 s, for your org,
and each field only when it is not older than the newest answer that carried it.

Under PHP-FPM / mod_php / CGI the shared store (`sharedState`, the same folder or APCu as the guard) carries the pull
gate (one pull per `pullSeconds` for the whole app), the answer watermarks, the coalescing windows (the first event of
a rule, action and source is sent, repeats inside `coalesceMs` are counted there and sent later as one batch), the retry
queue (same event id) and the drop counts, each under its record lock with no network call inside it. Caps: 5,000
sources waiting, 312 per /24 | /48 and 500 per /16 | /32, 256 trap events, 256 retries; decoys: 256 outstanding (16 per
/24 | /48, 25 per /16 | /32, the last 16 for quiet networks), 5,000 coalescing windows, windowless touches 10/s per
/16 | /32 (burst 20, checked first), 2/s per /24 | /48 (burst 4), 50/s in all, 10/s quiet reserve (the /24 | /48 and its
/16 | /32 both quiet; at most 1/s of it per /16 | /32). A decoy trip body may carry `request` (Sec-Fetch-Site / -Mode and,
for a canary, `presentedHeader` / `presentedScheme` from `DecoyGuard::presented($info, $hit)`). Your own decoy check
outside the live guard calls `$decoyReporter->trip($hit['decoyId'], XDefend\DecoyGuard::presented($info, $hit))`.

**Long-running servers** (RoadRunner, Swoole / OpenSwoole, FrankenPHP worker mode, ReactPHP, AMPHP): one guard and
reporter live for many requests and shutdown runs only when the worker exits, so call `$guard->drain(0.5)` (or a
timer) after each response; `sharedState` may stay off there (state lives in the object).

**Register the guard first** (0.1.10 item 21; `prepend.php` already runs before the app). PHP itself reads the whole request body before any PHP code runs, and the guard reads `php://input` from its start, so code that ran earlier cannot hide part of a body from it; a multipart body is read from what PHP parsed. The other ports' guards see only the bytes still unread when they run, so there mounting them outermost matters.

**`'failClosedUnknownLength' => true`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

**A body the guard never saw** (row 78): with the option on, a request with no Content-Length, no Transfer-Encoding and no bytes reaching the guard is also refused when a `Content-Type` says it has a body (an earlier reader drained it). The guard now trusts two signals that such a request truly has no body, so an empty POST with a `Content-Type` passes: the server says it came over HTTP/1.0 or 1.1 (`SERVER_PROTOCOL` from `$_SERVER`, the Symfony / Laravel server bag or the PSR-7 server params, matched exactly; never PSR-7 `getProtocolVersion()`, which Nyholm and Guzzle default to `1.1`), where a request with neither length header has no body at all (RFC 9112 section 6.3; this holds when the value comes from a server that parsed the HTTP/1 framing itself and passed the length headers on); or the PSR-7 body is seekable, so the guard read it from its first byte whatever an earlier reader took. `getSize() === 0` alone is not a signal: a non-seekable pipe-backed stream reports 0 with bytes in it. With no signal (HTTP/2 behind nginx sends `SERVER_PROTOCOL` `HTTP/2.0`, a drained non-seekable PSR-7 stream) the `Content-Type` rule stays. `php -S` (PHP 8.5) captures are replayed in CI (`tests/fixtures/eof/php-s.json`); PHP-FPM, RoadRunner, FrankenPHP, Swoole and ReactPHP were not captured. Go-fronted hosts (RoadRunner, FrankenPHP: Go's `net/http`) remove Transfer-Encoding (and Content-Length) from the headers of a chunked HTTP/1.1 request, so they can report `HTTP/1.1` with no length header while a body exists; this is still safe because their body is a seekable buffer (RoadRunner's PSR-7 stream) or a re-readable `php://input` (FrankenPHP), which the guard reads whole from its first byte, so the bytes are inspected rather than skipped. A host of that kind that handed over a non-seekable, already drained stream would pass such a body uninspected: mount the guard outermost there. `php -S` refuses an HTTP/1.x POST with no length header and bytes after the headers as a malformed request before PHP runs (captured), so the guard never sees one. An earlier middleware that replaces the body with an empty stream (keeping what it read elsewhere) or strips the length headers defeats both signals: mount the guard outermost.

## How it reads the body

The one rule: the guard inspects exactly what your app will read. Verified under `php -S` (PHP 8.5; the CI runs 8.2 and
the latest release) and held by `tests/PhpParserTest.php`:

- `application/x-www-form-urlencoded` and `multipart/form-data` POST bodies are parsed by PHP's SAPI into `$_POST` and
  `$_FILES` **before any PHP code runs**. For multipart, `php://input` is then empty; for urlencoded it still holds the
  raw bytes (re-readable).
- So the guard reads: the raw `php://input` (urlencoded, JSON, text, any type; at most `maxRead` bytes) **and** what PHP's
  parser produced: every `$_POST` key path and leaf (nested `a[b][c]`, `.` and space mangled to `_`, the last duplicate
  wins, `max_input_vars` truncation), as the nested values, the flat key paths, and a Latin-1 reading of any leaf that is
  not UTF-8 (`%A0`); and every `$_FILES` entry's name, type and `full_path`, plus the content of text-like files (text
  type, first 4 KB that look like text or JSON, or a name that is "", "." or "..") up to `maxRead` in all. Real binary
  uploads are never inspected nor size-limited. `$_POST` past `maxRead` bytes in all is `body.too-large` (413 in block).
- PHP never decodes a part's `Content-Transfer-Encoding`, ignores `filename*` (such a part is a field in `$_POST`), splits
  at a delimiter after a bare LF, skips a preamble and drops the content of a `filename=""` part. The guard reads the
  same `$_POST` / `$_FILES`, so none of these is a differential in a PHP app; `tests/http-cases-php.json` lists each
  http-case whose PHP answer differs from the shared policy, with what PHP hands the app (`appReads`) and the proof test.
- Raw multipart bytes that do reach PHP code (PUT / PATCH, `enable_post_data_reading=Off`, a PSR-7 stream) are read by
  the strict scanner of the other ports: anything frameworks may read two ways is `body.uninspectable`.
- PSR-15: at most the read cap plus one byte (`maxRead`, or `maxUpload` for multipart) is copied, in 64 KiB chunks, to
  `php://temp`. A `Content-Length` past the cap is `body.too-large` without reading. A non-seekable body (with a
  `StreamFactory`) is replaced by the copy, or past the cap by the copied prefix joined to the unread rest (observe mode;
  413 in block mode).
- JSON bodies (Laravel and Symfony read `php://input`): parsed (objects kept apart from arrays), and the first value when
  bytes follow it. A declared charset adds a view; UTF-16/32 bodies are read too.
- `Content-Encoding: gzip` / `deflate` is inflated (at most `maxRead`); PHP itself never inflates, so `$_POST` is always
  inspected as the SAPI parsed it. Any other encoding is `body.encoding` (415 in block mode).

Regexes run on PHP's PCRE (a backtracking engine) in the portable dialect, with `\b` rewritten to the ASCII boundary
(PHP's `u` flag makes `\b` Unicode-aware). A PCRE error (backtrack or JIT limit) is never a silent "no match": the
request is answered as `body.uninspectable`.

## Tests

`php tests/run.php` (no Composer needed for the core, the HTTP and the parser tests). `composer update` adds the PSR-15,
Symfony and Laravel tests. `resources/rules.json` is written by `node scripts/export-rules.mjs`; `resources/idna.txt` is
the JVM port's table (from `go/idna_table.go`), checked byte for byte in CI.

## Install and releases

```sh
composer require xtarwall/xdefend
```

Packagist reads `composer.json` at a repository's root, so the package is published from the read-only split repository
[`xtarwall/xdefend-php`](https://github.com/xtarwall/xdefend-php) (this `php/` folder as its root; Composer installs it to
`vendor/xtarwall/xdefend/`). `.github/workflows/php-split.yml` fills it with `git subtree split --prefix=php` on every
`vX.Y.Z` tag of this repository and pushes the same tag; Packagist takes versions from those tags. Changes go to this
repository, never to the split one.
