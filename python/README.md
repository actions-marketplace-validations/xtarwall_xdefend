# XDefend for Python

An in-app request guard: every request is checked inside your own process, and nothing ever leaves it. Observe or
block (403, 429 for a source that keeps matching), plus decoy routes, canary keys and honey records. Pure Python 3.9+,
no dependencies, no network code (console reporting is the separate `xdefend-console` package). The same rules and answers as the JavaScript package (`@xtarwall/xdefend`), proven
on a shared conformance suite.

```sh
pip install xdefend
```

```python
from xdefend import create_guard
guard = create_guard(mode="observe")        # "block" answers matches with 403

# then ONE of these, for the app you have:
app = guard.asgi(app)                       # FastAPI, Starlette, any ASGI app
# app.wsgi_app = guard.wsgi(app.wsgi_app)   # Flask, any WSGI app
# Django: MIDDLEWARE = ["xdefend.django.XDefendMiddleware", ...]; options in settings.XDEFEND = {"mode": "block"}

decision = guard.decide({"method": "GET", "url": "/.env?x=1", "headers": {}, "ip": "203.0.113.5"})
# {"respond": None or {"status": 403, "text": "Forbidden"}, "rule": "probe.secret-file" or None}
```

In observe mode (the default) a matching request goes through and is only recorded; the one exception is a decoy
route, which the guard still answers `404` itself.

**Decoys and events.** A decoy route is a path no page of yours links to; its first touch is answered an ordinary
`404`, and in block mode the source that touched it gets `403` on its next requests (`block_seconds`, default 600).
`on_event` gets one small dict per security decision (never a body or a query string):

```python
from xdefend import create_guard, create_decoy_guard

events = []
guard = create_guard(
    mode="block",
    decoys=create_decoy_guard(routes=[{"decoyId": "d1", "path": "/admin-old"}]),  # also: canaries=, records=
    on_event=events.append,  # local and fast; ship events from your own code, outside the guard
)
app = guard.asgi(app)
```

Full guide: https://github.com/xtarwall/xdefend#python

## What the adapters read, and where Python differs from the JS guard

- **Threads.** One guard (and one decoy guard) is safe to share between threads: threaded WSGI servers (gunicorn
  gthread, waitress, mod_wsgi), Django under ASGI, free-threaded Python. The rate-limit and block tables sit behind one
  lock, held only for the table work. Once a rule has matched in block mode the answer is 403 even if that bookkeeping
  fails (`on_error` is told).
- **Bodies** (the same policy as the Go port and the front door). Python apps read a body whatever its Content-Type
  says (FastAPI's `request.json()` and Django's `json.loads(request.body)` ignore it), so the guard reads **every
  body**, with or without a content-length, up to `max_read` bytes (default 102,400:
  `guard.bodyReadCap` in rules.json, body-parser's 100 kB). Your app always gets every byte, unchanged.
  - **Views.** The guard checks every reading of the body an app might make, each WHOLE and on its own (never
    joined to another and cut): the UTF-8 text, the text without NULs, the UTF-16/32 text `json.loads(bytes)`
    detects (BOM or null pattern), the text of every declared charset; and, for a whole body, each text parsed as
    JSON (strict, as `json.loads`) and as a form (a declared form type, or text that is strictly `k=v(&k=v)*`): the
    form with repeated keys as lists, plus the first and the last value of each (Django and Starlette hand the app
    the last). The first view a rule matches decides.
  - `multipart/*`: parsed strictly over the WHOLE body, up to `max_upload` bytes (default 25 MB; the body is spooled,
    in memory up to 1 MiB then in a temporary file, and replayed to your app). Past `max_upload` (from the
    content-length before any byte is read, or while streaming) the body is `body.too-large`: 413 in block mode;
    observe mode reports it and hands your app the spooled bytes and then the rest of the stream, uninspected.
    The bytes kept for inspection are `max_read` IN ALL (every text field and text-looking file, a decoded part and
    its raw form both counting), checked as a fixed handful of views. A part is a file only when its filename is a
    real name once sanitised as Django does (`filename=""`, `"a/"`, `".."` are inspected as text fields). Anything the frameworks read differently makes
    the body uninspectable (403 in block mode, rule `body.uninspectable`): a delimiter not on its own CRLF line, a
    preamble, a backslash or stray quote in a quoted `Content-Disposition` value, a repeated parameter, bytes after
    the closing delimiter other than a CRLF epilogue without a delimiter, more than 1,000 text fields or files, part
    headers that never end, a transfer encoding other than 7bit/8bit/binary/base64/quoted-printable. Text fields,
    and uploaded files whose first 4 KB look like JSON or text, are inspected (at most `max_read` bytes each, else
    413); base64 and quoted-printable parts both decoded and raw. Real binary files are never inspected — a scanning
    blind spot. By default the upload still goes through (the part passes un-scanned); `strict_uploads=True` fails it
    closed instead (block mode: 403, rule `body.unscanned`; observe mode: reported, never blocked). Default off, so an
    app that accepts file uploads sees no change. It covers multipart parts only (a non-multipart binary body is not
    refused), and does nothing when `inspect_body` is off. Turn the event off with `disable=["body.unscanned"]`.
  - A declared binary type (`image/*`, `audio/*`, `video/*`, `font/*`, `model/*`, `application/octet-stream`,
    `application/pdf`, `application/zip`, `application/gzip`, `application/x-tar`, `application/x-7z-compressed`,
    `application/wasm`) is a hint only: the bytes are sniffed (BOM-, UTF-16/32- and whitespace-aware, any amount of
    leading whitespace). JSON- or text-looking bytes are read like any body; real binary bytes are never inspected
    nor size-limited.
  - `Content-Encoding`: gzip, x-gzip and deflate are inflated first (at most `max_read` bytes, so a zip bomb stops
    there); a body that does not inflate, or holds a second gzip member, counts as an encoding the guard cannot undo.
  - **Block mode answers 413 or 415** for a body it could not read whole: past `max_read` (rule `body.too-large`,
    413, answered from the content-length without reading when it is declared) or in a `Content-Encoding` it cannot
    undo (rule `body.encoding`, 415), as Express's body parser does before the JS guard runs. Any other rule that
    matches wins first (403), and a 413 / 415 never counts toward the rate limit. Observe mode only reports them (the
    first `max_read` bytes are still inspected). **If your app takes bodies over 100 KB (uploads), raise `max_read`
    (at most 64 MiB) or opt out with `disable=["body.too-large"]` / `disable=["body.encoding"]` before switching to
    block mode.**
  - WSGI: a body without a content-length is read only when the server sets `wsgi.input_terminated` (gunicorn and
    waitress do for chunked bodies). Without it PEP 3333 gives the app no body either, so there is nothing to inspect.
  - JSON followed by other bytes (`{"a":1}junk`): Python's `json.loads`, Django, Starlette and Flask refuse it, but
    Go's `json.Decoder` reads the first value, so the guard checks that first value as a view too (one answer in
    every port). At most 4 distinct `charset` parameters are read per body; more makes it uninspectable.
  - Charsets: a body is read as `json.loads(bytes)` reads it (UTF-8, UTF-16 or UTF-32 from a BOM or the null-byte
    pattern), and a declared `charset` must give the same text; a form is read with its declared charset. A body the
    guard cannot read the way your app would (a charset that reads two ways, an unknown charset, bytes that do not
    decode, a high-byte `%XX` escape under a non-UTF-8 form charset, a multipart field in a transfer encoding other
    than base64) matches the Python-only rule `body.uninspectable`: 403 in block mode, reported in observe mode. Turn
    it off with `disable=["body.uninspectable"]`. A non-ASCII text body declared in a legacy charset (e.g.
    ISO-8859-1) reads two ways, so it matches too.
  - Django: the middleware reads `request.body`, but never for a body declared past `max_read` (an upload streams to
    your view; it is reported `body.too-large`). Put the middleware first: if an earlier one already read
    `request.POST`, the body cannot be read again and is not inspected (`on_error` is told).
- **ip_of.** A raising `ip_of` is reported to `on_error` and the request is still checked, without an IP (no
  rate-limit for it), as in JS.
- **proxy_hops.** Set it to the number of proxies in front of the app, and to 0 when the server already rewrites the
  client address from X-Forwarded-For (uvicorn `--proxy-headers`, on by default for 127.0.0.1; gunicorn
  `forwarded_allow_ips`; werkzeug `ProxyFix`), or the header is read twice.
- **Repeated headers.** ASGI: as Node joins them (the first value only for authorization, user-agent, content-type and
  the other single-value headers; cookie joined with `; `; set-cookie a list; anything else joined with `, `). WSGI:
  the server has already merged them.
- **Options** are read as JavaScript's `Number()` reads them (`"0x10"` is 16, `""` is 0, a non-number gives the
  default). One difference: `None` means "not given" (the default), where JS `null` is 0.
- **Host names.** The URL host parser (UTS 46) is a close port of Node's: every code point a host drops
  (`constants.hostIgnored`) is dropped, and every metadata address is caught. It accepts a few non-English labels
  Node rejects (bidi and joiner checks), which can only block more, never less.

## Canary locations (optional)

A canary may carry where it was planted, from a closed list (`env_file, client_bundle, html_comment, api_response,
db_row, log_line, config_repo, ci_secret`; `xdefend.CANARY_LOCATIONS`). Anything else (a typo, upper case, `""`, a number
or `True`) is refused when the decoy guard is built; no `location` behaves exactly as before. A hit then carries
`location`, the `decoy_hit` event `decoyLocation`, and `to_avad` writes `decoy.placement`. `mint_canaries` makes one
distinct value per place (the prefix is required, and never a real vendor key shape such as `sk_live_` or `AKIA`):

```python
from xdefend import mint_canaries, create_decoy_guard
out = mint_canaries(["env_file", "client_bundle"], prefix="acme_svc_", id_prefix="acme-")  # length=32 (16..128)
# out["plant"]: [{decoyId, location, value}] -> plant each value, then throw this list away
decoys = create_decoy_guard(canaries=out["canaries"])  # [{decoyId, sha256, location}], no values
```

The full guide: [docs/CANARY-LOCATIONS.md](../docs/CANARY-LOCATIONS.md).

## Console reporter and slam (opt-in, the separate `xdefend-console` package)

The guard has no network code. Reporting to your Xtarwall console is a separate distribution you install and pass
in, as in JavaScript (`@xtarwall/xdefend-console`): `pip install xdefend-console` (source: `python/console/`, package
`xdefend_console`, standard library only). It is the only code that talks to the network.

```python
import os
from xdefend import create_guard, create_decoy_guard
from xdefend_console import create_console_reporter, create_decoy_reporter

env = dict(console_url=os.environ["XTARWALL_CONSOLE_URL"], org_id=os.environ["XTARWALL_ORG_ID"], trip_key=os.environ["XTARWALL_TRIP_KEY"])
decoys = create_decoy_guard(routes=[{"decoyId": "<decoy id>", "path": "/admin-old"}],
                            reporter=create_decoy_reporter(report_url=os.environ["XTARWALL_REPORT_URL"], org_id=env["org_id"], trip_key=env["trip_key"]))
guard = create_guard(mode="observe", decoys=decoys, reporter=create_console_reporter(**env), trap={"slam": True})
```

- **The same wire as JavaScript**: events to `<console_url>/api/defend/event`, signed pulls to `/api/defend/pull`
  (every `pull_seconds`, default 30, from the guard's per-request tick), slam events to `/api/defend/trap`, decoy
  touches to `report_url`; the same fields (no body, no query string, no cookie), the same HMAC headers, bounds,
  coalescing and retries (see `console/README.md` for the contract).
- **Only a verified answer is applied**: signature over the exact body with `HMAC-SHA256(trip key, "dh-defend-v1")`,
  within 5 minutes, naming your org, and each field it carries never older than the newest answer that carried
  that field; anything else is ignored. The guard bounds it again (a mode of `observe` or
  `block`, only the console-switchable rules, at most 1,000 blocks, each at most a day). `allow_block=False` = never
  block, whatever the console says.
- **Never in the request path**: each call only queues work for a background sender (started on first use, and again
  in a forked worker); every send has one deadline for the whole call (`timeout_ms`, default 3 s); at most
  `max_in_flight` (16) at once; no environment proxy and no redirect is followed. `guard.drain(timeout)` waits for
  what is queued (tests, shutdown).
- **Slam** (off unless `trap={"slam": True}`; never with `allow_block=False`, never without a reporter): a verified
  answer's slam list denies the EXACT path and the one method Xtarwall proved (`HEAD` counts as `GET`), or forces a
  shipped rule's 403, **even in observe mode**, for at most a day per answer; `"/"`, wildcards and queries are refused;
  `slam: []` clears; paths compare in one canonical form (`case_sensitive_paths=True` under `trap` if your routes are
  case-sensitive), and the deny also takes the other plausible readings (`;params` kept while dots resolve, the raw path
  with each segment's `;params`, raw or encoded `%3B` / `%253B`, cut before decoding so `/admin;%2Fx` reaches `/admin`, each
  character lowercased or upper- then lowercased on its own; a raw `#` or a raw path past 4,096 characters is refused
  while any slam is active; an absolute-form target read two ways, such as `http:///admin`, while a path slam is). The
  path a reporter gets (events, trap events) is built from the raw target with `;params` cut before decoding
  (`/a;token=x%2FS3CR3T/.env` is `/a/.env`); `on_event` keeps the decoded path. A declared binary body of opaque bytes
  counts as unread under a slammed body-reading rule (403), as an opaque multipart part does. A rule slam holds only for its method (and its path, when it names one); a slammed
  body-reading rule (`ssrf.metadata-host`, `money.negative-amount`) answers a body read too large, in an unknown
  encoding, uninspectable or unscanned (strict uploads) with block mode's 413 / 415 / 403 in observe mode too, even when another rule matched observe-only (that rule stays the
  decision's `rule`); a body handed to `decide` and cut at `max_body` under such a slam is refused in any mode (403,
  `body.unscanned`), and a raw query past 8,192 characters is refused while a slammed rule covers the request. A body the
  adapter did not read whole stays unread for such a slam even when a `disable` toggle (`body.too-large`,
  `body.encoding`, `body.unscanned`, `body.uninspectable`) turned off its own answer: 403 in any mode. With
  `inspect_body=False` a slammed body-reading rule cannot see request bodies (only its path and query half applies);
  the guard never refuses every body for that, it tells `on_error` once per slam: `slam_ineffective: body inspection off ...`. Each slam applied (`rule_slammed`) and each request it blocked (`slam_blocked`) goes to the console
  as a minimal trap event (one a minute per source and slam, with a count). `guard.trap()` returns `{"slam", "slams"}`.
  The decisions are checked against `conformance/slam-cases.json`, recorded from the JavaScript guard.
- An identity deny-list hit is never reported (on_event only).

**Mount the guard outermost** (0.1.10 item 21): before any middleware, filter or handler code that reads the request body. An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either. A body with a Content-Length that gives the guard no bytes at all is unread (refused under a slammed body-reading rule).

**`fail_closed_unknown_length=True`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

**A body the guard never saw** (row 78): with the option on, a request with no Content-Length, no Transfer-Encoding and no bytes reaching the guard is also refused when a `Content-Type` says it has a body (an earlier reader drained it). The guard now trusts one signal that such a request truly has no body: the server says it came over HTTP/1.0 or 1.1 (WSGI `SERVER_PROTOCOL` `HTTP/1.0` / `HTTP/1.1`, ASGI `http_version` `1.0` / `1.1`, matched exactly), where a request with neither length header has no body at all (RFC 9112 section 6.3; this holds when the value comes from a server that parsed the HTTP/1 framing itself), so an empty POST with a `Content-Type` passes there. HTTP/2 and 3 have no such rule and no trustworthy end-of-body signal, so there the `Content-Type` rule stays: a truly empty h2 POST with a `Content-Type` is refused while a slam is active, and a drained h2 body with no `Content-Type` passes uninspected. The first ASGI `receive()` is not used as a signal: a Starlette `BaseHTTPMiddleware` that streamed the body hands on the same empty final message as a truly empty request. Captured from real servers and replayed in CI (`tests/fixtures/eof/servers.json`):

| Server (version captured) | HTTP/1.0, 1.1 | HTTP/2 |
|---|---|---|
| gunicorn 27.0.1 (WSGI) | trusted (`SERVER_PROTOCOL`) | no HTTP/2 |
| uvicorn 0.58.0 (ASGI) | trusted (`http_version`) | no HTTP/2 |
| hypercorn 0.18.0 (ASGI) | trusted (`http_version`) | `Content-Type` rule kept (no signal) |
| hypercorn 0.18.0 (WSGI) | trusted (`SERVER_PROTOCOL`) | `Content-Type` rule kept (`SERVER_PROTOCOL` is `HTTP/2`; no `wsgi.input_terminated`, so a no-length h2 body is never read) |
| waitress, daphne, Django runserver | not captured (not installed); the same rule applies when they report HTTP/1.x | `Content-Type` rule kept |
| Mangum 0.22.0 (AWS Lambda ASGI: API Gateway v1/v2, ALB, Lambda@Edge) | no signal: it hard-codes `http_version` `1.1` without parsing HTTP/1, so a scope carrying `aws.*` keys keeps the `Content-Type` rule | same |
| Azure Functions ASGI bridge (azure-functions 2.4.0) | no signal: it hard-codes `1.1`; a scope carrying `azure_functions.*` keys keeps the `Content-Type` rule | same |
| apig-wsgi 2.20.0, serverless-wsgi 3.1.0 (AWS Lambda WSGI) | not exposed: both always set `CONTENT_LENGTH` from the body, so the Content-Length path applies | same |
| Vercel's Python ASGI bridge, other event translators | not verified; a bridge that hard-codes `1.1` and adds no Content-Length is a known limit (a drained h2 body passes); mount the guard outermost | same |
| Django on ASGI | no signal (`ASGIRequest.META` has no `SERVER_PROTOCOL`), `Content-Type` rule kept (fails closed) | same |

A captured adversarial case, an HTTP/1.0 or 1.1 POST with no length header and 15 body bytes after the headers, gets 0 bytes from every server above (RFC 9112 6.3), so it passes as an empty POST. An outer layer that removes the length headers itself defeats the signal; mount the guard outermost.

## Feeds: an `on_event` sink and SIEM / identity formatters

Both features below are **opt-in and OFF by default**: a guard with no `on_event`, `deny_list` or `identity_of` behaves
exactly as before, with zero overhead.

`on_event` is a local callback the guard calls once for each security-relevant event (a rule match, a decoy hit, an
identity deny), with only the minimal, PII-light fields — **never a body and never a query string**:

```python
events = []
guard = create_guard(mode="block", on_event=events.append)
# each event: {"type": "rule_match"|"decoy_hit"|"identity_denied"|"response_tripwire",
#              "action": "observed"|"blocked"|"not_scannable",
#              "ruleId": str|None, "ref": str|None, "method": str, "path": str,  # path has no query
#              "ip": str|None, "asn": int|None, "country": str|None, "userAgent": str|None, "timestamp": int}
```

`on_event` must be **local and fast** (no awaiting network): it is called inline on the request path, so shipping an
event anywhere is your app's own job, done OUTSIDE the guard. A throwing `on_event` never breaks the request
(`on_error` is told). (JS note: the JS core returns a `tasks` array for a Worker's `waitUntil`; the Python guard's
`decide` is synchronous and calls `on_event` inline, so there is no `tasks`. An `on_event` that returns a coroutine is
refused — `on_error` told — and closed.)

The `xdefend.feeds` formatters turn one event into the shape a SIEM / SOAR / identity provider reads — **no network
code**, just a dict reshaped, shipped by your own client:

```python
from xdefend import to_ocsf, to_ecs, to_siem_event, feed_severity, SIEM_COLUMNS
row = to_siem_event(events[0], product_version="0.1.4")   # flat Sentinel/Splunk row
doc = to_ocsf(events[0], repo_id="my-app")                # OCSF 1.10.0 Detection Finding (schema-valid even ip-less)
ecs = to_ecs(events[0])                                    # Elastic Common Schema document
```

The output keys and severity mapping are **identical to the JavaScript package's `feeds.js`** (proven byte-for-byte
against a node-generated golden), so XDefend's JS and Python live events speak one schema. An observed match is Low, a
block is Medium, a decoy or slam hit is High; XDefend never calls a finding "proven".
A `response_tripwire` event is Medium when observed, High when blocked and Informational when `not_scannable`.

## Response tripwire (opt-in, default OFF, from 0.1.6)

`create_guard(response_tripwire={"markers": [...], "max_scan": 65536})` scans the OUTGOING response for markers you
planted (a canary API key, a honey row): block mode answers 403 Forbidden instead of a response that carries one,
observe mode delivers it and records a `response_tripwire` event (`ref` = the count of distinct markers, never a
marker or a body byte). Same limits as the JS guard (`conformance/tripwire-cases.json`, run in ASGI, WSGI and Django).
Python never lets a response pass unscanned silently (the cases' `expectStrict` answers):

- **Compression must wrap the guard.** A `Content-Encoding` other than identity cannot be scanned: it is delivered with
  a `not_scannable` event every time (`on_error` warned once). In Django list `GZipMiddleware` ABOVE
  `XDefendMiddleware`; with the tripwire on, the middleware refuses to start (`ImproperlyConfigured`) otherwise.
- **Block mode** hands the app the request without `Range` / `If-Range` / `Accept-Charset`, without charset parameters
  in `Accept` and with `Accept-Encoding: identity` (an ASGI scope / WSGI environ copy; Django's `request.META` is
  changed for the view and restored after it). Observe mode never changes the request.
- ASGI apps get a scope without the `http.response.pathsend` / `zerocopysend` extensions, so file bytes arrive as body
  and are scanned; an app that sends one anyway gets `not_scannable`. WSGI's legacy `write()` is held and scanned.
- A body is read as UTF-8 and, when the response declares another charset (UTF-16, Latin-1, ...), in that charset too;
  an undecodable charset is scanned as UTF-8 and reported `not_scannable`. A clean, non-empty 206 / `Content-Range`
  body is reported `not_scannable` too (only one range was seen; a marker in it still blocks / is observed). Each
  `not_scannable` event carries a `reason` as in JavaScript: `encoding`, `charset` (it wins over `partial`), `partial`,
  `offload` (the response carries X-Accel-Redirect, X-Sendfile, X-LiteSpeed-Location or X-Lighttpd-Send-File, so the
  front server sends a file the guard never sees; a body the app wrote is still scanned, and a refused response gets
  only its `blocked` event), or the Python-only `file`, `async` and `unscanned`. A body that starts with a UTF-16 /
  UTF-32 byte-order mark is also read in the encoding the BOM names, whatever charset it declares (browsers let the
  BOM win). Django scans the response even when the guard's own decision failed (fail open on the guard, not on the
  tripwire).
- Observe mode records at `max_scan` bytes, else when the body ends, the app returns or raises, or the server closes
  the response early. A block-mode `text/event-stream` is delivered live but still counted (a marker = `observed`).
- Django async: `XDefendMiddleware` is sync and async capable, so under ASGI it runs async and an async
  `StreamingHttpResponse` is held in block mode (up to `max_scan` bytes, never more; a hit is refused with 403) and
  counted in observe mode or as a `text/event-stream`. Behaviour change (0.1.9): in block mode such a stream sends no
  head until `max_scan` bytes arrived or it ended (it used to go out at once with `not_scannable`), so a long-poll,
  NDJSON progress feed or token stream sent as `application/json` waits; serve such views as `text/event-stream`.
- Residuals: under WSGI (or a sync middleware chain) a block-mode async streaming response cannot be held and is
  delivered with `not_scannable` (`async`); Python has no response flush, so nothing is ever sent before the scan
  decides; `on_timeout` is validated but has no effect.

## Contain hooks and tarpit (opt-in, default OFF)

The same feature as the JS package's [Contain](../README.md#contain-opt-in-off-by-default): the guard only CALLS your
own code, on a high-confidence signal, and never ends a session, rotates a key or switches anything off by itself.

```python
from importlib import import_module
from django.conf import settings
from xdefend import create_guard, create_decoy_guard, canary_sha256

decoys = create_decoy_guard(routes=[{"decoyId": "d-backup", "path": "/admin/backup.zip"}],
                            canaries=[{"decoyId": "d-stripe", "sha256": canary_sha256(os.environ["CANARY_STRIPE_KEY"])}],
                            records=[{"decoyId": "d-cust", "ref": "cust_9999"}])

def identify(request):            # Django: the HttpRequest. Server-verified only: a session your app already checked
    # XDefendMiddleware sits near the top of MIDDLEWARE, BEFORE SessionMiddleware / AuthenticationMiddleware, so
    # request.user and request.session are not there yet: load the session from its cookie yourself
    key = request.COOKIES.get(settings.SESSION_COOKIE_NAME)
    if not key:
        return None
    uid = import_module(settings.SESSION_ENGINE).SessionStore(session_key=key).get("_auth_user_id")  # a forged key loads nothing
    return {"user_id": uid, "session_id": key if uid is not None else None}   # ids as strings (str() a UUID)

guard = create_guard(mode="block", contain=True, decoys=decoys, trap={
    "identify": identify,
    "on_evict": lambda who, ctx: sessions.destroy(who["session_id"]),
    "on_rotate": lambda key_ref, ctx: secrets.rotate(key_ref),     # "stripe-live", never the canary value
    "on_isolate": lambda component, ctx: flags.disable(component),
    "keys": {"d-stripe": "stripe-live"}, "components": {"d-cust": "customers-api"},
    "tarpit": {"delay_ms": 3000, "max_concurrent": 16},
})
# a honey record is a row no real user reads: tell the guard when your code reads one
guard.honey_read(customer_id, {"method": "GET", "url": request.path, "headers": headers, "ip": ip, "request": request})  # identify(request)
```

- **Three switches, all needed:** `contain=True` (the literal `True`), your own `mode="block"` with `allow_block` not
  `False`, and the hook under `trap`. Hooks configured without the other two call nothing (`on_error` told once).
- **Same signals as JS, four rules stricter** (the canary browser gate, whole identities, one tarpit wait per
  source, and the sync wait cap below; the JS package gets them next): signals are the request that itself hit a decoy route, presented a canary key, or read a honey
  record; never a later request from the blocked source. A route hit or a honey read evicts or isolates only on a
  same-origin script request (`Sec-Fetch-*`, or an `Origin` whose host is `Host`) with an identity; a route isolates
  only when listed in `isolate_on_route`. A canary always rotates, but it evicts or isolates only on a same-origin
  script request, or on a request with no browser marks at all (no `Sec-Fetch-*`, `Origin`, `Upgrade-Insecure-Requests`
  or `Referer` from another origin: a server-side client) that also carries no ambient browser credentials (no `Cookie`
  header, and the canary not sent as HTTP Basic credentials, which a browser resends on its own), so a cross-site page
  that makes a victim's browser send the canary never ends the victim's own session. Dedupe per
  (hook, key) for `dedupe_seconds` (default 300, 10-86400; evict keyed on a SHA-256 of the length-prefixed whole
  session and user ids, stamped when the hook starts), rotate once per key per process, each hook at most
  `max_per_minute` (default 30, 1-1000). A rotate that has not returned (a hung sync hook keeps its thread) holds its key
  reference for at most 600 s; after that the next canary starts the rotate again (`on_error` told) and the earlier
  call's late end never frees the new call's hold. Option names take snake or camel case.
- **What each hook gets:** `on_evict(identity, ctx)` with `identity = {"user_id", "session_id"}`, `on_rotate(key_ref, ctx)`,
  `on_isolate(component, ctx)`; `ctx = {"reason", "decoy_id", "source", "method", "path", "at"}` (`path` without its
  query). Both are read-only mappings; `ctx` strings are capped (`path` 512 characters, `source` 64, `method` 16,
  `decoy_id` 256), but the identity is passed **whole**, never cut
  short (your revocation gets the real id): a `user_id` or `session_id` over 4096 UTF-8 bytes (`IDENTITY_MAX_BYTES`) is
  refused, nothing is evicted or isolated for it, and `on_error` is told. `identify(request)` gets the framework request the adapter
  saw: the Django `HttpRequest`, the WSGI `environ` dict, or the ASGI `scope` dict. The guard runs before the app's
  own session and auth middleware (it is the outermost layer), so read the session cookie or token from the request
  and check it against your store yourself; ids must be strings or numbers (a UUID or other object is not used, and
  `on_error` is told once); with `decide()` / `honey_read()` yourself it gets `info["request"]` when you set it, else the
  info dict. It must be synchronous: an awaitable counts as no identity (`on_error` told once).
- **Off the request path, each hook on its own:** every hook call runs independently, so a stalled hook never holds
  back a later one: a sync hook on its own daemon thread, an `async def` hook as its own task when the decision is made
  on an event loop. With no loop, an `async def` hook runs with `asyncio.run` on its thread when your process has
  loaded asyncio; in a process that never loaded it, an async hook that awaits anything is reported to `on_error` and
  not run (use a sync hook on WSGI). A raise goes to `on_error`; the answer never changes. An `async def` hook gets 30
  seconds (`HOOK_TIMEOUT_S`), then it is cancelled, counted failed and `on_error` is told; a sync hook cannot be
  stopped, so give one that calls a network its own timeout. A thread or task that cannot be started, one cancelled
  before it ran, or one over the limit of 256 running calls of the same hook (`LIVE_MAX`, per hook: stalled evicts
  never block a rotate) marks that call failed, frees its dedupe entry so a later hit retries it, and tells
  `on_error` (a cancelled task: counted failed, no `on_error`). A call still running 600 s after it started frees its
  running slot (`on_error` told; the call itself may still be running), so stalled hooks never stop containment for good. At most 4 x that many calls of each hook are alive at once, stalled ones whose slot was freed included: past that the hook is not started (onError told) while the block itself still applies. Slot age runs on a monotonic clock.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `on_error`); the block / tarpit / mark still applies. `contain()["hooks"]` shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Tarpit:** `trap["tarpit"]` (`True` or `{"delay_ms": 5000 (max 30000), "max_concurrent": 32 (max 1024)}`) holds a
  decoy route's 404 and an already-blocked source's 403, never a canary's 401, a rule's 403 or a 429. At most **one
  waiting request per source**, keyed as the guard keys a source (an IPv6 address by its /64, an IPv4-mapped IPv6
  address as IPv4); with every slot taken the answer goes out at once. ASGI: `asyncio.sleep` on the
  server's loop, ended by `http.disconnect` (the package never imports asyncio; it uses the module the server already
  loaded); Django's async path awaits it on the loop too. WSGI and sync Django: the wait holds a worker thread and a
  WSGI server cannot report a hang-up, so sync waits are capped separately: **at most 1 at once unless you set
  `max_concurrent` yourself** (then at most `max_concurrent`; keep it well below your worker count), and none at all on
  a single-threaded server (`wsgi.multithread` false or absent). With `decide()` yourself: a decision with
  `"tarpit": True` means call `guard.tarpit(cancel_event, source=info["ip"], multithread=...)` or
  `await guard.tarpit_async(disconnected, source=info["ip"])` before answering.
- `guard.contain()` returns `{"on", "tarpit", "hooks"}` (counters). No network code and no dependency are added.

## Identity deny-list (opt-in, default OFF)

Block a request whose opaque identity token is on your own local deny-list — a revoked session, a leaked API key.
The guard does **no crypto and never sees a raw identity**: `hash_identity(secret, value)` (in `xdefend.identity`,
HMAC-SHA-256, stdlib only, not imported by the guard) turns an identity into an opaque token on both sides.

```python
from xdefend import create_guard, hash_identity
bad = hash_identity(SECRET, "revoked-session-id")   # hash the SAME value, the same way, on both sides
guard = create_guard(
    mode="block",
    deny_list=[bad],                                 # a snapshot taken once; a new list means a new guard
    identity_of=lambda info: hash_identity(SECRET, session_id_from(info["headers"])),
)
```

The feature is ON only when **both** a non-empty `deny_list` and an `identity_of` are given. A hit answers 403 in block
mode (`rule == "identity.denied"`) or records via `on_event` in observe mode. It is delivered through `on_event`
**only** — never logged and never over any network (the Python port has no network path at all). Hardened behaviours,
ported faithfully from the JS core:

- **Fails OPEN.** A throwing, rejecting or timed-out `identity_of` reaches `on_error` and the request falls through to
  the ordinary rules; identity never flips a response shut. There is no fail-closed knob (the JS core exposes none).
- **Examined-count bound.** The token scan is capped at **1,024 examined values** (`IDENTITY_SCAN_CAP`, matching the JS
  core) so a hostile, order-dependent `identity_of` cannot bury a real token past a small index.
- **Whole-token compare** (no truncation bypass); **fails LOUD** on a misconfigured `deny_list` (a non-empty list with
  no valid string token raises at construction); **never rate-limit-counted** and never blocks the source IP.
- **Sync or async `identity_of`.** A synchronous `identity_of` (the **supported, recommended** path) runs inline with no
  thread and no timeout. A coroutine is driven to completion on a bounded worker thread, bounded by `identity_timeout_ms`
  (default 50 ms, 1–5,000). JS-async-specific differences, by necessity (`asyncio` is not importable in this no-network
  package): the calling thread **blocks** up to `identity_timeout_ms` (JS does not), the coroutine runs on a private
  driver with **no event loop**, so an `identity_of` that awaits a loop-bound client (`asyncpg`, `aiohttp`,
  `redis.asyncio`) raises and fails open — use a synchronous `identity_of`. In-flight async checks are capped
  (64 worker threads) so a downed identity backend cannot exhaust the process.

## One identity list across guards (opt-in, default OFF)

`create_identity_list()` builds one list of opaque identity tokens (the 64-hex HMAC-SHA-256 that `hash_identity`
makes; a raw id or email is refused). Hand the SAME list to every guard you run as `identity_list`, with that guard's
`identity_of`: a token on it is refused in block mode and recorded in observe mode, like `deny_list`. A list that raises
fails open (`on_error` is told). The list is thread-safe and fork-safe (a forked worker gets a new lock and, unless you
gave `origin_id`, a new origin; an `origin_id` you give must be unique per worker) and gives the same answers as the
JavaScript one (`conformance/avad-l2-l3-cases.json`).

```python
from xdefend import create_guard, create_identity_list, hash_identity
ids = create_identity_list(max_entries=10000, max_ttl_seconds=86400)
verified = lambda info: {"kind": "session", "hash": hash_identity(SECRET, verified_session_token(info)), "hash_key_id": "k1"}
app = create_guard(mode="block", decoys=decoys, identity_list=ids, identity_of=identity_of,
                   quarantine={"seconds": 3600}, quarantine_identity=verified)
```

With `quarantine=True` (or `{"seconds": n}`), `quarantine_identity` and your own `mode="block"`, the request that itself
touched a decoy route, presented a canary or read a honey record (`honey_read`) puts its keyed hash on the list, after
the same browser checks the contain hooks use. A console that switches the mode to block never switches quarantine on;
configured but off, the guard tells `on_error` once. `quarantine_identity` is its own hook and quarantine is refused
without it: `event_identity` is never used to quarantine. It must return the keyed hash of a credential your server
verified and the client has to hold (the session token or API key value), never an id the client can name.
The one way guards share the list is your console: `apply_signed_order(body, header)` applies a full list your console
signed (`t=<s>,v1=<hex>`, 300 s window, your org). Orders are sequenced per org by `issuedAt`: one at or below the last
applied is a replay, so an older order never undoes a newer one; anything that does not verify leaves the list as it
was. `snapshot()` / `load()` are a local restart cache for ONE worker: `load()` takes only a snapshot with this list's
own `origin` (build the list with the same `origin_id` after a restart), merges it so nothing held is erased and refuses
a `generation` not above one the list made or loaded. `remove(token)` is the one-step release and keeps a tombstone for
`max_ttl_seconds`, so no copy made before the release brings the identity back. Load the restart cache before you
accept orders: a fresh worker that has not loaded its snapshot knows no last order, so a captured older order inside the
300 s window is accepted once. When the list is full of console-ordered identities, a new local catch is refused
(`add` returns False and the guard tells `on_error`); a console entry is never evicted to make room.

Every action the guard takes (`key_rotate`, `session_kill` and `component_isolate` once the hook returned, plus
`identity_quarantine`) is told to you as an `on_event` event of type `response`; `to_avad` maps it to an AVAD
`class: "response"` event with `action.taken`, `action.mode` and (for a quarantine) `action.expires`. A sync hook has
no time limit, so its response event always follows its return; in JavaScript a hook that times out sends none, even if
it completes later.
