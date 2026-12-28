# XDefend front door: protect any server

The XDefend guard normally runs **inside** your app. The front door runs the same guard **in front of** your app, so
it protects a server written in any language, on any framework: Python, Go, Java, .NET, PHP, Ruby, Rust, Node, or a
binary you cannot change.

- **In-app** (the library) gives the deepest view: it sees the parsed body your framework built and the real client
  address your framework trusts.
- **Front door** (this folder) covers any language or stack today, with no change to the app.

Both use the same rules (`rules.js`) and the same guard (`guard.js`). Observe is the default (a match is logged and the
request goes through); block answers a match `403` before it reaches your app, and a source that keeps matching gets
`429`.

**These pieces forward traffic.** The guard itself has no network code. The proxy, the Cloudflare Worker and the Lambda
origin forwarder are proxies: they open connections to the **one** upstream you configure, and to nothing else. They
live here in `front/`, apart from the library files. From the next tagged release, the reverse proxy and forward-auth
ship in the npm package as the `xdefend-front` command, but `import "@xtarwall/xdefend"` never loads them: the library
you import still has no network code. They also ship as the image `ghcr.io/xtarwall/xdefend-front`. From the next
tagged release the AWS Lambda adapter ships in the npm package too: `import { withXDefend } from
"@xtarwall/xdefend/front/aws-lambda"` (types included; the forwarder is `@xtarwall/xdefend/front/aws-lambda/forwarder`).
For the other cloud adapters (Cloud Functions, Azure Functions, the Worker), copy the file you need next to
`@xtarwall/xdefend` (keep `front/shared.js`, `front/traps.js` and `front/traps-core.js` beside it).

**It complements a cloud WAF; it does not replace one.** AWS WAF, Google Cloud Armor, Azure WAF and Cloudflare's WAF
filter at the network edge with managed rule sets, bot controls and DDoS protection. XDefend adds XDefend's own rules
and decoys, in your own process or container, under your control. Run both.

| Piece | Where | What it is |
|---|---|---|
| [`proxy/`](#reverse-proxy-any-host) | any host that runs a container or Node 20+ | reverse proxy + Dockerfile + compose example; [agent honeytokens](#agent-honeytokens-fake-ai-model-api-keys-proxy-only-off-by-default) |
| [`auth/`](#forward-auth-the-proxy-you-already-run-asks) | behind nginx, Traefik, Caddy or Envoy (tested in CI); another proxy works only if it sends one of these four header shapes | a check endpoint your proxy asks before it forwards (same image, `XDEFEND_FRONT_MODE=auth`) |
| [`aws-lambda/`](#aws) | AWS Lambda, API Gateway, ALB, CloudFront | `withXDefend(handler)`, an origin forwarder, a Lambda@Edge handler |
| [`gcp/`](#google-cloud) | Cloud Run, Cloud Functions, GKE | the proxy container as a sidecar; `withXDefend(fn)` for Node functions; Python and Go wrappers (`python/`, `go/`) |
| [`azure/`](#azure) | Container Apps, App Service, Azure Functions | the proxy container; `withXDefend(handler)` for Node functions (v3 and v4); Python and Go wrappers (`python/`, `go/`) |
| [`python/`](#python-and-go-function-wrappers) | Cloud Functions (Functions Framework), Azure Functions | `xdefend_gcp.with_xdefend`, `xdefend_azure.with_xdefend` on the `xdefend` PyPI package |
| [`go/`](#python-and-go-function-wrappers) | Cloud Functions (Go), Azure Functions custom handlers | `gcp.WithXDefend`, `azure.WithXDefend` on the Go port |
| [`cloudflare/`](#cloudflare-workers) | Cloudflare Workers | a Worker that guards and forwards to any origin |

## What every piece logs

In observe mode nothing is blocked, so each piece writes **one JSON line per rule match** (stdout, CloudWatch, Workers
logs): time, rule id, observed or blocked, method, the path **without its query**, and the client IP. Never headers,
never bodies. Nothing is sent anywhere: the lines stay in your own logs. `XDEFEND_LOG=off` (proxy) or `log: false`
turns them off. One exception, opt-in: an [agent honeytoken](#agent-honeytokens-fake-ai-model-api-keys-proxy-only-off-by-default)
hit is answered `401` in observe mode too, and its `decoy_hit` line carries header names and the values of client and
SDK headers (never a credential).

## Client IP: read this before block mode

Blocks and rate-limit holds key on the client address. **Every piece drops every forwarding header a client wrote**
(`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `CF-Connecting-IP`, `X-Original-URL`, ...;
the list is `CLIENT_FORWARDING` in `shared.js`), always, whatever you trust, and sets `X-Forwarded-For` / `X-Real-IP`
from the client address it computed. Exceptions are listed per platform below. Behind a load balancer (Cloud Run, App Service, Container Apps,
an ALB, Kubernetes ingress, any proxy) every request arrives from the balancer's address. Unless you tell XDefend how
to find the real client, **all clients share one address, and a rate-limit hold would answer all of them `429`**.

- Proxy: `XDEFEND_TRUST_PROXY=1` (one balancer that appends to `X-Forwarded-For`; `2` for two), or a header your own
  edge sets, such as `XDEFEND_TRUST_PROXY=cf-connecting-ip`. Off by default: a client can write `X-Forwarded-For`. The
  app gets `X-Forwarded-For` = the trusted right-most entries + the proxy's peer (the client-written left part is
  dropped). Your edge's `X-Forwarded-Host` / `-Proto` pass only with `XDEFEND_TRUST_FORWARDED_HOST=1` (and a trust
  setting); otherwise they are the `Host` the proxy received and its own scheme.
- Lambda: API Gateway's own source IP; ALB's right-most `X-Forwarded-For` entry; CloudFront's `clientIp`. API Gateway's
  and ALB's own `X-Forwarded-Proto` / `-Port` are kept for your handler. Lambda@Edge cannot change `X-Forwarded-For`
  (CloudFront appends the viewer on the right: read the right-most entry), `X-Real-IP` or `X-Forwarded-Proto`; the
  rest are removed.
- Cloud Functions: the **right-most-trusted-hop rule**: Google's front end appends the caller to `X-Forwarded-For`, so
  the default is the right-most entry (`trustProxy: 1`); behind an external Application Load Balancer, which appends
  `<client>, <load balancer>`, use `trustProxy: 2`. Never `req.ip`: the functions framework turns on Express
  "trust proxy", which makes `req.ip` the **left-most** entry, the one the client wrote. Check what your deployment
  appends, or pass `ipOf`.
- Azure Functions: the right-most `X-Forwarded-For` entry, port removed (check it on your plan, or pass `ipOf`).
- Cloudflare Worker: `CF-Connecting-IP` (Cloudflare sets it; a client cannot). Without it, neither `X-Forwarded-For` nor
  `X-Real-IP` is sent.

The in-process wrappers (Lambda `withXDefend`, Cloud Functions, Azure Functions) do not forward: they rewrite the
request's headers in place the same way (platform-set `X-Forwarded-Proto` kept), so your code sees the same client
address the guard used.

Blocks and holds live in memory per process: per container, per Lambda execution environment, per Worker isolate.

## Reverse proxy (any host)

Three ways to run the same proxy:

```sh
# 1. npm (Node 20+): the xdefend-front command (in @xtarwall/xdefend from 0.1.11)
XDEFEND_UPSTREAM=http://127.0.0.1:8000 npx -p @xtarwall/xdefend xdefend-front
#    or: npm install @xtarwall/xdefend, then XDEFEND_UPSTREAM=... npx xdefend-front

# 2. the image (appears on ghcr.io from the next tagged release; linux/amd64 and linux/arm64)
docker run -p 8080:8080 --read-only --cap-drop ALL -e XDEFEND_UPSTREAM=http://your-app:8000 ghcr.io/xtarwall/xdefend-front:0

# 3. build the image yourself from a checkout
docker build -f front/proxy/Dockerfile -t xdefend-front .
docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 xdefend-front
```

Or straight from a checkout: `XDEFEND_UPSTREAM=http://127.0.0.1:8000 node front/proxy/server.js`. The compose
example puts it in front of a Python app: `docker compose -f front/proxy/docker-compose.example.yml up --build`.

The image runs as the non-root user `node`, carries no Node package manager (npm, npx and corepack are removed; the Debian
base keeps its own apt/dpkg), takes its settings from environment variables
only (nothing secret is built in), works with a read-only root file system, and has a `HEALTHCHECK` on
`XDEFEND_HEALTH_PATH` (it probes `XDEFEND_HOST` when that names one host, such as a container IP or `::1`, else
`127.0.0.1`; from the next release). Tags: `:<version>` (fixed) and `:0` (follows every 0.x release, and under 0.x a
minor release may break); from the next release also `:0.1` (the newest 0.1.x: pin that rather than `:0`). Each release image is built for both platforms, smoke-tested by its pushed digest, and has a
build provenance attestation: `gh attestation verify oci://ghcr.io/xtarwall/xdefend-front:<version> --repo xtarwall/xdefend`.

| Variable | Default | |
|---|---|---|
| `XDEFEND_UPSTREAM` | required | your app: `http://app:8000`, `https://origin.example.com/base` |
| `XDEFEND_MODE` | `observe` | `block` answers matches `403` |
| `PORT` / `XDEFEND_PORT`, `XDEFEND_HOST` | `8080`, `0.0.0.0` | where it listens |
| `XDEFEND_TRUST_PROXY` | off | a hop count or a header name: see [Client IP](#client-ip-read-this-before-block-mode) |
| `XDEFEND_PRESERVE_HOST` | off | `1` sends the client's `Host` upstream; otherwise the upstream's host, with the client's in `X-Forwarded-Host` |
| `XDEFEND_INSPECT_BODY`, `XDEFEND_MAX_BODY` | on, `65536` | the first bytes of **every** body (any method, any `Content-Type`) are read for the rules, however it is sent; see [Bodies](#bodies-what-the-rules-read-and-what-block-mode-refuses) |
| `XDEFEND_OVERSIZE_BODY` | `refuse` | block mode, a body longer than `XDEFEND_MAX_BODY`: `refuse` (`413`), `pass-binary` (declared uploads pass), `pass` |
| `XDEFEND_UNINSPECTABLE` | `refuse` | block mode, a compressed body, an unknown charset or two `Content-Type`s: `refuse` (`415` / `400`) or `pass` |
| `XDEFEND_TRUST_FORWARDED_HOST` | off | `1` passes your edge's `X-Forwarded-Host` / `-Proto` (needs `XDEFEND_TRUST_PROXY`) |
| `XDEFEND_TUNNEL_IDLE_SECONDS`, `XDEFEND_MAX_CONNECTIONS` | `300`, no limit | an idle WebSocket tunnel is closed; connections held at once |
| `XDEFEND_DISABLE` | none | rule ids to leave out, comma-separated |
| `XDEFEND_HEALTH_PATH` | `/__xdefend/health` | answered by the proxy, never forwarded |
| `XDEFEND_UPSTREAM_TIMEOUT` | `60` | seconds; then `504` |
| `XDEFEND_SHUTDOWN_SECONDS` | `10` | on SIGTERM, requests in flight get this long to finish |
| `XDEFEND_LOG` | `matches` | `off` = no match lines |
| decoys, canary keys, honey records, strict uploads, repeat limits, response tripwire | off | see [Trap settings](#trap-settings-decoys-canary-keys-honey-records-strict-uploads-repeat-limits-response-tripwire) |

What it does: bodies stream both ways; hop-by-hop headers are dropped both ways; `X-Forwarded-For`, `-Host`, `-Proto`
and `X-Real-IP` are rebuilt (a client's own copies are always dropped); only a **WebSocket** upgrade (`GET`,
`Upgrade: websocket`) is checked, then tunnelled, and only when the upstream's `101` names `websocket` too (anything
else, such as `h2c`, is answered `400`: after a `101` the client would talk to your app past the guard;
`HTTP2-Settings` is never forwarded); a request target that is not a path (`GET http://other/`, `CONNECT`) and a path
with a `.` or `..` segment however encoded (`%2e`, `%2f`, `\`, `;`) are answered `400`, so no request can choose another
upstream or leave the upstream's base path; the upstream down is `502`.

### Bodies: what the rules read, and what block mode refuses

Every adapter (proxy, Worker, Lambda, Lambda@Edge, Cloud Functions, Azure Functions) follows the same rules, from
`shared.js` (`bodyText`), and `front/test/parity.test.js` checks that they give the same answer:

- **Every body is read**: any method (a `GET` body too), any `Content-Type` (none, multipart, binary labels): the client
  never decides whether its body is inspected. The first `maxBody` bytes (default and maximum 64 KB, what the rules
  read) are decoded as UTF-8 with NUL bytes removed (so the ASCII inside a UTF-16 / UTF-32 body shows), and, when a
  different `charset` is declared, in that charset as well.
- **What cannot be read faithfully** is refused in block mode, before your app sees it (`guard.js` has no rule for an
  unreadable body, so this is the front door's own, fail-closed behaviour):

  | Case | Answer | Opt out |
  |---|---|---|
  | more than `maxBody` bytes (or a CloudFront body truncated / not included) | `413` | `XDEFEND_OVERSIZE_BODY=pass-binary` or `pass` |
  | `Content-Encoding` other than `identity` (gzip, br, ...) | `415` | `XDEFEND_UNINSPECTABLE=pass` |
  | a charset this runtime cannot decode, or two `charset` parameters | `415` | `XDEFEND_UNINSPECTABLE=pass` |
  | two `Content-Type` or `Content-Encoding` values | `400` | `XDEFEND_UNINSPECTABLE=pass` (the last value is then used, as API Gateway does) |

  A refusal, and a pass under an opt-out, is logged (rule `front.body-<reason>`): never silent. Observe mode refuses
  nothing; it logs the same lines.
- **Uploads**: with the defaults, block mode refuses any body over 64 KB, file uploads included. If your app takes
  uploads, set `XDEFEND_OVERSIZE_BODY=pass-binary`: bodies declared `multipart/*`, `image/*`, `audio/*`, `video/*`,
  `font/*`, `application/octet-stream`, `application/pdf`, `application/zip` pass with only their first 64 KB read.
  `pass` lets every long body through the same way. `XDEFEND_INSPECT_BODY=0` turns body reading off entirely.

### Trap settings (decoys, canary keys, honey records, strict uploads, repeat limits, response tripwire)

All off unless set. Every value is checked at start: a bad value stops the server (exit `2`) with a message naming the
variable and the entry number. A message never carries a canary key or a tripwire marker, only its position and
length. The `listening` line says how many of each are on (counts only). Forward-auth takes the first five rows; the
three marked *proxy only* stop a forward-auth server from starting, since it never sees a body or a response.

| Setting | Default | Meaning |
|---|---|---|
| `XDEFEND_DECOY_ROUTES` or `XDEFEND_DECOY_ROUTES_FILE` | none | paths your pages never link to, comma-separated (file: one per line): `/path` or `id=/path`. A request for one gets `404` and is never forwarded (observe mode too); in block mode its source then gets `403` for `XDEFEND_BLOCK_SECONDS`. "One" means any spelling an upstream may route to the same handler: the path is compared after percent-decoding unreserved characters and `%2F` / `%5C` once (never `%25`, `%3F`, `%23`, `%3B`), reading `\` as `/`, dropping each segment's `;params`, collapsing `//`, resolving `.` / `..`, ignoring case and one trailing `/` (`//WP-Admin-Old;x=1/` hits `/wp-admin-old`). A route written `/trap/` is stored as `/trap` |
| `XDEFEND_CANARY_KEYS` or `XDEFEND_CANARY_KEYS_FILE` | none | keys you planted (in a fake config, a repo, a bucket): `id=key` (8-4096 characters, no spaces) or `id=sha256:<64 hex>`. Env: comma-separated; file: one per line, `#` comments. Hashed at start, the plain values dropped, never logged. A request presenting one (as `Bearer`, Basic user or password, or the plain header value) gets `401`, is never forwarded, and its source is blocked as above. Set one of the two, not both |
| `XDEFEND_CANARY_HEADERS` | `authorization,x-api-key` | the headers read for canary keys |
| `XDEFEND_BLOCK_SECONDS` | `600` | how long a source that touched a decoy route, a canary key or a honey record gets `403` (block mode), `0`-`86400` |
| `XDEFEND_REPEAT_LIMIT` | `10/60/60` | `matches/perSeconds/holdSeconds`: in block mode a source with that many rule matches in that window gets `429` (with `Retry-After`) for `holdSeconds`. Ranges `2`-`10000` / `1`-`3600` / `1`-`3600`; `off` turns it off |
| `XDEFEND_HONEY_RECORDS` or `XDEFEND_HONEY_RECORDS_FILE` (*proxy only*) | none | `id=record-ref`, comma-separated (file: one per line): rows your app never returns to a real user. The front door cannot see your database, so your app names the honey record it just served in one response header (below); the proxy strips that header (from responses, and from requests so a client cannot send it upstream), logs the read (rule `front.honey-record`, with the id) and blocks the reader's source. The response itself is delivered |
| `XDEFEND_HONEY_HEADER` (*proxy only*) | `x-xdefend-honey` | the response header your app sets to the served record's ref (several refs comma-separated). The proxy strips it from every request and response, so a header the traffic needs is refused: credentials and cookies, framing and routing (`host`, `content-*`, `transfer-encoding`, `location`, ...), the forwarding headers and the canary headers |
| `XDEFEND_STRICT_UPLOADS` (*proxy only*) | `0` | `1`: in block mode a body the rules could not fully read is refused `403`, whatever its `Content-Type` says (a zip sent as `application/x-zip-compressed`, an Office file or a body with no `Content-Type` are judged by their bytes): longer than `XDEFEND_MAX_BODY`, still compressed, two `Content-Type` / `Content-Encoding` values, bytes that start like a known binary format (PDF, zip, PNG, GIF, JPEG, gzip, 7z, RAR, ELF, OLE, wasm, zstd, bzip2), or bytes that are not clean text. Clean = they decode without error and hold no NUL, no control character but tab, LF, FF and CR, and no C1 control. The declared charset is honoured only on a text type (JSON, forms, GraphQL, XML, JavaScript, `text/*`); on multipart, a binary type or an unknown type the bytes are judged as UTF-8 whatever charset the client names, so naming `windows-1252` (where every byte decodes) or `utf-16le` cannot make binary pass as text (rule `body.unscanned`; observe mode logs it). With several body views (a declared charset beside UTF-8), every view is checked by the rules first: a real rule hit in any view is the answer (and counts toward the repeat limit), `body.unscanned` only when none hits. This wins over `XDEFEND_OVERSIZE_BODY=pass-binary`. Needs body reading (refused with `XDEFEND_INSPECT_BODY=0`) |
| `XDEFEND_TRIPWIRE_MARKERS` or `XDEFEND_TRIPWIRE_MARKERS_FILE` (*proxy only*) | none | strings that must never leave in a response (a canary key, a secret-file sentinel, a honey row's value), at least 8 characters and at most 512 bytes (UTF-8) each, no longer than `XDEFEND_TRIPWIRE_MAX_SCAN`, at most 256. A marker is found in UTF-8, UTF-16 and UTF-32 bodies (whatever the label or BOM says), and in a body whose declared charset is another one Node can decode. Env: comma-separated; file: one per line (use the file for a marker with a comma). Block mode: a response carrying one in its first `XDEFEND_TRIPWIRE_MAX_SCAN` bytes is answered `403` instead and the body is never delivered; observe mode delivers it. Either way one log line (rule `response.tripwire`, the number of markers found; never a marker or the body) |
| `XDEFEND_TRIPWIRE_MAX_SCAN` (*proxy only*) | `65536` | response bytes scanned, `256`-`262144` |
| `XDEFEND_TRIPWIRE_ON_TIMEOUT` (*proxy only*) | `open` | what block mode does with a response that has neither reached `XDEFEND_TRIPWIRE_MAX_SCAN` bytes nor ended 1 second after its headers (a long-poll, a slow drip). The bytes held so far are scanned first either way, and a marker in them is refused `403` as usual. Then `open` delivers those scanned bytes and streams the rest live, still scanned up to `XDEFEND_TRIPWIRE_MAX_SCAN` bytes in all: the last (longest marker - 1) bytes are held back until the next bytes are checked with them, and a marker found then (even one split across the pause) cuts the response and drops the upstream connection (the headers are already sent, so no `403`; one log line, reason `live_scan`); `closed` refuses the response `403` and drops the upstream connection. Either way one log line at the bound (rule `response.tripwire`, reason `scan_timeout`, `bytesScanned`). Needs markers |

How the tripwire runs in the proxy: in block mode the library's own scan (the same code as `createLiveGuard({ responseTripwire })`
in Express), plus the proxy's check for markers in UTF-16 / UTF-32 bytes or another declared charset (refused `403`
the same way); in observe mode the proxy keeps the first `XDEFEND_TRIPWIRE_MAX_SCAN` bytes as they stream through and
logs a marker at a full window, at the end, or when either side aborts (a long-poll or a dropped response is still
reported). The mode is the guard's, read per request. With it on, the proxy asks your upstream for an uncompressed response (`Accept-Encoding: identity`) so the
scan reads plaintext, and drops a client's `Range` / `If-Range` so the whole response is scanned (an upstream `206`
anyway is refused `502` in block mode). Block mode holds a response until it has `XDEFEND_TRIPWIRE_MAX_SCAN` bytes,
ends, or 1 second has passed since its headers, then delivers or refuses it; on the time bound the held bytes are
scanned first and `XDEFEND_TRIPWIRE_ON_TIMEOUT` decides the rest (default `open`: a slow response is delivered, never
held until the upstream timeout; it is still scanned live up to `XDEFEND_TRIPWIRE_MAX_SCAN` bytes). A refused response
drops the upstream connection instead of reading the rest of its body. `text/event-stream` responses are never held:
with `open` they stream live and are still scanned up to `XDEFEND_TRIPWIRE_MAX_SCAN` bytes (a marker cuts the stream);
with `closed` they are refused `502`. A response the scan cannot read (a `Content-Encoding` your upstream sends anyway,
or a charset Node cannot decode) is refused `502` with `closed` and delivered with `open`; either way one log line
(reason `content_encoding`, `charset` or `sse`). A marker past `XDEFEND_TRIPWIRE_MAX_SCAN`, split across a pause of more
than 1 second after the bound with `open` (a held-back tail is released after that long, so a stream of small messages
is not stalled; never while the client is not reading), in a response header, in a compressed body with `open`, in a
non-UTF-8 legacy charset with a non-ASCII marker during the live scan, base64-encoded or JSON-escaped is not seen. WebSocket tunnels are not scanned; with the tripwire or honey records on, an
upstream that refuses a WebSocket upgrade is answered a fixed `502` (its answer is never relayed or drained).

**Which adapters take these settings.** Every adapter checks them with the same parser (`front/traps-core.js`), once,
before it serves anything; a bad value, or a setting the adapter cannot act on, stops it with a message naming the
variable (never a key or a marker). A name under the trap prefixes (`XDEFEND_DECOY_`, `XDEFEND_CANARY_`,
`XDEFEND_HONEY_`, `XDEFEND_TRIPWIRE_`, `XDEFEND_STRICT_`, `XDEFEND_REPEAT_`, `XDEFEND_BLOCK_`) that is not one of these
settings (a typo such as `XDEFEND_TRIPWIRE_MARKER`) stops it too, naming it. Nothing is silently ignored, unless you pass your own `guard` to an adapter: the
`XDEFEND_*` trap settings are then not read.

| Adapter | Decoy routes, canary keys, block seconds, repeat limits | Response tripwire | Honey records, strict uploads | `*_FILE` |
|---|---|---|---|---|
| reverse proxy (`front/proxy`, also the Cloud Run, GKE, Container Apps and App Service container) | yes | yes | yes | yes |
| forward-auth (`XDEFEND_FRONT_MODE=auth`) | yes | refused | refused | yes |
| AWS Lambda `withXDefend`, `createOriginForwarder` | yes (environment) | refused | refused | yes |
| Lambda@Edge `createEdgeHandler` | yes, as `opts.env` in code (it has no environment; `XDEFEND_MODE`, `XDEFEND_DISABLE` and the body settings are read from it too) | refused | refused | refused |
| Google Cloud Functions, Azure Functions `withXDefend` | yes (environment) | refused | refused | yes |
| Cloudflare Worker (`front/cloudflare/worker.js`) | yes (vars / secrets; canary keys hashed with Web Crypto) | yes: the library's Worker scan (`maxScan`, the 1 s bound, `XDEFEND_TRIPWIRE_ON_TIMEOUT`; with `open`, the rest after the bound is delivered unscanned: the proxy's live scan is not on the Worker yet). The origin is asked for the whole, uncompressed response (no `Range` / `If-Range`, `Accept-Encoding: identity`); a `206` is refused `502` in block mode; as on the proxy, any `Content-Encoding` other than `identity` (gzip and br included) and any `text/event-stream` response cannot be scanned there: each is logged (reason `content_encoding` or `sse`), and refused `502` in block mode with `closed`; UTF-8 only (UTF-16/32 bodies are a proxy feature) | refused | refused (no file system) |

The function wrappers refuse the tripwire, honey records and strict uploads because they hand the request to your code
in the same process: they never see the response as it is sent, and the platform has parsed the body before them. Run the
proxy container for those. The Python wrappers also refuse `response_tripwire` passed in code (`ValueError` when the
function is wrapped). The Node wrappers also take `opts.env` (an object with the same names) in place of
`process.env`; `guardOptions` passed in code still win over the environment.

The image: official Node 24 LTS slim (Debian), pinned by digest, runs as the `node` user, no `npm install` (no dependencies),
a `HEALTHCHECK` on the health path.

### Agent honeytokens: fake AI-model API keys (proxy only, off by default)

Plant a fake OpenAI- or Anthropic-shaped API key where an intruder or a rogue agent hunts for keys (a `.env` in a
repository, a CI variable, a config file, an unused vault entry). When anyone presents it to **your** proxy (the front
door in front of your own AI gateway, or any app), the request is answered `401` with the vendor's own bad-key answer,
**never forwarded**, and one line is logged:

```json
{"xdefend":"decoy_hit","trap":"honeytoken","token":{"kind":"openai","id":"3f9a0c1d2e4b","where":"header:authorization"},"status":401,"method":"POST","path":"/v1/chat/completions","ip":"203.0.113.9","fingerprint":{"headerOrder":["host","user-agent","x-stainless-lang","authorization"],"headers":{"user-agent":"OpenAI/Python 1.55.0","x-stainless-lang":"python"},"http":"1.1","tls":null,"ja4":null,"timing":{"receivedAt":"...","connectionAgeMs":12,"requestsOnConnection":1}}}
```

```sh
export XDEFEND_HONEYTOKEN_SECRET="$(openssl rand -base64 48)"    # 32+ characters; keep it like any secret
npx xdefend-front mint-honeytoken openai      # or anthropic: prints {"kind","id","key"}; note where you plant each id
```

- **Nothing is stored.** Each key carries a 128-bit HMAC-SHA256 tag under your secret over its random bytes; every byte
  looks random (no fixed marker). A real key, a guessed one, or one minted under another secret fails the tag and is
  forwarded untouched. Rotate with `XDEFEND_HONEYTOKEN_PREVIOUS` (old secrets, comma-separated, still honoured).
- **Where it looks:** every request header value (`Authorization: Bearer`, the decoded credential of
  `Authorization: Basic`, `x-api-key`, `api-key`, cookies, `Sec-WebSocket-Protocol` as OpenAI Realtime sends it, any
  other) and the request target (query string, each valid `%XX` escape decoded on its own), the first 16 KB of each, on
  ordinary requests and on WebSocket upgrade handshakes alike (a hit on a handshake is answered `401` and never
  tunnelled). Not request bodies.
- **The fingerprint:** header names in the order sent (a client library's signature), the values of client and SDK
  headers only (`user-agent`, `accept*`, `x-stainless-*`, `anthropic-version`, `openai-organization`, ...; never
  `authorization`, `x-api-key` or `cookie`), the HTTP version, TLS protocol / cipher / ALPN / SNI when the proxy itself
  terminates TLS, and the connection's age and request count. JA4: Node cannot see a TLS ClientHello, so set
  `XDEFEND_HONEYTOKEN_JA4_HEADER` to the header a front end you run writes it into (for example a load balancer that
  computes JA4), and only when that front end overwrites any client-sent copy. The key is never logged: its kind and
  id are.
- It answers in observe and block mode alike (a presented honeytoken is never a false positive under your own secret).

## Forward-auth: the proxy you already run asks

If a proxy already sits in front of your app, it can ask XDefend about each request before it forwards it. XDefend
answers `200` (let it through) or a deny, and never touches the traffic itself: it opens no connection and forwards
nothing. The same image runs it:

```sh
docker run -e XDEFEND_FRONT_MODE=auth -e XDEFEND_AUTH_PROXY=nginx -e XDEFEND_TRUSTED_PROXIES=10.0.0.10 \
  -e XDEFEND_MODE=observe xdefend-front
```

Or without Docker: `XDEFEND_FRONT_MODE=auth XDEFEND_AUTH_PROXY=caddy XDEFEND_TRUSTED_PROXIES=loopback npx -p @xtarwall/xdefend xdefend-front`
(from the next tagged release), or from a checkout `XDEFEND_AUTH_PROXY=caddy XDEFEND_TRUSTED_PROXIES=loopback node front/auth/server.js`.

**What it checks: the path, the query, the headers and the decoys. Not the body.** Proxies do not send the request
body to an auth endpoint, so body rules (SSRF in a JSON body, for example) never run in this mode. For those, use the
[reverse proxy](#reverse-proxy-any-host) or an in-app version. (The `sqli.*` rules read the URL only, path and query, so
they run here too.)

| Setting | Meaning |
|---|---|
| `XDEFEND_AUTH_PROXY` | required: `nginx`, `traefik`, `caddy` or `envoy`: which headers describe the original request. Only that proxy's headers are read, never "whichever is present" (a client could add another proxy's header). |
| `XDEFEND_TRUSTED_PROXIES` | required: your proxy's addresses or CIDR ranges, comma-separated; the words `loopback` (127.0.0.0/8, ::1) and `private` (loopback, 10/8, 172.16/12, 192.168/16, fc00::/7) are shortcuts you must write yourself. There is no default: without it the server does not start. |
| `XDEFEND_MODE` | `observe` (default): every check is answered `200` and matches are logged. `block`: a match is denied. |
| `XDEFEND_AUTH_ENVOY_PREFIX` | Envoy only: the `path_prefix` of your `ext_authz` HTTP service (default `/__xdefend/check`). |
| `XDEFEND_AUTH_ALLOW_HEADERS` | default none. Headers your app really uses that are otherwise denied in block mode, comma-separated, only from: `x-original-host`, `x-host`, `x-http-method-override`, `x-http-method`, `x-method-override`. Any other name stops the server from starting (a typo never widens it). `X-Original-URL` and `X-Rewrite-URL` cannot be allowed. |
| `PORT` / `XDEFEND_PORT`, `XDEFEND_HOST`, `XDEFEND_DISABLE`, `XDEFEND_HEALTH_PATH`, `XDEFEND_LOG`, `XDEFEND_SHUTDOWN_SECONDS` | as on the reverse proxy |
| `XDEFEND_DECOY_ROUTES`, `XDEFEND_CANARY_KEYS` / `_FILE`, `XDEFEND_CANARY_HEADERS`, `XDEFEND_BLOCK_SECONDS`, `XDEFEND_REPEAT_LIMIT` | as on the reverse proxy ([Trap settings](#trap-settings-decoys-canary-keys-honey-records-strict-uploads-repeat-limits-response-tripwire)). A decoy route's `404` and a canary's `401` reach your proxy as the deny status (nginx: `403`, as for every deny). The tripwire, honey records and strict uploads need the body or the response: set here, they stop the server |

Where each proxy puts the original request (tested shapes):

| Proxy | Method | Path and query | Client IP |
|---|---|---|---|
| nginx `auth_request` | `X-Original-Method` | `X-Original-URI` | `X-Real-IP`, then `X-Forwarded-For` |
| Traefik `forwardAuth` | `X-Forwarded-Method` | `X-Forwarded-Uri` | `X-Forwarded-For` |
| Caddy `forward_auth` | `X-Forwarded-Method` | `X-Forwarded-Uri` | `X-Forwarded-For` |
| Envoy `ext_authz` (HTTP service) | the check's own method | the check's path after `path_prefix` | `X-Forwarded-For` (`use_remote_address: true`) |

How it answers:

- A check from an address not in `XDEFEND_TRUSTED_PROXIES`: denied (`403`) in block mode, `200` and one log line
  (`front.auth-untrusted-peer`) in observe mode. The headers that describe a request are believed only from your proxy.
- A check without the proxy's headers, or with one of them twice: a misconfiguration. Denied in block mode, logged
  (`front.auth-misconfigured`) in observe mode. Look for that line after you set it up.
- A target with a `.` or `..` segment, however encoded: denied in block mode (`front.auth-dot-segment`), because the
  proxy or the app may resolve it to another path than the one checked. The reverse proxy answers these `400`.
- A routing-override header (`front.auth-routing-override`): denied in block mode, logged in observe mode (the rules
  still run on the original request). Some apps route by these headers (IIS URL Rewrite, older Symfony and Laravel,
  some Java stacks), so the app could serve a path that was never checked:
  - `X-Original-URL` or `X-Rewrite-URL`: always. None of the four proxies sets them, so they always come from the client.
  - `X-Forwarded-Prefix`: when it is sent twice, is not a clean path (a `.` or `..` segment however encoded, `//`, a
    `?`, `#`, `\` or space), or a path rule matches it (`/.git`, `/.env`, ...). A clean prefix such as the one Traefik's
    `stripPrefix` sets (`/api`) passes.
  - `X-Original-Host` or `X-Host`: unless you name it in `XDEFEND_AUTH_ALLOW_HEADERS`; allowed, it must be one plain
    host name or address, with an optional port.
- A method-override header (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) that names another method
  than the request's own (`front.auth-method-override`): denied in block mode, because an app that honours it runs a
  method the rules did not see (a proven-exploit block can be for one method only). The same method written again
  passes. Allowed in `XDEFEND_AUTH_ALLOW_HEADERS`, the rules see the overridden method instead (two allowed overrides
  that disagree, or a malformed one, are still denied). The `_method` form field is body, which this mode never sees.
- A rule match in block mode: Traefik, Caddy and Envoy get the guard's own status (`403`, `404` for a decoy route,
  `429` with `Retry-After` for a source that keeps matching) and pass it to the client. **nginx accepts only 2xx, 401
  and 403 from `auth_request`** (anything else becomes a 500), so behind nginx every deny is `403`.
- An internal error inside XDefend answers `200` (fail open) and is written to stderr. That covers a bug in a check,
  **not** XDefend being down or slow: then your proxy decides, and every example fails closed (below).
- The health path answers from any address, with `{"ok":true,"front":"auth"}` only: never the mode or the proxy.
- A connection that sends its headers slower than 5 seconds, or a request not done in 10, is cut off.

### When XDefend is down or slow

**Every example fails closed:** while XDefend is down, unreachable or slower than the timeout, your site answers an
error to every request, attacks and real visitors alike. CI stops XDefend in each example and checks the status
below through the real proxy. The slow case is the same answer once the timeout runs out (not run in CI).

| Proxy | XDefend down or too slow | Timeout in the example | Fail open instead |
|---|---|---|---|
| nginx `auth_request` | `500` | `proxy_connect_timeout 1s`, `proxy_send_timeout 2s`, `proxy_read_timeout 2s` in the auth location (nginx's default is 60 s per request) | in `location /`: `error_page 500 = @unchecked;` and a `location @unchecked { proxy_pass http://app:8000; ... }` with the same `proxy_set_header` lines (keep `proxy_intercept_errors` off, so only nginx's own 500, the failed check, goes there) |
| Traefik `forwardAuth` | `500` | none: `forwardAuth` has no timeout setting of its own | no switch for it |
| Caddy `forward_auth` | `502` | `transport http { dial_timeout 1s; response_header_timeout 2s }` | no switch for it |
| Envoy `ext_authz` | `403` | `timeout: 1s` on `http_service.server_uri` | `failure_mode_allow: true` |

**Fail open is your trade-off to make, not ours.** Fail closed: an outage of XDefend is an outage of your site.
Fail open: while XDefend is down nothing is checked, and an attacker who can slow XDefend down (or wait for a
restart) gets every request through. Either way, run XDefend with its health check and a restart policy (the image
has a `HEALTHCHECK`), and more than one copy if your site must not go down with it. Keep the timeouts short: a hung
check holds every request until it times out.

**Client IP:** the right-most address in `X-Forwarded-For` + the connecting address that is **not** one of your
trusted proxies. Your own load balancer in front of the proxy is skipped when it is in the list. **Trust your
proxy's exact address, not a whole range your clients share**: with `private` trusted and a client on `10.x`, that
client is skipped like a proxy and the address it wrote itself is used. The examples give the proxy a fixed address
and trust only that.

**The proxy's config is part of the security.** nginx copies the client's headers into the check, so the four
`proxy_set_header` lines in the example's auth location are load-bearing: without `X-Original-URI $request_uri` a
client could send its own. Keep Traefik's `trustForwardHeader` false (its default). Envoy forwards only `Host`,
`Method`, `Path`, `Content-Length` and `Authorization` to an auth service unless `allowed_headers` says more: the
example allows all, or the `User-Agent` and API-key rules see nothing.

**Every example strips the routing-override headers before the app:** `X-Original-URL`, `X-Rewrite-URL`,
`X-Forwarded-Prefix`, `X-Original-Host` and `X-Host` never reach it (nginx `proxy_set_header ... ""` in `location /`,
Caddy `header_up -...` on `reverse_proxy`, Envoy `request_headers_to_remove` on the virtual host, Traefik a `headers`
middleware after `xdefend`). They are stripped only on the way to the app, so the check still sees them and denies
them in block mode; the strip is what protects your app in observe mode, when every check answers `200`. If your app
really needs one (for example `X-Forwarded-Prefix` behind Traefik's `stripPrefix`), remove that line from the strip
and know what the app does with it. Method-override headers are not stripped (real API clients send them); see above.
With nginx, keep `proxy_pass http://app:8000;` **without** a URI part: with one (`http://app:8000/`), nginx sends the
app its normalised `$uri`, not the raw `$request_uri` XDefend checked.

Examples, each a `docker compose` with the proxy, XDefend and a stand-in app, in
[`examples/front/`](../examples/front/): [nginx](../examples/front/nginx/), [Traefik](../examples/front/traefik/)
(file provider; a Docker-labels variant too), [Caddy](../examples/front/caddy/), [Envoy](../examples/front/envoy/).
`bash examples/front/smoke.sh nginx` starts one in block mode and checks the answers through the proxy.

## AWS

**Node.js Lambda behind API Gateway (REST or HTTP API), a function URL, or an ALB:**

```js
import { withXDefend } from "@xtarwall/xdefend/front/aws-lambda";   // npm i @xtarwall/xdefend (or copy front/aws-lambda/index.js)
export const handler = withXDefend(async (event, context) => {
  return { statusCode: 200, body: "hello" };
}, { mode: "block" });                                        // or XDEFEND_MODE in the environment
```

A match in block mode gets `403` in the event's own response shape (ALB with multi-value headers too); your handler
never runs. Async handlers only.

**Any backend (EC2, ECS, on-premises, another cloud, any language): the origin forwarder.** Deploy a one-line
`forwarder.mjs` (`export { handler } from "@xtarwall/xdefend/front/aws-lambda/forwarder";`, handler
`forwarder.handler`) or the file `front/aws-lambda/forwarder.js` itself behind API Gateway, an ALB or a function URL, with
`XDEFEND_UPSTREAM=https://your-backend.example.com`. It guards, then forwards what passes to that origin and returns its
answer (redirects passed back, binary bodies base64, cookies per event shape). Lambda's payload limits apply (6 MB),
so for large uploads or streaming use the container in ECS / Fargate / App Runner instead. On an HTTP API stage other
than `$default`, the path API Gateway hands over starts with the stage name, and the forwarder sends it on as it is.

**CloudFront in front of any origin: Lambda@Edge (viewer request).** CloudFront sends the request on to your origin
itself; the handler only returns the request or a `403`:

```js
import { createEdgeHandler } from "@xtarwall/xdefend/front/aws-lambda";
export const handler = createEdgeHandler({ mode: "block" });  // Lambda@Edge has no environment variables: options in code
```

Lambda@Edge functions are created in `us-east-1` and attached to a distribution's viewer-request event. Tick "Include
body" on the association: in block mode a request whose body CloudFront did not include, or truncated, is refused `413`
(unless `oversizeBody` says otherwise). CloudFront Functions cannot
hold the guard (its code limit is far below `guard.js` + `rules.js`).

## Google Cloud

**Cloud Run (any language):** run the proxy image as the ingress container and your app as a sidecar on localhost:
[`gcp/cloudrun-sidecar.example.yaml`](gcp/cloudrun-sidecar.example.yaml). The same image runs on GKE (a sidecar
container in the pod, or a separate Deployment in front of the Service) and on Compute Engine.

**Cloud Functions / Cloud Run functions (Node.js):**

```js
import { withXDefend } from "./front/gcp/index.js";
export const api = withXDefend((req, res) => { res.send("hello"); }, { mode: "block" });
```

The functions framework parses JSON bodies into `req.body` (decoded per its charset and `Content-Encoding`); the rules
read that, or `req.rawBody` for other types. Options as on the proxy: `inspectBody`, `maxBody`, `oversizeBody`,
`uninspectable`, `trustProxy`.

## Azure

**Container Apps, App Service for Containers, AKS (any language):** run the proxy image in front of your app:
[`azure/containerapp.example.yaml`](azure/containerapp.example.yaml) puts both containers in one container app. On App
Service, add the image as a sidecar container, or run it as its own app with `XDEFEND_UPSTREAM` pointing at yours.

**Azure Functions (Node.js), v4 and v3 programming models:**

```js
import { app } from "@azure/functions";
import { withXDefend } from "./front/azure/index.js";
app.http("api", { handler: withXDefend(async (request, context) => ({ body: "hello" }), { mode: "block" }) });
```

v4 bodies are read from `request.clone()` (the first `maxBody` bytes only), so your handler still gets the whole body. For a v3 function, wrap the
`(context, req)` handler the same way; a blocked request gets its answer in `context.res`.

## Python and Go function wrappers

The same front door for functions written in Python or Go, on the ports' own guards (same rules, decoys and body
policy as the in-app guards): a match in block mode is answered and your function never runs; the body the guard read
is put back; client forwarding headers are removed (X-Forwarded-Proto kept) and X-Forwarded-For / X-Real-IP set to the
IP the guard used. Mode from `XDEFEND_MODE`, rules off from `XDEFEND_DISABLE`.

```python
# Google Cloud Functions (Python): pip install xdefend functions-framework; copy front/python/xdefend_gcp.py and _xdefend_front.py
import functions_framework
from xdefend_gcp import with_xdefend

@functions_framework.http
@with_xdefend(mode="block")          # right under @http; trust_proxy=2 behind an external Application Load Balancer
def hello(request):
    return "hello"

# Azure Functions (Python, v1 or v2 model, sync or async): pip install xdefend azure-functions; copy xdefend_azure.py and _xdefend_front.py
import azure.functions as func
from xdefend_azure import with_xdefend
app = func.FunctionApp()

@app.route(route="hello")
@with_xdefend(mode="block")          # the request is found among the arguments; the signature is kept for the worker
def hello(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse("hello")
```

```go
// Google Cloud Functions (Go) and Azure Functions custom handlers ("enableForwardingHttpRequest": true)
import (
	xdgcp "github.com/xtarwall/xdefend/front/go/gcp"
	xdaz "github.com/xtarwall/xdefend/front/go/azure"
)
func init() { functions.HTTP("Hello", xdgcp.WithXDefend(hello, nil)) }        // right-most X-Forwarded-For entry
// http.HandleFunc("/api/hello", xdaz.WithXDefend(hello, nil))                // right-most entry, ":port" dropped
```

Client IP: Cloud Functions read the right-most X-Forwarded-For entry (Google's front end appends the caller;
`trust_proxy` / `ProxyHops` 2 behind an external load balancer, or `XDEFEND_TRUST_PROXY`); Azure reads the right-most
entry and drops its `:port`. The Go module `github.com/xtarwall/xdefend/front/go` is tagged `front/go/vX.Y.Z` at release.

## Cloudflare Workers

[`cloudflare/worker.js`](cloudflare/worker.js) guards, then forwards to `XDEFEND_ORIGIN` (any host, any language). With
no `XDEFEND_ORIGIN`, on a route in front of your own zone, the request goes on to the zone's origin. Example config:
[`cloudflare/wrangler.example.toml`](cloudflare/wrangler.example.toml). Bodies are read like everywhere else (on by default; the
first 64 KB from a clone; `XDEFEND_INSPECT_BODY=0` turns it off; `XDEFEND_MAX_BODY`, `XDEFEND_OVERSIZE_BODY`,
`XDEFEND_UNINSPECTABLE` as on the proxy). The first request's `env` configures the Worker for the life of the isolate.

## What is tested, and what is not

`npm run test:front` (also in CI on Node 20, 22 and 24) runs, with no network beyond `127.0.0.1`:

- the proxy against an in-process upstream: observe and block, probes in the URL and in JSON bodies (with a length and
  chunked), 8 MB bodies streamed both ways byte for byte, header handling, client IP trust off by default and on when
  told, absolute-form and `CONNECT` refused, health, `502` / `504`, a WebSocket handshake tunnelled (not a full
  WebSocket client) and `h2c` refused, graceful close, `server.js` from the environment;
- the image wiring without Docker (`front/test/image.test.js`): every file the Dockerfile copies in is in the image
  workflow's pull-request paths, a release is tagged `:<version>`, `:0.1` and `:0`, and the `HEALTHCHECK` probe reaches
  a server bound to `127.0.0.1` or, with `XDEFEND_HOST=::1`, to `::1`;
- the trap settings (`front/traps-core.js`, read through `front/traps.js` in Node): each one parsed from env and from files, each bad value refused without echoing
  a key or marker, the ranges equal to the library's, and through the proxy: a decoy route `404` and never forwarded,
  then `403` for its source; a canary key `401` (observe mode too, blocking nothing); the tripwire refusing a marked
  upstream response `403` in block mode (body never delivered, upstream asked for `identity`) and logging it in observe
  mode, dropping `Range`, refusing a `206`, releasing a stalled response after the scan bound (`open` and `closed`, a
  marker in the held bytes still refused; with `open`, a marker after the bound, even split across it, cuts the response
  with no marker byte delivered, and a clean slow stream arrives whole), a refused response dropping an endless upstream
  instead of reading it, a refused WebSocket upgrade answered `502` without draining its body; a honey record header stripped and its reader blocked; strict uploads refusing an opaque binary upload (and one
  passed by `pass-binary`), judged by its bytes whatever its label (a zip, Office types, no `Content-Type`), a client charset ignored on binary and
  multipart (`windows-1252`, `utf-16le`), control characters and binary signatures caught, a real rule hit in a later
  body view never hidden by `body.unscanned`; repeat limit `429`; forward-auth with decoys, canaries and repeat limits, and refusing the
  proxy-only settings;
- `front/test/regressions.test.js`: one test per finding of the 17 Dec 2026 review (tunnels, forwarding headers,
  charsets, compression labels, missing types, oversize bodies, `GET` bodies, dot-segment paths, duplicated headers,
  request framing);
- `front/test/parity.test.js`: the same requests through every adapter with default options, same answers, and no
  client forwarding header reaching any origin or handler;
- the Lambda adapters on fixture events shaped after AWS's documented examples (REST, HTTP API, ALB single and
  multi-value, CloudFront viewer request) with a fake `fetch`;
- the Lambda adapters inside AWS's own Lambda Node.js 22 runtime image with the Runtime Interface Emulator, installed
  from the packed npm tarball (`scripts/front-lambda-rie.sh`, CI job `lambda-emulator`; no AWS account):
  `withXDefend` passes an HTTP API event and answers a `/.env` probe and a SQL injection probe `403` without running
  the handler, the origin forwarder forwards a pass to a stand-in origin on a local docker network and never a probe,
  and the Lambda@Edge handler hands a request back or answers `403`;
- the Cloud Functions and Azure Functions (v3, v4) wrappers on fake requests;
- the Python wrappers through the real Functions Framework (`functions_framework.create_app` and its Flask test
  client) and with `azure-functions`' own `HttpRequest` / `HttpResponse` (sync, async, the request passed by keyword
  as the worker does); the Go wrappers over a real `net/http` server (CI job `function-wrappers`): a pass with the
  forwarding rewrite, a 70 KB body handed on whole, and a `/.env` probe, a SQL injection probe in the query and a
  cloud-metadata URL in a JSON body answered `403` without running the function;
- the Worker with a fake `fetch`;
- `front/test/auth.test.js`: forward-auth with each proxy's header shape (allow, block, observe), checks from an
  untrusted address, another proxy's header a client added, missing or doubled headers, routing-override headers
  (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-Original-Host`, `X-Host`), method-override headers and
  the allow-list, a health answer without the mode, client IP, deny statuses, fail open, and every request case in `conformance/cases.json` mapped to each proxy's headers with the same answer
  as the in-app guard (stricter only on dot-segment targets; bodies dropped, as proxies send none).

CI also builds the image and checks it in block mode against a stand-in upstream, and runs each forward-auth example
(nginx 1.29, Traefik 3.6, Caddy 2.11, Envoy 1.37, images pinned by digest) with `docker compose`: a normal path gets
`200` through the real proxy; a secret-file probe, SQL injection in the query, a probe sent with `POST`, a scanner
`User-Agent`, an unsigned JWT, client-written URI headers, `X-Original-URL`, `X-Rewrite-URL` and a method override
get `403`; an encoded dot segment, a double slash and a path parameter are denied; then, with XDefend in observe mode,
the stand-in app (`examples/front/app.py`) reports that none of the routing-override headers reached it; last,
with XDefend stopped, each proxy answers its fail-closed status (nginx and Traefik `500`, Caddy `502`, Envoy `403`).

**Not tested by us against real cloud accounts:** the Lambda deployments behind real API Gateway, function URLs
and ALBs (the emulator run above is AWS's runtime, not its front ends), Lambda@Edge on a real distribution, Cloud
Run, Container Apps, App Service, Azure Functions hosting (Node, Python and Go custom handlers; the Azure Functions
Core Tools host was not run either), Cloud Functions hosting for Python and Go, and Cloudflare deployment. The deploy examples are starting
points to adapt, and the client-IP notes for each platform should be checked on yours.
