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
live here in `front/`, apart from the library files, and they are not part of the npm package yet. Use the container
image, or copy the file you need next to `@xtarwall/xdefend` (keep `front/shared.js` beside it).

**It complements a cloud WAF; it does not replace one.** AWS WAF, Google Cloud Armor, Azure WAF and Cloudflare's WAF
filter at the network edge with managed rule sets, bot controls and DDoS protection. XDefend adds XDefend's own rules
and decoys, in your own process or container, under your control. Run both.

| Piece | Where | What it is |
|---|---|---|
| [`proxy/`](#reverse-proxy-any-host) | any host that runs a container or Node 20+ | reverse proxy + Dockerfile + compose example |
| [`aws-lambda/`](#aws) | AWS Lambda, API Gateway, ALB, CloudFront | `withXDefend(handler)`, an origin forwarder, a Lambda@Edge handler |
| [`gcp/`](#google-cloud) | Cloud Run, Cloud Functions, GKE | the proxy container as a sidecar; `withXDefend(fn)` for Node functions |
| [`azure/`](#azure) | Container Apps, App Service, Azure Functions | the proxy container; `withXDefend(handler)` for Node functions (v3 and v4) |
| [`cloudflare/`](#cloudflare-workers) | Cloudflare Workers | a Worker that guards and forwards to any origin |

## What every piece logs

In observe mode nothing is blocked, so each piece writes **one JSON line per rule match** (stdout, CloudWatch, Workers
logs): time, rule id, observed or blocked, method, the path **without its query**, and the client IP. Never headers,
never bodies. Nothing is sent anywhere: the lines stay in your own logs. `XDEFEND_LOG=off` (proxy) or `log: false`
turns them off.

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

```sh
docker build -f front/proxy/Dockerfile -t xdefend-front .
docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 xdefend-front
```

Or without Docker, from a checkout: `XDEFEND_UPSTREAM=http://127.0.0.1:8000 node front/proxy/server.js`. The compose
example puts it in front of a Python app: `docker compose -f front/proxy/docker-compose.example.yml up --build`.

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

The image: official Node 24 LTS Alpine, pinned by digest, runs as the `node` user, no `npm install` (no dependencies),
a `HEALTHCHECK` on the health path.

## AWS

**Node.js Lambda behind API Gateway (REST or HTTP API), a function URL, or an ALB:**

```js
import { withXDefend } from "./front/aws-lambda/index.js";   // next to @xtarwall/xdefend in your bundle
export const handler = withXDefend(async (event, context) => {
  return { statusCode: 200, body: "hello" };
}, { mode: "block" });                                        // or XDEFEND_MODE in the environment
```

A match in block mode gets `403` in the event's own response shape (ALB with multi-value headers too); your handler
never runs. Async handlers only.

**Any backend (EC2, ECS, on-premises, another cloud, any language): the origin forwarder.** Deploy
`front/aws-lambda/forwarder.js` (handler `forwarder.handler`) behind API Gateway, an ALB or a function URL, with
`XDEFEND_UPSTREAM=https://your-backend.example.com`. It guards, then forwards what passes to that origin and returns its
answer (redirects passed back, binary bodies base64, cookies per event shape). Lambda's payload limits apply (6 MB),
so for large uploads or streaming use the container in ECS / Fargate / App Runner instead. On an HTTP API stage other
than `$default`, the path API Gateway hands over starts with the stage name, and the forwarder sends it on as it is.

**CloudFront in front of any origin: Lambda@Edge (viewer request).** CloudFront sends the request on to your origin
itself; the handler only returns the request or a `403`:

```js
import { createEdgeHandler } from "./front/aws-lambda/index.js";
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
- `front/test/regressions.test.js`: one test per finding of the 17 Dec 2026 review (tunnels, forwarding headers,
  charsets, compression labels, missing types, oversize bodies, `GET` bodies, dot-segment paths, duplicated headers,
  request framing);
- `front/test/parity.test.js`: the same requests through every adapter with default options, same answers, and no
  client forwarding header reaching any origin or handler;
- the Lambda adapters on fixture events shaped after AWS's documented examples (REST, HTTP API, ALB single and
  multi-value, CloudFront viewer request) with a fake `fetch`;
- the Cloud Functions and Azure Functions (v3, v4) wrappers on fake requests;
- the Worker with a fake `fetch`.

CI also builds the image and checks it in block mode against a stand-in upstream.

**Not tested by us against real cloud accounts:** the Lambda deployments, Lambda@Edge on a real distribution, Cloud
Run, Container Apps, App Service, Azure Functions hosting and Cloudflare deployment. The deploy examples are starting
points to adapt, and the client-IP notes for each platform should be checked on yours.
