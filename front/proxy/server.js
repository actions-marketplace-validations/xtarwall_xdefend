#!/usr/bin/env node
// XDefend front door, started from environment variables (the container's entry point). See front/README.md.
//   XDEFEND_UPSTREAM            required: your app, e.g. http://app:8000 or https://origin.example.com
//   XDEFEND_MODE                observe (default) | block
//   PORT / XDEFEND_PORT         port to listen on (default 8080); XDEFEND_HOST (default 0.0.0.0)
//   XDEFEND_TRUST_PROXY         unset (default) = the client IP is the socket peer; N = N proxies you run in front
//                               (X-Forwarded-For read N entries from the right); a header name = read that one header
//   XDEFEND_PRESERVE_HOST       1 = send the client's Host upstream (default: the upstream's host; the client's host
//                               goes in X-Forwarded-Host either way)
//   XDEFEND_INSPECT_BODY        0 = never read bodies (default on: the first XDEFEND_MAX_BODY bytes of every body)
//   XDEFEND_MAX_BODY            body bytes the rules read (default and max 65536)
//   XDEFEND_OVERSIZE_BODY       block mode, a body longer than XDEFEND_MAX_BODY: refuse (default, 413) | pass-binary
//                               (pass declared uploads: multipart, image/*, octet-stream, ...) | pass (all); passing is logged
//   XDEFEND_UNINSPECTABLE       block mode, a compressed body, an unknown charset or two Content-Types: refuse (default,
//                               415/400) | pass (logged)
//   XDEFEND_TRUST_FORWARDED_HOST 1 = with XDEFEND_TRUST_PROXY set, pass your edge's X-Forwarded-Host/Proto (default: the
//                               Host this proxy received and its own scheme)
//   XDEFEND_TUNNEL_IDLE_SECONDS idle WebSocket tunnels are closed after this (default 300)
//   XDEFEND_MAX_CONNECTIONS     connections held at once (default: no limit)
//   XDEFEND_DISABLE             rule ids to leave out, comma-separated
//   XDEFEND_HEALTH_PATH         default /__xdefend/health
//   XDEFEND_UPSTREAM_TIMEOUT    seconds to wait for the upstream (default 60)
//   XDEFEND_SHUTDOWN_SECONDS    grace for requests in flight on SIGTERM / SIGINT (default 10)
//   XDEFEND_LOG                 matches (default: one JSON line per rule match) | off
// Trap settings (all off unless set; checked at start, a bad value stops the server; see front/README.md "Trap settings"):
//   XDEFEND_DECOY_ROUTES        paths your pages never link to: "/path" or "id=/path", comma-separated (404, source blocked)
//   XDEFEND_CANARY_KEYS[_FILE]  planted keys: "id=key" or "id=sha256:<hex>" (env: comma-separated; file: one per line).
//                               Hashed at start, never logged; a request presenting one gets 401, source blocked
//   XDEFEND_CANARY_HEADERS      headers read for canary keys (default authorization, x-api-key)
//   XDEFEND_HONEY_RECORDS       "id=record-ref", comma-separated; your app names a served honey record in the
//   XDEFEND_HONEY_HEADER        response header (default x-xdefend-honey), which is stripped; the reader's source is blocked
//   XDEFEND_BLOCK_SECONDS       how long a decoy / canary / honey toucher gets 403 in block mode (0-86400, default 600)
//   XDEFEND_REPEAT_LIMIT        off | matches/perSeconds/holdSeconds (default 10/60/60): repeat matches get 429
//   XDEFEND_STRICT_UPLOADS      1 = block mode refuses a body the rules could not fully read, whatever its Content-Type (body.unscanned)
//   XDEFEND_TRIPWIRE_MARKERS[_FILE] markers (8-512 characters, at most 256) that must never leave in a response: block
//                               mode answers 403 instead, observe mode logs; never logged themselves
//   XDEFEND_TRIPWIRE_MAX_SCAN   response bytes scanned (256-262144, default 65536)
//   XDEFEND_TRIPWIRE_ON_TIMEOUT open (default) | closed: block mode, a response neither at maxScan nor ended 1 s after its
//                               headers: the held bytes are scanned, then delivered with the rest live and still scanned
//                               up to MAX_SCAN (open: a marker then cuts the response) or refused 403 (closed)
import { createProxy } from "./proxy.js";
import { trapOptions } from "../traps.js";
import { parseMode, parseTrust, parseList } from "../shared.js";

const env = process.env;
const num = (v, d) => (v !== undefined && v !== "" && Number.isFinite(Number(v)) ? Number(v) : d);
const on = (v, d) => (v === undefined || v === "" ? d : /^(?:1|true|yes|on)$/i.test(v));

let proxy, traps;
try {
  traps = await trapOptions(env, "proxy");
  proxy = createProxy({
    upstream: env.XDEFEND_UPSTREAM,
    mode: parseMode(env.XDEFEND_MODE, (m) => console.warn(m)),
    trustProxy: parseTrust(env.XDEFEND_TRUST_PROXY),
    preserveHost: on(env.XDEFEND_PRESERVE_HOST, false),
    inspectBody: on(env.XDEFEND_INSPECT_BODY, true),
    maxBody: num(env.XDEFEND_MAX_BODY, 65_536),
    oversizeBody: env.XDEFEND_OVERSIZE_BODY || undefined,
    uninspectable: env.XDEFEND_UNINSPECTABLE || undefined,
    trustForwardedHost: on(env.XDEFEND_TRUST_FORWARDED_HOST, false),
    tunnelIdleMs: num(env.XDEFEND_TUNNEL_IDLE_SECONDS, 300) * 1000,
    maxConnections: num(env.XDEFEND_MAX_CONNECTIONS, 0),
    healthPath: env.XDEFEND_HEALTH_PATH || undefined,
    timeoutMs: num(env.XDEFEND_UPSTREAM_TIMEOUT, 60) * 1000,
    log: /^(?:off|0|false|no)$/i.test(env.XDEFEND_LOG || "") ? false : undefined,
    guardOptions: { disable: parseList(env.XDEFEND_DISABLE), ...traps.guardOptions },
    tripwire: traps.tripwire,
    honey: traps.honey,
    // agent honeytokens: off unless XDEFEND_HONEYTOKEN_SECRET is set (32+ characters); _PREVIOUS = older secrets still honoured
    honeytokens: env.XDEFEND_HONEYTOKEN_SECRET ? { secret: env.XDEFEND_HONEYTOKEN_SECRET, previous: parseList(env.XDEFEND_HONEYTOKEN_PREVIOUS),
      ja4Header: env.XDEFEND_HONEYTOKEN_JA4_HEADER || undefined } : null,
    onError: (e) => console.error(`xdefend: ${e && e.message ? e.message : e}`),
  });
} catch (e) {
  console.error(e && e.message ? e.message : String(e));
  process.exit(2);
}

const port = num(env.XDEFEND_PORT, num(env.PORT, 8080));
const host = env.XDEFEND_HOST || "0.0.0.0";
proxy.server.listen(port, host, () => {
  console.log(JSON.stringify({ t: new Date().toISOString(), xdefend: "listening", port: proxy.server.address().port, upstream: proxy.upstream, mode: proxy.guard.mode(), traps: traps.summary, honeytokens: !!env.XDEFEND_HONEYTOKEN_SECRET }));
});

let stopping = false;
async function stop(sig) {
  if (stopping) return;
  stopping = true;
  console.log(JSON.stringify({ t: new Date().toISOString(), xdefend: "stopping", signal: sig }));
  await proxy.close(num(env.XDEFEND_SHUTDOWN_SECONDS, 10) * 1000);
  process.exit(0);
}
process.on("SIGTERM", () => stop("SIGTERM"));
process.on("SIGINT", () => stop("SIGINT"));
