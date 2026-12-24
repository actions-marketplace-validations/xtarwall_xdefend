// XDefend on AWS Lambda. Three ways in, all using the same guard (guard.js + rules.js, no network code):
//
//   withXDefend(handler)        wrap a Node.js Lambda handler behind API Gateway (REST API, payload 1.0), an HTTP API
//                               (payload 2.0, also Lambda function URLs) or an Application Load Balancer. A match in
//                               block mode is answered 403 in the event's own response shape; your handler never runs.
//   createOriginForwarder(...)  a Lambda that guards, then FORWARDS what passes to any origin over HTTP(S) (fetch): for
//                               backends in any language (EC2, ECS, on-premises, another cloud). THIS ONE FORWARDS
//                               TRAFFIC, to the one origin you configure.
//   createEdgeHandler(...)      a CloudFront viewer-request handler (Lambda@Edge): returns the request (CloudFront
//                               sends it on to your origin, any origin) or a 403 response. No fetch at all.
//
// Blocks and rate-limit holds live in memory per Lambda execution environment (each warm instance has its own).
import { createLiveGuard } from "@xtarwall/xdefend";
import { trapOptionsSync, parseTraps, decoysSync, sha256Hex } from "../traps.js";
import { fromForwardedFor, cleanIp, stripHopByHop, parseMode, parseList, logDecision, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, isBlocking,
  safePath, steeringValue, rewriteForwarding, CLIENT_FORWARDING, MAX_BODY, clampBody } from "../shared.js";

const STATUS_TEXT = { 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 413: "Content Too Large", 415: "Unsupported Media Type", 429: "Too Many Requests", 502: "Bad Gateway", 504: "Gateway Timeout" };
/** headers API Gateway / ALB / function URLs set themselves (a client cannot): kept for the handler */
const PLATFORM_OWN = ["x-forwarded-proto", "x-forwarded-port"];
/** headers that steer how a body is read: every value is kept, so a duplicate is seen (not silently joined) */
const STEERING = ["content-type", "content-encoding"];

/** which event shape this is: "v1" (REST API), "v2" (HTTP API / function URL), "alb", or null */
export function eventKind(event) {
  if (!event || typeof event !== "object") return null;
  if (event.requestContext?.elb) return "alb";
  if (event.version === "2.0" && event.requestContext?.http) return "v2";
  if (typeof event.httpMethod === "string") return "v1";
  return null;
}

/** headers as one lower-case object; multi-value headers joined with ", ", except Content-Type / Content-Encoding,
 *  whose values are kept apart in `steer` (two values = a duplicate: refused in block mode, else the last one is used,
 *  as API Gateway's single-value `headers` does) */
function headersOf(event) {
  const h = {}, steer = {};
  for (const [k, v] of Object.entries(event.headers || {})) if (v != null) h[k.toLowerCase()] = String(v);
  for (const [k, v] of Object.entries(event.multiValueHeaders || {})) {
    if (!Array.isArray(v) || !v.length) continue;
    const n = k.toLowerCase();
    if (STEERING.includes(n)) steer[n] = v.map(String); else h[n] = v.join(", ");
  }
  for (const n of STEERING) {
    if (!steer[n] && h[n] !== undefined) steer[n] = h[n];
    if (steer[n] !== undefined) h[n] = steeringValue(steer[n], n === "content-type").value;
  }
  if (Array.isArray(event.cookies) && event.cookies.length && !h.cookie) h.cookie = event.cookies.join("; ");
  return { h, steer };
}

/** the query string as sent: v2 has it raw; ALB passes it as received (still encoded); REST API decodes it, so it is
 *  encoded again */
function queryOf(event, kind) {
  if (kind === "v2") return event.rawQueryString || "";
  const raw = kind === "alb";
  const enc = raw ? (s) => s : encodeURIComponent;
  const parts = [];
  if (event.multiValueQueryStringParameters) {
    for (const [k, vs] of Object.entries(event.multiValueQueryStringParameters)) for (const v of vs || []) parts.push(`${enc(k)}=${enc(String(v))}`);
  } else if (event.queryStringParameters) {
    for (const [k, v] of Object.entries(event.queryStringParameters)) parts.push(`${enc(k)}=${enc(String(v ?? ""))}`);
  }
  return parts.join("&");
}

/** the request body's bytes (base64 decoded; a text body as the UTF-8 bytes the origin is sent), or undefined */
function bodyBytes(event) {
  if (typeof event.body !== "string" || event.body === "") return undefined;
  return event.isBase64Encoded ? Buffer.from(event.body, "base64") : Buffer.from(event.body, "utf8");
}

/** what the guard reads from an API Gateway / HTTP API / ALB event. `bodyCheck` is bodyText's result (any method,
 *  any Content-Type), or null when bodies are not inspected. */
export function eventInfo(event, { inspectBody = true, maxBody = MAX_BODY } = {}) {
  const kind = eventKind(event);
  if (!kind) return null;
  const { h: headers, steer } = headersOf(event);
  const method = kind === "v2" ? event.requestContext.http.method : event.httpMethod;
  const path = (kind === "v2" ? event.rawPath : event.path) || "/";
  const q = queryOf(event, kind);
  // REST API and HTTP API: API Gateway's own view of the caller. ALB: the right-most X-Forwarded-For entry, which the
  // load balancer appends (anything to its left was written by the client).
  const ip = kind === "v1" ? cleanIp(event.requestContext?.identity?.sourceIp)
    : kind === "v2" ? cleanIp(event.requestContext.http.sourceIp)
    : fromForwardedFor(headers["x-forwarded-for"], 1);
  let bodyCheck = null;
  if (inspectBody) {
    const max = clampBody(maxBody);
    const bytes = bodyBytes(event);
    bodyCheck = bodyText({ contentType: steer["content-type"], contentEncoding: steer["content-encoding"], bytes, more: !!bytes && bytes.length > max }, max);
  }
  return { kind, bodyCheck, info: { method, url: q ? `${path}?${q}` : path, headers, ip, body: bodyCheck?.text } };
}

/** the guard's answer in the event's own response shape */
export function toLambdaResponse(kind, event, r) {
  const headers = { "content-type": "text/plain", ...(r.headers || {}) };
  if (kind === "alb") {
    const res = { statusCode: r.status, statusDescription: `${r.status} ${STATUS_TEXT[r.status] || ""}`.trim(), isBase64Encoded: false, body: r.text };
    if (event.multiValueHeaders) res.multiValueHeaders = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [String(v)]]));
    else res.headers = headers;
    return res;
  }
  return { statusCode: r.status, headers, body: r.text, isBase64Encoded: false };
}

/** opts.env = the XDEFEND_* settings (default process.env), read once at cold start: trap settings too (decoy routes,
 *  canary keys, block seconds, repeat limits; a bad value throws; the tripwire, honey records and strict uploads are
 *  refused by name: a Lambda never sees the response as it is sent) */
function guardFrom(opts) {
  const env = opts.env ?? process.env;
  return opts.guard || createLiveGuard({
    mode: parseMode(opts.mode ?? env.XDEFEND_MODE, (m) => console.warn(m)),
    disable: opts.disable ?? parseList(env.XDEFEND_DISABLE),
    hints: false,
    ...trapOptionsSync(env, "function").guardOptions,
    ...(opts.guardOptions || {}),
  });
}
const logOf = (opts) => (opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog);

async function check(guard, log, event, policy) {
  const e = eventInfo(event, { maxBody: policy.maxBody, inspectBody: policy.inspect });
  if (!e) return null;
  const refused = bodyGate(e.bodyCheck, policy, isBlocking(guard), log, e.info);
  if (refused) return { ...e, d: { respond: refused, tasks: [], rule: null } };
  const d = await decideViews(guard, e.info, e.bodyCheck?.views, { inspectBody: e.info.body !== undefined, maxBody: MAX_BODY });
  logDecision(log, d, e.info);
  return { ...e, d };
}

/** the event's headers as the handler gets them: client forwarding headers dropped (API Gateway / ALB's own
 *  X-Forwarded-Proto / -Port kept), X-Forwarded-For and X-Real-IP = the client IP the guard used */
function rewriteEvent(event, ip) {
  rewriteForwarding(event.headers, ip, PLATFORM_OWN);
  if (event.multiValueHeaders && typeof event.multiValueHeaders === "object") rewriteForwarding(event.multiValueHeaders, ip, PLATFORM_OWN, true);
}

/**
 * Wrap a Node.js Lambda handler (async (event, context) => result).
 * @param {(event: any, context: any) => any} handler
 * @param {{ guard?: any, mode?: "observe"|"block", disable?: string[], guardOptions?: object, inspectBody?: boolean, maxBody?: number,
 *   uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", log?: false | ((rec: object) => void) }} [opts]
 */
export function withXDefend(handler, opts = {}) {
  if (typeof handler !== "function") throw new Error("withXDefend: handler must be a function");
  const guard = guardFrom(opts);
  const log = logOf(opts);
  const policy = bodyPolicy(opts, opts.env ?? process.env);
  return async (event, context) => {
    let c = null;
    try { c = await check(guard, log, event, policy); } catch { c = null; }   // fail open
    if (c && c.d.respond) return toLambdaResponse(c.kind, event, c.d.respond);
    if (c) { try { rewriteEvent(event, c.info.ip); } catch { /* fail open */ } }
    return handler(event, context);
  };
}

/**
 * A Lambda that guards, then forwards what passes to one origin (any language, any host) and returns its answer.
 * @param {{ upstream?: string, fetch?: typeof fetch, guard?: any, mode?: "observe"|"block", guardOptions?: object, inspectBody?: boolean,
 *   maxBody?: number, uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", timeoutMs?: number, preserveHost?: boolean,
 *   log?: false | ((rec: object) => void) }} [opts]
 */
export function createOriginForwarder(opts = {}) {
  const upstream = parseUpstream(opts.upstream ?? (opts.env ?? process.env).XDEFEND_UPSTREAM);
  const f = opts.fetch || ((...a) => fetch(...a));
  const guard = guardFrom(opts);
  const log = logOf(opts);
  const policy = bodyPolicy(opts, opts.env ?? process.env);
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 25_000;
  return async (event) => {
    const kind = eventKind(event);
    if (!kind) return { statusCode: 400, headers: { "content-type": "text/plain" }, body: "Bad Request" };
    const path = (kind === "v2" ? event.rawPath : event.path) || "/";
    // the path never leaves the origin's base: a '.' / '..' segment, however encoded, is refused before anything else
    if (!safePath(path)) return toLambdaResponse(kind, event, { status: 400, text: "Bad Request" });
    let c = null;
    try { c = await check(guard, log, event, policy); } catch { c = null; }
    if (c && c.d.respond) return toLambdaResponse(kind, event, c.d.respond);
    const info = c?.info ?? eventInfo(event, { inspectBody: false }).info;
    if (!String(info.url).startsWith("/")) return toLambdaResponse(kind, event, { status: 400, text: "Bad Request" });
    const target = upstream.href + info.url;   // string concatenation: always the configured origin's host
    const h = stripHopByHop(info.headers);
    for (const n of [...CLIENT_FORWARDING, "host", "content-length"]) delete h[n];   // every client forwarding header
    const host = info.headers.host;
    if (opts.preserveHost === true && host) h.host = host;
    if (info.ip) { h["x-forwarded-for"] = info.ip; h["x-real-ip"] = info.ip; }
    if (host) h["x-forwarded-host"] = host;
    const proto = String(info.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();   // set by API Gateway / ALB
    h["x-forwarded-proto"] = proto === "http" ? "http" : "https";
    const hasBody = info.method !== "GET" && info.method !== "HEAD" && typeof event.body === "string" && event.body !== "";
    const body = hasBody ? (event.isBase64Encoded ? Buffer.from(event.body, "base64") : event.body) : undefined;
    let res;
    try {
      res = await f(target, { method: info.method, headers: h, body, redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      const timeout = e && (e.name === "TimeoutError" || e.name === "AbortError");
      return toLambdaResponse(kind, event, timeout ? { status: 504, text: "Gateway Timeout" } : { status: 502, text: "Bad Gateway" });
    }
    return await fromFetchResponse(kind, event, res);
  };
}

const TEXTISH = /^(?:text\/|application\/(?:json|[\w.+-]+\+json|javascript|xml|[\w.+-]+\+xml|x-www-form-urlencoded))/i;
/** an origin's answer in the event's response shape (binary bodies base64; fetch already decoded any gzip, so the
 *  content-encoding and content-length it came with are dropped) */
async function fromFetchResponse(kind, event, res) {
  const buf = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get("content-type") || "";
  const text = TEXTISH.test(ct);
  const cookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  const single = {};
  res.headers.forEach((v, k) => { if (k !== "set-cookie") single[k] = v; });
  const headers = stripHopByHop(single);
  delete headers["content-encoding"]; delete headers["content-length"];
  const out = { statusCode: res.status, isBase64Encoded: !text, body: text ? buf.toString("utf8") : buf.toString("base64") };
  if (kind === "v2") { out.headers = headers; if (cookies.length) out.cookies = cookies; return out; }
  if (kind === "alb") out.statusDescription = `${res.status} ${res.statusText || STATUS_TEXT[res.status] || ""}`.trim();
  if (kind === "alb" && !event.multiValueHeaders) {   // single-value ALB: one Set-Cookie only
    out.headers = headers; if (cookies.length) out.headers["set-cookie"] = cookies[cookies.length - 1];
    return out;
  }
  out.multiValueHeaders = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, [v]]));
  if (cookies.length) out.multiValueHeaders["set-cookie"] = cookies;
  return out;
}

/** the origin as "scheme://host[:port][/base]": http(s), no credentials, query or fragment */
export function parseUpstream(v) {
  let u;
  try { u = new URL(String(v ?? "")); } catch { throw new Error(`xdefend: XDEFEND_UPSTREAM must be an absolute http(s) URL (got "${v ?? ""}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_UPSTREAM must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_UPSTREAM takes no credentials, query or fragment");
  return { href: `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}` };
}

/** headers a viewer-request function leaves alone (see createEdgeHandler) */
const EDGE_UNTOUCHABLE = ["x-forwarded-for", "x-real-ip", "x-forwarded-proto"];

/**
 * CloudFront viewer-request handler (Lambda@Edge). Lambda@Edge has no environment variables: pass the options in code.
 * To let the rules read bodies, tick "Include body" on the CloudFront association: a request with a body CloudFront did
 * not include, or truncated, counts as "body-too-large" (413 in block mode unless oversizeBody says otherwise).
 * Forwarding headers: the client's are deleted from the request CloudFront sends on, except X-Forwarded-For (CloudFront
 * appends the viewer address on the right: your origin reads the right-most entry) and X-Real-IP / X-Forwarded-Proto
 * (CloudFront does not let a function change those two; do not trust them at the origin).
 * Trap settings: pass them in code as opts.env, an object with the same XDEFEND_* names as the other adapters (decoy routes,
 * canary keys, block seconds, repeat limits; checked by the same parser, a bad value throws; no *_FILE here), and
 * XDEFEND_MODE, XDEFEND_DISABLE and the body settings as on every other adapter (an option passed in code wins).
 * @param {{ guard?: any, mode?: "observe"|"block", guardOptions?: object, inspectBody?: boolean, maxBody?: number,
 *   uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", log?: false | ((rec: object) => void),
 *   env?: Record<string, string | undefined>, disable?: string[] }} [opts]
 */
export function createEdgeHandler(opts = {}) {
  // never process.env (Lambda@Edge has none) and no *_FILE (the settings are in code): parsed with no readFile
  let traps = {};
  if (opts.env && !opts.guard) { const t = parseTraps(opts.env, { front: "function" }); const decoys = decoysSync(t.decoys, sha256Hex); traps = decoys ? { ...t.guardOptions, decoys } : t.guardOptions; }
  // opts.env is read like the other adapters' environment: XDEFEND_MODE, XDEFEND_DISABLE and the body settings
  // (XDEFEND_INSPECT_BODY, XDEFEND_MAX_BODY, XDEFEND_UNINSPECTABLE, XDEFEND_OVERSIZE_BODY); an option in code wins
  const env = opts.env || {};
  const guard = opts.guard || createLiveGuard({ mode: parseMode(opts.mode ?? env.XDEFEND_MODE, (m) => console.warn(m)), disable: opts.disable ?? parseList(env.XDEFEND_DISABLE), hints: false, ...traps, ...(opts.guardOptions || {}) });
  const log = logOf(opts);
  const policy = bodyPolicy(opts, env);   // Lambda@Edge has no environment variables: opts.env stands in for them
  return async (event) => {
    const request = event?.Records?.[0]?.cf?.request;
    if (!request) return request;
    try {
      const headers = {}, steer = {};
      for (const [k, list] of Object.entries(request.headers || {})) {
        const n = k.toLowerCase(), vals = (list || []).map((x) => String(x?.value ?? ""));
        if (STEERING.includes(n)) { steer[n] = vals; headers[n] = steeringValue(vals, n === "content-type").value; } else headers[n] = vals.join(", ");
      }
      const info = { method: request.method, url: request.uri + (request.querystring ? `?${request.querystring}` : ""), headers, ip: cleanIp(request.clientIp), body: undefined };
      let views;
      if (policy.inspect) {
        const b = request.body;
        const has = b && typeof b.data === "string" && b.data !== "";
        const declared = Number(headers["content-length"] || 0) > 0 || !!headers["transfer-encoding"];
        const bytes = has ? (b.encoding === "base64" ? Buffer.from(b.data, "base64") : Buffer.from(b.data, "utf8")) : undefined;
        const more = (has && (b.inputTruncated === true || bytes.length > policy.maxBody)) || (!has && declared);
        const r = bodyText({ contentType: steer["content-type"], contentEncoding: steer["content-encoding"], bytes, more }, policy.maxBody);
        if (!has && declared && !r.problem) r.problem = { status: 413, reason: "body-too-large" };
        info.body = r.text; views = r.views;
        const refused = bodyGate(r, policy, isBlocking(guard), log, info);
        if (refused) return edgeAnswer(refused);
      }
      const d = await decideViews(guard, info, views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
      logDecision(log, d, info);
      if (!d.respond) {
        for (const k of Object.keys(request.headers || {})) {
          const n = k.toLowerCase();
          if (CLIENT_FORWARDING.includes(n) && !EDGE_UNTOUCHABLE.includes(n)) delete request.headers[k];
        }
        return request;
      }
      return edgeAnswer(d.respond);
    } catch { return request; }   // fail open
  };
}

function edgeAnswer(r) {
  const rh = { "content-type": [{ key: "Content-Type", value: "text/plain" }] };
  for (const [k, v] of Object.entries(r.headers || {})) rh[k.toLowerCase()] = [{ key: k, value: String(v) }];
  return { status: String(r.status), statusDescription: STATUS_TEXT[r.status] || "", headers: rh, body: r.text };
}
