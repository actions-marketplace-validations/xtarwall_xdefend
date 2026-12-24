// XDefend front door on Cloudflare Workers: guard every request, then forward the ones the guard lets through to
// any origin (any language, any host). THIS FILE FORWARDS TRAFFIC (fetch to your origin); the guard it uses has no
// network code.
//
//   wrangler.toml:  main = "worker.js"   [vars] XDEFEND_ORIGIN = "https://origin.example.com"   XDEFEND_MODE = "observe"
//
// With no XDEFEND_ORIGIN, the request is passed on unchanged with fetch(request): on a Worker route in front of your
// own zone, that goes to the zone's origin. The target is always XDEFEND_ORIGIN + the request's path and query, built
// as a string: no request can pick another host.
import { createLiveGuard } from "@xtarwall/xdefend";
import { parseTraps, decoysAsync } from "../traps-core.js";
import { parseMode, parseList, stripHopByHop, logDecision, jsonLog, logPath as logPathOf, bodyPolicy, bodyText, bodyGate, decideViews, readPrefix, isBlocking, safePath, cleanIp, CLIENT_FORWARDING, MAX_BODY } from "../shared.js";

const plainAnswer = (r) => new Response(r.text, { status: r.status, headers: { "content-type": "text/plain", ...(r.headers || {}) } });

/**
 * Body inspection is ON by default, as in every other front-door adapter (XDEFEND_INSPECT_BODY=0 turns it off);
 * XDEFEND_MAX_BODY, XDEFEND_OVERSIZE_BODY and XDEFEND_UNINSPECTABLE work as on the proxy (front/README.md).
 * @param {{ origin?: string, fetch?: typeof fetch, guard?: any, guardOptions?: object, inspectBody?: boolean, maxBody?: number,
 *   uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", log?: false | ((rec: object) => void),
 *   tripwire?: null | { markers: string[], maxScan?: number, onTimeout?: "open"|"closed" } }} [opts]
 */
export function createOriginWorker(opts = {}) {
  let wrapped = null;
  const f = opts.fetch || ((...a) => fetch(...a));
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  async function build(env) {
    const originRaw = opts.origin ?? env?.XDEFEND_ORIGIN;
    const origin = originRaw ? parseOrigin(originRaw) : null;
    // trap settings from the Worker's vars / secrets, checked once (the first request; a bad value fails every request
    // with the message, never quietly runs unprotected). No *_FILE here (no file system); canary keys hashed with Web
    // Crypto. Honey records and strict uploads are refused by name; the response tripwire is the library's own scan.
    const traps = opts.guard ? null : parseTraps(env || {}, { front: "worker" });
    const decoys = traps ? await decoysAsync(traps.decoys) : undefined;
    const guard = opts.guard || createLiveGuard({
      mode: parseMode(env?.XDEFEND_MODE, (m) => console.warn(m)),
      disable: parseList(env?.XDEFEND_DISABLE),
      hints: false,
      ...traps.guardOptions,
      ...(decoys ? { decoys } : {}),
      ...(opts.guardOptions || {}),
    });
    // RESPONSE TRIPWIRE: the library's Worker scan (guard.worker: maxScan, the 1 s bound, onTimeout) on a second guard
    // with no rules, no rate limit and no decoys, wrapped around the forward only (as the proxy does with express()).
    // Two of them, block and observe, picked per request by the main guard's mode (a console can switch it at any time).
    // The origin is asked for the whole, uncompressed response (no Range / If-Range, Accept-Encoding: identity); a 206
    // anyway is refused 502 in block mode and logged in observe mode. As on the proxy, identity was asked for, so ANY
    // other Content-Encoding (gzip, br, ... included) is treated as unscannable, and so is text/event-stream (the
    // library's Worker scan passes SSE through unread; no live scan here yet): either is logged, and refused 502 in
    // block mode with onTimeout "closed" (reason content_encoding or sse). Never silent.
    let tripped = null;
    const tripLog = (action, reason, status, request) => {
      if (!log) return;
      try { log({ t: new Date().toISOString(), xdefend: action, rule: "response.tripwire", reason, status, method: String(request.method || "").slice(0, 16), path: logPathOf(request.url), ip: cleanIp(request.headers.get("cf-connecting-ip")) ?? null, markers: 0 }); } catch { /* fail open */ }
    };
    // the markers come from the vars, or in code as opts.tripwire (with opts.guard, as createProxy takes them)
    const tripCfg = traps?.tripwire ?? (opts.tripwire && Array.isArray(opts.tripwire.markers) && opts.tripwire.markers.length ? opts.tripwire : null);
    if (tripCfg) {
      const { markers, maxScan, onTimeout } = tripCfg;
      const tripFor = (mode) => createLiveGuard({ mode, rules: [], rateLimit: false, inspectBody: false, hints: false,
        responseTripwire: { markers, maxScan, onTimeout },
        onEvent: (ev) => {
          if (!log || ev?.type !== "response_tripwire") return;
          const action = ev.action === "blocked" ? "blocked" : ev.action === "observed" ? "observed" : "not_scannable";
          try { log({ t: new Date().toISOString(), xdefend: action, rule: "response.tripwire", ...(ev.reason ? { reason: ev.reason } : {}), status: action === "blocked" ? 403 : null, method: String(ev.method || "").slice(0, 16), path: ev.path, ip: ev.ip ?? null, markers: Number(ev.ref) || 0 }); } catch { /* fail open */ }
        } }).worker((request) => tripForward(request, mode === "block"));
      const tripForward = async (request, blocking) => {
        const r = await forward(request, new URL(request.url));
        const refuse = (reason) => { tripLog("blocked", reason, 502, request); try { r.body?.cancel().catch(() => {}); } catch { /* ignore */ } return plainAnswer({ status: 502, text: "Bad Gateway" }); };
        if (r.status === 206) { if (blocking) return refuse("partial_content"); tripLog("observed", "partial_content", null, request); }
        const cenc = String(r.headers.get("content-encoding") || "").trim().toLowerCase();
        const cannot = cenc && cenc !== "identity" ? "content_encoding"
          : /^text\/event-stream\b/i.test(r.headers.get("content-type") || "") ? "sse" : null;
        if (cannot) {
          if (blocking && onTimeout === "closed") return refuse(cannot);
          tripLog("not_scannable", cannot, null, request);
        }
        return r;
      };
      const both = { block: tripFor("block"), observe: tripFor("observe") };
      tripped = (request, env2, ctx) => (isBlocking(guard) ? both.block : both.observe)(request, env2, ctx);
    }
    const policy = bodyPolicy({ ...opts, maxBody: opts.maxBody ?? opts.guardOptions?.maxBody }, env || {});
    /** what the origin gets: hop-by-hop and EVERY client forwarding header dropped; X-Forwarded-For / X-Real-IP only
     *  from cf-connecting-ip (set by Cloudflare, a client cannot write it), neither when it is missing */
    const originHeaders = (request, u) => {
      const plain = {};
      request.headers.forEach((v, k) => { plain[k] = v; });
      const h = stripHopByHop(plain);
      for (const n of CLIENT_FORWARDING) delete h[n];
      delete h.host;
      const headers = new Headers();
      for (const [k, v] of Object.entries(h)) headers.set(k, v);
      const ip = cleanIp(request.headers.get("cf-connecting-ip"));
      if (ip) { headers.set("x-forwarded-for", ip); headers.set("x-real-ip", ip); }
      headers.set("x-forwarded-host", u.host);
      headers.set("x-forwarded-proto", u.protocol.replace(":", ""));
      if (tripCfg) {   // the tripwire reads the whole, plain response: a slice could cut a marker in two or skip it
        headers.delete("range"); headers.delete("if-range");
        headers.set("accept-encoding", "identity");
      }
      return headers;
    };
    const forward = (request, u) => {
      const headers = originHeaders(request, u);
      if (!origin) return f(new Request(request, { headers }));   // the zone's origin; client forwarding headers dropped too
      const target = origin.href + u.pathname + u.search;   // string concatenation: the origin's host, always
      const hasBody = request.method !== "GET" && request.method !== "HEAD";
      return f(new Request(target, { method: request.method, headers, body: hasBody ? request.body : undefined, redirect: "manual", ...(hasBody ? { duplex: "half" } : {}) }));
    };
    // the same steps as guard.worker(), with one log line per match
    return async (request, _env, ctx) => {
      const u = new URL(request.url);
      if (!safePath(u.pathname)) return plainAnswer({ status: 400, text: "Bad Request" });
      let d = null;
      try {
        const info = { method: request.method, url: request.url, headers: request.headers, ip: cleanIp(request.headers.get("cf-connecting-ip")), asn: request.cf?.asn, country: request.cf?.country };
        let r = null;
        if (policy.inspect && request.body) {
          try {
            const { bytes, more } = await readPrefix(request.clone().body, policy.maxBody);
            r = bodyText({ contentType: request.headers.get("content-type"), contentEncoding: request.headers.get("content-encoding"), bytes, more }, policy.maxBody);
          } catch { /* fail open: the body stream broke */ }
          if (r) {
            info.body = r.text;
            const refused = bodyGate(r, policy, isBlocking(guard), log, info);
            if (refused) return plainAnswer(refused);
          }
        }
        d = await decideViews(guard, info, r?.views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
        logDecision(log, d, info);
        if (d.tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(d.tasks));
      } catch { d = null; }
      if (!d || !d.respond) return tripped ? tripped(request, _env, ctx) : forward(request, u);
      return plainAnswer(d.respond);
    };
  }
  return {
    async fetch(request, env, ctx) {
      wrapped ??= build(env);
      return (await wrapped)(request, env, ctx);
    },
  };
}

/** the origin as "scheme://host[:port][/base]" with no trailing '/', query, fragment or credentials */
export function parseOrigin(v) {
  let u;
  try { u = new URL(String(v)); } catch { throw new Error(`xdefend: XDEFEND_ORIGIN must be an absolute http(s) URL (got "${v}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_ORIGIN must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_ORIGIN takes no credentials, query or fragment");
  return { href: `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}` };
}

export default createOriginWorker();
