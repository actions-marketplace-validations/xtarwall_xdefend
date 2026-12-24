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
import { parseMode, parseList, stripHopByHop, logDecision, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, readPrefix, isBlocking, safePath, cleanIp, CLIENT_FORWARDING, MAX_BODY } from "../shared.js";

const plainAnswer = (r) => new Response(r.text, { status: r.status, headers: { "content-type": "text/plain", ...(r.headers || {}) } });

/**
 * Body inspection is ON by default, as in every other front-door adapter (XDEFEND_INSPECT_BODY=0 turns it off);
 * XDEFEND_MAX_BODY, XDEFEND_OVERSIZE_BODY and XDEFEND_UNINSPECTABLE work as on the proxy (front/README.md).
 * @param {{ origin?: string, fetch?: typeof fetch, guard?: any, guardOptions?: object, inspectBody?: boolean, maxBody?: number,
 *   uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", log?: false | ((rec: object) => void) }} [opts]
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
    let tripped = null;
    if (traps?.tripwire) {
      const { markers, maxScan, onTimeout } = traps.tripwire;
      const tripGuard = createLiveGuard({ mode: isBlocking(guard) ? "block" : "observe", rules: [], rateLimit: false, inspectBody: false, hints: false,
        responseTripwire: { markers, maxScan, onTimeout },
        onEvent: (ev) => {
          if (!log || ev?.type !== "response_tripwire") return;
          const action = ev.action === "blocked" ? "blocked" : ev.action === "observed" ? "observed" : "not_scannable";
          try { log({ t: new Date().toISOString(), xdefend: action, rule: "response.tripwire", ...(ev.reason ? { reason: ev.reason } : {}), status: action === "blocked" ? 403 : null, method: String(ev.method || "").slice(0, 16), path: ev.path, ip: ev.ip ?? null, markers: Number(ev.ref) || 0 }); } catch { /* fail open */ }
        } });
      tripped = tripGuard.worker((request) => forward(request, new URL(request.url)));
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
