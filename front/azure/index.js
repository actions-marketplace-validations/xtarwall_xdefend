// XDefend on Azure.
//   App Service / Container Apps / AKS / any container: run the front-door proxy container (front/proxy) in front of
//   your app, for any language: see front/README.md and front/azure/containerapp.example.yaml.
//   Azure Functions in Node.js: wrap an HTTP-trigger handler with withXDefend(handler). Both programming models work:
//   v4 (handler(request, context), request fetch-like) and v3 (handler(context, req), answer in context.res).
//
// Client IP: Azure's front end appends the caller to X-Forwarded-For as "ip:port"; the default reads the RIGHT-most
// entry and drops the port. Check it on your plan, or pass ipOf.
//
// Bodies: every body is read (any method, any Content-Type), the first maxBody bytes only (a clone; the handler still
// reads the whole body). Block mode refuses what the rules cannot fully read (413/415/400) unless you opted out: the
// same rules as every front-door adapter (front/README.md). Your handler gets the request with every client forwarding
// header removed (Azure's X-Forwarded-Proto kept) and X-Forwarded-For / X-Real-IP set to the client IP computed here.
import { createLiveGuard } from "@xtarwall/xdefend";
import { trapOptionsSync } from "../traps.js";
import { parseMode, parseList, fromForwardedFor, logDecision, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, isBlocking, readPrefix, rewriteForwarding, MAX_BODY } from "../shared.js";

const headerOf = (headers, name) => (typeof headers?.get === "function" ? headers.get(name) : headers?.[name] ?? headers?.[name.toLowerCase()]) ?? undefined;

/**
 * @param {Function} handler  your HTTP-trigger handler
 * @param {{ guard?: any, mode?: "observe"|"block", guardOptions?: object, ipOf?: (headers: any) => string | undefined, inspectBody?: boolean,
 *   maxBody?: number, uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass", log?: false | ((rec: object) => void),
 *   env?: Record<string, string | undefined> }} [opts]  env = the XDEFEND_* settings (default process.env), trap settings
 *   included (front/README.md "Trap settings"; a bad value throws)
 */
export function withXDefend(handler, opts = {}) {
  if (typeof handler !== "function") throw new Error("withXDefend: handler must be a function");
  const env = opts.env ?? process.env;
  // trap settings (decoy routes, canary keys, block seconds, repeat limits) from env, checked once at cold start; the
  // tripwire, honey records and strict uploads are refused here by name (this wrapper never sees the response)
  const guard = opts.guard || createLiveGuard({
    mode: parseMode(opts.mode ?? env.XDEFEND_MODE, (m) => console.warn(m)),
    disable: parseList(env.XDEFEND_DISABLE),
    hints: false,
    ...trapOptionsSync(env, "function").guardOptions,
    ...(opts.guardOptions || {}),
  });
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  const policy = bodyPolicy(opts, env);
  const ipOf = typeof opts.ipOf === "function" ? opts.ipOf : (headers) => fromForwardedFor(headerOf(headers, "x-forwarded-for"), 1);

  /** bodyFn() = { bytes, more } (the first maxBody + 1 bytes) or { parsed } or undefined */
  async function decide(method, url, headers, bodyFn) {
    try {
      let ip; try { ip = ipOf(headers) || undefined; } catch { ip = undefined; }
      const info = { method, url, headers, ip, body: undefined };
      let r = null;
      if (policy.inspect) {
        let b; try { b = await bodyFn(); } catch { b = undefined; }   // fail open: the body stream broke
        if (b?.bytes) {
          r = bodyText({ contentType: headerOf(headers, "content-type"), contentEncoding: headerOf(headers, "content-encoding"), bytes: b.bytes, more: b.more }, policy.maxBody);
          info.body = r.text;
        } else if (b?.parsed && typeof b.parsed === "object") info.body = b.parsed;
        const refused = bodyGate(r, policy, isBlocking(guard), log, info);
        if (refused) return { d: { respond: refused }, ip };
      }
      const d = await decideViews(guard, info, r?.views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
      logDecision(log, d, info);
      return { d, ip };
    } catch { return null; }
  }
  const bytesOf = (raw) => { const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), "utf8"); return { bytes, more: bytes.length > policy.maxBody }; };

  return async (a, b) => {
    // v4: (request, context), request.headers is a Headers
    if (a && typeof a.headers?.get === "function" && typeof a.method === "string") {
      const request = a;
      const x = await decide(request.method, request.url, request.headers, async () => {
        const c = typeof request.clone === "function" ? request.clone() : null;
        return c && c.body ? readPrefix(c.body, policy.maxBody) : undefined;
      });
      if (!x || !x.d.respond) { if (x) { try { rewriteForwarding(request.headers, x.ip, ["x-forwarded-proto"]); } catch { /* read-only headers: left as they are */ } } return handler(a, b); }
      const d = x.d;
      return { status: d.respond.status, headers: { "content-type": "text/plain", ...(d.respond.headers || {}) }, body: d.respond.text };
    }
    // v3: (context, req), answer through context.res
    const context = a, req = b;
    if (!req || typeof req.method !== "string") return handler(a, b);
    const x = await decide(req.method, req.originalUrl || req.url, req.headers || {}, async () => {
      if (typeof req.rawBody === "string" || Buffer.isBuffer(req.rawBody)) return req.rawBody.length ? bytesOf(req.rawBody) : undefined;
      if (typeof req.body === "string" || Buffer.isBuffer(req.body)) return req.body.length ? bytesOf(req.body) : undefined;
      return req.body && typeof req.body === "object" ? { parsed: req.body } : undefined;
    });
    if (!x || !x.d.respond) { if (x && req.headers) { try { rewriteForwarding(req.headers, x.ip, ["x-forwarded-proto"]); } catch { /* fail open */ } } return handler(a, b); }
    const d = x.d;
    context.res = { status: d.respond.status, headers: { "content-type": "text/plain", ...(d.respond.headers || {}) }, body: d.respond.text };
    return context.res;
  };
}
