// XDefend on Google Cloud.
//   Cloud Run / GKE / any container: run the front-door proxy container (front/proxy) in front of your app, for any
//   language: see front/README.md and front/gcp/cloudrun-sidecar.example.yaml (the proxy as the ingress container, your app as
//   a sidecar on localhost).
//   Cloud Functions / Cloud Run functions in Node.js: wrap the function with withXDefend(fn). The functions framework
//   hands an Express-style (req, res); req.body is already parsed (and decoded per its charset and Content-Encoding),
//   and the rules read it.
//
// Client IP: the RIGHT-MOST-TRUSTED-HOP rule. Google's front end APPENDS the address it saw to X-Forwarded-For, so the
// right-most entry is the caller and everything to its left was written by the client. The default is trustProxy: 1
// (the right-most entry). Behind an external Application Load Balancer, which appends "<client>, <load balancer>", use
// trustProxy: 2. trustProxy: 0 = the socket address. Never req.ip: the framework turns on Express "trust proxy", which
// makes req.ip the LEFT-most entry, the one the client wrote. Check what your deployment appends, or pass ipOf.
//
// Your function gets the request with every client forwarding header removed (Google's X-Forwarded-Proto kept) and
// X-Forwarded-For / X-Real-IP set to the client IP computed here, so req.ip agrees with the guard.
import { createLiveGuard } from "@xtarwall/xdefend";
import { trapOptionsSync } from "../traps.js";
import { parseMode, parseList, fromForwardedFor, logDecision, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, isBlocking, rewriteForwarding, MAX_BODY } from "../shared.js";

/**
 * @param {(req: any, res: any) => any} fn  your HTTP function
 * @param {{ guard?: any, mode?: "observe"|"block", guardOptions?: object, trustProxy?: number, ipOf?: (req: any) => string | undefined,
 *   inspectBody?: boolean, maxBody?: number, uninspectable?: "refuse"|"pass", oversizeBody?: "refuse"|"pass-binary"|"pass",
 *   log?: false | ((rec: object) => void), env?: Record<string, string | undefined> }} [opts]  env = the XDEFEND_* settings (default
 *   process.env), read once here: trap settings too (front/README.md "Trap settings"; a bad value throws). trustProxy = how many proxies append to X-Forwarded-For in front of the
 *   function, read from the right (default 1: Google's front end)
 */
export function withXDefend(fn, opts = {}) {
  if (typeof fn !== "function") throw new Error("withXDefend: fn must be a function");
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
  const t = opts.trustProxy ?? env.XDEFEND_TRUST_PROXY;
  const hops = t === undefined || t === "" ? 1 : Math.min(Math.max(Number(t) || 0, 0), 10);
  const ipOf = typeof opts.ipOf === "function" ? opts.ipOf
    : (req) => (hops > 0 ? fromForwardedFor(req.headers?.["x-forwarded-for"], hops) : undefined) || req.socket?.remoteAddress;
  return async (req, res) => {
    let d = null, ip, r = null;
    try {
      try { ip = ipOf(req) || undefined; } catch { ip = undefined; }
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers || {}, ip, body: undefined };
      if (policy.inspect) {
        // the framework has read the whole body already: what the function sees is what the rules read
        const raw = Buffer.isBuffer(req.rawBody) ? req.rawBody : Buffer.isBuffer(req.body) ? req.body : typeof req.body === "string" ? Buffer.from(req.body, "utf8") : null;
        if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) {
          info.body = req.body;   // parsed JSON / form: decoded by the framework
          let size = raw ? raw.length : 0;
          if (!raw) { try { size = Buffer.byteLength(JSON.stringify(req.body)); } catch { size = 0; } }
          if (size > policy.maxBody) r = { problem: { status: 413, reason: "body-too-large" }, binary: false };
        } else if (raw && raw.length) {
          r = bodyText({ contentType: info.headers["content-type"], bytes: raw, more: raw.length > policy.maxBody, decoded: true }, policy.maxBody);
          info.body = r.text;
        }
        const refused = bodyGate(r, policy, isBlocking(guard), log, info);
        if (refused) d = { respond: refused };
      }
      if (!d) { d = await decideViews(guard, info, r?.views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY }); logDecision(log, d, info); }
    } catch { d = null; }   // fail open
    if (!d || !d.respond) {
      try { rewriteForwarding(req.headers, ip, ["x-forwarded-proto"]); } catch { /* fail open */ }
      return fn(req, res);
    }
    res.statusCode = d.respond.status;
    res.setHeader("content-type", "text/plain");
    for (const [k, v] of Object.entries(d.respond.headers || {})) res.setHeader(k, v);
    res.end(d.respond.text);
  };
}
