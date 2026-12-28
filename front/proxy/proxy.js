// XDefend front door: a small reverse proxy that runs every request through the XDefend guard and forwards the ones it
// lets through to your app (any language, any framework). Node 20+, no dependencies, node:http / node:https only.
//
// THIS FILE FORWARDS TRAFFIC: it is a proxy, so it opens connections to the one upstream you configure, and to
// nothing else. The guard it uses (guard.js + rules.js) still has no network code; the forwarding lives here, in
// front/, apart from the library files.
//
// What it does per request:
//   - the health path (default /__xdefend/health) is answered here and never forwarded;
//   - a request target that is not a path (absolute-form "http://other/", CONNECT, "*") is answered 400: the upstream
//     is fixed at start and no request can pick another one;
//   - a path with a '.' or '..' segment (however encoded) is answered 400: no request leaves the upstream's base path;
//   - every body (any method, any Content-Type) has its first maxBody bytes (64 KB) read for the rules, however it is
//     framed; in block mode a body the rules cannot fully read (longer than maxBody, compressed, an unknown charset,
//     two Content-Types) is refused 413/415/400 unless you opted out (see shared.js bodyText and front/README.md);
//   - observe mode (default): a match is logged (one JSON line) and the request goes through; block mode: a match is
//     answered 403 here and never reaches your app; a source that keeps matching gets 429 (the guard's rate limit);
//   - forwarded requests and responses stream both ways; hop-by-hop headers are dropped in both directions;
//     only a WebSocket upgrade (GET, Upgrade: websocket) is checked and tunnelled, and only when the upstream's 101
//     names websocket too; any other Upgrade (h2c, ...) is answered 400;
//   - the client IP is the socket peer unless you set trustProxy; every client-written forwarding header is dropped,
//     always, and X-Forwarded-For / X-Real-IP are rebuilt from the IP computed here;
//   - trap settings (front/traps.js, all off unless set): decoy routes and canary keys (guardOptions.decoys), the
//     source block and repeat-source limits, strict uploads (a body the rules could not fully read, whatever its
//     Content-Type, is marked info.unscanned), honey records (the upstream names a served honey record in one response header, which is
//     stripped here), and the response tripwire (the upstream's response is scanned by the library's own tripwire,
//     through a second guard with no rules; upstream responses are then asked for uncompressed).
//   - agent honeytokens (front/proxy/honeytokens.js, off unless opts.honeytokens.secret is set): a request carrying a
//     fake AI-model API key minted under your secret, in any header or the target, is answered 401 (the vendor's bad-key
//     answer), never forwarded, and logged as one "decoy_hit" line with the caller's fingerprint (never the key).
import http from "node:http";
import https from "node:https";
import { createLiveGuard } from "@xtarwall/xdefend";
import { createHoneytokens, fingerprint, honeytokenAnswer } from "./honeytokens.js";
import { stripHopByHop, fromForwardedFor, cleanIp, CLIENT_FORWARDING, logDecision, logPath, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, isBlocking, safePath, trustedChain, unscannedBody, MAX_BODY } from "../shared.js";

const DEFAULT_HEALTH = "/__xdefend/health";
const TRIP_MAX_SCAN = 65_536;          // the library's responseTripwire.maxScan default
const TRIP_SCAN_TIMEOUT_MS = 1000;     // the library's Worker scan bound: a liveness bound, not a per-request budget

/** the library's tripScan (guard.js), on the bytes the proxy held: the first `cap` bytes decoded as UTF-8 (non-fatal),
 *  one includes() per marker; true on any marker */
function tripScanHeld(chunks, cap, markers) {
  try {
    const dec = new TextDecoder("utf-8", { fatal: false });
    let total = 0, text = "";
    for (const c of chunks) {
      if (total >= cap) break;
      const b = total + c.length <= cap ? c : c.subarray(0, cap - total);
      text += dec.decode(b, { stream: true }); total += b.length;
    }
    text += dec.decode();
    return markers.some((m) => text.includes(m));
  } catch { return false; }
}

/** each marker's bytes in every Unicode encoding a body can carry it in: UTF-8, UTF-16LE/BE, UTF-32LE/BE. Matched as
 *  bytes, so a UTF-16/32 body is scanned whatever its label or BOM says (Node's TextDecoder has no UTF-32) */
function markerPatterns(m) {
  const le16 = Buffer.from(m, "utf16le"), be16 = Buffer.from(le16).swap16();
  const cps = [...m].map((c) => c.codePointAt(0));
  const le32 = Buffer.alloc(cps.length * 4), be32 = Buffer.alloc(cps.length * 4);
  cps.forEach((cp, i) => { le32.writeUInt32LE(cp, i * 4); be32.writeUInt32BE(cp, i * 4); });
  return [Buffer.from(m, "utf8"), le16, be16, le32, be32];
}

/** the response's declared charset: "plain" (none, UTF-8, ASCII), "wide" (UTF-16/32: the byte patterns cover it),
 *  "decode" (another charset TextDecoder reads: the held bytes are also decoded with it) or "unknown" (cannot scan) */
export function charsetPlan(ctype) {
  const m = /;\s*charset\s*=\s*"?([^";,\s]+)"?/i.exec(String(ctype ?? ""));
  if (!m) return { kind: "plain" };
  const label = m[1].toLowerCase();
  if (/^(?:utf-?8|us-ascii|ascii)$/.test(label)) return { kind: "plain" };
  if (/^(?:utf-?16|utf-?32|ucs-?2|ucs-?4)(?:-?[lb]e)?$/.test(label)) return { kind: "wide" };
  try { const d = new TextDecoder(label); return d.encoding === "replacement" ? { kind: "unknown" } : d.encoding === "utf-8" ? { kind: "plain" } : { kind: "decode", encoding: d.encoding }; } catch { return { kind: "unknown" }; }
}

/** how many markers the first `cap` held bytes carry, in any encoding: the byte patterns, and for a "decode" charset
 *  the text decoded with it (union). Never throws (0). */
function heldCount(chunks, cap, hold, cs) {
  try {
    const buf = Buffer.concat(chunks).subarray(0, cap);
    let text = null;
    if (cs && cs.kind === "decode") { try { text = new TextDecoder(cs.encoding).decode(buf); } catch { text = null; } }
    return hold.markers.filter((m, i) => hold.patterns[i].some((p) => buf.indexOf(p) >= 0) || (text !== null && text.includes(m))).length;
  } catch { return 0; }
}

/**
 * @param {{ upstream: string, mode?: "observe"|"block", guard?: any, guardOptions?: object, trustProxy?: null | { hops?: number, header?: string },
 *   preserveHost?: boolean, trustForwardedHost?: boolean, inspectBody?: boolean, maxBody?: number, uninspectable?: "refuse"|"pass",
 *   oversizeBody?: "refuse"|"pass-binary"|"pass", healthPath?: string, timeoutMs?: number, bodyPeekMs?: number, tunnelIdleMs?: number,
 *   maxConnections?: number, log?: false | ((rec: object) => void), onError?: (e: unknown) => void,
 *   tripwire?: null | { markers: string[], maxScan?: number, onTimeout?: "open"|"closed", scanTimeoutMs?: number }, honey?: null | { header: string },
 *   honeytokens?: null | { secret: string, previous?: string[], ja4Header?: string } }} opts
 */
export function createProxy(opts = {}) {
  const up = parseUpstream(opts.upstream);
  const onError = typeof opts.onError === "function" ? opts.onError : () => {};
  const policy = bodyPolicy(opts);
  const maxBody = policy.maxBody;
  const guard = opts.guard || createLiveGuard({ mode: opts.mode === "block" ? "block" : "observe", maxBody: MAX_BODY, onError, hints: false, ...(opts.guardOptions || {}) });
  const trust = opts.trustProxy || null;
  const preserveHost = opts.preserveHost === true;
  const trustFwdHost = !!trust && opts.trustForwardedHost === true;   // the client's X-Forwarded-Host/Proto: only on this opt-in
  const tunnelIdleMs = Number(opts.tunnelIdleMs) > 0 ? Number(opts.tunnelIdleMs) : 300_000;
  const healthPath = opts.healthPath || DEFAULT_HEALTH;
  const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 60_000;
  const bodyPeekMs = Number(opts.bodyPeekMs) > 0 ? Number(opts.bodyPeekMs) : 10_000;
  const log = opts.log === false ? null : typeof opts.log === "function" ? opts.log : jsonLog;
  const mod = up.protocol === "https:" ? https : http;
  const agent = new mod.Agent({ keepAlive: true });
  const strict = guard.strictUploads === true;   // strict uploads: mark a body the rules could not fully read, whatever its label (onRequest)
  // AGENT HONEYTOKENS: off unless a secret is given (a short secret throws here, at start)
  const htok = opts.honeytokens && opts.honeytokens.secret ? createHoneytokens(opts.honeytokens) : null;
  const ja4Header = htok && typeof opts.honeytokens.ja4Header === "string" && opts.honeytokens.ja4Header ? opts.honeytokens.ja4Header.toLowerCase() : null;
  const conns = new WeakMap();   // socket -> { at, n }: connection age and request count for a honeytoken fingerprint
  const honeyHeader = opts.honey && typeof opts.honey.header === "string" ? opts.honey.header.toLowerCase() : null;
  // RESPONSE TRIPWIRE. Block mode: the library's own scan (guard.js wrapResponse, reached through express()), on a
  // second guard that has no rules, no rate limit and no decoys, so it never answers a request itself: it only wraps the
  // response. Observe mode: the proxy's own scan of the first maxScan bytes (observeScan), logged at a full window, the
  // end or an abort. The mode is the main guard's, read ONCE per request (a console can switch it at any time), so the
  // tripwire never acts in a mode the proxy is not in. Events are logged as one line each, with the number of markers
  // found and never a marker or a byte of the body. Markers are matched in UTF-8, UTF-16 and UTF-32 (markerPatterns).
  let tripMw = null, tripHold = null;
  if (opts.tripwire && Array.isArray(opts.tripwire.markers) && opts.tripwire.markers.length) {
    // BLOCK-MODE HOLD (forward): the proxy holds the upstream response until it has maxScan bytes, ends, or the scan
    // time bound passes (default 1000 ms from the response headers, a TOTAL bound like the Worker's, so a trickle cannot
    // keep resetting it). On the bound the held bytes are scanned first (a marker there is a normal hit, refused by the
    // library); clean bytes are then delivered and the rest streams unscanned (onTimeout "open", the default) or the
    // response is refused 403 (onTimeout "closed"). Either way one log line, reason "scan_timeout".
    const onTimeout = opts.tripwire.onTimeout === "closed" ? "closed" : "open";
    if (opts.tripwire.onTimeout !== undefined && opts.tripwire.onTimeout !== null && opts.tripwire.onTimeout !== "open" && opts.tripwire.onTimeout !== "closed") throw new Error("xdefend: tripwire.onTimeout must be \"open\" or \"closed\"");
    const markers = [...new Set(opts.tripwire.markers.map(String))];
    const patterns = markers.map(markerPatterns);
    tripHold = { markers, patterns, flat: patterns.flat(), longest: Math.max(...patterns.flat().map((b) => b.length)), longestUtf8: Math.max(...patterns.map((p) => p[0].length)), maxScan: Number(opts.tripwire.maxScan) > 0 ? Number(opts.tripwire.maxScan) : TRIP_MAX_SCAN,
      onTimeout, ms: Number(opts.tripwire.scanTimeoutMs) > 0 ? Number(opts.tripwire.scanTimeoutMs) : TRIP_SCAN_TIMEOUT_MS };
    const tripGuard = createLiveGuard({ mode: "block", rules: [], rateLimit: false, inspectBody: false, hints: false, onError,
      responseTripwire: { markers: opts.tripwire.markers, ...(opts.tripwire.maxScan ? { maxScan: opts.tripwire.maxScan } : {}) },
      onEvent: (ev) => {
        if (!log || ev?.type !== "response_tripwire") return;
        const action = ev.action === "blocked" ? "blocked" : ev.action === "observed" ? "observed" : "not_scannable";
        try { log({ t: new Date().toISOString(), xdefend: action, rule: "response.tripwire", status: action === "blocked" ? 403 : null, method: String(ev.method || "").slice(0, 16), path: ev.path, ip: ev.ip ?? null, markers: Number(ev.ref) || 0 }); } catch { /* fail open */ }
      } });
    tripMw = tripGuard.express();
  }

  /** the client address the guard keys on */
  function clientIp(req) {
    const peer = cleanIp(req.socket?.remoteAddress) || req.socket?.remoteAddress;
    if (!trust) return peer;
    if (trust.header) { const v = req.headers[trust.header]; return cleanIp(Array.isArray(v) ? v[0] : v) || peer; }
    return fromForwardedFor(req.headers["x-forwarded-for"], trust.hops) || peer;
  }

  /** the headers sent upstream: hop-by-hop dropped; EVERY client forwarding header dropped, whatever trustProxy says;
   *  X-Forwarded-For = the trusted end of the chain + the peer; X-Real-IP = the computed client IP */
  function upstreamHeaders(req, ip) {
    const h = stripHopByHop(req.headers);
    const peer = cleanIp(req.socket?.remoteAddress) || req.socket?.remoteAddress || "";
    const last = (v) => String(Array.isArray(v) ? v[v.length - 1] : v ?? "").split(",").pop().trim();
    const fHost = trustFwdHost ? last(req.headers["x-forwarded-host"]) : "";
    const fProto = trustFwdHost ? last(req.headers["x-forwarded-proto"]).toLowerCase() : "";
    const chain = trust?.hops ? trustedChain(req.headers["x-forwarded-for"], trust.hops) : trust?.header && ip && ip !== peer ? [ip] : [];
    for (const n of CLIENT_FORWARDING) delete h[n];
    delete h["http2-settings"];
    if (trust?.header) delete h[trust.header];
    if (honeyHeader) delete h[honeyHeader];        // a client can never name a honey record
    if (tripMw) {
      h["accept-encoding"] = "identity";  // the tripwire reads plaintext only: ask the upstream for it
      delete h.range; delete h["if-range"];   // and the whole response: a slice could cut a marker in two or skip it
    }
    h["x-forwarded-for"] = [...chain, peer].filter(Boolean).join(", ");
    h["x-real-ip"] = ip || peer;
    h["x-forwarded-host"] = (/^[a-z0-9.-]+(?::\d{1,5})?$|^\[[0-9a-f:.]+\](?::\d{1,5})?$/i.test(fHost) ? fHost : "") || req.headers.host || up.host;
    h["x-forwarded-proto"] = fProto === "http" || fProto === "https" ? fProto : req.socket?.encrypted ? "https" : "http";
    h.host = preserveHost && req.headers.host ? req.headers.host : up.host;
    return h;
  }

  function answer(res, r, extra = {}) {
    if (res.headersSent) { res.destroy(); return; }
    res.writeHead(r.status, { "content-type": "text/plain", ...(r.headers || {}), ...extra });
    res.end(r.text);
  }

  /** AGENT HONEYTOKENS, shared by onRequest and onUpgrade, run before anything is forwarded: a minted fake AI-model key
   *  in a header or the target is found, fingerprinted and logged as one decoy_hit line; the caller answers it as the
   *  vendor answers a bad key. Returns the hit or null (feature off, no key, or an error: fails open). */
  function honeytokenHit(req, target, ip) {
    if (!htok) return null;
    let hit = null;
    try { hit = htok.scan(req.headers, target); } catch (e) { onError(e); return null; }   // fail open
    if (!hit) return null;
    const c = conns.get(req.socket);
    let fp = null;
    try { fp = fingerprint(req, { receivedAt: Date.now(), connectedAt: c?.at, requestsOnConnection: c?.n, ja4Header, check: htok.check }); } catch (e) { onError(e); }
    if (log) { try { log({ t: new Date().toISOString(), xdefend: "decoy_hit", trap: "honeytoken", token: { kind: hit.kind, id: hit.id, where: hit.where }, status: 401, method: String(req.method || "GET").slice(0, 16), path: logPath(target), ip: ip ?? null, fingerprint: fp }); } catch { /* never break a request */ } }
    return hit;
  }

  async function onRequest(req, res) {
    try {
      const target = req.url || "";
      if ((req.method === "GET" || req.method === "HEAD") && target === healthPath) {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(req.method === "HEAD" ? undefined : JSON.stringify({ ok: true, mode: guard.mode() }));
        return;
      }
      if (req.method === "CONNECT" || !target.startsWith("/") || !safePath(target)) { answer(res, { status: 400, text: "Bad Request" }, { connection: "close" }); return; }
      const ip = clientIp(req);
      const hit = honeytokenHit(req, target, ip);
      if (hit) { answer(res, honeytokenAnswer(hit.kind), hasBody(req) ? { connection: "close" } : {}); return; }
      const info = { method: req.method, url: target, headers: req.headers, ip, body: undefined };
      let peek = null, views;
      // every body is read (GET too, any Content-Type): the client never decides whether the rules see it
      if (policy.inspect && hasBody(req)) {
        peek = await peekBody(req, maxBody, bodyPeekMs);
        if (peek.error) { answer(res, peek.timeout ? { status: 408, text: "Request Timeout" } : { status: 400, text: "Bad Request" }, { connection: "close" }); return; }
        const bytes = Buffer.concat(peek.chunks);
        const r = bodyText({ contentType: req.headers["content-type"], contentEncoding: req.headers["content-encoding"], bytes, more: bytes.length > maxBody }, maxBody);
        info.body = r.text; views = r.views;
        // strict uploads: a body the rules could not fully read (longer than maxBody, compressed, or bytes that are not
        // clean text in the declared charset), WHATEVER its Content-Type, is "unscanned": the guard refuses it in block
        // mode and reports it in observe mode (body.unscanned). The client's label never exempts a body.
        if (strict && unscannedBody(r, bytes, !peek.ended, maxBody)) info.unscanned = true;
        const refused = bodyGate(r, policy, isBlocking(guard), log, info);
        if (refused) { answer(res, refused, { connection: "close" }); return; }
      }
      const d = await decideViews(guard, info, views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
      logDecision(log, d, info);
      // an unread body is never forwarded: close the connection after the answer rather than read it
      const bodyLeft = peek ? !peek.ended : Number(req.headers["content-length"] || 0) > 0 || !!req.headers["transfer-encoding"];
      if (d.respond) { answer(res, d.respond, bodyLeft ? { connection: "close" } : {}); return; }
      const tripBlock = !!tripHold && isBlocking(guard);   // the tripwire's mode for this request, read once
      if (tripBlock) tripMw({ method: req.method, url: target, originalUrl: target, headers: req.headers, ip, socket: req.socket }, res, () => forward(req, res, ip, peek, true));
      else forward(req, res, ip, peek, false);
    } catch (e) { onError(e); if (!res.headersSent) answer(res, { status: 502, text: "Bad Gateway" }); else res.destroy(); }
  }

  function forward(req, res, ip, peek, tripBlock) {
    const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + req.url,
      headers: upstreamHeaders(req, ip), agent, servername: up.servername });
    let done = false;
    const fail = (status, text) => { if (done) return; done = true; if (!res.headersSent) answer(res, { status, text }); else res.destroy(); };
    upReq.setTimeout(timeoutMs, () => { upReq.destroy(); fail(504, "Gateway Timeout"); });
    upReq.on("error", (e) => { onError(e); fail(502, "Bad Gateway"); });
    upReq.on("response", (ur) => {
      // honey records first: the header is stripped and a named record counts as read whatever happens to the answer
      const outHeaders = stripHopByHop(ur.headers);
      if (honeyHeader) { const v = outHeaders[honeyHeader]; delete outHeaders[honeyHeader]; if (v !== undefined) honeyRead(v, ip, req); }
      // the tripwire asked for the whole response (no Range): a 206 slice anyway cannot be scanned as a whole. Block mode
      // refuses it (502, the upstream connection destroyed, never drained); observe mode delivers it and logs one line.
      const refuseUp = (status) => { done = true; ur.on("error", () => {}); upReq.destroy(); answer(res, { status, text: status === 403 ? "Forbidden" : "Bad Gateway" }); };
      if (tripHold && ur.statusCode === 206) {
        tripLog(tripBlock ? "blocked" : "observed", "partial_content", tripBlock ? 502 : null, req, ip);
        if (tripBlock) { refuseUp(502); return; }
      }
      // the response finished before the upstream's did (the tripwire refused it 403 at maxScan and swallows the rest):
      // drop the upstream connection rather than read an endless or huge body to its end
      res.once("finish", () => { if (!ur.readableEnded) { done = true; ur.on("error", () => {}); ur.unpipe(res); upReq.destroy(); } });
      ur.on("error", (e) => { if (done) return; onError(e); res.destroy(); });   // done: answered here (hold() refused it), the destroy is ours
      ur.on("end", () => { done = true; });
      const ctype = String(outHeaders["content-type"] ?? "");
      const cenc = String(outHeaders["content-encoding"] ?? "").trim().toLowerCase();
      if (tripHold) {
        const encoded = !!cenc && cenc !== "identity", sse = /^text\/event-stream\b/i.test(ctype), cs = charsetPlan(ctype);
        if (tripBlock) {
          // a response the scan cannot read (content-encoded although identity was asked for, an unknown charset) or one
          // it does not hold (SSE): onTimeout "closed" refuses it 502 with one line; "open" delivers it and says so
          const cannot = encoded ? "content_encoding" : sse ? "sse" : cs.kind === "unknown" ? "charset" : null;
          if (cannot && tripHold.onTimeout === "closed") { tripLog("blocked", cannot, 502, req, ip); refuseUp(502); return; }
          if (cannot === "charset") tripLog("not_scannable", "charset", null, req, ip);
          // SSE: never held (each event goes out as it comes), but still scanned live up to maxScan
          if (sse && !encoded) { res.writeHead(ur.statusCode || 502, ur.statusMessage, outHeaders); if (typeof res.flushHeaders === "function") res.flushHeaders(); liveScan(req, res, ip, ur, upReq, () => { done = true; }, Buffer.alloc(0), 0, cs, true); return; }
          // the proxy holds what the library's block-mode wrapper would buffer: see tripHold
          if (!encoded) { hold(req, res, ip, ur, outHeaders, upReq, () => { done = true; }, cs); return; }
        } else {
          res.writeHead(ur.statusCode || 502, ur.statusMessage, outHeaders);
          observeScan(req, res, ip, ur, cs, encoded);
          ur.pipe(res);
          return;
        }
      }
      res.writeHead(ur.statusCode || 502, ur.statusMessage, outHeaders);
      ur.pipe(res);
    });
    res.on("close", () => { if (!res.writableFinished) { done = true; upReq.destroy(); } });   // the client left: not an upstream error
    req.on("error", () => upReq.destroy());
    if (peek) {
      for (const c of peek.chunks) upReq.write(c);
      if (peek.ended) upReq.end(); else req.pipe(upReq);
    } else req.pipe(upReq);
  }

  /** one log line for a tripwire decision the proxy makes itself (never a marker or a byte of the body) */
  function tripLog(action, reason, status, req, ip, extra = {}) {
    if (!log) return;
    try { log({ t: new Date().toISOString(), xdefend: action, rule: "response.tripwire", reason, status, method: String(req.method || "").slice(0, 16), path: logPath(req.url), ip: ip ?? null, markers: 0, ...extra }); } catch { /* fail open */ }
  }

  /** block-mode tripwire hold: keep the upstream response until maxScan bytes, its end, or the scan bound (tripHold.ms,
   *  counted from the response headers). At maxScan or the end the held response goes to the wrapped `res` as it came,
   *  and the library scans and delivers or refuses it as before. On the bound the held bytes are scanned HERE first
   *  (the library's tripScan: the first maxScan bytes, UTF-8 non-fatal, one includes() per marker): a marker is a
   *  normal hit (the bytes and end() go to the wrapped res, which refuses 403 and logs it); clean bytes are delivered
   *  with flushHeaders() FIRST (the wrapper's only switch to live pass-through, so it never buffers them again) and the
   *  rest streams unscanned ("open"), or the response is refused 403 ("closed"). Never replays unscanned bytes as
   *  scanned: what is delivered past the bound was scanned, and what follows is logged as not scanned. */
  function hold(req, res, ip, ur, outHeaders, upReq, markDone, cs) {
    const chunks = []; let n = 0, settled = false;
    // a marker the library's UTF-8 scan cannot see (UTF-16/32 bytes, or text in a declared non-UTF-8 charset) is
    // refused HERE, through the wrapped res (as the "closed" timeout is): 403 and one line with the marker count
    const ownHit = () => {
      if (tripScanHeld(chunks, tripHold.maxScan, tripHold.markers)) return false;   // a UTF-8 hit: the library refuses it
      const c = heldCount(chunks, tripHold.maxScan, tripHold, cs);
      if (!c) return false;
      tripLog("blocked", undefined, 403, req, ip, { markers: c, bytesScanned: Math.min(n, tripHold.maxScan) });
      ur.on("error", () => {}); upReq.destroy(); markDone();
      answer(res, { status: 403, text: "Forbidden" }, { connection: "close" });
      return true;
    };
    const status = ur.statusCode || 502;
    const head = () => res.writeHead(status, ur.statusMessage, outHeaders);
    const stop = () => { settled = true; clearTimeout(timer); ur.off("data", onData); ur.off("end", onEnd); };
    const onData = (c) => {
      chunks.push(c); n += c.length;
      if (n >= tripHold.maxScan) { stop(); ur.pause(); if (gone() || ownHit()) return; head(); for (const x of chunks) res.write(x); ur.pipe(res); ur.resume(); }
    };
    const gone = () => res.writableEnded || res.destroyed;   // answered elsewhere (upstream timeout 504, an error) or the client left
    const onEnd = () => { if (settled) return; stop(); if (gone() || ownHit()) return; head(); for (const x of chunks) res.write(x); res.end(); };
    const timer = setTimeout(() => {
      if (settled) return;
      stop(); ur.pause();
      if (gone()) return;
      const hit = tripScanHeld(chunks, tripHold.maxScan, tripHold.markers);
      if (hit) { ur.on("error", () => {}); upReq.destroy(); markDone(); head(); for (const x of chunks) res.write(x); res.end(); return; }
      if (ownHit()) return;
      const bytesScanned = Math.min(n, tripHold.maxScan);
      if (tripHold.onTimeout === "closed") {
        tripLog("blocked", "scan_timeout", 403, req, ip, { bytesScanned, timeoutMs: tripHold.ms });
        ur.on("error", () => {}); upReq.destroy(); markDone();
        answer(res, { status: 403, text: "Forbidden" }, { connection: "close" });
        return;
      }
      tripLog("not_scannable", "scan_timeout", null, req, ip, { bytesScanned, timeoutMs: tripHold.ms });
      head();
      if (typeof res.flushHeaders === "function") res.flushHeaders();   // the wrapper goes live: these bytes are not buffered again
      liveScan(req, res, ip, ur, upReq, markDone, Buffer.concat(chunks), n, cs);
    }, tripHold.ms);
    timer.unref?.();
    res.on("close", () => { if (!settled) stop(); });
    ur.on("close", () => { if (!settled) stop(); });   // aborted before its end: nothing is delivered from here
    ur.on("data", onData); ur.on("end", onEnd);
  }

  /** onTimeout "open", after the scan bound: the response goes out live, still scanned up to maxScan bytes in all. The
   *  last (longest marker bytes - 1) bytes are held back until the next chunk (or the end) has been checked with them,
   *  so no marker, even one split across chunks or across the bound, leaves whole or in part before it is seen. On a
   *  marker the response (headers already sent: no 403 is possible) and the upstream are destroyed and one line is
   *  logged (action "blocked", reason "live_scan", status null). Past maxScan the rest is piped unscanned, as the
   *  library's own scan stops at maxScan. A held-back tail that sees no new bytes for the scan bound is released (a
   *  stream of small messages is not stalled; the residual is a marker split across such a pause). */
  function liveScan(req, res, ip, ur, upReq, markDone, held, scanned, cs, sse = false) {
    // the bytes held back for the next chunk: the longest UTF-8 marker, or the longest pattern (UTF-32 is 4 bytes a
    // character) when the body is declared UTF-16/32 or starts with such a BOM; unsplit wide markers are matched either way
    const bom = (b) => b.length >= 2 && ((b[0] === 0xff && b[1] === 0xfe) || (b[0] === 0xfe && b[1] === 0xff) || (b.length >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff));
    let keepN = Math.max(0, (cs && cs.kind === "wide") || bom(held) ? tripHold.longest - 1 : tripHold.longestUtf8 - 1), first = held.length === 0;
    let tail = held, idle = null, over = false, paused = false;
    const hit = (buf) => tripHold.flat.some((m) => buf.indexOf(m) >= 0);
    // a live scan matches bytes: text in a declared non-UTF-8 charset is seen for ASCII markers only (said once)
    if (cs && cs.kind === "decode" && tripHold.markers.some((m) => /[^\x00-\x7f]/.test(m))) tripLog("not_scannable", "charset", null, req, ip);
    // backpressure: while the client is not reading, the held tail is never released by the idle timer (it would leave
    // half of a split marker unscanned); on 'drain' the upstream resumes and the timer is armed again
    const send = (buf) => {
      if (!buf.length || res.write(buf) || paused) return;
      paused = true; clearTimeout(idle); idle = null; ur.pause();
      res.once("drain", () => { paused = false; if (!over) { ur.resume(); arm(); } });
    };
    const release = () => { idle = null; if (over || paused || !tail.length) return; const t = tail; tail = Buffer.alloc(0); send(t); };
    const arm = () => { clearTimeout(idle); idle = null; if (paused) return; idle = tail.length ? setTimeout(release, tripHold.ms) : null; idle?.unref?.(); };
    const finish = () => { over = true; clearTimeout(idle); ur.off("data", onData); ur.off("end", onEnd); };
    // an event stream (UTF-8 by its spec) is released whole at the end of a line: no marker spans a newline, so a tail
    // ending in '\n' cannot be the start of one, and small events are never held back for the idle timer
    const lineFlush = sse && !tripHold.markers.some((m) => m.includes("\n"));
    const keep = () => { const k = lineFlush && tail.length && tail[tail.length - 1] === 0x0a ? 0 : Math.min(tail.length, keepN); send(tail.subarray(0, tail.length - k)); tail = Buffer.from(tail.subarray(tail.length - k)); arm(); };
    const onData = (c) => {
      if (over) return;
      const room = tripHold.maxScan - scanned;
      const part = c.length <= room ? c : c.subarray(0, room), rest = c.length <= room ? null : c.subarray(room);
      scanned += part.length;
      if (first) { first = false; if (bom(part)) keepN = Math.max(0, tripHold.longest - 1); }
      const buf = tail.length ? Buffer.concat([tail, part]) : part;
      if (hit(buf)) {
        finish(); markDone();
        tripLog("blocked", "live_scan", null, req, ip, { bytesScanned: scanned });
        ur.on("error", () => {}); upReq.destroy(); res.destroy();
        return;
      }
      if (scanned >= tripHold.maxScan) {   // the scan limit: the rest goes out as it comes
        finish(); tail = Buffer.alloc(0);
        send(buf); if (rest?.length) send(rest);
        ur.pipe(res);
        return;
      }
      tail = buf; keep();
    };
    const onEnd = () => { if (over) return; finish(); if (tail.length) res.write(tail); res.end(); };
    res.on("close", () => { if (!over) { finish(); } });
    // what was held is clean (scanned at the bound): send it, keeping its tail back for the next chunk
    keep();
    ur.on("data", onData); ur.on("end", onEnd);
    ur.resume();
  }

  /** observe mode: the response streams through untouched while its first maxScan bytes are kept (bounded) and scanned
   *  in every encoding (heldCount) at a full window, at the end, or when either side aborts, so a long-poll, an endless
   *  stream or a dropped response is still reported. One line on a hit (count only); a content-encoded or unknown-charset
   *  answer is logged as not scannable. */
  function observeScan(req, res, ip, ur, cs, encoded) {
    if (encoded) { tripLog("not_scannable", "content_encoding", null, req, ip); return; }
    if (cs.kind === "unknown") tripLog("not_scannable", "charset", null, req, ip);
    const chunks = []; let n = 0, over = false;
    const check = () => {
      if (over) return; over = true; ur.off("data", onData);
      const c = heldCount(chunks, tripHold.maxScan, tripHold, cs);
      if (c) tripLog("observed", undefined, null, req, ip, { markers: c, bytesScanned: n });
    };
    const onData = (c) => { const room = tripHold.maxScan - n; const part = c.length <= room ? c : c.subarray(0, room); chunks.push(part); n += part.length; if (n >= tripHold.maxScan) check(); };
    ur.on("data", onData); ur.once("end", check); ur.once("close", check); res.once("close", check);
  }

  /** the upstream served honey record(s) named in the honey header: each known ref blocks the reader's source (block
   *  mode: 403 for blockSeconds) and is logged with its decoy id. An unknown ref is ignored (the header is still stripped). */
  function honeyRead(v, ip, req) {
    try {
      const refs = (Array.isArray(v) ? v : [v]).flatMap((x) => String(x).split(",")).map((x) => x.trim()).filter(Boolean).slice(0, 16);
      for (const ref of refs) {
        const r = guard.honeyRead(ref, null, { ip });
        if (!r) continue;
        if (Array.isArray(r.tasks) && r.tasks.length) Promise.allSettled(r.tasks).catch(() => {});
        if (log) { try { log({ t: new Date().toISOString(), xdefend: isBlocking(guard) ? "blocked" : "observed", rule: "front.honey-record", status: null, method: String(req.method || "GET").slice(0, 16), path: logPath(req.url), ip: ip ?? null, decoyId: r.decoyId }); } catch { /* fail open */ } }
      }
    } catch (e) { onError(e); }
  }

  async function onUpgrade(req, socket, head) {
    socket.on("error", () => {});
    try {
      const target = req.url || "";
      // a WebSocket handshake only: GET, one token "websocket", no body. h2c (and any other protocol) would let the
      // client talk to the upstream directly after the 101, past the guard.
      const token = String(req.headers.upgrade ?? "").trim().toLowerCase();
      if (!target.startsWith("/") || !safePath(target) || req.method !== "GET" || token !== "websocket" || hasBody(req)) { rawAnswer(socket, { status: 400, text: "Bad Request" }); return; }
      const ip = clientIp(req);
      // a minted key on the handshake (Authorization, or OpenAI Realtime's Sec-WebSocket-Protocol): 401, never tunnelled
      const hit = honeytokenHit(req, target, ip);
      if (hit) { rawAnswer(socket, honeytokenAnswer(hit.kind)); return; }
      const info = { method: req.method, url: target, headers: req.headers, ip };
      const d = await guard.decide(info, { inspectBody: false, maxBody: MAX_BODY });
      logDecision(log, d, info);
      if (d.respond) { rawAnswer(socket, d.respond); return; }
      const headers = upstreamHeaders(req, ip);
      headers.connection = "Upgrade";
      headers.upgrade = "websocket";
      const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + target, headers, servername: up.servername });
      let settled = false;   // answered or tunnelled: a destroy-caused upstream error is then not reported or answered again
      upReq.setTimeout(timeoutMs, () => upReq.destroy());
      upReq.on("error", (e) => { if (settled) return; settled = true; onError(e); rawAnswer(socket, { status: 502, text: "Bad Gateway" }); });
      // the client leaving before the upgrade completes drops the upstream request (as forward() does). A socket is only
      // seen to close while it is read, so it is read from here: bytes a client sends before the 101 (at most 64 KB) are
      // kept and passed on once the tunnel opens, never dropped.
      const early = []; let earlyN = 0;
      const onEarly = (c) => { earlyN += c.length; if (earlyN > 65_536) { socket.destroy(); return; } early.push(c); };
      socket.on("data", onEarly); socket.resume();   // the server hands an upgrade socket over paused
      pending.add(socket);
      const left = () => { pending.delete(socket); if (!settled) { settled = true; upReq.destroy(); socket.destroy(); } };
      socket.on("end", left); socket.on("close", left);   // the server keeps a half-open socket: its end is the client leaving
      upReq.on("response", (ur) => {   // the upstream refused the upgrade
        settled = true;
        // with the response tripwire or honey records on, a refused upgrade's answer is never relayed raw: this path
        // cannot scan a body or strip a header the way forward() does, so the answer is discarded (a honey record it
        // names still counts as read) and the client gets a fixed 502. With both off, the answer is passed on and closed.
        if (tripMw || honeyHeader) {
          if (honeyHeader && ur.headers[honeyHeader] !== undefined) honeyRead(ur.headers[honeyHeader], ip, req);
          ur.on("error", () => {}); upReq.destroy();   // never drain the refused body (it may be endless): drop the connection
          rawAnswer(socket, { status: 502, text: "Bad Gateway" });
          return;
        }
        socket.write(statusLine(ur.statusCode, ur.statusMessage) + headerLines(ur.rawHeaders, true) + "\r\n");
        ur.pipe(socket);
      });
      upReq.on("upgrade", (ur, upSock, upHead) => {
        settled = true;
        upReq.setTimeout(0);
        // the upstream must switch to the protocol that was checked, nothing else
        if (ur.statusCode !== 101 || String(ur.headers.upgrade ?? "").trim().toLowerCase() !== "websocket") {
          upSock.destroy(); onError(new Error("xdefend: upstream switched to a protocol other than websocket"));
          rawAnswer(socket, { status: 502, text: "Bad Gateway" }); return;
        }
        // a honey record named on the 101 is read (the reader's source is blocked) and its header never reaches the client
        if (honeyHeader && ur.headers[honeyHeader] !== undefined) honeyRead(ur.headers[honeyHeader], ip, req);
        socket.write(statusLine(ur.statusCode, ur.statusMessage) + headerLines(ur.rawHeaders, false, honeyHeader) + "\r\n");
        if (upHead?.length) socket.write(upHead);
        if (head?.length) upSock.write(head);
        socket.off("data", onEarly); socket.off("end", left); pending.delete(socket);
        for (const c of early) upSock.write(c);
        tunnels.add(socket); tunnels.add(upSock);
        const end = () => { socket.destroy(); upSock.destroy(); tunnels.delete(socket); tunnels.delete(upSock); };
        upSock.on("error", end); socket.on("error", end);
        upSock.on("close", end); socket.on("close", end);
        socket.setTimeout(tunnelIdleMs, end); upSock.setTimeout(tunnelIdleMs, end);   // an idle tunnel is closed
        upSock.pipe(socket).pipe(upSock);
      });
      upReq.end();
    } catch (e) { onError(e); rawAnswer(socket, { status: 502, text: "Bad Gateway" }); }
  }

  const server = http.createServer((req, res) => {
    if (htok) { const c = conns.get(req.socket); if (c) c.n += 1; }
    return onRequest(req, res);
  });
  if (htok) server.on("connection", (socket) => conns.set(socket, { at: Date.now(), n: 0 }));
  if (Number(opts.maxConnections) > 0) server.maxConnections = Number(opts.maxConnections);
  const tunnels = new Set();   // upgraded connections: the server no longer tracks them, so close() ends them itself
  const pending = new Set();   // upgrade requests still waiting on the upstream's answer: close() ends them too
  server.on("upgrade", onUpgrade);
  server.on("connect", (_req, socket) => { socket.on("error", () => {}); rawAnswer(socket, { status: 400, text: "Bad Request" }); });
  server.on("clientError", (_e, socket) => { if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"); else socket.destroy(); });

  /** stop taking connections, let requests in flight finish for up to graceMs, then close what is left */
  async function close(graceMs = 10_000) {
    const closed = new Promise((r) => server.close(() => r()));
    server.closeIdleConnections?.();
    const timer = new Promise((r) => { const t = setTimeout(r, graceMs); t.unref?.(); });
    await Promise.race([closed, timer]);
    server.closeAllConnections?.();
    for (const t of tunnels) t.destroy();
    tunnels.clear();
    for (const t of pending) t.destroy();
    pending.clear();
    agent.destroy();
    try { await guard.drain(); } catch (e) { onError(e); }
  }

  return { server, guard, close, clientIp, upstream: `${up.protocol}//${up.host}${up.base}` };
}

/** the upstream URL: http or https, no credentials, query or fragment; a trailing '/' is dropped from its path */
export function parseUpstream(v) {
  let u;
  try { u = new URL(String(v ?? "")); } catch { throw new Error(`xdefend: XDEFEND_UPSTREAM must be an absolute http(s) URL, such as http://app:8000 (got "${v ?? ""}")`); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("xdefend: XDEFEND_UPSTREAM must start with http:// or https://");
  if (u.username || u.password || u.search || u.hash) throw new Error("xdefend: XDEFEND_UPSTREAM takes no credentials, query or fragment");
  return { protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || (u.protocol === "https:" ? 443 : 80), host: u.host,
    base: u.pathname.replace(/\/+$/, ""), servername: /^[\d.]+$|:/.test(u.hostname) ? undefined : u.hostname };
}

/** whether the request carries a body (Content-Length above 0, or any Transfer-Encoding) */
const hasBody = (req) => Number(req.headers["content-length"] || 0) > 0 || !!req.headers["transfer-encoding"];

/** read a body until it ends or passes max bytes; the stream is then paused (the rest is piped on later) */
function peekBody(req, max, ms) {
  return new Promise((resolve) => {
    const chunks = [];
    let n = 0, settled = false;
    const finish = (r) => { if (settled) return; settled = true; clearTimeout(t); req.off("data", onData); req.off("end", onEnd); req.off("error", onErr); resolve(r); };
    const onData = (c) => { chunks.push(c); n += c.length; if (n > max) { req.pause(); finish({ chunks, ended: false }); } };
    const onEnd = () => finish({ chunks, ended: true });
    const onErr = () => finish({ chunks, ended: false, error: true });
    const t = setTimeout(() => finish({ chunks, ended: false, error: true, timeout: true }), ms);
    req.on("data", onData); req.on("end", onEnd); req.on("error", onErr);
  });
}

const statusLine = (code, msg) => `HTTP/1.1 ${code} ${String(msg || "").replace(/[\r\n]/g, "")}\r\n`;
function headerLines(raw, dropHop, dropName = null) {
  let s = "";
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (dropHop && /^(?:connection|keep-alive|transfer-encoding|upgrade)$/i.test(raw[i])) continue;
    if (dropName && String(raw[i]).toLowerCase() === dropName) continue;
    s += `${raw[i]}: ${String(raw[i + 1]).replace(/[\r\n]/g, "")}\r\n`;
  }
  return dropHop ? s + "connection: close\r\n" : s;
}
function rawAnswer(socket, r) {
  if (!socket.writable) { socket.destroy(); return; }
  const body = String(r.text || "");
  // r.headers replace the default content-type (one of each name); content-length and connection are always ours
  const hs = { "content-type": "text/plain" };
  for (const [k, v] of Object.entries(r.headers || {})) { const n = String(k).toLowerCase(); if (n !== "content-length" && n !== "connection") hs[n] = String(v).replace(/[\r\n]/g, ""); }
  let h = "";
  for (const [k, v] of Object.entries(hs)) h += `${k}: ${v}\r\n`;
  h += `content-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n`;
  socket.end(statusLine(r.status, http.STATUS_CODES[r.status]) + h + "\r\n" + body);
}
