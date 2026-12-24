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
//     source block and repeat-source limits, strict uploads (a declared binary upload the rules could not read is
//     marked info.unscanned), honey records (the upstream names a served honey record in one response header, which is
//     stripped here), and the response tripwire (the upstream's response is scanned by the library's own tripwire,
//     through a second guard with no rules; upstream responses are then asked for uncompressed).
import http from "node:http";
import https from "node:https";
import { createLiveGuard } from "@xtarwall/xdefend";
import { stripHopByHop, fromForwardedFor, cleanIp, CLIENT_FORWARDING, logDecision, logPath, jsonLog, bodyPolicy, bodyText, bodyGate, decideViews, isBlocking, safePath, trustedChain, MAX_BODY } from "../shared.js";

const DEFAULT_HEALTH = "/__xdefend/health";

/**
 * @param {{ upstream: string, mode?: "observe"|"block", guard?: any, guardOptions?: object, trustProxy?: null | { hops?: number, header?: string },
 *   preserveHost?: boolean, trustForwardedHost?: boolean, inspectBody?: boolean, maxBody?: number, uninspectable?: "refuse"|"pass",
 *   oversizeBody?: "refuse"|"pass-binary"|"pass", healthPath?: string, timeoutMs?: number, bodyPeekMs?: number, tunnelIdleMs?: number,
 *   maxConnections?: number, log?: false | ((rec: object) => void), onError?: (e: unknown) => void,
 *   tripwire?: null | { markers: string[], maxScan?: number }, honey?: null | { header: string } }} opts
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
  const strict = guard.strictUploads === true;   // strict uploads: mark an unreadable declared binary upload (onRequest)
  const honeyHeader = opts.honey && typeof opts.honey.header === "string" ? opts.honey.header.toLowerCase() : null;
  // RESPONSE TRIPWIRE: the library's own scan (guard.js wrapResponse, reached through express()), on a second guard that
  // has no rules, no rate limit and no decoys, so it never answers a request itself: it only wraps the response. Same
  // mode as the main guard (local mode is fixed at start). Its events are logged as one line each, with the number of
  // markers found and never a marker or a byte of the body.
  let tripMw = null;
  if (opts.tripwire && Array.isArray(opts.tripwire.markers) && opts.tripwire.markers.length) {
    const tripGuard = createLiveGuard({ mode: isBlocking(guard) ? "block" : "observe", rules: [], rateLimit: false, inspectBody: false, hints: false, onError,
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
      const info = { method: req.method, url: target, headers: req.headers, ip, body: undefined };
      let peek = null, views;
      // every body is read (GET too, any Content-Type): the client never decides whether the rules see it
      if (policy.inspect && hasBody(req)) {
        peek = await peekBody(req, maxBody, bodyPeekMs);
        if (peek.error) { answer(res, peek.timeout ? { status: 408, text: "Request Timeout" } : { status: 400, text: "Bad Request" }, { connection: "close" }); return; }
        const bytes = Buffer.concat(peek.chunks);
        const r = bodyText({ contentType: req.headers["content-type"], contentEncoding: req.headers["content-encoding"], bytes, more: bytes.length > maxBody }, maxBody);
        info.body = r.text; views = r.views;
        // strict uploads: a declared binary upload (multipart, image/*, octet-stream, ...) whose bytes the rules could not
        // read (opaque binary, or longer than maxBody) is "unscanned": the guard refuses it in block mode (body.unscanned)
        if (strict && r.binary && (bytes.length > maxBody || opaque(bytes.subarray(0, maxBody)))) info.unscanned = true;
        const refused = bodyGate(r, policy, isBlocking(guard), log, info);
        if (refused) { answer(res, refused, { connection: "close" }); return; }
      }
      const d = await decideViews(guard, info, views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
      logDecision(log, d, info);
      // an unread body is never forwarded: close the connection after the answer rather than read it
      const bodyLeft = peek ? !peek.ended : Number(req.headers["content-length"] || 0) > 0 || !!req.headers["transfer-encoding"];
      if (d.respond) { answer(res, d.respond, bodyLeft ? { connection: "close" } : {}); return; }
      if (tripMw) tripMw({ method: req.method, url: target, originalUrl: target, headers: req.headers, ip, socket: req.socket }, res, () => forward(req, res, ip, peek));
      else forward(req, res, ip, peek);
    } catch (e) { onError(e); if (!res.headersSent) answer(res, { status: 502, text: "Bad Gateway" }); else res.destroy(); }
  }

  function forward(req, res, ip, peek) {
    const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + req.url,
      headers: upstreamHeaders(req, ip), agent, servername: up.servername });
    let done = false;
    const fail = (status, text) => { if (done) return; done = true; if (!res.headersSent) answer(res, { status, text }); else res.destroy(); };
    upReq.setTimeout(timeoutMs, () => { upReq.destroy(); fail(504, "Gateway Timeout"); });
    upReq.on("error", (e) => { onError(e); fail(502, "Bad Gateway"); });
    upReq.on("response", (ur) => {
      // the tripwire asked for the whole response (no Range): a 206 slice anyway cannot be scanned as a whole. Block mode
      // refuses it (502); observe mode delivers it and logs one line.
      if (tripMw && ur.statusCode === 206) {
        const blocking = isBlocking(guard);
        if (log) { try { log({ t: new Date().toISOString(), xdefend: blocking ? "blocked" : "observed", rule: "response.tripwire", reason: "partial_content", status: blocking ? 502 : null, method: String(req.method || "").slice(0, 16), path: logPath(req.url), ip: ip ?? null, markers: 0 }); } catch { /* fail open */ } }
        if (blocking) { done = true; ur.resume(); upReq.destroy(); answer(res, { status: 502, text: "Bad Gateway" }); return; }
      }
      const outHeaders = stripHopByHop(ur.headers);
      if (honeyHeader) { const v = outHeaders[honeyHeader]; delete outHeaders[honeyHeader]; if (v !== undefined) honeyRead(v, ip, req); }
      res.writeHead(ur.statusCode || 502, ur.statusMessage, outHeaders);
      ur.pipe(res);
      ur.on("error", (e) => { onError(e); res.destroy(); });
      ur.on("end", () => { done = true; });
    });
    res.on("close", () => { if (!res.writableFinished) upReq.destroy(); });
    req.on("error", () => upReq.destroy());
    if (peek) {
      for (const c of peek.chunks) upReq.write(c);
      if (peek.ended) upReq.end(); else req.pipe(upReq);
    } else req.pipe(upReq);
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
      const info = { method: req.method, url: target, headers: req.headers, ip };
      const d = await guard.decide(info, { inspectBody: false, maxBody: MAX_BODY });
      logDecision(log, d, info);
      if (d.respond) { rawAnswer(socket, d.respond); return; }
      const headers = upstreamHeaders(req, ip);
      headers.connection = "Upgrade";
      headers.upgrade = "websocket";
      const upReq = mod.request({ protocol: up.protocol, hostname: up.hostname, port: up.port, method: req.method, path: up.base + target, headers, servername: up.servername });
      upReq.setTimeout(timeoutMs, () => upReq.destroy());
      upReq.on("error", (e) => { onError(e); rawAnswer(socket, { status: 502, text: "Bad Gateway" }); });
      upReq.on("response", (ur) => {   // the upstream refused the upgrade
        // with the response tripwire or honey records on, a refused upgrade's answer is never relayed raw: this path
        // cannot scan a body or strip a header the way forward() does, so the answer is discarded (a honey record it
        // names still counts as read) and the client gets a fixed 502. With both off, the answer is passed on and closed.
        if (tripMw || honeyHeader) {
          if (honeyHeader && ur.headers[honeyHeader] !== undefined) honeyRead(ur.headers[honeyHeader], ip, req);
          ur.resume();
          rawAnswer(socket, { status: 502, text: "Bad Gateway" });
          return;
        }
        socket.write(statusLine(ur.statusCode, ur.statusMessage) + headerLines(ur.rawHeaders, true) + "\r\n");
        ur.pipe(socket);
      });
      upReq.on("upgrade", (ur, upSock, upHead) => {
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

  const server = http.createServer(onRequest);
  if (Number(opts.maxConnections) > 0) server.maxConnections = Number(opts.maxConnections);
  const tunnels = new Set();   // upgraded connections: the server no longer tracks them, so close() ends them itself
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

/** bytes no text rule can read: a NUL byte, or not UTF-8 (a multi-byte character cut at the end is not counted) */
function opaque(bytes) {
  if (!bytes || !bytes.length) return false;
  if (bytes.includes(0)) return true;
  try { new TextDecoder("utf-8", { fatal: true }).decode(bytes, { stream: true }); return false; } catch { return true; }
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
  let h = `content-type: text/plain\r\ncontent-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n`;
  for (const [k, v] of Object.entries(r.headers || {})) h += `${k}: ${v}\r\n`;
  socket.end(statusLine(r.status, http.STATUS_CODES[r.status]) + h + "\r\n" + body);
}
