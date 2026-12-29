// @xtarwall/xdefend-console/exporters: opt-in network exporters for the guard's events (row 67). OFF by default: nothing
// is sent unless you build an exporter and call push(ev) from your guard's onEvent. No dependencies (node:net, node:tls,
// node:http, node:https). Process-wide settings never widen egress or turn TLS checks off: the OTLP request uses its own
// agent with no proxy (NODE_USE_ENV_PROXY / HTTP(S)_PROXY ignored) and rejectUnauthorized: true
// (NODE_TLS_REJECT_UNAUTHORIZED=0 ignored).
//
//   createOtlpLogExporter({ endpoint })  OpenTelemetry logs, OTLP/HTTP JSON, POST to the exact endpoint you give
//                                        (https://collector:4318/v1/logs). Redirects are refused.
//   createSyslogExporter({ host })       syslog RFC 5424 over TLS (RFC 5425 octet-counting framing, port 6514),
//                                        certificate always verified (pass `ca` for a private CA).
//   createSecurityHubExporter({ region, accountId, credentials })   AWS Security Hub BatchImportFindings (ASFF),
//                                        signed with SigV4 here (no SDK). Credentials only from the caller.
//   createGoogleSccExporter({ source, serviceAccount })   Google Security Command Center findings (v2), OAuth 2.0
//                                        service-account JWT bearer flow (RS256). Key material only from the caller.
//   createSentinelExporter({ endpoint, dcrImmutableId, streamName, tenantId, clientId, clientSecret })
//                                        Microsoft Sentinel through the Azure Monitor Logs Ingestion API (DCR), OAuth 2.0
//                                        client credentials.
// The three cloud exporters talk to exactly two hosts each, both fixed when you build them: the token host (or none for
// AWS) and the API host. Nothing is read from the environment, files or instance metadata. Tokens are cached until a
// minute before they expire; a failed token request is not repeated for 30 s (batches in that window are dropped).
//
// Every exporter: a bounded queue (maxQueue, default 1000): push() never blocks and never throws; a full queue DROPS the
// new event (counted, onError told at most once a second). One send in flight at a time; a failed send drops that
// batch (counted; nothing is retried, so a dead collector never grows memory). Egress goes only to the configured
// endpoint. Plain http / plain TCP is refused except to localhost, 127.0.0.1 or [::1] (a local relay or a test).
// Errors name the host only: never a header value, a token, a query string or an event.
//
// Formatting: by default a record carries an allow-list of event fields (type, action, ruleId, decoyId, method, path,
// ip, timestamp, expires, identity.hash). Pass the formatters of @xtarwall/xdefend for the richer shapes:
// { describe: describeFeedEvent, severity: feedSeverity, fields: toSiemEvent }.

import { connect as tlsConnect } from "node:tls";
import { connect as netConnect } from "node:net";
import { hostname as osHostname } from "node:os";
import { request as httpRequest, Agent as HttpAgent } from "node:http";
import { request as httpsRequest, Agent as HttpsAgent } from "node:https";
import { createHash, createHmac, createPrivateKey, sign as cryptoSign, randomBytes, randomUUID } from "node:crypto";

const LIMITS = Object.freeze({ maxQueue: [1, 100_000, 1000], batchSize: [1, 1000, 100], flushMs: [10, 60_000, 1000], timeoutMs: [100, 60_000, 5000] });
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const ALLOWED = ["type", "action", "ruleId", "decoyId", "method", "path", "ip", "timestamp", "expires"];
const SEV = { critical: [21, "FATAL", 2], high: [17, "ERROR", 3], medium: [13, "WARN", 4], low: [9, "INFO", 5], info: [9, "INFO", 6] };

const clampInt = (v, [lo, hi, d]) => { const n = Number(v); return v === undefined || !Number.isFinite(n) ? d : Math.min(hi, Math.max(lo, Math.floor(n))); };
const inert = (s, max) => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f‎‏‪-‮⁦-⁩]/g, "").slice(0, max);

function defaultFields(ev) {
  const o = {};
  for (const k of ALLOWED) { const v = ev[k]; if (typeof v === "string") o[k] = inert(v, 512); else if (typeof v === "number" && Number.isFinite(v)) o[k] = v; }
  if (ev.identity && typeof ev.identity.hash === "string" && /^[0-9a-f]{64}$/.test(ev.identity.hash)) o["identity.hash"] = ev.identity.hash;
  return o;
}
const defaultSeverity = (ev) => (ev.type === "response" || ev.type === "decoy_hit" || ev.type === "slam_blocked" ? "high" : ev.action === "blocked" ? "medium" : "low");
const defaultDescribe = (ev) => `${ev.type || "event"}${ev.action ? ` ${ev.action}` : ""}${ev.method ? ` ${ev.method}` : ""}${ev.path ? ` ${ev.path}` : ""}`;

/** shared queue + one-in-flight sender. send(batch) resolves or rejects; never more than one at a time. */
function makeQueue(o, name, send) {
  const maxQueue = clampInt(o.maxQueue, LIMITS.maxQueue), batchSize = clampInt(o.batchSize, LIMITS.batchSize), flushMs = clampInt(o.flushMs, LIMITS.flushMs);
  const userErr = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { if (userErr) try { userErr(e); } catch { /* never break the caller */ } };
  const describe = typeof o.describe === "function" ? o.describe : defaultDescribe;
  const severity = typeof o.severity === "function" ? o.severity : defaultSeverity;
  const fields = typeof o.fields === "function" ? o.fields : defaultFields;
  const q = [];
  const stats = { queued: 0, sent: 0, dropped: 0, failed: 0 };
  let inflight = null, timer = null, closed = false, dropTold = -Infinity;
  const schedule = () => {
    if (timer || inflight || closed || !q.length) return;
    timer = setTimeout(() => { timer = null; void flush(); }, flushMs);
    if (typeof timer.unref === "function") timer.unref();
  };
  async function flush() {
    if (inflight) return inflight;
    if (!q.length) return;
    const batch = q.splice(0, batchSize);
    stats.queued = q.length;
    inflight = (async () => {
      try {
        // a cloud exporter may report part of a batch refused or undelivered ({ refused, why }): counted, told, never retried
        const r = await send(batch);
        const refused = r && Number.isInteger(r.refused) ? Math.min(batch.length, Math.max(0, r.refused)) : 0;
        stats.sent += batch.length - refused; stats.failed += refused;
        if (refused) onError(new Error(`${name}: ${refused} of ${batch.length} event(s) not accepted (${r.why ? inert(r.why, 200) : "refused by the service"}); not retried`));
      }
      catch (e) { stats.failed += batch.length; onError(new Error(`${name}: send failed, ${batch.length} event(s) dropped (${e && e.code ? e.code : e && e.message ? inert(e.message, 200) : "error"})`)); }
    })();
    try { await inflight; } finally { inflight = null; }
    if (q.length) { if (closed) return flush(); schedule(); }
  }
  /** queue one guard event; false = dropped (queue full, closed, or the formatter threw). Never throws, never waits. */
  function push(ev) {
    try {
      if (closed || !ev || typeof ev !== "object") return false;
      if (q.length >= maxQueue) {
        stats.dropped++;
        const t = Date.now();
        if (t - dropTold >= 1000) { dropTold = t; onError(new Error(`${name}: queue full (${maxQueue}); events dropped (${stats.dropped} so far)`)); }
        return false;
      }
      // formatters (default and yours) see the path cut from the RAW target (reportPath: no ';jsessionid=...'), never the raw path
      const safe = typeof ev.reportPath === "string" ? { ...ev, path: ev.reportPath } : ev;
      let sev = "low", f = {}, msg = "";
      try { sev = String(severity(safe) || "low").toLowerCase(); f = fields(safe) || {}; msg = String(describe(safe) ?? ""); }
      catch (e) { stats.dropped++; onError(new Error(`${name}: formatter threw; event dropped`)); return false; }
      const ts = typeof ev.timestamp === "number" && Number.isFinite(ev.timestamp) ? ev.timestamp : Date.now();
      q.push({ ts, sev: SEV[sev] ? sev : "low", fields: f, msg: inert(msg, 2048) });
      stats.queued = q.length;
      if (q.length >= batchSize) void flush(); else schedule();
      return true;
    } catch { return false; }
  }
  /** stop taking events, send what is queued (bounded by timeoutMs per batch), then release the connection. */
  async function close() {
    closed = true;
    if (timer) { clearTimeout(timer); timer = null; }
    while (inflight || q.length) await (inflight || flush());
  }
  return { push, flush, close, stats, onError };
}

function checkUrl(endpoint, name) {
  let u;
  try { u = new URL(endpoint); } catch { throw new Error(`${name}: endpoint must be an absolute URL`); }
  if (u.username || u.password) throw new Error(`${name}: endpoint must not carry a user name or password (use headers)`);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK.has(u.hostname))) throw new Error(`${name}: endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])`);
  return u;
}

/**
 * OpenTelemetry logs over OTLP/HTTP (JSON encoding). Off until built.
 * @param {{ endpoint: string, headers?: Record<string,string>, serviceName?: string, maxQueue?: number, batchSize?: number,
 *   flushMs?: number, timeoutMs?: number, onError?: (e: Error) => void, describe?: Function, severity?: Function,
 *   fields?: Function, fetch?: typeof fetch }} opts
 */
export function createOtlpLogExporter(opts = {}) {
  const o = opts || {};
  const name = "otlp exporter";
  const u = checkUrl(o.endpoint, name);
  const headers = { "content-type": "application/json" };
  for (const [k, v] of Object.entries(o.headers || {})) {
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/.test(k) || typeof v !== "string" || /[\r\n\0]/.test(v)) throw new Error(`${name}: header ${/^[\x21-\x7e]{1,128}$/.test(k) ? k : "(bad name)"} is not a valid header`);
    headers[k.toLowerCase()] = v;
  }
  const timeoutMs = clampInt(o.timeoutMs, LIMITS.timeoutMs);
  // the default transport: node:http(s) with its OWN agent (no proxy, certificate always verified, nothing kept alive);
  // the response body is never read (destroyed at the status line), so a collector cannot make us buffer a large body.
  // A caller-supplied `fetch` (tests, a custom transport) is used as given.
  const tlsUrl = u.protocol === "https:";
  const agent = tlsUrl ? new HttpsAgent({ keepAlive: false, rejectUnauthorized: true, minVersion: "TLSv1.2" }) : new HttpAgent({ keepAlive: false });
  const nodePost = (target, { headers: hd, body, signal }) => new Promise((resolve, reject) => {
    const req = (tlsUrl ? httpsRequest : httpRequest)(u, { method: "POST", headers: { ...hd, "content-length": Buffer.byteLength(body) }, agent, rejectUnauthorized: true, signal });
    req.once("response", (res) => { const status = res.statusCode; res.destroy(); resolve({ status, arrayBuffer: async () => new ArrayBuffer(0) }); });
    req.once("error", reject);
    req.end(body);
  });
  const doFetch = typeof o.fetch === "function" ? o.fetch : nodePost;
  const service = inert(o.serviceName || "xdefend", 128) || "xdefend";
  const url = u.href;
  const attr = (k, v) => ({ key: k, value: typeof v === "number" ? (Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v }) : typeof v === "boolean" ? { boolValue: v } : { stringValue: inert(v, 1024) } });
  const send = async (batch) => {
    const body = JSON.stringify({ resourceLogs: [{ resource: { attributes: [attr("service.name", service)] }, scopeLogs: [{ scope: { name: "xdefend" }, logRecords: batch.map((r) => ({
      timeUnixNano: `${Math.floor(r.ts)}000000`, observedTimeUnixNano: `${Date.now()}000000`, severityNumber: SEV[r.sev][0], severityText: SEV[r.sev][1],
      body: { stringValue: r.msg }, attributes: Object.entries(r.fields).filter(([, v]) => v !== null && v !== undefined && typeof v !== "object").map(([k, v]) => attr(`xdefend.${inert(k, 64)}`, v)),
    })) }] }] });
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await doFetch(url, { method: "POST", headers, body, redirect: "error", signal: ac.signal });
      try { await res.arrayBuffer(); } catch { /* body not needed */ }
      if (res.status < 200 || res.status > 299) { const e = new Error(`HTTP ${res.status} from ${u.host}`); throw e; }
    } catch (e) { if (e && e.name === "AbortError") throw new Error(`timed out after ${timeoutMs} ms (${u.host})`); throw e && /^HTTP \d+ from /.test(e.message) ? e : new Error(`request to ${u.host} failed`); }
    finally { clearTimeout(t); }
  };
  const { push, flush, close, stats } = makeQueue(o, name, send);
  return Object.freeze({ kind: "otlp", push, flush, close, stats });
}

/** one RFC 5424 SD-PARAM value: `"`, `\` and `]` escaped */
const sdValue = (v) => inert(v, 512).replace(/[\\"\]]/g, (c) => `\\${c}`);
const sdName = (k) => inert(k, 32).replace(/[^\x21-\x7e]|[= \]"]/g, "_") || "_";
const printUs = (s, max, d) => inert(s, max).replace(/[^\x21-\x7e]/g, "") || d;

/** format one queued record as an RFC 5424 message (no framing) */
export function formatSyslog(r, { facility = 13, appName = "xdefend", hostname = "-", procId = "-", sdId = "xdefend@32473" } = {}) {
  const pri = facility * 8 + SEV[r.sev][2];
  const time = new Date(r.ts).toISOString();
  const msgId = printUs(r.fields.type || "event", 32, "event");
  const params = Object.entries(r.fields).filter(([, v]) => v !== null && v !== undefined && typeof v !== "object").map(([k, v]) => `${sdName(k)}="${sdValue(v)}"`).join(" ");
  const sd = params ? `[${sdId} ${params}]` : "-";
  return `<${pri}>1 ${time} ${printUs(hostname, 255, "-")} ${printUs(appName, 48, "-")} ${printUs(procId, 128, "-")} ${msgId} ${sd} \ufeff${inert(r.msg, 2048)}`;
}

/**
 * syslog RFC 5424 over TLS (RFC 5425 framing). Off until built. The certificate is always verified (`ca` for a private
 * CA, `servername` when it differs from host); `tls: false` (plain TCP) is accepted only for localhost / 127.0.0.1 / ::1.
 * @param {{ host: string, port?: number, tls?: boolean, ca?: string|Buffer|Array<string|Buffer>, servername?: string,
 *   facility?: number, appName?: string, hostname?: string, maxQueue?: number, batchSize?: number, flushMs?: number,
 *   timeoutMs?: number, onError?: (e: Error) => void, describe?: Function, severity?: Function, fields?: Function }} opts
 */
export function createSyslogExporter(opts = {}) {
  const o = opts || {};
  const name = "syslog exporter";
  if (typeof o.host !== "string" || !/^[A-Za-z0-9.:\-\[\]]{1,253}$/.test(o.host)) throw new Error(`${name}: host must be a host name or address`);
  const host = o.host.replace(/^\[|\]$/g, "");
  const useTls = o.tls !== false;
  if (!useTls && !LOOPBACK.has(o.host)) throw new Error(`${name}: plain TCP (tls: false) only for localhost, 127.0.0.1 or ::1; use TLS`);
  if (o.rejectUnauthorized === false) throw new Error(`${name}: certificate checks cannot be turned off; pass ca for a private CA`);
  const port = clampInt(o.port, [1, 65535, useTls ? 6514 : 601]);
  const facility = clampInt(o.facility, [0, 23, 13]);
  const timeoutMs = clampInt(o.timeoutMs, LIMITS.timeoutMs);
  const fmt = { facility, appName: o.appName || "xdefend", hostname: o.hostname || osHostname() || "-", procId: String(process.pid) };
  let sock = null;
  const open = () => new Promise((resolve, reject) => {
    const s = useTls ? tlsConnect({ host, port, servername: o.servername || (/^[\d.:]+$/.test(host) ? undefined : host), ca: o.ca, rejectUnauthorized: true, minVersion: "TLSv1.2" }) : netConnect({ host, port });
    const fail = (e) => { s.destroy(); reject(e); };
    s.setTimeout(timeoutMs, () => fail(new Error(`timed out after ${timeoutMs} ms (${o.host}:${port})`)));
    s.once("error", fail);
    s.once(useTls ? "secureConnect" : "connect", () => { s.removeListener("error", fail); s.on("error", () => { s.destroy(); }); s.once("close", () => { if (sock === s) sock = null; }); resolve(s); });
  });
  const send = async (batch) => {
    if (!sock || sock.destroyed) sock = await open();
    const s = sock;
    const data = Buffer.concat(batch.map((r) => { const m = Buffer.from(formatSyslog(r, fmt), "utf8"); return Buffer.concat([Buffer.from(`${m.length} `), m]); }));
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => { s.destroy(); reject(new Error(`write timed out after ${timeoutMs} ms (${o.host}:${port})`)); }, timeoutMs);
      s.write(data, (e) => { clearTimeout(t); if (e) { s.destroy(); reject(new Error(`write to ${o.host}:${port} failed`)); } else resolve(); });
    });
  };
  const qd = makeQueue(o, name, async (batch) => { try { await send(batch); } catch (e) { if (sock) { sock.destroy(); sock = null; } throw e; } });
  const close = async () => { await qd.close(); if (sock) { const s = sock; sock = null; await new Promise((r) => { s.end(r); setTimeout(r, 200).unref?.(); }); } };
  return Object.freeze({ kind: "syslog", push: qd.push, flush: qd.flush, close, stats: qd.stats });
}

// ---------------------------------------------------------------------------------------------------------------------
// Cloud exporters (W13U-x1): AWS Security Hub, Google Security Command Center, Microsoft Sentinel.

const BODY_CAP = 65536;
const SAFE_TOKEN = /^[\x21-\x7e]{1,8192}$/;
const isoTime = (ts) => { const d = new Date(ts); return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString(); };
const flatFields = (f) => Object.entries(f || {}).filter(([, v]) => v !== null && v !== undefined && typeof v !== "object");
/** a field name made safe for a cloud schema (SCC sourceProperties keys, Sentinel columns): only [A-Za-z0-9_], a letter
 *  first (else an f_ prefix), at most `max` characters; a name already taken gets _2, _3, ... so nothing is overwritten.
 *  An empty name is skipped (null). The Python port maps every name the same way. */
function safeKey(k, max, taken) {
  const raw = inert(k, 512);
  if (!raw) return null;
  let s = raw.replace(/[^A-Za-z0-9_]/gu, "_");
  if (!/^[A-Za-z]/.test(s)) s = `f_${s}`;
  s = s.slice(0, max);
  for (let n = 2, c = s; n < 10_000; n++) {
    if (!taken.has(c)) { taken.add(c); return c; }
    const suf = `_${n}`;
    c = s.slice(0, max - suf.length) + suf;
  }
  return null;
}

/** POST with its own agent (no proxy, certificate always verified, no redirects followed, response read up to 64 KiB).
 *  Resolves { status, text }; every failure becomes an error that names the host only. */
function makePoster() {
  const agents = { "https:": new HttpsAgent({ keepAlive: false, rejectUnauthorized: true, minVersion: "TLSv1.2" }), "http:": new HttpAgent({ keepAlive: false }) };
  return (u, headers, body, timeoutMs) => new Promise((resolve, reject) => {
    let done = false;
    const ac = new AbortController();
    const finish = (fn, v) => { if (done) return; done = true; clearTimeout(t); fn(v); };
    const t = setTimeout(() => { ac.abort(); finish(reject, new Error(`timed out after ${timeoutMs} ms (${u.host})`)); }, timeoutMs);
    let req;
    try {
      req = (u.protocol === "https:" ? httpsRequest : httpRequest)(u, { method: "POST", headers: { ...headers, "content-length": Buffer.byteLength(body) }, agent: agents[u.protocol], rejectUnauthorized: true, signal: ac.signal });
    } catch { finish(reject, new Error(`request to ${u.host} failed`)); return; }
    req.once("response", (res) => {
      const chunks = []; let n = 0;
      res.on("data", (c) => { n += c.length; if (n > BODY_CAP) { res.destroy(); finish(reject, new Error(`response from ${u.host} too large`)); } else chunks.push(c); });
      res.once("end", () => finish(resolve, { status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
      res.once("error", () => finish(reject, new Error(`request to ${u.host} failed`)));
    });
    req.once("error", () => finish(reject, new Error(`request to ${u.host} failed`)));
    req.end(body);
  });
}

/** cached bearer token: renewed a minute before expiry; after a failed request no new one for cooldownMs */
function makeTokenCache(fetchToken, cooldownMs = 30_000) {
  let tok = null, exp = 0, failedAt = -Infinity, pending = null;
  return {
    async get() {
      const now = Date.now();
      if (tok && now < exp) return tok;
      if (now - failedAt < cooldownMs) throw new Error("token request skipped for 30 s after a failure");
      if (!pending) pending = (async () => {
        try { const r = await fetchToken(); tok = r.token; exp = Date.now() + Math.max(0, r.expiresIn - 60) * 1000; return tok; }
        catch (e) { failedAt = Date.now(); tok = null; throw e; }
        finally { pending = null; }
      })();
      return pending;
    },
    drop() { tok = null; exp = 0; },
  };
}

/** read an OAuth token response: { access_token, expires_in }; never echoes the body */
function readToken(r, host) {
  if (r.status < 200 || r.status > 299) throw new Error(`token request to ${host}: HTTP ${r.status}`);
  let j; try { j = JSON.parse(r.text); } catch { throw new Error(`token response from ${host} is not JSON`); }
  if (!j || typeof j.access_token !== "string" || !SAFE_TOKEN.test(j.access_token)) throw new Error(`token response from ${host} has no usable access_token`);
  const ei = Number(j.expires_in);
  return { token: j.access_token, expiresIn: Number.isFinite(ei) ? Math.min(86_400, Math.max(60, ei)) : 3600 };
}

const httpError = (r, host) => new Error(`HTTP ${r.status} from ${host}`);
const checkStr = (v, re, name, what) => { if (typeof v !== "string" || !re.test(v)) throw new Error(`${name}: ${what}`); return v; };
const noCtl = /^[^\r\n\0]{1,4096}$/;

// --- AWS Signature Version 4 ---------------------------------------------------------------------------------------
const sha256hex = (d) => createHash("sha256").update(d).digest("hex");
const hmac = (k, d) => createHmac("sha256", k).update(d).digest();
const rfc3986 = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/**
 * Sign one request with AWS Signature Version 4 (header form). Every header you pass is signed (plus host and
 * x-amz-date, and x-amz-security-token when a session token is given). Returns the headers to send (lower-case names,
 * including authorization), the canonical request, the string to sign and the signature. Pure: no clock unless `date`
 * is left out, no network.
 * @param {{ method: string, url: string, headers?: Record<string,string>, body?: string|Buffer, region: string,
 *   service: string, accessKeyId: string, secretAccessKey: string, sessionToken?: string, date?: Date }} p
 */
export function signV4(p) {
  const u = new URL(p.url);
  const date = p.date instanceof Date ? p.date : new Date();
  const amzDate = date.toISOString().replace(/[-:]/g, "").replace(/\.\d+/, "");
  const day = amzDate.slice(0, 8);
  const h = {};
  for (const [k, v] of Object.entries(p.headers || {})) h[k.toLowerCase()] = String(v).trim().replace(/\s+/g, " ");
  if (!h.host) h.host = u.host;
  h["x-amz-date"] = amzDate;
  if (p.sessionToken) h["x-amz-security-token"] = p.sessionToken;
  const names = Object.keys(h).sort();
  // non-S3 services: each path segment URI-encoded once more (the URL parser already encoded it once)
  const path = u.pathname.split("/").map((seg) => rfc3986(seg)).join("/") || "/";
  const query = [...u.searchParams].map(([k, v]) => [rfc3986(k), rfc3986(v)]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)).map(([k, v]) => `${k}=${v}`).join("&");
  const signedHeaders = names.join(";");
  const canonicalRequest = [p.method.toUpperCase(), path, query, names.map((n) => `${n}:${h[n]}`).join("\n") + "\n", signedHeaders, sha256hex(p.body ?? "")].join("\n");
  const scope = `${day}/${p.region}/${p.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256hex(canonicalRequest)].join("\n");
  const kSigning = hmac(hmac(hmac(hmac(`AWS4${p.secretAccessKey}`, day), p.region), p.service), "aws4_request");
  const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");
  const authorization = `AWS4-HMAC-SHA256 Credential=${p.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return { headers: { ...h, authorization }, canonicalRequest, stringToSign, signature };
}

const ASFF_SEV = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "INFORMATIONAL" };

/**
 * AWS Security Hub: BatchImportFindings (POST /findings/import) with findings in the AWS Security Finding Format,
 * signed with SigV4 (service "securityhub"). Off until built. Credentials come only from you: an object
 * { accessKeyId, secretAccessKey, sessionToken? } or a function returning one (sync or async) for rotating keys;
 * nothing is read from the environment, files or instance metadata. At most 100 findings per request.
 * @param {{ region: string, accountId: string, credentials: object|Function, endpoint?: string, productArn?: string,
 *   resourceId?: string, resourceType?: string, partition?: string, serviceName?: string, maxQueue?: number,
 *   batchSize?: number, flushMs?: number, timeoutMs?: number, onError?: Function, describe?: Function,
 *   severity?: Function, fields?: Function }} opts
 */
export function createSecurityHubExporter(opts = {}) {
  const o = opts || {};
  const name = "security hub exporter";
  const region = checkStr(o.region, /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/, name, "region must be an AWS region name (us-east-1)");
  const account = checkStr(o.accountId, /^\d{12}$/, name, "accountId must be the 12-digit AWS account id");
  const partition = o.partition === undefined ? "aws" : checkStr(o.partition, /^aws(-[a-z]+){0,2}$/, name, "partition must be aws, aws-cn or aws-us-gov");
  const getCreds = typeof o.credentials === "function" ? o.credentials : null;
  const checkCreds = (c) => {
    if (!c || typeof c !== "object" || typeof c.accessKeyId !== "string" || !/^[A-Z0-9]{4,128}$/.test(c.accessKeyId)
      || typeof c.secretAccessKey !== "string" || !/^[\x21-\x7e]{1,256}$/.test(c.secretAccessKey)
      || (c.sessionToken !== undefined && c.sessionToken !== null && (typeof c.sessionToken !== "string" || !/^[\x21-\x7e]{1,8192}$/.test(c.sessionToken)))) throw new Error(`${name}: credentials are not valid (accessKeyId, secretAccessKey, optional sessionToken)`);
    return { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey, sessionToken: c.sessionToken || undefined };
  };
  const fixed = getCreds ? null : checkCreds(o.credentials);
  const base = checkUrl(o.endpoint || `https://securityhub.${region}.amazonaws.com${partition === "aws-cn" ? ".cn" : ""}`, name);
  const target = new URL("/findings/import", base.origin);
  const productArn = o.productArn === undefined ? `arn:${partition}:securityhub:${region}:${account}:product/${account}/default`
    : checkStr(o.productArn, /^arn:aws(-[a-z]+){0,2}:securityhub:[a-z0-9-]{1,32}:\d{12}:product\/[A-Za-z0-9._\/-]{1,200}$/, name, "productArn is not a Security Hub product ARN");
  const service = inert(o.serviceName || "xdefend", 128) || "xdefend";
  const resourceId = inert(o.resourceId || `xdefend/${service}`, 512) || "xdefend";
  const resourceType = printUs(o.resourceType || "Other", 256, "Other");
  const timeoutMs = clampInt(o.timeoutMs, LIMITS.timeoutMs);
  const post = makePoster();
  const finding = (r) => {
    const t = isoTime(r.ts);
    const label = ASFF_SEV[r.sev] || "LOW";
    const kind = printUs(r.fields.type || "event", 64, "event").replace(/\//g, "_");
    const types = [`Unusual Behaviors/Application/${kind}`];
    const pf = {};
    for (const [k, v] of flatFields(r.fields).slice(0, 49)) pf[`xdefend/${inert(k, 100)}`] = inert(v, 2048);
    pf["xdefend/service"] = service;
    const title = inert(r.msg, 256) || "xdefend event";
    return { SchemaVersion: "2018-10-08", Id: `xdefend/${randomUUID()}`, ProductArn: productArn, GeneratorId: `xdefend/${kind}`, AwsAccountId: account,
      Types: types, CreatedAt: t, UpdatedAt: t, Severity: { Label: label }, FindingProviderFields: { Severity: { Label: label }, Types: types },
      Title: title, Description: inert(r.msg, 1024) || title, Resources: [{ Type: resourceType, Id: resourceId, Partition: partition, Region: region }], ProductFields: pf };
  };
  const send = async (batch) => {
    let c;
    if (getCreds) { let raw; try { raw = await getCreds(); } catch { throw new Error("credentials callback failed"); } c = checkCreds(raw); } else c = fixed;
    const body = JSON.stringify({ Findings: batch.map(finding) });
    const signed = signV4({ method: "POST", url: target.href, headers: { "content-type": "application/json" }, body, region, service: "securityhub", ...c });
    const r = await post(target, signed.headers, body, timeoutMs);
    if (r.status < 200 || r.status > 299) throw httpError(r, target.host);
    let j = null; try { j = JSON.parse(r.text); } catch { /* counted as accepted: the service said 2xx */ }
    const failed = j && Number.isInteger(j.FailedCount) ? j.FailedCount : 0;
    return failed ? { refused: failed, why: `${failed} finding(s) refused by ${target.host}` } : undefined;
  };
  const qo = { ...o, batchSize: Math.min(100, clampInt(o.batchSize, LIMITS.batchSize)) };
  const { push, flush, close, stats } = makeQueue(qo, name, send);
  return Object.freeze({ kind: "securityhub", push, flush, close, stats });
}

// --- Google Security Command Center --------------------------------------------------------------------------------
const b64url = (b) => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const SCC_SEV = { critical: "CRITICAL", high: "HIGH", medium: "MEDIUM", low: "LOW", info: "LOW" };

/**
 * Google Security Command Center: one finding per event (findings.create, API v2,
 * POST /v2/organizations/{org}/sources/{source}/locations/{location}/findings?findingId=...), with an access token from
 * the OAuth 2.0 service-account flow (an RS256 JWT exchanged at the token URL). Off until built. Pass the service-account
 * key itself (the parsed JSON object or its text) as `serviceAccount`; it is never read from a file path or the
 * environment. The key's own token_uri is ignored: the signed JWT only ever goes to `tokenUrl`.
 * @param {{ source: string, serviceAccount: object|string, location?: string, endpoint?: string, tokenUrl?: string,
 *   resourceName?: string, serviceName?: string, maxQueue?: number, batchSize?: number, flushMs?: number,
 *   timeoutMs?: number, onError?: Function, describe?: Function, severity?: Function, fields?: Function }} opts
 */
export function createGoogleSccExporter(opts = {}) {
  const o = opts || {};
  const name = "google scc exporter";
  const source = checkStr(o.source, /^organizations\/\d{1,30}\/sources\/\d{1,30}$/, name, "source must be organizations/<id>/sources/<id>");
  const location = o.location === undefined ? "global" : checkStr(o.location, /^[a-z0-9-]{1,40}$/, name, "location is not valid");
  let sa = o.serviceAccount;
  if (typeof sa === "string") { if (!/^\s*\{/.test(sa)) throw new Error(`${name}: serviceAccount must be the key JSON itself (object or text), not a path`); try { sa = JSON.parse(sa); } catch { throw new Error(`${name}: serviceAccount is not valid JSON`); } }
  if (!sa || typeof sa !== "object") throw new Error(`${name}: serviceAccount (the key JSON object) is required`);
  const email = checkStr(sa.client_email, /^[^\s@]{1,128}@[A-Za-z0-9.-]{1,253}$/, name, "serviceAccount.client_email is not valid");
  let key;
  try { key = createPrivateKey({ key: String(sa.private_key), format: "pem" }); } catch { throw new Error(`${name}: serviceAccount.private_key is not a PEM private key`); }
  if (key.asymmetricKeyType !== "rsa") throw new Error(`${name}: serviceAccount.private_key must be an RSA key`);
  const bits = key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength;
  if (typeof bits === "number" && bits < 2048) throw new Error(`${name}: serviceAccount.private_key must be an RSA key of at least 2048 bits`);
  const kid = typeof sa.private_key_id === "string" && /^[A-Za-z0-9]{1,128}$/.test(sa.private_key_id) ? sa.private_key_id : undefined;
  const tokenUrl = checkUrl(o.tokenUrl || "https://oauth2.googleapis.com/token", name);
  const base = checkUrl(o.endpoint || "https://securitycenter.googleapis.com", name);
  const findingsUrl = `${base.origin}/v2/${source}/locations/${location}/findings`;
  const service = inert(o.serviceName || "xdefend", 128) || "xdefend";
  const resourceName = inert(o.resourceName || `//xdefend/${service}`, 1024) || "//xdefend";
  const timeoutMs = clampInt(o.timeoutMs, LIMITS.timeoutMs);
  const post = makePoster();
  const tokens = makeTokenCache(async () => {
    const iat = Math.floor(Date.now() / 1000);
    const head = b64url(JSON.stringify(kid ? { alg: "RS256", typ: "JWT", kid } : { alg: "RS256", typ: "JWT" }));
    const claims = b64url(JSON.stringify({ iss: email, scope: "https://www.googleapis.com/auth/cloud-platform", aud: tokenUrl.href, iat, exp: iat + 3600 }));
    const jwt = `${head}.${claims}.${b64url(cryptoSign("sha256", Buffer.from(`${head}.${claims}`), key))}`;
    const body = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }).toString();
    return readToken(await post(tokenUrl, { "content-type": "application/x-www-form-urlencoded" }, body, timeoutMs), tokenUrl.host);
  });
  const finding = (r) => {
    const props = {}, taken = new Set();
    for (const [k, v] of flatFields(r.fields).slice(0, 50)) { const c = safeKey(k, 255, taken); if (c) props[c] = typeof v === "string" ? inert(v, 1024) : v; }
    return { state: "ACTIVE", resourceName, category: `XDEFEND_${printUs(r.fields.type || "event", 48, "EVENT").toUpperCase().replace(/[^A-Z0-9_]/g, "_")}`,
      eventTime: isoTime(r.ts), severity: SCC_SEV[r.sev] || "LOW", findingClass: "THREAT", description: inert(r.msg, 1024), sourceProperties: props };
  };
  const send = async (batch) => {
    const deadline = Date.now() + timeoutMs * 2;
    const tok = await tokens.get();
    let refused = 0, why = "";
    for (let i = 0; i < batch.length; i++) {
      let r;
      try {
        if (Date.now() > deadline) throw new Error(`batch deadline passed (${base.host})`);
        const u = new URL(`${findingsUrl}?findingId=${randomBytes(16).toString("hex")}`);
        r = await post(u, { "content-type": "application/json", authorization: `Bearer ${tok}` }, JSON.stringify(finding(batch[i])), timeoutMs);
      } catch (e) {
        // network error or the batch deadline: this event and the rest are not sent (never retried)
        if (i === 0) throw e;
        return { refused: refused + batch.length - i, why: e && e.message ? e.message : "error" };
      }
      if (r.status >= 200 && r.status <= 299) continue;
      if (r.status === 401) tokens.drop();
      const msg = `HTTP ${r.status} from ${base.host}`;
      // one event's 4xx (400, 404, 409, 413, ...) refuses that event only; the rest of the batch still goes
      if (r.status >= 400 && r.status <= 499 && r.status !== 401 && r.status !== 403 && r.status !== 429) { refused++; why = msg; continue; }
      // 401, 403, 429, 5xx or a redirect: stop; this event and the rest are not sent (never retried)
      if (i === 0) throw httpError(r, base.host);
      return { refused: refused + batch.length - i, why: msg };
    }
    return refused ? { refused, why } : undefined;
  };
  const qo = { ...o, batchSize: Math.min(20, clampInt(o.batchSize, [1, 1000, 20])) };
  const { push, flush, close, stats } = makeQueue(qo, name, send);
  return Object.freeze({ kind: "googlescc", push, flush, close, stats });
}

// --- Microsoft Sentinel (Azure Monitor Logs Ingestion API) ---------------------------------------------------------
const RESERVED_COLUMNS = new Set(["TimeGenerated", "Severity", "Message"]);
const SENTINEL_MAX_BODY = 1_000_000;

/**
 * Microsoft Sentinel through the Azure Monitor Logs Ingestion API: POST
 * {endpoint}/dataCollectionRules/{dcrImmutableId}/streams/{streamName}?api-version=2023-01-01 with a JSON array of
 * records (TimeGenerated, Severity, Message and the event fields, names made column-safe), token from the Microsoft
 * Entra client-credentials flow ({authority}/{tenantId}/oauth2/v2.0/token, scope https://monitor.azure.com//.default).
 * Off until built. The client secret comes only from you. A batch is split into requests under 1 MB (the API limit);
 * only a single record over 1 MB on its own is dropped, counted and told.
 * @param {{ endpoint: string, dcrImmutableId: string, streamName: string, tenantId: string, clientId: string,
 *   clientSecret: string, authority?: string, scope?: string, maxQueue?: number, batchSize?: number, flushMs?: number,
 *   timeoutMs?: number, onError?: Function, describe?: Function, severity?: Function, fields?: Function }} opts
 */
export function createSentinelExporter(opts = {}) {
  const o = opts || {};
  const name = "sentinel exporter";
  const base = checkUrl(o.endpoint, name);
  const dcr = checkStr(o.dcrImmutableId, /^dcr-[0-9a-f]{32}$/, name, "dcrImmutableId must look like dcr-<32 hex>");
  const stream = checkStr(o.streamName, /^(Custom|Microsoft)-[A-Za-z0-9_]{1,100}$/, name, "streamName must be Custom-<name> or Microsoft-<name>");
  const tenant = checkStr(o.tenantId, /^[A-Za-z0-9.-]{1,64}$/, name, "tenantId is not valid");
  const clientId = checkStr(o.clientId, /^[A-Za-z0-9-]{1,64}$/, name, "clientId is not valid");
  if (typeof o.clientSecret !== "string" || !noCtl.test(o.clientSecret)) throw new Error(`${name}: clientSecret is required`);
  const secret = o.clientSecret;
  const scope = o.scope === undefined ? "https://monitor.azure.com//.default" : checkStr(o.scope, /^https:\/\/[A-Za-z0-9.-]{1,253}\/{1,2}\.default$/, name, "scope must be https://<audience>/.default");
  const authority = checkUrl(o.authority || "https://login.microsoftonline.com", name);
  const tokenUrl = new URL(`/${tenant}/oauth2/v2.0/token`, authority.origin);
  const target = new URL(`/dataCollectionRules/${dcr}/streams/${stream}?api-version=2023-01-01`, base.origin);
  const timeoutMs = clampInt(o.timeoutMs, LIMITS.timeoutMs);
  const post = makePoster();
  const tokens = makeTokenCache(async () => {
    const body = new URLSearchParams({ grant_type: "client_credentials", client_id: clientId, client_secret: secret, scope }).toString();
    return readToken(await post(tokenUrl, { "content-type": "application/x-www-form-urlencoded" }, body, timeoutMs), tokenUrl.host);
  });
  const record = (r) => {
    const rec = { TimeGenerated: isoTime(r.ts), Severity: r.sev, Message: inert(r.msg, 2048) };
    const taken = new Set(RESERVED_COLUMNS);
    for (const [k, v] of flatFields(r.fields)) { const c = safeKey(k, 45, taken); if (c) rec[c] = typeof v === "string" ? inert(v, 2048) : v; }
    return rec;
  };
  const send = async (batch) => {
    const deadline = Date.now() + timeoutMs * 2;
    // each record is serialised once; requests are cut from those same strings, so the size checked is the size sent
    let refused = 0, why = "", sent = 0, cur = [], size = 2;
    const chunks = [];
    for (const r of batch) {
      const s = JSON.stringify(record(r)), n = Buffer.byteLength(s);
      if (n + 2 > SENTINEL_MAX_BODY) { refused++; why = `a record over 1 MB was dropped (${target.host})`; continue; }
      if (cur.length && size + 1 + n > SENTINEL_MAX_BODY) { chunks.push(cur); cur = []; size = 2; }
      size += (cur.length ? 1 : 0) + n; cur.push(s);
    }
    if (cur.length) chunks.push(cur);
    if (!chunks.length) return refused ? { refused, why } : undefined;
    const tok = await tokens.get();
    for (let i = 0; i < chunks.length; i++) {
      let err = null;
      try {
        if (Date.now() > deadline) throw new Error(`batch deadline passed (${target.host})`);
        const r = await post(target, { "content-type": "application/json", authorization: `Bearer ${tok}` }, `[${chunks[i].join(",")}]`, timeoutMs);
        if (r.status === 401) tokens.drop();
        if (r.status < 200 || r.status > 299) err = httpError(r, target.host);
      } catch (e) { err = e; }
      if (err) {
        // this request and the ones after it are not sent (never retried); earlier requests count as sent
        if (!sent && !refused) throw err;
        return { refused: refused + chunks.slice(i).reduce((a, c) => a + c.length, 0), why: err.message || "error" };
      }
      sent += chunks[i].length;
    }
    return refused ? { refused, why } : undefined;
  };
  const { push, flush, close, stats } = makeQueue(o, name, send);
  return Object.freeze({ kind: "sentinel", push, flush, close, stats });
}
