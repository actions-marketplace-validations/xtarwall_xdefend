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
      try { await send(batch); stats.sent += batch.length; }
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
