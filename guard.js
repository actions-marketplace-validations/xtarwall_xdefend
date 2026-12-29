// Xtarwall live-defense guard: the piece the CUSTOMER mounts in THEIR OWN app. Plain JavaScript, no
// dependencies and no network code: the same file runs in Node 20+ (Express, Connect, node:http) and in a Cloudflare
// Worker. Copy guard.js and rules.js into your app (and client.js if you also plant decoys).
// Guide: README.md.
//
// What it does, and nothing more:
//   - every request is checked HERE, against the rules in rules.js, inside the same request. No request body ever
//     leaves your app.
//   - a match in "block" mode is answered 403 on that request (your handler never runs); in "observe" mode (the
//     default) the request goes through untouched. Either way, when a console reporter is plugged in, a minimal event
//     (rule id, action, method, path without query, IP / ASN / country, user agent) is handed to it; the reporter signs
//     it and sends it to your console, which groups events by source into incidents, seals new incidents into your
//     ledger and mails your owners and admins.
//   - in block mode, a source that keeps matching (rateLimit, default 10 matches in 60 s) gets 429 on every request
//     for holdSeconds (default 60), and a source that touched one of your decoys (client.js), or that your console
//     lists in its signed pull (decoy touchers and sources another of your guards blocked), gets 403 for
//     blockSeconds (default 600). One ordinary rule match never locks a source out.
//   - it never contacts the attacker or anyone else.
// Least privilege: this file has no network code at all, so on its own it cannot send anything anywhere. Without a
// reporter (the default) the guard is local-only: rule matching, observe and block, the 403 and 429 answers, the local
// block and rate-limit tables and decoys you pass in work as described here, nothing leaves the process, and it never
// calls decoys.report. The mode is your local `mode` option alone (observe unless you set it); nothing can switch it
// from outside. guard.local is true in this mode. Reporting to a console is an optional plug-in you pass in as
// `reporter` (createConsoleReporter from the separate @xtarwall/xdefend-console package): the only code that talks to
// the network, in a package you can audit on its own or leave out. The console options (consoleUrl, orgId, tripKey,
// fetch) given to the guard itself are refused, with a pointer to the plug-in, so a console is never silently dropped.
// Failure of the console never breaks your app: reporter calls never sit in the request path (fire and forget,
// waitUntil in a Worker), the reporter gives every call a timeout, runs at most maxInFlight at once and coalesces
// repeats into one event with a count, and any error inside the guard or the reporter lets the request through
// (onError is told). The console's answers are HMAC-signed; the reporter hands the guard only an answer that verifies,
// so the console URL cannot be used by anyone else to switch your guard to block mode or to get a user blocked, and the
// guard bounds whatever a reporter hands it (a mode of "observe" or "block" only, only CONSOLE_TOGGLES switched off, at
// most 1,000 blocks per answer, each at most a day). allowBlock: false = never block, whatever
// the console says. The source IP is req.ip (Express: the socket address unless YOU set "trust proxy", ideally as a hop
// count), else the socket address; on a Worker, Cloudflare's own cf-connecting-ip. X-Forwarded-For is read only when you
// set proxyHops (the number of proxies you run in front of the app), and then from the RIGHT: the address your
// outermost proxy saw, never the left-most entry a client can write. IPv6 sources are blocked and counted per /64
// (one host owns a whole /64), IPv4-mapped IPv6 as the IPv4 address. A full block table never drops existing blocks:
// the block that expires soonest makes room, found in O(log n) through an expiry-ordered heap.
// The rate-limit table: one fixed-size table of exact sources (maxSources, default 50,000), each entry HELD
// (until a time) or COUNTING (a sliding window). Invariants (README.md, tested in test/defend-guard.test.js):
//   1. a hold answers only the exact source that itself reached the limit; nothing is ever held by network;
//   2. a hold is never evicted and never ends before its time;
//   3. a full table makes room by evicting its least-recently-used COUNTING entry (O(1)); a network at its cap
//      (64 per /24 or IPv6 /48, 1,024 per /16 or /32) evicts its OWN least-recently-used entry, so a new source is
//      always counted and one network cannot crowd the others out;
//   4. only when every entry is HELD, sources not in the table share one overflow token bucket: their matches drain
//      it, and while it is empty they get 429 (slowed, never held); it never touches a source in the table.
// SLAM (optional, OFF by default): trap.slam: true lets a VERIFIED console answer switch on a deny for a path, or a
// rule of rules.js, that Xtarwall proved for your organisation: 403 even in observe mode. It acts only inside this
// process, on requests to your own app; it never contacts the source or anyone else, and it adds no network code.
// Paths compare in one canonical form on both sides (decoded once; '\' as '/', repeated slashes, ';params' and dot
// segments resolved; any case unless trap.caseSensitivePaths: true). A slam blocks its EXACT path only, never the paths
// below it, and only the one method it carries (HEAD counts as GET); a slam with no method is refused. Never with allowBlock: false;
// at most 100 at once, each for at most a day per answer (it stays on only while the console keeps sending it); "/",
// wildcards and query strings are refused; every answer carrying `slam` replaces the whole list ([] clears it). A reporter with an
// optional trap() method gets each slam applied (rule_slammed) and each request a slam blocked (slam_blocked) as a
// minimal event: at most one per (action, source, slam) a minute, with a count.
// CONTAIN (optional, OFF by default): contain: true, with the app's OWN mode: "block" (a console answer never arms it)
// and allowBlock not false, lets the guard CALL hooks the app supplies under `trap`, on a high-confidence signal only
// (the request that itself hit a decoy route, presented a canary key, or read a honey record via guard.honeyRead):
// onEvict(identity, ctx) with identity = your identify(req) -> { userId, sessionId } (on a decoy ROUTE only for a
// same-origin script request: a cross-site link, image, prefetch or form never logs a real user out); onRotate(keyRef,
// ctx) for a canary you mapped in trap.keys (decoyId -> your own key reference; the canary value is never passed);
// onIsolate(component, ctx) for a decoy you mapped in trap.components (a route decoy also needs trap.isolateOnRoute). Arguments are frozen, null-prototype, ctx strings capped
// (the identity is passed whole; over 4,096 bytes = refused); a canary always rotates but evicts or isolates only for a
// same-origin script request or a request with no browser marks and no Cookie / Basic credentials; hooks are
// never awaited on the request path and each call runs on its own (at most 256 of each hook not yet timed out at once,
// a promise not settled after hookTimeoutMs = failed, though it keeps running), a throw goes to onError, each (hook, key) fires at most once per dedupeSeconds
// (default 300; evict is keyed by the identity) and each hook at most maxPerMinute times a minute (default 30).
// trap.tarpit { delayMs (default 5000, at most 30000), maxConcurrent (default 32, at most 1024) } delays the answer to a
// decoy route and to an already-blocked source by one bounded wait, at most one waiting per source (/64); no free slot = no delay (fail open); a client that
// hangs up frees its slot. The guard itself never ends a session, rotates a key or switches anything off.
// HINT (local-only mode, on unless hints: false): the first rule match this process records (observe) or the first
// request it blocks (block mode) logs ONE line through console.info: what happened, and what XShield from xtarwall.com
// adds. Once per process (a Worker: once per isolate), never per request, never with a reporter. The line carries the
// rule id and the mode only, never anything from the request; a console that throws is ignored (fail open).
// ONEVENT (optional, OFF by default): a local callback, called in BOTH local-only and reporter mode, once for each
// security-relevant event the guard already produces (a rule match in observe or block, a decoy / canary hit, a slam
// block). It gets the SAME minimal, PII-light fields the reporter is given — rule id, action, method, path WITHOUT its
// query, IP / ASN / country, user agent, a timestamp — never a request body and never a query string. It is
// fire-and-forget (never in the request path, waitUntil in a Worker), a throw or a rejection in it never reaches the
// request (onError is told), and it adds NO network code to the guard: shipping an event to a SIEM / SOAR / identity
// provider is the host app's own job, done with the host app's own network client (see feeds.js for pure OCSF / ECS /
// SIEM formatters and examples/feeds for a shipping recipe). No onEvent (the default) = nothing happens.

import { RULES, RULE_IDS, CONSOLE_TOGGLES, CONSTANTS, requestContext, matchRules, absolutePathSearch, lenientDecode } from "./rules.js";

const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;
/** the key a source is blocked and counted by: IPv4 as is; IPv4-mapped IPv6 as its IPv4; other IPv6 as its /64. */
export function sourceKey(ip) { return sourceKeys(ip)?.[0]; }
const v4Keys = (s) => { const o = s.split("."); return [s, `${o[0]}.${o[1]}.${o[2]}.0/24`, `${o[0]}.${o[1]}.0.0/16`]; };
/** the source key and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32. The networks only cap how
 *  many COUNTING entries one network may take (NET_CAP, WIDE_CAP); nothing is ever held by network. */
export function sourceKeys(ip) {
  if (typeof ip !== "string" || !IP_RE.test(ip)) return undefined;
  const s = ip.toLowerCase();
  if (!s.includes(":")) return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) ? v4Keys(s) : undefined;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return v4Keys(mapped[1]);
  let v = s;
  const tail = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);  // an embedded IPv4 tail counts as two groups
  if (tail) { const o = tail[1].split(".").map(Number); v = v.slice(0, tail.index + 1) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16); }
  const halves = v.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(":") : []) : [];
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - rest.length)).fill("0"), ...rest] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return undefined;
  if (groups.slice(0, 6).every((g, i) => (i < 5 ? /^0+$/.test(g) : g === "ffff"))) {  // ::ffff:a9fe:a9fe written in hex
    const a = parseInt(groups[6], 16), b = parseInt(groups[7], 16);
    return v4Keys(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
  }
  const g = groups.map((x) => parseInt(x, 16).toString(16));
  return [g.slice(0, 4).join(":") + "::/64", g.slice(0, 3).join(":") + "::/48", g.slice(0, 2).join(":") + "::/32"];
}
/** a binary min-heap of { r (rank), k } nodes for the block table (blocks have different lengths): O(log n)
 *  push and pop. A node whose block changed or left the table is stale and skipped when it reaches the top. */
class MinHeap {
  constructor() { this.a = []; }
  get size() { return this.a.length; }
  peek() { return this.a[0]; }
  push(n) {
    const a = this.a; let i = a.length; a.push(n);
    while (i > 0) { const p = (i - 1) >> 1; if (a[p].r <= n.r) break; a[i] = a[p]; i = p; }
    a[i] = n;
  }
  pop() {
    const a = this.a, top = a[0], last = a.pop();
    if (a.length) {
      let i = 0;
      for (;;) { let c = 2 * i + 1; if (c >= a.length) break; if (c + 1 < a.length && a[c + 1].r < a[c].r) c++; if (a[c].r >= last.r) break; a[i] = a[c]; i = c; }
      a[i] = last;
    }
    return top;
  }
}
const NET_CAP = 64;       // at most this many COUNTING entries per /24 (IPv6: /64s per /48) ...
const WIDE_CAP = 1024;    // ... and per /16 (IPv6 /32); past it, the network's own least-recently-used entry makes room
/** the numbers and answers a port of this guard must reproduce (scripts/export-rules.mjs writes them to rules/rules.json):
 *  option defaults and clamp bounds { default, min, max }, the network caps, and the exact responses. */
export const GUARD = Object.freeze({
  netCap: NET_CAP, wideCap: WIDE_CAP,
  blockSeconds: Object.freeze({ default: 600, min: 0, max: 86_400 }),
  rateLimit: Object.freeze({ matches: Object.freeze({ default: 10, min: 2, max: 10_000 }), perSeconds: Object.freeze({ default: 60, min: 1, max: 3600 }), holdSeconds: Object.freeze({ default: 60, min: 1, max: 3600 }) }),
  proxyHops: Object.freeze({ default: 0, min: 0, max: 10 }),
  maxSources: Object.freeze({ default: 50_000, min: 100, max: 1_000_000 }),
  // strict uploads: when on, a multipart body with a part the guard could not fully inspect (opaque binary bytes, or
  // bytes past the read budget / maxBody) is refused in block mode instead of letting the upload through. Default off:
  // such a part passes un-scanned (uploads keep working). The JS core takes a parsed body from the app, so a port's
  // own raw-multipart adapter (python/, go/) enforces this; the JS guard honours an adapter-set info.unscanned.
  strictUploads: Object.freeze({ default: false }),
  // the block length a console answer may carry (applyConsole; not a local option, ports without a console ignore it)
  consoleBlockSeconds: Object.freeze({ default: 600, min: 1, max: 86_400 }),
  // what a port's own adapter reads as the body (the JS guard gets req.body from the app's parser): JSON (application/json
  // or a +json type) and urlencoded forms up to bodyReadCap bytes (Express body-parser's 100 kB default), parsed as
  // express.json() / express.urlencoded() would; any other type, or a body past the cap, is not parsed (see python/README.md).
  bodyReadCap: 102_400,
  responses: Object.freeze({
    blocked: Object.freeze({ status: 403, text: "Forbidden" }),
    limited: Object.freeze({ status: 429, text: "Too Many Requests", retryAfterHeader: "retry-after" }),
    decoyRoute: Object.freeze({ status: 404, text: "Not Found" }),
    decoyCanary: Object.freeze({ status: 401, text: "Unauthorized" }),
    contentType: "text/plain",
  }),
});
const R = GUARD.responses;
const respond = (r, headers) => (headers ? { status: r.status, text: r.text, headers } : { status: r.status, text: r.text });
const clamp = (v, d, lo, hi) => { const n = Number(v); return Number.isFinite(n) ? Math.max(lo, Math.min(n, hi)) : d; };

// ---- HINT: one console.info line per process, local-only mode, never request data ----------------------------------
let hinted = false;
// where a canary was planted (client.js CANARY_LOCATIONS; kept here so this file stays copyable on its own, and
// test/canary-location.test.js keeps the copies equal): a decoy guard's hit.location is copied into the event only
// when it is a canary hit and the value is on this list (a custom decoys object can never inject free text)
const CANARY_LOCATIONS = Object.freeze(["env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"]);
/** client.js presented(), copied so this file keeps no import of client.js: the report info of a canary hit carries
 *  the header + scheme that presented it (presentedHeader / presentedScheme); a route hit carries none. */
function presented(info, hit) {
  if (!hit || hit.kind !== "canary" || typeof hit.header !== "string") return info;
  return { ...info, presentedHeader: hit.header, presentedScheme: hit.scheme };
}
export const CANARY_LOCATIONS_GUARD = CANARY_LOCATIONS;

const XSHIELD_LINE = "XShield from xtarwall.com is the paid, hosted product that uses XDefend, adding XGuard's proof, decoy alerts at any hour, a console and signed evidence packs (early access).";
/** the hint's words ({what}: one of the two `what` texts with {id} filled; {off}: how this language turns hints off). */
export const HINT = Object.freeze({
  line: `[xdefend] {what}; nothing left this process. ${XSHIELD_LINE} This line shows once per process; set {off} to turn it off.`,
  observed: "recorded a match and let the request through (rule {id}, observe mode)",
  blocked: "blocked a request with 403 (rule {id}, block mode)",
});
/** the one hint of this process: the rule id (sanitised) and the mode, then what XShield adds. Never throws. */
function hintOnce(ruleId, action) {
  if (hinted) return;
  hinted = true;
  try {
    const id = String(ruleId).replace(/[^\w.:-]/g, "").slice(0, 64);
    const what = (action === "blocked" ? HINT.blocked : HINT.observed).replace("{id}", id);
    console.info(HINT.line.replace("{what}", what).replace("{off}", "hints: false"));
  } catch { /* fail open: a broken console never touches the request */ }
}

// ---- SLAM helpers: no network code, every bound fixed here ----------------------------------------------------------
const TRAP_COALESCE_MS = 60_000;
const TRAP_SOURCES = 5000;
const SLAM_MAX = 100;
const IDENTITY_SCAN_CAP = 1024;   // deny-set membership is tested during iteration (identityHit), short-circuiting on the
// first hit, bounded by this many EXAMINED values so a hostile, order-dependent identityOf (e.g. one that bulk-hashes
// attacker-controlled cookies) cannot push a real deny-listed token past a small index and skip the check, while the
// scan still stays bounded. Set.has is O(1), so the cap can be well above the handful of real tokens an app returns.
const IDENTITY_TIMEOUT_MS = Object.freeze({ default: 50, min: 1, max: 5000 });  // identityOf is awaited in the request
// path; a thenable it returns is bounded by this (ms) so a slow/never-settling promise cannot stall the request. A
// timeout fails OPEN (treated as no identity, onError told). Pure setTimeout: no dependency, no network. Overridable
// per guard via the identityTimeoutMs option (clamped to [min,max]); deliberately NOT a GUARD key, so rules.json never
// changes and no port dir is touched.
const IDENTITY_TIMEOUT = Symbol("identity-timeout");
// RESPONSE TRIPWIRE (opt-in, default OFF): how far an outgoing response is scanned for an operator-planted marker, and
// the marker-list bounds. Deliberately NOT a GUARD key (like IDENTITY_TIMEOUT_MS): rules.json never changes and no port
// dir is touched. A minimum marker length guards against a self-inflicted outage — a 1-character marker would match
// (and, in block mode, 403) almost every response; the count/length caps keep the per-response scan cost bounded
// (markers x maxScan String.includes calls).
const TRIP_MAXSCAN = Object.freeze({ default: 65_536, min: 256, max: 262_144 });
const TRIP_MARKER = Object.freeze({ minLen: 8, maxLen: 512, maxCount: 256 });
const TRIP_TEXT_ENC = new TextEncoder();
// a Worker block-mode scan holds the response until maxScan bytes OR the stream ends; this bounds that wait so a
// never-closing non-SSE stream (a long-poll / infinite NDJSON) cannot hang the response. On timeout the bytes already
// buffered are scanned first (a marker there is a normal hit); if they are clean the scan gives up and the original
// response is delivered with only those bytes checked (fail-OPEN, the default: a slow scan must never take a site down) —
// or, with responseTripwire.onTimeout: "closed", refused like a hit. EVERY timeout emits a response_tripwire event
// (reason "scan_timeout"). A healthy response delivers maxScan bytes in well under this; it is a liveness bound, not a
// per-request budget. (Node's own block-mode buffering is synchronous and never waits, so express() has no timeout path.)
const TRIP_SCAN_TIMEOUT_MS = 1000;
const TRIP_ON_TIMEOUT = Object.freeze(["open", "closed"]);
// response headers that hand the body to the front server (nginx X-Accel-Redirect, Apache / lighttpd X-Sendfile,
// LiteSpeed X-LiteSpeed-Location, lighttpd X-Lighttpd-Send-File): the file it then sends is never seen by the guard.
const TRIP_OFFLOAD_HEADERS = Object.freeze(["x-accel-redirect", "x-sendfile", "x-litespeed-location", "x-lighttpd-send-file"]);
/** the first offload header (lower case) a response carries with a non-empty value, else "". `get(name)` reads one
 *  response header. Never throws. */
function tripOffloadHeader(get) {
  for (const n of TRIP_OFFLOAD_HEADERS) { try { if (String(get(n) ?? "").trim()) return n; } catch { /* ignore */ } }
  return "";
}
/** one write / response chunk as bytes for the tripwire scan: a Uint8Array (Buffer included) as-is, another typed-array
 *  view or ArrayBuffer over its bytes, a string encoded by `enc` (UTF-8 by default; a non-UTF-8 node:http string write —
 *  "latin1" / "base64" / "hex" — is decoded with Buffer when it is available, else UTF-8); anything else, or empty, is
 *  skipped. Never throws. `enc` is ignored unless it is a string (it may arrive as the write callback). */
function tripBytes(chunk, enc) {
  try {
    if (chunk == null) return null;
    if (chunk instanceof Uint8Array) return chunk.length ? chunk : null;
    if (typeof chunk === "string") {
      if (!chunk.length) return null;
      if (typeof enc === "string" && enc && !/^utf-?8$/i.test(enc) && typeof globalThis.Buffer !== "undefined") {
        try { const b = globalThis.Buffer.from(chunk, enc); if (b && b.length) return new Uint8Array(b.buffer, b.byteOffset, b.byteLength); } catch { /* fall back to UTF-8 */ }
      }
      return TRIP_TEXT_ENC.encode(chunk);
    }
    if (ArrayBuffer.isView(chunk)) return chunk.byteLength ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength) : null;
    if (chunk instanceof ArrayBuffer) return chunk.byteLength ? new Uint8Array(chunk) : null;
    return null;
  } catch { return null; }
}
/** decode the first `cap` bytes across the collected pieces as UTF-8 (non-fatal) AND, when `labels` lists the
 *  response's declared charset (tripCharset), in that charset too, AND in the encoding a leading byte-order mark names
 *  (tripBomTexts, whatever the declared charset), and count how many DISTINCT `markers` appear in
 *  either reading. A marker lying entirely beyond `cap` bytes is NOT seen — the documented maxScan bound; the body is
 *  never buffered past `cap` for the scan. Never throws (a decode / includes failure fails open to no hit). */
function tripScan(pieces, cap, markers, labels) {
  try {
    let total = 0;
    for (const p of pieces) total += p.length;
    total = Math.min(total, cap);
    const buf = new Uint8Array(total);
    let off = 0;
    for (const p of pieces) {
      if (off >= total) break;
      const b = off + p.length <= total ? p : p.subarray(0, total - off);
      buf.set(b, off); off += b.length;
    }
    const texts = [new TextDecoder("utf-8", { fatal: false }).decode(buf)];
    if (labels) for (const l of labels) { try { texts.push(new TextDecoder(l, { fatal: false }).decode(buf)); } catch { /* checked by tripCharset */ } }
    for (const t of tripBomTexts(buf)) texts.push(t);
    let count = 0;
    for (const m of markers) if (texts.some((t) => t.includes(m))) count++;
    return { hit: count > 0, count };
  } catch { return { hit: false, count: 0 }; }
}
/** UTF-32 (no BOM handling; TextDecoder has no UTF-32): each 4-byte unit as a code point, U+FFFD for a surrogate, a value
 *  past U+10FFFF or a cut last unit. Never throws. */
function tripUtf32(buf, le) {
  try {
    let out = "";
    const cps = [];
    for (let i = 0; i < buf.length; i += 4) {
      if (i + 4 > buf.length) { cps.push(0xfffd); break; }
      const cp = le ? (buf[i] | (buf[i + 1] << 8) | (buf[i + 2] << 16) | (buf[i + 3] << 24)) >>> 0 : ((buf[i] << 24) | (buf[i + 1] << 16) | (buf[i + 2] << 8) | buf[i + 3]) >>> 0;
      cps.push(cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) ? 0xfffd : cp);
      if (cps.length >= 8192) { out += String.fromCodePoint(...cps); cps.length = 0; }
    }
    if (cps.length) out += String.fromCodePoint(...cps);
    return out;
  } catch { return ""; }
}
/** the extra readings a leading byte-order mark asks for, WHATEVER the declared charset (a browser lets the BOM win over
 *  Content-Type, so a UTF-16 body labelled utf-8, or with no charset, still shows its text): FF FE = UTF-16LE,
 *  FE FF = UTF-16BE, FF FE 00 00 = UTF-32LE (and UTF-16LE: both readings), 00 00 FE FF = UTF-32BE. A UTF-8 BOM needs
 *  nothing (the UTF-8 reading always runs). Only the first bytes of the body are looked at. Never throws. */
function tripBomTexts(buf) {
  try {
    if (!buf || buf.length < 2) return [];
    const b0 = buf[0], b1 = buf[1];
    const dec = (l) => { try { return new TextDecoder(l, { fatal: false }).decode(buf); } catch { return ""; } };
    if (buf.length >= 4 && b0 === 0x00 && b1 === 0x00 && buf[2] === 0xfe && buf[3] === 0xff) return [tripUtf32(buf.subarray(4), false)];
    if (b0 === 0xff && b1 === 0xfe) return buf.length >= 4 && buf[2] === 0x00 && buf[3] === 0x00 ? [tripUtf32(buf.subarray(4), true), dec("utf-16le")] : [dec("utf-16le")];
    if (b0 === 0xfe && b1 === 0xff) return [dec("utf-16be")];
    return [];
  } catch { return []; }
}
const TRIP_CHARSET_RE = /;\s*charset\s*=\s*("[^"]*"|[^;,\s]*)/i;
const TRIP_NO_CHARSET = Object.freeze({ labels: null, bad: "" });
/** the extra decoders a response's declared charset needs besides UTF-8 (`labels`, null when absent or UTF-8), or the
 *  declared name in `bad` when this runtime's TextDecoder cannot decode it (the body is then read as UTF-8 only and the
 *  response gets a not_scannable event when nothing matched). A UTF-16 label other than an explicit "utf-16le" is read
 *  both little- and big-endian (a BOM-less "utf-16" body is big-endian per RFC 2781; WHATWG reads it little-endian).
 *  Never throws. */
function tripCharset(contentType) {
  try {
    const m = TRIP_CHARSET_RE.exec(String(contentType || ""));
    if (!m) return TRIP_NO_CHARSET;
    const name = m[1].trim().replace(/^"|"$/g, "").trim();
    if (!name) return TRIP_NO_CHARSET;
    let enc;
    try { enc = new TextDecoder(name).encoding; } catch { return { labels: null, bad: name.slice(0, 40) }; }
    if (enc === "replacement") return { labels: null, bad: name.slice(0, 40) };   // WHATWG decodes these to U+FFFD only
    if (enc === "utf-8") return TRIP_NO_CHARSET;
    if (enc === "utf-16le" && name.toLowerCase() !== "utf-16le") return { labels: ["utf-16le", "utf-16be"], bad: "" };
    return { labels: [enc], bad: "" };
  } catch { return TRIP_NO_CHARSET; }
}
/** split `s` on the one-character `sep` outside RFC 9110 quoted-strings (inside quotes a backslash escapes the next
 *  character), so a `,` or `;` inside a quoted parameter value never splits it. */
function tripSplitUnquoted(s, sep) {
  const out = []; let cur = "", q = false, esc = false;
  for (const ch of s) {
    if (q) { cur += ch; if (esc) esc = false; else if (ch === "\\") esc = true; else if (ch === "\"") q = false; continue; }
    if (ch === "\"") { q = true; cur += ch; continue; }
    if (ch === sep) { out.push(cur); cur = ""; continue; }
    cur += ch;
  }
  out.push(cur);
  return out;
}
/** an Accept header without any charset parameter, shared by express() and worker(): parsed into media ranges and their
 *  parameters (quoted-string aware), every parameter NAMED charset (any case, any spacing) dropped, the rest kept as
 *  written and re-serialised (`;` between parameters, `, ` between ranges). If "charset" still appears anywhere (a
 *  quoted value, a reassembly attempt such as `;charcharset=xset=utf-16`, a malformed quote) the app gets `*` + `/*`
 *  instead: the result never carries a charset preference. Never throws. */
function tripStripAcceptCharset(acc) {
  try {
    const ranges = [];
    for (const r of tripSplitUnquoted(String(acc), ",")) {
      const parts = tripSplitUnquoted(r, ";").map((p) => p.trim());
      const media = parts.shift();
      if (!media) continue;
      const params = parts.filter((p) => p && p.split("=", 1)[0].trim().toLowerCase() !== "charset");
      ranges.push([media, ...params].join(";"));
    }
    const out = ranges.join(", ");
    return !out || /charset/i.test(out) ? "*/*" : out;
  } catch { return "*/*"; }
}
/** BLOCK mode (express): change the shared node:http request's headers in place for the app — no Range / If-Range (a
 *  partial response could split a marker across requests), no Accept-Charset and no charset parameter in Accept (a body
 *  in an odd charset could hide a marker), Accept-Encoding: identity (a body the app compresses itself could not be
 *  scanned). Returns an idempotent restore(): the wrapper calls it before anything leaves the guard (the head, a write,
 *  a flush, the end), so a compression() mounted OUTSIDE the guard still sees the client's real Accept-Encoding when it
 *  decides at writeHead time. Never throws (a request it cannot change is left as it is). */
function tripBlockRequest(req) {
  const none = () => {};
  try {
    const h = req && req.headers;
    if (!h || typeof h !== "object") return none;
    const saved = [];
    const put = (k, v) => { saved.push([k, Object.prototype.hasOwnProperty.call(h, k), h[k]]); if (v === undefined) delete h[k]; else h[k] = v; };
    for (const k of ["range", "if-range", "accept-charset"]) if (h[k] !== undefined) put(k, undefined);
    put("accept-encoding", "identity");
    const acc = h.accept;
    if (typeof acc === "string" && /charset/i.test(acc)) put("accept", tripStripAcceptCharset(acc));
    let restored = false;
    return () => {
      if (restored) return; restored = true;
      try { for (let i = saved.length - 1; i >= 0; i--) { const [k, had, v] = saved[i]; if (had) h[k] = v; else delete h[k]; } } catch { /* ignore */ }
    };
  } catch { return none; }
}
/** BLOCK mode (worker): the Request the handler gets — the same header changes as tripBlockRequest, on a new Request
 *  (an incoming Request's headers are immutable). Any failure returns the original request (fail-open). */
function tripBlockWorkerRequest(request) {
  try {
    const h = new Headers(request.headers);
    for (const k of ["range", "if-range", "accept-charset"]) h.delete(k);
    h.set("accept-encoding", "identity");
    const acc = h.get("accept");
    if (acc && /charset/i.test(acc)) h.set("accept", tripStripAcceptCharset(acc));
    try { return new Request(request, { headers: h }); } catch { return new Request(request, { headers: h, duplex: "half" }); }
  } catch { return request; }
}
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** true when any opaque token in what identityOf returned (a string, an array of strings, or an object's string values
 *  { session, user, key, ... }) is on the deny-set. Membership is tested DURING iteration and short-circuits on the
 *  first hit, so a deny-listed token is caught regardless of its position up to IDENTITY_SCAN_CAP examined values;
 *  non-strings and empty strings are skipped but still count toward the cap, so padding with nulls cannot make the scan
 *  unbounded. This reads only what identityOf hands back; it never touches the request body or a query string, and never
 *  records a token (raw or hashed). false = no deny-listed token (the request passes to the ordinary checks). */
function identityHit(v, denySet) {
  if (v === null || v === undefined) return false;
  if (typeof v === "string") return v !== "" && denySet.has(v);
  let arr;
  if (Array.isArray(v)) arr = v;
  else if (typeof v === "object") arr = Object.values(v);
  else return false;
  const end = Math.min(arr.length, IDENTITY_SCAN_CAP);
  for (let i = 0; i < end; i++) { const x = arr[i]; if (typeof x === "string" && x && denySet.has(x)) return true; }
  return false;
}
/** bound an operator-supplied identityOf result awaited in the request path: a thenable is raced against a timer so a
 *  slow / never-settling promise cannot stall the request; a non-thenable (the documented, ideal sync path) is returned
 *  as-is with no timer. On timeout the race resolves to the IDENTITY_TIMEOUT sentinel, which the caller treats as no
 *  identity (fail open) after telling onError. The timer is NOT unref'd — a hung identityOf (new Promise(()=>{}) holds
 *  no handle), so the ref keeps the loop alive the short time until the timeout fires and decide() can settle; it is
 *  cleared in .finally the moment the value settles, and is capped at identityTimeoutMs, so it only lives during an
 *  in-flight decide. Pure setTimeout: no dependency and no network code. */
function raceIdentity(result, ms) {
  if (!(result && typeof result.then === "function")) return result;
  let timer;
  const timeout = new Promise((resolve) => { timer = setTimeout(resolve, ms, IDENTITY_TIMEOUT); });
  return Promise.race([result, timeout]).finally(() => clearTimeout(timer));
}
const uaOf = (h) => String((typeof h?.get === "function" ? h.get("user-agent") : h?.["user-agent"]) ?? "").slice(0, 512);
/** the ONE canonical form a slam compares, used on both sides (the console's path and the request's path, each already
 *  percent-decoded once by rules.js requestContext; never decoded again here): '\' read as '/', repeated slashes
 *  collapsed, ';params' stripped from every segment, '.' and '..' resolved (clamped at the root), the trailing slash
 *  dropped, and lower case unless the app says its routes are case-sensitive (trap.caseSensitivePaths). Params are
 *  stripped BEFORE dots resolve, so '/a/..;/admin' is '/admin'. */
export function canonPath(p, caseSensitive) {
  const out = [];
  for (const raw of String(p).replace(/\\/g, "/").split("/")) {
    const seg = raw.split(";", 1)[0];
    if (seg === "" || seg === ".") continue;
    if (seg === "..") { out.pop(); continue; }
    out.push(seg);
  }
  const c = "/" + out.join("/");
  return caseSensitive ? c : c.toLowerCase();
}
/** a slam path in its canonical form (canonPath); null = refused ("/" or anything that canonicalises to it, empty, a
 *  wildcard, a query or fragment, whitespace, over 256 characters). */
export function slamPath(p, caseSensitive) {
  if (typeof p !== "string" || p.length < 2 || p.length > 256 || !p.startsWith("/") || /[?#*\s]/.test(p)) return null;
  let n;
  try { n = requestContext({ method: "GET", url: p, headers: {} }).path; } catch { return null; }
  const c = canonPath(n, caseSensitive);
  return c.length >= 2 && c.startsWith("/") && !/[*\s]/.test(c) ? c : null;
}
// ---- the slam DENY comparison: a superset of the one canonical form (XD031) ----------------------------------------
// canonPath / slamPath stay the ONE form every port reports. The deny check is wider on purpose, so an app that routes
// a path another plausible way can never reach a slammed route by that reading (a slam only ever denies more; "fail
// closed beats exact"). A request is denied when ANY of its readings, under ANY of the folds, equals the slam's path
// under the same fold (each fold applied to both sides; case-sensitive slams compare the case-preserved forms only).
// Readings (case preserved): R1 = canonPath (';params' stripped BEFORE dots resolve, as Tomcat / Jetty read them), R2 =
// dots resolved with ';params' KEPT as part of the segment, then params stripped from the surviving segments and
// empty ones dropped (an app that never treats ';' specially): '/a/..;/../b' and '/a/;/../b' are '/b' in R1, '/a/b' in R2.
// Folds: F1 = JS toLowerCase (the canonical form); F2 = each code point lowercased on its own (no Final_Sigma, U+0130
// -> 'i': Go's strings.ToLower, a per-character lower()); F3 = each code point upper- then lowercased on its own, a
// multi-character uppercase (ß -> SS) left as is (equal for every pair a simple case fold such as Go's EqualFold
// equates: ſ / s, ς / σ, K-sign / k, ϑ / θ). Full case folding (ß = ss) is not compared: JS and Go have none built in.
const ASCII_ONLY = /^[\x00-\x7f]*$/;
const lowerCp = (ch) => String.fromCodePoint(ch.toLowerCase().codePointAt(0));
function foldLowerEach(s) { let o = ""; for (const ch of s) o += lowerCp(ch); return o; }
function foldUpperLowerEach(s) { let o = ""; for (const ch of s) { const u = ch.toUpperCase(); o += lowerCp([...u].length === 1 ? u : ch); } return o; }
/** the folded forms of a case-preserved canonical path: [F1, F2, F3] (case-insensitive) or [the path] (case-sensitive) */
export function slamFolds(p, caseSensitive) {
  if (caseSensitive) return [p];
  const l = p.toLowerCase();
  return ASCII_ONLY.test(p) ? [l, l, l] : [l, foldLowerEach(p), foldUpperLowerEach(p)];
}
/** the case-preserved readings (R1, R2) of an already percent-decoded request path */
export function slamReadings(p) {
  const r1 = canonPath(p, true), kept = [];
  for (const seg of String(p).replace(/\\/g, "/").split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") { kept.pop(); continue; }
    kept.push(seg);
  }
  const r2 = "/" + kept.map((s) => s.split(";", 1)[0]).filter((s) => s !== "").join("/");
  return r1 === r2 ? [r1] : [r1, r2];
}
// ---- path parameters read from the RAW target (XD035, the JVM's REVIEW-AUTO-XD034 1, 2, 4, 8) ---------------------------
/** a ';' that starts a path parameter in a RAW segment: a raw ';', or an encoded one (%3B, any case, also nested:
 *  %253B, %25253B, ...); only a raw '/' ends a segment */
const RAW_PARAM = /;|%(?:25)*3b/i;
/** each RAW path segment cut at its first raw or encoded ';' (before any percent-decoding, so an encoded '/' inside a
 *  parameter, '/admin;%2Fx' or '/a;token=x%2FS3CR3T/.env', can never read as a segment boundary) */
export function cutRawParams(raw) {
  const s = String(raw);
  if (!RAW_PARAM.test(s)) return s;
  return s.split("/").map((seg) => { const m = RAW_PARAM.exec(seg); return m ? seg.slice(0, m.index) : seg; }).join("/");
}
/** the raw path of a request target: absolute form resolved, query and fragment cut, never decoded */
function rawPathOf(url) {
  let raw = String(url ?? "") || "/";
  if (/^https?:\/\//i.test(raw)) raw = absolutePathSearch(raw);
  const q = raw.search(/[?#]/);
  return q >= 0 ? raw.slice(0, q) : raw;
}
/** the extra reading a servlet container (or any app that reads ';params' before decoding) routes on: the raw path with
 *  each segment's parameters cut BEFORE percent-decoding, then decoded once ('/admin;%2Fx' reads '/admin'; decoding
 *  first makes it '/admin;/x' -> '/admin/x'). null when the raw path carries no raw or encoded ';'. */
export function slamRawReading(url) {
  const raw = rawPathOf(url);
  return RAW_PARAM.test(raw) ? lenientDecode(cutRawParams(raw)) : null;
}
/** the second raw reading (REVIEW-AUTO-XD035 1): each RAW segment cut ONLY at a literal ';' (an encoded %3B stays part of
 *  the segment), then decoded once, so R2 resolves dots with a decoded ';' kept ('/api/x/..%3B/../../admin;%2Fx' reads
 *  '/api/admin'). null when the raw path carries no literal ';' (R2 of the decoded path already covers it). */
export function slamLiteralReading(url) {
  const raw = rawPathOf(url);
  return raw.includes(";") ? lenientDecode(raw.split("/").map((seg) => seg.split(";", 1)[0]).join("/")) : null;
}
/** the path a reporter (events, trap events) sends to the console, built from the RAW target: absolute form resolved,
 *  query and fragment cut, capped at the path cap the rules read, each raw segment cut at its first raw or encoded ';',
 *  decoded, any decoded ';' cut too, then the event path shape (leading '/', printable ASCII, 512). A jsessionid or any
 *  other path parameter never leaves the server ('/a;token=x%2FS3CR3T/.env' is '/a/.env'). The local onEvent feed keeps
 *  the decoded request path, as before. */
export function reportPath(url) {
  const d = lenientDecode(cutRawParams(rawPathOf(url).slice(0, CONSTANTS.pathMax))).split("/").map((seg) => seg.split(";", 1)[0]).join("/");
  return (d.startsWith("/") ? d : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/";
}
/** whether the RAW path (query and fragment cut, before decoding) carries a path parameter: a raw or encoded ';'. Only
 *  then can the decoded onEvent path hold one ('/a;token=x%2FS3CR3T' decodes to '/a;token=x/S3CR3T'). */
function rawHasPathParam(url) {
  return /;|%(?:25)*3b/i.test(rawPathOf(url));
}
/** every reading of a request under every fold, computed ONCE per request (then compared with each slam): the rules'
 *  decoded path and, when the raw target carries a path parameter, the raw ';params' readings (cut at a raw or encoded
 *  ';', and cut at a literal ';' only; a slam only ever denies more, so the union is compared) */
function slamRequestForms(p, caseSensitive, url) {
  const rs = slamReadings(p);
  if (url !== undefined) for (const rr of [slamRawReading(url), slamLiteralReading(url)]) if (rr !== null) for (const r of slamReadings(rr)) if (!rs.includes(r)) rs.push(r);
  return rs.map((r) => slamFolds(r, caseSensitive));
}
/** whether a request (its readings x folds) reaches a slam's path under the same fold */
function slamFoldHit(forms, s) {
  for (const f of forms) for (let i = 0; i < f.length; i++) if (f[i] === s.folds[i]) return true;
  return false;
}
/** a raw request target a slam cannot read whole: a raw '#' anywhere (servers differ on where the path ends), or a raw
 *  path (absolute form handled, query removed, before decoding) longer than the path cap the rules read. While any
 *  slam is active such a request is refused (403), never matched on a cut path. */
export function slamUnreadable(url) {
  let raw = String(url ?? "/");
  if (raw.includes("#")) return true;
  if (/^https?:\/\//i.test(raw)) raw = absolutePathSearch(raw);
  const q = raw.indexOf("?");
  return (q >= 0 ? raw.slice(0, q) : raw).length > CONSTANTS.pathMax;
}
/** a raw query (absolute form handled, before decoding) longer than the query cap the rules read: while a slammed RULE
 *  covers the request it is refused (403), never matched on a cut query (XD031 fix round, item 1). */
export function slamQueryLong(url) {
  let raw = String(url ?? "/");
  if (/^https?:\/\//i.test(raw)) raw = absolutePathSearch(raw);
  const h = raw.indexOf("#");
  if (h >= 0) raw = raw.slice(0, h);
  const q = raw.indexOf("?");
  return q >= 0 && raw.length - q - 1 > CONSTANTS.queryMax;
}
/** an absolute-form target ("GET http://host/p") a path slam cannot read one way: an empty authority ("http:///admin":
 *  the WHATWG parser takes "admin" as the host and "/" as the path, a url.parse / net/http router "/admin"), a '\' in
 *  the authority, or a WHATWG path that differs from the raw text after the authority (each read as the slam reads a
 *  path: percent-decoded once, then canonPath with case kept). A target the WHATWG parser rejects is read by its raw
 *  text alone (absolutePathSearch), so it cannot disagree. While a path slam is active such a target is refused. */
export function slamAbsoluteSplit(url) {
  const raw = String(url ?? "/");
  if (!/^https?:\/\//i.test(raw)) return false;
  const rest = raw.replace(/^https?:\/\//i, "");
  const ai = rest.search(/[/?#]/);
  const auth = ai < 0 ? rest : rest.slice(0, ai);
  if (auth === "" || auth.includes("\\")) return true;
  const after = ai < 0 ? "/" : rest[ai] === "/" ? rest.slice(ai) : "/" + rest.slice(ai);
  let w;
  try { w = new URL(raw).pathname; } catch { return false; }
  const read = (s) => { const q = s.search(/[?#]/); return canonPath(lenientDecode(q >= 0 ? s.slice(0, q) : s), true); };
  return read(w) !== read(after);
}
/** the rules that read the request body (rules.json "procedure" names the body): a slam on one of them applies the
 *  block-mode body refusals in observe mode too (a body it could not read whole is refused, never waved through).
 *  A rule added here that can match a body of 2 bytes or fewer must also change expressBodyUnread, which keeps a parsed
 *  1-2 byte {} as read (PR #116 review LOW). */
export const SLAM_BODY_RULES = Object.freeze(["ssrf.metadata-host", "money.negative-amount"]);

// ---- request bodies the built-in Worker / Express middleware did not read whole (a slammed body rule refuses them) ----
// The same checks as front/shared.js bodyText (two Content-Type values, any Content-Encoding but identity, a charset
// given twice) plus a charset outside UTF-8 / ASCII, since the Worker keeps one UTF-8 view only. front/ is not part of
// the published package, so the library cannot import it: test/defend-slam.test.js holds the two in step.
/** set by worker() on a request whose body stream exists (fetch Request headers may carry no Content-Length for it) */
const BODY_PRESENT = Symbol("xdefend.bodyPresent");
const WORKER_UTF8 = new Set(["", "utf-8", "utf8", "unicode-1-1-utf-8", "us-ascii", "ascii"]);
/** true when a Worker request's headers say its body cannot be read faithfully as UTF-8 text. Never throws. */
function workerBodyProblem(headers) {
  try {
    const ct = String(headers.get("content-type") ?? "").trim();
    if (ct.split(";")[0].includes(",")) return true;   // fetch Headers joins two Content-Type values with ", "
    if (String(headers.get("content-encoding") ?? "").toLowerCase().split(",").some((x) => { const c = x.trim(); return c && c !== "identity"; })) return true;
    const m = [...ct.matchAll(/;\s*charset\s*=\s*"?([^";,\s]*)"?/gi)];
    return m.length > 1 || (m.length === 1 && !WORKER_UTF8.has(m[0][1].toLowerCase()));
  } catch { return true; }
}
/** the first max+1 bytes of a ReadableStream (the rest is never read: the reader is cancelled) */
async function workerReadPrefix(stream, max) {
  const reader = stream.getReader();
  const parts = [];
  let n = 0;
  try {
    while (n <= max) { const { done, value } = await reader.read(); if (done) break; if (value && value.byteLength) { parts.push(value); n += value.byteLength; } }
  } finally { try { reader.cancel().catch(() => {}); } catch { /* ignore */ } }
  const all = new Uint8Array(n);
  let o = 0;
  for (const x of parts) { all.set(x, o); o += x.byteLength; }
  return { bytes: all, more: n > max };
}
/** Express / node:http: true when the request carries a body (Content-Length > 0, or a Transfer-Encoding; on HTTP/2,
 *  which needs neither, any request whose stream did not end with its headers) that no body parser consumed: req.body
 *  undefined (Express 5, or no parser before the guard), or an empty {} that no Express 4 parser read (no req._body):
 *  Express 4's body-parser default for a type it does not take, also when the stream has ENDED because something else
 *  read it (busboy / multer / a manual read, then the JSON parser's {}: 0.1.10 item 20). Only a declared body of 1-2
 *  bytes whose stream ENDED keeps an empty {} as read: Express 5's parse of a literal "{}" sets no req._body, and no
 *  rule in SLAM_BODY_RULES matches 2 bytes; a stream nobody read (readableEnded not true) stays unread. */
/** failClosedUnknownLength (0.1.10 item 21): true when the request carries a body whose length nothing declares. The
 *  same rule in every port (W11D-3, AUTO-SEC-W11D2 1): a Transfer-Encoding header = unknown, even with a Content-Length
 *  (RFC 9112: Transfer-Encoding wins); else a Content-Length counts only as ASCII digits 0-9 (space / tab around them
 *  allowed), anything else (a sign, a list, other digits, a line break) = unknown, with or without a body; else (neither
 *  header) a non-empty body handed to the guard (a non-empty string, an object with a key, a non-empty array or byte
 *  view) = unknown. Never throws. */
function owsTrim(v) { return String(v ?? "").replace(/^[ \t]+|[ \t]+$/g, ""); }
function unknownLength(header, body) {
  try {
    if (owsTrim(header("transfer-encoding"))) return true;
    const cl = owsTrim(header("content-length"));
    if (cl) return !/^[0-9]+$/.test(cl);
    if (body === undefined || body === null) return false;
    if (typeof body === "string") return body.length > 0;
    if (ArrayBuffer.isView(body)) return body.byteLength > 0;
    if (Array.isArray(body)) return body.length > 0;
    if (typeof body === "object") return Object.keys(body).length > 0;
    return true;
  } catch { return true; }
}
function expressBodyUnread(req) {
  try {
    const h = req.headers || {};
    const cl = Number(String(h["content-length"] ?? "").trim() || "0");
    const te = String(h["transfer-encoding"] ?? "").trim();
    const h2 = Number(req.httpVersionMajor) >= 2 && req.stream?.endAfterHeaders !== true;
    if (!((Number.isFinite(cl) && cl > 0) || te || h2)) return false;
    const b = req.body;
    if (b === undefined || b === null) return true;
    if (req._body === true) return false;
    if (!(typeof b === "object" && !Array.isArray(b) && !ArrayBuffer.isView(b) && Object.keys(b).length === 0)) return false;
    // PR #116 review LOW: only a stream that ENDED (Express 5's parse of a literal "{}") keeps a 1-2 byte {} as read; a
    // stream nobody read at all (a skipped content type) stays unread
    return !(req.readableEnded === true && Number.isFinite(cl) && cl > 0 && cl <= 2);
  } catch { return true; }
}
/** the slam list of a verified console answer, bounded again here: at most SLAM_MAX, uuid ids, a known rule id and/or
 *  a refused-if-broad path, each for 1 s to a day. An entry with anything wrong is dropped whole. */
function parseSlams(list, t, caseSensitive) {
  const out = [];
  for (const s of list.slice(0, SLAM_MAX)) {
    if (!s || typeof s !== "object" || typeof s.id !== "string" || !UUID_RE.test(s.id)) continue;
    const ms = clamp(s.seconds, 0, 0, 86_400) * 1000;
    if (!(ms > 0)) continue;
    const hasRule = s.ruleId !== undefined && s.ruleId !== null, hasPath = s.path !== undefined && s.path !== null;
    const ruleId = hasRule && typeof s.ruleId === "string" && RULE_IDS.includes(s.ruleId) ? s.ruleId : null;
    const path = hasPath ? slamPath(s.path, caseSensitive) : null;
    if ((hasRule && !ruleId) || (hasPath && !path) || (!ruleId && !path)) continue;
    // every slam carries the one method Xtarwall proved (HEAD read as GET); an entry without one is dropped, never "every method"
    if (typeof s.method !== "string" || !/^[A-Z]{3,7}$/.test(s.method)) continue;
    const method = s.method === "HEAD" ? "GET" : s.method;
    const e = { id: s.id, path, method, ruleId, until: t + ms };
    // the deny comparison's folded forms of the case-preserved path (not enumerable: never reported)
    if (path) Object.defineProperty(e, "folds", { value: Object.freeze(slamFolds(slamPath(s.path, true), caseSensitive)) });
    out.push(Object.freeze(e));
  }
  return out;
}

// ---- RISING rules (W13U-x5): the org's brain "rising attack" rules from the VERIFIED pull answer ---------------------
// The console's signed pull carries `rising`: [{ id: "g2.v1.<slug>", attack, week, match: [rules.js ids], action }].
// A rule TAGS a request a listed rule of this guard matched (one more event, ruleId = the rising id, same action and
// source); action "block" (strictly) also blocks such a request even in observe mode (never with allowBlock: false).
// Shared vectors: conformance/rising-cases.json. Each answer carrying `rising` replaces the whole list; a value that is
// not an array (or a pull answer without the field) = no rules. An entry is ignored when its id does not fit the brain's
// pattern (or is over 64 characters, the console's column), repeats an earlier id, or lists no rule this guard ships.
export const RISING_MAX = 64;
/** at most this many rising tags (extra events) per matched request: the first ones, in list order (W13U-x5F) */
export const RISING_TAGS_MAX = 8;
export const RISING_ID_RE = /^g2\.v1\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$/;
/** the rising list of a verified console answer, bounded again here; [] for anything that is not an array. */
export function parseRising(list) {
  const out = [];
  if (!Array.isArray(list)) return out;
  const seen = new Set();
  for (const r of list.slice(0, RISING_MAX)) {
    if (!r || typeof r !== "object" || Array.isArray(r)) continue;
    const id = r.id;
    if (typeof id !== "string" || id.length > 64 || !RISING_ID_RE.test(id) || seen.has(id)) continue;
    if (!Array.isArray(r.match)) continue;
    const match = [];
    for (const m of r.match.slice(0, RULE_IDS.length * 2)) if (typeof m === "string" && RULE_IDS.includes(m) && !match.includes(m)) match.push(m);
    if (!match.length) continue;
    seen.add(id);
    out.push(Object.freeze({ id, match: Object.freeze(match), action: r.action === "block" ? "block" : "observe" }));
  }
  return out;
}

// ---- CONTAIN (opt-in, OFF by default): no network code; the guard only CALLS the app's own hooks -------------------
// Nothing here runs unless the app sets contain: true AND mode: "block" itself (a console answer can never arm it) AND
// supplies the hook. The guard never ends a session, rotates a key or turns anything off on its own: your hook does.
const CONTAIN_HOOKS = ["identify", "onEvict", "onRotate", "onIsolate"];
const CONTAIN_SEEN_MAX = 10_000;   // per hook: the dedupe table never grows past this (oldest key leaves first)
const CONTAIN_IDENTITY_MAX_BYTES = 4096;  // a userId / sessionId longer than this (UTF-8 bytes) is refused, never cut short
const CONTAIN_ROTATING_MS = 600_000; // an in-flight rotate holds its key at most this long (as PHP's ROTATING_TTL)
const CONTAIN_LIVE_MAX = 256;      // per hook: its calls holding a running slot; past this a call is not started (failed, retried later)
const CONTAIN_ALIVE_FACTOR = 4;    // per hook: calls really still pending (reclaimed stalled ones included); at 4 x CONTAIN_LIVE_MAX
                                   // a call is not started (the block / tarpit / mark itself still applies: never fail open)
const utf8 = new TextEncoder();
/** SHA-256 of bytes as lower-case hex, synchronous (the evict dedupe key is taken on the request path, and this file
 *  imports nothing from node: so it runs unchanged in a Worker). */
const SHA_K = new Uint32Array([0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
function sha256Hex(bytes) {
  const n = bytes.length, padded = new Uint8Array(((n + 9 + 63) >> 6) << 6);
  padded.set(bytes); padded[n] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(n / 0x20000000)); dv.setUint32(padded.length - 4, (n << 3) >>> 0);
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const W = new Uint32Array(64), rotr = (x, r) => (x >>> r) | (x << (32 - r));
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3), s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + W[i]) | 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  return Array.from(H, (x) => x.toString(16).padStart(8, "0")).join("");
}
/** the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (no two identities share one; null is "-"); the
 *  same key the Python and Go ports use. */
function identityKey(sid, uid) {
  const parts = [sid, uid].map((v) => (v === null ? utf8.encode("-") : (() => { const b = utf8.encode(v); const p = utf8.encode(`${b.length}:`); const o = new Uint8Array(p.length + b.length); o.set(p); o.set(b, p.length); return o; })()));
  const out = new Uint8Array(parts[0].length + 1 + parts[1].length);
  out.set(parts[0]); out[parts[0].length] = 0x7c; out.set(parts[1], parts[0].length + 1);
  return sha256Hex(out);
}
/** a string (or a finite number, as text) capped at n characters; anything else is null. */
const capStr = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : typeof v === "number" && Number.isFinite(v) ? String(v).slice(0, n) : null);
/** the path of a request target, no query or fragment, printable ASCII only, at most 512 characters. */
const pathOf = (u) => {
  let s = String(u ?? "/");
  if (/^https?:\/\//i.test(s)) { try { s = new URL(s).pathname; } catch { s = "/"; } }
  s = s.split(/[?#]/, 1)[0];
  return (s.startsWith("/") ? s : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/";
};
/** a header value from a plain or a Fetch Headers object, lower-cased ("" when absent). */
const hdr = (h, n) => { const v = typeof h?.get === "function" ? h.get(n) : h?.[n]; return String((Array.isArray(v) ? v[0] : v) ?? "").trim().toLowerCase(); };
/** a header is there at all (an empty value counts); a header object that cannot be read counts as a browser. */
const present = (h, n) => { try { if (!h) return false; if (typeof h.get === "function") return h.get(n) !== null && h.get(n) !== undefined; return h[n] !== undefined && h[n] !== null; } catch { return true; } };
/** the host[:port] of an absolute http(s) URL (default port dropped), lower case; null when it is not one. */
const hostOf = (u) => { if (!/^https?:\/\//i.test(u)) return null; try { const x = new URL(u); return x.host.toLowerCase() || null; } catch { return null; } };
/** the request looks like a browser's: any Sec-Fetch-* header, an Origin (also "null" or empty),
 *  Upgrade-Insecure-Requests, or a Referer that is not this origin (one that cannot be read, or no Host, is a mark). */
function browserMarked(h) {
  if (["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user"].some((n) => hdr(h, n))) return true;
  if (present(h, "origin") || present(h, "upgrade-insecure-requests")) return true;
  if (present(h, "referer")) { const host = hdr(h, "host"); return !host || hostOf(hdr(h, "referer")) !== host; }
  return false;
}
/** a decoy-ROUTE hit or a honey-record read may end a session or isolate only when the request is your own page's
 *  script calling your own origin: a link, an <img>, a prefetch or a form from another site can make a real user's
 *  browser send it (cookies included), and that must never log them out or switch anything off. Sec-Fetch-Site same-origin with mode cors / same-origin and dest empty (fetch / XHR); a
 *  browser without Sec-Fetch-* must send an Origin whose host is the Host header. Anything else: no evict. */
function sameOriginScript(h) {
  const site = hdr(h, "sec-fetch-site");
  if (site) return site === "same-origin" && (hdr(h, "sec-fetch-mode") === "cors" || hdr(h, "sec-fetch-mode") === "same-origin") && hdr(h, "sec-fetch-dest") === "empty";
  const origin = hdr(h, "origin"), host = hdr(h, "host");
  if (!origin || !host || origin === "null") return false;
  try { return new URL(origin).host === host; } catch { return false; }
}
/** one bounded delay per tarpitted answer: at most maxConcurrent waiting at once, at most ONE waiting per source (keyed
 *  as the guard keys a source: an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4; an unparsable value as itself),
 *  each at most delayMs; no free slot = no delay (fail open). The slot is released in finally, and at once when
 *  `signal` aborts (the client hung up). */
function makeTarpit(cfg) {
  const c = Object.assign(Object.create(null), cfg === true ? {} : cfg);
  const delayMs = clamp(c.delayMs, 5000, 0, 30_000);
  const maxConcurrent = clamp(c.maxConcurrent, 32, 1, 1024);
  const sources = new Set();  // source keys with a wait in progress (at most one each)
  let active = 0, applied = 0, skipped = 0, peak = 0;
  async function hold(signal, source) {
    let key = null;
    if (typeof source === "string" && source) { try { key = sourceKey(source) || source; } catch { key = source; } }
    if (delayMs <= 0 || active >= maxConcurrent || signal?.aborted || (key !== null && sources.has(key))) { skipped++; return false; }
    active++; applied++; if (active > peak) peak = active;
    if (key !== null) sources.add(key);
    try {
      await new Promise((resolve) => {
        let done = false, h = null;
        const finish = () => { if (done) return; done = true; if (h !== null) clearTimeout(h); try { signal?.removeEventListener?.("abort", finish); } catch { /* ignore */ } resolve(); };
        h = setTimeout(finish, delayMs);
        if (h && typeof h === "object" && typeof h.unref === "function") h.unref();
        if (signal && typeof signal.addEventListener === "function") signal.addEventListener("abort", finish, { once: true });
      });
    } finally { active--; if (key !== null) sources.delete(key); }
    return true;
  }
  return { hold, stats: () => ({ active, applied, skipped, peak, delayMs, maxConcurrent }) };
}
/** the app's contain hooks: each called with frozen, null-prototype arguments of documented fields only (ctx strings
 *  capped; the identity whole), never awaited on the request path, deduped per (hook, key) for dedupeSeconds and
 *  capped per hook per minute (one hook's flood never uses up another's room); at most CONTAIN_LIVE_MAX calls of each
 *  hook hold a running slot, and at most CONTAIN_ALIVE_FACTOR x that many are pending at once, stalled ones whose slot
 *  was reclaimed after CONTAIN_ROTATING_MS included. A throw, a rejection or a timeout goes to onError; the request is
 *  unaffected. slotNow = the clock for slot age (monotonic unless the app injected its own `now`). */
function makeContain(c, onError, now, slotNow = now) {
  const hooks = Object.assign(Object.create(null), { evict: c.onEvict || null, rotate: c.onRotate || null, isolate: c.onIsolate || null });
  const identify = c.identify || null;
  const table = (v) => new Map((v && typeof v === "object" ? Object.entries(v) : []).filter(([k, x]) => typeof k === "string" && typeof x === "string" && x.length > 0 && x.length <= 256).slice(0, 1000));
  const keys = table(c.keys), comps = table(c.components);
  // isolate on a decoy-ROUTE hit is opt-in per decoy, and (like a honey read) needs a verified identity on a same-origin
  // script request; a canary key isolates whenever its decoy is mapped in `components`
  const routeIsolate = new Set((Array.isArray(c.isolateOnRoute) ? c.isolateOnRoute : []).filter((x) => typeof x === "string").slice(0, 1000));
  if (routeIsolate.size && !identify) onError(new Error("live guard: trap.isolateOnRoute needs trap.identify (a route isolates only for a verified identity); no route will isolate"));
  // a key reference is rotated at most ONCE per process: a leaked canary that keeps being presented must not rotate
  // your real key every dedupeSeconds (keyRefs come only from the <= 1,000-entry `keys` table, so this stays bounded)
  // `rotated` is marked only after the hook resolves; a FAILED rotate may run again (after dedupeSeconds), and
  // `inflight[kind]` (key -> this call's own hold { at }) stops two concurrent hits from running the same hook for the
  // same key twice (every kind: an evict / isolate still running past dedupeSeconds is not started again either). A
  // hold older than CONTAIN_ROTATING_MS is stale (a promise that never settles must not block the key for good): the
  // next hit starts the hook again (onError told, stats.rearmed counted). A call frees only its OWN hold.
  const rotated = new Set(), inflight = Object.create(null);
  for (const kind of Object.keys(hooks)) inflight[kind] = new Map();
  let asyncWarned = false, typeWarned = false;
  // a hook promise that has not settled after hookTimeoutMs (default 30 s) is counted failed, but it keeps its running
  // slot until it settles or for CONTAIN_ROTATING_MS at most (a promise cannot be cancelled: give your hook its own
  // I/O timeouts too): stalled hooks free their running slots after that (one onError per start that freed slots, with
  // the count; the stalled promise itself may still be pending). `alive` counts the promises really pending
  // (decremented only when one settles, never by the reclaim): at CONTAIN_ALIVE_FACTOR x CONTAIN_LIVE_MAX of one hook
  // kind, that hook is NOT started until calls return (onError told; stats.saturated true, stats.alive[kind] shows it).
  // The block / tarpit / mark is decided elsewhere and always still applies.
  const hookTimeoutMs = clamp(c.hookTimeoutMs, 30_000, 10, 300_000);
  const live = Object.create(null), slots = Object.create(null), alive = Object.create(null);
  for (const kind of Object.keys(hooks)) { live[kind] = 0; slots[kind] = new Set(); alive[kind] = 0; }
  /** frees the running slots of this hook's calls started CONTAIN_ROTATING_MS ago or more (whoever removes a call's
   *  record decrements `live`, so a late settle never frees a slot twice); returns how many it freed (told later) */
  function reclaim(kind, t) {
    let n = 0;
    for (const rec of slots[kind]) {
      if (t - rec.at < CONTAIN_ROTATING_MS) continue;
      slots[kind].delete(rec); live[kind]--; n++;
    }
    return n;
  }
  const perMinute = clamp(c.maxPerMinute, 30, 1, 1000), dedupeMs = clamp(c.dedupeSeconds, 300, 10, 86_400) * 1000;
  const per = Object.create(null);
  for (const kind of Object.keys(hooks)) per[kind] = { seen: new Map(), winAt: -Infinity, winN: 0 };
  let called = 0, deduped = 0, dropped = 0, failed = 0, rearmed = 0;
  /** call one hook (dedupe + cap first); the returned promise never rejects and resolves true only when the hook
   *  returned in time (false = it threw, rejected or timed out). null = not called. */
  function call(kind, key, args) {
    const f = hooks[kind];
    if (!f) return null;
    const st = per[kind], t = now(), k = String(key), last = st.seen.get(k);
    const held = inflight[kind].get(k);
    if ((kind === "rotate" && rotated.has(k)) || (held !== undefined && t - held.at < CONTAIN_ROTATING_MS)) { deduped++; return null; }
    if (last !== undefined && t - last < dedupeMs) { deduped++; return null; }
    if (t - st.winAt >= 60_000) { st.winAt = t; st.winN = 0; }
    if (st.winN >= perMinute) { dropped++; onError(new Error(`live guard: contain ${kind} cap (${perMinute} a minute) reached; hook not called`)); return null; }
    st.winN++;
    st.seen.delete(k);
    if (st.seen.size >= CONTAIN_SEEN_MAX) st.seen.delete(st.seen.keys().next().value);
    st.seen.set(k, t);
    const mine = { at: t };
    if (held !== undefined) {
      rearmed++;
      onError(new Error(`live guard: a contain ${kind} of this ${kind === "rotate" ? "key reference" : kind === "evict" ? "identity" : "component"} has not returned after ${Math.round((t - held.at) / 1000)} s; started again (the earlier call may still be running)`));
    }
    inflight[kind].set(k, mine);
    called++;
    const free = () => { if (inflight[kind].get(k) === mine) inflight[kind].delete(k); };
    const fail = (e, keep = false) => { if (!keep) free(); failed++; onError(e); };
    // this hook's running limit: stalled evicts never block a rotate; a call not started frees its dedupe entry. Order:
    // reclaim (count only), slot cap, alive ceiling, start; the freed slots are told once, after the start decision
    const ts = slotNow();
    const freed = live[kind] >= CONTAIN_LIVE_MAX ? reclaim(kind, ts) : 0;
    const tellFreed = () => { if (freed > 0) onError(new Error(`live guard: ${freed} contain ${kind} hook call(s) have not returned after ${Math.round(CONTAIN_ROTATING_MS / 1000)} s; their running slots are freed (the calls may still be running)`)); };
    const aliveMax = CONTAIN_ALIVE_FACTOR * CONTAIN_LIVE_MAX;
    if (live[kind] >= CONTAIN_LIVE_MAX) { tellFreed(); st.seen.delete(k); fail(new Error(`live guard: ${CONTAIN_LIVE_MAX} contain ${kind} hooks still running; ${kind} hook not started`)); return null; }
    if (alive[kind] >= aliveMax) { tellFreed(); st.seen.delete(k); fail(new Error(`live guard: ${aliveMax} contain ${kind} hook calls still alive (stalled ones included); ${kind} hook not started (the containment itself still applies)`)); return null; }
    live[kind]++; alive[kind]++;
    tellFreed();
    const slot = { at: ts };
    slots[kind].add(slot);
    const release = () => { if (slots[kind].delete(slot)) live[kind]--; };
    let settled = false, timer = null;
    const finish = (ok, e) => {
      // a timed-out call keeps its key in `inflight` AND its running slot until the promise settles (it keeps running:
      // no second call for that key meanwhile) or the slot is reclaimed after CONTAIN_ROTATING_MS; a late success marks
      // a rotate's key rotated (once per process), a late failure frees the key for a retry; the counters stay as they are
      if (settled) { release(); free(); if (ok && kind === "rotate") rotated.add(k); return; }
      settled = true;
      if (timer !== null) clearTimeout(timer);
      if (!timedOut) release();
      if (ok) { free(); if (kind === "rotate") rotated.add(k); } else fail(e, timedOut);
    };
    let timedOut = false;
    return new Promise((resolve) => {
      timer = setTimeout(() => { timedOut = true; finish(false, new Error(`live guard: contain ${kind} hook timed out after ${hookTimeoutMs} ms; counted failed`)); resolve(false); }, hookTimeoutMs);
      if (timer && typeof timer === "object" && typeof timer.unref === "function") timer.unref();
      // each call runs on its own (a stalled hook never holds back another); its dedupe time is stamped when it starts
      Promise.resolve().then(() => { if (st.seen.has(k)) st.seen.set(k, now()); return f(...args); })
        .then(() => { alive[kind]--; finish(true); return !timedOut; }, (e) => { alive[kind]--; finish(false, e); return false; }).then(resolve, () => resolve(false));
    });
  }
  /** the app's identify(req), read on the hit request only; a throw = no identity (logged). It must return a
   *  SERVER-VERIFIED identity (a session your app already checked, a JWT whose signature you verified), never a raw
   *  header or an unverified token: evict ends that session. It must be synchronous: a promise = no identity, and
   *  onError is told once (a rejection is caught, never left unhandled). */
  function identity(req) {
    let r = null;
    if (identify) { try { r = identify(req); } catch (e) { onError(e); r = null; } }
    if (r && typeof r.then === "function") {
      try { r.then(undefined, () => {}); } catch { /* a broken thenable: ignore */ }
      if (!asyncWarned) { asyncWarned = true; onError(new Error("live guard: trap.identify returned a promise; it must return { userId, sessionId } synchronously (no identity used, nothing evicted or isolated)")); }
      r = null;
    }
    const id = Object.create(null);
    id.userId = null; id.sessionId = null;
    if (r && typeof r === "object") {
      try {
        const raw = [r.userId, r.sessionId], got = raw.map((v) => capStr(v, Infinity));
        if (raw.some((v, i) => v !== null && v !== undefined && v !== "" && got[i] === null) && !typeWarned) {
          typeWarned = true; onError(new Error("live guard: trap.identify returned a userId / sessionId that is not a string or number (a UUID object? use String()); that value is not used"));
        }
        // passed WHOLE (a cut-short id would end the wrong session or none); one over the limit is refused
        if (got.some((v) => v !== null && utf8.encode(v).length > CONTAIN_IDENTITY_MAX_BYTES)) {
          onError(new Error(`live guard: trap.identify returned a userId / sessionId over ${CONTAIN_IDENTITY_MAX_BYTES} bytes; refused (no identity used, nothing evicted or isolated)`));
        } else { id.userId = got[0]; id.sessionId = got[1]; }
      } catch (e) { onError(e); }
    }
    return Object.freeze(id);
  }
  return { call, identity, hasEvict: !!hooks.evict, hasIdentify: !!identify, routeIsolates: (d) => routeIsolate.has(d), keyFor: (d) => keys.get(d) ?? null, componentFor: (d) => comps.get(d) ?? null,
    // alive: per kind, calls really unfinished (stalled ones included); saturated: some kind is at its alive ceiling, so
    // its new calls are not started until calls return. The same shape in every port (decision 11+12 (a)).
    stats: () => {
      const a = { evict: alive.evict ?? 0, rotate: alive.rotate ?? 0, isolate: alive.isolate ?? 0 };
      const saturated = Object.values(a).some((n) => n >= CONTAIN_ALIVE_FACTOR * CONTAIN_LIVE_MAX);
      return { called, deduped, dropped, failed, rearmed, alive: a, saturated };
    } };
}

/**
 * No reporter = local-only mode (no network call of any kind). reporter = createConsoleReporter(...) from
 * @xtarwall/xdefend-console (or any object with attach, event, tick, pull and drain).
 * @param {{ reporter?: { attach: Function, event: Function, tick: Function, pull: Function, drain: Function },
 *   mode?: "observe"|"block", allowBlock?: boolean,
 *   disable?: string[], rules?: object[], decoys?: { inspect: Function, report: Function },
 *   blockSeconds?: number, rateLimit?: { matches: number, perSeconds: number, holdSeconds: number } | false,
 *   inspectBody?: boolean, ipOf?: (req: any) => string | undefined, workerInspectBody?: boolean, maxBody?: number,
 *   strictUploads?: boolean, trap?: { slam?: boolean, caseSensitivePaths?: boolean }, hints?: boolean,
 *   identityOf?: (info: any) => (string | string[] | object | null | Promise<string | string[] | object | null>),
 *   denyList?: Iterable<string>, identityTimeoutMs?: number,
 *   eventIdentity?: (info: any) => ({ kind: string, hash: string, hash_key_id: string } | null),
 *   identityList?: any, quarantine?: boolean | { seconds?: number },
 *   quarantineIdentity?: (info: any) => ({ kind: string, hash: string, hash_key_id: string } | null),
 *   responseTripwire?: { markers: Iterable<string>, maxScan?: number, onTimeout?: "open" | "closed" } | false,
 *   now?: () => number, onError?: (e: unknown) => void }} opts
 */
export function createLiveGuard(opts = {}) {
  if (!opts || typeof opts !== "object") throw new Error("live guard: options must be an object");
  // a snapshot of the caller's OWN options on a null prototype: an inherited (polluted) property can never configure
  // a reporter, switch the mode or replace a callback
  const o = Object.assign(Object.create(null), opts);
  // the console settings live in the plug-in: given here, they are refused rather than silently meaning local-only
  const given = ["consoleUrl", "orgId", "tripKey", "fetch"].filter((k) => o[k] !== undefined && o[k] !== null);
  if (given.length) throw new Error(`live guard: ${given.join(", ")} belong to the console plug-in: pass reporter: createConsoleReporter({ consoleUrl, orgId, tripKey }) from @xtarwall/xdefend-console, or leave them out for local-only mode`);
  // a reporter is an object with all five methods; anything else given (an empty value too) is refused
  let reporter = null;
  if (o.reporter !== undefined && o.reporter !== null) {
    const r = o.reporter;
    if (!r || typeof r !== "object" || !["attach", "event", "tick", "pull", "drain"].every((m) => typeof r[m] === "function")) throw new Error("live guard: reporter must be createConsoleReporter(...) (an object with attach, event, tick, pull and drain)");
    reporter = r;
  }
  const local = reporter === null;
  const localMode = o.mode === "block" ? "block" : "observe";
  const allowBlock = o.allowBlock !== false;
  const hints = o.hints !== false;   // local-only mode: one console.info line per process (hintOnce); false = never
  const strictUploads = o.strictUploads === true;   // opt-in, default off: see GUARD.strictUploads and info.unscanned below
  // opt-in, default off (0.1.10 item 21): under a slammed body-reading rule, a body with no Content-Length (chunked, or
  // HTTP/2 with neither header) is treated as not read whole: an earlier reader may have consumed part of it unseen
  const failClosedUnknownLength = o.failClosedUnknownLength === true;
  const off = new Set(o.disable || []);
  const rules = (o.rules || RULES).filter((r) => !off.has(r.id));
  const decoys = o.decoys || null;
  const B = GUARD.blockSeconds, RL = GUARD.rateLimit;
  const blockMs = clamp(o.blockSeconds, B.default, B.min, B.max) * 1000;
  const rl = o.rateLimit === false ? null : { matches: clamp(o.rateLimit?.matches, RL.matches.default, RL.matches.min, RL.matches.max), perMs: clamp(o.rateLimit?.perSeconds, RL.perSeconds.default, RL.perSeconds.min, RL.perSeconds.max) * 1000, holdMs: clamp(o.rateLimit?.holdSeconds, RL.holdSeconds.default, RL.holdSeconds.min, RL.holdSeconds.max) * 1000 };
  const bodyOpts = { inspectBody: o.inspectBody !== false, maxBody: o.maxBody };
  const workerBodyOpts = { inspectBody: o.workerInspectBody === true, maxBody: o.maxBody };
  // a non-finite clock reading counts as the last finite one, so NaN can never end a hold
  const clock = o.now || (() => Date.now());
  let lastNow = 0;
  const now = () => { const v = Number(clock()); if (Number.isFinite(v)) lastNow = v; return lastNow; };
  // onError can never break fail-open: a non-function is ignored and a throwing one is swallowed
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { if (userOnError) try { userOnError(e); } catch { /* fail open */ } };
  // onEvent: a local sink called for each security-relevant event, in local-only mode AND with a reporter. It never
  // sits in the request path (fire and forget, like the reporter), gets only the minimal PII-light fields (no body, no
  // query), and adds no network code: a bad value is refused up front, a throw or rejection inside it is caught below.
  if (o.onEvent !== undefined && o.onEvent !== null && typeof o.onEvent !== "function") throw new Error("live guard: onEvent must be a function");
  const onEvent = typeof o.onEvent === "function" ? o.onEvent : null;
  // IDENTITY DENY-LIST (opt-in, default OFF): block an inbound request whose identity token(s) are on the operator's
  // own local deny-list. The guard does no crypto and never sees a raw identity: identityOf(info) returns the already
  // opaque token(s) (hash them with hashIdentity from identity.js) in the SAME form the deny-list holds. The list is a
  // snapshot taken once here (an iterable of opaque strings, never a bare string — a string iterates per character);
  // updating it means building a new guard. The feature is OFF unless BOTH an identityOf function and a non-empty
  // deny-list are given. identityOf gets `info` (headers is a plain object in Node, a Headers in a Worker), not the raw
  // req, so decide / express / worker behave alike.
  if (o.identityOf !== undefined && o.identityOf !== null && typeof o.identityOf !== "function") throw new Error("live guard: identityOf must be a function");
  const identityOf = typeof o.identityOf === "function" ? o.identityOf : null;
  let denySet = null;
  if (o.denyList !== undefined && o.denyList !== null) {
    if (typeof o.denyList === "string" || typeof o.denyList[Symbol.iterator] !== "function") throw new Error("live guard: denyList must be an iterable of opaque string tokens (not a string)");
    denySet = new Set();
    let seen = 0;
    for (const x of o.denyList) { seen++; if (typeof x === "string" && x) denySet.add(x); }
    // fail LOUD on a misconfigured list: a non-empty denyList that yields no usable token (all numbers / Buffers / Map
    // entries / empty strings) would silently leave this security control OFF — a footgun. A legitimately absent or empty
    // list does NOT throw (that is the intended default-OFF state). identityOf must return string | string[] | an object
    // of string values; the deny-list holds opaque strings in the same form.
    if (seen > 0 && denySet.size === 0) throw new Error("live guard: denyList must be an iterable of non-empty strings (received a non-empty list with no valid string tokens)");
  }
  // SHARED IDENTITY LIST (opt-in, default OFF; identity-list.js): the SAME list object handed to every guard you run (the
  // in-app guard, the front door) so an identity one guard caught is refused by the others. Read through identityOf,
  // exactly like denyList (opaque tokens only); a throw inside the list fails open (onError told). Only an object with
  // has() is taken; anything else is refused here, loudly.
  if (o.identityList !== undefined && o.identityList !== null && (typeof o.identityList !== "object" || typeof o.identityList.has !== "function")) throw new Error("live guard: identityList must be a list from createIdentityList()");
  const identityList = o.identityList && typeof o.identityList.has === "function" ? o.identityList : null;
  // QUARANTINE (opt-in, default OFF; AVAD 0.2 §6 identity_quarantine): with quarantine: true (or { seconds }), an
  // identityList that can add(), quarantineIdentity, and the app's OWN mode "block" (allowBlock not false), the keyed
  // identity hash of the request that ITSELF touched a decoy route, presented a canary or read a honey record goes on
  // the shared list for `seconds` (default 3600, the list caps it), with the same browser checks evict uses (a
  // cross-site page can never get a real user quarantined). A console that switches the mode to block never switches
  // quarantine on (the console can only turn it down), exactly like contain.
  // quarantineIdentity is its OWN hook, never eventIdentity (which may hash a client-sent, unverified id for telemetry):
  // it returns the keyed hash of a credential your server VERIFIED and the client has to hold (the session token or API
  // key value), never an id the client can name, else one anonymous decoy touch gets a named user refused. Without it
  // quarantine is refused at build time.
  const quarantineSeconds = o.quarantine === true ? 3600 : o.quarantine && typeof o.quarantine === "object" ? clamp(o.quarantine.seconds, 3600, 1, 604_800) : 0;
  if (quarantineSeconds && !(identityList && typeof identityList.add === "function")) throw new Error("live guard: quarantine needs an identityList from createIdentityList()");
  if (o.quarantineIdentity !== undefined && o.quarantineIdentity !== null && typeof o.quarantineIdentity !== "function") throw new Error("live guard: quarantineIdentity must be a function");
  if (quarantineSeconds && typeof o.quarantineIdentity !== "function") throw new Error("live guard: quarantine needs quarantineIdentity (the keyed hash of a server-verified credential; eventIdentity is never used to quarantine)");
  const quarantineIdentity = typeof o.quarantineIdentity === "function" ? o.quarantineIdentity : null;
  const quarantineOn = quarantineSeconds > 0 && localMode === "block" && allowBlock;
  if (quarantineSeconds && !quarantineOn) onError(new Error(`live guard: quarantine is configured but off (it needs mode: "block" and allowBlock not false); nothing will be quarantined`));
  const identityDeny = !!(identityOf && ((denySet && denySet.size) || identityList));
  // eventIdentity (opt-in, default OFF; open agent-defence spec AVAD 0.2 §4.2): a SYNC operator function that returns
  // the request's identity as an already-KEYED hash, { kind, hash, hash_key_id } (hash = HMAC-SHA-256 lower-case hex,
  // computed by YOUR code with node:crypto's synchronous createHmac("sha256", key).update(value).digest("hex"); the
  // async avadIdentity helper returns a promise, so it cannot be used here). The guard does no crypto and never
  // sees a raw identity: it only checks the shape and attaches it to the onEvent events (decoy, rule, slam, identity)
  // as `identity`, so toAvad can carry it. Called only when onEvent is set, inside the event thunk (never on the
  // response path); a throw, a promise or a wrong shape = no identity on that event (onError told). It has nothing to
  // do with the identity deny-list, which stays OFF unless identityOf and denyList are both given.
  if (o.eventIdentity !== undefined && o.eventIdentity !== null && typeof o.eventIdentity !== "function") throw new Error("live guard: eventIdentity must be a function");
  const eventIdentity = typeof o.eventIdentity === "function" ? o.eventIdentity : null;
  // identityOf is awaited in the request path; a thenable it returns is bounded by this many ms (fail open on timeout).
  const identityTimeoutMs = clamp(o.identityTimeoutMs, IDENTITY_TIMEOUT_MS.default, IDENTITY_TIMEOUT_MS.min, IDENTITY_TIMEOUT_MS.max);
  // RESPONSE TRIPWIRE (opt-in, default OFF): inspect the OUTGOING response for operator-planted honey-markers (a canary
  // API key, a secret-file sentinel) and, in block mode, refuse the response in flight (403) so a data dump carrying a
  // marker never leaves the app; observe mode records it and sends the body unchanged. Absent / false, or no usable
  // marker, = OFF (zero change to the response path, no wrapping). Markers are a SNAPSHOT (an iterable of opaque strings,
  // never a bare string — a string iterates per character), each minLen..maxLen chars (short markers are a footgun); the
  // scan is bounded by maxScan bytes. Updating the markers means building a new guard.
  let tripMarkers = null, tripMaxScan = 0, tripOnTimeout = "open";
  {
    const rt = o.responseTripwire;
    if (rt !== undefined && rt !== null && rt !== false) {
      if (typeof rt !== "object") throw new Error("live guard: responseTripwire must be { markers, maxScan?, onTimeout? } or false");
      // onTimeout (Worker block mode): "open" (default) delivers a response whose scan timed out unscanned; "closed"
      // refuses it with the same 403 as a hit. A typo must not silently pick a policy, so any other value throws.
      if (rt.onTimeout !== undefined && rt.onTimeout !== null) {
        if (!TRIP_ON_TIMEOUT.includes(rt.onTimeout)) throw new Error(`live guard: responseTripwire.onTimeout must be "open" or "closed" (got ${JSON.stringify(String(rt.onTimeout)).slice(0, 40)})`);
        tripOnTimeout = rt.onTimeout;
      }
      const mk = rt.markers;
      if (mk !== undefined && mk !== null) {
        if (typeof mk === "string" || typeof mk[Symbol.iterator] !== "function") throw new Error("live guard: responseTripwire.markers must be an iterable of opaque string markers (not a string)");
        const set = new Set();
        let seen = 0;
        for (const x of mk) { seen++; if (set.size >= TRIP_MARKER.maxCount) break; if (typeof x === "string" && x.length >= TRIP_MARKER.minLen && x.length <= TRIP_MARKER.maxLen) set.add(x); }
        // fail LOUD on a misconfigured list: a non-empty markers that yields no usable marker (all too short / non-strings)
        // would silently leave the tripwire OFF. A legitimately absent or empty markers does NOT throw (the default-OFF
        // state). A too-short marker is rejected rather than silently kept, so a 1-character marker can never 403 every
        // response.
        if (seen > 0 && set.size === 0) throw new Error(`live guard: responseTripwire.markers had no usable marker (each must be a string of ${TRIP_MARKER.minLen}-${TRIP_MARKER.maxLen} characters)`);
        if (set.size) { tripMarkers = [...set]; tripMaxScan = clamp(rt.maxScan, TRIP_MAXSCAN.default, TRIP_MAXSCAN.min, TRIP_MAXSCAN.max); }
      }
    }
  }
  const responseTripwireOn = !!(tripMarkers && tripMarkers.length);
  // SLAM: absent `trap` or trap.slam !== true = no slam ever applies
  const tp = o.trap && typeof o.trap === "object" ? Object.assign(Object.create(null), o.trap) : null;
  const slamOn = !!(tp && tp.slam === true);
  const slamCase = !!(tp && tp.caseSensitivePaths === true);  // default: routes match in any case (Express's default)
  // CONTAIN: hooks and tarpit live under `trap`; they act only with contain: true AND the app's OWN mode "block" (a
  // console answer can never arm them) AND blocking allowed. A hook given that is not a function is a config error.
  for (const h of CONTAIN_HOOKS) if (tp && tp[h] !== undefined && tp[h] !== null && typeof tp[h] !== "function") throw new Error(`live guard: trap.${h} must be a function`);
  const wantsContain = !!(tp && (CONTAIN_HOOKS.some((h) => typeof tp[h] === "function") || (tp.tarpit !== undefined && tp.tarpit !== null && tp.tarpit !== false)));
  const containOn = o.contain === true && localMode === "block" && allowBlock;
  // slot age (the 600 s reclaim) on a monotonic clock: a wall-clock step never frees running slots early; an injected
  // `now` (tests, a simulated clock) is used for it too
  const contain = containOn && tp ? makeContain(tp, onError, () => now(), o.now ? () => now() : () => performance.now()) : null;
  const tarpit = containOn && tp && tp.tarpit && typeof tp.tarpit === "object" ? makeTarpit(tp.tarpit) : containOn && tp && tp.tarpit === true ? makeTarpit(true) : null;
  if (wantsContain && !containOn) onError(new Error(`live guard: contain hooks / tarpit are configured but off (they need contain: true, mode: "block" and allowBlock not false); nothing will be called`));
  // the source IP: req.ip (Express with "trust proxy" set), else the socket peer (plain node:http with no proxy). Behind
  // a proxy without "trust proxy", both are the proxy's address: pass ipOf(req) so a block never hits every user.
  // proxyHops = how many proxies YOU run in front of the app: X-Forwarded-For is then read from the right (the entry
  // your outermost proxy appended), never from the left, which any client can write. 0 (default) never reads it.
  const proxyHops = clamp(o.proxyHops, GUARD.proxyHops.default, GUARD.proxyHops.min, GUARD.proxyHops.max);
  const maxSources = clamp(o.maxSources, GUARD.maxSources.default, GUARD.maxSources.min, GUARD.maxSources.max);
  const fromXff = (req) => {
    const h = req.headers?.["x-forwarded-for"];
    const parts = (Array.isArray(h) ? h.join(",") : String(h ?? "")).split(",").map((x) => x.trim()).filter(Boolean);
    const ip = parts[parts.length - proxyHops];
    return ip && IP_RE.test(ip) ? ip : undefined;
  };
  const ipOf = typeof o.ipOf === "function" ? (req) => { try { return o.ipOf(req) || undefined; } catch (e) { onError(e); return undefined; } }
    : proxyHops > 0 ? (req) => fromXff(req) || req.socket?.remoteAddress
    : (req) => req.ip || req.socket?.remoteAddress;
  const safe = (p) => Promise.resolve(p).catch((e) => { onError(e); });
  /** one reporter call: a throw or a rejection never reaches the request (onError is told). */
  const fire = (f) => { try { const p = f(); return p && typeof p.then === "function" ? safe(p) : null; } catch (e) { onError(e); return null; } };
  /** hand one security event to the local onEvent sink (if set), fire-and-forget like the reporter; never throws into
   *  the request. `build` is a thunk: when no sink is set it is never called, so no event object is allocated and no
   *  request field (e.g. the user-agent header) is read on the match path; when one is, the event is built lazily
   *  INSIDE fire's try, so a throw while building it is caught (onError told) and can never flip decide's response open.
   *  The event is frozen so the sink cannot mutate it into another call. */
  // verifiedOnly (response events, AUTO-SEC-W13M 22): never the eventIdentity telemetry hash (it may hash a client-sent id);
  // the event carries only the verified identity the action itself used (identity_quarantine's), else none
  const emitEvent = (build, tasks, info, verifiedOnly = false) => {
    if (!onEvent) return;
    const q = fire(() => { const ev = withReportPath(build(), info); return onEvent(Object.freeze(verifiedOnly ? ev : withIdentity(ev, info))); });
    if (q) tasks.push(q);
  };
  /** when the raw target carries a path parameter (';jsessionid=', '%3Btoken='), add `reportPath`: the path cut from the
   *  RAW target exactly as the console reporter gets it, so toAvad exports that and never the decoded `path` (which keeps
   *  the parameter, as before). Absent otherwise, so ordinary events keep their shape. */
  function withReportPath(ev, info) {
    if (info !== undefined && info !== null && info.url !== undefined && rawHasPathParam(info.url)) ev.reportPath = reportPath(info.url);
    return ev;
  }
  /** attach eventIdentity(info) to an event when it returns a well-formed keyed identity; anything else is dropped. */
  function withIdentity(ev, info) {
    if (!eventIdentity || info === undefined || ev.identity !== undefined) return ev;  // a quarantine event names its own token
    let r = null, thenable = false;
    try { r = eventIdentity(info); if (r === null || r === undefined) return ev; thenable = typeof r.then === "function"; } catch (e) { onError(e); return ev; }
    if (thenable) {
      // consume it: a rejection (an async avadIdentity on a request without the identity value) must never become an
      // unhandled rejection that kills the process. One onError for the misuse; the event goes out without identity.
      Promise.resolve(r).catch(() => {});
      onError(new Error("live guard: eventIdentity returned a promise; it must return { kind, hash, hash_key_id } synchronously (use node:crypto createHmac, not the async avadIdentity); no identity on this event"));
      return ev;
    }
    const ok = typeof r === "object" && typeof r.kind === "string" && r.kind !== "" && typeof r.hash_key_id === "string" && r.hash_key_id !== "" && typeof r.hash === "string" && /^[0-9a-f]{64}$/.test(r.hash);
    if (!ok) { onError(new Error("live guard: eventIdentity must return { kind, hash, hash_key_id } with hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event")); return ev; }
    ev.identity = Object.freeze({ kind: r.kind, hash: r.hash, hash_key_id: r.hash_key_id });
    return ev;
  }

  let onWorker = false;             // set by worker(): only then is a Fetch Request's cf-connecting-ip trusted (infoOf)
  let consoleMode = null;           // the mode from the last VERIFIED console answer
  let consoleOff = new Set();        // the rules the org switched off in its console (CONSOLE_TOGGLES only), last VERIFIED pull
  const blocked = new Map();         // source key -> until (decoy touchers, the console's pull)
  const blockHeap = new MinHeap();   // { r: until, k }: the block that expires soonest on top
  // block mode, repeat matches: ONE table of exact source keys, at most maxSources entries in all, each in
  // exactly one of two maps. Both are kept in Map insertion order, which is all the ordering they need:
  //   holds:  key -> until. Every hold lasts holdMs and a held source is answered 429 before any rule runs (its hold is
  //           never extended), so insertion order is expiry order: expired holds leave from the front, O(1) each.
  //   counts: key -> { ws, prev, cur, nets }, least recently matched first (a match moves its key to the back).
  // nets: network -> Set of its COUNTING keys, least recently matched first (the per-network caps). A key leaves a
  // Set when it leaves counts, and an empty Set is deleted, so nets never outgrows counts.
  const holds = new Map();
  const counts = new Map();
  const nets = new Map();
  const bucket = { tokens: 0, at: 0 };  // the overflow bucket (invariant 4), filled on first use

  const mode = () => (!allowBlock ? "observe" : (consoleMode ?? localMode));
  /** room for one new block in a full table (never wipe the table; O(log n), no scan): an expired
   *  block goes first, else the block that expires soonest, but only when it expires before `until`. false = no room. */
  function blockRoom(k, until) {
    if (blocked.has(k) || blocked.size < maxSources) return true;
    const t = now();
    while (blockHeap.size) {
      const top = blockHeap.peek();
      if (blocked.get(top.k) !== top.r) { blockHeap.pop(); continue; }  // stale node
      if (top.r <= t || top.r < until) { blockHeap.pop(); blocked.delete(top.k); return true; }
      return false;
    }
    return false;
  }
  function blockIp(ip, ms) {
    const k = sourceKey(ip);
    if (!k || ms <= 0) return;
    const until = now() + ms;
    if ((blocked.get(k) ?? 0) >= until) return;
    if (!blockRoom(k, until)) { onError(new Error("live guard: block table full of longer blocks; block not added")); return; }
    blocked.set(k, until);
    blockHeap.push({ r: until, k });
    if (blockHeap.size > 4 * blocked.size + 1024) { blockHeap.a = []; for (const [key, u] of blocked) blockHeap.push({ r: u, k: key }); }
  }
  function isBlocked(ip) { const k = sourceKey(ip); if (!k) return false; const u = blocked.get(k); if (u === undefined) return false; if (u <= now()) { blocked.delete(k); return false; } return true; }
  /** drop expired holds from the front (invariant 2: only once their time has come). */
  function purgeHolds(t) {
    for (const [k, until] of holds) { if (until > t) return; holds.delete(k); }
  }
  /** every removal from counts goes through here, so the per-network Sets stay exact. */
  function uncount(k) {
    const w = counts.get(k);
    if (!w) return;
    counts.delete(k);
    for (const p of w.nets) { const set = nets.get(p); if (!set) continue; set.delete(k); if (!set.size) nets.delete(p); }
  }
  /** the overflow bucket: rl.matches tokens, refilled at rl.matches per perSeconds (all overflow sources together get
   *  the allowance of one source). */
  function refill(t) {
    if (!bucket.at) { bucket.tokens = rl.matches; bucket.at = t; }
    if (t > bucket.at) { bucket.tokens = Math.min(rl.matches, bucket.tokens + ((t - bucket.at) * rl.matches) / rl.perMs); bucket.at = t; }
    return bucket.tokens;
  }
  /** block mode: note one match for ip; once ITS sliding-window count reaches rl.matches it is held for holdMs. */
  function noteMatch(ip) {
    const keys = sourceKeys(ip);
    if (!rl || !keys) return;
    const t = now(), k = keys[0];
    purgeHolds(t);
    const h = holds.get(k);
    if (h !== undefined) { if (h > t) return; holds.delete(k); }  // still held: nothing to count (decide answers 429 first)
    let w = counts.get(k);
    if (w) {  // known: move it to the back of the LRU order (the table and its networks)
      counts.delete(k); counts.set(k, w);
      for (const p of w.nets) { const set = nets.get(p); set.delete(k); set.add(k); }
    } else {
      // invariant 3: a network at its cap makes room from its own entries first (narrow, then wide) ...
      for (let i = 1; i <= 2; i++) { const set = nets.get(keys[i]); if (set && set.size >= (i === 1 ? NET_CAP : WIDE_CAP)) uncount(set.values().next().value); }
      // ... then a full table evicts its least-recently-used COUNTING entry; a HELD entry is never evicted
      if (counts.size + holds.size >= maxSources) {
        if (!counts.size) { refill(t); bucket.tokens = Math.max(0, bucket.tokens - 1); return; }  // invariant 4
        uncount(counts.keys().next().value);
      }
      w = { ws: t, prev: 0, cur: 0, nets: [keys[1], keys[2]] };
      counts.set(k, w);
      for (const p of w.nets) { let set = nets.get(p); if (!set) nets.set(p, (set = new Set())); set.add(k); }
    }
    // the sliding window: this window's count plus the last one's, weighted by how much of it is still inside perMs
    const d = t - w.ws;
    if (d >= 2 * rl.perMs) { w.prev = 0; w.cur = 0; w.ws = t; }
    else if (d >= rl.perMs) { w.prev = w.cur; w.cur = 0; w.ws += rl.perMs; }
    w.cur++;
    const inside = Math.min(1, Math.max(0, 1 - (t - w.ws) / rl.perMs));
    if (w.prev * inside + w.cur >= rl.matches) { uncount(k); holds.delete(k); holds.set(k, t + rl.holdMs); }  // HELD now (same slot)
  }
  /** ms this source must wait (0 = not limited): its own hold (never its network's), or, only while every entry is
   *  HELD, the overflow bucket's wait for a source that is not in the table. */
  function limitedFor(ip) {
    if (!rl) return 0;
    const k = sourceKey(ip);
    if (!k) return 0;
    const t = now();
    const h = holds.get(k);
    if (h !== undefined) { if (h > t) return h - t; holds.delete(k); }
    if (counts.has(k)) return 0;
    if (holds.size < maxSources) return 0;
    purgeHolds(t);
    if (holds.size < maxSources) return 0;
    const tokens = refill(t);
    return tokens >= 1 ? 0 : Math.ceil(((1 - tokens) * rl.perMs) / rl.matches);
  }

  /** apply a console answer the reporter verified (signature, time window, org). The guard still bounds it: only
   *  "observe" or "block" as a mode, only CONSOLE_TOGGLES switched off, at most 1,000 blocks, each at most a day.
   *  Returns the trap events it started (rule_slammed), so the reporter's promise (a Worker's waitUntil) holds them. */
  function applyConsole(j) {
    const work = [];
    if (!j || typeof j !== "object") return work;
    if (j.mode === "observe" || j.mode === "block") consoleMode = j.mode;
    if (Array.isArray(j.disable)) consoleOff = new Set(j.disable.filter((id) => CONSOLE_TOGGLES.includes(id)));
    if (Array.isArray(j.block)) {
      const CB = GUARD.consoleBlockSeconds, ms = clamp(j.blockSeconds, CB.default, CB.min, CB.max) * 1000;
      for (const ip of j.block.slice(0, 1000)) if (typeof ip === "string") blockIp(ip, ms);
    }
    // SLAM: only when the app opted in (trap.slam) and blocking is allowed; the list replaces the old one
    if (slamOn && allowBlock && Array.isArray(j.slam)) {
      const list = parseSlams(j.slam, now(), slamCase);
      for (const s of list) if (!slamSeen.has(s.id)) {
        if (slamSeen.size >= 1000) slamSeen.clear();
        slamSeen.add(s.id);
        const w = trapEvent("rule_slammed", {}, s.path, s.id);
        if (w) work.push(w);
      }
      slams = list;
    }
    // RISING (W13U-x5), last so a bad value never stops the fields above: the list replaces the old one; anything that
    // is not an array, or a throw while reading it, = no rules (never the old list)
    if (Object.prototype.hasOwnProperty.call(j, "rising")) {
      try { risingRules = parseRising(j.rising); } catch (e) { risingRules = []; onError(e); }
    }
    return work;
  }
  let risingRules = [];            // the rising rules of the last verified answer carrying `rising`
  /** the rising rule ids that tag a match of rule `id` */
  const risingTags = (id) => (risingRules.length ? risingRules.filter((x) => x.match.includes(id)).slice(0, RISING_TAGS_MAX).map((x) => x.id) : []);
  /** the rules.js ids a rising "block" rule covers (empty while allowBlock is false: then rising rules only tag) */
  const risingBlockIds = () => {
    if (!allowBlock || !risingRules.length) return null;
    const s = new Set();
    for (const x of risingRules) if (x.action === "block") for (const m of x.match) s.add(m);
    return s.size ? s : null;
  };
  let slams = [];                  // the active slam list (last verified answer carrying `slam`)
  const slamSeen = new Set();      // slam ids already reported as applied
  const activeSlams = () => { if (!slamOn || !allowBlock || !slams.length) return []; const t = now(); return slams.filter((s) => s.until > t); };
  const slamMethodHit = (s, m) => s.method === m || (s.method === "GET" && m === "HEAD");
  function slamPathHit(ctx, list) {
    // a PATH-ONLY slam: the request's path under any reading and fold (slamReadings / slamFolds) equals the slam's;
    // HEAD is GET (servers answer it with GET's handler). EXACT match only: a slam never covers the paths below its own,
    // and only its one method is denied. An entry with a rule too denies only through that rule (slamRulesFor).
    const m = String(ctx.method || "").toUpperCase();
    for (const s of list) if (s.path && !s.ruleId && slamMethodHit(s, m) && slamFoldHit(ctx.slamForms(), s)) return s;
    return null;
  }
  /** the rule ids slammed for THIS request: a rule-only entry for its one method; an entry with a path and a rule only
   *  when the path and the method match too (never a wider slam than the one Xtarwall proved). */
  function slamRulesFor(ctx, list) {
    const m = String(ctx.method || "").toUpperCase(), out = new Set();
    for (const s of list) if (s.ruleId && slamMethodHit(s, m) && (!s.path || slamFoldHit(ctx.slamForms(), s))) out.add(s.ruleId);
    return out;
  }
  const slamWarned = new Set();    // slam ids already warned as unenforceable on the body (slam_ineffective)
  /** a slammed body-reading rule covers a request that carries a body (Content-Length > 0 or Transfer-Encoding) while
   *  body inspection is off for the call: the rule never sees that body. ONE onError warning per slam (by id, as
   *  rule_slammed is reported once), never a refusal. Never throws. */
  function slamIneffective(ctx, list, sr, info) {
    try {
      const cl = Number(String(ctx.header("content-length") || "").trim() || "0");
      if (!(info[BODY_PRESENT] === true || (Number.isFinite(cl) && cl > 0) || String(ctx.header("transfer-encoding") || "").trim())) return;
      const ids = list.filter((s) => s.ruleId && SLAM_BODY_RULES.includes(s.ruleId) && sr.has(s.ruleId) && !slamWarned.has(s.id)).map((s) => s.id);
      if (!ids.length) return;
      if (slamWarned.size >= 1000) slamWarned.clear();
      for (const id of ids) slamWarned.add(id);
      onError(new Error(`slam_ineffective: body inspection off: a slam on a body-reading rule (${[...new Set(list.filter((s) => ids.includes(s.id)).map((s) => s.ruleId))].join(", ")}) cannot see request bodies on this guard; only the rest of the rule (path, query) is enforced. Turn body inspection on (inspectBody / workerInspectBody / the front door's XDEFEND_INSPECT_BODY) to enforce it on bodies`));
    } catch { /* fail open: a warning only */ }
  }
  const trapSeen = new Map();      // action|source|ref -> { at, n }: one event a minute, repeats ride along as a count
  let trapDrops = 0, trapDropAt = -Infinity;  // trap sources dropped at the cap: onError once a second with the count
  /** report one slam action through the reporter's optional trap(); minimal fields only. Never throws. */
  function trapEvent(kind, info, path, ref) {
    if (!reporter || typeof reporter.trap !== "function") return null;
    const t = now(), k = `${kind}|${sourceKey(info.ip) ?? "-"}|${ref ?? "-"}`, s = trapSeen.get(k);
    if (s && t - s.at < TRAP_COALESCE_MS) { s.n++; return null; }
    // rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id): W11C item 18
    if (!s && kind !== "rule_slammed" && trapSeen.size >= TRAP_SOURCES) {
      const [ok, ov] = trapSeen.entries().next().value;
      if (t - ov.at < TRAP_COALESCE_MS) {
        // counted, and told at most once a second with the count: never one onError per dropped event
        trapDrops++;
        if (t - trapDropAt >= 1000 || t < trapDropAt) { const n = trapDrops; trapDrops = 0; trapDropAt = t; onError(new Error(`live guard: too many trap sources this minute; ${n} trap events dropped`)); }
        return null;
      }
      trapSeen.delete(ok);
    }
    const count = s ? s.n + 1 : 1;
    trapSeen.delete(k); trapSeen.set(k, { at: t, n: 0 });
    return fire(() => reporter.trap(kind, { ip: info.ip, asn: info.asn, country: info.country, userAgent: uaOf(info.headers), method: info.method, path: path ?? null, ref: ref ?? null, count }));
  }
  /** CONTAIN, on a high-confidence signal only: the request that ITSELF hit a decoy route, presented a canary key, or
   *  read a honey record (guard.honeyRead). Never on a later request from the now-blocked source (behind a shared IP or
   *  NAT that may be another user). rotate (canary keys you mapped in trap.keys) and isolate (decoys you mapped in
   *  trap.components) run before evict; evict needs an identity from your identify(req). A decoy route or a honey read
   *  evicts or isolates only on a same-origin script request carrying a verified identity (another site can make a
   *  real user's browser send either; any client can send a route hit). Hook promises go into `tasks` (a Worker keeps
   *  them alive with waitUntil); they never reject and are never awaited on the request path. */
  function containFor(reason, info, decoyId, kind, tasks, raw, basic = false) {
    if (!contain || mode() !== "block" || typeof decoyId !== "string") return;
    const push = (q) => { if (q) tasks.push(q); };
    const c = Object.create(null);
    c.reason = reason; c.decoyId = decoyId.slice(0, 256); c.source = capStr(info.ip, 64);
    c.method = capStr(info.method, 16); c.path = pathOf(info.url); c.at = now();
    const ctx = Object.freeze(c);
    const canary = kind === "canary";
    // every action the guard starts is told to the owner as a response event on onEvent (AVAD 0.2 §6 "an owner alert")
    // ... once the hook SUCCEEDED (a failed, refused or timed-out hook took no action, so no response event); the event's
    // own onEvent promise is chained into the same task, so a Worker's waitUntil keeps it alive
    const told = (q, taken) => {
      if (!q) return;
      tasks.push(q.then((ok) => { if (ok !== true) return undefined; const inner = []; responseEvent(info, taken, inner); return Promise.all(inner); }).then(undefined, (e) => onError(e)));
    };
    if (canary) { const ref = contain.keyFor(decoyId); if (ref) told(contain.call("rotate", ref, [ref, ctx]), "key_rotate"); }
    // a route hit or a honey read acts only for a same-origin script request (never a cross-site link, image,
    // prefetch or form, which carries a real user's cookies). A canary always rotates (above); it isolates or evicts
    // only for a same-origin script request, or for a request with no browser marks at all (no Sec-Fetch-*, Origin,
    // Upgrade-Insecure-Requests or cross-origin Referer: a server-side client) that also carries no ambient browser
    // credentials (no Cookie header, the canary not in HTTP Basic credentials, which a browser resends on its own):
    // a cross-site page that makes the victim's browser send the canary never evicts the victim's own session
    const h = info.headers;
    if (!sameOriginScript(h) && !(canary && !basic && !present(h, "cookie") && !browserMarked(h))) return;
    const comp = contain.componentFor(decoyId);
    const wantIsolate = !!comp && (kind !== "route" || contain.routeIsolates(decoyId));
    if (!wantIsolate && !contain.hasEvict) return;
    if (!contain.hasIdentify) { if (canary && wantIsolate) push(contain.call("isolate", comp, [comp, ctx])); return; }
    const id = contain.identity(raw ?? info);
    const known = id.sessionId !== null || id.userId !== null;
    // a route or honey isolate also needs a verified identity: Sec-Fetch-* is anyone's to send from curl, so the
    // same-origin check alone would let an anonymous client switch a component off
    if (wantIsolate && (canary || known)) told(contain.call("isolate", comp, [comp, ctx]), "component_isolate");
    // nothing to end without a session or a user; one evict per identity per dedupeSeconds
    if (contain.hasEvict && known) told(contain.call("evict", identityKey(id.sessionId, id.userId), [id, ctx]), "session_kill");
  }
  /** one AVAD response event (type "response", `taken` = the §6 action) on onEvent, with the same request's fields; the
   *  identity is only the verified one the action used (extra.identity: identity_quarantine), never eventIdentity's. */
  function responseEvent(info, taken, tasks, extra) {
    emitEvent(() => {
      let c = null; try { c = requestContext(info, { inspectBody: false }); } catch { /* fail open */ }
      const p = c ? ((c.path.startsWith("/") ? c.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/") : "/";
      return { type: "response", action: taken, ruleId: null, ref: null, method: c ? c.method : String(info.method || "").toUpperCase(), path: p, ip: info.ip, asn: info.asn, country: info.country, userAgent: c ? c.header("user-agent").slice(0, 512) : uaOf(info.headers), timestamp: now(), ...(extra || {}) };
    }, tasks, info, true);
  }
  /** QUARANTINE: the keyed identity hash of THIS request (eventIdentity) on the shared list, after the same browser
   *  checks evict uses. Fails open: a throw or a bad shape = nothing added (onError told). */
  function quarantineFor(info, kind, basic, tasks) {
    try {
      const h = info.headers, canary = kind === "canary";
      if (!sameOriginScript(h) && !(canary && !basic && !present(h, "cookie") && !browserMarked(h))) return;
      const r = quarantineIdentity(info);
      if (r === null || r === undefined) return;
      if (typeof r === "object" && typeof r.then === "function") { try { r.then(undefined, () => {}); } catch { /* ignore */ } onError(new Error("live guard: quarantineIdentity returned a promise; it must return a keyed hash synchronously; nothing quarantined")); return; }
      const ok = typeof r === "object" && typeof r.kind === "string" && r.kind !== "" && typeof r.hash_key_id === "string" && r.hash_key_id !== "" && typeof r.hash === "string" && /^[0-9a-f]{64}$/.test(r.hash);
      if (!ok) { onError(new Error("live guard: quarantineIdentity must return { kind, hash, hash_key_id } with hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential); nothing quarantined")); return; }
      const hash = r.hash;
      // the hash is valid here, so a refusal means the list is full of live console-order entries (a local catch
      // never evicts one): fail open and say so
      if (identityList.add(hash, quarantineSeconds) !== true) { onError(new Error("live guard: the identity list is full of console-ordered identities; this catch was not quarantined (raise maxEntries)")); return; }
      // the event names the exact token put on the list (your one-step release is list.remove(token)) and when it
      // really comes off (the list caps the lifetime at its maxTtlSeconds)
      let expires = null;
      try { if (typeof identityList.expiresAt === "function") { const x = identityList.expiresAt(hash); if (Number.isFinite(x)) expires = x; } } catch (e) { onError(e); }
      if (expires === null) expires = now() + quarantineSeconds * 1000;
      responseEvent(info, "identity_quarantine", tasks, { expires, identity: Object.freeze({ kind: r.kind, hash, hash_key_id: r.hash_key_id }) });
    } catch (e) { onError(e); }
  }
  /** one tarpit delay (block mode, contain on): fails open, an error = no delay. */
  async function pause(signal, source) {
    if (!tarpit) return false;
    try { return await tarpit.hold(signal, source); } catch (e) { onError(e); return false; }
  }
  /** the RequestInfo of an Express / node:http request or a Worker Request (or an info object you built). */
  /** ONE source-IP resolver for every request shape (honeyRead): a trusted ip you pass wins, then your ipOf(req);
   *  a Fetch Request's cf-connecting-ip is read only once this guard runs as a Worker (worker() was called), since off
   *  Cloudflare any client can send that header; otherwise the Node rules (req.ip / proxyHops / the socket peer). */
  function infoOf(req, trustedIp) {
    const given = typeof trustedIp === "string" && IP_RE.test(trustedIp) ? trustedIp : undefined;
    if (!req || typeof req !== "object") return { method: undefined, url: "/", headers: {}, ip: given };
    if (typeof req.headers?.get === "function") {
      const ip = given ?? (typeof o.ipOf === "function" ? ipOf(req) : onWorker ? req.headers.get("cf-connecting-ip") || undefined : undefined);
      return { method: req.method, url: req.url, headers: req.headers, ip, asn: req.cf?.asn, country: req.cf?.country };
    }
    return { method: req.method, url: req.originalUrl || req.url, headers: req.headers || {}, ip: given ?? ipOf(req) };
  }
  /** your code read a row: when `ref` is one of the decoy guard's honey records, the reader's source is blocked (as a
   *  decoy hit), reported through the decoy guard when a reporter is plugged in, and the contain hooks run (when on).
   *  null = not a honey record. Never throws. In a Worker, pass the returned tasks to ctx.waitUntil. */
  function honeyRead(ref, req, opts) {
    try {
      const id = decoys && typeof decoys.recordOf === "function" ? decoys.recordOf(ref) : null;
      if (typeof id !== "string" || !id) return null;
      const info = infoOf(req, opts && typeof opts === "object" ? opts.ip : undefined), tasks = [];
      blockIp(info.ip, blockMs);
      if (reporter) { const t = fire(() => decoys.report(id, info)); if (t) tasks.push(t); }  // local-only mode: nothing is reported
      containFor("honey_record", info, id, "record", tasks, req);
      if (quarantineOn && mode() === "block") quarantineFor(info, "record", false, tasks);
      return { decoyId: id, tasks };
    } catch (e) { onError(e); return null; }
  }
  // the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
  if (reporter) reporter.attach(Object.freeze({ apply: (j) => { try { return applyConsole(j); } catch (e) { onError(e); return []; } }, onError }));

  /** decide one request. info = { method, url, headers, ip, asn?, country?, body? }. Never throws.
   *  @returns {Promise<{ respond: null | { status: number, text: string, headers?: object }, tasks: Promise<unknown>[], rule: string | null }>} */
  function decide(info, bodyOpt = bodyOpts) { return decideRaw(info, bodyOpt, undefined); }
  /** raw = the framework's own request (Express req, Worker Request), handed only to your identify(). */
  async function decideRaw(info, bodyOpt, raw) {
    const tasks = [];
    // front/shared.js decideViews re-decides the views it has not read yet with slamRulesOnly, after a first decide of
    // the same request: the pre-rule stages (reporter tick, decoys, identity deny-list) already ran once and must not
    // run (and emit) again
    const slamOnly = !!(bodyOpt && bodyOpt.slamRulesOnly === true);
    try {
      const p = reporter && !slamOnly ? fire(() => reporter.tick()) : null; if (p) tasks.push(p);
      const blocking = mode() === "block";
      // TARPIT (contain on): an already-blocked source's 403 goes out after one bounded delay; no hook fires here
      if (blocking && isBlocked(info.ip)) return tarpit ? { respond: respond(R.blocked), tasks, rule: null, tarpit: true } : { respond: respond(R.blocked), tasks, rule: null };
      const wait = blocking ? limitedFor(info.ip) : 0;
      if (wait > 0) return { respond: respond(R.limited, { [R.limited.retryAfterHeader]: String(Math.ceil(wait / 1000)) }), tasks, rule: null };
      if (decoys && !slamOnly) {
        let hit = null;
        try { hit = await decoys.inspect(info); } catch (e) { onError(e); }
        if (hit) {
          blockIp(info.ip, blockMs);
          // decoy runs before requestContext, so build the same minimal fields (path without query) lazily in the
          // thunk — nothing here is touched when onEvent is unset, and a throw while building (e.g. a custom adapter's
          // header()) is caught by fire, so it can never turn the decoy's 404/401 into a pass.
          emitEvent(() => {
            let dctx = null; try { dctx = requestContext(info, { inspectBody: false }); } catch { /* fail open */ }
            const dpath = dctx ? ((dctx.path.startsWith("/") ? dctx.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/") : "/";
            const ev = { type: "decoy_hit", action: "blocked", ruleId: null, ref: hit.decoyId, decoyKind: hit.kind, method: dctx ? dctx.method : String(info.method || "").toUpperCase(), path: dpath, ip: info.ip, asn: info.asn, country: info.country, userAgent: dctx ? dctx.header("user-agent").slice(0, 512) : uaOf(info.headers), timestamp: now() };
            // where the canary was planted (operator config, never the request): only when configured, so an existing
            // config's event is exactly as before
            if (hit.kind === "canary" && CANARY_LOCATIONS.includes(hit.location)) ev.decoyLocation = hit.location;
            return ev;
          }, tasks, info);
          if (reporter) { const t = fire(() => decoys.report(hit.decoyId, presented(info, hit))); if (t) tasks.push(t); }  // local-only mode: nothing is reported
          if (blocking) containFor(hit.kind === "route" ? "decoy_route" : "canary_key", info, hit.decoyId, hit.kind, tasks, raw, hit.basic === true);
          if (blocking && quarantineOn) quarantineFor(info, hit.kind, hit.basic === true, tasks);
          const d = { respond: respond(hit.kind === "route" ? R.decoyRoute : R.decoyCanary), tasks, rule: null };
          if (blocking && tarpit && hit.kind === "route") d.tarpit = true;  // TARPIT: decoy routes only, never a canary's 401
          return d;
        }
      }
      // IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list is
      // blocked (block mode) or recorded (observe mode), with the decoy block, before the body is parsed. It never
      // sees or records the raw token (only action/method/path/ip + the usual PII-light fields), never rate-limit-
      // counts, never blockIp()s, and fails OPEN: a throw or rejection in identityOf reaches onError and the request
      // falls through to the ordinary rule checks, so decide's response is never flipped shut by an identity error.
      if (identityDeny && !slamOnly) {
        let hit = false;
        try {
          const raw = await raceIdentity(identityOf(info), identityTimeoutMs);
          if (raw === IDENTITY_TIMEOUT) onError(new Error(`live guard: identityOf timed out after ${identityTimeoutMs}ms`));  // fail open
          else hit = (!!denySet && identityHit(raw, denySet)) || (!!identityList && identityHit(raw, identityList));
        } catch (e) { onError(e); hit = false; }
        if (hit) {
          const action = blocking ? "blocked" : "observed";
          // the request context is parsed at most once here, and only when the local onEvent sink consumes the fields;
          // a throw while parsing (hostile encoding) is caught and the fields fall back, so it can never turn the deny
          // into a pass.
          let ic;
          const ictx = () => { if (ic === undefined) { try { ic = requestContext(info, { inspectBody: false }); } catch { ic = null; } } return ic; };
          const ipath = () => { const c = ictx(); return c ? ((c.path.startsWith("/") ? c.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/") : "/"; };
          const imethod = () => { const c = ictx(); return c ? c.method : String(info.method || "").toUpperCase(); };
          const iua = () => { const c = ictx(); return c ? c.header("user-agent").slice(0, 512) : uaOf(info.headers); };
          emitEvent(() => ({ type: "identity_denied", action, ruleId: null, ref: null, method: imethod(), path: ipath(), ip: info.ip, asn: info.asn, country: info.country, userAgent: iua(), timestamp: now() }), tasks, info);
          // reporter / console path INTENTIONALLY OMITTED pending the G2 privacy verdict: an identity deny stays LOCAL —
          // it emits only to the local onEvent sink, never over the network (a reporter.event could reach the shared
          // brain). All other reporter.event calls (rule matches, decoys, slams) are unaffected.
          if (blocking) return { respond: respond(R.blocked), tasks, rule: "identity.denied" };
          // observe mode: do NOT block; fall through to the ordinary rule checks
        }
      }
      const ctx = requestContext(info, bodyOpt);
      const path = (ctx.path.startsWith("/") ? ctx.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/";
      // SLAM: a path Xtarwall proved for your org is denied (any mode); a slammed rule blocks even in observe mode
      const sl = activeSlams();
      let sf = null;
      // the path reporters send (raw target, ';params' cut): built at most once, only when something is reported
      let rp;
      const rpath = () => (rp ??= reportPath(info.url));
      ctx.slamForms = () => (sf ??= slamRequestForms(ctx.path, slamCase, info.url));  // once per request, only when a slam needs it
      // a target a slam cannot read whole (a raw '#', or a raw path past the cap the rules read) is refused while any
      // slam is active: never matched on a cut path, by a path slam or a forced rule (ref null: no one slam proved it)
      // an absolute-form target read two ways (empty authority, '\' in the authority, WHATWG and raw paths differ) is
      // refused while a path slam is active
      const cut = sl.length > 0 && (slamUnreadable(info.url) || (sl.some((s) => s.path) && slamAbsoluteSplit(info.url)));
      const sp = cut ? null : sl.length ? slamPathHit(ctx, sl) : null;
      const slamRefuse = (ref) => {
        emitEvent(() => ({ type: "slam_blocked", action: "blocked", ruleId: null, ref, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks, info);
        const q = trapEvent("slam_blocked", info, rpath(), ref); if (q) tasks.push(q); return { respond: respond(R.blocked), tasks, rule: null };
      };
      if (cut || sp) return slamRefuse(sp ? sp.id : null);
      const sr = sl.length ? slamRulesFor(ctx, sl) : new Set();
      // a slammed rule never reads a cut query either: a raw query past the query cap is refused (any mode); nor an
      // absolute-form target read two ways (empty authority, '\' in the authority, WHATWG and raw paths differ)
      if (sr.size && (slamQueryLong(info.url) || slamAbsoluteSplit(info.url))) return slamRefuse(null);
      // a slammed body-reading rule: a body cut at maxBody is refused in any mode (the rule would read only its head),
      // and the block-mode body refusals (info.unscanned) apply in observe mode too, even when another rule matched
      const slamBody = SLAM_BODY_RULES.some((id) => sr.has(id));
      // body inspection off for this call (the built-in Worker's default, inspectBody: false, a front/ adapter with its
      // inspection off, forward auth): the slammed body rule cannot see a body this request carries. Never refused for
      // that (it would refuse every body for the slam's lifetime); onError is told once per slam. A body the caller looked
      // at and marked unread (info.bodyTruncated: a front/ adapter's gzip body) is refused below, never warned about
      if (slamBody && !(bodyOpt && bodyOpt.inspectBody) && info.bodyTruncated !== true) slamIneffective(ctx, sl, sr, info);
      const forcedBody = !blocking && slamBody;
      // cut = the guard cut the body at maxBody or could not read it as text (ctx.truncated), or the caller did not read
      // it whole: info.bodyTruncated (front/ adapters: past maxBody, still content-encoded, a charset it cannot decode,
      // two Content-Type values; the built-in Worker: past maxBody or not read)
      // failClosedUnknownLength on (default off): a body with no Content-Length is marked unread as info.bodyTruncated is
      const bodyCut = slamBody && (ctx.truncated === true || info.bodyTruncated === true ||
        (failClosedUnknownLength && !!(bodyOpt && bodyOpt.inspectBody) && unknownLength((n) => ctx.header(n), info.body)));
      const unscannedHit = !!(strictUploads && info.unscanned);
      let r = null, forced = false;
      if (!blocking && sr.size) { r = matchRules(ctx, rules.filter((x) => sr.has(x.id))); forced = !!r; }
      // front/shared.js decideViews, after an observe-only match of an earlier body view: only the slammed rules are
      // tried on this view (nothing else is matched or reported again)
      if (bodyOpt && bodyOpt.slamRulesOnly === true && !r) return { respond: null, tasks, rule: null };
      // RISING block rules (W13U-x5): tried first, as a slammed rule is, so an earlier rule's observe-only match never
      // hides them; they block in observe mode too (an org's allow-block choice), never with allowBlock: false
      // a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are (W13U-x5F)
      const rbAll = risingBlockIds();
      const rb = !blocking && !r ? rbAll : null;
      if (rb) { r = matchRules(ctx, rules.filter((x) => rb.has(x.id))); forced = !!r; }
      if (!r) r = matchRules(ctx, consoleOff.size ? rules.filter((x) => !consoleOff.has(x.id) || sr.has(x.id) || (rbAll !== null && rbAll.has(x.id))) : rules);
      if (!r) {
        // strict uploads (after every rule, as the ports answer an unread body): an adapter that parsed a raw
        // multipart body (python/, go/) marks info.unscanned when a part could not be fully inspected
        // (opaque binary). The JS core takes an already-parsed body, so a plain Express app never sets this.
        if (unscannedHit || bodyCut) {
          const action = blocking || forcedBody || bodyCut ? "blocked" : "observed";
          if (local && hints && !hinted) hintOnce("body.unscanned", action);
          emitEvent(() => ({ type: "rule_match", action, ruleId: "body.unscanned", ref: null, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks, info);
          if (reporter) {
            const q = fire(() => reporter.event("body.unscanned", action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path: rpath() }));
            if (q) tasks.push(q);
          }
          return { respond: action === "blocked" ? respond(R.blocked) : null, tasks, rule: "body.unscanned" };
        }
        return { respond: null, tasks, rule: null };
      }
      // an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces: 403,
      // the matched rule kept as the decision's rule and reported as observed (it did not block on its own)
      const bodyRefused = !blocking && !forced && ((forcedBody && unscannedHit) || bodyCut);
      const action = blocking || forced ? "blocked" : "observed";
      if (local && hints && !hinted) hintOnce(r.id, action);
      emitEvent(() => ({ type: "rule_match", action, ruleId: r.id, ref: null, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks, info);
      if (reporter) {
        const q = fire(() => reporter.event(r.id, action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path: rpath() }));
        if (q) tasks.push(q);
      }
      // RISING tags (W13U-x5): one more event per rising rule that lists the matched rule, ruleId = the rising id
      for (const tag of risingTags(r.id)) {
        emitEvent(() => ({ type: "rule_match", action, ruleId: tag, ref: null, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks, info);
        if (reporter) {
          const q = fire(() => reporter.event(tag, action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path: rpath() }));
          if (q) tasks.push(q);
        }
      }
      if (bodyRefused) return { respond: respond(R.blocked), tasks, rule: r.id };
      if (!blocking && !forced) {
        const d = { respond: null, tasks, rule: r.id };
        // (not enumerable) a slammed body-reading rule covers this request: front/shared.js decideViews refuses an
        // unscanned body it held back from the view loop, without deciding (and reporting the match) again
        if (forcedBody) Object.defineProperty(d, "forcedBody", { value: true });
        // (not enumerable) slammed rules cover this request: decideViews tries them on the views it has not read yet
        if (sr.size) Object.defineProperty(d, "slamRules", { value: true });
        return d;
      }
      if (blocking) noteMatch(info.ip);
      return { respond: respond(R.blocked), tasks, rule: r.id };
    } catch (e) { onError(e); return { respond: null, tasks, rule: null }; }
  }

  // ---- RESPONSE TRIPWIRE: emit + response wrapping (only when responseTripwireOn) --------------------------------------
  /** the PII-light fields a tripwire event carries (method / path without query / user agent); parsed at most once, with
   *  a safe fallback, so a hostile request can never throw it open. */
  const tripFields = (info) => {
    let c = null; try { c = requestContext(info, { inspectBody: false }); } catch { c = null; }
    const path = c ? ((c.path.startsWith("/") ? c.path : "/").replace(/[^!-~]/g, "").slice(0, 512) || "/") : "/";
    const method = c ? c.method : String(info.method || "").toUpperCase();
    const userAgent = c ? c.header("user-agent").slice(0, 512) : uaOf(info.headers);
    return { method, path, userAgent };
  };
  /** emit one response_tripwire event to the local onEvent sink AND — unlike an identity deny — the console reporter,
   *  with the same minimal fields a rule match gets (never the response body, never a marker value; `ref` is the COUNT of
   *  distinct markers found, as a string). Fire-and-forget; a throw / rejection never reaches the response path (onError
   *  told). Returns the queued promises so a Worker can waitUntil them. */
  function emitTripTasks(info, action, count) {
    const out = [];
    if (!onEvent && !reporter) return out;
    const f = tripFields(info);
    if (onEvent) { const q = fire(() => onEvent(Object.freeze(withReportPath({ type: "response_tripwire", action, ruleId: null, ref: String(count), method: f.method, path: f.path, ip: info.ip, asn: info.asn, country: info.country, userAgent: f.userAgent, timestamp: now() }, info)))); if (q) out.push(q); }
    if (reporter) { const q = fire(() => reporter.event("response.tripwire", action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: f.userAgent, method: f.method, path: reportPath(info.url) })); if (q) out.push(q); }
    return out;
  }
  /** a response the tripwire could NOT (fully) scan: a content-encoded body ("encoding"), a declared charset this runtime
   *  cannot decode ("charset", nothing matched in its UTF-8 reading), a 206 / Content-Range partial body ("partial", a
   *  marker may be split across ranges; nothing matched in the part seen), an offloaded response ("offload": an
   *  X-Accel-Redirect / X-Sendfile / ... header hands a file the guard never sees to the front server). The body is passed through UNCHANGED (fail-OPEN
   *  — blocking every compressed response would break normal apps). NEVER SILENT: EVERY such response emits one
   *  `not_scannable` event (with its `reason`) to the local `onEvent` sink ONLY — never to the console reporter, whose
   *  feed would otherwise render it as a false "recorded an outgoing marker" leak; `ref` is null (no marker count). The
   *  operator warning on onError is once per guard per reason (a mounting mistake is one warning, not a flood).
   *  Returns the queued onEvent promise(s) so a Worker can waitUntil them. */
  const tripWarned = new Set();
  /** onError once per guard per reason (a warning, not a flood); true if it warned now. */
  const warnOnce = (reason, message) => { if (tripWarned.has(reason)) return false; tripWarned.add(reason); onError(new Error(message)); return true; };
  function warnNotScannable(info, reason, message) {
    const out = [];
    warnOnce(reason, message);
    if (onEvent) { const f = tripFields(info); const q = fire(() => onEvent(Object.freeze(withReportPath({ type: "response_tripwire", action: "not_scannable", ruleId: null, ref: null, reason, method: f.method, path: f.path, ip: info.ip, asn: info.asn, country: info.country, userAgent: f.userAgent, timestamp: now() }, info)))); if (q) out.push(q); }
    return out;
  }
  const TRIP_WARN = {
    encoding: (ce) => `response tripwire: a response is ${ce}-encoded and was not scanned; mount the guard AFTER your compression middleware so it scans the plaintext body (each such response gets a not_scannable event)`,
    charset: (cs) => `response tripwire: a response declares the charset ${cs}, which cannot be decoded here; only its UTF-8 reading was scanned (each such response gets a not_scannable event)`,
    partial: () => "response tripwire: a 206 / Content-Range partial response was delivered with only the part seen scanned (a marker may be split across ranges; each such response gets a not_scannable event)",
    offload: (h) => `response tripwire: a response carries ${h}, so the front server sends a file the guard never saw; only the body the app wrote was scanned (each such response gets a not_scannable event)`,
  };
  /** the per-response scan state shared by the node:http wrappers: the first maxScan body bytes, at most ONE decision
   *  event (`reported`) and at most ONE not_scannable event (`flagged`) per response. `headerOf(name)` reads a response
   *  header (applied or still only in a deferred writeHead). */
  function tripTracker(res, info, headerOf) {
    const t = { pieces: [], plen: 0, reported: false, flagged: false, ce: null };
    t.add = (chunk, enc) => { if (t.plen >= tripMaxScan) return; const b = tripBytes(chunk, typeof enc === "string" ? enc : undefined); if (!b) return; const take = t.plen + b.length <= tripMaxScan ? b : b.subarray(0, tripMaxScan - t.plen); t.pieces.push(take); t.plen += take.length; };
    t.full = () => t.plen >= tripMaxScan;
    const readCE = () => { let ce = ""; try { ce = String(headerOf("content-encoding") || "").trim().toLowerCase(); } catch { ce = ""; } return ce && ce !== "identity" ? ce : ""; };
    /** snapshot the APP's content-encoding, once, just before the first head / byte leaves the guard: after that an
     *  OUTER middleware (compression() mounted outside the guard, as the README sets it up) may set Content-Encoding on
     *  the shared res for bytes the guard saw as plaintext, and must not switch the scan off. Idempotent; never throws. */
    t.freeze = () => { if (t.ce === null) t.ce = readCE(); };
    /** the app's content-encoding ("" = identity): the snapshot once taken, else (nothing has left the guard yet) live */
    t.encoding = () => (t.ce !== null ? t.ce : readCE());
    t.unscannable = (reason, arg) => { if (t.flagged) return; t.flagged = true; warnNotScannable(info, reason, TRIP_WARN[reason](arg)); };
    /** an offloaded response (X-Accel-Redirect / X-Sendfile / ...): the name of its header, else "" */
    t.offloadHeader = () => tripOffloadHeader(headerOf);
    /** a DELIVERED offloaded response gets its one not_scannable event (reason "offload"), whatever its own body held:
     *  the file the front server sends was never seen. Called where the response is delivered (never on a refusal). */
    t.offload = () => { try { const h = t.offloadHeader(); if (h) t.unscannable("offload", h); } catch (e) { onError(e); } };
    const partial = () => { let s = 0, cr = ""; try { s = Number(res.statusCode); } catch { s = 0; } try { cr = String(headerOf("content-range") || ""); } catch { cr = ""; } return s === 206 || !!cr; };
    /** scan what is held (UTF-8 + the declared charset); a clean scan of a non-empty body in an undecodable charset, or
     *  of a partial (206) body, flags the response not_scannable. */
    t.scan = () => {
      let ct = ""; try { ct = headerOf("content-type"); } catch { ct = ""; }
      const cs = tripCharset(ct);
      const r = tripScan(t.pieces, tripMaxScan, tripMarkers, cs.labels);
      // an offloaded response is flagged "offload" where it is delivered (t.offload), which wins over charset / partial
      if (!r.hit && t.plen && !t.offloadHeader()) { if (cs.bad) t.unscannable("charset", cs.bad); else if (partial()) t.unscannable("partial"); }
      return r;
    };
    /** a DELIVERED body (observe mode, or a block-mode response that went live): record a marker as `observed`, once.
     *  Called at a full window, at end and on close/error. A content-encoded body with bytes is flagged instead. */
    t.record = () => {
      if (t.reported) return;
      t.reported = true;
      try {
        t.offload();
        const ce = t.encoding();
        if (ce) { if (t.plen) t.unscannable("encoding", ce); return; }
        const { hit, count } = t.scan();
        if (hit) emitTripTasks(info, "observed", count);
      } catch (e) { onError(e); }
    };
    return t;
  }
  /** a Worker scan that hit the time bound: EVERY timeout emits one response_tripwire event to the local onEvent sink
   *  (same channel and minimal fields as a hit, plus reason "scan_timeout", the bytes read before the bound, the maxScan
   *  limit and the time bound) — action "not_scannable" when delivered unscanned (fail-open) or "blocked" when refused
   *  (onTimeout: "closed"). `ref` is null (nothing matched). Never sent to the console reporter, whose feed would render
   *  it as a marker leak. onError is warned once per guard (not per request). Returns the queued promise(s). */
  function emitTripTimeout(info, action, bytesScanned) {
    warnOnce("scan_timeout", action === "blocked"
      ? "response tripwire: a response stream did not produce maxScan bytes within the scan window and was refused (onTimeout: \"closed\")"
      : "response tripwire: the response stream did not close within the scan window and was delivered unscanned (a long-poll or endless stream)");
    const out = [];
    if (onEvent) { const f = tripFields(info); const q = fire(() => onEvent(Object.freeze(withReportPath({ type: "response_tripwire", action, ruleId: null, ref: null, reason: "scan_timeout", bytesScanned, limit: tripMaxScan, timeoutMs: TRIP_SCAN_TIMEOUT_MS, method: f.method, path: f.path, ip: info.ip, asn: info.asn, country: info.country, userAgent: f.userAgent, timestamp: now() }, info)))); if (q) out.push(q); }
    return out;
  }
  /** a header value (case-insensitive) from a writeHead(status[, statusMessage][, headers]) argument list — headers as an
   *  object or a flat [k, v, k, v] array; "" if absent. node:http does NOT reflect writeHead(...) headers back through
   *  getHeader(), so a content-type / content-encoding declared only via writeHead is read here. */
  const writeHeadHeader = (args, name) => {
    try {
      if (!args) return "";
      const want = name.toLowerCase();
      for (let i = 1; i < args.length; i++) {
        const h = args[i];
        if (!h || typeof h !== "object") continue;
        if (Array.isArray(h)) { for (let j = 0; j + 1 < h.length; j += 2) if (String(h[j]).toLowerCase() === want) return String(h[j + 1] ?? ""); }
        else { for (const k in h) if (k.toLowerCase() === want) return String(h[k] ?? ""); }
      }
      return "";
    } catch { return ""; }
  };
  /** true when a writeHead(...) argument list carries a headers object / array (Node's own implicit writeHead(status)
   *  does not, and must not erase the headers an explicit writeHead declared). */
  const writeHeadHasHeaders = (args) => { try { for (let i = 1; i < args.length; i++) if (args[i] && typeof args[i] === "object") return true; } catch { /* ignore */ } return false; };
  /** OBSERVE mode wrapping (node:http res): never changes the body and never adds latency — the original write / end run
   *  immediately; a side copy of the first maxScan bytes is scanned and a marker recorded (observed) as soon as maxScan
   *  bytes were seen, else at end, else when the response closes (a client that disconnects early, or an app that never
   *  ends, cannot skip the event). A content-encoded body is flagged not_scannable instead. */
  function wrapResponseObserve(res, info) {
    const origWrite = res.write, origEnd = res.end;
    // observe never defers headers (no latency); it only RECORDS writeHead(...) args so a content-encoding / content-type
    // declared solely through writeHead (which getHeader does not reflect) is still seen by the scan.
    // The app's content-encoding is snapshotted (t.freeze) in each wrapper BEFORE the original runs: Node's write() and
    // flushHeaders() send the implicit head through this.writeHead, where an outer middleware may then set its own.
    let headArgs = null;
    const headerOf = (name) => { let v = ""; try { v = String(res.getHeader?.(name) || ""); } catch { v = ""; } return v || writeHeadHeader(headArgs, name); };
    const t = tripTracker(res, info, headerOf);
    if (typeof res.writeHead === "function") { const origWriteHead = res.writeHead; res.writeHead = function (...args) { try { if (writeHeadHasHeaders(args)) headArgs = args; t.freeze(); } catch (e) { onError(e); } return origWriteHead.apply(res, args); }; }
    res.write = function (chunk, enc, cb) {
      try { t.freeze(); if (!t.reported) { t.add(chunk, enc); if (t.full()) t.record(); } } catch (e) { onError(e); }
      return origWrite.call(res, chunk, enc, cb);
    };
    res.end = function (chunk, enc, cb) {
      try { t.freeze(); if (!t.reported) { if (chunk != null && typeof chunk !== "function") t.add(chunk, enc); t.record(); } } catch (e) { onError(e); }
      return origEnd.call(res, chunk, enc, cb);
    };
    try { res.once?.("close", () => t.record()); } catch (e) { onError(e); }
  }
  /** BLOCK mode wrapping (node:http res): buffer the outgoing body — deferring the original writeHead / write / end — up
   *  to maxScan bytes, scan it, and on a marker hit REFUSE the response (discard the buffered body, strip every staged
   *  header, send 403 text/plain). A flushHeaders() scans what is held FIRST (a hit is refused; only a clean head goes
   *  live). No marker in the first maxScan bytes, a clean flush, an SSE or a content-encoded response switches to a live
   *  pass-through (never buffers past maxScan); NEVER SILENT after that: a response that went live before maxScan bytes
   *  were scanned keeps being counted up to maxScan and a delivered marker is recorded as `observed` (at a full window,
   *  at end, or when the response closes), a content-encoded one gets a not_scannable event. Fail-OPEN throughout: any
   *  error replays the buffered original calls and delivers the response untouched (onError told); a response whose
   *  headers were already flushed cannot be refused and a marker in it is recorded as `observed`. `restoreReq` puts back
   *  the request headers tripBlockRequest changed, before anything leaves the guard. */
  function wrapResponseBlock(res, info, restoreReq) {
    const restore = typeof restoreReq === "function" ? restoreReq : () => {};
    const origWriteHead = typeof res.writeHead === "function" ? res.writeHead : null;
    const origWrite = res.write, origEnd = res.end;
    const origFlush = typeof res.flushHeaders === "function" ? res.flushHeaders : null;
    let state = "buffering";              // "buffering" | "live" (delivered, still counted up to maxScan) | "done" | "blocked" (refused: swallow further write/end)
    let headArgs = null;                   // deferred writeHead(...) arguments, replayed verbatim (cleared once replayed)
    let seenHead = null;                   // the last writeHead(...) carrying headers, in EVERY state, for header lookups
    const calls = [];                      // deferred [chunk, enc] writes, replayed in order
    const SSE_RE = /^text\/event-stream\b/i;
    // a content-type / content-range declared ONLY via writeHead(...) — still stashed, or already replayed (node:http does
    // not reflect writeHead headers through getHeader()) — is seen here, so the SSE / charset / partial lookups never go
    // blind once the response went live.
    const headerNow = (name) => { let v = ""; try { v = String(res.getHeader?.(name) || ""); } catch { v = ""; } return v || writeHeadHeader(seenHead, name); };
    // SSE either way (an applied content-type OR one only in a writeHead): it streams live (a buffered SSE would stall)
    // and is counted up to maxScan as it goes.
    const isSSE = () => { try { return SSE_RE.test(headerNow("content-type")); } catch { return false; } };
    const t = tripTracker(res, info, headerNow);
    // t.freeze() first: the app's content-encoding is snapshotted before the head or a byte leaves the guard (an outer
    // compression() may set its own as soon as they do; with no stashed writeHead the head leaves inside replayWrites).
    const replayHead = () => { t.freeze(); restore(); t.offload(); if (headArgs && origWriteHead) { try { origWriteHead.apply(res, headArgs); } catch (e) { onError(e); } } headArgs = null; };
    const replayWrites = () => { t.freeze(); restore(); for (const [c, e] of calls) { try { origWrite.call(res, c, e); } catch (err) { onError(err); } } calls.length = 0; };
    const toLive = () => { if (state !== "buffering") return; state = "live"; t.freeze(); replayHead(); replayWrites(); };
    /** a delivered (live) chunk: counted up to maxScan, recorded at a full window. Never throws. */
    const countLive = (chunk, enc) => { try { if (!t.reported) { t.add(chunk, enc); if (t.full()) t.record(); } } catch (e) { onError(e); } };

    if (origWriteHead) res.writeHead = function (...args) {
      try {
        // while buffering, the head that will be replayed IS this one, so lookups must read the same args (a second
        // writeHead without headers must not leave an older content-encoding in force); once live, Node's implicit
        // writeHead(status) carries no headers and must not erase what the app declared.
        if (state === "buffering") { headArgs = args; seenHead = args; if (typeof args[0] === "number") res.statusCode = args[0]; return res; }
        if (writeHeadHasHeaders(args)) seenHead = args;
        t.freeze();
      } catch (e) { onError(e); }
      return origWriteHead.apply(res, args);
    };
    if (origFlush) res.flushHeaders = function (...a) {
      if (state === "blocked") return undefined;   // the 403 already went out
      try {
        if (state === "buffering") {
          // scan what is held FIRST: a marker written before the flush is refused, never let out by the flush
          if (!t.encoding() && t.plen) {
            const { hit, count } = t.scan();
            if (hit) { blockNow(count, undefined, undefined, undefined, false); if (state === "blocked") return undefined; }
            else if (t.full()) t.reported = true;
          }
          toLive();                                  // clean (or nothing held yet): live, still counted up to maxScan
        }
      } catch (e) { onError(e); try { toLive(); } catch (e2) { onError(e2); } }
      restore();
      return origFlush.apply(res, a);
    };

    res.write = function (chunk, enc, cb) {
      if (typeof enc === "function") { cb = enc; enc = undefined; }
      if (state === "blocked") { if (cb) queueMicrotask(() => cb()); return true; }   // FIX 1: no write-after-end on a refused response
      let staged = false;
      try {
        if (state !== "buffering") { countLive(chunk, enc); restore(); return origWrite.call(res, chunk, enc, cb); }
        // SSE streams live; a content-encoded body hides markers in compressed bytes (flagged not_scannable at the
        // record): both go live and are counted as they are delivered
        if (isSSE() || t.encoding()) { toLive(); countLive(chunk, enc); return origWrite.call(res, chunk, enc, cb); }
        const isEmpty = chunk == null || chunk === "" || (ArrayBuffer.isView(chunk) && chunk.byteLength === 0);
        if (isEmpty) { if (cb) queueMicrotask(cb); return true; }   // an empty flush write: ack it, do not stage (would grow `calls`)
        t.add(chunk, enc);
        calls.push([chunk, enc]); staged = true;
        if (t.full()) {
          const { hit, count } = t.scan();
          if (hit) { blockNow(count, undefined, undefined, cb, false); return true; }
          t.reported = true;                         // the whole window was scanned clean: nothing more to count
          toLive();
        }
        if (cb) queueMicrotask(cb);
        return true;
      } catch (e) {
        onError(e);
        try { toLive(); } catch (e2) { onError(e2); }
        if (staged) { if (cb) queueMicrotask(() => cb()); return true; }   // already replayed by toLive(): never write it twice
        try { return origWrite.call(res, chunk, enc, cb); } catch { return true; }
      }
    };
    res.end = function (chunk, enc, cb) {
      if (typeof chunk === "function") { cb = chunk; chunk = enc = undefined; }
      else if (typeof enc === "function") { cb = enc; enc = undefined; }
      if (state === "blocked") { if (cb) queueMicrotask(() => cb()); return res; }   // FIX 1: a no-op end after a refused response, cb still fired
      try {
        if (state === "done") return res;
        if (state === "live") {
          state = "done";
          try { if (!t.reported) { if (chunk != null) t.add(chunk, enc); t.record(); } } catch (e) { onError(e); }
          restore();
          return origEnd.call(res, chunk, enc, cb);
        }
        if (chunk != null) t.add(chunk, enc);
        // a content-encoded body hides markers in compressed bytes: deliver (fail-open), flagged not_scannable
        if (t.encoding()) { t.record(); state = "done"; replayHead(); replayWrites(); return origEnd.call(res, chunk, enc, cb); }
        const { hit, count } = t.scan();
        if (hit) { blockNow(count, chunk, enc, cb, true); return res; }
        t.reported = true;
        state = "done"; replayHead(); replayWrites();
        return origEnd.call(res, chunk, enc, cb);
      } catch (e) {
        onError(e);
        try { state = "done"; replayHead(); replayWrites(); return origEnd.call(res, chunk, enc, cb); }
        catch (e3) { onError(e3); try { t.freeze(); restore(); return origEnd.call(res, chunk, enc, cb); } catch { return res; } }
      }
    };
    // a response that went live and then closed before end (client gone, app error) still records what was delivered
    try { res.once?.("close", () => { restore(); if (state === "live" || state === "done") t.record(); }); } catch (e) { onError(e); }
    /** refuse the leak: discard the buffered body and send 403. If the headers were already flushed (nothing we can do),
     *  or anything throws, fail OPEN and deliver the original — ending the stream when this came from end(), else replaying
     *  and going live so the app's remaining write()s stream through (never ending a stream the app is still writing) —
     *  and record the delivered marker as `observed` (never silent). */
    function blockNow(count, chunk, enc, cb, isEnd) {
      const deliver = () => {
        t.reported = true;
        emitTripTasks(info, "observed", count);
        // the chunk that tripped the block is already staged in `calls` (replayed here); from write() just go live and
        // ack its cb — never origWrite(undefined), which Node rejects. From end() finish with the end chunk.
        replayHead(); replayWrites();
        if (isEnd) { state = "done"; return origEnd.call(res, chunk, enc, cb); }
        state = "live"; if (cb) queueMicrotask(() => cb()); return true;
      };
      try {
        if (res.headersSent) return deliver();
        // set the status FIRST (the op that can throw on a hostile res) and keep the buffer until committed, so the catch
        // below can still replay it and fail OPEN.
        res.statusCode = R.blocked.status;
        try { for (const n of res.getHeaderNames()) res.removeHeader(n); } catch (err) { onError(err); }
        try { res.setHeader("content-type", R.contentType); } catch (err) { onError(err); }
        calls.length = 0; headArgs = null;
        t.reported = true;
        emitTripTasks(info, "blocked", count);
        state = "blocked";                               // FIX 1: further write()/end() become no-ops (no write-after-end crash)
        restore();
        if (!isEnd && cb) queueMicrotask(() => cb());    // the write() that tripped the block carried a cb (origEnd takes only the end cb)
        return origEnd.call(res, R.blocked.text, undefined, isEnd ? cb : undefined);
      } catch (e) {
        onError(e);
        try { return deliver(); }
        catch (e3) { onError(e3); try { restore(); if (isEnd) return origEnd.call(res, chunk, enc, cb); state = "live"; if (cb) queueMicrotask(() => cb()); return true; } catch { return res; } }
      }
    }
  }
  /** wrap the outgoing node:http response for the tripwire (block mode buffers and may refuse; observe mode records
   *  only). The mode is decided once, by the caller, when it wraps. Guarded by the caller; any throw leaves the response
   *  untouched. */
  function wrapResponse(res, info, m, restoreReq) {
    if (!res || typeof res.write !== "function" || typeof res.end !== "function") return;
    if (m === "block") wrapResponseBlock(res, info, restoreReq);
    else wrapResponseObserve(res, info);
  }
  /** scan a Worker handler's Response for a marker up to maxScan bytes, via a CLONE (the original is never read, so
   *  fail-open always returns it intact). Block-mode hit: cancel the body, 403. Observe-mode hit: original returned at
   *  once, the scan runs in waitUntil. Skips bodies the scan cannot apply to (none, websocket, 101/204/205/304). An SSE
   *  (text/event-stream) response is never held, in either mode: it is returned at once and its clone scanned in
   *  waitUntil, a delivered marker recorded as `observed` (an SSE that stays open past the time bound without reaching
   *  maxScan bytes gets the scan_timeout not_scannable event). The body is read as UTF-8 and in its declared charset; a
   *  clean body in an undecodable charset, or a clean 206 / Content-Range partial body, gets a not_scannable event.
   *  Only scanned up to maxScan bytes — a marker in a very large / streaming response beyond it is not seen. The scan is
   *  TIME-BOUNDED (a never-closing non-SSE stream — a long-poll / endless NDJSON — cannot hang the response: on timeout the
   *  original is delivered unscanned, fail-open). The body is ALWAYS scanned as read, whatever its first bytes or its
   *  content-encoding header: nothing in the body can switch the scan off (a body-magic sniff would let whoever controls
   *  the body's first bytes force a skip), and on the runtime reading a response body is expected to decode it, so an
   *  ordinary content-encoded upstream response reads as plaintext and is scanned. A body that is still compressed when
   *  read simply does not match (fail-open, an inherent limit). Fail-OPEN throughout. */
  async function scanWorkerResponse(resp, info, ctx) {
    try {
      if (!resp || resp.webSocket || resp.status === 101) return resp;
      const wait = (tasks) => { if (tasks && tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(tasks)); };
      // an offloaded response (X-Accel-Redirect / X-Sendfile / ...): the front server sends a file this scan never sees,
      // so a delivered one gets a not_scannable "offload" event; any body it carries is still scanned (a hit is refused)
      const offload = tripOffloadHeader((n) => resp.headers.get(n));
      const flagOffload = () => (offload ? warnNotScannable(info, "offload", TRIP_WARN.offload(offload)) : []);
      if (!resp.body || resp.status === 204 || resp.status === 205 || resp.status === 304) { wait(flagOffload()); return resp; }
      const ctype = resp.headers.get("content-type") || "";
      const sse = /^text\/event-stream\b/i.test(ctype);
      const cs = tripCharset(ctype);
      const partial = resp.status === 206 || !!resp.headers.get("content-range");
      /** a delivered offloaded response: one not_scannable "offload" event; else a clean scan of a non-empty body in an
       *  undecodable charset, or of a partial body: one not_scannable event */
      const flagClean = (result) => {
        if (result.hit) return [];
        if (offload) return flagOffload();
        if (!result.bytes) return [];
        if (cs.bad) return warnNotScannable(info, "charset", TRIP_WARN.charset(cs.bad));
        if (partial) return warnNotScannable(info, "partial", TRIP_WARN.partial());
        return [];
      };
      // read up to maxScan bytes from the clone's reader, bounded by a timer so a stream that never closes cannot hang.
      // Always releases the reader fire-and-forget (awaiting a tee'd branch's cancel() can itself hang). Returns one of
      // { hit, count } | { timedOut: true }.
      const scanBounded = async (reader) => {
        const pieces = []; let plen = 0, timedOut = false, timer = null;
        const deadline = new Promise((res) => { timer = setTimeout(() => { timedOut = true; res(null); }, TRIP_SCAN_TIMEOUT_MS); });
        try {
          while (plen < tripMaxScan && !timedOut) {
            const r = await Promise.race([reader.read(), deadline]);
            if (timedOut || !r) break;
            const { done, value } = r;
            if (done) break;
            if (value && value.byteLength) { pieces.push(value); plen += value.byteLength; }
          }
        } catch (e) { onError(e); }
        if (timer) clearTimeout(timer);
        try { reader.cancel(); } catch { /* ignore: fire-and-forget, never awaited (a tee'd branch's cancel can hang) */ }
        // on timeout, the bytes ALREADY buffered are still scanned first: a slow dump whose buffered part carries a marker
        // is a normal hit (block -> 403, observe -> "observed"), never a scan_timeout. Only a clean partial falls through.
        const res = tripScan(pieces, tripMaxScan, tripMarkers, cs.labels);
        if (timedOut && !res.hit) return { timedOut: true, bytes: plen };
        return { ...res, bytes: plen };
      };
      if (mode() === "block" && !sse) {
        const result = await scanBounded(resp.clone().body.getReader());
        if (result.timedOut) {
          const closed = tripOnTimeout === "closed";
          const tasks = emitTripTimeout(info, closed ? "blocked" : "not_scannable", result.bytes);
          if (tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(tasks));
          if (!closed) return resp;   // fail-open (default): the client still gets the original response unchanged
          try { if (resp.body && !resp.bodyUsed) resp.body.cancel().catch(() => {}); } catch { /* ignore: never awaited (a tee'd branch's cancel can hang) */ }
          return new Response(R.blocked.text, { status: R.blocked.status, headers: { "content-type": R.contentType } });
        }
        if (!result.hit) { wait(flagClean(result)); return resp; }
        try { if (resp.body && !resp.bodyUsed) await resp.body.cancel(); } catch { /* ignore */ }
        const tasks = emitTripTasks(info, "blocked", result.count);
        if (tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(tasks));
        return new Response(R.blocked.text, { status: R.blocked.status, headers: { "content-type": R.contentType } });
      }
      // observe (or a block-mode SSE, which streams live): never block, never delay — return the original, scan the clone
      // in the background and record a delivered marker as observed
      const task = scanBounded(resp.clone().body.getReader()).then((result) => {
        if (result.timedOut) { const t = emitTripTimeout(info, "not_scannable", result.bytes); return t.length ? Promise.all(t) : undefined; }
        // an offloaded response: its not_scannable "offload" event first, then the observed one (express() order)
        if (result.hit) { const t = [...flagOffload(), ...emitTripTasks(info, "observed", result.count)]; return t.length ? Promise.all(t) : undefined; }
        const t = flagClean(result); return t.length ? Promise.all(t) : undefined;
      }).catch(onError);
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
      return resp;
    } catch (e) { onError(e); return resp; }
  }

  /** Express / Connect / node:http middleware: (req, res, next). Mount it after your body parser to inspect parsed bodies. */
  function express() {
    return (req, res, next) => {
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: ipOf(req), body: req.body };
      // a body no parser consumed (the guard mounted before express.json(), a route-level parser, a type the parser
      // skips, Express 4's {} for a type it does not take) is unread: a slammed body-reading rule refuses it (403)
      if (bodyOpts.inspectBody && expressBodyUnread(req)) info.bodyTruncated = true;
      decideRaw(info, bodyOpts, req).then(async (d) => {
        if (!d.respond) {
          // the guard's own 403 / 429 below skip the wrapper; only a let-through response is scanned, and only when the
          // tripwire is on — with it off, this is exactly today's path (next() with no wrapping, no added work).
          // In block mode the app also sees the request without Range / If-Range / Accept-Charset, with no charset in
          // Accept and Accept-Encoding: identity (tripBlockRequest); the wrapper restores them before anything leaves.
          if (responseTripwireOn) {
            let restore = null;
            try { const m = mode(); if (m === "block") restore = tripBlockRequest(req); wrapResponse(res, info, m, restore); }
            catch (e) { onError(e); try { restore?.(); } catch { /* ignore */ } }
          }
          next(); return;
        }
        try {
          if (d.tarpit) {  // TARPIT: one bounded delay; a client that hangs up frees its slot at once
            const ac = typeof AbortController === "function" ? new AbortController() : null;
            const stop = () => { try { ac?.abort(); } catch { /* ignore */ } };
            res.once?.("close", stop);
            try { await pause(ac?.signal, info.ip); } finally { res.off?.("close", stop); }
            if (res.writableEnded || res.destroyed) return;
          }
          res.statusCode = d.respond.status;
          res.setHeader?.("content-type", R.contentType);
          for (const [k, v] of Object.entries(d.respond.headers || {})) res.setHeader?.(k, v);
          res.end(d.respond.text);
        } catch (e) { onError(e); }
      }, (e) => { onError(e); next(); });
    };
  }
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) }. Body inspection is off unless workerInspectBody. */
  function worker(handler) {
    onWorker = true;  // this guard runs on Cloudflare: cf-connecting-ip is Cloudflare's own (honeyRead may read it)
    return async (request, env, ctx) => {
      let d = null, info = null;
      try {
        info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
        if (request.body) Object.defineProperty(info, BODY_PRESENT, { value: true });
        if (workerBodyOpts.inspectBody && request.body) {
          // a body this Worker does not read whole (not JSON, a Content-Length past maxBody, bytes past maxBody, a broken
          // stream, still content-encoded, a charset other than UTF-8 / ASCII or two of them, two Content-Type values)
          // is marked info.bodyTruncated: a slammed body-reading rule refuses it (403) rather than wave it on
          const max = workerBodyOpts.maxBody || CONSTANTS.maxBodyDefault;
          if (/^application\/json\b/i.test(request.headers.get("content-type") || "") && Number(request.headers.get("content-length") || "0") <= max) {
            try {
              const { bytes, more } = await workerReadPrefix(request.clone().body, max);
              // NULs removed, as front/shared.js bodyText's UTF-8 view: the ASCII inside a UTF-16 body is still read.
              // A header problem (encoding, charset, two Content-Types) still reads this UTF-8 view, as main always did
              // (no slam: the rules keep seeing it); it only adds the unread mark for a slammed body-reading rule
              info.body = new TextDecoder().decode(bytes.length > max ? bytes.subarray(0, max) : bytes).replace(/\0/g, "");
              if (more || workerBodyProblem(request.headers)) info.bodyTruncated = true;
            } catch (e) { onError(e); info.bodyTruncated = true; }
          } else info.bodyTruncated = true;
        }
        d = await decideRaw(info, workerBodyOpts, request);
        // hook and report tasks are handed to waitUntil BEFORE the tarpit: a client that hangs up during the delay
        // must not let the runtime cancel an evict or a rotate
        if (d.tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(d.tasks));
        if (d.tarpit) await pause(request.signal, info.ip);  // TARPIT: one bounded delay; a client that hangs up frees its slot
      } catch (e) { onError(e); d = null; }
      if (d && d.respond) return new Response(d.respond.text, { status: d.respond.status, headers: { "content-type": R.contentType, ...(d.respond.headers || {}) } });
      // the handler runs OUTSIDE the tripwire try/catch: an app exception propagates exactly as it does today.
      // block mode: the handler gets a Request without Range / If-Range / Accept-Charset, no charset in Accept and
      // Accept-Encoding: identity (tripBlockWorkerRequest; the original request on any failure)
      let appRequest = request;
      if (responseTripwireOn && info) { try { if (mode() === "block") appRequest = tripBlockWorkerRequest(request); } catch (e) { onError(e); appRequest = request; } }
      const resp = await handler(appRequest, env, ctx);
      if (!responseTripwireOn || !info) return resp;
      return scanWorkerResponse(resp, info, ctx);
    };
  }
  /** wait for every report the reporter still has queued or in flight (tests; a graceful shutdown). */
  async function drain() { if (reporter) { try { await reporter.drain(); } catch (e) { onError(e); } } }
  return { local, strictUploads, decide, express, worker, mode, isBlocked, honeyRead,
    /** a decision with tarpit: true (decide() callers on other frameworks): await this before answering. */
    tarpit: (signal, source) => pause(signal, source),
    contain: () => ({ on: !!contain, tarpit: tarpit ? tarpit.stats() : null, hooks: contain ? contain.stats() : null }), consoleDisabled: () => [...consoleOff], pull: () => (reporter ? fire(() => reporter.pull()) : null), drain,
    sources: () => ({ blocked: blocked.size, held: holds.size, counting: counts.size, networks: nets.size, heapNodes: blockHeap.size, overflowTokens: bucket.tokens }),
    isHeld: (ip) => { const k = sourceKey(ip); const h = k ? holds.get(k) : undefined; return h !== undefined && h > now(); },
    trap: () => ({ slam: slamOn, slams: activeSlams().map((s) => ({ ...s })) }),
    rising: () => risingRules.map((x) => ({ id: x.id, match: [...x.match], action: x.action })),
    rules: rules.map((r) => r.id) };
}
