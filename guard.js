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

import { RULES, RULE_IDS, CONSOLE_TOGGLES, CONSTANTS, requestContext, matchRules } from "./rules.js";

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
    out.push(Object.freeze({ id: s.id, path, method, ruleId, until: t + ms }));
  }
  return out;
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
 *   denyList?: Iterable<string>, identityTimeoutMs?: number, now?: () => number, onError?: (e: unknown) => void }} opts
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
  const identityDeny = !!(identityOf && denySet && denySet.size);
  // identityOf is awaited in the request path; a thenable it returns is bounded by this many ms (fail open on timeout).
  const identityTimeoutMs = clamp(o.identityTimeoutMs, IDENTITY_TIMEOUT_MS.default, IDENTITY_TIMEOUT_MS.min, IDENTITY_TIMEOUT_MS.max);
  // SLAM: absent `trap` or trap.slam !== true = no slam ever applies
  const tp = o.trap && typeof o.trap === "object" ? Object.assign(Object.create(null), o.trap) : null;
  const slamOn = !!(tp && tp.slam === true);
  const slamCase = !!(tp && tp.caseSensitivePaths === true);  // default: routes match in any case (Express's default)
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
  const emitEvent = (build, tasks) => { if (!onEvent) return; const q = fire(() => onEvent(Object.freeze(build()))); if (q) tasks.push(q); };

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
   *  "observe" or "block" as a mode, only CONSOLE_TOGGLES switched off, at most 1,000 blocks, each at most a day. */
  function applyConsole(j) {
    if (!j || typeof j !== "object") return;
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
        trapEvent("rule_slammed", {}, s.path, s.id);
      }
      slams = list;
    }
  }
  let slams = [];                  // the active slam list (last verified answer carrying `slam`)
  const slamSeen = new Set();      // slam ids already reported as applied
  const activeSlams = () => { if (!slamOn || !allowBlock || !slams.length) return []; const t = now(); return slams.filter((s) => s.until > t); };
  function slamPathHit(ctx, list) {
    // the request's path in the same canonical form as the slam's; HEAD is GET (servers answer it with GET's handler).
    // EXACT match only: a slam never covers the paths below its own, and only its one method is denied.
    const p = canonPath(ctx.path, slamCase), m = String(ctx.method || "").toUpperCase();
    for (const s of list) if (s.path && (s.method === m || (s.method === "GET" && m === "HEAD")) && p === s.path) return s;
    return null;
  }
  const trapSeen = new Map();      // action|source|ref -> { at, n }: one event a minute, repeats ride along as a count
  /** report one slam action through the reporter's optional trap(); minimal fields only. Never throws. */
  function trapEvent(kind, info, path, ref) {
    if (!reporter || typeof reporter.trap !== "function") return null;
    const t = now(), k = `${kind}|${sourceKey(info.ip) ?? "-"}|${ref ?? "-"}`, s = trapSeen.get(k);
    if (s && t - s.at < TRAP_COALESCE_MS) { s.n++; return null; }
    if (!s && trapSeen.size >= TRAP_SOURCES) {
      const [ok, ov] = trapSeen.entries().next().value;
      if (t - ov.at < TRAP_COALESCE_MS) { onError(new Error("live guard: too many trap sources this minute; event dropped")); return null; }
      trapSeen.delete(ok);
    }
    const count = s ? s.n + 1 : 1;
    trapSeen.delete(k); trapSeen.set(k, { at: t, n: 0 });
    return fire(() => reporter.trap(kind, { ip: info.ip, asn: info.asn, country: info.country, userAgent: uaOf(info.headers), method: info.method, path: path ?? null, ref: ref ?? null, count }));
  }
  // the reporter gets the only way to apply an answer, once, here; it is never exposed on the guard
  if (reporter) reporter.attach(Object.freeze({ apply: (j) => { try { applyConsole(j); } catch (e) { onError(e); } }, onError }));

  /** decide one request. info = { method, url, headers, ip, asn?, country?, body? }. Never throws.
   *  @returns {Promise<{ respond: null | { status: number, text: string, headers?: object }, tasks: Promise<unknown>[], rule: string | null }>} */
  async function decide(info, bodyOpt = bodyOpts) {
    const tasks = [];
    try {
      const p = reporter ? fire(() => reporter.tick()) : null; if (p) tasks.push(p);
      const blocking = mode() === "block";
      if (blocking && isBlocked(info.ip)) return { respond: respond(R.blocked), tasks, rule: null };
      const wait = blocking ? limitedFor(info.ip) : 0;
      if (wait > 0) return { respond: respond(R.limited, { [R.limited.retryAfterHeader]: String(Math.ceil(wait / 1000)) }), tasks, rule: null };
      if (decoys) {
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
            return { type: "decoy_hit", action: "blocked", ruleId: null, ref: hit.decoyId, method: dctx ? dctx.method : String(info.method || "").toUpperCase(), path: dpath, ip: info.ip, asn: info.asn, country: info.country, userAgent: dctx ? dctx.header("user-agent").slice(0, 512) : uaOf(info.headers), timestamp: now() };
          }, tasks);
          if (reporter) { const t = fire(() => decoys.report(hit.decoyId, info)); if (t) tasks.push(t); }  // local-only mode: nothing is reported
          return { respond: respond(hit.kind === "route" ? R.decoyRoute : R.decoyCanary), tasks, rule: null };
        }
      }
      // IDENTITY DENY-LIST (opt-in): an inbound request whose identity token is on the operator's local deny-list is
      // blocked (block mode) or recorded (observe mode), with the decoy block, before the body is parsed. It never
      // sees or records the raw token (only action/method/path/ip + the usual PII-light fields), never rate-limit-
      // counts, never blockIp()s, and fails OPEN: a throw or rejection in identityOf reaches onError and the request
      // falls through to the ordinary rule checks, so decide's response is never flipped shut by an identity error.
      if (identityDeny) {
        let hit = false;
        try {
          const raw = await raceIdentity(identityOf(info), identityTimeoutMs);
          if (raw === IDENTITY_TIMEOUT) onError(new Error(`live guard: identityOf timed out after ${identityTimeoutMs}ms`));  // fail open
          else hit = identityHit(raw, denySet);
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
          emitEvent(() => ({ type: "identity_denied", action, ruleId: null, ref: null, method: imethod(), path: ipath(), ip: info.ip, asn: info.asn, country: info.country, userAgent: iua(), timestamp: now() }), tasks);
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
      const sp = sl.length ? slamPathHit(ctx, sl) : null;
      if (sp) {
        emitEvent(() => ({ type: "slam_blocked", action: "blocked", ruleId: sp.ruleId ?? null, ref: sp.id, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks);
        const q = trapEvent("slam_blocked", info, path, sp.id); if (q) tasks.push(q); return { respond: respond(R.blocked), tasks, rule: null };
      }
      const sr = new Set(sl.filter((s) => s.ruleId).map((s) => s.ruleId));
      let r = null, forced = false;
      if (!blocking && sr.size) { r = matchRules(ctx, rules.filter((x) => sr.has(x.id))); forced = !!r; }
      if (!r) r = matchRules(ctx, consoleOff.size ? rules.filter((x) => !consoleOff.has(x.id) || sr.has(x.id)) : rules);
      if (!r) {
        // strict uploads (after every rule, as the ports answer an unread body): an adapter that parsed a raw
        // multipart body (python/, go/) marks info.unscanned when a part could not be fully inspected
        // (opaque binary). The JS core takes an already-parsed body, so a plain Express app never sets this.
        if (strictUploads && info.unscanned) {
          const action = blocking ? "blocked" : "observed";
          if (local && hints && !hinted) hintOnce("body.unscanned", action);
          emitEvent(() => ({ type: "rule_match", action, ruleId: "body.unscanned", ref: null, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks);
          if (reporter) {
            const q = fire(() => reporter.event("body.unscanned", action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path }));
            if (q) tasks.push(q);
          }
          return { respond: blocking ? respond(R.blocked) : null, tasks, rule: "body.unscanned" };
        }
        return { respond: null, tasks, rule: null };
      }
      const action = blocking || forced ? "blocked" : "observed";
      if (local && hints && !hinted) hintOnce(r.id, action);
      emitEvent(() => ({ type: "rule_match", action, ruleId: r.id, ref: null, method: ctx.method, path, ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), timestamp: now() }), tasks);
      if (reporter) {
        const q = fire(() => reporter.event(r.id, action, { ip: info.ip, asn: info.asn, country: info.country, userAgent: ctx.header("user-agent").slice(0, 512), method: ctx.method, path }));
        if (q) tasks.push(q);
      }
      if (!blocking && !forced) return { respond: null, tasks, rule: r.id };
      if (blocking) noteMatch(info.ip);
      return { respond: respond(R.blocked), tasks, rule: r.id };
    } catch (e) { onError(e); return { respond: null, tasks, rule: null }; }
  }

  /** Express / Connect / node:http middleware: (req, res, next). Mount it after your body parser to inspect parsed bodies. */
  function express() {
    return (req, res, next) => {
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: ipOf(req), body: req.body };
      decide(info).then((d) => {
        if (!d.respond) { next(); return; }
        res.statusCode = d.respond.status;
        res.setHeader?.("content-type", R.contentType);
        for (const [k, v] of Object.entries(d.respond.headers || {})) res.setHeader?.(k, v);
        res.end(d.respond.text);
      }, (e) => { onError(e); next(); });
    };
  }
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) }. Body inspection is off unless workerInspectBody. */
  function worker(handler) {
    return async (request, env, ctx) => {
      let d;
      try {
        const info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
        if (workerBodyOpts.inspectBody && /^application\/json\b/i.test(request.headers.get("content-type") || "") && Number(request.headers.get("content-length") || "0") <= (workerBodyOpts.maxBody || CONSTANTS.maxBodyDefault)) {
          try { info.body = (await request.clone().text()).slice(0, workerBodyOpts.maxBody || CONSTANTS.maxBodyDefault); } catch (e) { onError(e); }
        }
        d = await decide(info, workerBodyOpts);
        if (d.tasks.length && ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(Promise.all(d.tasks));
      } catch (e) { onError(e); d = null; }
      if (!d || !d.respond) return handler(request, env, ctx);
      return new Response(d.respond.text, { status: d.respond.status, headers: { "content-type": R.contentType, ...(d.respond.headers || {}) } });
    };
  }
  /** wait for every report the reporter still has queued or in flight (tests; a graceful shutdown). */
  async function drain() { if (reporter) { try { await reporter.drain(); } catch (e) { onError(e); } } }
  return { local, strictUploads, decide, express, worker, mode, isBlocked, consoleDisabled: () => [...consoleOff], pull: () => (reporter ? fire(() => reporter.pull()) : null), drain,
    sources: () => ({ blocked: blocked.size, held: holds.size, counting: counts.size, networks: nets.size, heapNodes: blockHeap.size, overflowTokens: bucket.tokens }),
    isHeld: (ip) => { const k = sourceKey(ip); const h = k ? holds.get(k) : undefined; return h !== undefined && h > now(); },
    trap: () => ({ slam: slamOn, slams: activeSlams().map((s) => ({ ...s })) }),
    rules: rules.map((r) => r.id) };
}
