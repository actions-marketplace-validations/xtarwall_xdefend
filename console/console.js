// Xtarwall console plug-in for the in-app guard: the ONLY part of the guard that talks to the network, kept in its
// own package (@xtarwall/xdefend-console) so the guard itself (guard.js, rules.js, client.js) has no network code at
// all. Plain JavaScript, no dependencies, Web Crypto + fetch only: Node 20+ and Cloudflare Workers.
//
// Two reporters, each passed into the guard that uses it (dependency injection):
//   createConsoleReporter({ consoleUrl, orgId, tripKey })   ->  createLiveGuard({ reporter })
//     - each rule match the guard hands over becomes a minimal signed event (rule id, action, count, method, path
//       without query, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event;
//     - every pullSeconds (default 30; 0 = never) it POSTs a signed pull to <console>/api/defend/pull;
//     - the console's answers are HMAC-signed. An answer is handed to the guard ONLY when its signature verifies (over
//       the exact body, inside +-5 minutes, with the key derived from your trip key) and it names your org; anything
//       else is ignored, so the console URL cannot be used by anyone else to switch your guard to block mode or to get
//       a user blocked. Each field (mode, toggles, block list, slam list) applies only when not older than the newest
//       answer that carried it. The guard then bounds what it applies (mode, toggles, block list size and length, and the
//       optional slam list, passed through untouched: only a guard created with trap.slam applies it; this plug-in
//       never creates a slam).
//     - trap(kind, info): each slam action the guard hands over (rule_slammed: a slam applied; slam_blocked: a request
//       a slam denied) becomes a minimal signed event (kind, the slam id, count, IP / ASN / country, user agent,
//       method, path, time; never a session, user or credential reference) POSTed to <console>/api/defend/trap; at
//       most 256 waiting, each retried at most 3 times with the same event id.
//     - it never sits in the request path: every call has a timeout (timeoutMs), at most maxInFlight run at once
//       (events and trap events share maxInFlight - 1 slots in one queue; the pull keeps the last one, or the head
//       of the queue with maxInFlight 1), repeats of one (rule, action, source key) within coalesceMs ride along as one
//       event with a count (at most 5,000 sources waiting, 312 per IPv4 /24 or IPv6 /48, 500 per /16 or /32), and a
//       429 / 5xx / unreachable console is retried at most 3 times with the same event id, then dropped (onError);
//       drops at a cap reach onError once a second with a count. One batch of an entry is in flight at a time.
//     - Workers: event(), trap() and tick() return the work they started, the slot hand-off included, so waitUntil
//       holds it (a pull or event answer that applies a slam also holds its rule_slammed trap event); a queued report's
//       promise settles when it is sent or dropped; a slot whose POST never settles is reclaimed after timeoutMs + 1 s.
//       A timer armed in a request that ended may never fire: the reporter keeps no promise of its own timers (a dead
//       one holds nothing), its due time is kept as data, and the next event, trap, tick or full-table check does what
//       it would have done (an entry's batch or close, a trap event's retry, the drop report). drain(timeoutMs = 5000)
//       returns true when idle, false at its deadline (as Python's and Go's drain).
//     - A slammed body-reading rule fails closed: in the Python and Go adapters a multipart upload with a part the guard
//       could not inspect (opaque binary, such as an image) counts as an unread body whatever strictUploads says, so a
//       rule-only slam of a body rule refuses such uploads (403) everywhere while it lasts (by design).
//   createDecoyReporter({ reportUrl, orgId, tripKey })      ->  createDecoyGuard({ reporter })
//     - each decoy touch becomes a signed report (ids, time, IP / ASN / country / user agent / method / path; no query
//       string, never a body) POSTed to reportUrl; a 429 / 5xx / unreachable answer is retried with backoff, re-signed
//       each time with the same trip id (the console records it once): every attempt has a timeout (timeoutMs,
//       default 5 s), at most 4 retries within about 20 seconds, at most 100 reports waiting to retry and 256
//       outstanding (the last 16 only for a network with none open); past that the report is dropped and onError is
//       called. A touch sent without a coalescing window (the window table full) is rate-bounded: 2 a second per
//       IPv4 /24 | IPv6 /48 (burst 4), 10 a second per IPv4 /16 | IPv6 /32 (burst 20) and 50 a second in all (burst
//       50), plus 10 a second (burst 10) kept for a quiet network's first touch (quiet: its /16 | /32 quiet too);
//       past that it is dropped (counted, onError).
// It never contacts the attacker or anyone else: the only traffic is to the console URL you configure. The trip key
// stays on your server: never ship it to a browser.

const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
function b64urlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function hexToBytes(h) { const out = new Uint8Array(h.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16); return out; }
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const clamp = (v, d, lo, hi) => { const n = Number(v); return Number.isFinite(n) ? Math.max(lo, Math.min(n, hi)) : d; };
/** the live-defense key: HMAC-SHA256(trip key, DEFEND_KEY_CONTEXT); every event, pull and answer is signed with it. */
export const DEFEND_KEY_CONTEXT = "dh-defend-v1";
/** the header carrying "t=<unix seconds>,v1=<hex HMAC-SHA256(key, '<t>.<body>')>" on events, pulls and answers. */
export const DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature";
/** the header on decoy reports: "t=<unix seconds>,v1=<hex HMAC-SHA256(trip key, '<t>.<body>')>". */
export const DECOY_SIGNATURE_HEADER = "x-xtarwall-signature";
const TOLERANCE_S = 300;
// the coalescing table: at most MAX_SOURCES (rule, action, source) entries waiting, at most NET_SHARE of them from one
// IPv4 /24 or IPv6 /48 and WIDE_SHARE from one IPv4 /16 or IPv6 /32 (every non-IP source one bucket): one network can
// never fill the table, nor many /48s of one /32
const MAX_SOURCES = 5000, NET_SHARE = 312, WIDE_SHARE = 500;
/** decoy touches outstanding at once (queued, in flight or waiting to retry); past it a touch is dropped (onError). */
const MAX_DECOY_OUTSTANDING = 256;
/** decoy touches outstanding from one IPv4 /24 | IPv6 /48 (1/16 of the total) and one /16 | /32 (1/10) */
const DECOY_NET_OPEN = MAX_DECOY_OUTSTANDING / 16, DECOY_WIDE_OPEN = Math.floor(MAX_DECOY_OUTSTANDING / 10);
/** the last DECOY_QUIET_SLOTS outstanding slots take only a touch from a network with none open */
const DECOY_QUIET_SLOTS = 16;
// touches sent without a window (the window table or a network's share of it full): token buckets [rate per second,
// burst] per IPv4 /24 | IPv6 /48, per IPv4 /16 | IPv6 /32 (checked first: rotating /24s or /48s inside one wide network
// share it), in all, and a reserve for a quiet network's first touch (no window, none open, no recent uncoalesced
// touch, in its /24 | /48 AND its /16 | /32) once the global bucket is empty, of which one /16 | /32 takes at most
// UNCOALESCED_QUIET_WIDE (1/s: a paced wide network, a touch every ~110 ms from fresh /24s, stays "quiet" but cannot
// drain the reserve; W11B-3); at most UNCOALESCED_NETS buckets of each kind (a full one is forgotten; past the cap new
// networks share one overflow bucket)
const UNCOALESCED_NET = [2, 4], UNCOALESCED_WIDE = [10, 20], UNCOALESCED_ALL = [50, 50], UNCOALESCED_QUIET = [10, 10], UNCOALESCED_NETS = 1024;
const UNCOALESCED_QUIET_WIDE = [1, 1];
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;
const v4Keys = (s) => { const o = s.split("."); return [s, `${o[0]}.${o[1]}.${o[2]}.0/24`, `${o[0]}.${o[1]}.0.0/16`]; };
/** the guard's sourceKeys (guard.js), copied so this package keeps no runtime dependency: the source key and its two
 *  networks, IPv4 /32, /24, /16; IPv6 /64, /48, /32; IPv4-mapped IPv6 as IPv4. A test keeps the copy equal to the core. */
export function sourceKeys(ip) {
  if (typeof ip !== "string" || !IP_RE.test(ip)) return undefined;
  const s = ip.toLowerCase();
  if (!s.includes(":")) return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) ? v4Keys(s) : undefined;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (mapped) return v4Keys(mapped[1]);
  let v = s;
  const tail = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(v);
  if (tail) { const o = tail[1].split(".").map(Number); v = v.slice(0, tail.index + 1) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16); }
  const halves = v.split("::");
  if (halves.length > 2) return undefined;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(":") : []) : [];
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - rest.length)).fill("0"), ...rest] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return undefined;
  if (groups.slice(0, 6).every((g, i) => (i < 5 ? /^0+$/.test(g) : g === "ffff"))) {
    const a = parseInt(groups[6], 16), b = parseInt(groups[7], 16);
    return v4Keys(`${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`);
  }
  const g = groups.map((x) => parseInt(x, 16).toString(16));
  return [g.slice(0, 4).join(":") + "::/64", g.slice(0, 3).join(":") + "::/48", g.slice(0, 2).join(":") + "::/32"];
}
/** arm f after ms (unref'd: never keeps a process alive); returns the handle. */
const arm = (ms, f) => { const h = setTimeout(f, ms); if (typeof h === "object" && h && typeof h.unref === "function") h.unref(); return h; };
const disarm = (h) => { if (h != null) try { clearTimeout(h); } catch { /* a handle of another context */ } };
const later = (ms) => new Promise((r) => { arm(ms, r); });
/** reports and answers carry signed telemetry: https only, except plain http to this machine's own loopback names
 *  (localhost, 127.0.0.1, [::1]) for development. The host is the one the WHATWG URL parser reads (look-alike names do
 *  not pass; a URL with user-info is refused). Throws a clear error at construction otherwise. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
function requireSecureUrl(raw, who, field) {
  let u;
  try { u = new URL(raw); } catch { throw new Error(`${who}: ${field} must be https://<your console> (not a valid URL)`); }
  if (u.username || u.password) throw new Error(`${who}: ${field} must not carry a user name or password (user@host)`);
  if (u.protocol === "https:") return;
  if (u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname)) return;
  throw new Error(`${who}: ${field} must be https:// (plain http:// is allowed only for localhost, 127.0.0.1 or [::1] in development); got ${u.protocol}//${u.hostname}`);
}

/**
 * The live guard's console reporter. consoleUrl, orgId and tripKey are all required.
 * @param {{ consoleUrl: string, orgId: string, tripKey: string, pullSeconds?: number, timeoutMs?: number,
 *   maxInFlight?: number, coalesceMs?: number, fetch?: typeof fetch, now?: () => number, onError?: (e: unknown) => void }} opts
 */
export function createConsoleReporter(opts) {
  if (!opts || typeof opts !== "object") throw new Error("console reporter: options must be an object");
  // a snapshot of the caller's OWN options on a null prototype: an inherited (polluted) property can never configure it
  const o = Object.assign(Object.create(null), opts);
  if (typeof o.consoleUrl !== "string" || !/^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(o.consoleUrl)) throw new Error("console reporter: consoleUrl must be https://<your console>");
  requireSecureUrl(o.consoleUrl, "console reporter", "consoleUrl");
  if (typeof o.orgId !== "string" || !UUID.test(o.orgId)) throw new Error("console reporter: orgId must be a UUID");
  if (typeof o.tripKey !== "string") throw new Error("console reporter: tripKey must be at least 32 bytes (base64url, from the console)");
  const tripBytes = b64urlToBytes(o.tripKey);
  if (tripBytes.length < 32) throw new Error("console reporter: tripKey must be at least 32 bytes (base64url, from the console)");
  const base = o.consoleUrl.replace(/\/+$/, "");
  const eventUrl = `${base}/api/defend/event`, pullUrl = `${base}/api/defend/pull`, trapUrl = `${base}/api/defend/trap`;
  const tripReleaseUrl = `${base}/api/defend/trip-release`;
  const pullMs = clamp(o.pullSeconds, 30, 0, 3600) * 1000;
  const timeoutMs = clamp(o.timeoutMs, 3000, 100, 30_000);
  const maxInFlight = Math.max(1, Math.floor(clamp(o.maxInFlight, 16, 1, 256)));  // a whole number, as Python's
  const coalesceMs = clamp(o.coalesceMs, 5000, 0, 60_000);
  const doFetch = typeof o.fetch === "function" ? o.fetch : (...a) => fetch(...a);
  // a non-finite clock reading counts as the last finite one
  const clock = typeof o.now === "function" ? o.now : () => Date.now();
  let lastNow = 0;
  const now = () => { const v = Number(clock()); if (Number.isFinite(v)) lastNow = v; return lastNow; };
  let sink = null;  // { apply, onError } from the guard this reporter is attached to
  // onError: the reporter's own, else the guard's; a throwing one is swallowed (fail open)
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { const f = userOnError ?? sink?.onError; if (typeof f === "function") try { f(e); } catch { /* fail open */ } };

  let keyP = null;
  const key = () => (keyP ??= (async () => {
    const trip = await crypto.subtle.importKey("raw", tripBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const derived = await crypto.subtle.sign("HMAC", trip, enc.encode(DEFEND_KEY_CONTEXT));
    return crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  })());

  // newest answer only, PER FIELD: each of mode, disable, block (with its blockSeconds) and slam keeps the signed time
  // of the newest answer that carried it; an answer's field older than that is dropped (a reordered or replayed older
  // answer never rolls it back), the fields it carries that are not older are applied, and only those advance
  const FRESH_FIELDS = ["mode", "disable", "block", "slam", "rising"];
  const newest = { mode: -Infinity, disable: -Infinity, block: -Infinity, slam: -Infinity, rising: -Infinity };
  /** verify a console answer (signature over the exact body, inside +-5 minutes, our org) and hand the guard each field
   *  that is not older than the newest answer that carried it. Resolves to { stale } (a carried field was dropped as
   *  older), or null when the answer was refused. */
  async function applyAnswer(res, held, pull = false) {
    const sig = typeof res.headers?.get === "function" ? res.headers.get(DEFEND_SIGNATURE_HEADER) : null;
    const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(sig || "");
    if (!m) return null;
    const t = Number(m[1]);
    if (Math.abs(now() / 1000 - t) > TOLERANCE_S) return null;
    if (Number(res.headers.get("content-length")) > 1_000_000) return null;  // declared too big: never read
    const text = await res.text();
    if (text.length > 1_000_000) return null;
    const ok = await crypto.subtle.verify("HMAC", await key(), hexToBytes(m[2]), enc.encode(`${t}.${text}`));
    if (!ok) return null;
    let j; try { j = JSON.parse(text); } catch { return null; }
    if (!j || typeof j !== "object" || j.orgId !== o.orgId) return null;
    // W13U-x5: a verified PULL answer without `rising` (an older console) = no rising rules (an event answer never carries it)
    if (pull && !Object.prototype.hasOwnProperty.call(j, "rising")) j = { ...j, rising: [] };
    // the async checks above can finish out of order, so the compares, the records and the apply run here in one
    // synchronous step (no await between them); the same signed second re-applies (a re-sent answer is idempotent)
    const out = {}; let stale = false, carried = 0;
    for (const f of FRESH_FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(j, f)) continue;
      if (t < newest[f]) { stale = true; continue; }
      newest[f] = t; out[f] = j[f]; carried++;
      if (f === "block" && Object.prototype.hasOwnProperty.call(j, "blockSeconds")) out.blockSeconds = j.blockSeconds;
    }
    if (sink && carried) {
      // the guard (guard.js) returns the trap events applying it started (rule_slammed): the caller's promise holds them
      const w = sink.apply(out);
      if (held && Array.isArray(w)) for (const p of w) if (p && typeof p.then === "function") held.push(p);
    }
    return { stale };
  }
  /** one signed POST to the console; resolves to its status (0 = unreachable / timed out). Never throws. onAnswer gets
   *  what applyAnswer resolved to (pulls: a stale answer asks for an early re-pull); held collects the work applying the
   *  answer started. */
  async function post(url, obj, onAnswer, held) {
    const body = JSON.stringify(obj);
    const t = Math.floor(now() / 1000);
    try {
      const mac = hex(await crypto.subtle.sign("HMAC", await key(), enc.encode(`${t}.${body}`)));
      const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
      // W13U-x6M: redirect "manual": a 3xx is never followed (the signed body and headers never go to another host)
      const res = await doFetch(url, { method: "POST", headers: { "content-type": "application/json", [DEFEND_SIGNATURE_HEADER]: `t=${t},v1=${mac}` }, body, signal, redirect: "manual" });
      if (res.status === 200) { try { const a = await applyAnswer(res, held, obj.kind === "pull"); if (a && onAnswer) onAnswer(a); } catch (e) { onError(e); } }
      return res.status;
    } catch (e) { onError(e); return 0; }
  }

  // ---- in-flight slots: events and trap events share evCap leases; the pull keeps its own --------------------------
  // one slot is kept for the pull (a policy update never waits behind events or trap events an attacker can queue);
  // with maxInFlight 1 the pull takes the shared slot or the head of the FIFO. Each slot is a LEASE: a POST whose
  // promise never settles (a Worker request context that ended, a fetch that ignores its signal) loses its slot after
  // timeoutMs + 1 s (real time), the slot goes to the head of the FIFO, and its work counts as unreachable (retried).
  const evCap = maxInFlight > 1 ? maxInFlight - 1 : 1;
  const leaseMs = timeoutMs + 1000;
  const real = () => Date.now();
  const leases = new Set();  // { at, dead, onDead }
  const waitQ = [];  // (lease) => promise: work waiting for a slot; a finishing POST hands its slot to the head
  // no registry of promises: a promise that never settles (a dead timer, a POST of an ended request) is held by nothing
  // here; drain() watches the state (entries, leases, the FIFO, the pull, trap events, drops) instead
  /** run f off the caller's stack (the request path), its failure told to onError. */
  const defer = (f) => Promise.resolve().then(f).catch((e) => onError(e));
  const lease = () => { const l = { at: real(), dead: false, onDead: null }; leases.add(l); return l; };
  /** reclaim every lease held past timeoutMs + 1 s: its work counts as unreachable, its slot goes to the FIFO head. */
  function reclaim() {
    const t = real(); const out = [];
    for (const l of leases) {
      if (t - l.at <= leaseMs) continue;
      leases.delete(l); l.dead = true;
      const cb = l.onDead; l.onDead = null;
      if (cb) try { cb(); } catch (e) { onError(e); }
      const f = waitQ.shift();
      if (f) { const n = lease(); out.push(defer(() => f(n))); }
    }
    return out;
  }
  /** a lease when a slot is free (reclaiming dead ones first), else null with f queued (front: the pull, maxInFlight 1). */
  const tryLease = () => { if (leases.size >= evCap) reclaim(); return leases.size < evCap ? lease() : null; };
  const acquire = (f, front = false) => {
    const l = tryLease();
    if (l) return l;
    if (front) waitQ.unshift(f); else waitQ.push(f);
    return null;
  };
  /** end lease l: its slot goes to the head of the FIFO (returned: the hand-off work, so the caller's promise and a
   *  Worker's waitUntil hold it), or back to the pool. A reclaimed lease does nothing (its slot was passed on). */
  const release = (l) => {
    if (!leases.delete(l)) return undefined;
    const f = waitQ.shift();
    if (!f) return undefined;
    const n = lease();
    return defer(() => f(n));
  };
  // events dropped at a cap: counted, and told to onError at most once a second with the count, never on the request
  // path. The first drop of a quiet spell sets the report's due time 1 s later; each drop (re-)arms the timer for it
  // from its own call (one armed by an ended request may have died), and a drop or sweep at or past the due time
  // reports at once (a timer of an earlier spell does nothing)
  const drops = new Map();
  let dropDue = null, dropGen = 0, dropTh = null;
  const reportDrops = () => {
    disarm(dropTh); dropTh = null;
    dropDue = null; dropGen++;
    const d = [...drops]; drops.clear();
    if (d.length) defer(() => { for (const [w, n] of d) onError(new Error(`console reporter: ${w}; ${n} events dropped`)); });
  };
  const dropsDue = (t) => { if (dropDue !== null && t >= dropDue) reportDrops(); };
  const drop = (why) => {
    drops.set(why, (drops.get(why) ?? 0) + 1);
    const t = real();
    if (dropDue === null) dropDue = t + 1000;
    else if (t >= dropDue) { reportDrops(); return; }
    // (re-)arm the report for its due time from this call: the timer an earlier request armed may have died with it
    disarm(dropTh);
    const g = dropGen;
    dropTh = arm(Math.max(0, dropDue - t), () => { if (g === dropGen) reportDrops(); });
  };

  // ---- events (coalesced per rule, action and the guard's source key) -------------------------------------------------
  // ONE batch of an entry in flight at a time: flush and schedule do nothing while it is sending, and the send's
  // completion re-schedules; so a failed batch is never overwritten by another batch of the same entry
  const entries = new Map();  // rule|action|source key -> coalescing entry
  const nets = new Map(), wides = new Map();  // /24 or /48 -> entries (312 at most); /16 or /32 -> entries (500)
  const dec = (m, k) => { const n = (m.get(k) ?? 1) - 1; if (n > 0) m.set(k, n); else m.delete(k); };
  const retryable = (s) => s === 429 || s === 0 || s >= 500;
  /** forget e's timer: its handle cleared, its promise settled (a caller's waitUntil holding it lets go). */
  const unarm = (e) => { disarm(e.th); const f = e.fire; e.th = null; e.fire = null; e.timer = null; e.seq++; if (f) f(undefined); };
  const close = (e) => {
    if (entries.get(e.k) === e) { entries.delete(e.k); dec(nets, e.net); dec(wides, e.wide); }
    if (e.timer) unarm(e);
    e.held = null; e.cur = null;
  };
  /** the next batch of e: the failed one as it was (same event id, count and time), else what is pending as a new batch. */
  function take(e, t) {
    if (e.retry) { const b = e.retry; e.retry = null; e.sentAt = t; return b; }
    const b = { id: crypto.randomUUID(), n: e.pending, first: t, sent: false };
    e.pending = 0; e.sentAt = t; e.firstAt = t;
    return b;
  }
  /** post batch b of e now when a slot is free; with every slot taken it waits in e (and e once in the FIFO). Resolves
   *  when b is sent (or dropped after its retries are spent), with the hand-off work after it. */
  function send(e, b) {
    const l = tryLease();
    if (l) return postEvent(e, b, l);
    if (b.sent) e.retry = b; else e.pending += b.n;  // a retry waits as it was; an unsent batch's matches form the next one
    if (!e.waiting) {
      e.waiting = true;
      let done; e.held = new Promise((r) => { done = r; });
      waitQ.push((hl) => sendHeld(e, hl).finally(done));
    }
    return e.held;
  }
  /** runs holding a slot a finishing POST handed over: sends what e collected while it waited, or passes the slot on. */
  function sendHeld(e, l) {
    e.waiting = false; e.held = null;
    const t = now();
    if ((e.pending <= 0 && !e.retry) || t < e.notBefore) { const h = release(l); schedule(e); return Promise.resolve(h); }
    return postEvent(e, take(e, t), l);
  }
  /** post batch b of e holding lease l. A 429 / 5xx / unreachable console: b goes back as it was (same event id, so a
   *  send that timed out but landed is counted once) after 2, 4, 8 s; an answer resets the retries for the next batch.
   *  The completion re-schedules e; the promise covers the hand-off of the slot. */
  function postEvent(e, b, l) {
    e.sending++;
    const finish = (status) => {
      e.sending--;
      if (retryable(status)) {
        if (++e.retries <= 3) { b.sent = true; e.retry = b; e.notBefore = now() + 1000 * 2 ** e.retries; }
        else { e.retries = 0; onError(new Error(`console reporter: event not accepted (status ${status}); ${b.n} dropped`)); }
      } else {
        e.retries = 0;
        if (status !== 200) onError(new Error(`console reporter: event refused (status ${status})`));
      }
      schedule(e);
    };
    l.onDead = () => finish(0);  // the lease was reclaimed: counted as unreachable (b retried with its id)
    const p = (async () => {
      const held = [];
      const status = await post(eventUrl, { v: 1, orgId: o.orgId, eventId: b.id, ruleId: e.ruleId, action: e.action, count: b.n, observedAt: new Date(b.first).toISOString(), source: e.source }, undefined, held);
      if (l.dead) return held.length ? Promise.all(held).then(() => undefined) : undefined;  // reclaimed meanwhile: finish already ran, the slot was passed on
      l.onDead = null;
      const h = release(l);
      finish(status);
      return held.length ? Promise.all([h, ...held]).then(() => undefined) : h;
    })();
    e.cur = p;
    return p;
  }
  /** arm e's timer (the closing one after coalesceMs, or the retry backoff). Nothing while e is sending or waiting for a
   *  slot: that send's completion re-schedules. The timer's due time is kept: an overdue one is dead (a Worker's
   *  request ended with it) and the next event, tick or cap check flushes e within its own request. */
  function schedule(e) {
    if (e.timer) return e.timer;
    if (e.waiting) return e.held;
    if (e.sending) return e.cur.then(() => schedule(e));  // the send in flight, then the flush its completion arms
    const t = now();
    const wait = Math.max(e.sentAt + coalesceMs - t, e.notBefore - t, 0);
    const seq = ++e.seq;
    e.due = t + wait;
    // the reporter keeps no promise of its own: only e (dropped with e when it closes) and the caller hold this one
    e.timer = new Promise((r) => { e.fire = r; });
    e.th = arm(wait, () => {
      if (e.seq !== seq) return;
      const f = e.fire; e.th = null; e.fire = null; e.timer = null;
      f(defer(() => flush(e)));  // a failure goes to onError, never an unhandled rejection
    });
    return e.timer;
  }
  /** a timer past its due time (the reporter's clock) by more than timeoutMs + 1 s never fired (a frozen Worker
   *  isolate): forget it (handle cleared, promise settled). */
  const deadTimer = (e, t) => { if (e.timer && t > e.due + leaseMs) { unarm(e); return true; } return false; };
  function flush(e) {
    if (e.sending || e.waiting) return undefined;  // one batch in flight per entry: its completion re-schedules
    if (e.pending <= 0 && !e.retry) { close(e); return undefined; }
    const t = now();
    if (t < e.notBefore) return schedule(e);  // a timer armed before a failed send fired early: keep the backoff
    return send(e, take(e, t));
  }
  /** at most once a second (from tick, the cap checks and drain): reclaim dead leases, flush every entry whose timer is
   *  dead (an entry with nothing left closes, freeing its place), send the trap retries that are due and the drop
   *  report that is due. Returns the work started. */
  let lastSweep = -Infinity;
  function sweep() {
    const t = real();
    if (t - lastSweep < 1000 && t >= lastSweep) return [];
    lastSweep = t;
    const out = reclaim();
    const n = now();
    for (const e of entries.values()) if (deadTimer(e, n)) { const p = flush(e); if (p) out.push(p); }
    trapsDue(n, out);
    dropsDue(t);
    return out;
  }
  const cut = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : undefined);
  /** report one match: the first of a (rule, action, source) is sent at once, repeats within coalesceMs ride along later
   *  as a count. Returns the work it started (a Worker's waitUntil holds it): the first send with the slot hand-off after
   *  it, or for a repeat the entry's pending send. */
  function event(ruleId, action, info) {
    if (!info || typeof info !== "object") return undefined;
    const ip = cut(info.ip, 64);
    // the guard's source key (IPv6 by its /64, IPv4-mapped as IPv4) and its two networks; every non-IP source one bucket
    const keys = sourceKeys(ip);
    const k = `${ruleId}|${action}|${keys?.[0] ?? "-"}`, net = keys?.[1] ?? "-", wide = keys?.[2] ?? "-";
    let e = entries.get(k);
    if (!e) {
      const full = () => entries.size >= MAX_SOURCES || (nets.get(net) ?? 0) >= NET_SHARE || (wides.get(wide) ?? 0) >= WIDE_SHARE;
      if (full()) sweep();  // entries whose timer died close first
      if (entries.size >= MAX_SOURCES) { drop("too many distinct sources waiting"); return undefined; }
      if ((nets.get(net) ?? 0) >= NET_SHARE) { drop("too many sources waiting from one network"); return undefined; }
      if ((wides.get(wide) ?? 0) >= WIDE_SHARE) { drop("too many sources waiting from one wide network"); return undefined; }
      const t = now();
      e = { k, net, wide, ruleId: String(ruleId), action: String(action), pending: 0, retries: 0, retry: null, timer: null, th: null, fire: null, seq: 0, due: 0, waiting: false, held: null, sending: 0, cur: null, notBefore: 0, sentAt: t, firstAt: t,
        // every string cut before serialising (ip 64, country 8, userAgent 512, method 16, path 512)
        source: { ip, asn: typeof info.asn === "number" ? info.asn : undefined, country: cut(info.country, 8), userAgent: cut(info.userAgent, 512), method: cut(info.method, 16), path: typeof info.path === "string" ? info.path.slice(0, 512) : info.path } };
      entries.set(k, e);
      nets.set(net, (nets.get(net) ?? 0) + 1); wides.set(wide, (wides.get(wide) ?? 0) + 1);
      const b = { id: crypto.randomUUID(), n: 1, first: t, sent: false };
      // resolves once the first send is done, with the slot hand-off after it (a Worker's waitUntil keeps both); the
      // closing timer is armed by the send's completion and is not awaited (an overdue one is flushed by a later event,
      // tick or cap check)
      return defer(() => send(e, b));
    }
    e.pending++;
    if (deadTimer(e, now())) return flush(e);  // its timer died with an earlier request: flush within this one
    return schedule(e);
  }

  // ---- pulls --------------------------------------------------------------------------------------------------------
  let lastPull = -Infinity, pulling = null, pullAt = 0, repulled = false, earlyNext = false;
  /** a pull answer with a field older than the newest applied (an event answer signed later won the race): pull again
   *  in 1 s instead of pullSeconds; once per pull cycle (never chained), so a console answering stale cannot storm. */
  const onPullAnswer = (a) => {
    if (!a.stale || repulled) return;
    repulled = true; earlyNext = true;
    lastPull = Math.min(lastPull, now() - pullMs + Math.min(1000, pullMs));
  };
  function maybePull() {
    if (pulling && real() - pullAt > leaseMs) pulling = null;  // a pull whose promise died with its request
    if (!pullMs || pulling || now() - lastPull < pullMs) return undefined;
    lastPull = now();
    if (earlyNext) earlyNext = false;  // this is the early re-pull: its own stale answer asks for none
    else repulled = false;  // a regular cycle may ask for one early re-pull again
    pullAt = real();
    const reserved = maxInFlight > 1;
    let done;
    const mine = pulling = new Promise((r) => { done = r; });
    const run = async (l) => {
      let h; const held = [];
      try {
        if (l) l.onDead = () => { if (pulling === mine) pulling = null; done(); };
        return await post(pullUrl, { v: 1, orgId: o.orgId, kind: "pull" }, onPullAnswer, held);
      } finally {
        if (l && !l.dead) { l.onDead = null; h = release(l); }
        if (pulling === mine) pulling = null;
        Promise.all([h, ...held]).finally(done);  // the hand-off and the rule_slammed trap events the answer started
      }
    };
    if (reserved) defer(() => run(null));
    else { const l = acquire(run, true); if (l) defer(() => run(l)); }
    return mine;
  }

  // ---- trap events (slam) -------------------------------------------------------------------------------------------
  const TRAP_KINDS = new Set(["rule_slammed", "slam_blocked"]);
  let traps = 0;  // trap events outstanding (queued, in flight, waiting to retry): at most 256
  // trap retries waiting for their backoff, kept as data ({ at: the reporter's clock, go }): a live timer sends one when
  // due, and when that timer died with its request the next trap call, tick or sweep sends it (whoever takes it out of
  // the set first sends it, so it is never sent twice)
  const trapRetries = new Set();
  let trapDue = Infinity;  // the earliest `at` in trapRetries (or earlier): nothing to look at before it
  function trapsDue(t, out) {
    if (t < trapDue) return;
    trapDue = Infinity;
    for (const r of trapRetries) {
      if (r.at <= t) { trapRetries.delete(r); out.push(r.go()); } else if (r.at < trapDue) trapDue = r.at;
    }
  }
  /** one signed slam event; same event id on every retry (the console seals it once). Never throws. Resolves (with the
   *  console's status, 0 when dropped) once it is sent or dropped, after the slot hand-off it started (and any trap
   *  retry that was due, sent from this call). */
  function trap(kind, info) {
    if (!TRAP_KINDS.has(kind) || !info || typeof info !== "object") return undefined;
    const due = [];
    trapsDue(now(), due);
    if (traps >= 256) due.push(...sweep());
    if (traps >= 256) { drop("too many trap events waiting"); return undefined; }  // (retries sent above still run)
    traps++;
    const body = {
      v: 1, orgId: o.orgId, eventId: crypto.randomUUID(), kind, ref: typeof info.ref === "string" && UUID.test(info.ref) ? info.ref : null,
      count: Math.floor(clamp(info.count, 1, 1, 100_000)), observedAt: new Date(now()).toISOString(),
      source: { ip: cut(info.ip, 64), asn: typeof info.asn === "number" ? info.asn : undefined, country: cut(info.country, 8), userAgent: cut(info.userAgent, 512), method: cut(info.method, 16), path: cut(info.path, 512) },
    };
    let done;
    const p = new Promise((r) => { done = r; });
    const next = (status, i, h) => {
      if (retryable(status) && i < 3) {
        const wait = 1000 * 2 ** i;
        const r = { at: now() + wait, go: () => attempt(i + 1) };
        trapRetries.add(r); if (r.at < trapDue) trapDue = r.at;
        arm(wait, () => { if (trapRetries.delete(r)) r.go(); });
        return;
      }
      if (retryable(status)) onError(new Error("console reporter: trap event not accepted; dropped"));
      else if (status !== 200) onError(new Error(`console reporter: trap event refused (status ${status})`));
      traps--;
      Promise.resolve(h).finally(() => done(retryable(status) ? 0 : status));
    };
    const postTrap = async (i, l, fin) => {  // holding lease l
      l.onDead = () => { next(0, i); fin(); };  // reclaimed: counted as unreachable (this attempt is over)
      const held = [];
      const status = await post(trapUrl, body, undefined, held);
      if (l.dead) return held.length ? Promise.all(held).then(() => undefined) : undefined;
      l.onDead = null;
      const h = release(l);
      const hh = held.length ? Promise.all([h, ...held]).then(() => undefined) : h;
      next(status, i, hh);
      return hh;
    };
    /** one attempt, in a slot like every event; resolves once its POST is done (with the hand-off after it). */
    const attempt = (i) => {
      let fin; const q = new Promise((r) => { fin = r; });
      const go = (l) => { const w = postTrap(i, l, fin); w.then(fin, fin); return w; };
      const l = acquire(go);
      if (l) defer(() => go(l));
      return q;
    };
    attempt(0);
    return due.length ? Promise.all([p, ...due]).then(([s]) => s) : p;
  }
  return Object.freeze({
    /** called once by the guard it is passed to; the guard hands over the only way to apply a verified answer. */
    attach(s) {
      if (sink) throw new Error("console reporter: already attached to a guard (create one reporter per guard)");
      if (!s || typeof s.apply !== "function") throw new Error("console reporter: attach needs { apply }");
      sink = s;
    },
    event,
    /** called by the guard on each request: pulls when one is due. */
    tick: () => { const w = sweep(); const p = maybePull(); return w.length ? Promise.all(p ? [...w, p] : w) : p; },
    /** pull now, whatever pullSeconds says (a pull already running counts; pullSeconds 0 = never). */
    pull: () => { lastPull = -Infinity; return maybePull() ?? pulling ?? undefined; },
    /** wait at most timeoutMs (default 5000, real time) for every report still queued, waiting to retry or in flight,
     *  and the drop report (tests; a graceful shutdown). Resolves true when idle, false at the deadline. Each look
     *  runs the sweep (at most once a second), so a timer that died is made up for meanwhile. */
    async drain(timeoutMs = 5000) {
      const end = real() + clamp(timeoutMs, 5000, 0, 3_600_000);
      const busy = () => entries.size || leases.size || waitQ.length || pulling || traps || drops.size;
      // the reporter's own timers are unref'd (they never keep a process alive); a drain does, until it returns
      const keep = setInterval(() => {}, 1000);
      try {
        for (;;) {
          sweep();
          if (!busy()) return true;
          if (real() >= end) return false;
          await later(5);
        }
      } finally { clearInterval(keep); }
    },
    /** optional; the guard calls it only when present (older guards never do). Slam events only. */
    trap,
    /** W13U-x6: send one TripBuffer release (the engine TripBuffer's `send`); off unless tripRelease: true. Resolves
     *  { releaseId, dropped } once the console recorded it (dropped = malformed rows left out); rejects on every other outcome (so the buffer keeps its rows). */
    tripRelease: makeTripRelease({ on: o.tripRelease === true, url: tripReleaseUrl, orgId: o.orgId.toLowerCase(), now, doFetch, key,
      dropKey: () => { keyP = null; }, sleep: typeof o.sleep === "function" ? o.sleep : later, timeoutMs: Math.max(timeoutMs, 15_000),
      deadlineMs: clamp(o.tripReleaseDeadlineMs, 120_000, 100, 600_000) }),
  });
}

// ---- W13U-x6: TripBuffer releases ------------------------------------------------------------------------------------
/** the org header the console reads before the body (it must equal body.orgId, lower-case). */
const DEFEND_ORG_HEADER = "x-xtarwall-defend-org";
/** below the console's release body cap (3.8 MB answers 413). */
const TRIP_RELEASE_MAX_BYTES = 3_700_000;
const TRIP_RELEASE_ACTIONS = new Set(["defend.incident_opened", "decoy.tripped"]);
const TRIP_RELEASE_RETRIES = 3;
const isObj = (x) => !!x && typeof x === "object" && !Array.isArray(x);
/** W13U-x6F/x6G (AUTO-SEC W13UX6 3-5): one buffered row, mapped through an explicit allow-list (anything else is dropped).
 *  The attacker-controlled strings (method, path, userAgent, user) are cut to their caps by code point, never refused; the
 *  path first gets touchPath's req.path handling (everything from its first ';' cut, then pathOnly), since a buffered path
 *  may already be decoded and an encoded '/' inside a parameter cannot be told from a boundary. A row still malformed after
 *  that (not an object, a bad at/ip/sessionSha/status/bytes/provenance, a string field of the wrong type) is null: the
 *  caller drops it alone and counts it, so one hostile request never blocks the release. Absent nullable fields are null. */
const TRIP_ROW_CAPS = { at: 40, ip: 64, method: 16, path: 512, userAgent: 300, user: 128 };
const TRIP_ROW_MAX = 10_000;  // the console's per-release row cap
const TRIP_PROVENANCE = new Set(["trip_buffer", "customer_logs"]);
const cpLen = (s) => { let n = 0; for (const _ of s) n++; return n; };
/** s cut to at most n code points (stops at n: the input may be megabytes). */
const cpCut = (s, n) => { let i = 0, k = 0; for (const ch of s) { if (k === n) return s.slice(0, i); i += ch.length; k++; } return s; };
/** W13U-x6H (AUTO-SEC W13UX6 8): [path, cut] for a buffered row's path, the same whatever form it came in (a raw
 *  request target or an already-decoded path, as the guard matched it): absolute form resolved, query and fragment cut,
 *  decoded ONCE, then cut from its first ';' (or a still-encoded %3B, %253B ...: a nested parameter never leaves the
 *  server), printable ASCII only. cut = the cut dropped later segments (counted as pathCut).
 *  W13U-x6J (AUTO-SEC W13UX6 9): the cut after decoding also takes the first '?' or '#' and their still-encoded or
 *  nested forms (%3F, %253F, %23 ...): '/a%3Ftoken=S3CR3T' decodes to a query that would otherwise be kept.
 *  W13U-x6L (AUTO-SEC W13UX6 11): order fixed: right after the one decode every character outside '!'..'~' is stripped,
 *  THEN the path is cut at its first ';', '?' or '#', and at the first '%' still left (a still-encoded character after one
 *  decode is never needed in a reported path, and '%' + a hidden byte + '3B' can no longer turn into a '%3B' the cut
 *  missed). Nothing is removed after the cut, so the cut sees exactly what is sent. */
const TRIP_PATH_CUT = /[;?#%]/;
function tripRowPath(p) {
  let s = p || "/";
  if (/^https?:\/\//i.test(s)) { try { s = new URL(s).pathname; } catch { s = "/"; } }
  const q = s.search(/[?#]/);
  if (q >= 0) s = s.slice(0, q);
  s = lenientDecode(s).replace(/[^!-~]/g, "");
  const i = s.search(TRIP_PATH_CUT);
  const cut = i >= 0 && s.indexOf("/", i) >= 0;
  if (i >= 0) s = s.slice(0, i);
  return [s.startsWith("/") ? s : "/", cut];
}
function tripRow(x) {
  if (!isObj(x)) return null;
  const val = (k) => x[k] ?? null;
  const req = (k) => { const v = val(k); return typeof v === "string" && v !== "" && cpLen(v) <= TRIP_ROW_CAPS[k] ? v : undefined; };
  const cut = (k) => { const v = val(k); return v === null ? null : typeof v === "string" ? cpCut(v, TRIP_ROW_CAPS[k]) : undefined; };
  const int = (k, max) => { const v = val(k); return v === null || (Number.isSafeInteger(v) && v >= 0 && v <= max) ? v : undefined; };
  const p = val("path");
  const path = p === null ? null : typeof p === "string" ? cpCut(tripRowPath(p)[0], TRIP_ROW_CAPS.path) : undefined;
  const sha = val("sessionSha");
  const sessionSha = sha === null || (typeof sha === "string" && /^[0-9a-f]{64}$/.test(sha)) ? sha : undefined;
  const prov = x.provenance ?? "trip_buffer";
  const row = { at: req("at"), ip: req("ip"), method: cut("method"), path, status: int("status", 999), bytes: int("bytes", 1e15), userAgent: cut("userAgent"),
    user: cut("user"), sessionSha, provenance: TRIP_PROVENANCE.has(prov) ? prov : undefined };
  return Object.values(row).includes(undefined) ? null : row;
}
/** { body, dropped }: the release body, built from an allow-list (anything else in the release is dropped), and how many
 *  malformed rows were dropped; throws on a bad release shape. */
function tripReleaseBody(r, orgId) {
  const bad = (w) => { throw new Error(`console reporter: trip release refused before sending: ${w}`); };
  if (!isObj(r)) bad("the release must be an object");
  if (typeof r.orgId !== "string" || r.orgId.toLowerCase() !== orgId) bad("orgId is not this reporter's organization");
  if (typeof r.bufferId !== "string" || !UUID.test(r.bufferId)) bad("bufferId must be a lower-case uuid");
  const t = r.trip;
  if (!isObj(t)) bad("trip must be an object");
  if (!Number.isSafeInteger(t.seq) || t.seq < 1) bad("trip.seq must be a whole number of at least 1");
  if (typeof t.action !== "string" || !TRIP_RELEASE_ACTIONS.has(t.action)) bad("trip.action must be defend.incident_opened or decoy.tripped");
  if (typeof t.sourceKeySha256 !== "string" || !/^[0-9a-f]{64}$/.test(t.sourceKeySha256)) bad("trip.sourceKeySha256 must be 64 hex characters");
  const s = t.source;
  if (!isObj(s) || typeof s.ip !== "string" || !s.ip) bad("trip.source.ip must be an address");
  const asn = s.asn ?? null, country = s.country ?? null;
  if (!(asn === null || Number.isSafeInteger(asn))) bad("trip.source.asn must be a whole number or null");
  if (!(country === null || typeof country === "string")) bad("trip.source.country must be a string or null");
  if (!Array.isArray(r.rows)) bad("rows must be an array");
  if (r.rows.length > TRIP_ROW_MAX) bad(`at most ${TRIP_ROW_MAX} rows per release`);
  const rows = [];
  let dropped = 0;  // W13U-x6G: malformed rows, dropped alone
  let pathCut = 0;  // W13U-x6H: kept rows whose path cut dropped later segments
  for (const x of r.rows) { const row = tripRow(x); if (row) { rows.push(row); if (typeof x.path === "string" && tripRowPath(x.path)[1]) pathCut++; } else dropped++; }
  return { body: { v: 1, orgId, kind: "trip_release", bufferId: r.bufferId, trip: { seq: t.seq, action: t.action, sourceKeySha256: t.sourceKeySha256, source: { ip: s.ip, asn, country } }, rows }, dropped, pathCut };
}
/** W13U-x6F (AUTO-SEC W13UX6 2): releases outstanding (queued or in flight) per reporter, by count and by body bytes;
 *  past either a release is rejected at once (the TripBuffer keeps its rows). */
const TRIP_RELEASE_MAX_OUTSTANDING = 8;
const TRIP_RELEASE_MAX_OUTSTANDING_BYTES = 8_000_000;
/** W13U-x6J (AUTO-SEC W13UX6 10): a hold still unsettled this long after the release's deadline plus its transport
 *  timeout is reclaimed (a transport that never settles cannot keep its slot forever). */
const TRIP_RELEASE_HOLD_GRACE_MS = 5000;
class TripDeadline extends Error {}
function makeTripRelease(c) {
  let chain = Promise.resolve();  // one release in flight per reporter (the console takes 2 bodies per address at once)
  let outstanding = 0, outstandingBytes = 0;
  const holds = new Set();  // W13U-x6J: live holds { bytes, reclaimAt (reporter clock), freed }
  /** gives the slot back, once per hold: a late settlement after a reclaim frees nothing twice. */
  const free = (h) => { if (h.freed) return; h.freed = true; holds.delete(h); outstanding--; outstandingBytes -= h.bytes; };
  /** p, or a rejection once the wall-clock deadline passes. The timer is NOT unref'd: a caller is always awaiting it, and an
   *  unref'd one let Node 20 and 22 empty their event loop while a hung transport was awaited (the deadline never fired); it is
   *  cleared the moment p settles, so it holds a process at most until the deadline. */
  function by(deadline, p) {
    const left = deadline - Date.now();
    if (left <= 0) { Promise.resolve(p).catch(() => {}); return Promise.reject(new TripDeadline()); }
    let timer;
    const t = new Promise((_, rej) => { timer = setTimeout(() => rej(new TripDeadline()), left); });
    return Promise.race([p, t]).finally(() => clearTimeout(timer));
  }
  /** a signed answer of ours, or null. */
  async function verified(res, deadline, track) {
    const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(res.headers?.get?.(DEFEND_SIGNATURE_HEADER) || "");
    if (!m || Math.abs(c.now() / 1000 - Number(m[1])) > TOLERANCE_S) return null;
    const text = await by(deadline, track(res.text()));
    if (typeof text !== "string" || text.length > 1_000_000) return null;
    if (!(await crypto.subtle.verify("HMAC", await c.key(), hexToBytes(m[2]), enc.encode(`${m[1]}.${text}`)))) return null;
    let j; try { j = JSON.parse(text); } catch { return null; }
    return isObj(j) && j.orgId === c.orgId ? j : null;
  }
  /** seconds to wait after a 429: the answer's retryAfterSeconds, else Retry-After, else 1 (1 to 60). */
  async function retryAfter(res, deadline, track) {
    let s = NaN;
    try { const text = await by(deadline, track(res.text())); if (text.length <= 64_000) s = Number(JSON.parse(text)?.retryAfterSeconds); } catch (e) { if (e instanceof TripDeadline) throw e; }
    if (!Number.isFinite(s)) s = Number(res.headers?.get?.("retry-after"));
    return clamp(Number.isFinite(s) ? s : 1, 1, 1, 60);
  }
  async function go(bytes, bufferId, deadline, track) {
    for (let i = 0; ; i++) {
      const t = Math.floor(c.now() / 1000);
      const pre = enc.encode(`${t}.`);
      const msg = new Uint8Array(pre.length + bytes.length); msg.set(pre); msg.set(bytes, pre.length);
      const mac = hex(await crypto.subtle.sign("HMAC", await c.key(), msg));
      const left = Math.max(1, Math.min(c.timeoutMs, deadline - Date.now()));
      const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(left) : undefined;
      let res;
      try {
        // W13U-x6M: redirect "manual": a 307/308 never re-sends the signed release (visitor IPs, user, user agent,
        // sessionSha) or the org and signature headers to another host; any 3xx = not recorded (as Go, Python, Rust)
        res = await by(deadline, track(c.doFetch(c.url, { method: "POST", headers: { "content-type": "application/json", [DEFEND_ORG_HEADER]: c.orgId, [DEFEND_SIGNATURE_HEADER]: `t=${t},v1=${mac}` }, body: bytes, signal, redirect: "manual" })));
      } catch (e) {
        if (e instanceof TripDeadline) throw e;
        throw new Error(`console reporter: trip release not sent (console unreachable: ${e instanceof Error ? e.message : String(e)})`);
      }
      if (res.status === 200) {
        const j = await verified(res, deadline, track);
        // W13U-x6F (AUTO-SEC W13UX6 1): the signed answer must name the buffer we sent and a release id
        if (!j || j.status !== "recorded" || j.bufferId !== bufferId || typeof j.releaseId !== "string" || j.releaseId === "") throw new Error("console reporter: trip release answer did not verify (not counted as recorded)");
        return { releaseId: j.releaseId };
      }
      if (res.status === 429 && i < TRIP_RELEASE_RETRIES) {
        const ms = (await retryAfter(res, deadline, track)) * 1000;
        if (Date.now() + ms >= deadline) throw new TripDeadline();
        await by(deadline, c.sleep(ms));
        continue;
      }
      if (res.status === 401) {
        c.dropKey();
        throw new Error("console reporter: trip release refused (status 401): the trip key was rotated or is wrong; re-pull the trip key from the console");
      }
      throw new Error(`console reporter: trip release not recorded (status ${res.status})`);
    }
  }
  return async function tripRelease(release) {
    if (!c.on) throw new Error("console reporter: trip release is off (set tripRelease: true to send TripBuffer releases)");
    // W13U-x6J (AUTO-SEC W13UX6 10): reclaim holds past their bound, lazily here (no timer to depend on), before the caps
    const nowMs = c.now();
    for (const h of holds) if (nowMs >= h.reclaimAt) free(h);
    const { body, dropped, pathCut } = tripReleaseBody(release, c.orgId);
    const bytes = enc.encode(JSON.stringify(body));
    if (bytes.length > TRIP_RELEASE_MAX_BYTES) throw new Error(`console reporter: trip release refused before sending: too big (${bytes.length} bytes, at most ${TRIP_RELEASE_MAX_BYTES})`);
    if (outstanding + 1 > TRIP_RELEASE_MAX_OUTSTANDING || outstandingBytes + bytes.length > TRIP_RELEASE_MAX_OUTSTANDING_BYTES) {
      throw new Error(`console reporter: trip release not sent: too many releases outstanding (at most ${TRIP_RELEASE_MAX_OUTSTANDING} and ${TRIP_RELEASE_MAX_OUTSTANDING_BYTES} bytes)`);
    }
    outstanding++; outstandingBytes += bytes.length;
    // W13U-x6H (AUTO-SEC W13UX6 7): the slot is held by the call AND by every transport promise it started (the post and
    // each body read); a caller that gives up at the deadline leaves the abandoned post holding it until that settles,
    // so late posts can never pile up past the caps. W13U-x6J (10): bounded: reclaimed at the next call once the
    // deadline + the transport timeout (it never runs past the deadline) + a grace have passed; each holder lets go once.
    const hold = { bytes: bytes.length, reclaimAt: nowMs + c.deadlineMs + Math.min(c.timeoutMs, c.deadlineMs) + TRIP_RELEASE_HOLD_GRACE_MS, freed: false };
    holds.add(hold);
    let holders = 0;
    const holder = () => { holders++; let done = false; return () => { if (done) return; done = true; if (--holders === 0) free(hold); }; };
    const unhold = holder();
    const track = (q) => { Promise.resolve(q).finally(holder()).catch(() => {}); return q; };
    const deadline = Date.now() + c.deadlineMs;  // wall clock, from the call: the queue wait counts too
    const prev = chain;
    const p = (async () => {
      try {
        await by(deadline, prev);  // a release ahead of us that overran is passed by wall clock, never waited on forever
        return { ...(await go(bytes, body.bufferId, deadline, track)), dropped, pathCut };
      } catch (e) {
        if (e instanceof TripDeadline) throw new Error(`console reporter: trip release not recorded: no answer by the deadline (${c.deadlineMs} ms)`);
        throw e;
      } finally { unhold(); }
    })();
    chain = p.catch(() => {});
    return p;
  };
}

function headerOf(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === "function") return headers.get(name) ?? undefined;
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}
/** a decoy trip's optional request verdict (the engine's requestMeta and parseTripRequest allowlists): the request's
 *  Sec-Fetch-Site / Sec-Fetch-Mode (a browser sets them and a page cannot change them) and, for a canary, the lowercase
 *  header that presented it (req.presentedHeader) and its scheme (req.presentedScheme, only with a header; set by the
 *  decoy guard). Known values only, trimmed and lower-cased; anything else is left out (the console refuses a trip with
 *  an unknown value), and undefined when nothing is left. */
const FETCH_SITES = new Set(["cross-site", "same-site", "same-origin", "none"]);
const FETCH_MODES = new Set(["cors", "navigate", "no-cors", "same-origin", "websocket"]);
const PRESENTED_SCHEMES = new Set(["basic", "bearer", "token", "plain"]);
const asciiLowerTrim = (v) => (typeof v === "string" ? v.trim().replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32)) : "");
export function requestMeta(req) {
  const out = {};
  const site = asciiLowerTrim(headerOf(req?.headers, "sec-fetch-site")), mode = asciiLowerTrim(headerOf(req?.headers, "sec-fetch-mode"));
  const ph = asciiLowerTrim(req?.presentedHeader), sc = asciiLowerTrim(req?.presentedScheme);
  if (FETCH_SITES.has(site)) out.fetchSite = site;
  if (FETCH_MODES.has(mode)) out.fetchMode = mode;
  if (/^[a-z0-9-]{1,64}$/.test(ph)) {
    out.presentedHeader = ph;
    if (PRESENTED_SCHEMES.has(sc)) out.presentedScheme = sc;
  }
  return Object.keys(out).length ? out : undefined;
}
const UTF8_DEC = new TextDecoder();
/** guard.js / rules.js lenientDecode, copied (no runtime dependency): each run of well-formed %XX escapes decoded as
 *  UTF-8 (a bad sequence becomes U+FFFD), a malformed escape kept as is */
function lenientDecode(s) {
  if (s.indexOf("%") < 0) return s;
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const b = new Uint8Array(run.length / 3);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    return UTF8_DEC.decode(b);
  });
}
/** a raw or encoded ';' (%3B any case, nested %253B ...) that starts a path parameter in a RAW segment */
const RAW_PARAM = /;|%(?:25)*3b/i;
/**
 * The decoy touch's path, built from the RAW request target (guard.js reportPath): absolute form resolved, query and
 * fragment cut, each raw segment cut at its first raw or encoded ';' BEFORE decoding (only a raw '/' ends a segment, so
 * an encoded '/' inside a parameter never reads as a boundary), decoded, any decoded ';' cut too: a jsessionid or other
 * path parameter never leaves the server ('/a;token=x%2FS3CR3T/.env' is '/a/.env'). An absolute target the URL parser
 * rejects is "/". Printable ASCII only (as every event path).
 */
/** the raw target (req.url) when there is one; else a path the caller gave (req.path), which may already be decoded, so
 *  an encoded '/' inside a parameter cannot be told from a boundary: everything from its first ';' on is cut */
function touchPath(req) {
  if (typeof req.url === "string" && req.url !== "") return pathOnly(req.url);
  const p = pathOnly(String(req.path ?? "/").split(";", 1)[0]);
  return p;
}
function pathOnly(url) {
  let s = String(url ?? "") || "/";
  if (/^https?:\/\//i.test(s)) { try { const u = new URL(s); s = u.pathname; } catch { s = "/"; } }
  const q = s.search(/[?#]/);
  if (q >= 0) s = s.slice(0, q);
  if (RAW_PARAM.test(s)) s = s.split("/").map((seg) => { const m = RAW_PARAM.exec(seg); return m ? seg.slice(0, m.index) : seg; }).join("/");
  s = lenientDecode(s).split("/").map((seg) => seg.split(";", 1)[0]).join("/");
  return (s.startsWith("/") ? s : "/").replace(/[^!-~]/g, "") || "/";
}

/**
 * The decoy guard's reporter. reportUrl, orgId and tripKey are all required.
 * Repeats of one (decoy, source key) within coalesceMs (default 5000, 0..60000; 0 = every touch) are not sent again: the
 * console already has that source's touch of that decoy (the repeat resolves to 0). At most 5,000 (decoy, source) pairs
 * are held in that window, at most 312 from one IPv4 /24 or IPv6 /48 and 500 from one IPv4 /16 or IPv6 /32; a source
 * that is not an IP is never coalesced (two such sources are never taken for one). Outstanding reports (queued, in
 * flight or retrying): at most 256, at most 16 from one /24 | /48 and 25 from one /16 | /32 (every non-IP source one
 * bucket), with coalesceMs 0 too; the last 16 slots take only a network with none open. A touch past the window table
 * (or its network's share) is sent without a window, rate-bounded: 2/s per /24 | /48 (burst 4), 10/s per /16 | /32
 * (burst 20), 50/s in all (burst 50), and 10/s (burst 10) kept for a quiet network's first touch (its /16 | /32 quiet
 * too). A touch dropped at any cap is counted; the counts
 * reach onError at most once a second, never from inside trip() (the request path). A report that never got an answer
 * frees its pair (the next touch is sent).
 * @param {{ reportUrl: string, orgId: string, tripKey: string, timeoutMs?: number, fetch?: typeof fetch, now?: () => number,
 *   onError?: (e: unknown) => void, maxRetries?: number, sleep?: (ms: number) => Promise<void>, coalesceMs?: number }} opts
 */
export function createDecoyReporter(opts) {
  if (!opts || typeof opts !== "object") throw new Error("decoy reporter: options must be an object");
  const o = Object.assign(Object.create(null), opts);
  if (typeof o.reportUrl !== "string" || !/^https?:\/\//.test(o.reportUrl)) throw new Error("decoy reporter: reportUrl is required");
  requireSecureUrl(o.reportUrl, "decoy reporter", "reportUrl");
  if (typeof o.orgId !== "string" || !/^[0-9a-f-]{36}$/.test(o.orgId)) throw new Error("decoy reporter: orgId is required");
  const keyBytes = b64urlToBytes(String(o.tripKey || ""));
  if (keyBytes.length < 32) throw new Error("decoy reporter: tripKey is required (base64url, from the mint response)");
  const doFetch = typeof o.fetch === "function" ? o.fetch : (...a) => fetch(...a);
  const now = typeof o.now === "function" ? o.now : () => Date.now();
  const userOnError = typeof o.onError === "function" ? o.onError : null;
  const onError = (e) => { if (userOnError) try { userOnError(e); } catch { /* fail open */ } };
  const sleep = typeof o.sleep === "function" ? o.sleep : (ms) => new Promise((r) => setTimeout(r, ms));
  const timeoutMs = clamp(o.timeoutMs, 5000, 100, 30_000);
  const maxRetries = Math.max(0, Math.min(Number.isInteger(o.maxRetries) ? o.maxRetries : 4, 4));
  const RETRY_BUDGET_MS = 20_000, RETRY_MAX_WAIT_MS = 8_000, MAX_WAITING = 100;
  let waiting = 0, open = 0;
  let keyP = null;
  const key = () => (keyP ??= crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));
  const cut = (v, n) => (typeof v === "string" && v.length ? v.slice(0, n) : undefined);

  const coalesceMs = clamp(o.coalesceMs, 5000, 0, 60_000);
  // (decoy, source key) -> its window { until, net, wide }; the per-network counts of the windows and of the outstanding
  const wins = new Map(), winNet = new Map(), winWide = new Map(), openNet = new Map(), openWide = new Map();
  let nextSweep = -Infinity;
  const inc = (m, k) => m.set(k, (m.get(k) ?? 0) + 1);
  const dec = (m, k) => { const n = (m.get(k) ?? 0) - 1; if (n > 0) m.set(k, n); else m.delete(k); };
  const forget = (k, w) => { if (wins.get(k) !== w) return; wins.delete(k); dec(winNet, w.net); dec(winWide, w.wide); };
  const sweep = (t) => { for (const [k, w] of wins) if (!(t < w.until)) forget(k, w); nextSweep = t + Math.max(coalesceMs / 2, 100); };
  // token buckets for touches sent without a window: { tokens, at } refilled from now()
  const allB = { tokens: UNCOALESCED_ALL[1], at: -Infinity }, quietB = { tokens: UNCOALESCED_QUIET[1], at: -Infinity };
  const netB = new Map(), wideB = new Map(), quietWideB = new Map();
  const refill = (b, [rate, burst], t) => { if (t > b.at) { b.tokens = Math.min(burst, b.tokens + ((t - b.at) / 1000) * rate); b.at = t; } return b.tokens; };
  const bucketOf = (m, rb, net, t) => {
    let b = m.get(net);
    if (b) return b;
    if (m.size >= UNCOALESCED_NETS) for (const [n, x] of m) if (refill(x, rb, t) >= rb[1]) m.delete(n);
    if (m.size >= UNCOALESCED_NETS) net = "*";  // past the cap: new networks share one overflow bucket
    b = m.get(net);
    if (!b) { b = { tokens: rb[1], at: t }; m.set(net, b); }
    return b;
  };
  /** no window, none open and no recent uncoalesced touch in this network (m: its bucket map) */
  const quietIn = (m, rb, open, wins, net, t) => { const known = m.get(net); return !(open.get(net) > 0) && !(wins.get(net) > 0) && (!known || refill(known, rb, t) >= rb[1]); };
  /** a touch without a window: may it go out now? (takes the tokens only when every check passes) */
  const uncoalescedOk = (net, wide, t) => {
    // quiet only when its wide network is quiet too: rotating /48s (or /24s) inside one /32 (or /16) are not quiet
    const quiet = quietIn(netB, UNCOALESCED_NET, openNet, winNet, net, t) && quietIn(wideB, UNCOALESCED_WIDE, openWide, winWide, wide, t);
    const wb = bucketOf(wideB, UNCOALESCED_WIDE, wide, t);
    if (refill(wb, UNCOALESCED_WIDE, t) < 1) { drop("too many uncoalesced reports from one wide network"); return false; }
    const nb = bucketOf(netB, UNCOALESCED_NET, net, t);
    if (refill(nb, UNCOALESCED_NET, t) < 1) { drop("too many uncoalesced reports from one network"); return false; }
    if (refill(allB, UNCOALESCED_ALL, t) >= 1) allB.tokens--;
    else if (quiet && refill(quietB, UNCOALESCED_QUIET, t) >= 1) {
      // the reserve's share per wide network: a paced /16 | /32 stays quiet (its wide bucket refills between touches)
      const qb = bucketOf(quietWideB, UNCOALESCED_QUIET_WIDE, wide, t);
      if (refill(qb, UNCOALESCED_QUIET_WIDE, t) < 1) { drop("too many uncoalesced reports"); return false; }
      quietB.tokens--; qb.tokens--;
    } else { drop("too many uncoalesced reports"); return false; }
    nb.tokens--; wb.tokens--;
    return true;
  };
  // touches dropped at a cap: counted, told to onError at most once a second with the count, never from inside trip()
  // (a timer, or the next touch past the due time when a Worker's timer died with its request)
  const drops = new Map();
  let dropDue = null, dropTh = null;
  const reportDrops = () => {
    disarm(dropTh); dropTh = null; dropDue = null;
    const d = [...drops]; drops.clear();
    for (const [w, n] of d) onError(new Error(`decoy reporter: ${w}; ${n} dropped`));
  };
  const dropsDue = () => { if (dropDue !== null && Date.now() >= dropDue) Promise.resolve().then(reportDrops); };
  const drop = (why) => {
    drops.set(why, (drops.get(why) ?? 0) + 1);
    if (dropDue !== null) return;
    dropDue = Date.now() + 1000;
    dropTh = arm(1000, reportDrops);
  };

  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached, was dropped
   *  at a cap or was a repeat inside the coalescing window (see above; outstanding = queued, in flight or waiting to
   *  retry, counted from the call). */
  async function trip(decoyId, req = {}) {
    const r = req && typeof req === "object" ? req : {};
    dropsDue();
    const keys = sourceKeys(r.ip);
    const net = keys ? keys[1] : "-", wide = keys ? keys[2] : "-";
    const id = String(decoyId ?? "");
    const k = keys && coalesceMs > 0 ? `${id.length}:${id}|${keys[0]}` : null;  // a non-IP source is never coalesced
    const t = now();
    if (!(t < nextSweep)) sweep(t);
    let w = null;
    if (k !== null) { const old = wins.get(k); if (old && t < old.until) return 0; if (old) forget(k, old); }
    if (open >= MAX_DECOY_OUTSTANDING) { drop("too many reports outstanding"); return 0; }
    // the last slots are kept for a network with none open: a flood cannot take every slot from a quiet network
    if (open >= MAX_DECOY_OUTSTANDING - DECOY_QUIET_SLOTS && (openNet.get(net) ?? 0) > 0) { drop("too many reports outstanding"); return 0; }
    if ((openNet.get(net) ?? 0) >= DECOY_NET_OPEN) { drop("too many reports outstanding from one network"); return 0; }
    if ((openWide.get(wide) ?? 0) >= DECOY_WIDE_OPEN) { drop("too many reports outstanding from one wide network"); return 0; }
    if (k !== null) {
      if (wins.size >= MAX_SOURCES || (winNet.get(net) ?? 0) >= NET_SHARE || (winWide.get(wide) ?? 0) >= WIDE_SHARE) sweep(t);
      // the window table (or this network's share of it) full: the touch is sent without coalescing (a flood cannot
      // hide a new source's first touch), rate-bounded per network and in all, with a reserve for a quiet network
      if (wins.size < MAX_SOURCES && (winNet.get(net) ?? 0) < NET_SHARE && (winWide.get(wide) ?? 0) < WIDE_SHARE) {
        w = { until: t + coalesceMs, net, wide };
        wins.set(k, w); inc(winNet, net); inc(winWide, wide);
      } else if (!uncoalescedOk(net, wide, t)) return 0;
    }
    open++; inc(openNet, net); inc(openWide, wide);
    let status = 0;
    try { status = await tripOne(decoyId, r); return status; } finally {
      open--; dec(openNet, net); dec(openWide, wide);
      // an answer (accepted or refused) keeps the window; an unreachable / dropped report frees it
      if (w && (status === 0 || status === 429 || status >= 500)) forget(k, w);
    }
  }
  async function tripOne(decoyId, req) {
    // every source string cut before serialising (ip 64, country 8, userAgent 512, method 16, path 512)
    const body = JSON.stringify({
      v: 1, orgId: o.orgId, decoyId, tripId: crypto.randomUUID(), observedAt: new Date(now()).toISOString(),
      source: {
        ip: cut(req.ip, 64), asn: typeof req.asn === "number" ? req.asn : undefined, country: cut(req.country, 8),
        userAgent: cut(headerOf(req.headers, "user-agent"), 512), method: cut(req.method, 16), path: touchPath(req).slice(0, 512),
      },
      // the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (requestMeta; left out when empty)
      request: requestMeta(req),
    });
    // one attempt: signed afresh (a new t), same body and trip id, so the console records the touch once
    async function attempt() {
      const t = Math.floor(now() / 1000);
      const mac = hex(await crypto.subtle.sign("HMAC", await key(), enc.encode(`${t}.${body}`)));
      let th = null;
      try {
        const signal = typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined;
        // the whole attempt ends at timeoutMs even when the fetch ignores its signal or its DNS lookup hangs (a custom
        // fetch, a resolver that never answers): this reporter has no slot leases, so a never-settling fetch would
        // otherwise hold an outstanding slot forever (W11B item 13)
        const deadline = new Promise((_, no) => { th = setTimeout(() => no(new Error(`decoy reporter: no answer within ${timeoutMs} ms`)), timeoutMs); });
        const res = await Promise.race([doFetch(o.reportUrl, { method: "POST", headers: { "content-type": "application/json", [DECOY_SIGNATURE_HEADER]: `t=${t},v1=${mac}` }, body, signal, redirect: "manual" }), deadline]);
        const ra = Number(typeof res.headers?.get === "function" ? res.headers.get("retry-after") : NaN);
        return { status: res.status, retryAfterMs: Number.isFinite(ra) && ra >= 0 ? ra * 1000 : null };
      } catch (e) { onError(e); return { status: 0, retryAfterMs: null }; } finally { if (th !== null) clearTimeout(th); }
    }
    let r = await attempt(), spent = 0;
    for (let i = 0; i < maxRetries && (r.status === 429 || r.status === 0 || r.status >= 500); i++) {
      const backoff = Math.min(1000 * 2 ** i, RETRY_MAX_WAIT_MS);
      const wait = Math.min(Math.max(r.retryAfterMs ?? 0, backoff) + Math.floor(Math.random() * 250), RETRY_MAX_WAIT_MS + 250);
      if (spent + wait > RETRY_BUDGET_MS) break;
      if (waiting >= MAX_WAITING) { drop("too many reports waiting to retry"); break; }
      waiting++;
      try { await sleep(wait); } finally { waiting--; }
      spent += wait;
      r = await attempt();
    }
    // a 3xx is never followed (redirect: "manual") and never counts as accepted (not retried: the answer is the same)
    if (r.status === 429 || r.status === 0 || r.status >= 500 || (r.status >= 300 && r.status < 400)) onError(new Error(`decoy reporter: report not accepted (status ${r.status})`));
    return r.status;
  }
  return Object.freeze({ trip });
}
