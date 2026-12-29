// @xtarwall/xdefend identity-list: ONE opaque-token identity list that every guard you run can share (an in-app guard,
// the front door, a list pulled from your console), OFF by default: nothing uses it unless you build one and hand the
// SAME object to each guard as `identityList` (with that guard's `identityOf`). Plain JavaScript, no dependencies, no
// network code, no imports (Web Crypto for the one HMAC check, a global in Node 20+ and in a Cloudflare Worker).
//
// What it holds: only keyed identity hashes, the 64 lower-case hex HMAC-SHA-256 tokens that identity.js hashIdentity
// makes (open agent-defence spec AVAD 0.2 §4.2). Anything else (a raw user id, an email, a bare sha256 of short input
// is indistinguishable, so hash with YOUR secret) is refused, so a raw identity can never sit on the list.
//
// Bounds the list keeps whatever it is told (AVAD §4.4 and §6 identity_quarantine): at most maxEntries tokens (the one
// that expires soonest makes room), every entry has an expiry and none lives longer than maxTtlSeconds. A signed order
// from your console must verify (HMAC-SHA-256 over "<unix seconds>.<raw body>", header "t=<s>,v1=<hex>"), name your org,
// be at most 300 s old or ahead and be newer than the last order applied; anything else is dropped and the list keeps its
// last verified state (fail open: a broken console never empties or fills the list).
//
// Three sources, kept apart so one never wipes another: `add` (a guard that caught an identity on a near-certain decoy
// trigger, or your own code), `load` (a snapshot another process exported: the cross-process share through your own
// storage; one slot per origin) and `applySignedOrder` (your console's full list; an empty list clears the console's
// entries only). A snapshot carries only the exporting list's OWN catches (with its origin and catch time) plus its own
// releases (tombstones): a removed identity never comes back from another guard's stale copy.

export const IDENTITY_LIST_FORMAT = "xdefend-identity-list/1";
export const IDENTITY_LIST_LIMITS = Object.freeze({
  maxEntries: Object.freeze({ default: 10_000, min: 1, max: 100_000 }),
  maxTtlSeconds: Object.freeze({ default: 86_400, min: 60, max: 604_800 }),
  defaultTtlSeconds: Object.freeze({ default: 3_600, min: 1, max: 604_800 }),
  orderSkewSeconds: 300,
  maxPeers: 64,
  maxOrderBytes: 4 * 1024 * 1024,
});
const TOKEN_RE = /^[0-9a-f]{64}$/;
const clampInt = (v, d, lo, hi) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.floor(n))) : d; };

/** true for a token this list accepts: 64 lower-case hex (an HMAC-SHA-256 from hashIdentity). */
export function isIdentityToken(t) { return typeof t === "string" && TOKEN_RE.test(t); }

/**
 * Build one shared list. Hand the SAME object to every guard (`createLiveGuard({ identityOf, identityList })`).
 * @param {{ maxEntries?: number, maxTtlSeconds?: number, defaultTtlSeconds?: number, orgId?: string, orderKey?: string,
 *   now?: () => number }} [opts] `orgId` + `orderKey` are needed only for applySignedOrder (the key that signs your
 *   console's orders; never the report key). `now` returns ms since the epoch (tests).
 */
export function createIdentityList(opts = {}) {
  const o = opts || {};
  const L = IDENTITY_LIST_LIMITS;
  const maxEntries = clampInt(o.maxEntries, L.maxEntries.default, L.maxEntries.min, L.maxEntries.max);
  const maxTtl = clampInt(o.maxTtlSeconds, L.maxTtlSeconds.default, L.maxTtlSeconds.min, L.maxTtlSeconds.max);
  const defTtl = Math.min(maxTtl, clampInt(o.defaultTtlSeconds, L.defaultTtlSeconds.default, L.defaultTtlSeconds.min, L.defaultTtlSeconds.max));
  const now = typeof o.now === "function" ? o.now : () => Date.now();
  if (o.orderKey !== undefined && (typeof o.orderKey !== "string" || o.orderKey.length < 16)) throw new Error("identity list: orderKey must be a string of at least 16 characters");
  if (o.orgId !== undefined && (typeof o.orgId !== "string" || !o.orgId)) throw new Error("identity list: orgId must be a non-empty string");
  if (o.originId !== undefined && !isOrigin(o.originId)) throw new Error("identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -");
  const origin = o.originId !== undefined ? o.originId : randomOrigin();
  // token -> { local, localAt, order, snap: Map(origin -> { exp, at }) }; expiries and times in ms (0 = none)
  const entries = new Map();
  // token -> { at, until, own }: a release (remove) seen here (own) or in a loaded snapshot (own: false); only own ones
  // are exported. A snapshot entry caught at or before a tombstone's `at` is stale and never comes back.
  const tombs = new Map();
  const peers = new Map();        // origin -> last load time (ms): at most L.maxPeers origins held at once
  let lastOrderAt = -Infinity;    // issuedAt of the last order applied (seconds): an older or equal one is a replay
  const capAt = (t) => t + maxTtl * 1000;
  const skewMs = L.orderSkewSeconds * 1000;  // another process's clock may run this far ahead; a later `at` is refused
  const expiryOf = (e) => { let x = Math.max(e.local, e.order); for (const s of e.snap.values()) if (s.exp > x) x = s.exp; return x; };
  const fresh = () => ({ local: 0, localAt: 0, order: 0, snap: new Map() });
  function purge(t) {
    for (const [k, e] of entries) {
      if (e.local <= t) { e.local = 0; e.localAt = 0; }
      if (e.order <= t) e.order = 0;
      for (const [g, s] of e.snap) if (s.exp <= t) e.snap.delete(g);
      if (expiryOf(e) === 0) entries.delete(k);
    }
    for (const [k, x] of tombs) if (x.until <= t) tombs.delete(k);
  }
  function makeRoom(t) {
    if (entries.size < maxEntries) return;
    purge(t);
    if (entries.size < maxEntries) return;
    let worst = null, wAt = Infinity;
    for (const [k, e] of entries) { const x = expiryOf(e); if (x < wAt) { wAt = x; worst = k; } }
    if (worst !== null) entries.delete(worst);
  }
  function entry(token, t) { let e = entries.get(token); if (!e) { makeRoom(t); e = fresh(); entries.set(token, e); } return e; }
  // a ttl that is not a finite number (a string, a boolean, null) gets the default: no coercion, every port the same
  const ttlOf = (v) => (typeof v === "number" && Number.isFinite(v) ? clampInt(v, defTtl, 1, maxTtl) : defTtl);
  function tomb(token, at, until, own, t) {
    const old = tombs.get(token);
    if (old) { old.at = Math.max(old.at, at); old.until = Math.max(old.until, until); old.own = old.own || own; return; }
    if (tombs.size >= maxEntries) {
      for (const [k, x] of tombs) if (x.until <= t) tombs.delete(k);
      if (tombs.size >= maxEntries) { let worst = null, w = Infinity; for (const [k, x] of tombs) if (x.until < w) { w = x.until; worst = k; } if (worst !== null) tombs.delete(worst); }
    }
    tombs.set(token, { at, until, own });
  }
  /** a release (own or a peer's) drops the local and snapshot entries caught at or before `at`; console orders stay */
  function honour(token, at) {
    const e = entries.get(token);
    if (!e) return;
    if (e.local && e.localAt <= at) { e.local = 0; e.localAt = 0; }
    for (const [g, s] of e.snap) if (s.at <= at) e.snap.delete(g);
    if (expiryOf(e) === 0) entries.delete(token);
  }
  function clearOrder() { for (const [k, e] of entries) { e.order = 0; if (expiryOf(e) === 0) entries.delete(k); } }
  function clearPeer(g) { for (const [k, e] of entries) { if (e.snap.delete(g) && expiryOf(e) === 0) entries.delete(k); } }
  const list = {
    format: IDENTITY_LIST_FORMAT,
    /** this list's origin id: every entry it exports carries it (provenance). */
    origin,
    /** put one token on the list for ttlSeconds (default defaultTtlSeconds, capped at maxTtlSeconds). false = refused.
     *  A fresh catch here is new evidence: it clears a release (tombstone) of that token. */
    add(token, ttlSeconds) {
      if (!isIdentityToken(token)) return false;
      const t = now();
      const e = entry(token, t);
      e.local = Math.max(e.local, t + ttlOf(ttlSeconds) * 1000);
      e.localAt = t;
      tombs.delete(token);
      return true;
    },
    /** true while the token is on the list (any source) and not expired. Never throws. */
    has(token) {
      if (typeof token !== "string") return false;
      const e = entries.get(token);
      if (!e) return false;
      if (expiryOf(e) > now()) return true;
      entries.delete(token);
      return false;
    },
    /** when the token comes off the list (ms epoch), or null when it is not on it. */
    expiresAt(token) {
      if (typeof token !== "string") return null;
      const e = entries.get(token);
      if (!e) return null;
      const x = expiryOf(e);
      return x > now() ? x : null;
    },
    /** take one token off every source (your release step: AVAD §6 "a one-step release") and keep a bounded
     *  tombstone until the removed entry would have expired (at most maxTtlSeconds): it is exported in snapshot() and
     *  a loaded snapshot (yours or another process's) never brings that catch back. true = it was on the list. */
    remove(token) {
      if (!isIdentityToken(token)) return false;
      const t = now();
      const e = entries.get(token);
      const x = e ? expiryOf(e) : 0;
      const until = Math.min(x > t ? x : capAt(t), capAt(t));
      entries.delete(token);
      tomb(token, t, until, true, t);
      return x > t;
    },
    get size() { purge(now()); return entries.size; },
    /** this list's OWN catches for another process, JSON-safe: { format, origin, entries: [{ token, expires, at }],
     *  removed: [{ token, at, until }] } (ms epoch). Entries loaded from other snapshots or a console order are not
     *  exported: each catch travels only from the guard that made it, so a stale copy can never revive a release. */
    snapshot() {
      const t = now();
      purge(t);
      const out = [], gone = [];
      for (const [token, e] of entries) if (e.local > t) out.push({ token, expires: e.local, at: e.localAt });
      for (const [token, x] of tombs) if (x.own && x.until > t) gone.push({ token, at: x.at, until: x.until });
      const byToken = (a, b) => (a.token < b.token ? -1 : a.token > b.token ? 1 : 0);
      out.sort(byToken); gone.sort(byToken);
      return { format: IDENTITY_LIST_FORMAT, origin, entries: out, removed: gone };
    },
    /** take another process's snapshot: it REPLACES what this list holds from that snapshot's origin (other origins,
     *  your own catches and console orders stay). Its releases are honoured first; an entry caught at or before a
     *  known release of the same token is skipped. Bad format or origin = throws (nothing changed); a bad entry is
     *  skipped; expiries are capped at now + maxTtlSeconds. Returns how many entries were taken. */
    load(snap) {
      if (!snap || typeof snap !== "object" || snap.format !== IDENTITY_LIST_FORMAT || !Array.isArray(snap.entries)) throw new Error(`identity list: load needs a ${IDENTITY_LIST_FORMAT} snapshot`);
      if (!isOrigin(snap.origin)) throw new Error("identity list: load needs a snapshot with an origin");
      if (snap.removed !== undefined && !Array.isArray(snap.removed)) throw new Error("identity list: snapshot removed must be a list");
      const t = now();
      const g = snap.origin;
      for (const r of (snap.removed || []).slice(0, maxEntries)) {
        if (!r || !isIdentityToken(r.token) || !isTime(r.at) || !isTime(r.until) || r.until <= t || r.at > t + skewMs) continue;
        const at = r.at;
        tomb(r.token, at, Math.min(r.until, capAt(t)), false, t);
        honour(r.token, at);
      }
      const take = [];
      for (const x of snap.entries.slice(0, maxEntries)) {
        if (!x || !isIdentityToken(x.token) || !isTime(x.expires) || x.expires <= t || !isTime(x.at) || x.at > t + skewMs) continue;
        const at = x.at;
        const d = tombs.get(x.token);
        if (d && d.until > t && at <= d.at) continue;  // caught before a release we know of: stale
        take.push([x.token, Math.min(x.expires, capAt(t)), at]);
      }
      clearPeer(g);
      if (!peers.has(g) && peers.size >= L.maxPeers) {
        let old = null, w = Infinity;
        for (const [k, at] of peers) if (at < w) { w = at; old = k; }
        if (old !== null) { peers.delete(old); clearPeer(old); }
      }
      peers.delete(g); peers.set(g, t);
      for (const [token, exp, at] of take) entry(token, t).snap.set(g, { exp, at });
      return take.length;
    },
    /** apply your console's signed order: { orgId, issuedAt (unix s), identities: [{ token, ttlSeconds }] } with the
     *  header "t=<unix s>,v1=<hex HMAC-SHA-256(orderKey, t + '.' + rawBody)>". Resolves { ok: true, applied } or
     *  { ok: false, reason }; never throws, never rejects; on any failure the list is unchanged. The signed order is
     *  your console's word: it is applied even over a local release (tombstone). */
    async applySignedOrder(rawBody, header) {
      try {
        if (typeof o.orderKey !== "string" || typeof o.orgId !== "string") return { ok: false, reason: "not_configured" };
        if (typeof rawBody !== "string" || rawBody.length > L.maxOrderBytes || enc.encode(rawBody).length > L.maxOrderBytes) return { ok: false, reason: "bad_body" };
        const m = /^t=([0-9]{1,12}),v1=([0-9a-f]{64})$/.exec(typeof header === "string" ? header.trim() : "");
        if (!m) return { ok: false, reason: "bad_signature" };
        const ts = Number(m[1]);
        const nowS = Math.floor(now() / 1000);
        if (Math.abs(nowS - ts) > L.orderSkewSeconds) return { ok: false, reason: "stale" };
        const want = await hmacHex(o.orderKey, `${m[1]}.${rawBody}`);
        if (!sameHex(want, m[2])) return { ok: false, reason: "bad_signature" };
        let j;
        try { j = JSON.parse(rawBody); } catch { return { ok: false, reason: "bad_body" }; }
        if (!j || typeof j !== "object" || Array.isArray(j) || j.orgId !== o.orgId) return { ok: false, reason: "wrong_org" };
        if (typeof j.issuedAt !== "number" || !Number.isInteger(j.issuedAt) || j.issuedAt !== ts) return { ok: false, reason: "bad_body" };
        if (j.issuedAt <= lastOrderAt) return { ok: false, reason: "replay" };
        if (!Array.isArray(j.identities)) return { ok: false, reason: "bad_body" };
        const t = now();
        const take = [];
        for (const x of j.identities.slice(0, maxEntries)) if (x && isIdentityToken(x.token)) take.push([x.token, ttlOf(x.ttlSeconds)]);
        clearOrder();
        for (const [token, ttl] of take) { const e = entry(token, t); e.order = Math.max(e.order, t + ttl * 1000); }
        lastOrderAt = j.issuedAt;
        return { ok: true, applied: take.length };
      } catch { return { ok: false, reason: "error" }; }
    },
  };
  return Object.freeze(list);
}

const ORIGIN_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const isOrigin = (g) => typeof g === "string" && ORIGIN_RE.test(g);
const isTime = (v) => typeof v === "number" && Number.isFinite(v);
function randomOrigin() {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  return "o-" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

const enc = new TextEncoder();
async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(msg))), (b) => b.toString(16).padStart(2, "0")).join("");
}
function sameHex(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
