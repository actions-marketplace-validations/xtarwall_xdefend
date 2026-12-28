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
// storage) and `applySignedOrder` (your console's full list; an empty list clears the console's entries only).

export const IDENTITY_LIST_FORMAT = "xdefend-identity-list/1";
export const IDENTITY_LIST_LIMITS = Object.freeze({
  maxEntries: Object.freeze({ default: 10_000, min: 1, max: 100_000 }),
  maxTtlSeconds: Object.freeze({ default: 86_400, min: 60, max: 604_800 }),
  defaultTtlSeconds: Object.freeze({ default: 3_600, min: 1, max: 604_800 }),
  orderSkewSeconds: 300,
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
  const entries = new Map();     // token -> { local, snapshot, order } expiry in ms (0 = none from that source)
  let lastOrderAt = -Infinity;   // issuedAt of the last order applied (seconds): an older or equal one is a replay
  const expiryOf = (e) => Math.max(e.local, e.snapshot, e.order);
  function purge(t) { for (const [k, e] of entries) if (expiryOf(e) <= t) entries.delete(k); }
  function makeRoom(t) {
    if (entries.size < maxEntries) return;
    purge(t);
    if (entries.size < maxEntries) return;
    let worst = null, wAt = Infinity;
    for (const [k, e] of entries) { const x = expiryOf(e); if (x < wAt) { wAt = x; worst = k; } }
    if (worst !== null) entries.delete(worst);
  }
  function put(src, token, ttlSeconds, t) {
    if (!isIdentityToken(token)) return false;
    const ttl = ttlSeconds === undefined || ttlSeconds === null ? defTtl : clampInt(ttlSeconds, defTtl, 1, maxTtl);
    let e = entries.get(token);
    if (!e) { makeRoom(t); e = { local: 0, snapshot: 0, order: 0 }; entries.set(token, e); }
    e[src] = Math.max(e[src], t + ttl * 1000);
    return true;
  }
  function clearSource(src) {
    for (const [k, e] of entries) { e[src] = 0; if (expiryOf(e) === 0) entries.delete(k); }
  }
  const list = {
    format: IDENTITY_LIST_FORMAT,
    /** put one token on the list for ttlSeconds (default defaultTtlSeconds, capped at maxTtlSeconds). false = refused. */
    add(token, ttlSeconds) { return put("local", token, ttlSeconds, now()); },
    /** true while the token is on the list (any source) and not expired. Never throws. */
    has(token) {
      if (typeof token !== "string") return false;
      const e = entries.get(token);
      if (!e) return false;
      if (expiryOf(e) > now()) return true;
      entries.delete(token);
      return false;
    },
    /** take one token off every source (your release step: AVAD §6 "a one-step release"). */
    remove(token) { return entries.delete(token); },
    get size() { purge(now()); return entries.size; },
    /** the list as JSON-safe data for another process: { format, entries: [{ token, expires }] } (expires = ms epoch). */
    snapshot() {
      const t = now();
      purge(t);
      const out = [];
      for (const [token, e] of entries) out.push({ token, expires: expiryOf(e) });
      out.sort((a, b) => (a.token < b.token ? -1 : a.token > b.token ? 1 : 0));
      return { format: IDENTITY_LIST_FORMAT, entries: out };
    },
    /** replace the snapshot source with another process's snapshot. Bad format = throws (nothing changed); a bad
     *  entry is skipped; expiries are capped at now + maxTtlSeconds. Returns how many entries were taken. */
    load(snap) {
      if (!snap || typeof snap !== "object" || snap.format !== IDENTITY_LIST_FORMAT || !Array.isArray(snap.entries)) throw new Error(`identity list: load needs a ${IDENTITY_LIST_FORMAT} snapshot`);
      const t = now();
      const take = [];
      for (const x of snap.entries.slice(0, maxEntries)) {
        if (!x || !isIdentityToken(x.token) || !Number.isFinite(x.expires) || x.expires <= t) continue;
        take.push([x.token, Math.min(x.expires, t + maxTtl * 1000)]);
      }
      clearSource("snapshot");
      for (const [token, exp] of take) {
        let e = entries.get(token);
        if (!e) { makeRoom(t); e = { local: 0, snapshot: 0, order: 0 }; entries.set(token, e); }
        e.snapshot = Math.max(e.snapshot, exp);
      }
      return take.length;
    },
    /** apply your console's signed order: { orgId, issuedAt (unix s), identities: [{ token, ttlSeconds }] } with the
     *  header "t=<unix s>,v1=<hex HMAC-SHA-256(orderKey, t + '.' + rawBody)>". Resolves { ok: true, applied } or
     *  { ok: false, reason }; never throws, never rejects; on any failure the list is unchanged. */
    async applySignedOrder(rawBody, header) {
      try {
        if (typeof o.orderKey !== "string" || typeof o.orgId !== "string") return { ok: false, reason: "not_configured" };
        if (typeof rawBody !== "string" || rawBody.length > L.maxOrderBytes) return { ok: false, reason: "bad_body" };
        const m = /^t=(\d{1,12}),v1=([0-9a-f]{64})$/.exec(typeof header === "string" ? header.trim() : "");
        if (!m) return { ok: false, reason: "bad_signature" };
        const ts = Number(m[1]);
        const nowS = Math.floor(now() / 1000);
        if (Math.abs(nowS - ts) > L.orderSkewSeconds) return { ok: false, reason: "stale" };
        const want = await hmacHex(o.orderKey, `${m[1]}.${rawBody}`);
        if (!sameHex(want, m[2])) return { ok: false, reason: "bad_signature" };
        let j;
        try { j = JSON.parse(rawBody); } catch { return { ok: false, reason: "bad_body" }; }
        if (!j || typeof j !== "object" || Array.isArray(j) || j.orgId !== o.orgId) return { ok: false, reason: "wrong_org" };
        if (!Number.isInteger(j.issuedAt) || j.issuedAt !== ts) return { ok: false, reason: "bad_body" };
        if (j.issuedAt <= lastOrderAt) return { ok: false, reason: "replay" };
        if (!Array.isArray(j.identities)) return { ok: false, reason: "bad_body" };
        const t = now();
        const take = [];
        for (const x of j.identities.slice(0, maxEntries)) if (x && isIdentityToken(x.token)) take.push([x.token, x.ttlSeconds]);
        clearSource("order");
        for (const [token, ttl] of take) put("order", token, ttl, t);
        lastOrderAt = j.issuedAt;
        return { ok: true, applied: take.length };
      } catch { return { ok: false, reason: "error" }; }
    },
  };
  return Object.freeze(list);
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
