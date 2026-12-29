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
// that expires soonest makes room, but never a live console-order entry: when the list is full of those, a local catch
// is refused and add() returns false, so the guard tells onError), every entry has an expiry and none lives longer than maxTtlSeconds. A signed order
// from your console must verify (HMAC-SHA-256 over "<unix seconds>.<raw body>", header "t=<s>,v1=<hex>"), name your org,
// be at most 300 s old or ahead and be newer than the last order applied; anything else is dropped and the list keeps its
// last verified state (fail open: a broken console never empties or fills the list).
//
// Three sources, kept apart so one never wipes another: `add` (a guard that caught an identity on a near-certain decoy
// trigger, or your own code), `applySignedOrder` (your console's full list; an empty list clears the console's entries
// only) and `load` (THIS process's own restart cache). The ONLY cross-guard path is your console's signed order: every
// guard pulls the same order, so there is one source of truth. Orders are sequenced per org by issuedAt (whole seconds):
// an order with an issuedAt at or below the last one applied is a replay and is dropped, so an older order never undoes
// a newer one. snapshot() / load() are a LOCAL restart cache: load() takes only a snapshot this list's own origin made
// (another origin is refused; give a stable `originId`, unique per worker, to restore after a restart), merges it into
// what the list holds (an empty or older copy never erases newer state), and refuses a snapshot whose generation is
// below one this list already made or loaded. A release (remove) keeps a tombstone for maxTtlSeconds, so no copy made
// before the release can bring the identity back.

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
 *   originId?: string, now?: () => number }} [opts] `orgId` + `orderKey` are needed only for applySignedOrder (the key
 *   that signs your console's orders; never the report key). `originId` names this list for its restart cache (random by
 *   default; give a stable one, unique per worker, to load the cache after a restart). `now` returns ms since the epoch.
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
  // token -> { local, localAt, order }; expiries and times in ms (0 = none)
  const entries = new Map();
  // token -> { at, until }: a release (remove) made here; held for maxTtlSeconds so an entry caught at or before `at`
  // (every such entry expires by at + maxTtlSeconds) never comes back from a restart cache
  const tombs = new Map();
  let lastOrderAt = -Infinity;    // issuedAt of the last order applied (seconds): an older or equal one is a replay
  let generation = 0;             // the highest snapshot generation this list made or loaded
  const capAt = (t) => t + maxTtl * 1000;
  const skewMs = L.orderSkewSeconds * 1000;  // a cached entry's `at` this far ahead of the clock is accepted
  const expiryOf = (e) => Math.max(e.local, e.order);
  const fresh = () => ({ local: 0, localAt: 0, order: 0 });
  function purge(t) {
    for (const [k, e] of entries) {
      if (e.local <= t) { e.local = 0; e.localAt = 0; }
      if (e.order <= t) e.order = 0;
      if (expiryOf(e) === 0) entries.delete(k);
    }
    for (const [k, x] of tombs) if (x.until <= t) tombs.delete(k);
  }
  // room for one more token: expired entries go first, then the entry that expires soonest among those with NO live
  // console-order part. A live console-order entry is never evicted to make room (a flood of local catches must never
  // push out a console block): when every entry is console-ordered, there is no room (false) and a local catch is
  // refused. A console order itself always fits (it is cleared before it is applied and takes at most maxEntries).
  function makeRoom(t) {
    if (entries.size < maxEntries) return true;
    purge(t);
    if (entries.size < maxEntries) return true;
    let worst = null, wAt = Infinity;
    for (const [k, e] of entries) { if (e.order > t) continue; const x = expiryOf(e); if (x < wAt) { wAt = x; worst = k; } }
    if (worst === null) return false;
    entries.delete(worst);
    return true;
  }
  function entry(token, t) { let e = entries.get(token); if (!e) { if (!makeRoom(t)) return null; e = fresh(); entries.set(token, e); } return e; }
  // a ttl that is not a finite number (a string, a boolean, null) gets the default: no coercion, every port the same
  const ttlOf = (v) => (typeof v === "number" && Number.isFinite(v) ? clampInt(v, defTtl, 1, maxTtl) : defTtl);
  function tomb(token, at, until, t) {
    const old = tombs.get(token);
    if (old) { old.at = Math.max(old.at, at); old.until = Math.max(old.until, until); return; }
    if (tombs.size >= maxEntries) {
      for (const [k, x] of tombs) if (x.until <= t) tombs.delete(k);
      if (tombs.size >= maxEntries) { let worst = null, w = Infinity; for (const [k, x] of tombs) if (x.until < w) { w = x.until; worst = k; } if (worst !== null) tombs.delete(worst); }
    }
    tombs.set(token, { at, until });
  }
  /** a release drops this list's own entry when it was caught at or before `at`; console orders stay */
  function honour(token, at) {
    const e = entries.get(token);
    if (!e) return;
    if (e.local && e.localAt <= at) { e.local = 0; e.localAt = 0; }
    if (expiryOf(e) === 0) entries.delete(token);
  }
  function clearOrder() { for (const [k, e] of entries) { e.order = 0; if (expiryOf(e) === 0) entries.delete(k); } }
  const list = {
    format: IDENTITY_LIST_FORMAT,
    /** this list's origin id: its snapshots carry it and load() takes only its own. */
    origin,
    /** put one token on the list for ttlSeconds (default defaultTtlSeconds, capped at maxTtlSeconds). false = refused.
     *  A release (tombstone) of that token stays; the new catch is stamped strictly after it, so it survives a reload. */
    add(token, ttlSeconds) {
      if (!isIdentityToken(token)) return false;
      const t = now();
      const e = entry(token, t);
      if (!e) return false;  // full of live console-order entries: the new local catch is refused, the orders stay
      const d = tombs.get(token);
      e.local = Math.max(e.local, t + ttlOf(ttlSeconds) * 1000);
      e.localAt = Math.max(e.localAt, t, d ? d.at + 1 : 0);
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
    /** take one token off every source (your release step: AVAD §6 "a one-step release") and keep a tombstone for
     *  maxTtlSeconds: a restart cache made before the release never brings that catch back. true = it was on the list. */
    remove(token) {
      if (!isIdentityToken(token)) return false;
      const t = now();
      const e = entries.get(token);
      const x = e ? expiryOf(e) : 0;
      entries.delete(token);
      tomb(token, t, capAt(t), t);
      return x > t;
    },
    get size() { purge(now()); return entries.size; },
    /** a LOCAL restart cache of this list, JSON-safe: { format, origin, generation, entries: [{ token, expires, at }],
     *  removed: [{ token, at, until }], orderAt, orders: [{ token, expires }] } (ms epoch; orderAt = issuedAt of the last
     *  console order applied, null when none). Each call numbers its snapshot above any this list made or loaded. */
    snapshot() {
      const t = now();
      purge(t);
      const out = [], gone = [], ord = [];
      for (const [token, e] of entries) {
        if (e.local > t) out.push({ token, expires: e.local, at: e.localAt });
        if (e.order > t) ord.push({ token, expires: e.order });
      }
      for (const [token, x] of tombs) if (x.until > t) gone.push({ token, at: x.at, until: x.until });
      const byToken = (a, b) => (a.token < b.token ? -1 : a.token > b.token ? 1 : 0);
      out.sort(byToken); gone.sort(byToken); ord.sort(byToken);
      generation += 1;
      return { format: IDENTITY_LIST_FORMAT, origin, generation, entries: out, removed: gone, orderAt: lastOrderAt === -Infinity ? null : lastOrderAt, orders: ord };
    },
    /** restore this list's OWN snapshot (after a restart: give the list the same originId). Another origin, a bad
     *  format, a missing generation or one not above every generation this list made or loaded (so each copy is taken at
   *  most once) = throws, nothing changed. It MERGES:
     *  nothing the list holds is erased; its releases drop only entries caught at or before them; an entry caught at or
     *  before a known release is skipped; the console part is taken only when its orderAt is newer than the last order
     *  applied here (and not more than 300 s ahead). A bad entry is skipped; an entry's `at` more than 300 s ahead is
   *  skipped, and a release dated after now is skipped (it never removes a catch made since);
     *  expiries are capped at now + maxTtlSeconds. Returns how many entries were taken. */
    load(snap) {
      if (!snap || typeof snap !== "object" || snap.format !== IDENTITY_LIST_FORMAT || !Array.isArray(snap.entries)) throw new Error(`identity list: load needs a ${IDENTITY_LIST_FORMAT} snapshot`);
      if (!isOrigin(snap.origin)) throw new Error("identity list: load needs a snapshot with an origin");
      if (snap.origin !== origin) throw new Error("identity list: load takes only this list's own snapshot (same originId); share across guards with signed console orders");
      if (snap.removed !== undefined && !Array.isArray(snap.removed)) throw new Error("identity list: snapshot removed must be a list");
      if (snap.orders !== undefined && !Array.isArray(snap.orders)) throw new Error("identity list: snapshot orders must be a list");
      if (!isCount(snap.generation)) throw new Error("identity list: snapshot generation must be a whole number");
      if (snap.orderAt !== undefined && snap.orderAt !== null && !isCount(snap.orderAt)) throw new Error("identity list: snapshot orderAt must be a whole number or null");
      if (snap.generation <= generation) throw new Error("identity list: snapshot is not newer than one this list already made or loaded");
      const t = now();
      const gone = [], take = [], ord = [];
      for (const r of (snap.removed || []).slice(0, maxEntries)) {
        // a release dated after now (the clock moved back) is skipped, never clamped: the cache's own entries already
        // leave the released token out, and a catch made since must never be removed by it
        if (!r || !isIdentityToken(r.token) || !isTime(r.at) || !isTime(r.until) || r.until <= t || r.at > t) continue;
        gone.push([r.token, r.at, Math.min(r.until, capAt(t))]);
      }
      for (const x of snap.entries.slice(0, maxEntries)) {
        if (!x || !isIdentityToken(x.token) || !isTime(x.expires) || x.expires <= t || !isTime(x.at) || x.at > t + skewMs) continue;
        take.push([x.token, Math.min(x.expires, capAt(t)), x.at]);
      }
      const orderAt = snap.orderAt ?? null;
      const newerOrder = orderAt !== null && orderAt > lastOrderAt && orderAt <= Math.floor(t / 1000) + L.orderSkewSeconds;
      if (newerOrder) for (const x of (snap.orders || []).slice(0, maxEntries)) {
        if (!x || !isIdentityToken(x.token) || !isTime(x.expires) || x.expires <= t) continue;
        const d = tombs.get(x.token);
        if (d && orderAt * 1000 <= d.at) continue;  // released here after that order was issued (seconds vs ms): stale
        ord.push([x.token, Math.min(x.expires, capAt(t))]);
      }
      // validated: now mutate
      generation = snap.generation;
      for (const [token, at, until] of gone) { tomb(token, at, until, t); honour(token, at); }
      let n = 0;
      for (const [token, exp, at] of take) {
        const d = tombs.get(token);
        if (d && at <= d.at) continue;  // caught before a release we know of: stale
        const e = entry(token, t);
        if (!e) continue;  // full of live console-order entries: a cached local catch never evicts one
        e.local = Math.max(e.local, exp); e.localAt = Math.max(e.localAt, at); n++;
      }
      if (newerOrder) {
        clearOrder();
        for (const [token, exp] of ord) { const e = entry(token, t); if (e) e.order = Math.max(e.order, exp); }
        lastOrderAt = orderAt;
      }
      return n;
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
        for (const [token, ttl] of take) { const e = entry(token, t); if (e) e.order = Math.max(e.order, t + ttl * 1000); }
        lastOrderAt = j.issuedAt;
        // AUTO-SEC-W13M 18 (REVIEW-XD-PR130): the distinct tokens actually on the list, never a duplicate counted twice
        let applied = 0;
        for (const token of new Set(take.map(([k]) => k))) if ((entries.get(token)?.order ?? 0) > t) applied++;
        return { ok: true, applied };
      } catch { return { ok: false, reason: "error" }; }
    },
  };
  return Object.freeze(list);
}

const ORIGIN_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const isOrigin = (g) => typeof g === "string" && ORIGIN_RE.test(g);
const isTime = (v) => typeof v === "number" && Number.isFinite(v);
const isCount = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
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
