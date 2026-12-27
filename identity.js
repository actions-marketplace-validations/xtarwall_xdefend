// @xtarwall/xdefend identity: an OPTIONAL helper, kept OUT of the guard's hot path and NOT imported by guard.js
// (exactly like feeds.js). It turns an identity value — a session id, a user id, a revoked API key — into a stable
// opaque token with HMAC-SHA-256, so the guard's `denyList` and `identityOf` both work on opaque tokens and the guard
// itself never does crypto and never sees a raw identity. Plain JavaScript, no dependencies, no network code and no
// imports: it uses the Web Crypto API (the global `crypto.subtle`), a global in Node 20+ and in a Cloudflare Worker,
// so the one async function runs in both.
//
// Why hash instead of putting the raw id straight on the deny-list: a short or guessable value (an email, a sequential
// user id) in a plain list could be recovered by hashing candidate values until one matches. An HMAC under a secret
// only you hold stops that — without the secret the token cannot be reproduced. Hash the SAME value the same way on
// BOTH sides: the value you add to the deny-list and the value your `identityOf` returns must be put through
// `hashIdentity` with the same secret, and normalise first (for example lower-case an email) so the two tokens line
// up. In a Node-only app, node:crypto's createHmac("sha256", secret).update(value).digest("hex") produces the
// identical token synchronously; this helper uses Web Crypto so the single file stays portable and import-free.

const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

/** HMAC-SHA-256(secret, value) as a lower-case hex string. `secret` and `value` must both be non-empty strings.
 *  Async (Web Crypto). The result is stable for the same (secret, value) pair and changes when the secret changes. */
export async function hashIdentity(secret, value) {
  if (typeof secret !== "string" || secret.length === 0) throw new Error("hashIdentity: secret must be a non-empty string");
  if (typeof value !== "string" || value.length === 0) throw new Error("hashIdentity: value must be a non-empty string");
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(value)));
}

/** An AVAD 0.2 identity block (open agent-defence spec §4.2): { kind, hash, hash_key_id } where hash is
 *  HMAC-SHA-256(secret, value) in lower-case hex and hash_key_id is YOUR name for the secret (for example "k2026-12"),
 *  so a consumer knows which key made the hash after you rotate it. Never derive the key id from the secret. `kind`
 *  says what the value was ("user", "session", "api_key"). Async (Web Crypto), like hashIdentity. */
export async function avadIdentity(kind, value, secret, keyId) {
  if (typeof kind !== "string" || kind.length === 0) throw new Error("avadIdentity: kind must be a non-empty string");
  if (typeof keyId !== "string" || keyId.length === 0) throw new Error("avadIdentity: keyId must be a non-empty string");
  return { kind, hash: await hashIdentity(secret, value), hash_key_id: keyId };
}
