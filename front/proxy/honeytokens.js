// XDefend front door: AGENT HONEYTOKENS. Fake AI-model API keys (OpenAI- and Anthropic-shaped) that you plant where an
// intruder or a rogue agent looks for keys (a .env in a repo, a CI variable, a config file, a vault entry nobody uses).
// When one is presented to YOUR proxy (the front door in front of your own AI gateway, or any app), the request is
// answered as the vendor answers a bad key (401), NEVER forwarded, and one "decoy_hit" line is logged with a
// fingerprint of the caller: header order, client / SDK headers, HTTP version, TLS facts when the proxy terminates TLS,
// a JA4 fingerprint when a front end you trust writes one into a header you name, and connection timing.
//
// No list is stored: each key carries a 128-bit tag, HMAC-SHA256 under your secret (XDEFEND_HONEYTOKEN_SECRET), over
// its random bytes. A key minted by anyone else (a real key, a guessed one, one minted under another secret) fails the
// tag and is forwarded as normal. Every byte of a minted key looks random: no fixed marker an attacker could spot.
// The key itself is never logged; the log carries its kind and its id (the first 6 random bytes, hex) so you know
// which planted copy leaked.
//
//   xdefend-front mint-honeytoken openai      (or anthropic; reads XDEFEND_HONEYTOKEN_SECRET; prints key and id)
//
// Off unless XDEFEND_HONEYTOKEN_SECRET is set (at least 32 characters).
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const TAG = 16;
const DOMAIN = "xdefend-honeytoken-v1";
const B64 = "[A-Za-z0-9_-]";
/** the shapes: openai = sk-proj-<74>T3BlbkFJ<74> (164 characters, as OpenAI project keys look); anthropic =
 *  sk-ant-api03-<92>AA (107 characters). `bytes` = random bytes + tag, base64url without padding. */
const KINDS = Object.freeze({
  openai: { bytes: 111, re: new RegExp(`sk-proj-(${B64}{74})T3BlbkFJ(${B64}{74})(?!${B64})`, "g"), make: (b) => `sk-proj-${b.slice(0, 74)}T3BlbkFJ${b.slice(74)}` },
  anthropic: { bytes: 69, re: new RegExp(`sk-ant-api03-(${B64}{92})AA(?!${B64})`, "g"), make: (b) => `sk-ant-api03-${b}AA` },
});
export const HONEYTOKEN_KINDS = Object.freeze(Object.keys(KINDS));
export const MIN_SECRET = 32;
/** header and target characters searched per value: a key is far shorter; a huge header is not walked whole */
const SCAN_CAP = 16_384;

const tagOf = (secret, kind, body) => createHmac("sha256", secret).update(`${DOMAIN}\0${kind}\0`).update(body).digest().subarray(0, TAG);

function checkSecret(secret) {
  if (typeof secret !== "string" || secret.length < MIN_SECRET) throw new Error(`xdefend: the honeytoken secret must be at least ${MIN_SECRET} characters (XDEFEND_HONEYTOKEN_SECRET)`);
  return secret;
}

/** a new fake key of `kind` under `secret`: { kind, key, id } (plant `key`; keep `id` with a note of where you put it) */
export function mintHoneytoken(kind, secret) {
  const k = KINDS[kind];
  if (!k) throw new Error(`xdefend: honeytoken kind must be one of ${HONEYTOKEN_KINDS.join(", ")} (got "${kind}")`);
  checkSecret(secret);
  const body = randomBytes(k.bytes - TAG);
  const all = Buffer.concat([body, tagOf(secret, kind, body)]);
  return { kind, key: k.make(all.toString("base64url")), id: body.subarray(0, 6).toString("hex") };
}

/**
 * The detector the proxy runs. `secret` (at least 32 characters) is what the keys were minted under; `previous`
 * (optional) = older secrets still honoured while planted keys are rotated.
 * @returns {{ check(s: string): { kind: string, id: string } | null, scan(headers: object, target: string): { kind: string, id: string, where: string } | null }}
 */
export function createHoneytokens({ secret, previous = [] } = {}) {
  const secrets = [checkSecret(secret), ...(Array.isArray(previous) ? previous : []).map(checkSecret)];
  /** the first minted key in s (any kind, any secret), or null */
  function check(s) {
    if (typeof s !== "string" || s.length < 100 || !s.includes("sk-")) return null;
    const text = s.length > SCAN_CAP ? s.slice(0, SCAN_CAP) : s;
    for (const [kind, k] of Object.entries(KINDS)) {
      for (const m of text.matchAll(k.re)) {
        const all = Buffer.from(m.slice(1).join(""), "base64url");
        if (all.length !== k.bytes) continue;
        const body = all.subarray(0, k.bytes - TAG), tag = all.subarray(k.bytes - TAG);
        for (const sec of secrets) if (timingSafeEqual(tag, tagOf(sec, kind, body))) return { kind, id: body.subarray(0, 6).toString("hex") };
      }
    }
    return null;
  }
  /** a minted key in any request header value or in the request target (query string), or null; where = "header:<name>" | "target" */
  function scan(headers, target) {
    for (const [name, v] of Object.entries(headers || {})) {
      for (const one of Array.isArray(v) ? v : [v]) {
        const s = typeof one === "string" ? one : String(one ?? "");
        const hit = check(s) || check(basicCredential(s));
        if (hit) return { ...hit, where: `header:${String(name).toLowerCase().slice(0, 64)}` };
      }
    }
    const hit = check(pctDecode(String(target ?? "")));
    return hit ? { ...hit, where: "target" } : null;
  }
  return { check, scan };
}

/** every valid %XX escape decoded on its own (a key is ASCII), so one malformed escape elsewhere in the target cannot
 *  stop the decode and hide a percent-encoded key; a malformed escape is left as it is */
const pctDecode = (t) => (t.includes("%") ? t.replace(/%([0-9A-Fa-f]{2})/g, (_, x) => String.fromCharCode(parseInt(x, 16))) : t);
/** the decoded user:password of an `Authorization: Basic` value (some OpenAI-compatible gateways take the key there), or "" */
function basicCredential(s) {
  const m = /^\s*basic\s+([A-Za-z0-9+/_-]+={0,2})\s*$/i.exec(s.length > SCAN_CAP ? s.slice(0, SCAN_CAP) : s);
  return m ? Buffer.from(m[1], "base64").toString("latin1") : "";
}

/** client and SDK headers worth keeping (never a credential header: authorization, x-api-key, cookie are left out) */
const PICK = ["user-agent", "accept", "accept-encoding", "accept-language", "content-type", "connection", "te", "via",
  "anthropic-version", "anthropic-beta", "anthropic-dangerous-direct-browser-access", "openai-organization", "openai-project", "openai-beta"];
const PICK_PREFIX = ["x-stainless-", "sec-ch-ua", "sec-fetch-"];
const clean = (v) => String(v ?? "").replace(/[^ -~]/g, "").slice(0, 256);

/**
 * What the proxy knows about the caller who presented a honeytoken. Header VALUES are kept only for PICK; every header
 * NAME is kept in the order sent (a client library's signature), never a credential's value.
 * @param {import("node:http").IncomingMessage} req
 * @param {{ receivedAt: number, connectedAt?: number, requestsOnConnection?: number, ja4Header?: string|null, check?: (s: string) => object|null }} t
 *   `check` (the detector's): a kept value carrying a minted key is logged as "[redacted]"
 */
const secretIn = (t, val) => { try { return typeof t.check === "function" && !!t.check(val); } catch { return true; } };
export function fingerprint(req, t) {
  const raw = Array.isArray(req.rawHeaders) ? req.rawHeaders : [];
  const order = [];
  for (let i = 0; i < raw.length && order.length < 64; i += 2) order.push(clean(raw[i]).toLowerCase().slice(0, 64));
  const headers = {};
  for (const [k, v] of Object.entries(req.headers || {})) {
    if (PICK.includes(k) || PICK_PREFIX.some((p) => k.startsWith(p))) {
      const val = Array.isArray(v) ? v.join(", ") : String(v ?? "");
      headers[k] = secretIn(t, val) ? "[redacted]" : clean(val);   // a minted key carried in a kept header is never logged
    }
  }
  const s = req.socket || {};
  let tls = null;
  if (s.encrypted) {
    try { tls = { protocol: s.getProtocol?.() ?? null, cipher: s.getCipher?.()?.name ?? null, alpn: s.alpnProtocol || null, sni: s.servername ? clean(s.servername) : null }; } catch { tls = { protocol: null }; }
  }
  const ja4v = t.ja4Header ? req.headers?.[t.ja4Header] : undefined;
  return {
    headerOrder: order,
    headers,
    http: clean(req.httpVersion),
    tls,
    ja4: ja4v ? (secretIn(t, String(Array.isArray(ja4v) ? ja4v[0] : ja4v)) ? "[redacted]" : clean(Array.isArray(ja4v) ? ja4v[0] : ja4v).slice(0, 64)) : null,
    timing: {
      receivedAt: new Date(t.receivedAt).toISOString(),
      connectionAgeMs: Number.isFinite(t.connectedAt) ? Math.max(0, t.receivedAt - t.connectedAt) : null,
      requestsOnConnection: Number.isFinite(t.requestsOnConnection) ? t.requestsOnConnection : null,
    },
  };
}

/** the answer: what the vendor answers for a bad key (so the caller learns nothing), JSON, never forwarded */
export function honeytokenAnswer(kind) {
  const body = kind === "anthropic"
    ? { type: "error", error: { type: "authentication_error", message: "invalid x-api-key" } }
    : { error: { message: "Incorrect API key provided. You can find your API key at https://platform.openai.com/account/api-keys.", type: "invalid_request_error", param: null, code: "invalid_api_key" } };
  return { status: 401, text: JSON.stringify(body), headers: { "content-type": "application/json" } };
}

// the mint command: xdefend-front mint-honeytoken <kind>  (front/server.js hands it here)
export function mintCommand(argv, env, out = (s) => console.log(s), err = (s) => console.error(s)) {
  const kind = String(argv[0] || "").trim().toLowerCase();
  try {
    const t = mintHoneytoken(kind, env.XDEFEND_HONEYTOKEN_SECRET);
    out(JSON.stringify({ kind: t.kind, id: t.id, key: t.key }));
    return 0;
  } catch (e) { err(String(e.message || e)); err(`usage: XDEFEND_HONEYTOKEN_SECRET=<32+ characters> xdefend-front mint-honeytoken <${HONEYTOKEN_KINDS.join("|")}>`); return 2; }
}
