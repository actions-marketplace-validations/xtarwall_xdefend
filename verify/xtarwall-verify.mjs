#!/usr/bin/env node
// Xtarwall record verifier. Apache-2.0. One file, Node 18+, Node built-ins only (no packages), no network.
//
// Checks, without trusting Xtarwall or the org that runs it:
//   1. a signed ledger export (the hash chain, every Ed25519 signature, and optional checkpoints), and
//   2. an evidence trace pack (its own signed entry chain, its custody fields and the ledger records inside it).
//
//   node verify/xtarwall-verify.mjs <export.json> --pubkey <org.pub.pem | org-keys.json --root <root.pub.pem>>
//        [--checkpoint <file>] [--json]
//   node verify/xtarwall-verify.mjs trace <pack.json | dir> [--pubkey <...> [--root <...>]] [--export <ledger.json>] [--json]
//
// Exit codes: 0 = PASS, 1 = FAIL (or a pack that is only INTACT: no org key given; or input refused as evidence:
// duplicate keys, non-canonical numbers, invalid UTF-8, over the size or nesting cap), 2 = usage or unreadable input,
// 3 = PASS (SOURCE NOT PROVEN): every signature holds, but the pack's source address cannot be re-hashed (an old-format
// record and an IPv6 claim). Treat 3 as NOT a plain pass in scripts.
// Written from the published formats (verify/README.md); the address normaliser and the compacted-seal payload mirror
// the engine's (the normaliser is tested against a recorded PostgreSQL host(inet) corpus).
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync, readdirSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { join, basename } from "node:path";
import { pathToFileURL } from "node:url";

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/i;
export const CHECKPOINT_DOMAIN = "xtarwall-checkpoint-v1\n";
export const PACK_CONTEXT = "xtarwall-evidence-pack-v1";
export const PACK_KIND = "xtarwall.trace-pack";
export const PACK_ACTION = "xtarwall.pack.v1.";
const PACK_NAMESPACE = "xtarwall.pack.";
const ENDORSE_DOMAIN = "xtarwall-ledger-key-endorse-v1";
const RING_HEAD_DOMAIN = "xtarwall-ledger-ring-head-v1";
const PACK_KINDS = new Set(["header", "incident", "event", "trip", "trap_action", "context", "rdap", "ledger_head", "close"]);

// ---- primitives -----------------------------------------------------------------------------------------------------

/** JSON with object keys sorted at every level: the bytes every hash in these formats is taken over. */
export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
}
/** sha256 hex of (optional prev hash bytes) then a UTF-8 string. */
function chainHash(prevHex, body) {
  const h = createHash("sha256");
  if (prevHex) h.update(Buffer.from(prevHex, "hex"));
  return h.update(body, "utf8").digest("hex");
}
export const sha256 = (s) => createHash("sha256").update(s).digest("hex");
export const digestOf = (payload) => sha256(canonical(payload ?? null));
function sigHolds(message, key, sigHex) {
  if (typeof sigHex !== "string" || !HEX128.test(sigHex)) return false;
  try { return edVerify(null, message, key, Buffer.from(sigHex, "hex")); } catch { return false; }
}
const spkiHex = (key) => key.export({ type: "spki", format: "der" }).toString("hex");
/** a key id: the first 16 hex of sha256 over the public key's SPKI DER. */
export const keyIdOf = (key) => sha256(key.export({ type: "spki", format: "der" })).slice(0, 16);
const isPlainEmpty = (p) => p == null || (typeof p === "object" && !Array.isArray(p) && Object.keys(p).length === 0);
/** an IPv6 address (old-format records hashed the sender's spelling of it; packs carry Postgres's normalised spelling). */
const isV6 = (ip) => typeof ip === "string" && ip.includes(":");

// ---- source-key version 2: addresses normalised the way Postgres host(inet) prints them ----------------------------

/** The source-key / fingerprint version that marks a normalised address (`sourceKeyV: 2`, `fingerprintV: 2`). */
export const SOURCE_KEY_VERSION = 2;
/**
 * An address as Postgres host(inet) prints it (what records carrying version 2 hash, and what packs carry):
 *  - IPv4: dotted decimal;
 *  - IPv6: lowercase hex, no leading zeros, the LONGEST run of two or more zero words (the first on a tie) as "::", and
 *    an IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d) address with its last 32 bits in dotted form.
 * Anything that is not an address (or has a zone id, fe80::1%eth0) is returned as given.
 */
export function normaliseIp(ip) {
  const v = isIP(ip);
  if (v === 4) return ip.split(".").map((x) => String(Number(x))).join(".");
  if (v !== 6 || ip.includes("%")) return ip;
  let s = ip.toLowerCase();
  let tail = [];
  const dot = s.lastIndexOf(":");
  if (s.slice(dot + 1).includes(".")) {
    const q = s.slice(dot + 1).split(".").map(Number);
    tail = [(q[0] << 8) | q[1], (q[2] << 8) | q[3]];
    s = s.slice(0, dot + 1);
    if (!s.endsWith("::")) s = s.slice(0, -1);
  }
  const parse = (part) => (part === "" ? [] : part.split(":").map((h) => parseInt(h, 16)));
  let words;
  if (s.includes("::")) {
    const [a, b] = s.split("::");
    const head = parse(a), rest = [...parse(b), ...tail];
    words = [...head, ...new Array(8 - head.length - rest.length).fill(0), ...rest];
  } else words = [...parse(s), ...tail];
  if (words.length !== 8 || words.some((w) => !Number.isInteger(w) || w < 0 || w > 0xffff)) return ip;
  let best = { base: -1, len: 0 }, cur = { base: -1, len: 0 };
  for (let i = 0; i < 8; i++) {
    if (words[i] === 0) { if (cur.base === -1) cur = { base: i, len: 1 }; else cur.len++; }
    else if (cur.base !== -1) { if (best.base === -1 || cur.len > best.len) best = cur; cur = { base: -1, len: 0 }; }
  }
  if (cur.base !== -1 && (best.base === -1 || cur.len > best.len)) best = cur;
  if (best.base !== -1 && best.len < 2) best = { base: -1, len: 0 };
  let out = "";
  for (let i = 0; i < 8; i++) {
    if (best.base !== -1 && i >= best.base && i < best.base + best.len) { if (i === best.base) out += ":"; continue; }
    if (i !== 0) out += ":";
    if (i === 6 && best.base === 0 && (best.len === 6 || (best.len === 5 && words[5] === 0xffff))) {
      out += `${words[6] >> 8}.${words[6] & 255}.${words[7] >> 8}.${words[7] & 255}`;
      return out;
    }
    out += words[i].toString(16);
  }
  if (best.base !== -1 && best.base + best.len === 8) out += ":";
  return out;
}
/** the address as it was hashed: normalised for version-2 records, the pack's text as is for older ones. */
const hashedIp = (ip, v2) => (typeof ip === "string" ? (v2 ? normaliseIp(ip) : ip) : null);
/** a version marker: absent = the old format (false), exactly 2 = version 2 (true), anything else (1, "2", null, 3) =
 *  a format this verifier does not know (null: the caller FAILS). The marker is inside the signed payload. */
const markerV2 = (payload, field) => {
  if (!payload || typeof payload !== "object" || !Object.prototype.hasOwnProperty.call(payload, field)) return false;
  return payload[field] === SOURCE_KEY_VERSION ? true : null;
};
/** the source key the engine seals, recomputed from a claimed source at one key version. */
const sourceKeyAt = (src, v2) => sha256(canonical({ ip: hashedIp(src.ip, v2), asn: src.asn ?? null, country: src.country ?? null }));

// ---- strict input ---------------------------------------------------------------------------------------------------

export const MAX_INPUT_BYTES = 64 * 1024 * 1024;
export const MAX_DEPTH = 64;
/** Input refused as evidence (not merely unreadable): the CLI prints FAIL and exits 1. */
export class VerifyFail extends Error {}
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const STR_TOKEN = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const NUM_TOKEN = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

/**
 * JSON.parse, but strict where readers disagree, because every hash here is over canonical(parsed value): a duplicate
 * key (JSON.parse keeps the last one, other readers the first), a number not written the way canonical() re-writes it
 * (1.0, 1e0, -0, an integer past 2^53), a lone surrogate, or nesting past `maxDepth` throws VerifyFail. Plain syntax
 * errors throw SyntaxError (unreadable input).
 */
export function parseStrictJson(text, maxDepth = MAX_DEPTH) {
  let i = 0;
  const n = text.length;
  const ws = () => { while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++; };
  const bad = (m) => { throw new SyntaxError(`${m} at offset ${i}`); };
  const refuse = (m) => { throw new VerifyFail(`${m} (at offset ${i})`); };
  const str = () => {
    STR_TOKEN.lastIndex = i;
    const m = STR_TOKEN.exec(text);
    if (!m) bad("bad string");
    i = STR_TOKEN.lastIndex;
    const s = JSON.parse(m[0]);
    if (LONE_SURROGATE.test(s)) refuse("a string holds a lone surrogate, which readers decode differently");
    return s;
  };
  const value = (d) => {
    if (d > maxDepth) refuse(`nested deeper than ${maxDepth} levels`);
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const o = {}, seen = new Set();
      ws();
      if (text[i] === "}") { i++; return o; }
      for (;;) {
        ws();
        if (text[i] !== '"') bad("expected a key");
        const k = str();
        if (seen.has(k)) refuse(`duplicate key "${k}": readers disagree on which copy counts`);
        seen.add(k);
        ws();
        if (text[i] !== ":") bad("expected ':'");
        i++;
        Object.defineProperty(o, k, { value: value(d + 1), enumerable: true, writable: true, configurable: true });
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; return o; }
        bad("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i++;
      const a = [];
      ws();
      if (text[i] === "]") { i++; return a; }
      for (;;) {
        a.push(value(d + 1));
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return a; }
        bad("expected ',' or ']'");
      }
    }
    if (c === '"') return str();
    for (const [w, v] of [["true", true], ["false", false], ["null", null]]) if (text.startsWith(w, i)) { i += w.length; return v; }
    NUM_TOKEN.lastIndex = i;
    const m = NUM_TOKEN.exec(text);
    if (!m) bad("unexpected character");
    i = NUM_TOKEN.lastIndex;
    const v = Number(m[0]);
    if (!Number.isFinite(v) || JSON.stringify(v) !== m[0] || (Number.isInteger(v) && !Number.isSafeInteger(v))) {
      refuse(`number ${m[0]} is not written the way it is re-written before hashing (non-canonical or past 2^53)`);
    }
    return v;
  };
  const v = value(1);
  ws();
  if (i !== n) bad("unexpected data after the JSON value");
  return v;
}

/** Read a file for checking. The cap holds for any input: a regular file over `maxBytes` is refused before it is read,
 *  and anything else (a pipe, /dev/stdin, a FIFO, which report size 0) is read up to maxBytes+1 bytes and refused past
 *  the cap. Bytes that are not valid UTF-8 are refused (VerifyFail), never replaced with U+FFFD; a BOM is kept (and then
 *  fails as a syntax error). */
export function readInput(path, limits = {}) {
  const max = limits.maxBytes ?? MAX_INPUT_BYTES;
  const name = basename(String(path));
  const fd = openSync(path, "r");
  try {
    const st = fstatSync(fd);
    if (st.isFile() && st.size > max) throw new VerifyFail(`${name} is ${st.size} bytes, over the ${max}-byte cap`);
    const chunks = [];
    let total = 0;
    for (;;) {
      const buf = Buffer.allocUnsafe(Math.min(1 << 20, max + 1 - total));
      const got = readSync(fd, buf, 0, buf.length, null);
      if (got === 0) break;
      chunks.push(buf.subarray(0, got)); total += got;
      if (total > max) throw new VerifyFail(`${name} is over the ${max}-byte cap`);
    }
    try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks, total)); }
    catch { throw new VerifyFail(`${name} is not valid UTF-8 (readers would decode the bad bytes differently)`); }
  } finally { closeSync(fd); }
}
export function readJson(path, limits = {}) {
  const text = readInput(path, limits);
  try { return parseStrictJson(text, limits.maxDepth ?? MAX_DEPTH); }
  catch (e) { if (e instanceof VerifyFail || e instanceof SyntaxError) e.message = `${basename(String(path))}: ${e.message}`; throw e; }
}

// ---- keys -----------------------------------------------------------------------------------------------------------

export function publicKeyFromPem(text) {
  if (/PRIVATE KEY/.test(text)) throw new Error("that file holds a PRIVATE key: give only the org's public key");
  const key = createPublicKey(text);
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`the key is ${key.asymmetricKeyType}, not ed25519`);
  return key;
}

/**
 * An org that rotated its ledger key publishes a key list. The list comes from the org's own database, so it proves
 * nothing alone: every key must be endorsed by the engine's ledger ROOT key (pinned by the verifier), the newest key
 * must carry a root-signed ring head for exactly this list, and each key verifies only its endorsed seq range.
 * Returns { org, keys: Map kid -> { key, first, last } }.
 */
export function keyRingFromList(doc, rootKey, expectOrg = null) {
  if (!rootKey) throw new Error("a key list needs the ledger root public key (--root): the list alone proves nothing");
  const rows = Array.isArray(doc?.keys) ? doc.keys : [];
  const org = typeof doc?.org === "string" ? doc.org : null;
  if (rows.length === 0) throw new Error("the key list holds no keys");
  if (!org) throw new Error("the key list names no org");
  if (expectOrg && org.toLowerCase() !== String(expectOrg).toLowerCase()) throw new Error(`the key list is for org ${org}, not ${expectOrg}`);
  const keys = new Map();
  rows.forEach((r, i) => {
    const key = publicKeyFromPem(String(r?.publicKeyPem ?? ""));
    if (keyIdOf(key) !== r?.kid) throw new Error(`key list entry ${i + 1}: the key does not have id ${r?.kid}`);
    if (keys.has(r.kid)) throw new Error(`key list: ${r.kid} appears twice`);
    const first = Number(r.firstSeq ?? 1), prevKid = typeof r.prevKid === "string" && r.prevKid ? r.prevKid : null;
    const want = i === 0 ? null : rows[i - 1].kid;
    if (prevKid !== want) throw new Error(`key list: ${r.kid} does not follow ${want ?? "nothing"} (keys missing, extra or out of order)`);
    if (!Number.isInteger(first) || first < 1) throw new Error(`key list: ${r.kid} has a bad first seq`);
    const msg = Buffer.from([ENDORSE_DOMAIN, org.toLowerCase(), r.kid, spkiHex(key), prevKid ?? "", String(first)].join("\0"), "utf8");
    if (!sigHolds(msg, rootKey, r.endorsement)) throw new Error(`key ${r.kid}: not endorsed by the ledger root key`);
    if (i > 0) keys.get(want).last = first - 1;
    keys.set(r.kid, { key, first, last: null, retired: r.retiredAt != null });
  });
  const ids = [...keys.keys()], newest = ids[ids.length - 1];
  for (const [kid, k] of keys) {
    if (kid !== newest && !k.retired) throw new Error(`key list: ${kid} is still active but ${newest} replaced it`);
    if (kid === newest && k.retired) throw new Error(`key list: the newest key ${kid} is retired, with no successor`);
  }
  const last = rows[rows.length - 1];
  const prevRetired = rows.length > 1 ? String(keys.get(newest).first - 1) : "";
  const head = Buffer.from([RING_HEAD_DOMAIN, org.toLowerCase(), newest, String(rows.length), prevRetired].join("\0"), "utf8");
  if (!sigHolds(head, rootKey, last.ringHead)) throw new Error(`key list: no ring head signed by the root key for ${newest} with ${rows.length} key(s) (a key was dropped or added, or the head is stale)`);
  return { org, keys };
}

/** Load --pubkey (a PEM, or a key list JSON that needs --root). */
export function loadOrgKey(text, rootText = null, expectOrg = null, maxDepth = MAX_DEPTH) {
  if (text.trim().startsWith("{")) return keyRingFromList(parseStrictJson(text, maxDepth), rootText ? publicKeyFromPem(rootText) : null, expectOrg);
  return publicKeyFromPem(text);
}
const isRing = (k) => k && typeof k === "object" && k.keys instanceof Map;
/** the active (newest) key of a ring: { kid, first }. */
const activeOf = (ring) => { const kid = [...ring.keys.keys()].at(-1); return { kid, ...ring.keys.get(kid) }; };
/** the keys allowed to have signed `seq`, given the record's kid hint (null = none). Returns a key list or an error. */
function keysFor(orgKey, seq, kid) {
  if (!isRing(orgKey)) return { keys: [orgKey] };
  const inRange = (k) => seq >= k.first && (k.last === null || seq <= k.last);
  if (kid) {
    const k = orgKey.keys.get(kid);
    if (!k) return { error: `key ${kid} is not one of this org's keys` };
    if (!inRange(k)) return { error: `key ${kid} signed seq ${seq}, outside its range ${k.first}..${k.last ?? "now"}` };
    return { keys: [k.key] };
  }
  return { keys: [...orgKey.keys.values()].filter(inRange).map((k) => k.key) };
}

// ---- ledger ---------------------------------------------------------------------------------------------------------

function ledgerHash(prev, r, v, digest) {
  return v === 1
    ? chainHash(prev, canonical({ seq: r.seq, orgId: r.orgId, runId: r.runId ?? null, action: r.action, payload: r.payload }))
    : chainHash(prev, canonical({ v: 2, seq: r.seq, orgId: r.orgId, runId: r.runId ?? null, action: r.action, payloadDigest: digest }));
}

/** One ledger record on its own (used inside packs too). Returns null or the reason it fails. */
export function checkLedgerRecord(r, orgKey, prev = r?.prevHash ?? "", opts = {}) {
  if (!r || typeof r !== "object") return "not a record";
  const seq = r.seq;
  if (r.ctx !== undefined || r.hashVersion === 3 || (typeof r.action === "string" && r.action.startsWith(PACK_NAMESPACE))) return `seq ${seq}: an evidence-pack entry, not a ledger record`;
  const v = r.hashVersion ?? 1;
  if (v !== 1 && v !== 2) return `seq ${seq}: unknown hash version ${v}`;
  if (opts.v2only && v !== 2) return `seq ${seq}: only v2 records are accepted here`;
  if (typeof r.thisHash !== "string" || !HEX64.test(r.thisHash)) return `seq ${seq}: malformed hash`;
  if (r.compacted === true) {
    if (v !== 2) return `seq ${seq}: compacted v1 record (its metadata cannot be checked)`;
    if (!isPlainEmpty(r.payload)) return `seq ${seq}: compacted but still carries a payload`;
    if (typeof r.payloadDigest !== "string" || !HEX64.test(r.payloadDigest)) return `seq ${seq}: compacted without a payload digest`;
    if (ledgerHash(prev, r, 2, r.payloadDigest) !== r.thisHash) return `seq ${seq}: metadata does not match its hash (edited)`;
  } else if (v === 2) {
    const d = digestOf(r.payload);
    if (r.payloadDigest !== d) return `seq ${seq}: payload does not match its digest (edited)`;
    if (ledgerHash(prev, r, 2, d) !== r.thisHash) return `seq ${seq}: content does not match its hash (edited)`;
  } else if (ledgerHash(prev, r, 1) !== r.thisHash) return `seq ${seq}: content does not match its hash (edited)`;
  const kid = typeof r.kid === "string" && r.kid ? r.kid : null;
  const pick = keysFor(orgKey, seq, kid);
  if (pick.error) return `seq ${seq}: ${pick.error}`;
  const msg = Buffer.from(r.thisHash, "hex");
  return pick.keys.some((k) => sigHolds(msg, k, r.signature)) ? null : `seq ${seq}: bad signature (not signed by the org's key)`;
}

const cpBody = (c) => ({ type: c.type, v: c.v, org: c.org, n: c.n, seq: c.seq, headHash: c.headHash, count: c.count, at: c.at, kid: c.kid, prev: c.prev, reason: c.reason });
const cpBytes = (c) => Buffer.from(CHECKPOINT_DOMAIN + canonical(cpBody(c)), "utf8");
export const checkpointId = (c) => sha256(cpBytes(c));

function checkpointProblem(c, orgKey) {
  if (!c || typeof c !== "object") return "a checkpoint is not an object";
  const name = `checkpoint #${Number.isInteger(c.n) ? c.n : "?"}`;
  if (c.type !== "xtarwall.checkpoint" || c.v !== 1) return `${name}: unknown type or version`;
  const shapeOk = typeof c.org === "string" && Number.isInteger(c.n) && c.n >= 1 && Number.isInteger(c.seq) && c.seq >= 0 && c.count === c.seq
    && (c.seq === 0 ? c.headHash === "" : typeof c.headHash === "string" && HEX64.test(c.headHash))
    && ["at", "kid", "prev", "reason", "sig"].every((f) => typeof c[f] === "string");
  if (!shapeOk) return `${name}: malformed`;
  let key;
  if (isRing(orgKey)) {
    const k = orgKey.keys.get(c.kid);
    if (!k) return `${name}: key ${c.kid} is not one of this org's keys`;
    if (k.last !== null && c.seq > k.last) return `${name}: key ${c.kid} was retired at seq ${k.last} and cannot vouch for seq ${c.seq}`;
    if (c.seq < k.first - 1) return `${name}: key ${c.kid} only became active at seq ${k.first} and cannot vouch for seq ${c.seq}`;
    key = k.key;
  } else {
    if (c.kid !== keyIdOf(orgKey)) return `${name}: signed by key ${c.kid}, not the given key ${keyIdOf(orgKey)}`;
    key = orgKey;
  }
  return sigHolds(cpBytes(c), key, c.sig) ? null : `${name}: bad signature`;
}

/** One checkpoint object, a JSON array of them, or JSON lines. */
export function parseCheckpoints(text, maxDepth = MAX_DEPTH) {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith("[")) return parseStrictJson(t, maxDepth);
  try { return [parseStrictJson(t, maxDepth)]; } catch (e) {
    if (e instanceof VerifyFail) throw e;
    return t.split(/\r?\n/).filter((l) => l.trim()).map((l) => parseStrictJson(l.trim(), maxDepth));
  }
}

/** Pull { org, events, checkpoint } out of any of the export shapes. */
export function ledgerOf(doc) {
  const led = doc && typeof doc.ledger === "object" && doc.ledger ? doc.ledger : doc;
  const org = typeof doc?.orgId === "string" ? doc.orgId : typeof doc?.org === "string" ? doc.org : null;
  const events = Array.isArray(led?.events) ? led.events : Array.isArray(doc?.chain) ? doc.chain : null;   // `chain`: XWatch's local record
  return { org, events, checkpoint: led?.checkpoint ?? null };
}

/**
 * Verify a ledger export. `checkpoints` are ones the verifier obtained separately (two or more = a log that must start
 * at #1 and link in order). Result: { ok, error, org, events, contentChecked, compacted, checkpoints, anchoredSeq }.
 */
export function verifyLedger(doc, orgKey, checkpoints = []) {
  const { org, events, checkpoint } = ledgerOf(doc);
  const res = { ok: false, error: null, org, orgEndorsed: isRing(orgKey), events: 0, contentChecked: 0, compacted: 0, checkpoints: 0, anchoredSeq: null, emptyAt: null };
  const fail = (error) => ({ ...res, error });
  if (!org) return fail("the file names no org (orgId)");
  if (!events) return fail("the file holds no ledger events");
  let prev = "", sawV2 = false, sawFull = false, sawKid = false;
  for (let i = 0; i < events.length; i++) {
    const r = events[i];
    if (!r || typeof r !== "object") return fail(`entry ${i + 1}: not a record`);
    if (r.seq !== i + 1) return fail(`seq ${r.seq} at position ${i + 1}: expected seq ${i + 1} (an entry was removed, inserted or reordered)`);
    if ((r.prevHash ?? "") !== prev) return fail(`seq ${r.seq}: does not link to seq ${i} (an entry was removed, inserted or reordered)`);
    const v = r.hashVersion ?? 1;
    if (v === 1 && sawV2) return fail(`seq ${r.seq}: hash version went back from 2 to 1`);
    if (v === 2) sawV2 = true;
    if (r.compacted === true && sawFull) return fail(`seq ${r.seq}: compacted after a full record (compaction only removes the oldest payloads)`);
    if (r.kid) sawKid = true;
    else if (sawKid) return fail(`seq ${r.seq}: names no key after records that do`);
    const why = checkLedgerRecord(r, orgKey, prev);
    if (why) return fail(why);
    if (r.orgId !== org) return fail(`seq ${r.seq}: belongs to org ${r.orgId}, not ${org}`);
    if (r.compacted === true) res.compacted++; else { res.contentChecked++; if (v === 2) sawFull = true; }   // v1 records precede v2 and are never compacted
    res.events++;
    prev = r.thisHash;
  }
  const all = [...(checkpoint ? [checkpoint] : []), ...checkpoints];
  for (const c of all) {
    const why = checkpointProblem(c, orgKey);
    if (why) return fail(why);
    if (c.org !== org) return fail(`checkpoint #${c.n}: for org ${c.org}, not ${org}`);
  }
  if (checkpoints.length > 1) {
    if (checkpoints[0].n !== 1 || checkpoints[0].prev !== "") return fail(`checkpoint log: starts at #${checkpoints[0].n}, not #1`);
    for (let i = 1; i < checkpoints.length; i++) {
      const a = checkpoints[i - 1], b = checkpoints[i];
      if (b.n !== a.n + 1) return fail(`checkpoint log: numbering gap after #${a.n}`);
      if (b.prev !== checkpointId(a)) return fail(`checkpoint log: #${b.n} does not link to #${a.n}`);
      if (b.seq < a.seq || (b.seq === a.seq && b.headHash !== a.headHash)) return fail(`checkpoint log: the head went backwards at #${b.n}`);
    }
  }
  for (const c of all) {
    if (c.seq > events.length) return fail(`truncated: checkpoint #${c.n} covers seq ${c.seq}, the export ends at seq ${events.length}`);
    if ((c.seq === 0 ? "" : events[c.seq - 1].thisHash) !== c.headHash) return fail(`rewritten: the record at seq ${c.seq} is not the one checkpoint #${c.n} signed`);
    res.checkpoints++;
    res.anchoredSeq = Math.max(res.anchoredSeq ?? 0, c.seq);
    if (c.seq === 0 && (res.emptyAt == null || String(c.at) > res.emptyAt)) res.emptyAt = String(c.at);
  }
  // an empty export with no signed checkpoint carries no signature at all, so nothing in it (not even its org) is
  // proven. A checkpoint signed over seq 0 is a signed "this ledger is empty" and still verifies (PASS (EMPTY)).
  if (events.length === 0 && res.checkpoints === 0) return fail("the export holds no records: nothing in it is signed, so nothing (not even its org) is proven");
  if (isRing(orgKey)) {
    // a retired key may have leaked: unless the active key signed a record or a checkpoint in this export, a holder of
    // a retired key could have forged all of it (a cut to a retired key's seq range, rewritten).
    const act = activeOf(orgKey);
    if (events.length < act.first && !all.some((c) => c.kid === act.kid)) {
      return fail(`the export ends at seq ${events.length}, before the active key ${act.kid} took over at seq ${act.first}: nothing in it is signed by the active key, so a leaked retired key could have forged it; the export predates a key rotation (${act.kid} has signed from seq ${act.first}): download a fresh export, which carries records signed by ${act.kid}`);
    }
  }
  return { ...res, ok: true };
}

export function ledgerLine(v) {
  const counts = `${v.events} records (${v.contentChecked} content-checked, ${v.compacted} compacted: payload removed by retention, digest checked)`;
  if (!v.ok) return `FAIL: ${v.error}\n  ${counts}`;
  // an empty export anchored only by a seq-0 checkpoint proves the ledger was empty WHEN that checkpoint was signed
  if (v.events === 0) return `PASS (EMPTY): the ledger holds no records\n  a checkpoint signed ${v.emptyAt ?? "?"} says it was empty then; records sealed since cannot be ruled out\n  org ${v.org}${v.orgEndorsed ? ": the key list for it is endorsed by the root key you gave" : ": as written in the signed checkpoint; only where you got the key from ties it to a real org"}`;
  const anchor = v.anchoredSeq === null
    ? "NOT anchored: no checkpoint given, so removal of the newest records cannot be ruled out"
    : `anchored: ${v.checkpoints} checkpoint(s) verified, the chain reaches seq ${v.anchoredSeq}`;
  const org = v.orgEndorsed
    ? `org ${v.org}: the key list for it is endorsed by the root key you gave`
    : `org ${v.org}: as written in the signed records; only where you got the key from ties it to a real org`;
  return `PASS${v.anchoredSeq === null ? " (UNANCHORED)" : ""}: every link, hash and signature holds\n  ${counts}\n  ${anchor}\n  ${org}`;
}

// ---- trace packs ----------------------------------------------------------------------------------------------------

const packHash = (prev, e, digest) => chainHash(prev, canonical({ ctx: PACK_CONTEXT, v: 3, seq: e.seq, orgId: e.orgId, runId: null, action: e.action, payloadDigest: digest }));
const packSigned = (thisHash) => Buffer.concat([Buffer.from(PACK_CONTEXT, "utf8"), Buffer.from([0]), Buffer.from(thisHash, "hex")]);

/** Read a pack from a .json file or a directory holding one. Unsigned extra files are reported, never trusted. */
export function readPack(path, limits = {}) {
  if (!statSync(path).isDirectory()) return { pack: readJson(path, limits), file: path, extraFiles: [] };
  const names = readdirSync(path).filter((n) => !n.startsWith("."));
  const jsons = names.filter((n) => n.endsWith(".json"));
  const pick = jsons.includes("pack.json") ? "pack.json" : jsons.length === 1 ? jsons[0] : null;
  if (!pick) throw new Error(`${path}: expected pack.json (or exactly one .json file), found ${jsons.length ? jsons.join(", ") : "none"}`);
  return { pack: readJson(join(path, pick), limits), file: join(path, pick), extraFiles: names.filter((n) => n !== pick).sort() };
}

/**
 * Verify an evidence trace pack. `orgKey` is the org's key from a source the verifier trusts; without it the pack's
 * embedded key is used, which proves the pack is INTACT but not who made it (never ok). With `ledgerDoc` (the org's
 * ledger export) the pack must also be sealed in that ledger by a `defend.trace_packed` record.
 * Result: { ok, intact, error, entries, ledgerRecords, keySource, packSha256, sealedAtSeq, warnings }.
 */
export function verifyTracePack(p, orgKey = null, opts = {}) {
  const res = { ok: false, intact: false, error: null, entries: 0, ledgerRecords: 0, keySource: orgKey ? "supplied" : "embedded", packSha256: null, sealedAtSeq: null, sourceProven: true, ledgerAnchoredSeq: null, warnings: [...(opts.extraFiles ?? []).map((f) => `unsigned extra file next to the pack (not covered by any signature): ${f}`)] };
  const fail = (error) => ({ ...res, error });
  if (!p || typeof p !== "object" || p.kind !== PACK_KIND) return fail("not an Xtarwall trace pack (kind)");
  if (p.version !== 2) return fail(`pack format ${p.version} is not supported (only 2)`);
  const extraKeys = Object.keys(p).filter((k) => !["kind", "version", "packId", "orgId", "incidentId", "generatedAt", "publicKeyPem", "entries", "head"].includes(k));
  if (extraKeys.length) res.warnings.push(`unsigned top-level fields (not covered by any signature): ${extraKeys.join(", ")}`);
  let embedded = null;
  try { embedded = publicKeyFromPem(String(p.publicKeyPem)); } catch { /* reported below */ }
  let key, retired = null;
  if (isRing(orgKey)) {
    const kid = embedded ? keyIdOf(embedded) : null;
    if (!kid || !orgKey.keys.has(kid)) return fail("the pack's key is not one of this org's keys");
    const k = orgKey.keys.get(kid);
    key = k.key;
    if (kid !== activeOf(orgKey).kid) {
      // a retired key may have leaked, so a pack it signed proves nothing alone: it must be sealed in the org's ledger
      // (checked below) by a defend.trace_packed record inside that key's own seq range.
      if (!opts.ledgerDoc) return fail(`the pack is signed by the retired key ${kid} (valid for seq ${k.first}..${k.last}): a leaked retired key could have made it, so give --export with the org's ledger to check its seal`);
      retired = { kid, ...k };
    }
  } else if (orgKey) {
    key = orgKey;
    if (!embedded || spkiHex(embedded) !== spkiHex(orgKey)) res.warnings.push("the pack's embedded key is not the key you supplied (checked with yours)");
  } else {
    if (!embedded) return fail("no usable public key in the pack");
    key = embedded;
    res.warnings.push("checked with the key INSIDE the pack: that proves integrity only. Give --pubkey with the org's key from a trusted source");
  }
  const E = p.entries;
  if (!Array.isArray(E) || E.length < 5) return fail("the pack has too few entries (header, incident, context, ledger head and close are required)");
  // 1. the entry chain
  let prev = "";
  for (let i = 0; i < E.length; i++) {
    const e = E[i];
    if (!e || typeof e !== "object") return fail(`entry ${i + 1}: not an entry`);
    if (e.ctx !== PACK_CONTEXT || e.hashVersion !== 3) return fail(`entry ${i + 1}: not a pack entry (a ledger record, or another context)`);
    if (e.seq !== i + 1) return fail(`entry ${i + 1}: has seq ${e.seq} (an entry was removed, inserted or reordered)`);
    if (e.prevHash !== prev) return fail(`seq ${e.seq}: does not link to seq ${i} (an entry was removed, inserted or reordered)`);
    if (e.runId !== null) return fail(`seq ${e.seq}: a pack entry has no run`);
    if (e.orgId !== p.orgId) return fail(`seq ${e.seq}: belongs to another org`);
    if (typeof e.action !== "string" || !e.action.startsWith(PACK_ACTION)) return fail(`seq ${e.seq}: not a pack action`);
    if (typeof e.thisHash !== "string" || !HEX64.test(e.thisHash)) return fail(`seq ${e.seq}: malformed hash`);
    const d = digestOf(e.payload);
    if (e.payloadDigest !== d || packHash(prev, e, d) !== e.thisHash) return fail(`seq ${e.seq}: content does not match its hash (edited)`);
    if (!sigHolds(packSigned(e.thisHash), key, e.signature)) return fail(`seq ${e.seq}: bad signature`);
    if (!e.payload || e.payload.packId !== p.packId) return fail(`seq ${e.seq}: belongs to another pack`);
    const kind = e.action.slice(PACK_ACTION.length);
    if (!PACK_KINDS.has(kind)) res.warnings.push(`seq ${e.seq}: entry kind "${kind}" is not one this verifier knows (signed, so kept)`);
    prev = e.thisHash;
  }
  res.entries = E.length;
  // 2. completeness and custody
  const kindOf = (e) => e.action.slice(PACK_ACTION.length);
  const count = (k) => E.filter((e) => kindOf(e) === k).length;
  const first = E[0], last = E[E.length - 1];
  if (kindOf(first) !== "header" || count("header") !== 1) return fail("the first entry must be the only header");
  if (kindOf(last) !== "close" || count("close") !== 1) return fail("the pack is cut short (the last entry is not its close)");
  if (last.payload.entries !== E.length) return fail(`the close entry counts ${last.payload.entries} entries, the pack has ${E.length} (entries missing or extra)`);
  if (!p.head || p.head.seq !== last.seq || p.head.thisHash !== last.thisHash) return fail("the pack's head is not its last entry");
  const h = first.payload;
  if (h.incidentId !== p.incidentId || h.generatedAt !== p.generatedAt) return fail("the header does not match the pack's incident or time");
  if (typeof h.by !== "string" || !h.by || typeof h.scope !== "string" || !h.scope) return fail("custody: the header names no author (by) or scope");
  for (const k of ["incident", "context", "ledger_head"]) if (count(k) !== 1) return fail(`custody: the pack needs exactly one ${k} entry, has ${count(k)}`);
  const ctxEntry = E.find((e) => kindOf(e) === "context");
  if (typeof ctxEntry.payload.suppliedBy !== "string" || !ctxEntry.payload.suppliedBy) return fail("custody: the context entry names no supplier (suppliedBy)");
  // 3. the org-ledger records inside the pack, each checked on its own
  const incident = E.find((e) => kindOf(e) === "incident");
  const opening = incident.payload.ledger;
  if (!opening) return fail("the incident entry carries no sealed ledger record: its source is not tied to the ledger");
  const src = incident.payload.source ?? {};
  // records carrying sourceKeyV / fingerprintV 2 hash the address normalised the way the pack carries it (host(inet));
  // older records hashed the sender's spelling, so an old-format IPv6 mismatch is SOURCE NOT PROVEN, not proof of
  // tampering. Any other mismatch (a version-2 record, or IPv4) FAILS.
  const openV2 = markerV2(opening.payload, "sourceKeyV");
  if (openV2 === null) return fail("the incident's ledger record carries an unknown source-key version (sourceKeyV is neither absent nor 2)");
  const sourceMismatch = (ip, v2, what) => {
    if (v2 || !isV6(ip)) return what;
    res.sourceProven = false;
    res.warnings.push(`SOURCE NOT PROVEN: ${what} (a record sealed before addresses were normalised: an IPv6 address written differently by the sender could explain it)`);
    return null;
  };
  const embeddedRecords = [];
  for (const e of E) {
    const l = e.payload.ledger;
    if (!l) continue;
    if (l.orgId !== p.orgId) return fail(`seq ${e.seq}: holds a ledger record of another org`);
    const why = checkLedgerRecord(l, isRing(orgKey) ? orgKey : key, l.prevHash ?? "", { v2only: true });
    if (why) return fail(`ledger record in entry ${e.seq}: ${why}`);
    res.ledgerRecords++;
    embeddedRecords.push({ entry: e.seq, l });
    const k = kindOf(e);
    if (k === "incident" && (l.action !== "defend.incident_opened" || l.payload?.incidentId !== p.incidentId)) return fail(`seq ${e.seq}: its ledger record is not this incident's opening`);
    if (k === "trip") {
      // the engine seals a trip as decoy.tripped {decoyId, touch, tripId, fingerprintSha256 = sha256(canonical(cleaned
      // source))}; the pack's trip is the stored row (its `id` is the row's, not the client's tripId), linked by ledgerSeq
      const t = e.payload.trip ?? {};
      if (l.action !== "decoy.tripped" || typeof l.payload?.tripId !== "string" || l.seq !== t.ledgerSeq || l.payload.decoyId !== t.decoyId || l.payload.touch !== t.touch) {
        return fail(`seq ${e.seq}: its ledger record is not this trip's decoy.tripped record`);
      }
      if ((t.ip ?? null) !== (src.ip ?? null)) return fail(`seq ${e.seq}: the trip is not from this incident's source address`);
      const v2 = markerV2(l.payload, "fingerprintV");
      if (v2 === null) return fail(`seq ${e.seq}: the trip's ledger record carries an unknown fingerprint version (fingerprintV is neither absent nor 2)`);
      const fp = sha256(canonical({ ip: hashedIp(t.ip, v2), asn: t.asn ?? null, country: t.country ?? null, userAgent: t.userAgent ?? null, method: t.method ?? null, path: t.path ?? null }));
      if (fp !== l.payload.fingerprintSha256) { const why = sourceMismatch(t.ip, v2, `seq ${e.seq}: the trip's source does not hash to the fingerprint sealed when the decoy was touched`); if (why) return fail(why); }
    }
    if (k === "trap_action") {
      if (typeof l.action !== "string" || !l.action.startsWith("defend.trap.") || typeof l.payload?.eventId !== "string") return fail(`seq ${e.seq}: its ledger record is not a trap action`);
      const trapV2 = markerV2(l.payload, "sourceKeyV");
      if (trapV2 === null) return fail(`seq ${e.seq}: the trap action carries an unknown source-key version (sourceKeyV is neither absent nor 2)`);
      if (trapV2 === openV2) {
        if (opening.payload?.sourceKeySha256 !== l.payload?.sourceKeySha256) return fail(`seq ${e.seq}: the trap action is not this incident's source`);
      } else if (sourceKeyAt(src, trapV2) !== l.payload?.sourceKeySha256) {
        // switchover: the incident opened under one source-key version, the trap was sealed under the other. Compare the
        // trap with the claimed source re-hashed at the TRAP's version (the claimed source is held to the opening below).
        const why = sourceMismatch(src.ip, trapV2, `seq ${e.seq}: the trap action is not this incident's source (sealed under source-key version ${trapV2 ? 2 : 1}, the incident under ${openV2 ? 2 : 1})`);
        if (why) return fail(why);
      }
    }
  }
  if (sourceKeyAt(src, openV2) !== opening.payload?.sourceKeySha256) {
    const why = sourceMismatch(src.ip, openV2, "the incident's source address does not hash to the source key sealed when the attack arrived");
    if (why) return fail(why);
  }
  res.packSha256 = sha256(canonical(p));
  // 4. optional: the pack is sealed in the org's ledger
  if (opts.ledgerDoc) {
    if (!orgKey) return fail("checking against a ledger needs the org's key (--pubkey)");
    const lv = verifyLedger(opts.ledgerDoc, orgKey, opts.checkpoints ?? []);
    if (!lv.ok) return fail(`the ledger given with --export does not verify: ${lv.error}`);
    res.ledgerAnchoredSeq = lv.anchoredSeq;
    const { events, org } = ledgerOf(opts.ledgerDoc);
    if (org !== p.orgId) return fail(`the ledger is for org ${org}, the pack for ${p.orgId}`);
    let seal = events.find((r) => r.action === "defend.trace_packed" && r.compacted !== true && r.payload?.packSha256 === res.packSha256 && r.payload?.packHead === p.head.thisHash);
    if (!seal) {
      // retention may have compacted the seal (payload removed, its digest kept and signed): every field of the seal's
      // payload is in the pack, so rebuild it and match the kept digest.
      const compactedSeals = events.filter((r) => r.action === "defend.trace_packed" && r.compacted === true);
      if (!compactedSeals.length) return fail("the pack is not sealed in this ledger (no defend.trace_packed record with its sha256 and head)");
      const want = digestOf(sealPayloadOf(p, res.packSha256));
      seal = compactedSeals.find((r) => r.payloadDigest === want);
      if (!seal) return fail(`seal compacted: no full defend.trace_packed record carries this pack's sha256 and head, and none of the ${compactedSeals.length} compacted by retention matches the seal rebuilt from the pack (verify against an export made before the seal was compacted)`);
      res.warnings.push(`the seal at seq ${seal.seq} was compacted by retention: matched by its kept payload digest, rebuilt from the pack`);
    }
    res.sealedAtSeq = seal.seq;
    if (retired && (seal.seq < retired.first || seal.seq > retired.last)) return fail(`the pack is signed by the retired key ${retired.kid} but sealed at seq ${seal.seq}, outside that key's range ${retired.first}..${retired.last}`);
    const lh = E.find((e) => kindOf(e) === "ledger_head").payload.head;
    const headOk = lh && typeof lh === "object" && Number.isInteger(lh.seq) && lh.seq >= 0
      && (lh.seq === 0 ? lh.thisHash === "" || lh.thisHash == null : typeof lh.thisHash === "string" && HEX64.test(lh.thisHash));
    if (!headOk) return fail("the pack's ledger_head entry holds no usable head (seq and thisHash), so it cannot be placed in this ledger");
    if (lh.seq >= 1 && (lh.seq > events.length || events[lh.seq - 1].thisHash !== lh.thisHash)) return fail(`the pack's ledger head (seq ${lh.seq}) is not in this ledger`);
    if (seal.seq <= lh.seq) return fail(`the pack is sealed at seq ${seal.seq}, not after its own ledger head (seq ${lh.seq})`);
    for (const { entry, l } of embeddedRecords) {
      if (!Number.isInteger(l.seq) || l.seq < 1 || l.seq > events.length || events[l.seq - 1].thisHash !== l.thisHash) {
        return fail(`ledger record seq ${l.seq} in entry ${entry} is not the record at that seq in this ledger (a fork, or another ledger)`);
      }
      if (l.seq > lh.seq) return fail(`ledger record seq ${l.seq} in entry ${entry} is newer than the pack's own ledger head (seq ${lh.seq})`);
    }
  }
  res.intact = true;
  res.ok = !!orgKey;
  return res;
}

/** The defend.trace_packed payload the engine seals for a pack: every field is in the pack, so a seal compacted by
 *  retention can still be matched by its kept payload digest. */
export function sealPayloadOf(p, digest = sha256(canonical(p))) {
  const header = p.entries[0]?.payload;
  const facts = p.entries.filter((e) => e.action === PACK_ACTION + "rdap").map((e) => e.payload?.fact);
  return { incidentId: p.incidentId, traceId: p.packId, packSha256: digest, packHead: p.head.thisHash, entries: p.entries.length,
    rdapBodies: facts.map((f) => f?.source?.bodySha256 ?? null), at: p.generatedAt, by: header?.by };
}

export function traceLine(v) {
  const tags = [!v.sourceProven && "SOURCE NOT PROVEN", v.sealedAtSeq !== null && v.ledgerAnchoredSeq === null && "ledger UNANCHORED"].filter(Boolean);
  const verdict = v.ok ? `PASS${tags.length ? ` (${tags.join(", ")})` : ""}` : v.intact ? "INTACT ONLY (who made it is not proven: give --pubkey with the org's key)" : `FAIL: ${v.error}`;
  const lines = [verdict, `  ${v.entries} signed entries, ${v.ledgerRecords} embedded ledger records, key: ${v.keySource}${v.packSha256 ? `, pack sha256 ${v.packSha256}` : ""}`];
  if (v.sealedAtSeq !== null) lines.push(`  sealed in the org's ledger at seq ${v.sealedAtSeq}`);
  for (const w of v.warnings) lines.push(`  note: ${w}`);
  return lines.join("\n");
}

// ---- CLI ------------------------------------------------------------------------------------------------------------

const USAGE = `usage:
  node xtarwall-verify.mjs <export.json> --pubkey <org.pub.pem | org-keys.json --root <root.pub.pem>> [--checkpoint <file>] [--json]
  node xtarwall-verify.mjs trace <pack.json | dir> [--pubkey <...> [--root <...>]] [--export <ledger.json>] [--checkpoint <file>] [--json]`;

export function main(argv, out = console.log, err = console.error, limits = {}) {
  const a = { json: false, pos: [] };
  for (let i = 0; i < argv.length; i++) {
    const f = argv[i];
    if (f === "--json") a.json = true;
    else if (["--pubkey", "--root", "--checkpoint", "--export"].includes(f)) {
      if (i + 1 >= argv.length) { err(USAGE); return 2; }
      a[f.slice(2)] = argv[++i];
    } else if (f === "-h" || f === "--help") { out(USAGE); return 2; }
    else if (f.startsWith("--")) { err(`unknown option ${f}\n${USAGE}`); return 2; }
    else a.pos.push(f);
  }
  const mode = a.pos[0] === "trace" ? "trace" : "ledger";
  if (mode === "trace") a.pos.shift(); else if (a.pos[0] === "ledger") a.pos.shift();
  const target = a.pos[0] ?? (mode === "ledger" ? a.export : undefined);
  if (!target || a.pos.length > 1 || (mode === "ledger" && !a.pubkey) || (mode === "ledger" && a.pos[0] && a.export)) { err(USAGE); return 2; }
  const depth = limits.maxDepth ?? MAX_DEPTH;
  try {
    if (mode === "ledger") {
      const doc = readJson(target, limits);
      const key = loadOrgKey(readInput(a.pubkey, limits), a.root ? readInput(a.root, limits) : null, ledgerOf(doc).org, depth);
      const cps = a.checkpoint ? parseCheckpoints(readInput(a.checkpoint, limits), depth) : [];
      const v = verifyLedger(doc, key, cps);
      out(a.json ? JSON.stringify(v) : ledgerLine(v));
      return v.ok ? 0 : 1;
    }
    const { pack, extraFiles } = readPack(target, limits);
    const key = a.pubkey ? loadOrgKey(readInput(a.pubkey, limits), a.root ? readInput(a.root, limits) : null, pack?.orgId ?? null, depth) : null;
    const ledgerDoc = a.export ? readJson(a.export, limits) : null;
    const cps = a.checkpoint ? parseCheckpoints(readInput(a.checkpoint, limits), depth) : [];
    const v = verifyTracePack(pack, key, { extraFiles, ledgerDoc, checkpoints: cps });
    out(a.json ? JSON.stringify(v) : traceLine(v));
    return v.ok ? (v.sourceProven ? 0 : 3) : 1;
  } catch (e) {
    if (e instanceof VerifyFail) {
      out(a.json ? JSON.stringify({ ok: false, error: e.message }) : `FAIL: input refused: ${e.message}`);
      return 1;
    }
    err(`xtarwall-verify: ${basename(String(target))}: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));
