#!/usr/bin/env node
// Xtarwall record verifier. Apache-2.0. One file, Node 18+, node:crypto only, no network.
//
// Checks, without trusting Xtarwall or the org that runs it:
//   1. a signed ledger export (the hash chain, every Ed25519 signature, and optional checkpoints), and
//   2. an evidence trace pack (its own signed entry chain, its custody fields and the ledger records inside it).
//
//   node verify/xtarwall-verify.mjs <export.json> --pubkey <org.pub.pem | org-keys.json --root <root.pub.pem>>
//        [--checkpoint <file>] [--json]
//   node verify/xtarwall-verify.mjs trace <pack.json | dir> [--pubkey <...> [--root <...>]] [--export <ledger.json>] [--json]
//
// Exit codes: 0 = PASS, 1 = FAIL (or a pack that is only INTACT: no org key given), 2 = usage or unreadable input.
// Written from the published formats (verify/README.md), not from Xtarwall's engine code.
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { readFileSync, readdirSync, statSync } from "node:fs";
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
export function loadOrgKey(text, rootText = null, expectOrg = null) {
  if (text.trim().startsWith("{")) return keyRingFromList(JSON.parse(text), rootText ? publicKeyFromPem(rootText) : null, expectOrg);
  return publicKeyFromPem(text);
}
const isRing = (k) => k && typeof k === "object" && k.keys instanceof Map;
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
    key = k.key;
  } else {
    if (c.kid !== keyIdOf(orgKey)) return `${name}: signed by key ${c.kid}, not the given key ${keyIdOf(orgKey)}`;
    key = orgKey;
  }
  return sigHolds(cpBytes(c), key, c.sig) ? null : `${name}: bad signature`;
}

/** One checkpoint object, a JSON array of them, or JSON lines. */
export function parseCheckpoints(text) {
  const t = text.trim();
  if (!t) return [];
  if (t.startsWith("[")) return JSON.parse(t);
  try { return [JSON.parse(t)]; } catch { return t.split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l)); }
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
  const res = { ok: false, error: null, org, events: 0, contentChecked: 0, compacted: 0, checkpoints: 0, anchoredSeq: null };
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
  }
  return { ...res, ok: true };
}

export function ledgerLine(v) {
  const counts = `${v.events} records (${v.contentChecked} content-checked, ${v.compacted} compacted: payload removed by retention, digest checked)`;
  if (!v.ok) return `FAIL: ${v.error}\n  ${counts}`;
  const anchor = v.anchoredSeq === null
    ? "NOT anchored: no checkpoint given, so removal of the newest records cannot be ruled out"
    : `anchored: ${v.checkpoints} checkpoint(s) verified, the chain reaches seq ${v.anchoredSeq}`;
  return `PASS: every link, hash and signature holds\n  ${counts}\n  ${anchor}`;
}

// ---- trace packs ----------------------------------------------------------------------------------------------------

const packHash = (prev, e, digest) => chainHash(prev, canonical({ ctx: PACK_CONTEXT, v: 3, seq: e.seq, orgId: e.orgId, runId: null, action: e.action, payloadDigest: digest }));
const packSigned = (thisHash) => Buffer.concat([Buffer.from(PACK_CONTEXT, "utf8"), Buffer.from([0]), Buffer.from(thisHash, "hex")]);

/** Read a pack from a .json file or a directory holding one. Unsigned extra files are reported, never trusted. */
export function readPack(path) {
  if (!statSync(path).isDirectory()) return { pack: JSON.parse(readFileSync(path, "utf8")), file: path, extraFiles: [] };
  const names = readdirSync(path).filter((n) => !n.startsWith("."));
  const jsons = names.filter((n) => n.endsWith(".json"));
  const pick = jsons.includes("pack.json") ? "pack.json" : jsons.length === 1 ? jsons[0] : null;
  if (!pick) throw new Error(`${path}: expected pack.json (or exactly one .json file), found ${jsons.length ? jsons.join(", ") : "none"}`);
  return { pack: JSON.parse(readFileSync(join(path, pick), "utf8")), file: join(path, pick), extraFiles: names.filter((n) => n !== pick).sort() };
}

/**
 * Verify an evidence trace pack. `orgKey` is the org's key from a source the verifier trusts; without it the pack's
 * embedded key is used, which proves the pack is INTACT but not who made it (never ok). With `ledgerDoc` (the org's
 * ledger export) the pack must also be sealed in that ledger by a `defend.trace_packed` record.
 * Result: { ok, intact, error, entries, ledgerRecords, keySource, packSha256, sealedAtSeq, warnings }.
 */
export function verifyTracePack(p, orgKey = null, opts = {}) {
  const res = { ok: false, intact: false, error: null, entries: 0, ledgerRecords: 0, keySource: orgKey ? "supplied" : "embedded", packSha256: null, sealedAtSeq: null, warnings: [...(opts.extraFiles ?? []).map((f) => `unsigned extra file next to the pack (not covered by any signature): ${f}`)] };
  const fail = (error) => ({ ...res, error });
  if (!p || typeof p !== "object" || p.kind !== PACK_KIND) return fail("not an Xtarwall trace pack (kind)");
  if (p.version !== 2) return fail(`pack format ${p.version} is not supported (only 2)`);
  const extraKeys = Object.keys(p).filter((k) => !["kind", "version", "packId", "orgId", "incidentId", "generatedAt", "publicKeyPem", "entries", "head"].includes(k));
  if (extraKeys.length) res.warnings.push(`unsigned top-level fields (not covered by any signature): ${extraKeys.join(", ")}`);
  let embedded = null;
  try { embedded = publicKeyFromPem(String(p.publicKeyPem)); } catch { /* reported below */ }
  let key;
  if (isRing(orgKey)) {
    if (!embedded || !orgKey.keys.has(keyIdOf(embedded))) return fail("the pack's key is not one of this org's keys");
    key = orgKey.keys.get(keyIdOf(embedded)).key;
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
  for (const e of E) {
    const l = e.payload.ledger;
    if (!l) continue;
    if (l.orgId !== p.orgId) return fail(`seq ${e.seq}: holds a ledger record of another org`);
    const why = checkLedgerRecord(l, isRing(orgKey) ? orgKey : key, l.prevHash ?? "", { v2only: true });
    if (why) return fail(`ledger record in entry ${e.seq}: ${why}`);
    res.ledgerRecords++;
    const k = kindOf(e);
    if (k === "incident" && (l.action !== "defend.incident_opened" || l.payload?.incidentId !== p.incidentId)) return fail(`seq ${e.seq}: its ledger record is not this incident's opening`);
    if (k === "trip" && l.payload?.tripId === undefined) return fail(`seq ${e.seq}: its ledger record is not a decoy trip`);
    if (k === "trap_action") {
      if (typeof l.action !== "string" || !l.action.startsWith("defend.trap.") || typeof l.payload?.eventId !== "string") return fail(`seq ${e.seq}: its ledger record is not a trap action`);
      if (opening && opening.payload?.sourceKeySha256 !== l.payload?.sourceKeySha256) return fail(`seq ${e.seq}: the trap action is not this incident's source`);
    }
  }
  if (opening) {
    const s = incident.payload.source ?? {};
    if (sha256(canonical({ ip: s.ip ?? null, asn: s.asn ?? null, country: s.country ?? null })) !== opening.payload?.sourceKeySha256) {
      res.warnings.push("the incident's source address does not hash to the source key sealed when the attack arrived (written differently?)");
    }
  } else res.warnings.push("the incident entry carries no sealed ledger record: its source is not tied to the ledger");
  res.packSha256 = sha256(canonical(p));
  // 4. optional: the pack is sealed in the org's ledger
  if (opts.ledgerDoc) {
    if (!orgKey) return fail("checking against a ledger needs the org's key (--pubkey)");
    const lv = verifyLedger(opts.ledgerDoc, orgKey, opts.checkpoints ?? []);
    if (!lv.ok) return fail(`the ledger given with --export does not verify: ${lv.error}`);
    const { events, org } = ledgerOf(opts.ledgerDoc);
    if (org !== p.orgId) return fail(`the ledger is for org ${org}, the pack for ${p.orgId}`);
    const seal = events.find((r) => r.action === "defend.trace_packed" && r.payload?.packSha256 === res.packSha256 && r.payload?.packHead === p.head.thisHash);
    if (!seal) return fail("the pack is not sealed in this ledger (no defend.trace_packed record with its sha256 and head)");
    res.sealedAtSeq = seal.seq;
    const lh = E.find((e) => kindOf(e) === "ledger_head").payload.head;
    if (lh && Number.isInteger(lh.seq) && lh.seq >= 1) {
      if (lh.seq > events.length || events[lh.seq - 1].thisHash !== lh.thisHash) return fail(`the pack's ledger head (seq ${lh.seq}) is not in this ledger`);
    }
  }
  res.intact = true;
  res.ok = !!orgKey;
  return res;
}

export function traceLine(v) {
  const verdict = v.ok ? "PASS" : v.intact ? "INTACT ONLY (who made it is not proven: give --pubkey with the org's key)" : `FAIL: ${v.error}`;
  const lines = [verdict, `  ${v.entries} signed entries, ${v.ledgerRecords} embedded ledger records, key: ${v.keySource}${v.packSha256 ? `, pack sha256 ${v.packSha256}` : ""}`];
  if (v.sealedAtSeq !== null) lines.push(`  sealed in the org's ledger at seq ${v.sealedAtSeq}`);
  for (const w of v.warnings) lines.push(`  note: ${w}`);
  return lines.join("\n");
}

// ---- CLI ------------------------------------------------------------------------------------------------------------

const USAGE = `usage:
  node xtarwall-verify.mjs <export.json> --pubkey <org.pub.pem | org-keys.json --root <root.pub.pem>> [--checkpoint <file>] [--json]
  node xtarwall-verify.mjs trace <pack.json | dir> [--pubkey <...> [--root <...>]] [--export <ledger.json>] [--checkpoint <file>] [--json]`;

export function main(argv, out = console.log, err = console.error) {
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
  try {
    if (mode === "ledger") {
      const doc = JSON.parse(readFileSync(target, "utf8"));
      const key = loadOrgKey(readFileSync(a.pubkey, "utf8"), a.root ? readFileSync(a.root, "utf8") : null, ledgerOf(doc).org);
      const cps = a.checkpoint ? parseCheckpoints(readFileSync(a.checkpoint, "utf8")) : [];
      const v = verifyLedger(doc, key, cps);
      out(a.json ? JSON.stringify(v) : ledgerLine(v));
      return v.ok ? 0 : 1;
    }
    const { pack, extraFiles } = readPack(target);
    const key = a.pubkey ? loadOrgKey(readFileSync(a.pubkey, "utf8"), a.root ? readFileSync(a.root, "utf8") : null, pack?.orgId ?? null) : null;
    const ledgerDoc = a.export ? JSON.parse(readFileSync(a.export, "utf8")) : null;
    const cps = a.checkpoint ? parseCheckpoints(readFileSync(a.checkpoint, "utf8")) : [];
    const v = verifyTracePack(pack, key, { extraFiles, ledgerDoc, checkpoints: cps });
    out(a.json ? JSON.stringify(v) : traceLine(v));
    return v.ok ? 0 : 1;
  } catch (e) {
    err(`xtarwall-verify: ${basename(String(target))}: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exitCode = main(process.argv.slice(2));
