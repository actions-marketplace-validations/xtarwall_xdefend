// Writes conformance/avad-l2-l3-cases.json FROM identity-list.js and avad.js, so JavaScript stays the one source of
// truth for every port's shared identity list (row 55: one opaque-token list across guards; AVAD 0.2 §6
// identity_quarantine with the §4.4 guard-side bounds and signed orders) and for the AVAD response events (§4.1
// class "response"). Expected output is NEVER hand-written: add an input below and re-run.
// Run: node scripts/gen-avad-l2-l3-cases.mjs   (check only, no write: --check; exits 1 on drift)
import { readFileSync, writeFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import { createIdentityList, isIdentityToken, IDENTITY_LIST_FORMAT } from "../identity-list.js";
import { toAvad } from "../avad.js";

const root = new URL("../", import.meta.url);
export const L2L3_CASES_PATH = "conformance/avad-l2-l3-cases.json";

const T = (c) => c.repeat(64);
const A = T("a"), B = T("b"), C = T("c"), D = T("d");
const ORG = "org-test-1";
const ORDER_KEY = "test-order-key-not-a-secret-0001";
const T0 = 1_767_000_000_000;  // ms epoch, the fake clock's start
const ID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

const TOKENS = [A, "A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64), "", "user@example.com", " " + "a".repeat(63), "0123456789abcdef".repeat(4), A + "\n", "\n" + A, A.slice(0, 63) + "\u0661"];
const PEER = "peer-1", OWN = "list-under-test", FMT = IDENTITY_LIST_FORMAT;
const S0 = Math.floor(T0 / 1000);

// list sequences on ONE list with a fake clock; each step is { at (ms after T0), op, args } and gets its expected result
const SEQUENCES = [
  { id: "seq-add-has-expire", opts: { maxTtlSeconds: 600, defaultTtlSeconds: 60 }, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] },
    { at: 59_999, op: "has", args: [A] }, { at: 60_000, op: "has", args: [A] }, { at: 60_000, op: "size", args: [] }] },
  { id: "seq-ttl-capped", opts: { maxTtlSeconds: 600 }, steps: [
    { at: 0, op: "add", args: [A, 999_999] }, { at: 599_999, op: "has", args: [A] }, { at: 600_000, op: "has", args: [A] }] },
  { id: "seq-raw-identity-refused", opts: {}, steps: [
    { at: 0, op: "add", args: ["user@example.com"] }, { at: 0, op: "add", args: ["A".repeat(64)] }, { at: 0, op: "size", args: [] }] },
  { id: "seq-cap-evicts-soonest", opts: { maxEntries: 2, maxTtlSeconds: 3600 }, steps: [
    { at: 0, op: "add", args: [A, 100] }, { at: 0, op: "add", args: [B, 50] }, { at: 0, op: "add", args: [C, 200] },
    { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "has", args: [C] }, { at: 0, op: "size", args: [] }] },
  { id: "seq-remove-is-release", opts: {}, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "remove", args: [A] }, { at: 0, op: "has", args: [A] }] },
  { id: "seq-load-bad-format-throws", opts: {}, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "load", args: [{ format: "other/1", entries: [] }] }, { at: 0, op: "has", args: [A] }] },
  // W13M-2: strict ttl; expiresAt. RETIRED in W13M-2F (peer snapshot merging removed; never reuse these ids):
  // seq-snapshot-load, seq-load-keeps-local, seq-load-needs-origin, seq-remove-writes-tombstone,
  // seq-stale-snapshot-never-revives, seq-peer-release-honoured, seq-loaded-not-reexported, seq-two-origins, seq-peer-clock-ahead
  { id: "seq-ttl-not-a-number", opts: { maxTtlSeconds: 600, defaultTtlSeconds: 60 }, steps: [
    { at: 0, op: "add", args: [A, "500"] }, { at: 0, op: "add", args: [B, true] }, { at: 0, op: "add", args: [C, null] },
    { at: 59_999, op: "has", args: [A] }, { at: 60_000, op: "has", args: [A] }, { at: 60_000, op: "has", args: [B] }, { at: 60_000, op: "has", args: [C] }] },
  { id: "seq-expires-at", opts: { maxTtlSeconds: 600 }, steps: [
    { at: 0, op: "add", args: [A, 999_999] }, { at: 0, op: "expiresAt", args: [A] }, { at: 0, op: "expiresAt", args: [B] }, { at: 600_000, op: "expiresAt", args: [A] }] },
  // W13M-2F: snapshot/load is THIS process's restart cache (own origin only, merge, generation, tombstones for maxTtl)
  { id: "seq-load-own-origin-only", opts: {}, steps: [
    { at: 0, op: "load", args: [{ format: FMT, origin: PEER, generation: 1, entries: [{ token: A, expires: T0 + 5000, at: T0 }] }] }, { at: 0, op: "has", args: [A] },
    { at: 0, op: "load", args: [{ format: FMT, generation: 1, entries: [] }] }, { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 1, entries: [], removed: {} }] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, entries: [] }] }, { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 1.5, entries: [] }] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 1, entries: [{ token: A, expires: T0 + 5000, at: T0 }] }] }, { at: 0, op: "has", args: [A] }] },
  { id: "seq-remove-tombstone-max-ttl", opts: { maxTtlSeconds: 600, defaultTtlSeconds: 300 }, steps: [
    { at: 0, op: "add", args: [A] }, { at: 1000, op: "remove", args: [A] }, { at: 1000, op: "remove", args: [B] }, { at: 1000, op: "remove", args: ["raw"] },
    { at: 1000, op: "snapshot", args: [] }, { at: 300_000, op: "snapshot", args: [] }, { at: 600_999, op: "snapshot", args: [] }, { at: 601_000, op: "snapshot", args: [] }] },
  { id: "seq-restart-roundtrip", opts: { maxTtlSeconds: 3600 }, steps: [
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 4, entries: [{ token: A, expires: T0 + 60_000, at: T0 - 1000 }, { token: "bad", expires: T0 + 60_000, at: T0 }, { token: D, expires: T0 + 9e9, at: T0 - 5 }],
      removed: [{ token: B, at: T0 - 500, until: T0 + 600_000 }], orderAt: S0 - 10, orders: [{ token: C, expires: T0 + 60_000 }] }] },
    { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "has", args: [C] }, { at: 3_599_999, op: "has", args: [D] }, { at: 3_600_000, op: "has", args: [D] },
    { at: 1000, op: "snapshot", args: [] }] },
  { id: "seq-older-generation-refused", opts: {}, steps: [
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 5, entries: [] }] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 4, entries: [{ token: A, expires: T0 + 60_000, at: T0 }] }] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 5, entries: [{ token: A, expires: T0 + 60_000, at: T0 }] }] }, { at: 0, op: "has", args: [A] },
    { at: 0, op: "snapshot", args: [] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 6, entries: [{ token: B, expires: T0 + 60_000, at: T0 }] }] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 7, entries: [{ token: B, expires: T0 + 60_000, at: T0 }] }] }, { at: 0, op: "has", args: [B] }] },
  { id: "seq-add-then-load-after-restart", opts: {}, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "add", args: [C] },
    { at: 1000, op: "load", args: [{ format: FMT, origin: OWN, generation: 9, entries: [{ token: B, expires: T0 + 60_000, at: T0 - 9000 }] }] },
    { at: 1000, op: "has", args: [A] }, { at: 1000, op: "has", args: [B] }, { at: 1000, op: "has", args: [C] }] },
  { id: "seq-empty-cache-erases-nothing", opts: { orgId: "org-test-1", orderKey: "test-order-key-not-a-secret-0001" }, steps: [
    { at: 0, op: "add", args: [A] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 1, entries: [], removed: [], orderAt: null, orders: [] }] }, { at: 0, op: "has", args: [A] },
    { at: 0, op: "load", args: [{ format: FMT, origin: OWN, generation: 2, entries: [], orderAt: S0 + 301, orders: [{ token: B, expires: T0 + 60_000 }] }] }, { at: 0, op: "has", args: [B] }] },
  { id: "seq-cache-release-never-revived", opts: { maxTtlSeconds: 3600 }, steps: [
    { at: 0, op: "add", args: [A] }, { at: 1000, op: "remove", args: [A] }, { at: 1000, op: "add", args: [A, 600] }, { at: 1000, op: "expiresAt", args: [A] },
    { at: 2000, op: "load", args: [{ format: FMT, origin: OWN, generation: 1, entries: [{ token: A, expires: T0 + 3_000_000, at: T0 }], removed: [{ token: A, at: T0 + 1000, until: T0 + 3_601_000 }] }] },
    { at: 2000, op: "has", args: [A] }, { at: 2000, op: "expiresAt", args: [A] }, { at: 2000, op: "snapshot", args: [] },
    { at: 3000, op: "remove", args: [A] }, { at: 4000, op: "load", args: [{ format: FMT, origin: OWN, generation: 3, entries: [{ token: A, expires: T0 + 3_000_000, at: T0 + 2999 }] }] }, { at: 4000, op: "has", args: [A] }] },
  { id: "seq-remove-then-load-order", opts: { maxTtlSeconds: 3600 }, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "add", args: [B] }, { at: 60_000, op: "remove", args: [A] }, { at: 60_000, op: "remove", args: [C] },
    { at: 60_000, op: "load", args: [{ format: FMT, origin: OWN, generation: 1, entries: [], orderAt: S0, orders: [{ token: A, expires: T0 + 600_000 }, { token: B, expires: T0 + 600_000 }, { token: C, expires: T0 + 600_000 }] }] },
    { at: 60_000, op: "has", args: [A] }, { at: 60_000, op: "has", args: [B] }, { at: 60_000, op: "has", args: [C] }] },
  { id: "seq-cache-future-at", opts: {}, steps: [
    { at: 0, op: "add", args: [A] },
    { at: 1000, op: "load", args: [{ format: FMT, origin: OWN, generation: 3, entries: [{ token: C, expires: T0 + 600_000, at: T0 + 301_001 }, { token: D, expires: T0 + 600_000, at: T0 + 301_000 }],
      removed: [{ token: A, at: T0 + 200_000, until: T0 + 600_000 }, { token: B, at: T0 + 1000, until: T0 + 600_000 }] }] },
    { at: 1000, op: "has", args: [A] }, { at: 1000, op: "has", args: [C] }, { at: 1000, op: "has", args: [D] },
    { at: 1000, op: "snapshot", args: [] }] },
  { id: "seq-load-oversized-int", opts: {}, steps: [
    { at: 0, op: "loadJson", json: `{"format":"${FMT}","origin":"${OWN}","generation":1,"entries":[{"token":"${A}","expires":1${"0".repeat(400)},"at":${T0}},{"token":"${B}","expires":${T0 + 5000},"at":1${"0".repeat(400)}},{"token":"${C}","expires":${T0 + 5000},"at":${T0}}],"removed":[{"token":"${D}","at":${T0},"until":1${"0".repeat(400)}}]}` },
    { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "has", args: [C] },
    { at: 0, op: "loadJson", json: `{"format":"${FMT}","origin":"${OWN}","generation":1${"0".repeat(400)},"entries":[]}` },
    { at: 0, op: "loadJson", json: `{"format":"${FMT}","origin":"${OWN}","generation":2,"orderAt":1${"0".repeat(400)},"entries":[]}` }] },
];

const sign = (t, body, key = ORDER_KEY) => `t=${t},v1=${createHmac("sha256", key).update(`${t}.${body}`).digest("hex")}`;
const body = (o) => JSON.stringify(o);
const raw = (s) => s;
const good = body({ orgId: ORG, issuedAt: S0, identities: [{ token: A, ttlSeconds: 120 }, { token: "raw-user-id", ttlSeconds: 120 }, { token: B, ttlSeconds: 99_999_999 }] });
// signed-order sequences: { at, op: "order", body, header } and has checks; the list is built with ORG + ORDER_KEY
const ORDERS = [
  { id: "order-good", steps: [{ at: 0, op: "order", body: good, header: sign(S0, good) }, { at: 0, op: "has", args: [A] }, { at: 119_999, op: "has", args: [A] }, { at: 120_000, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "size", args: [] }] },
  { id: "order-bad-signature", steps: [{ at: 0, op: "order", body: good, header: sign(S0, good, "another-key-not-the-order-key") }, { at: 0, op: "has", args: [A] }] },
  { id: "order-body-changed", steps: [{ at: 0, op: "order", body: good.replace(A, C), header: sign(S0, good) }, { at: 0, op: "has", args: [C] }] },
  { id: "order-stale", steps: [{ at: 301_000, op: "order", body: good, header: sign(S0, good) }, { at: 301_000, op: "has", args: [A] }] },
  { id: "order-future", steps: [{ at: -301_000, op: "order", body: good, header: sign(S0, good) }] },
  { id: "order-wrong-org", steps: (() => { const b = body({ orgId: "other-org", issuedAt: S0, identities: [{ token: A }] }); return [{ at: 0, op: "order", body: b, header: sign(S0, b) }, { at: 0, op: "has", args: [A] }]; })() },
  { id: "order-issued-mismatch", steps: (() => { const b = body({ orgId: ORG, issuedAt: S0 - 1, identities: [{ token: A }] }); return [{ at: 0, op: "order", body: b, header: sign(S0, b) }]; })() },
  { id: "order-replay", steps: [{ at: 0, op: "order", body: good, header: sign(S0, good) }, { at: 1000, op: "order", body: good, header: sign(S0, good) }] },
  { id: "order-empty-clears-console-only", steps: (() => { const e = body({ orgId: ORG, issuedAt: S0 + 1, identities: [] }); return [
    { at: 0, op: "add", args: [C] }, { at: 0, op: "order", body: good, header: sign(S0, good) }, { at: 1000, op: "order", body: e, header: sign(S0 + 1, e) },
    { at: 1000, op: "has", args: [A] }, { at: 1000, op: "has", args: [C] }]; })() },
  { id: "order-bad-header", steps: [{ at: 0, op: "order", body: good, header: "v1=00" }, { at: 0, op: "order", body: good, header: `t=${S0},v1=${"0".repeat(63)}` }] },
  { id: "order-not-json", steps: [{ at: 0, op: "order", body: "{not json", header: sign(S0, "{not json") }] },
  // W13M-2 hardening: ports must not accept what JavaScript refuses (or the reverse)
  { id: "order-unicode-digits", steps: [{ at: 0, op: "order", body: good, header: sign(String(S0).replace(/[0-9]/g, (d) => String.fromCharCode(0x0660 + Number(d))), good) }] },
  { id: "order-header-trailing-newline", steps: [{ at: 0, op: "order", body: good, header: sign(S0, good) + "\n" }, { at: 0, op: "has", args: [A] }] },
  { id: "order-issued-true", steps: (() => { const b = raw(`{"orgId":"${ORG}","issuedAt":true,"identities":[]}`); return [{ at: 0, op: "order", body: b, header: sign(S0, b) }]; })() },
  { id: "order-issued-string", steps: (() => { const b = body({ orgId: ORG, issuedAt: String(S0), identities: [] }); return [{ at: 0, op: "order", body: b, header: sign(S0, b) }]; })() },
  { id: "order-issued-float-literal", steps: (() => { const b = raw(`{"orgId":"${ORG}","issuedAt":${S0}.0,"identities":[{"token":"${A}"}]}`); return [{ at: 0, op: "order", body: b, header: sign(S0, b) }, { at: 0, op: "has", args: [A] }]; })() },
  { id: "order-ttl-not-a-number", steps: (() => { const b = body({ orgId: ORG, issuedAt: S0, identities: [{ token: A, ttlSeconds: "120" }, { token: B, ttlSeconds: true }] }); return [
    { at: 0, op: "order", body: b, header: sign(S0, b) }, { at: 3_599_999, op: "has", args: [A] }, { at: 3_600_000, op: "has", args: [A] }, { at: 3_600_000, op: "has", args: [B] }]; })() },
  // W13M-2F (AUTO-SEC 10): a ttl too large for a double is Infinity in JavaScript = not a number = the default ttl
  { id: "order-oversized-int-ttl", steps: (() => { const b = raw(`{"orgId":"${ORG}","issuedAt":${S0},"identities":[{"token":"${A}","ttlSeconds":1${"0".repeat(400)}}]}`); return [
    { at: 0, op: "order", body: b, header: sign(S0, b) }, { at: 3_599_999, op: "has", args: [A] }, { at: 3_600_000, op: "has", args: [A] }]; })() },
  { id: "order-over-a-release", steps: [{ at: 0, op: "add", args: [A] }, { at: 0, op: "remove", args: [A] }, { at: 0, op: "order", body: good, header: sign(S0, good) }, { at: 0, op: "has", args: [A] }] },
];

// W13M-3d (dispatcher decision 29 Dec 07:16, AUTO-SEC-W13M 15): a local add never evicts a live console-order entry.
// With the list full of console-ordered tokens the new local catch is refused (false); local-only entries still make
// room for each other (seq-cap-evicts-soonest keeps its meaning) and a console order still makes room over local ones.
{
  const o = body({ orgId: ORG, issuedAt: S0, identities: [{ token: A, ttlSeconds: 50 }, { token: B, ttlSeconds: 600 }] });
  SEQUENCES.push({ id: "seq-local-full-keeps-orders", opts: { maxEntries: 2, maxTtlSeconds: 3600, orgId: ORG, orderKey: ORDER_KEY }, steps: [
    { at: 0, op: "add", args: [D, 100] }, { at: 0, op: "order", body: o, header: sign(S0, o) }, { at: 0, op: "has", args: [D] },
    { at: 0, op: "add", args: [C, 3000] }, { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "has", args: [C] }, { at: 0, op: "size", args: [] },
    { at: 0, op: "add", args: [A, 3000] }, { at: 50_000, op: "has", args: [A] }, { at: 50_000, op: "add", args: [C, 3000] }, { at: 50_000, op: "has", args: [C] },
    { at: 50_000, op: "add", args: [D, 100] }, { at: 50_000, op: "has", args: [B] }, { at: 50_000, op: "size", args: [] }] });
}

// W13M-3d (AVAD 0.2 §4.4 "a cap on entries per order"): an order longer than maxEntries applies only the first maxEntries
{
  const o = body({ orgId: ORG, issuedAt: S0, identities: [{ token: A, ttlSeconds: 600 }, { token: B, ttlSeconds: 600 }, { token: C, ttlSeconds: 600 }] });
  SEQUENCES.push({ id: "seq-order-entry-cap", opts: { maxEntries: 2, maxTtlSeconds: 3600, orgId: ORG, orderKey: ORDER_KEY }, steps: [
    { at: 0, op: "order", body: o, header: sign(S0, o) }, { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 0, op: "has", args: [C] }, { at: 0, op: "size", args: [] }] });
}

// REVIEW-XD-PR130 (AUTO-SEC-W13M 18): `applied` counts the distinct tokens actually on the list; a token listed twice
// counts once and keeps the longer ttl
{
  const o = body({ orgId: ORG, issuedAt: S0, identities: [{ token: A, ttlSeconds: 60 }, { token: A, ttlSeconds: 600 }, { token: B, ttlSeconds: 60 }] });
  ORDERS.push({ id: "order-duplicate-token", steps: [{ at: 0, op: "order", body: o, header: sign(S0, o) }, { at: 0, op: "size", args: [] },
    { at: 60_000, op: "has", args: [A] }, { at: 60_000, op: "has", args: [B] }, { at: 600_000, op: "has", args: [A] }] });
}

// response events -> AVAD (class response); opts.id pins the event id
const RESPONSES = {
  "resp-session-kill": { ev: { type: "response", action: "session_kill", ruleId: null, ref: null, method: "GET", path: "/admin-old?x=1", ip: "203.0.113.5", userAgent: "agent/2", timestamp: T0, identity: { kind: "session", hash: D, hash_key_id: "k2026-12" } }, opts: { id: ID(101) } },
  "resp-key-rotate": { ev: { type: "response", action: "key_rotate", ruleId: null, ref: null, method: "post", path: "/v1/charges", timestamp: T0 + 1 }, opts: { id: ID(102) } },
  "resp-quarantine-expires": { ev: { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/x;jsessionid=1", timestamp: T0 + 2, expires: T0 + 3_600_000, identity: { kind: "user", hash: A, hash_key_id: "k1" } }, opts: { id: ID(103) } },
  "resp-component-isolate": { ev: { type: "response", action: "component_isolate", ruleId: null, ref: null, method: "GET", path: "/", timestamp: T0 + 3 }, opts: { id: ID(104) } },
  "resp-unknown-action": { ev: { type: "response", action: "Wipe-Disk!", ruleId: null, ref: null, method: "GET", path: "/", timestamp: T0 + 4 }, opts: { id: ID(105) } },
};

async function runSteps(list, clock, steps) {
  const out = [];
  for (const s of steps) {
    clock.t = T0 + s.at;
    let result;
    if (s.op === "add") result = list.add(...s.args);
    else if (s.op === "has") result = list.has(...s.args);
    else if (s.op === "remove") result = list.remove(...s.args);
    else if (s.op === "size") result = list.size;
    else if (s.op === "snapshot") result = list.snapshot();
    else if (s.op === "expiresAt") result = list.expiresAt(...s.args);
    else if (s.op === "load") { try { result = list.load(...s.args); } catch { result = "throws"; } }
    else if (s.op === "loadJson") { try { result = list.load(JSON.parse(s.json)); } catch { result = "throws"; } }
    else if (s.op === "order") result = await list.applySignedOrder(s.body, s.header);
    out.push({ ...s, expect: result });
  }
  return out;
}

export async function buildCases() {
  const sequences = [];
  for (const q of SEQUENCES) {
    const clock = { t: T0 };
    const opts = { originId: "list-under-test", ...q.opts };
    const list = createIdentityList({ ...opts, now: () => clock.t });
    sequences.push({ id: q.id, options: opts, steps: await runSteps(list, clock, q.steps) });
  }
  const orders = [];
  for (const q of ORDERS) {
    const clock = { t: T0 };
    const opts = { originId: "list-under-test", orgId: ORG, orderKey: ORDER_KEY, maxTtlSeconds: 86_400 };
    const list = createIdentityList({ ...opts, now: () => clock.t });
    orders.push({ id: q.id, options: opts, steps: await runSteps(list, clock, q.steps) });
  }
  const responses = Object.entries(RESPONSES).map(([id, { ev, opts }]) => ({ id, event: ev, opts, avad: toAvad(ev, opts) }));
  return {
    formatVersion: 1,
    about: "Generated by scripts/gen-avad-l2-l3-cases.mjs from identity-list.js and avad.js. Clock: start = startMs; each step's `at` is ms after it. Order sequences build the list with `options` (orgId, orderKey: a TEST key, never a real one).",
    format: IDENTITY_LIST_FORMAT,
    startMs: T0,
    tokens: TOKENS.map((t) => ({ token: t, accepted: isIdentityToken(t) })),
    sequences,
    orders,
    responses,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const text = JSON.stringify(await buildCases(), null, 2) + "\n";
  const path = new URL(L2L3_CASES_PATH, root);
  if (process.argv.includes("--check")) {
    const now = readFileSync(path, "utf8");
    if (now !== text) { console.error(`${L2L3_CASES_PATH} is out of date: run node scripts/gen-avad-l2-l3-cases.mjs`); process.exit(1); }
    console.log(`${L2L3_CASES_PATH} up to date`);
  } else { writeFileSync(path, text); console.log(`wrote ${L2L3_CASES_PATH}`); }
}
