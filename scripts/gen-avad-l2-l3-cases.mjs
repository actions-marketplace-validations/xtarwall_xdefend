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

const TOKENS = [A, "A".repeat(64), "a".repeat(63), "a".repeat(65), "g".repeat(64), "", "user@example.com", " " + "a".repeat(63), "0123456789abcdef".repeat(4)];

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
  { id: "seq-snapshot-load", opts: { maxTtlSeconds: 3600 }, steps: [
    { at: 0, op: "load", args: [{ format: IDENTITY_LIST_FORMAT, entries: [{ token: A, expires: T0 + 1000 }, { token: "bad", expires: T0 + 9e9 }, { token: B, expires: T0 - 1 }, { token: C, expires: T0 + 9e9 }] }] },
    { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }, { at: 3_599_999, op: "has", args: [C] }, { at: 3_600_000, op: "has", args: [C] },
    { at: 0, op: "snapshot", args: [] }] },
  { id: "seq-load-bad-format-throws", opts: {}, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "load", args: [{ format: "other/1", entries: [] }] }, { at: 0, op: "has", args: [A] }] },
  { id: "seq-load-keeps-local", opts: {}, steps: [
    { at: 0, op: "add", args: [A] }, { at: 0, op: "load", args: [{ format: IDENTITY_LIST_FORMAT, entries: [{ token: B, expires: T0 + 5000 }] }] },
    { at: 0, op: "load", args: [{ format: IDENTITY_LIST_FORMAT, entries: [] }] }, { at: 0, op: "has", args: [A] }, { at: 0, op: "has", args: [B] }] },
];

const sign = (t, body, key = ORDER_KEY) => `t=${t},v1=${createHmac("sha256", key).update(`${t}.${body}`).digest("hex")}`;
const S0 = Math.floor(T0 / 1000);
const body = (o) => JSON.stringify(o);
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
];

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
    else if (s.op === "load") { try { result = list.load(...s.args); } catch { result = "throws"; } }
    else if (s.op === "order") result = await list.applySignedOrder(s.body, s.header);
    out.push({ ...s, expect: result });
  }
  return out;
}

export async function buildCases() {
  const sequences = [];
  for (const q of SEQUENCES) {
    const clock = { t: T0 };
    const list = createIdentityList({ ...q.opts, now: () => clock.t });
    sequences.push({ id: q.id, options: q.opts, steps: await runSteps(list, clock, q.steps) });
  }
  const orders = [];
  for (const q of ORDERS) {
    const clock = { t: T0 };
    const opts = { orgId: ORG, orderKey: ORDER_KEY, maxTtlSeconds: 86_400 };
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
