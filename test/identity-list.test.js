// Row 55 (one identity list across guards) + AVAD 0.2 §6 identity_quarantine / response events. The shared list is
// replayed from conformance/avad-l2-l3-cases.json (every port replays the same file); the guard tests here prove the
// list is OFF by default, that a quarantine needs a near-certain trigger, block mode and the same browser checks evict
// uses, and that the guard fails open on a broken list. The cross-guard test with the front door is
// front/test/identity-cross-guard.test.js.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import { createLiveGuard, createDecoyGuard, canarySha256, createIdentityList, toAvad } from "../index.js";
import { buildCases, L2L3_CASES_PATH } from "../scripts/gen-avad-l2-l3-cases.mjs";

const KEY = "id-key-for-tests";
const hash = (v) => createHmac("sha256", KEY).update(v).digest("hex");
const eventIdentity = (info) => { const s = info.headers["x-session"]; return s ? { kind: "session", hash: hash(s), hash_key_id: "k1" } : null; };
const identityOf = (info) => { const s = info.headers["x-session"]; return s ? hash(s) : null; };
const SCRIPT = { "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" };

test("the shared vectors are what identity-list.js and avad.js produce (generator --check)", async () => {
  const want = JSON.stringify(await buildCases(), null, 2) + "\n";
  assert.equal(readFileSync(new URL(`../${L2L3_CASES_PATH}`, import.meta.url), "utf8"), want);
});

test("response events map to AVAD class response with action.taken and action.mode", async () => {
  const c = JSON.parse(readFileSync(new URL(`../${L2L3_CASES_PATH}`, import.meta.url), "utf8"));
  for (const r of c.responses) assert.deepEqual(toAvad(r.event, r.opts), r.avad, r.id);
  const kill = c.responses.find((r) => r.id === "resp-session-kill").avad;
  assert.equal(kill.class, "response"); assert.equal(kill.signal, "response.session_kill");
  assert.deepEqual(kill.action, { taken: "session_kill", mode: "auto" });
  assert.equal(c.responses.find((r) => r.id === "resp-unknown-action").avad.class, "context");
});

async function setup({ quarantine = true, mode = "block", list } = {}) {
  const canary = "ck_test_canary_value_123";
  const decoys = createDecoyGuard({ routes: [{ decoyId: "old-admin", path: "/admin-old" }], canaries: [{ decoyId: "key", sha256: await canarySha256(canary) }] });
  const ids = list ?? createIdentityList();
  const events = [];
  const g = createLiveGuard({ mode, decoys, identityList: ids, identityOf, eventIdentity, ...(quarantine ? { quarantine } : {}), onEvent: (e) => events.push(e), hints: false });
  return { g, ids, events, canary };
}

test("off by default: no quarantine option = a decoy hit puts nothing on the list", async () => {
  const { g, ids } = await setup({ quarantine: false });
  const d = await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "s-A", ...SCRIPT }, ip: "198.51.100.1" });
  assert.equal(d.respond.status, 404);
  assert.equal(ids.size, 0);
});

test("a decoy route touched by a same-origin script quarantines that identity; another identity on the same IP passes", async () => {
  const { g, ids, events } = await setup();
  await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "s-A", ...SCRIPT }, ip: "198.51.100.1" });
  assert.equal(ids.has(hash("s-A")), true);
  const resp = events.find((e) => e.type === "response");
  assert.equal(resp.action, "identity_quarantine");
  assert.equal(resp.identity.hash, hash("s-A"));
  assert.equal(toAvad(resp).signal, "response.identity_quarantine");
  // a fresh guard sharing the list (another process would load a snapshot): A refused, B on the same IP passes (§3.3)
  const g2 = createLiveGuard({ mode: "block", identityList: ids, identityOf, hints: false });
  assert.equal((await g2.decide({ method: "GET", url: "/home", headers: { "x-session": "s-A" }, ip: "198.51.100.1" })).respond?.status, 403);
  assert.equal((await g2.decide({ method: "GET", url: "/home", headers: { "x-session": "s-B" }, ip: "198.51.100.1" })).respond, null);
});

test("a cross-site navigation to a decoy route never quarantines the victim", async () => {
  const { g, ids } = await setup();
  await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "victim", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", cookie: "sid=1" }, ip: "198.51.100.2" });
  assert.equal(ids.size, 0);
});

test("a canary from a server-side client quarantines; observe mode never does", async () => {
  const { g, ids, canary } = await setup();
  await g.decide({ method: "GET", url: "/v1/x", headers: { "x-session": "bot", authorization: `Bearer ${canary}` }, ip: "198.51.100.3" });
  assert.equal(ids.has(hash("bot")), true);
  const o = await setup({ mode: "observe" });
  await o.g.decide({ method: "GET", url: "/v1/x", headers: { "x-session": "bot", authorization: `Bearer ${o.canary}` }, ip: "198.51.100.3" });
  assert.equal(o.ids.size, 0);
});

test("misconfiguration is refused loudly at build time", () => {
  assert.throws(() => createLiveGuard({ identityList: {} }), /identityList/);
  assert.throws(() => createLiveGuard({ quarantine: true }), /identityList/);
  assert.throws(() => createLiveGuard({ quarantine: true, identityList: createIdentityList() }), /eventIdentity/);
});

test("a throwing list fails open (request passes, onError told)", async () => {
  const errs = [];
  const bad = { has() { throw new Error("list down"); } };
  const g = createLiveGuard({ mode: "block", identityList: bad, identityOf, onError: (e) => errs.push(e), hints: false });
  assert.equal((await g.decide({ method: "GET", url: "/home", headers: { "x-session": "s" }, ip: "198.51.100.4" })).respond, null);
  assert.equal(errs.length, 1);
});

test("contain actions are told as response events (owner alert on every action)", async () => {
  const canary = "ck_test_canary_value_456";
  const decoys = createDecoyGuard({ canaries: [{ decoyId: "key", sha256: await canarySha256(canary) }] });
  const events = [], rotated = [], evicted = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys, eventIdentity, onEvent: (e) => events.push(e), hints: false,
    trap: { keys: { key: "stripe-live" }, identify: (r) => ({ userId: null, sessionId: r.headers["x-session"] ?? null }), onRotate: (k) => { rotated.push(k); }, onEvict: (id) => { evicted.push(id.sessionId); } } });
  const d = await g.decide({ method: "GET", url: "/v1/x", headers: { "x-session": "s-A", authorization: `Bearer ${canary}` }, ip: "198.51.100.5" });
  await Promise.all(d.tasks);
  assert.deepEqual(rotated, ["stripe-live"]); assert.deepEqual(evicted, ["s-A"]);
  const taken = events.filter((e) => e.type === "response").map((e) => e.action).sort();
  assert.deepEqual(taken, ["key_rotate", "session_kill"]);
  for (const e of events.filter((x) => x.type === "response")) { const a = toAvad(e); assert.equal(a.class, "response"); assert.equal(a.identity.hash, hash("s-A")); }
});
