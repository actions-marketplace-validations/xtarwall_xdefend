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
// the quarantine hook: the keyed hash of the (server-verified) session credential, never a client-nameable id
const quarantineIdentity = eventIdentity;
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

async function setup({ quarantine = true, mode = "block", list, extra = {} } = {}) {
  const canary = "ck_test_canary_value_123";
  const decoys = createDecoyGuard({ routes: [{ decoyId: "old-admin", path: "/admin-old" }], canaries: [{ decoyId: "key", sha256: await canarySha256(canary) }] });
  const ids = list ?? createIdentityList();
  const events = [];
  const g = createLiveGuard({ mode, decoys, identityList: ids, identityOf, eventIdentity, ...(quarantine ? { quarantine, quarantineIdentity } : {}), onEvent: (e) => events.push(e), hints: false, ...extra });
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
  // a fresh guard sharing the same list object (another process gets it from your console's signed order): A refused, B on the same IP passes (§3.3)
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
  assert.throws(() => createLiveGuard({ quarantine: true, identityList: createIdentityList() }), /quarantineIdentity/);
  // eventIdentity alone never quarantines (it may hash a client-sent id for telemetry): refused at build time
  assert.throws(() => createLiveGuard({ quarantine: true, identityList: createIdentityList(), eventIdentity }), /quarantineIdentity/);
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
  // AUTO-SEC-W13M 22: rotate and evict used no keyed identity (evict keys on identify()'s raw ids, never sent), so their
  // response events carry none; eventIdentity's telemetry hash (maybe client-named) is never put on a response event
  for (const e of events.filter((x) => x.type === "response")) { const a = toAvad(e); assert.equal(a.class, "response"); assert.equal("identity" in e, false); assert.equal(a.identity, undefined); }
});

test("AUTO-SEC 22: response events carry only the verified identity the action used, never eventIdentity's", async () => {
  const decoys = createDecoyGuard({ routes: [{ decoyId: "old-admin", path: "/admin-old" }] });
  const ids = createIdentityList();
  const events = [], isolated = [], evicted = [];
  const named = () => ({ kind: "user", hash: "e".repeat(64), hash_key_id: "k1" });      // telemetry, client-nameable
  const verified = () => ({ kind: "session", hash: "f".repeat(64), hash_key_id: "k1" }); // the quarantine hook
  const g = createLiveGuard({ mode: "block", contain: true, decoys, identityList: ids, eventIdentity: named, quarantine: true, quarantineIdentity: verified, onEvent: (e) => events.push(e), hints: false,
    trap: { components: { "old-admin": "admin-panel" }, isolateOnRoute: ["old-admin"], identify: (r) => ({ userId: null, sessionId: r.headers["x-session"] ?? null }), onIsolate: (c) => { isolated.push(c); }, onEvict: (id) => { evicted.push(id.sessionId); } } });
  const d = await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "s-B", ...SCRIPT }, ip: "198.51.100.13" });
  await Promise.all(d.tasks || []);
  assert.deepEqual(isolated, ["admin-panel"]); assert.deepEqual(evicted, ["s-B"]);
  const resp = events.filter((e) => e.type === "response");
  assert.deepEqual(resp.map((e) => e.action).sort(), ["component_isolate", "identity_quarantine", "session_kill"]);
  for (const e of resp) {
    if (e.action === "identity_quarantine") assert.equal(e.identity.hash, "f".repeat(64));
    else assert.equal("identity" in e, false, `${e.action} carries no identity`);
  }
  // the non-response events keep the opt-in telemetry identity
  assert.equal(events.find((e) => e.type === "decoy_hit").identity.hash, "e".repeat(64));
});

// ---- W13M-2: AUTO-SEC-W13M 1-3 and the three LOWs ----

test("AUTO-SEC 1: local observe + a console that switches to block never quarantines (told once at build)", async () => {
  const errs = [];
  let sink = null;
  const rep = { attach: (x) => { sink = x; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  const { g, ids } = await setup({ mode: "observe", extra: { reporter: rep, onError: (e) => errs.push(e) } });
  assert.match(String(errs[0]?.message), /quarantine is configured but off/);
  sink.apply({ mode: "block" });
  assert.equal(g.mode(), "block");
  await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "s-A", ...SCRIPT }, ip: "198.51.100.10" });
  assert.equal(ids.size, 0);
  // allowBlock: false is off too
  const e2 = [];
  await setup({ extra: { allowBlock: false, onError: (e) => e2.push(e) } });
  assert.match(String(e2[0]?.message), /quarantine is configured but off/);
});

test("AUTO-SEC 2: the list gets quarantineIdentity's verified hash, never eventIdentity's client-named id", async () => {
  const decoys = createDecoyGuard({ routes: [{ decoyId: "old-admin", path: "/admin-old" }] });
  const ids = createIdentityList();
  const events = [];
  const named = (info) => ({ kind: "user", hash: hash(`user:${info.headers["x-user"]}`), hash_key_id: "k1" });  // client-sent
  const verified = (info) => ({ kind: "session", hash: hash(`sess:${info.headers["x-session"]}`), hash_key_id: "k1" });
  const g = createLiveGuard({ mode: "block", decoys, identityList: ids, eventIdentity: named, quarantine: true, quarantineIdentity: verified, onEvent: (e) => events.push(e), hints: false });
  await g.decide({ method: "GET", url: "/admin-old", headers: { "x-user": "victim", "x-session": "attacker", ...SCRIPT }, ip: "198.51.100.11" });
  assert.equal(ids.has(hash("user:victim")), false, "the named victim is never listed");
  assert.equal(ids.has(hash("sess:attacker")), true);
  const resp = events.find((e) => e.type === "response" && e.action === "identity_quarantine");
  assert.equal(resp.identity.hash, hash("sess:attacker"), "the event names the exact token put on the list");
  // a malformed or async answer quarantines nothing (onError told)
  const errs = [];
  const g2 = createLiveGuard({ mode: "block", decoys, identityList: ids, quarantine: true, quarantineIdentity: () => hash("x"), onError: (e) => errs.push(e), hints: false });
  await g2.decide({ method: "GET", url: "/admin-old", headers: { ...SCRIPT }, ip: "198.51.100.12" });
  assert.equal(ids.has(hash("x")), false);
  assert.match(String(errs.at(-1)?.message), /quarantineIdentity must return/);
});

const T = (c) => c.repeat(64);
function clockList(opts = {}) { const clock = { t: 1_767_000_000_000 }; const l = createIdentityList({ ...opts, now: () => clock.t }); return { l, clock }; }

test("W13M-2F: snapshot/load is a LOCAL restart cache: another origin is refused, the same originId restores after a restart", () => {
  const { l: a } = clockList({ originId: "proc-a" });
  const { l: b } = clockList({ originId: "proc-b" });
  a.add(T("a"));
  assert.throws(() => b.load(a.snapshot()), /own snapshot/, "peer snapshots are never merged");
  assert.equal(b.has(T("a")), false);
  a.add(T("b")); a.remove(T("b"));
  const saved = JSON.parse(JSON.stringify(a.snapshot()));
  const { l: a2 } = clockList({ originId: "proc-a" });           // the same worker after a restart
  a2.add(T("c"));                                                 // caught while booting, before the restore
  assert.equal(a2.load(saved), 1);
  assert.equal(a2.has(T("a")), true); assert.equal(a2.has(T("b")), false); assert.equal(a2.has(T("c")), true);
  assert.deepEqual(a2.snapshot().removed.map((r) => r.token), [T("b")], "the restored release is kept");
  assert.throws(() => a2.load(saved), /not newer/, "each copy is taken at most once");
});

test("AUTO-SEC 4-7: tombstones last maxTtlSeconds, re-adds are stamped after them, an older copy never undoes a release", () => {
  const { l, clock } = clockList({ originId: "w1", maxTtlSeconds: 600, defaultTtlSeconds: 60 });
  l.add(T("a"));
  const old = JSON.parse(JSON.stringify(l.snapshot()));            // generation 1, A caught at t0
  clock.t += 1000; l.remove(T("a"));
  assert.equal(l.snapshot().removed[0].until, clock.t + 600_000, "4: held for maxTtlSeconds, not the removed entry's ttl");
  assert.throws(() => l.load(old), /not newer/, "6: an older copy is refused");
  l.add(T("a"));                                                   // 7: a new catch in the same ms as the release
  const s = l.snapshot();
  assert.equal(s.removed.length, 1, "7: add keeps the tombstone");
  assert.ok(s.entries[0].at > s.removed[0].at, "7: the re-add is stamped strictly after the release");
  const { l: r } = clockList({ originId: "w1", maxTtlSeconds: 600 });
  r.load(old);                                                     // restart: the stale copy first ...
  r.load(s);                                                       // ... then the newer one
  assert.equal(r.has(T("a")), true, "the re-add survives its own release");
  clock.t += 1000;
  const { l: f, clock: cf } = clockList({ originId: "w2" });        // 5: a release dated after now is skipped
  f.add(T("d"));                                                   // caught after the restart, before the restore
  cf.t += 1000;
  f.load({ format: "xdefend-identity-list/1", origin: "w2", generation: 3, entries: [], removed: [{ token: T("d"), at: cf.t + 200_000, until: cf.t + 500_000 }] });
  assert.equal(f.has(T("d")), true, "5: a future-dated release never removes a later catch");
  assert.deepEqual(f.snapshot().removed, [], "5: and it is not kept to bite on a later reload");
});

test("W13M-2F: a signed console order is the cross-guard path; orders survive a restart with their sequence; applied over a tombstone", async () => {
  const key = "order-key-for-tests-0001", org = "org-t";
  const { l: c, clock } = clockList({ originId: "me", orgId: org, orderKey: key });
  const sign = (ts, body) => `t=${ts},v1=${createHmac("sha256", key).update(`${ts}.${body}`).digest("hex")}`;
  c.add(T("3")); c.remove(T("3"));
  const ts = Math.floor(clock.t / 1000), body = JSON.stringify({ orgId: org, issuedAt: ts, identities: [{ token: T("3"), ttlSeconds: 60 }] });
  assert.deepEqual(await c.applySignedOrder(body, sign(ts, body)), { ok: true, applied: 1 });
  assert.equal(c.has(T("3")), true, "the console's word stands over a local release");
  const saved = c.snapshot();
  assert.equal(saved.orderAt, ts);
  const { l: c2 } = clockList({ originId: "me", orgId: org, orderKey: key });
  c2.load(saved);
  assert.equal(c2.has(T("3")), true);
  assert.deepEqual(await c2.applySignedOrder(body, sign(ts, body)), { ok: false, reason: "replay" }, "the sequence survives the restart");
});

test("LOW: a response event goes out only after the hook succeeded (failed or timed-out hook: none)", async () => {
  const canary = "ck_test_canary_value_789";
  const decoys = createDecoyGuard({ canaries: [{ decoyId: "key", sha256: await canarySha256(canary) }] });
  for (const [label, onRotate] of [["throws", () => { throw new Error("rotate down"); }], ["rejects", async () => { throw new Error("no"); }], ["times out", () => new Promise(() => {})]]) {
    const events = [];
    const g = createLiveGuard({ mode: "block", contain: true, decoys, onEvent: (e) => events.push(e), onError: () => {}, hints: false,
      trap: { keys: { key: "stripe-live" }, onRotate, hookTimeoutMs: 20 } });
    const d = await g.decide({ method: "GET", url: "/v1/x", headers: { authorization: `Bearer ${canary}` }, ip: "198.51.100.20" });
    // the hook timer is unref'd (a stalled hook never holds the process open): keep this test's loop alive meanwhile
    const keep = setTimeout(() => {}, 5000);
    try { await Promise.all(d.tasks); } finally { clearTimeout(keep); }
    assert.equal(events.filter((e) => e.type === "response").length, 0, label);
  }
});

test("LOW: the quarantine event's expires is what the list really keeps (capped at its maxTtlSeconds)", async () => {
  const list = createIdentityList({ maxTtlSeconds: 600 });
  const { g, events } = await setup({ quarantine: { seconds: 86_400 }, list });
  const t0 = Date.now();
  await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "s-A", ...SCRIPT }, ip: "198.51.100.21" });
  const resp = events.find((e) => e.action === "identity_quarantine");
  assert.ok(resp.expires <= Date.now() + 600_000 && resp.expires >= t0 + 599_000, String(resp.expires - t0));
  assert.equal(resp.expires, list.expiresAt(hash("s-A")));
});

test("LOW: a honey read by a same-origin script quarantines that identity (block mode only)", async () => {
  const decoys = createDecoyGuard({ records: [{ decoyId: "honey-user", ref: "user:9999" }] });
  const ids = createIdentityList();
  const g = createLiveGuard({ mode: "block", decoys, identityList: ids, quarantine: true, quarantineIdentity, hints: false });
  const r = g.honeyRead("user:9999", { method: "GET", url: "/api/users/9999", headers: { "x-session": "reader", ...SCRIPT } }, { ip: "198.51.100.22" });
  assert.equal(r.decoyId, "honey-user");
  assert.equal(ids.has(hash("reader")), true);
  const ids2 = createIdentityList();
  const o = createLiveGuard({ mode: "observe", decoys, identityList: ids2, quarantine: true, quarantineIdentity, onError: () => {}, hints: false });
  o.honeyRead("user:9999", { method: "GET", url: "/api/users/9999", headers: { "x-session": "reader", ...SCRIPT } }, { ip: "198.51.100.22" });
  assert.equal(ids2.size, 0);
});

// ---- W13M-3d: dispatcher decision 29 Dec 07:16 (AUTO-SEC-W13M 15): a local catch never evicts a console block ----

test("a flood of local catches never pushes out a console-ordered identity; the refused catch goes to onError", async () => {
  const key = "order-key-for-eviction-test-0001", org = "org-evict";
  let t = Date.now();
  const ids = createIdentityList({ maxEntries: 2, orgId: org, orderKey: key, now: () => t });
  const ts = Math.floor(t / 1000);
  const body = JSON.stringify({ orgId: org, issuedAt: ts, identities: [{ token: hash("c1"), ttlSeconds: 600 }, { token: hash("c2"), ttlSeconds: 600 }] });
  const sig = `t=${ts},v1=${createHmac("sha256", key).update(`${ts}.${body}`).digest("hex")}`;
  assert.deepEqual(await ids.applySignedOrder(body, sig), { ok: true, applied: 2 });
  const errs = [];
  const { g } = await setup({ list: ids, extra: { onError: (e) => errs.push(e) } });
  for (let i = 0; i < 20; i++) await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": `flood-${i}`, ...SCRIPT }, ip: "198.51.100.30" });
  assert.equal(ids.has(hash("c1")), true);
  assert.equal(ids.has(hash("c2")), true);
  assert.equal(ids.size, 2);
  assert.match(String(errs.find((e) => /full of console-ordered/.test(String(e.message)))?.message), /not quarantined/);
});

// REVIEW-XD-PR130 (AUTO-SEC-W13M 18): `applied` counts the distinct tokens actually on the list (as Ruby, PHP, Go, Rust)
test("a signed order listing a token twice reports it applied once", async () => {
  const key = "order-key-for-duplicate-test-0001", org = "org-dup";
  const t = Date.now();
  const ids = createIdentityList({ orgId: org, orderKey: key, now: () => t });
  const ts = Math.floor(t / 1000);
  const body = JSON.stringify({ orgId: org, issuedAt: ts, identities: [{ token: hash("d1"), ttlSeconds: 60 }, { token: hash("d1"), ttlSeconds: 600 }, { token: hash("d2"), ttlSeconds: 60 }] });
  const sig = `t=${ts},v1=${createHmac("sha256", key).update(`${ts}.${body}`).digest("hex")}`;
  assert.deepEqual(await ids.applySignedOrder(body, sig), { ok: true, applied: 2 });
  assert.equal(ids.size, 2);
});
