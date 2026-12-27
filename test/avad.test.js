// AVAD 0.2 (open agent-defence spec) level 1: the pure mapper (avad.js), its shared vectors and the spec's own §8 L1
// buyer test run through the real guard: "Touch the decoy route and present the canary. See two events with the right
// fields, a keyed hash and no secret."
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { createLiveGuard, createDecoyGuard, canarySha256, toAvad, avadInert, avadIdentity, hashIdentity, AVAD_SPEC } from "../index.js";

const CASES = JSON.parse(readFileSync(new URL("../conformance/avad-cases.json", import.meta.url), "utf8"));
const UUID4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const RFC3339_MS_Z = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SIGNALS = new Set(["decoy.route_touched", "decoy.canary_used", "decoy.honey_read", "decoy.marker_in_response", "authz.owner_scope_miss",
  "rate.retry_burst", "agent.tool_cadence", "agent.self_declared", "rule.signature_match", "credential.reuse_pattern"]);

test("conformance/avad-cases.json is what avad.js produces (regenerate with node scripts/gen-avad-cases.mjs)", () => {
  execFileSync(process.execPath, [new URL("../scripts/gen-avad-cases.mjs", import.meta.url).pathname, "--check"], { stdio: "pipe" });
});

test("every vector replays: toAvad, avadInert, avadIdentity", async () => {
  for (const [name, c] of Object.entries(CASES.events)) assert.deepEqual(toAvad(c.ev, c.opts), c.avad, name);
  for (const v of CASES.inert) assert.equal(avadInert(v.input, v.cap), v.out, JSON.stringify(v.input));
  const i = CASES.identity;
  assert.deepEqual(await avadIdentity(i.kind, i.value, i.secret, i.keyId), i.out);
  assert.equal(i.out.hash, createHmac("sha256", i.secret).update(i.value).digest("hex"), "HMAC-SHA-256, RFC 2104, lower-case hex");
  const r = toAvad(CASES.randomId.ev, CASES.randomId.opts);
  assert.match(r.id, new RegExp(CASES.randomId.idPattern));
  assert.notEqual(toAvad(CASES.randomId.ev).id, r.id, "a fresh id per event");
});

test("every vector event carries the §4.1 required fields; signals are the §3.1 closed list or x-xtarwall.", () => {
  for (const [name, c] of Object.entries(CASES.events)) {
    const a = c.avad;
    assert.equal(a.spec, AVAD_SPEC, name);
    assert.match(a.id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/, name);
    assert.match(a.time, RFC3339_MS_Z, name);
    assert.ok(SIGNALS.has(a.signal) || a.signal.startsWith("x-xtarwall."), `${name}: ${a.signal}`);
    assert.ok(["near_certain", "context"].includes(a.class), name);
    if (a.signal.startsWith("decoy.")) assert.ok(a.decoy && a.decoy.kind && a.decoy.id, `${name}: decoy.kind + decoy.id`);
    if (a.identity) {
      assert.match(a.identity.hash, /^[0-9a-f]{64}$/, name);
      assert.ok(a.identity.kind && a.identity.hash_key_id, name);
    }
    assert.ok(!/[?#]/.test(a.http.path), `${name}: no query string`);
  }
});

test("§8 L1 buyer test: touch the decoy route and present the canary -> two AVAD events, right fields, keyed hash, no secret", async () => {
  const CANARY = "sk_live_CANARYSECRET123456";
  const SECRET = "org-hmac-secret";
  const SESSION = "sess_ALICE_RAW_TOKEN";
  const decoys = createDecoyGuard({
    routes: [{ decoyId: "d-route", path: "/admin/backup.zip" }],
    canaries: [{ decoyId: "d-canary", sha256: await canarySha256(CANARY) }],
  });
  const events = [];
  const g = createLiveGuard({
    decoys, now: () => 1766800000000, onEvent: (e) => events.push(e),
    // the app's own code makes the keyed hash (sync node:crypto); the guard only checks the shape
    eventIdentity: (info) => ({ kind: "session", hash: createHmac("sha256", SECRET).update(String(info.headers["x-session"])).digest("hex"), hash_key_id: "k2026-12" }),
  });
  const base = { headers: { "user-agent": "agent/1", "x-session": SESSION, cookie: "sid=COOKIESECRET" } };
  const d1 = await g.decide({ ...base, method: "GET", url: "/admin/backup.zip?token=QSSECRET", ip: "203.0.113.50" });
  const d2 = await g.decide({ ...base, method: "POST", url: "/api/charge", ip: "203.0.113.51", headers: { ...base.headers, authorization: `Bearer ${CANARY}` }, body: { card: "BODYSECRET" } });
  await Promise.allSettled([...d1.tasks, ...d2.tasks]);
  assert.equal(d1.respond?.status, 404);
  assert.equal(d2.respond?.status, 401);
  assert.equal(events.length, 2);
  const out = events.map((e) => toAvad(e));
  assert.equal(out[0].signal, "decoy.route_touched");
  assert.deepEqual(out[0].decoy, { kind: "route", id: "d-route" });
  assert.equal(out[1].signal, "decoy.canary_used");
  assert.deepEqual(out[1].decoy, { kind: "canary", id: "d-canary" });
  const want = await hashIdentity(SECRET, SESSION);
  for (const a of out) {
    assert.equal(a.spec, "avad/0.2");
    assert.match(a.id, UUID4);
    assert.equal(a.time, new Date(1766800000000).toISOString());
    assert.equal(a.class, "near_certain");
    assert.deepEqual(a.identity, { kind: "session", hash: want, hash_key_id: "k2026-12" });
    const wire = JSON.stringify(a);
    for (const secret of [CANARY, SECRET, SESSION, "QSSECRET", "COOKIESECRET", "BODYSECRET", "token=", "sid="]) assert.ok(!wire.includes(secret), `no ${secret} in ${wire}`);
  }
  assert.equal(out[0].http.path, "/admin/backup.zip");
});

test("eventIdentity: off by default; a wrong shape, a promise or a throw attaches nothing and tells onError", async () => {
  const decoys = createDecoyGuard({ routes: [{ decoyId: "d", path: "/old" }] });
  const run = async (eventIdentity) => {
    const events = []; const errors = [];
    const g = createLiveGuard({ decoys, onEvent: (e) => events.push(e), onError: (e) => errors.push(e), ...(eventIdentity ? { eventIdentity } : {}) });
    const d = await g.decide({ method: "GET", url: "/old", headers: {}, ip: "203.0.113.60" });
    await Promise.allSettled(d.tasks);
    assert.equal(d.respond?.status, 404, "the decoy answer never changes");
    return { ev: events[0], errors };
  };
  assert.equal((await run(null)).ev.identity, undefined);
  for (const bad of [() => ({ kind: "user", hash: "alice@example.com", hash_key_id: "k" }), () => ({ kind: "user", hash: "A".repeat(64), hash_key_id: "k" }),
    () => ({ kind: "user", hash: "a".repeat(64) }), () => Promise.resolve({ kind: "u", hash: "a".repeat(64), hash_key_id: "k" }), () => { throw new Error("boom"); }]) {
    const r = await run(bad);
    assert.equal(r.ev.identity, undefined);
    assert.equal(r.errors.length, 1);
  }
  const ok = await run(() => null);
  assert.equal(ok.ev.identity, undefined);
  assert.equal(ok.errors.length, 0, "null = no identity known, not an error");
  assert.throws(() => createLiveGuard({ eventIdentity: "x" }), /eventIdentity must be a function/);
});
