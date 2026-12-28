// Canaries placed per location (docs/CANARY-LOCATIONS.md): config-time validation, the hit / event / AVAD field, the
// mint helper, and the replay of conformance/canary-location-cases.json (JS reference; the file is gated
// requires: ["canaryLocation"]; every port replays it).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createLiveGuard, createDecoyGuard, canarySha256, mintCanaries, CANARY_LOCATIONS, toAvad } from "../index.js";
import { CANARY_LOCATIONS_GUARD } from "../guard.js";
import { AVAD_PLACEMENTS } from "../avad.js";

const CASES = JSON.parse(readFileSync(new URL("../conformance/canary-location-cases.json", import.meta.url), "utf8"));
const cfg = (list) => list.map(({ value, ...c }) => c);

test("conformance/canary-location-cases.json is what the JS reference produces (regenerate with node scripts/gen-canary-location-cases.mjs)", () => {
  execFileSync(process.execPath, [new URL("../scripts/gen-canary-location-cases.mjs", import.meta.url).pathname, "--check"], { stdio: "pipe" });
});

test("the closed location list is one list: client.js, guard.js, avad.js, index.d.ts and the vectors agree", () => {
  assert.deepEqual([...CANARY_LOCATIONS_GUARD], [...CANARY_LOCATIONS]);
  assert.deepEqual([...AVAD_PLACEMENTS], [...CANARY_LOCATIONS]);
  assert.deepEqual(CASES.locations, [...CANARY_LOCATIONS]);
  const dts = readFileSync(new URL("../index.d.ts", import.meta.url), "utf8");
  const union = dts.match(/export type CanaryLocation = ([^;]+);/)[1].split("|").map((s) => s.trim().replace(/"/g, ""));
  assert.deepEqual(union, [...CANARY_LOCATIONS]);
  assert.ok(Object.isFrozen(CANARY_LOCATIONS));
  for (const l of CANARY_LOCATIONS) assert.match(l, /^[a-z][a-z_]*$/);
});

test("every config vector is built or refused at config time, as recorded", () => {
  for (const c of CASES.config) {
    if (c.refused) assert.throws(() => createDecoyGuard({ canaries: cfg(c.canaries) }), /decoy guard: canary/, c.id);
    else assert.doesNotThrow(() => createDecoyGuard({ canaries: cfg(c.canaries) }), c.id);
  }
  // the error names the allowed values, so the operator can fix the config
  assert.throws(() => createDecoyGuard({ canaries: [{ decoyId: "x", sha256: "a".repeat(64), location: "desktop" }] }), /env_file, client_bundle/);
});

test("every hit vector replays through the real guard: inspect, the answer, the event and its AVAD event", async () => {
  for (const h of CASES.hits) {
    const decoys = createDecoyGuard({ routes: h.routes || [], canaries: cfg(h.canaries) });
    // W12A: a canary hit also names its header + scheme (pinned by conformance/decoy-presented-cases.json), not part of these vectors
    const got = await decoys.inspect({ ...h.request });
    if (got) { delete got.header; delete got.scheme; }
    assert.deepEqual(got, h.inspect, `${h.id}: inspect`);
    const events = [];
    const g = createLiveGuard({ mode: "block", hints: false, decoys, now: () => 1766800000000, onEvent: (e) => events.push(e) });
    const d = await g.decide({ ...h.request });
    await Promise.allSettled(d.tasks || []);
    assert.deepEqual(d.respond ? { status: d.respond.status, text: d.respond.text } : null, h.respond, `${h.id}: respond`);
    const ev = events.find((e) => e.type === "decoy_hit") || null;
    assert.deepEqual(ev ? JSON.parse(JSON.stringify(ev)) : null, h.event, `${h.id}: event (as JSON: undefined fields drop)`);
    if (ev) assert.deepEqual(toAvad(ev, { id: h.avad.id }), h.avad, `${h.id}: avad`);
  }
  for (const [name, m] of Object.entries(CASES.mapper)) assert.deepEqual(toAvad(m.ev, m.opts), m.avad, name);
});

test("no location = today's behaviour: the hit, the event and the AVAD event carry no location key at all", async () => {
  const v = "sk_live_NOLOC_1234567890";
  const decoys = createDecoyGuard({ canaries: [{ decoyId: "d", sha256: await canarySha256(v) }] });
  const hit = await decoys.inspect({ url: "/", headers: { authorization: `Bearer ${v}` } });
  assert.deepEqual(Object.keys(hit), ["decoyId", "kind", "header", "scheme"]);  // W12A: header + scheme, still no location
  const events = [];
  const g = createLiveGuard({ decoys, onEvent: (e) => events.push(e) });
  await g.decide({ method: "GET", url: "/", headers: { authorization: `Bearer ${v}` }, ip: "203.0.113.7" });
  assert.equal(Object.hasOwn(events[0], "decoyLocation"), false);
  assert.deepEqual(Object.keys(toAvad(events[0]).decoy), ["kind", "id"]);
});

test("the guard copies a location only for a canary hit with a listed value (a custom decoys object cannot inject text)", async () => {
  const run = async (hit) => {
    const events = [];
    const g = createLiveGuard({ decoys: { inspect: async () => hit, report: async () => 0 }, onEvent: (e) => events.push(e) });
    await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.8" });
    return events[0];
  };
  assert.equal((await run({ decoyId: "a", kind: "canary", location: "db_row" })).decoyLocation, "db_row");
  assert.equal(Object.hasOwn(await run({ decoyId: "a", kind: "canary", location: "desktop\n<script>" }), "decoyLocation"), false);
  assert.equal(Object.hasOwn(await run({ decoyId: "a", kind: "route", location: "db_row" }), "decoyLocation"), false);
});

test("the planted value is never stored, evented or exported: only its sha256 is configured", async () => {
  const { plant, canaries } = await mintCanaries(["env_file", "log_line"], { prefix: "acme_svc_" });
  const decoys = createDecoyGuard({ canaries });
  const events = [];
  const g = createLiveGuard({ mode: "block", decoys, onEvent: (e) => events.push(e) });
  for (const [i, p] of plant.entries()) await g.decide({ method: "GET", url: "/", headers: { "x-api-key": p.value }, ip: `203.0.113.${20 + i}` });
  const wire = JSON.stringify([canaries, events, events.map((e) => toAvad(e))]);
  for (const p of plant) assert.equal(wire.includes(p.value), false, "value leaked");
  assert.deepEqual(events.map((e) => e.decoyLocation), ["env_file", "log_line"]);
  assert.deepEqual(events.map((e) => toAvad(e).decoy.placement), ["env_file", "log_line"]);
});

test("mintCanaries: one distinct value per location, sha256 of the value, decoyIds by location, refuses bad input", async () => {
  const { plant, canaries } = await mintCanaries([...CANARY_LOCATIONS], { prefix: "acme_svc_", idPrefix: "acme-", length: 24 });
  assert.equal(new Set(plant.map((p) => p.value)).size, CANARY_LOCATIONS.length);
  for (const [i, p] of plant.entries()) {
    assert.match(p.value, /^acme_svc_[0-9A-Za-z]{24}$/);
    assert.equal(canaries[i].sha256, createHash("sha256").update(p.value).digest("hex"));
    assert.equal(canaries[i].decoyId, `acme-${p.location}`);
    assert.equal(Object.hasOwn(canaries[i], "value"), false);
  }
  const d = await mintCanaries(["db_row"], { prefix: "intk_" });
  assert.match(d.plant[0].value, /^intk_[0-9A-Za-z]{32}$/);
  assert.equal(d.canaries[0].decoyId, "canary-db_row");
  await assert.rejects(mintCanaries(["desktop"], { prefix: "intk_" }), /not one of/);
  await assert.rejects(mintCanaries(["db_row", "db_row"], { prefix: "intk_" }), /listed twice/);
  await assert.rejects(mintCanaries([], { prefix: "intk_" }), /non-empty/);
  await assert.rejects(mintCanaries(["db_row"], { prefix: "intk_", length: 8 }), /length/);
  // review PR #105 MEDIUMs: no default prefix, never a real vendor key shape
  await assert.rejects(mintCanaries(["db_row"]), /prefix is required/);
  for (const bad of ["sk_live_", "SK_TEST_x", "AKIA", "ghp_", "xoxb-", "sk-ant-", "AIza", "glpat-"]) await assert.rejects(mintCanaries(["db_row"], { prefix: bad }), /real vendor key/, bad);
  for (const bad of ["", "1abc", "a", "has space", "x".repeat(17)]) await assert.rejects(mintCanaries(["db_row"], { prefix: bad }), /prefix is required/, JSON.stringify(bad));
});
