// W12A: a canary hit names the header that presented it and its scheme, the strongest match wins, and the live guard
// passes them to the reporter (conformance/decoy-presented-cases.json guard[]; the reporter side is console/test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createLiveGuard, createDecoyGuard } from "../index.js";

const DP = JSON.parse(readFileSync(new URL("../conformance/decoy-presented-cases.json", import.meta.url), "utf8"));
const canaries = DP.defaults.canaries.map(({ decoyId, sha256 }) => ({ decoyId, sha256 }));
const guardOf = (c, o = {}) => createDecoyGuard({ canaries, ...(c.credentialHeaders ? { credentialHeaders: c.credentialHeaders } : {}), ...o });

for (const c of DP.guard) test(`W12A decoy ${c.id}: ${c.about}`, async () => {
  const hit = await guardOf(c).inspect({ method: "GET", url: "/app", headers: { ...c.headers } });
  assert.deepEqual(hit ? { decoyId: hit.decoyId, header: hit.header, scheme: hit.scheme } : null, c.hit);
});

test("W12A decoy: the live guard hands a canary hit's presentedHeader / presentedScheme to the reporter (a route hit carries none)", async () => {
  const trips = [];
  const reporter = { trip: async (id, req) => { trips.push({ id, ph: req.presentedHeader, ps: req.presentedScheme }); return 200; } };
  const decoys = createDecoyGuard({ canaries, routes: [{ decoyId: "r1", path: "/old-admin" }], reporter });
  const g = createLiveGuard({ mode: "block", hints: false, decoys, reporter: { attach() {}, event() {}, tick() {}, pull() {}, drain: async () => {} } });
  for (const req of [
    { method: "GET", url: "/app", ip: "203.0.113.5", headers: { authorization: `Bearer ${DP.defaults.canaries[0].value}`, "x-api-key": DP.defaults.canaries[1].value } },
    { method: "GET", url: "/old-admin", ip: "203.0.113.6", headers: {} },
  ]) { const d = await g.decide(req); await Promise.allSettled(d.tasks || []); }
  assert.deepEqual(trips, [{ id: "dp-a", ph: "authorization", ps: "bearer" }, { id: "r1", ph: undefined, ps: undefined }]);
});

test("W12A decoy: express() passes the presented header + scheme to the reporter", async () => {
  const trips = [];
  const g = guardOf({}, { reporter: { trip: async (id, req) => { trips.push([id, req.presentedHeader, req.presentedScheme]); return 200; } } });
  const res = { statusCode: 0, setHeader() {}, end() {} };
  await new Promise((done) => { res.end = done; g.express()({ method: "GET", url: "/app", headers: { "x-api-key": DP.defaults.canaries[1].value }, ip: "203.0.113.7" }, res, done); });
  await new Promise((r) => setImmediate(r));
  assert.equal(res.statusCode, 401);
  assert.deepEqual(trips, [["dp-b", "x-api-key", "plain"]]);
});
