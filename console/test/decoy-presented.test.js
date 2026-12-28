// W12A: a decoy trip carries the request verdict (Fetch-Metadata + the header and scheme that presented a canary), built
// with the console's allowlists (conformance/decoy-presented-cases.json meta[]); absent when empty.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { createDecoyReporter } from "../index.js";

const DP = JSON.parse(readFileSync(new URL("../../conformance/decoy-presented-cases.json", import.meta.url), "utf8"));
for (const c of DP.meta) test(`W12A decoy trip ${c.id}: ${c.about}`, async () => {
  const bodies = [];
  const d = createDecoyReporter({ reportUrl: "https://console.test/api/trip", orgId: randomUUID(), tripKey: randomBytes(32).toString("base64url"), coalesceMs: 0, fetch: async (u, i) => { bodies.push(JSON.parse(i.body)); return new Response("{}"); } });
  const req = { ip: "203.0.113.9", method: "GET", url: "/app", headers: { ...c.headers } };
  if ("presentedHeader" in c) req.presentedHeader = c.presentedHeader;
  if ("presentedScheme" in c) req.presentedScheme = c.presentedScheme;
  assert.equal(await d.trip("d", req), 200);
  assert.equal(bodies.length, 1);
  if (c.request === null) assert.ok(!("request" in bodies[0]), "no request key when nothing is known");
  else assert.deepEqual(bodies[0].request, c.request);
});
