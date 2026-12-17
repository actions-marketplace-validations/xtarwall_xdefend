// conformance/http-cases.json: the JS guard, run as an Express app runs it, gives every answer recorded from it
// ("express" cases: the request target and headers, parsed by node:http from raw bytes). "policy" cases are body
// cases run by the Python and Go adapters (see scripts/gen-http-cases.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { rawRequest, sendRaw, expressServer } from "../scripts/gen-http-cases.mjs";

const file = JSON.parse(readFileSync(new URL("../conformance/http-cases.json", import.meta.url), "utf8"));

test("http-cases.json format", () => {
  assert.equal(file.format, "xdefend-http-conformance");
  assert.ok(file.cases.length >= 40);
  assert.ok(file.cases.every((c) => ["express", "policy"].includes(c.definedBy) && typeof c.block === "number" && typeof c.observe === "boolean"));
});

test("every express-defined case, over a socket", async () => {
  for (const mode of ["observe", "block"]) {
    for (const c of file.cases.filter((x) => x.definedBy === "express")) {
      const seen = [];
      const srv = await expressServer(mode, seen);
      const status = await sendRaw(srv.address().port, rawRequest(c));
      srv.close();
      if (mode === "block") assert.equal(status, c.block, `${c.id} block`);
      else { assert.equal(status, 200, `${c.id} observe passes`); assert.equal(seen[0] !== null, c.observe, `${c.id} observe reports`); }
    }
  }
});
