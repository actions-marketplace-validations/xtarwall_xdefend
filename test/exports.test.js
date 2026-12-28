// The public surface: index.js exports exactly the names index.d.ts declares, nothing reaches past the three files,
// and the library files carry no network code (least privilege; reporting is the @xtarwall/xdefend-console plug-in). The
// front-door command the package also ships (front/, a proxy: network code by design) is never loaded by an import.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as api from "../index.js";

const dts = readFileSync(new URL("../index.d.ts", import.meta.url), "utf8");
const LIBRARY = ["index.js", "guard.js", "rules.js", "client.js", "feeds.js", "identity.js", "avad.js"];
const NETWORK = /\bfetch\s*\(|\.fetch\s*\(|globalThis\s*\.\s*fetch|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b|\bimport\s*\(|\brequire\s*\(|["']node:(?:http|https|http2|net|tls|dgram|dns|child_process)["']|["'](?:http|https|net|tls|dgram|dns)["']/;

test("index.d.ts declares exactly the runtime exports of index.js", () => {
  const declared = [...dts.matchAll(/^export declare (?:function|const) ([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]).sort();
  assert.deepEqual(declared, Object.keys(api).sort());
});

test("the package has no dependencies and imports only its own files", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.dependencies, undefined);
  for (const f of LIBRARY) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']/gm)) {
      assert.match(m[1], /^\.\/(?:guard|rules|client|feeds|identity|avad|identity-list)\.js$/, `${f} imports ${m[1]}`);
    }
  }
});

test("the core files (guard, rules, client) import only each other, never feeds.js", () => {
  // feeds.js is a leaf the aggregator (index.js) pulls in; the request-path guard must never reach into it, so the
  // core stays exactly as auditable (zero-dep, zero-network) as before the formatters were added.
  for (const f of ["guard.js", "rules.js", "client.js"]) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']/gm)) {
      assert.match(m[1], /^\.\/(?:guard|rules|client)\.js$/, `${f} imports ${m[1]} (the core must not depend on feeds.js)`);
    }
  }
});

test("no network code in any library file (no network call, no network module, no dynamic import)", () => {
  for (const f of [...LIBRARY, "index.d.ts"]) {
    const hit = NETWORK.exec(readFileSync(new URL(`../${f}`, import.meta.url), "utf8"));
    assert.equal(hit, null, `${f}: ${hit?.[0]}`);
  }
  assert.doesNotMatch(dts, /\bfetch\s*\?\s*:/, "the typings take no network function");
});

test("console settings on the guard itself are refused with a pointer to the plug-in", () => {
  for (const o of [{ consoleUrl: "https://console.invalid" }, { orgId: "00000000-0000-4000-8000-000000000000" }, { tripKey: "A".repeat(43) }, { fetch: async () => new Response("") }]) {
    assert.throws(() => api.createLiveGuard(o), /xdefend-console/);
  }
  assert.throws(() => api.createLiveGuard({ reporter: {} }), /reporter must be/);
  assert.throws(() => api.createDecoyGuard({ reportUrl: "https://console.invalid/api/decoy/trip" }), /xdefend-console/);
});

test("local-only mode: block -> 403, ordinary -> through, decoys answered, and no network call of any kind", async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error("no network expected"); };
  try {
    const decoys = api.createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }], blockSeconds: 60 });
    const g = api.createLiveGuard({ mode: "block", decoys });
    assert.equal(g.local, true);
    assert.equal((await g.decide({ method: "GET", url: "/.env", headers: {}, ip: "203.0.113.7" })).respond?.status, 403);
    assert.equal((await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.8" })).respond, null);
    assert.equal((await g.decide({ method: "GET", url: "/admin-old", headers: {}, ip: "203.0.113.9" })).respond?.status, 404);
    assert.equal(await decoys.report("d1", { ip: "203.0.113.10" }), 0);
    assert.equal(api.createLiveGuard().mode(), "observe");
    assert.equal(g.pull(), null);
    await g.drain();
    assert.equal(calls, 0);
  } finally { globalThis.fetch = real; }
});
