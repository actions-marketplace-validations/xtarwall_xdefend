// The core guard (guard.js, rules.js, client.js) has no network code at all: least privilege. Checked two ways: the
// files themselves (no network call, no network module, no dynamic import), and a run of every fixture, ordinary
// request, decoy, rate limit and pull through local guards with the global network function replaced by one that
// counts and fails: it must never be called.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
// @ts-ignore: plain JS
import { createLiveGuard } from "../guard.js";
// @ts-ignore: plain JS
import { createDecoyGuard, canarySha256 } from "../client.js";
import { FIXTURES, ORDINARY } from "./defend-fixtures.js";

const CORE = ["guard.js", "rules.js", "client.js", "identity-list.js"];
const NETWORK = /\bfetch\s*\(|\.fetch\s*\(|globalThis\s*\.\s*fetch|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b|\bimport\s*\(|\brequire\s*\(|["']node:(?:http|https|http2|net|tls|dgram|dns|child_process)["']|["'](?:http|https|net|tls|dgram|dns)["']/;

test("the core files carry no network code: no network call, no network module, imports only each other", () => {
  for (const f of CORE) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), "utf8");
    const hit = NETWORK.exec(src);
    assert.equal(hit, null, `${f}: ${hit?.[0]}`);
    for (const m of src.matchAll(/^\s*(?:import|export)\b[^"'\n]*?from\s*["']([^"']+)["']/gm)) assert.match(m[1], /^\.\/(?:guard|rules|client)\.js$/, `${f} imports ${m[1]}`);
  }
});

test("local guards never touch the network: every fixture, ordinary request, decoy, rate limit, pull and drain", async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => { calls++; throw new Error("the core must not call fetch"); })                ;
  try {
    const canary = "ck_live_canary_value";
    const decoys = createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }], canaries: [{ decoyId: "d2", sha256: await canarySha256(canary) }], records: [{ decoyId: "d3", ref: "row-9" }], blockSeconds: 60 });
    for (const mode of ["observe", "block"]         ) {
      const g = createLiveGuard({ mode, decoys, rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 30 } });
      assert.equal(g.local, true);
      const reqs = [...Object.values(FIXTURES).flatMap((x) => [...x.fire, ...x.safe]), ...ORDINARY];
      let n = 0;
      for (const r of reqs) {
        const d = await g.decide({ method: r.method ?? "GET", url: r.url, headers: r.headers ?? {}, body: r.body, ip: `198.51.100.${n++ % 250}` });
        assert.equal(d.tasks.length, 0, "nothing to wait for");
      }
      assert.equal((await g.decide({ method: "GET", url: "/admin-old", headers: {}, ip: "203.0.113.1" })).respond?.status, 404);
      assert.equal((await g.decide({ method: "GET", url: "/", headers: { authorization: `Bearer ${canary}` }, ip: "203.0.113.2" })).respond?.status, 401);
      assert.equal(await decoys.recordRead("row-9", { ip: "203.0.113.3" }), true);
      assert.equal(await decoys.report("d1", { ip: "203.0.113.4" }), 0, "no reporter: nothing sent");
      assert.equal(g.pull(), null);
      await g.drain();
    }
    assert.equal(calls, 0);
  } finally { globalThis.fetch = real; }
});

test("contain + tarpit on never touch the network: every hook fires, the tarpit waits, honeyRead runs", async (t) => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => { calls++; throw new Error("the core must not call fetch"); })                ;
  const keep = setInterval(() => {}, 1000);  // the tarpit timer is unref'd
  t.after(() => clearInterval(keep));
  try {
    const canary = "ck_live_canary_value_2";
    const decoys = createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }], canaries: [{ decoyId: "d2", sha256: await canarySha256(canary) }], records: [{ decoyId: "d3", ref: "row-9" }] });
    const fired = [];
    const g = createLiveGuard({ mode: "block", contain: true, decoys, rateLimit: false,
      trap: { identify: (r) => ({ sessionId: r.headers["x-session"] }), onEvict: (w) => { fired.push(["evict", w.sessionId]); }, onRotate: (k) => { fired.push(["rotate", k]); },
        onIsolate: (c) => { fired.push(["isolate", c]); }, keys: { d2: "real-key" }, components: { d1: "admin", d3: "rows" }, isolateOnRoute: ["d1"], tarpit: { delayMs: 20, maxConcurrent: 4 } } });
    const same = { "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" };
    const r1 = await g.decide({ method: "GET", url: "/admin-old", headers: { "x-session": "a", ...same }, ip: "203.0.113.11" });
    assert.equal(r1.respond?.status, 404);
    assert.equal(r1.tarpit, true);
    assert.equal(await g.tarpit(), true, "the tarpit waits");
    const r2 = await g.decide({ method: "GET", url: "/", headers: { authorization: `Bearer ${canary}`, "x-session": "b" }, ip: "203.0.113.12" });
    assert.equal(r2.respond?.status, 401);
    const r3 = g.honeyRead("row-9", { method: "GET", url: "/rows/row-9", headers: { "x-session": "c", ...same }, ip: "203.0.113.13" });
    await Promise.all([...r1.tasks, ...r2.tasks, ...r3.tasks]);
    assert.deepEqual(fired.map((f) => f[0]).sort(), ["evict", "evict", "evict", "isolate", "isolate", "rotate"]);
    assert.equal((await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.11" })).tarpit, true, "blocked source tarpitted");
    await g.tarpit();
    await g.drain();
    assert.equal(calls, 0);
  } finally { globalThis.fetch = real; }
});

test("strictUploads: default off is a no-op; on, an adapter-set info.unscanned is refused in block, reported in observe", async () => {
  const req = (extra) => ({ method: "POST", url: "/upload", headers: {}, body: { ok: 1 }, ip: "203.0.113.50", ...extra });
  // default off: the option exposes false and info.unscanned is ignored (uploads keep working)
  const off = createLiveGuard({ mode: "block" });
  assert.equal(off.strictUploads, false);
  assert.equal((await off.decide(req({ unscanned: true }))).respond, null, "strict off: an un-inspectable part passes");
  // on + block mode: an un-inspectable part is refused (403; the JS core has no 413), rule body.unscanned, no rate-limit note
  const onBlock = createLiveGuard({ mode: "block", strictUploads: true });
  assert.equal(onBlock.strictUploads, true);
  const d = await onBlock.decide(req({ unscanned: true }));
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, "body.unscanned");
  assert.equal(onBlock.isBlocked("203.0.113.50"), false, "an unscanned body never blocks the source");
  // a real rule still wins over the unscanned marker (it is checked after every rule), with its own id
  const attack = await onBlock.decide(req({ unscanned: true, body: { u: "http://169.254.169.254/latest/meta-data/" } }));
  assert.equal(attack.rule, "ssrf.metadata-host");
  // on + observe mode: never blocks, but reports the rule
  const onObserve = createLiveGuard({ mode: "observe", strictUploads: true });
  const o = await onObserve.decide(req({ unscanned: true }));
  assert.equal(o.respond, null, "observe never blocks");
  assert.equal(o.rule, "body.unscanned", "observe reports it");
  // on but no marker: nothing happens
  assert.equal((await onBlock.decide(req({}))).respond, null, "no marker: a normal body passes");
});
