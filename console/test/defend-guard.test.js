// the customer's live-defense guard (@xtarwall/xdefend) with this console plug-in, in process, with a fake console that checks
// every signature. Proves: a matching request is answered in the SAME request (403 in block mode, the handler never
// runs; through in observe mode); ordinary traffic passes; the console's mode/blocklist count only when signed;
// decoy touchers are blocked; the console being down or hanging never breaks the customer's app.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer,             } from "node:http";
import { createServer as createTcpServer,                          } from "node:net";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
                                            
// @ts-ignore: plain JS
import { createLiveGuard as coreGuard, sourceKey } from "@xtarwall/xdefend";
import { createLiveGuard, createDecoyGuard, createConsoleReporter, coreDecoyGuard as createDecoyGuardCore } from "./defend-shim.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = randomUUID();
const realFetch = globalThis.fetch.bind(globalThis);
const TRIP = randomBytes(32);
const DKEY = defendKey(TRIP);
                                                       

function fakeConsole(o                                                                                                                  = {}) {
  const sent         = [];
  const f = async (url        , init                                                   ) => {
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(init.headers[DEFEND_SIGNATURE_HEADER] ?? "");
    assert.ok(m, "the guard signs every call");
    assert.equal(m[2], createHmac("sha256", DKEY).update(`${m[1]}.`).update(init.body).digest("hex"), "signed with the derived defend key");
    sent.push({ url, body: JSON.parse(init.body) });
    const ans = JSON.stringify({ orgId: o.org ?? ORG, mode: o.mode ?? "observe", ...(url.endsWith("/pull") ? { block: o.block ?? [], blockSeconds: 600 } : {}) });
    const sig = o.sign === "none" ? {} : { [DEFEND_SIGNATURE_HEADER]: signAnswer(o.sign === "bad" ? randomBytes(32) : DKEY, Date.now(), ans) };
    return new Response(ans, { status: o.status ?? 200, headers: sig });
  };
  return { f, sent };
}
const guardWith = (extra                         ) => createLiveGuard({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 0, coalesceMs: 20, ...extra });
const info = (url        , ip = "203.0.113.9", headers                         = {}) => ({ method: "GET", url, headers: { "user-agent": "ua/1", ...headers }, ip });

async function serve(guard     )                                                                           {
  let hits = 0;
  const mw = guard.express();
  const s         = createServer((req, res) => mw(req, res, () => { hits++; res.end("app ok"); }));
  await new Promise      ((r) => s.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(s.address()               ).port}`, hits: () => hits, close: () => new Promise((r) => s.close(() => r())) };
}

test("observe (default): a matching request goes through; one signed event, no query string, allowlisted fields only", async () => {
  const c = fakeConsole();
  const g = guardWith({ fetch: c.f });
  assert.equal(g.mode(), "observe");
  const app = await serve(g);
  try {
    const r = await fetch(`${app.url}/.env?token=zq9xk7`);
    assert.equal(r.status, 200); assert.equal(await r.text(), "app ok"); assert.equal(app.hits(), 1);
    await g.drain();
    const ev = c.sent.filter((s) => s.url.endsWith("/api/defend/event"));
    assert.equal(ev.length, 1);
    assert.deepEqual(Object.keys(ev[0].body).sort(), ["action", "count", "eventId", "observedAt", "orgId", "ruleId", "source", "v"]);
    assert.equal(ev[0].body.ruleId, "probe.secret-file"); assert.equal(ev[0].body.action, "observed"); assert.equal(ev[0].body.source.path, "/.env");
    assert.ok(!JSON.stringify(ev[0].body).includes("zq9xk7"), "the query string never leaves the app");
  } finally { await app.close(); }
});

test("block mode: the attacking request is answered 403 in the same request and the handler never runs; ordinary traffic passes", async () => {
  const c = fakeConsole({ mode: "block" });
  const g = guardWith({ fetch: c.f, mode: "block" });
  const app = await serve(g);
  try {
    const r = await fetch(`${app.url}/.git/config`);
    assert.equal(r.status, 403); assert.equal(app.hits(), 0, "the customer's handler never saw the attack");
    for (const p of ["/", "/docs/getting-started", "/blog/using-.env-files-safely", "/.well-known/security.txt", "/api/orders?id=42"]) {
      const ok = await fetch(`${app.url}${p}`);
      assert.equal(ok.status, 200, `${p} is ordinary`);
    }
    assert.equal(app.hits(), 5);
    await g.drain();
    assert.equal(c.sent.find((s) => s.url.endsWith("/event"))?.body.action, "blocked");
  } finally { await app.close(); }
});

test("the console's mode counts only when its answer verifies; allowBlock:false is a local ceiling", async () => {
  for (const [sign, want] of [["good", "block"], ["bad", "observe"], ["none", "observe"]]         ) {
    const g = guardWith({ fetch: fakeConsole({ mode: "block", sign }).f });
    await g.decide(info("/.env")); await g.drain();
    assert.equal(g.mode(), want, `answer signed ${sign}`);
  }
  const other = guardWith({ fetch: fakeConsole({ mode: "block", org: randomUUID() }).f });
  await other.decide(info("/.env")); await other.drain();
  assert.equal(other.mode(), "observe", "an answer for another org is ignored");
  const capped = guardWith({ fetch: fakeConsole({ mode: "block" }).f, allowBlock: false });
  await capped.decide(info("/.env")); await capped.drain();
  assert.equal(capped.mode(), "observe");
  assert.equal((await capped.decide(info("/.env"))).respond, null);
});

test("a source that touched a decoy is blocked (block mode only); other sources pass", async () => {
  const trips            = [];
  const decoys = createDecoyGuard({ reportUrl: "https://console.test/api/decoy/trip", orgId: ORG, tripKey: TRIP.toString("base64url"), routes: [{ decoyId: randomUUID(), path: "/admin-old" }], fetch: async (_u        , i                  ) => { trips.push(JSON.parse(i.body)); return new Response("{}", { status: 200 }); } });
  for (const mode of ["block", "observe"]         ) {
    const g = guardWith({ fetch: fakeConsole({ mode }).f, mode, decoys });
    const ip = mode === "block" ? "203.0.113.50" : "203.0.113.60";  // one source per mode: a repeat inside coalesceMs is not re-sent
    const d = await g.decide(info("/admin-old", ip));
    assert.equal(d.respond?.status, 404, "a decoy route answers an ordinary 404");
    await Promise.all(d.tasks);
    const again = await g.decide(info("/home", ip));
    assert.equal(again.respond?.status ?? 200, mode === "block" ? 403 : 200);
    assert.equal((await g.decide(info("/home", "203.0.113.51"))).respond, null);
  }
  assert.equal(trips.length, 2, "each touch reported through the decoy guard");
});

test("signed pull: the console's blocklist is applied (block mode), an unsigned one is ignored", async () => {
  const g = guardWith({ fetch: fakeConsole({ mode: "block", block: ["198.51.100.4"] }).f, pullSeconds: 30 });
  await g.pull();
  assert.equal(g.mode(), "block"); assert.equal(g.isBlocked("198.51.100.4"), true);
  assert.equal((await g.decide(info("/home", "198.51.100.4"))).respond?.status, 403);
  assert.equal((await g.decide(info("/home", "198.51.100.5"))).respond, null);
  const u = guardWith({ fetch: fakeConsole({ mode: "block", block: ["198.51.100.4"], sign: "none" }).f, pullSeconds: 30 });
  await u.pull();
  assert.equal(u.isBlocked("198.51.100.4"), false); assert.equal(u.mode(), "observe");
});

test("rate limit (block mode): a source past N matches gets 429 for a while; one match never locks it out", async () => {
  const g = guardWith({ fetch: fakeConsole().f, mode: "block", rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 60 } });
  assert.equal((await g.decide(info("/.env", "192.0.2.1"))).respond?.status, 403);
  assert.equal((await g.decide(info("/home", "192.0.2.1"))).respond, null, "one match: the next ordinary request passes");
  await g.decide(info("/.env", "192.0.2.1")); await g.decide(info("/.env", "192.0.2.1"));
  const r = (await g.decide(info("/home", "192.0.2.1"))).respond;
  assert.equal(r?.status, 429); assert.equal(r?.headers?.["retry-after"], "60");
  assert.equal((await g.decide(info("/home", "192.0.2.2"))).respond, null);
  await g.drain();
  const one = guardWith({ fetch: fakeConsole().f, mode: "block", rateLimit: { matches: 1 } });  // clamped to 2
  await one.decide(info("/.env", "192.0.2.9"));
  assert.equal((await one.decide(info("/home", "192.0.2.9"))).respond, null, "one match never holds a source");
  await one.drain();
});

test("repeats are coalesced into one event with a count; nothing is lost", async () => {
  const c = fakeConsole();
  const g = guardWith({ fetch: c.f });
  for (let i = 0; i < 30; i++) await g.decide(info("/.env"));
  await g.drain();
  const ev = c.sent.filter((s) => s.url.endsWith("/event"));
  assert.ok(ev.length <= 3, `${ev.length} events for 30 matches`);
  assert.equal(ev.reduce((n, s) => n + s.body.count, 0), 30);
});

test("our service down (refused port, or accepting and never answering): the customer's traffic is still served at once", async () => {
  const dead = createTcpServer(); await new Promise      ((r) => dead.listen(0, "127.0.0.1", r));
  const deadPort = (dead.address()               ).port; await new Promise      ((r) => dead.close(() => r()));
  const sockets        = [];
  const hang            = createTcpServer((s) => { sockets.push(s); });  // accepts, never answers
  await new Promise      ((r) => hang.listen(0, "127.0.0.1", r));
  try {
    for (const consoleUrl of [`http://127.0.0.1:${deadPort}`, `http://127.0.0.1:${(hang.address()               ).port}`]) {
      for (const mode of ["observe", "block"]         ) {
        const errors            = [];
        // the real fetch, bound now: the retries go on in the background (unref'd) and must never hit a later test's
        // global-fetch spy
        const g = createLiveGuard({ consoleUrl, orgId: ORG, tripKey: TRIP.toString("base64url"), mode, timeoutMs: 200, pullSeconds: 1, coalesceMs: 10, fetch: realFetch, onError: (e         ) => errors.push(e) });
        const app = await serve(g);
        try {
          const ok = await fetch(`${app.url}/home`);
          const bad = await fetch(`${app.url}/.env`);
          assert.equal(ok.status, 200);
          assert.equal(bad.status, mode === "block" ? 403 : 200, "the local decision needs no console");
          // "at once" is proven deterministically by the pending-console test below; no wall-clock bound here
          for (let i = 0; i < 200 && errors.length === 0; i++) await new Promise((r) => setTimeout(r, 10));
          assert.ok(errors.length >= 1, "the failure is reported to onError (retries continue in the background, unref'd)");
        } finally { await app.close(); }
      }
    }
  } finally { for (const s of sockets) s.destroy(); await new Promise      ((r) => hang.close(() => r())); }
});

test("odd input never breaks a request: bad percent-encoding, a throwing decoy guard", async () => {
  const errors            = [];
  const g = guardWith({ fetch: fakeConsole().f, mode: "block", decoys: { inspect: async () => { throw new Error("boom"); }, report: async () => 0 }, onError: (e         ) => errors.push(e) });
  assert.equal((await g.decide(info("/%E0%A4%A"))).respond, null);
  assert.equal((await g.decide({ method: "GET", url: undefined, headers: undefined, ip: undefined }       )).respond, null);
  assert.ok(errors.length >= 1);
});

test("Cloudflare Worker wrapper: block mode answers 403 before the handler, reports via waitUntil", async () => {
  const c = fakeConsole({ mode: "block" });
  const g = guardWith({ fetch: c.f, mode: "block" });
  let handled = 0; const waits                     = [];
  const h = g.worker(async () => { handled++; return new Response("app ok"); });
  const ctx = { waitUntil: (p                  ) => { waits.push(p); } };
  const bad = await h(new Request("https://app.test/.aws/credentials", { headers: { "cf-connecting-ip": "203.0.113.7" } }), {}, ctx);
  assert.equal(bad.status, 403); assert.equal(handled, 0);
  const ok = await h(new Request("https://app.test/pricing", { headers: { "cf-connecting-ip": "203.0.113.7" } }), {}, ctx);
  assert.equal(ok.status, 200); assert.equal(handled, 1);
  await Promise.all(waits); await g.drain();
  assert.equal(c.sent.filter((s) => s.url.endsWith("/event"))[0]?.body.source.ip, "203.0.113.7");
});

test("a full source table never wipes blocks: a held source survives a flood of new sources; IPv6 per /64", async () => {
  let t = 1_000_000;
  const { f } = fakeConsole({ mode: "block" });
  const g = guardWith({ fetch: f, mode: "block", now: () => t, maxSources: 100, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 } });
  for (let i = 0; i < 3; i++) await g.decide(info("/.env", "203.0.113.50"));
  assert.equal((await g.decide(info("/", "203.0.113.50"))).respond?.status, 429, "held after 3 matches");
  // the attacker sprays 300 new source addresses (old code: the map was cleared once past its cap)
  for (let i = 0; i < 300; i++) await g.decide(info("/.env", `198.18.${i >> 8}.${i & 255}`));
  assert.equal((await g.decide(info("/", "203.0.113.50"))).respond?.status, 429, "still held: counted-only sources never evict a held one");
  // IPv6: one host owns its whole /64, so rotating the interface id does not escape the hold
  for (let i = 0; i < 3; i++) await g.decide(info("/.env", `2001:db8:1:2::${(i + 1).toString(16)}`));
  assert.equal((await g.decide(info("/", "2001:db8:1:2:aaaa:bbbb:cccc:dddd"))).respond?.status, 429, "same /64 held");
  assert.equal((await g.decide(info("/", "2001:db8:1:3::1"))).respond, null, "the next /64 is not");
  assert.equal(sourceKey("2001:0db8:0001:0002:0000:0000:0000:0009"), sourceKey("2001:db8:1:2::9"), "compressed and full forms are one key");
  assert.equal(sourceKey("::ffff:192.0.2.1"), "192.0.2.1"); assert.notEqual(sourceKey("::ffff:192.0.2.1"), sourceKey("::ffff:192.0.2.2"), "IPv4-mapped clients stay apart");
  t += 3_600_000;
  await g.drain();
});

test("decoy / pulled blocks are not wiped by a flood of new blocks at the same moment", async () => {
  const t = Date.now();  // the guard checks the answer's signed time against its clock
  const { f } = fakeConsole({ mode: "block", block: ["192.0.2.77"] });
  const g = guardWith({ fetch: f, mode: "block", now: () => t, maxSources: 100, pullSeconds: 30 });
  await g.pull();
  const { f: f2 } = fakeConsole({ mode: "block", block: Array.from({ length: 300 }, (_, i) => `198.19.${i >> 8}.${i & 255}`) });
  const g2 = guardWith({ fetch: async (u        , i     ) => ((u.endsWith("/pull") && g2calls++ > 0) ? f2(u, i) : f(u, i)), mode: "block", now: () => t, maxSources: 100, pullSeconds: 30 });
  let g2calls = 0;
  await g2.pull(); await g2.pull();
  assert.equal(g.isBlocked("192.0.2.77"), true);
  assert.equal(g2.isBlocked("192.0.2.77"), true, "the earlier block survives 300 new ones in a 100-entry table");
  await g.drain(); await g2.drain();
});

test("X-Forwarded-For is never read by default; with proxyHops it is read from the right", async () => {
  const seen           = [];
  const { f, sent } = fakeConsole({ mode: "observe" });
  const run = async (g     , xff        ) => {
    const req      = { method: "GET", url: "/.env", headers: { "x-forwarded-for": xff, "user-agent": "ua" }, socket: { remoteAddress: "10.0.0.5" } };
    await new Promise      ((r) => g.express()(req, { setHeader() {}, end() { r(); } }, () => r()));
    await g.drain();
    seen.push(sent.at(-1) .body.source.ip);
  };
  await run(guardWith({ fetch: f }), "192.0.2.200");
  await run(guardWith({ fetch: f, proxyHops: 1 }), "192.0.2.200, 198.51.100.33");
  await run(guardWith({ fetch: f, proxyHops: 2 }), "192.0.2.200, 198.51.100.33, 10.0.0.9");
  assert.deepEqual(seen, ["10.0.0.5", "198.51.100.33", "198.51.100.33"], "default = the socket; hops count from the right, so a client-written left entry is never used");
});

test("the console's off switch for money.negative-amount applies only from a verified pull, and only to that rule", async () => {
  const neg = { method: "POST", url: "/api/pay?amount=-100", headers: {}, ip: "203.0.113.70" };
  const mk = (sign                , disable          ) => {
    const { f } = fakeConsole({ mode: "block", sign });
    const g = guardWith({ mode: "block", pullSeconds: 30, fetch: async (u        , i     ) => {
      const r = await f(u, i); const body = JSON.parse(await r.text());
      const ans = JSON.stringify(u.endsWith("/pull") ? { ...body, disable } : body);
      return new Response(ans, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(sign === "bad" ? randomBytes(32) : DKEY, Date.now(), ans) } });
    } });
    return g;
  };
  const on = mk("good", []); await on.pull();
  assert.equal((await on.decide(neg)).rule, "money.negative-amount", "on by default");
  const off = mk("good", ["money.negative-amount", "probe.secret-file"]); await off.pull();
  assert.equal((await off.decide(neg)).rule, null, "switched off in the console");
  assert.deepEqual(off.consoleDisabled(), ["money.negative-amount"], "only the toggle list is honoured");
  assert.equal((await off.decide(info("/.env"))).rule, "probe.secret-file", "a rule outside the toggle list stays on");
  const forged = mk("bad", ["money.negative-amount"]); await forged.pull();
  assert.equal((await forged.decide(neg)).rule, "money.negative-amount", "an unsigned/bad-signature off is ignored");
  for (const g of [on, off, forged]) await g.drain();
});

// The two table tests below replace earlier ones. Reason: those asserted the old internals (two tables,
// an overflow table of exact sources, heap node counts) and that a source past its network's cap is NOT counted, which
// is fail-open behaviour. The table is now one map of HELD and COUNTING
// entries (README.md, "The rate-limit table"); the tests prove its four invariants instead.
const okFetch = async () => new Response("", { status: 200 });
/** count every entry yielded by a Map or Set iterator until stop(): a deterministic measure of the work a guard does. */
function countCollectionVisits() {
  let n = 0;
  const saved                            = [];
  const wrap = (proto     , name             ) => {
    const orig = proto[name];
    saved.push([proto, name, orig]);
    proto[name] = function (               ...args           ) {
      const it = orig.apply(this, args);
      const next = it.next.bind(it);
      return Object.assign(Object.create(Object.getPrototypeOf(it)), { next: () => { const r = next(); if (!r.done) n++; return r; }, [Symbol.iterator]() { return this; } });
    };
  };
  for (const name of ["entries", "keys", "values", Symbol.iterator]) { wrap(Map.prototype, name); wrap(Set.prototype, name); }
  return { count: () => n, stop: () => { for (const [proto, name, orig] of saved.reverse()) proto[name] = orig; } };
}
function mulberry32(seed        ) { return () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let x = Math.imul(seed ^ (seed >>> 15), 1 | seed); x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x; return ((x ^ (x >>> 14)) >>> 0) / 4294967296; }; }

test("a 100k unique-source flood stays bounded in time and memory; held sources survive it; no flood source is held", async () => {
  let t = 1_000_000;
  const g = guardWith({ fetch: okFetch, mode: "block", now: () => t, maxSources: 2000, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 }, onError: () => {} });
  const ip4 = (i        ) => `10.${(i >> 8) & 255}.${i & 255}.1`;
  for (let i = 0; i < 500; i++) for (let j = 0; j < 3; j++) await g.decide(info("/.env", ip4(i)));
  assert.equal(g.sources().held, 500);
  // bounded in time, measured deterministically: every Map / Set entry the guard visits during the flood is counted
  // (an O(n) scan per request would visit thousands per request; the table's O(1) paths visit a handful). A wall-clock
  // bound here was flaky on a loaded machine; this count is the same on every run.
  const visits = countCollectionVisits();
  try {
    for (let i = 0; i < 100_000; i++) {
      const ip = i % 2 ? `172.${16 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}` : `2001:db8:${(i >> 16).toString(16)}:${(i & 0xffff).toString(16)}::1`;
      await g.decide(info("/.env", ip));
      if ((i & 1023) === 0) t += 1;
    }
  } finally { visits.stop(); }
  assert.ok(visits.count() <= 8 * 100_000, `the flood visited ${visits.count()} table entries (at most 8 per request allowed)`);
  const s = g.sources();
  assert.equal(s.held, 500, "every hold is still there");
  assert.ok(s.held + s.counting <= 2000, `the table stays within maxSources (${s.held} + ${s.counting})`);
  assert.ok(s.networks <= 2 * s.counting, `the per-network index is bounded by the counting entries (${s.networks})`);
  for (let i = 0; i < 500; i += 37) assert.equal((await g.decide(info("/", ip4(i)))).respond?.status, 429, "a held source survives the flood");
  assert.equal((await g.decide(info("/", "172.16.0.201"))).respond, null, "one match each: no flood source is held");
  await g.drain();
});

test("a table full of holds: no hold is evicted; new unknowns share one overflow bucket (429, never held); known sources never gated", async () => {
  let t = 1_000_000;
  const g = guardWith({ fetch: okFetch, mode: "block", now: () => t, maxSources: 200, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 }, onError: () => {} });
  const ip4 = (i        ) => `10.0.${i}.1`;
  for (let i = 0; i < 199; i++) for (let j = 0; j < 3; j++) await g.decide(info("/.env", ip4(i)));
  await g.decide(info("/.env", "192.0.2.10"));  // one known innocent source, counting (one match)
  assert.deepEqual([g.sources().held, g.sources().counting], [199, 1]);
  // the last free slot is the known source's: a new attacker evicts it (it is COUNTING), then gets held
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "198.51.100.1"));
  assert.equal(g.sources().held, 200, "the table is now full of holds");
  // new unknown sources: their matches drain the shared bucket; they are slowed, never held
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "198.51.100.2"));
  assert.equal(g.isHeld("198.51.100.2"), false, "an overflow source is never held");
  const slowed = (await g.decide(info("/", "203.0.113.77"))).respond;
  assert.equal(slowed?.status, 429, "while the bucket is empty, untracked sources are slowed (the documented trade-off)");
  assert.ok(Number(slowed?.headers?.["retry-after"]) <= 20, "the wait is the bucket's refill, not a hold");
  assert.equal(g.isHeld("203.0.113.77"), false);
  for (let i = 0; i < 199; i += 17) assert.equal((await g.decide(info("/", ip4(i)))).respond?.status, 429, "every hold stands");
  t += 60_000;  // the bucket refills; the holds do not end early
  assert.equal((await g.decide(info("/", "203.0.113.77"))).respond, null, "a refilled bucket lets untracked sources through");
  for (let i = 0; i < 199; i += 17) assert.equal((await g.decide(info("/", ip4(i)))).respond?.status, 429, "holds last their full holdSeconds");
  t += 600_000;  // the holds end: the table counts again, by exact source
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "198.51.100.3"));
  assert.equal((await g.decide(info("/", "198.51.100.3"))).respond?.status, 429);
  assert.equal((await g.decide(info("/", "198.51.100.4"))).respond, null, "counted by its own key, not its /24");
  await g.drain();
});

test("(property, seeded) under any flood order no hold ends early, only a source that itself matched is held, never a neighbour", async () => {
  for (const seed of [1, 7, 42, 1337, 9001]) {
    const rnd = mulberry32(seed);
    let t = 2_000_000;
    const M = 3, PER = 60_000, HOLD = 120_000;
    const g = guardWith({ fetch: okFetch, mode: "block", now: () => t, maxSources: 200, rateLimit: { matches: M, perSeconds: PER / 1000, holdSeconds: HOLD / 1000 }, onError: () => {} });
    // attackers crowd two /24s and two /48s (past the network caps) plus scattered sources; innocents share their networks
    const attackers = Array.from({ length: 600 }, (_, i) => i % 4 === 0 ? `198.51.100.${i % 250}` : i % 4 === 1 ? `2001:db8:bad:${i.toString(16)}::1`
      : i % 4 === 2 ? `2001:db8:beef:${i.toString(16)}::9` : `203.0.${(i >> 8) & 255}.${i & 255}`);
    const innocents = ["198.51.100.251", "198.51.100.252", "2001:db8:bad:ffff::1", "2001:db8:beef:fffe::2", "203.0.2.250"];
    const holdEnds = new Map                (), matchTimes = new Map                  ();
    const key = (ip        ) => sourceKey(ip);
    let maxHeld = 0;
    for (let step = 0; step < 4000; step++) {
      t += Math.floor(rnd() * 3000);
      // a hot few, a long tail, and every 1,000 steps a burst of 250 sources at once (fills the table with holds)
      const burst = step % 1000 === 500 ? ((b) => Array.from({ length: 250 * M }, (_, i) => attackers[(b + Math.floor(i / M)) % 600]))(Math.floor(rnd() * 600)) : [attackers[Math.floor(rnd() * (rnd() < 0.5 ? 40 : attackers.length))]];
      for (const ip of burst) {
      const r = await g.decide(info("/.env", ip));
      const k = key(ip) ;
      if (r.rule) { const ts = matchTimes.get(k) ?? []; ts.push(t); matchTimes.set(k, ts.filter((x) => t - x < 2 * PER)); }
      if (g.isHeld(ip) && !(holdEnds.get(k)  > t)) {
        assert.ok((matchTimes.get(k) ?? []).length >= M, `seed ${seed}: ${ip} held with fewer than ${M} own matches inside 2 x perSeconds`);
        holdEnds.set(k, t + HOLD);
      }
      }
      if (step % 50 === 0) {
        for (const [hk, end] of holdEnds) if (end > t) assert.ok(g.isHeld(attackers.find((a) => key(a) === hk) ), `seed ${seed}: a hold ended early (${hk})`);
        for (const n of innocents) { await g.decide(info("/", n)); assert.equal(g.isHeld(n), false, `seed ${seed}: innocent ${n} held`); }
        const s = g.sources(); assert.ok(s.held + s.counting <= 200); maxHeld = Math.max(maxHeld, s.held);
      }
    }
    assert.ok(holdEnds.size >= 20 && maxHeld === 200, `seed ${seed}: the run held sources (${holdEnds.size}) and filled the table with holds (${maxHeld}), so the property was exercised`);
    if (process.env.DH_DEBUG) console.log(`seed ${seed}: ${holdEnds.size} holds, max held at once ${maxHeld}`);
    await g.drain();
  }
});

test("an innocent source in the same /24 (/48) as a flooding attacker is never held", async () => {
  let t = 5_000_000;
  const g = guardWith({ fetch: async () => new Response("", { status: 200 }), mode: "block", now: () => t, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 } });
  for (let j = 0; j < 500; j++) { await g.decide(info("/.env", "198.51.100.7")); await g.decide(info("/.env", "2001:db8:bad:1::7")); }
  assert.equal((await g.decide(info("/", "198.51.100.7"))).respond?.status, 429, "the attacker is held");
  assert.equal((await g.decide(info("/", "2001:db8:bad:1::7"))).respond?.status, 429);
  for (const ip of ["198.51.100.8", "198.51.100.255", "198.51.1.1", "2001:db8:bad:2::1", "2001:db8:bad:ffff::7"])
    assert.equal((await g.decide(info("/", ip))).respond, null, `${ip} never matched and is never held`);
  assert.equal((await g.decide(info("/", "2001:db8:bad:1::8"))).respond?.status, 429, "the same /64 is the same source (by design)");
  t += 1;
  assert.equal((await g.decide(info("/.env", "198.51.100.8"))).respond?.status, 403, "a neighbour's own match is refused, as any match is");
  assert.equal((await g.decide(info("/", "198.51.100.8"))).respond, null, "one match never locks a source out");
  await g.drain();
});

test("a non-finite clock reading never ends a hold", async () => {
  let t         = 4_000_000;
  const g = guardWith({ fetch: okFetch, mode: "block", now: () => t, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 }, onError: () => {} });
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "198.51.100.9"));
  t = NaN;
  assert.equal((await g.decide(info("/", "198.51.100.9"))).respond?.status, 429, "NaN time: still held");
  assert.equal(g.isHeld("198.51.100.9"), true);
  t = 4_000_000 + 600_001;
  assert.equal((await g.decide(info("/", "198.51.100.9"))).respond, null, "the hold ends at its time");
  await g.drain();
});

test("a network at its cap cannot bypass counting, and cannot crowd other sources out", async () => {
  let t = 9_000_000;
  const g = guardWith({ fetch: okFetch, mode: "block", maxSources: 5000, now: () => t, rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 600 }, onError: () => {} });
  // another network's source has two matches before the flood
  for (let j = 0; j < 2; j++) await g.decide(info("/.env", "192.0.2.5"));
  // a /24 fills its 64 entries with one-match sources (old code: then any new source of it went uncounted, fail open)
  for (let i = 1; i <= 64; i++) await g.decide(info("/.env", `198.51.100.${i}`));
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "198.51.100.200"));
  assert.equal((await g.decide(info("/", "198.51.100.200"))).respond?.status, 429, "a new source of a capped /24 is counted and held");
  // a /48 rotates 1,000 /64s, one match each, then a fresh /64 of it keeps matching
  for (let i = 0; i < 1000; i++) await g.decide(info("/.env", `2001:db8:bad:${i.toString(16)}::1`));
  assert.ok(g.sources().counting <= 64 + 64 + 1, `the /48 kept at most 64 counting entries (${g.sources().counting})`);
  for (let j = 0; j < 3; j++) await g.decide(info("/.env", "2001:db8:bad:ffff::1"));
  assert.equal((await g.decide(info("/", "2001:db8:bad:ffff::1"))).respond?.status, 429, "a new /64 of a capped /48 is counted and held");
  assert.equal((await g.decide(info("/", "2001:db8:bad:fffe::1"))).respond, null, "its neighbour /64 is not");
  // a /16 rotating /24s past WIDE_CAP evicts only its own entries
  for (let i = 0; i < 1500; i++) await g.decide(info("/.env", `100.64.${i >> 2}.${i & 3}`));
  await g.decide(info("/.env", "192.0.2.5"));
  assert.equal((await g.decide(info("/", "192.0.2.5"))).respond?.status, 429, "the other network's count survived the floods: its third match holds it");
  t += 1;
  await g.drain();
});

// Local-only mode: no consoleUrl, orgId or tripKey. The same request behaviour as with a console, and no network call
// of any kind (the global fetch and the fetch option are both spies that must stay at zero).
test("console settings: the guard refuses them (they belong to the plug-in); the plug-in refuses partial, empty or bad ones; a bad reporter is refused", () => {
  const full = { consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url") }                           ;
  for (const k of ["consoleUrl", "orgId", "tripKey", "fetch"]) {
    assert.throws(() => coreGuard({ [k]: k === "fetch" ? async () => new Response("") : full[k] }), /xdefend-console/, `${k} on the guard itself must be refused`);
  }
  for (const keep of [["consoleUrl"], ["orgId"], ["tripKey"], ["consoleUrl", "orgId"], ["consoleUrl", "tripKey"], ["orgId", "tripKey"]]) {
    const o = Object.fromEntries(keep.map((k) => [k, full[k]]));
    assert.throws(() => createConsoleReporter(o), /consoleUrl|orgId|tripKey/, `only ${keep.join(", ")} must be refused`);
  }
  assert.throws(() => createConsoleReporter({ consoleUrl: "", orgId: "", tripKey: "" }), /consoleUrl must be/, "empty values are refused");
  assert.throws(() => createConsoleReporter({ ...full, tripKey: "" }), /tripKey/);
  assert.throws(() => createConsoleReporter({ ...full, orgId: "not-a-uuid" }), /orgId/);
  assert.throws(() => createConsoleReporter({ ...full, consoleUrl: "ftp://x" }), /consoleUrl/);
  // https only; plain http just for the loopback names (development)
  for (const remote of ["http://console.example", "http://localhost.evil.com", "http://127.0.0.1.nip.io", "http://localhost" + "@evil.com", "http://10.0.0.5:8787", "http://[::2]/"]) {
    assert.throws(() => createConsoleReporter({ ...full, consoleUrl: remote }), /consoleUrl must (?:be https:\/\/ \(plain http:\/\/ is allowed only for localhost|not carry a user name)/, `${remote} refused`);
  }
  for (const ok of ["https://console.example", "https://console.example/base/", "http://localhost:3000", "http://127.0.0.1:8787", "http://[::1]:8787"]) {
    assert.doesNotThrow(() => createConsoleReporter({ ...full, consoleUrl: ok }), `${ok} allowed`);
  }
  assert.throws(() => createConsoleReporter({ ...full, consoleUrl: "https://console.example" + "@other.example/" }), /must not carry a user name/, "https with user-info refused");
  const decoyOf = (reportUrl        ) => createDecoyGuard({ reportUrl, orgId: ORG, tripKey: TRIP.toString("base64url"), routes: [{ decoyId: randomUUID(), path: "/admin-old" }] });
  assert.throws(() => decoyOf("http://console.example/api/decoy/trip"), /reportUrl must be https:\/\//, "decoy http to a remote host refused");
  for (const ok of ["https://console.example/api/decoy/trip", "http://localhost:8787/api/decoy/trip", "http://[::1]/api/decoy/trip"]) assert.doesNotThrow(() => decoyOf(ok), ok);
  for (const bad of ["", 0, "reporter", {}, { attach() {}, event() {} }]) assert.throws(() => coreGuard({ reporter: bad }), /reporter must be/, `reporter ${JSON.stringify(bad)}`);
  const one = createConsoleReporter(full);
  assert.equal(coreGuard({ reporter: one }).local, false);
  assert.throws(() => coreGuard({ reporter: one }), /already attached/, "one reporter per guard");
  assert.throws(() => coreGuard("block"       ), /options must be an object/);
  assert.equal(coreGuard().local, true);
  assert.equal(coreGuard({}).mode(), "observe", "observe stays the default");
  assert.equal(coreGuard({ consoleUrl: null, orgId: undefined, reporter: null, mode: "block" }).local, true);
  assert.equal(guardWith({ fetch: fakeConsole().f }).local, false);
});

test("the guard bounds whatever a reporter hands it; the apply hook is never exposed; reporter failures fail open", async () => {
  let sink      = null;
  const errors            = [];
  const loose = { attach(s     ) { sink = s; }, event() { throw new Error("event failed"); }, tick() { return Promise.reject(new Error("tick failed")); }, pull() { return null; }, async drain() { throw new Error("drain failed"); } };
  const g = coreGuard({ reporter: loose, mode: "observe", onError: (e         ) => errors.push(e) });
  assert.ok(Object.isFrozen(sink) && typeof sink.apply === "function");
  assert.ok(!Object.values(g).includes(sink.apply), "the apply hook is not on the guard");
  sink.apply({ mode: "panic", disable: ["probe.secret-file"], block: ["203.0.113.50"], blockSeconds: 1e12 });
  assert.equal(g.mode(), "observe", "an unknown mode is ignored");
  assert.deepEqual(g.consoleDisabled(), [], "only CONSOLE_TOGGLES can be switched off");
  sink.apply({ mode: "block", disable: ["money.negative-amount", "sqli.tautology"], block: Array.from({ length: 2500 }, (_, i) => `198.51.${i >> 8}.${i & 255}`), blockSeconds: 1e12 });
  assert.equal(g.mode(), "block");
  assert.deepEqual(g.consoleDisabled(), ["money.negative-amount"]);
  assert.equal(g.sources().blocked, 1 + 1000, "the earlier block plus at most 1,000 from this answer");
  sink.apply(null); sink.apply("x");  // ignored
  const d = await g.decide(info("/.env", "203.0.113.9"));
  assert.equal(d.respond?.status, 403, "a throwing reporter never stops the answer");
  await Promise.all(d.tasks); await g.drain();
  assert.ok(errors.length >= 2, "onError is told");
  const failing = createDecoyGuardCore({ routes: [{ decoyId: "d", path: "/x" }], reporter: { trip: async () => { throw new Error("trip failed"); } }, onError: (e         ) => errors.push(e) });
  assert.equal(await failing.report("d", { ip: "203.0.113.60" }), 0, "a failing decoy reporter never reaches the caller");
  assert.equal(await failing.recordRead("nope"), false);
  const ceiling = coreGuard({ reporter: { ...loose, attach(s     ) { s.apply({ mode: "block" }); } }, allowBlock: false });
  assert.equal(ceiling.mode(), "observe", "allowBlock: false is still the ceiling");
});

test("the plug-in speaks the console's protocol: same key context and signature headers as the server side", async () => {
  // @ts-ignore: plain JS
  const plug = await import("../console.js");
  const live = await import("./console-helpers.js");
  const decoys = await import("./console-helpers.js");
  assert.equal(plug.DEFEND_KEY_CONTEXT, live.DEFEND_KEY_CONTEXT);
  assert.equal(plug.DEFEND_SIGNATURE_HEADER, live.DEFEND_SIGNATURE_HEADER);
  assert.equal(plug.DECOY_SIGNATURE_HEADER, decoys.SIGNATURE_HEADER);
});

for (const kind of ["local-only", "console"]         ) {
  const setup = (extra                         ) => {
    const c = fakeConsole({ mode: "observe" });
    let optCalls = 0;
    const f = async (url        , init     ) => { optCalls++; return c.f(url, init); };
    const base = kind === "local-only" ? {} : { consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 30 };
    let t = 5_000_000;
    const g = createLiveGuard({ ...base, coalesceMs: 20, fetch: f, now: () => t, ...extra });
    return { g, calls: () => optCalls, sent: c.sent, tick: (ms        ) => { t += ms; } };
  };
  const withGlobalFetchSpy = async (body                                              ) => {
    const real = globalThis.fetch; let n = 0;
    globalThis.fetch = (async () => { n++; return new Response("", { status: 200 }); })                ;
    try { await body(() => n); } finally { globalThis.fetch = real; }
  };

  test(`${kind}: observe (the default) lets a match through and names the rule; ordinary traffic passes`, async () => {
    await withGlobalFetchSpy(async (globalCalls) => {
      const s = setup({});
      assert.equal(s.g.local, kind === "local-only"); assert.equal(s.g.mode(), "observe");
      const d = await s.g.decide(info("/.env"));
      assert.equal(d.respond, null); assert.equal(d.rule, "probe.secret-file");
      assert.equal((await s.g.decide(info("/home"))).rule, null);
      await Promise.all(d.tasks); await s.g.drain();
      if (kind === "local-only") { assert.equal(s.calls() + globalCalls(), 0, "no network call of any kind"); assert.equal(d.tasks.length, 0); }
      else { assert.ok(s.calls() >= 1, "with a console, the match is reported"); assert.equal(globalCalls(), 0, "only the configured fetch is used"); }
    });
  });

  test(`${kind}: block mode answers 403 on a match, 429 once a source keeps matching, 403 for a decoy toucher; allowBlock:false never blocks`, async () => {
    await withGlobalFetchSpy(async (globalCalls) => {
      const reported           = [];
      const decoys = { inspect: async (i     ) => (i.url === "/admin-old" ? { decoyId: "d1", kind: "route" } : null), report: async (id        ) => { reported.push(id); } };
      const s = setup({ mode: "block", rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 60 }, decoys, blockSeconds: 600 });
      assert.equal(s.g.mode(), "block");
      assert.equal((await s.g.decide(info("/.env", "192.0.2.1"))).respond?.status, 403);
      assert.equal((await s.g.decide(info("/home", "192.0.2.1"))).respond, null, "one match never locks a source out");
      await s.g.decide(info("/.env", "192.0.2.1")); await s.g.decide(info("/.env", "192.0.2.1"));
      const held = (await s.g.decide(info("/home", "192.0.2.1"))).respond;
      assert.equal(held?.status, 429); assert.equal(held?.headers?.["retry-after"], "60");
      assert.equal((await s.g.decide(info("/home", "192.0.2.2"))).respond, null, "another source is untouched");
      s.tick(60_001);
      assert.equal((await s.g.decide(info("/home", "192.0.2.1"))).respond, null, "the hold ends at its time");
      assert.equal((await s.g.decide(info("/admin-old", "192.0.2.7"))).respond?.status, 404, "a decoy route answers an ordinary 404");
      assert.equal((await s.g.decide(info("/home", "192.0.2.7"))).respond?.status, 403, "the toucher is blocked locally");
      assert.equal(s.g.isBlocked("192.0.2.7"), true);
      s.tick(600_001);
      assert.equal(s.g.isBlocked("192.0.2.7"), false, "the block ends at its time");
      await s.g.drain();
      const capped = setup({ mode: "block", allowBlock: false });
      assert.equal((await capped.g.decide(info("/.env"))).respond, null); assert.equal(capped.g.mode(), "observe");
      await capped.g.drain();
      if (kind === "local-only") {
        assert.equal(s.calls() + capped.calls() + globalCalls(), 0, "no network call of any kind");
        assert.deepEqual(reported, [], "decoys.report is never called in local-only mode");
        assert.ok((await s.g.pull()) == null, "pull() does nothing in local-only mode");
        assert.equal(s.calls() + globalCalls(), 0);
      } else {
        assert.deepEqual(reported, ["d1"]); assert.ok(s.calls() >= 1); assert.equal(globalCalls(), 0);
      }
    });
  });

  test(`${kind}: the Worker wrapper answers 403 in block mode and passes ordinary requests`, async () => {
    await withGlobalFetchSpy(async (globalCalls) => {
      const s = setup({ mode: "block" });
      const waits                     = [];
      const h = s.g.worker(async () => new Response("app ok"));
      const req = (p        ) => new Request(`https://app.test${p}`, { headers: { "cf-connecting-ip": "198.51.100.3" } });
      assert.equal((await h(req("/.env"), {}, { waitUntil: (p                  ) => waits.push(p) })).status, 403);
      assert.equal(await (await h(req("/home"), {}, { waitUntil: (p                  ) => waits.push(p) })).text(), "app ok");
      await Promise.all(waits); await s.g.drain();
      if (kind === "local-only") { assert.equal(waits.length, 0, "nothing to wait for"); assert.equal(s.calls() + globalCalls(), 0); }
      else assert.ok(s.calls() >= 1);
    });
  });
}

test("console mode still needs signed answers: an unsigned console answer cannot switch a guard to block", async () => {
  const c = fakeConsole({ mode: "block", sign: "none" });
  const g = guardWith({ fetch: c.f, pullSeconds: 30 });
  await g.pull(); await g.drain();
  assert.equal(g.mode(), "observe");
  assert.ok(c.sent.some((s) => s.url.endsWith("/api/defend/pull")), "the pull was made and its answer ignored");
});

test("odd options: inherited (polluted) settings are ignored; a throwing or non-function onError never breaks a request", async () => {
  const proto = { consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), mode: "block" };
  const g = createLiveGuard(Object.create(proto));
  assert.equal(g.local, true, "inherited console settings do not configure a console");
  assert.equal(g.mode(), "observe", "an inherited mode does not switch to block");
  const boom = (e         ) => { throw new Error("onError itself failed"); };
  const throwingDecoys = { inspect: async () => { throw new Error("decoy guard failed"); }, report: async () => {} };
  for (const onError of [boom, "not a function"]) {
    const t = createLiveGuard({ mode: "block", decoys: throwingDecoys, onError }       );
    const d = await t.decide(info("/home"));
    assert.equal(d.respond, null, "fails open even when onError throws or is not a function");
    assert.equal((await t.decide(info("/.env"))).respond?.status, 403);
  }
});

test("a console call that never settles cannot delay a request: both answers arrive while it is still pending", async () => {
  for (const mode of ["observe", "block"]         ) {
    let started = 0, settled = false;
    let release             = () => {};
    const gate = new Promise      ((r) => { release = r; });
    const pending = async () => { started++; await gate; settled = true; return new Response("", { status: 503 }); };
    const g = guardWith({ fetch: pending, mode, pullSeconds: 30, onError: () => {} });
    const app = await serve(g);
    try {
      const ok = await fetch(`${app.url}/home`);
      const bad = await fetch(`${app.url}/.env`);
      assert.equal(ok.status, 200);
      assert.equal(bad.status, mode === "block" ? 403 : 200, "the local decision needs no console");
      assert.ok(started >= 1, "the guard did call its console");
      assert.equal(settled, false, "and both requests were answered while that call was still pending");
    } finally { release(); await app.close(); }
  }
});
