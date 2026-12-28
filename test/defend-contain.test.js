// Contain hooks (opt-in, off by default): the guard only CALLS the app's own hooks, and only with contain: true AND
// the app's own mode "block" AND the hook supplied. Proves: off by default; every switch needed; each hook gets the
// right identity / key reference / component and nothing else; hook errors never touch the request; per-hook dedupe
// and per-minute caps; the tarpit is bounded (delay and concurrency) and fails open; no hook on a later request.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createLiveGuard, createDecoyGuard, canarySha256 } from "../index.js";

const CANARY = "sk_live_canary_0123456789";
const tick = () => new Promise((r) => setImmediate(r));
// the tarpit's timer is unref'd (it must never keep a server process alive), so a test that waits on it holds the loop
const keepAlive = (t) => { const h = setInterval(() => {}, 1000); t.after(() => clearInterval(h)); };
const req = (ip, url = "/", headers = {}) => ({ method: "GET", url, headers: { "user-agent": "t", ...headers }, ip });
async function decoys() {
  return createDecoyGuard({
    routes: [{ decoyId: "d-route", path: "/admin/backup.zip" }],
    canaries: [{ decoyId: "d-canary", sha256: await canarySha256(CANARY) }],
    records: [{ decoyId: "d-record", ref: "cust_9999" }],
  });
}
function recorder() {
  const calls = [];
  return {
    calls,
    trap: {
      identify: (r) => ({ userId: r.headers["x-user"] ?? null, sessionId: r.headers["x-session"] ?? null }),
      onEvict: (who, ctx) => { calls.push(["evict", who, ctx]); },
      onRotate: (keyRef, ctx) => { calls.push(["rotate", keyRef, ctx]); },
      onIsolate: (component, ctx) => { calls.push(["isolate", component, ctx]); },
      keys: { "d-canary": "stripe-live" },
      components: { "d-route": "backups", "d-record": "customers-api" },
      isolateOnRoute: ["d-route"],
    },
  };
}
const plain = (calls) => calls.map((c) => [c[0], c[1] && typeof c[1] === "object" ? { ...c[1] } : c[1]]);
// what your own page's fetch() sends to your own origin (a route hit evicts only such a request)
const sameSite = { "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" };
const who = { "x-user": "u1", "x-session": "s1", ...sameSite };

test("off by default: decoy hits answer as before, no hook is called, no tarpit flag", async () => {
  const rec = recorder();
  const errors = [];
  const g = createLiveGuard({ mode: "block", decoys: await decoys(), trap: rec.trap, onError: (e) => errors.push(e) });
  const d = await g.decide(req("203.0.113.10", "/admin/backup.zip", who));
  assert.deepEqual(d.respond, { status: 404, text: "Not Found" });
  assert.equal(d.tarpit, undefined);
  await tick();
  assert.equal(rec.calls.length, 0);
  assert.deepEqual(g.contain(), { on: false, tarpit: null, hooks: null });
  assert.match(String(errors[0]?.message), /configured but off/, "a configured-but-off hook is pointed out once");
  assert.deepEqual(createLiveGuard().contain(), { on: false, tarpit: null, hooks: null });
});

test("needs all three switches: contain: true, the app's own block mode, and the hook", async () => {
  for (const opts of [
    { mode: "block" },                                  // no contain
    { mode: "observe", contain: true },                 // not block mode
    { contain: true },                                  // default mode is observe
    { mode: "block", contain: "yes" },                  // only the literal true
    { mode: "block", contain: true, allowBlock: false },
  ]) {
    const rec = recorder();
    const g = createLiveGuard({ ...opts, decoys: await decoys(), trap: rec.trap, onError: () => {} });
    await g.decide(req("203.0.113.11", "/admin/backup.zip", who));
    await g.decide(req("203.0.113.12", "/", { authorization: `Bearer ${CANARY}`, ...who }));
    await tick();
    assert.equal(rec.calls.length, 0, JSON.stringify(opts));
  }
  // contain on but no hooks supplied: nothing to call
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: {} });
  assert.equal((await g.decide(req("203.0.113.13", "/admin/backup.zip", who))).respond.status, 404);
  assert.equal(g.contain().hooks.called, 0);
  // a console answer switching an observe guard to block never arms the hooks
  let sink = null;
  const rep = { attach: (s) => { sink = s; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  const rec = recorder();
  const gc = createLiveGuard({ reporter: rep, contain: true, decoys: await decoys(), trap: rec.trap, onError: () => {} });
  sink.apply({ mode: "block" });
  assert.equal(gc.mode(), "block");
  await gc.decide(req("203.0.113.14", "/admin/backup.zip", who));
  await tick();
  assert.equal(rec.calls.length, 0);
});

test("a hook that is not a function is refused at start", () => {
  assert.throws(() => createLiveGuard({ trap: { onEvict: "destroy" } }), /trap\.onEvict must be a function/);
  assert.throws(() => createLiveGuard({ trap: { identify: 1 } }), /trap\.identify must be a function/);
});

test("decoy route: isolate gets its component, evict gets the identity, both with a minimal frozen ctx", async () => {
  const rec = recorder();
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec.trap });
  const d = await g.decide(req("203.0.113.20", "/admin/backup.zip?x=1", who));
  assert.deepEqual(d.respond, { status: 404, text: "Not Found" });
  await Promise.all(d.tasks);
  assert.deepEqual(plain(rec.calls), [["isolate", "backups"], ["evict", { userId: "u1", sessionId: "s1" }]]);
  const [, id, ctx] = rec.calls[1];
  assert.ok(Object.isFrozen(id) && Object.isFrozen(ctx));
  assert.equal(Object.getPrototypeOf(ctx), null);
  assert.deepEqual(Object.keys(ctx).sort(), ["at", "decoyId", "method", "path", "reason", "source"]);
  assert.deepEqual({ ...ctx, at: 0 }, { reason: "decoy_route", decoyId: "d-route", source: "203.0.113.20", method: "GET", path: "/admin/backup.zip", at: 0 });
  // no rotate on a route (only a canary key you mapped rotates)
  assert.ok(!rec.calls.some((c) => c[0] === "rotate"));
});

test("canary key: rotate gets the key reference you mapped, never the canary value; evict gets the identity", async () => {
  const rec = recorder();
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec.trap });
  const d = await g.decide(req("203.0.113.21", "/api/charge", { authorization: `Bearer ${CANARY}`, ...who }));
  assert.deepEqual(d.respond, { status: 401, text: "Unauthorized" });
  assert.equal(d.tarpit, undefined, "a canary's 401 is never tarpitted");
  await Promise.all(d.tasks);
  assert.deepEqual(plain(rec.calls), [["rotate", "stripe-live"], ["evict", { userId: "u1", sessionId: "s1" }]]);
  assert.equal(rec.calls[0][2].reason, "canary_key");
  assert.ok(!JSON.stringify(rec.calls).includes(CANARY), "the canary value is never handed to a hook");
});

test("honey record read reported by the app: isolate + evict; not a honey record = null; Express req reaches identify", async () => {
  const rec = recorder();
  const seen = [];
  const trap = { ...rec.trap, identify: (r) => { seen.push(r); return { userId: r.user?.id, sessionId: r.sessionID }; } };
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap });
  assert.equal(g.honeyRead("cust_1", { ip: "203.0.113.22", headers: {} }), null);
  const expressReq = { method: "GET", originalUrl: "/api/customers/9999", url: "/x", headers: { ...sameSite }, ip: "203.0.113.22", user: { id: 42 }, sessionID: "sess-a" };
  const r = g.honeyRead("cust_9999", expressReq);
  assert.equal(r.decoyId, "d-record");
  await Promise.all(r.tasks);
  assert.equal(seen[0], expressReq, "identify gets your own request object");
  assert.deepEqual(plain(rec.calls), [["isolate", "customers-api"], ["evict", { userId: "42", sessionId: "sess-a" }]]);
  assert.equal(rec.calls[1][2].reason, "honey_record");
  assert.equal(rec.calls[1][2].path, "/api/customers/9999");
  assert.equal(g.isBlocked("203.0.113.22"), true, "the reader's source is blocked like a decoy toucher");
});

test("no identity = no evict; identify that throws = no evict, logged, request unaffected", async () => {
  const rec = recorder();
  const errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e),
    trap: { ...rec.trap, identify: (r) => { if (r.headers["x-boom"]) throw new Error("identify broke"); return {}; } } });
  let d = await g.decide(req("203.0.113.23", "/admin/backup.zip", sameSite));
  await Promise.all(d.tasks);
  d = await g.decide(req("203.0.113.24", "/admin/backup.zip", { "x-boom": "1", ...sameSite }));
  assert.deepEqual(d.respond, { status: 404, text: "Not Found" });
  await Promise.all(d.tasks);
  assert.ok(!rec.calls.some((c) => c[0] === "evict"));
  assert.ok(errors.some((e) => /identify broke/.test(e.message)));
});

test("hook errors (throw or reject) never break the request and go to onError; later hooks still run", async () => {
  const errors = [];
  const ok = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e.message),
    trap: { identify: () => ({ userId: "u" }), onIsolate: () => { throw new Error("isolate threw"); }, onEvict: async () => { throw new Error("evict rejected"); },
      onRotate: (k) => { ok.push(k); }, keys: { "d-canary": "k1" }, components: { "d-canary": "payments" } } });
  const d = await g.decide(req("203.0.113.25", "/", { authorization: `Bearer ${CANARY}` }));
  assert.deepEqual(d.respond, { status: 401, text: "Unauthorized" });
  const settled = await Promise.allSettled(d.tasks);
  assert.ok(settled.every((s) => s.status === "fulfilled"), "hook promises never reject");
  assert.deepEqual(ok, ["k1"]);
  assert.deepEqual(errors.sort(), ["evict rejected", "isolate threw"]);
  assert.equal(g.contain().hooks.failed, 2);
  // a later ordinary request is served as normal
  assert.equal((await g.decide(req("198.51.100.1", "/"))).respond, null);
});

test("no hook fires on a later request from the now-blocked source (it may be another user behind the same NAT)", async () => {
  const rec = recorder();
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec.trap });
  await Promise.all((await g.decide(req("203.0.113.26", "/admin/backup.zip", who))).tasks);
  const n = rec.calls.length;
  const d = await g.decide(req("203.0.113.26", "/home", { "x-user": "someone-else", "x-session": "s9" }));
  assert.equal(d.respond.status, 403);
  await tick();
  assert.equal(rec.calls.length, n);
});

test("rate limits: one evict per identity per dedupeSeconds; each hook capped per minute, independently", async () => {
  let t = 1_000_000;
  const evicts = [], isolates = [], errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => t, rateLimit: false, blockSeconds: 0, onError: (e) => errors.push(e.message),
    trap: { identify: (r) => ({ sessionId: r.headers["x-session"] }), onEvict: (w) => { evicts.push(w.sessionId); }, onIsolate: (c) => { isolates.push(c); },
      components: { "d-route": "backups" }, isolateOnRoute: ["d-route"], maxPerMinute: 3, dedupeSeconds: 60 } });
  const hit = async (ip, s) => Promise.all((await g.decide(req(ip, "/admin/backup.zip", { "x-session": s, ...sameSite }))).tasks);
  await hit("203.0.113.30", "same"); await hit("203.0.113.31", "same"); await hit("203.0.113.32", "same");
  assert.deepEqual(evicts, ["same"], "the same identity from three sources: one evict");
  assert.deepEqual(isolates, ["backups"], "the same component: one isolate");
  for (let i = 0; i < 6; i++) await hit(`203.0.113.${40 + i}`, `s${i}`);
  assert.equal(evicts.length, 3, "evict capped at maxPerMinute");
  assert.ok(errors.some((m) => /contain evict cap/.test(m)));
  assert.ok(g.contain().hooks.dropped >= 4);
  t += 61_000;  // a new minute and past the dedupe window
  await hit("203.0.113.50", "same");
  assert.deepEqual(evicts.slice(3), ["same"]);
  assert.deepEqual(isolates, ["backups", "backups"], "isolate kept its own room");
});

test("tarpit: off unless contain is on; decoy route and blocked source only; bounded delay and concurrency; fails open", async (t) => {
  keepAlive(t);
  // configured but contain off: no tarpit
  const off = createLiveGuard({ mode: "block", decoys: await decoys(), trap: { tarpit: { delayMs: 50 } }, onError: () => {} });
  assert.equal((await off.decide(req("203.0.113.60", "/admin/backup.zip"))).tarpit, undefined);
  // the bounds clamp: at most 30 s, at most 1,024 at once
  const big = createLiveGuard({ mode: "block", contain: true, trap: { tarpit: { delayMs: 10 ** 9, maxConcurrent: 10 ** 9 } } });
  assert.equal(big.contain().tarpit.delayMs, 30_000);
  assert.equal(big.contain().tarpit.maxConcurrent, 1024);

  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: { tarpit: { delayMs: 200, maxConcurrent: 2 } } });
  const d1 = await g.decide(req("203.0.113.61", "/admin/backup.zip"));
  assert.equal(d1.tarpit, true, "decoy route");
  assert.equal((await g.decide(req("203.0.113.61", "/"))).tarpit, true, "already-blocked source");
  assert.equal((await g.decide(req("198.51.100.2", "/"))).tarpit, undefined, "an ordinary request is never delayed");
  assert.equal((await g.decide(req("198.51.100.3", "/?q=' OR 1=1 --"))).tarpit, undefined, "an ordinary rule match is never delayed");

  // two slots: the third answer goes out at once
  const t0 = Date.now();
  const holds = [g.tarpit(), g.tarpit()];
  assert.equal(await g.tarpit(), false, "no free slot = no delay");
  assert.ok(Date.now() - t0 < 100);
  assert.deepEqual(await Promise.all(holds), [true, true]);
  assert.ok(Date.now() - t0 >= 190);
  // a client that hangs up frees its slot at once
  const ac = new AbortController();
  const t1 = Date.now();
  const p = g.tarpit(ac.signal);
  ac.abort();
  assert.equal(await p, true);
  assert.ok(Date.now() - t1 < 100);
  assert.equal(g.contain().tarpit.active, 0);
});

test("tarpit through the Express middleware: the 404 goes out after the delay; a hung-up client is not answered", async (t) => {
  keepAlive(t);
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: { tarpit: { delayMs: 120 } } });
  const mw = g.express();
  const fakeRes = () => {
    const ls = {};
    return { statusCode: 0, body: null, headers: {}, writableEnded: false, destroyed: false, setHeader(k, v) { this.headers[k] = v; },
      end(b) { this.body = b; this.writableEnded = true; this.done?.(); }, once(ev, f) { ls[ev] = f; }, off(ev) { delete ls[ev]; }, hangUp() { this.destroyed = true; ls.close?.(); } };
  };
  const res = fakeRes();
  const t0 = Date.now();
  await new Promise((resolve) => { res.done = resolve; mw({ method: "GET", url: "/admin/backup.zip", headers: {}, ip: "203.0.113.70" }, res, () => resolve()); });
  assert.equal(res.statusCode, 404);
  assert.ok(Date.now() - t0 >= 110);
  const res2 = fakeRes();
  mw({ method: "GET", url: "/", headers: {}, ip: "203.0.113.70" }, res2, () => {});
  await tick(); await tick();
  res2.hangUp();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(res2.body, null, "nothing is written to a client that hung up");
  assert.equal(g.contain().tarpit.active, 0);
});

test("decoy route from another site (link, image, prefetch, form) never evicts; route isolate needs isolateOnRoute", async () => {
  const rec = recorder();
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), rateLimit: false, blockSeconds: 0,
    trap: { ...rec.trap, isolateOnRoute: [] } });
  const ident = { "x-user": "u1", "x-session": "s1" };
  for (const h of [
    { "sec-fetch-site": "cross-site", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" },   // <img src> on another site
    { "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }, // a link
    { "sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" },        // a sibling subdomain
    { "sec-fetch-site": "same-origin", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }, // a same-origin link
    { "sec-fetch-site": "none", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" },     // typed / prefetched
    { origin: "https://evil.example", host: "app.example" },                                       // older browser, other site
    {},                                                                                             // no browser signal at all
  ]) {
    const d = await g.decide(req("203.0.113.80", "/admin/backup.zip", { ...ident, ...h }));
    assert.equal(d.respond.status, 404);
    await Promise.all(d.tasks);
  }
  assert.equal(rec.calls.length, 0, "no evict, and no isolate without isolateOnRoute");
  // an older browser's same-origin fetch (Origin host = Host) does evict
  await Promise.all((await g.decide(req("203.0.113.81", "/admin/backup.zip", { ...ident, origin: "https://app.example", host: "app.example" }))).tasks);
  assert.deepEqual(plain(rec.calls), [["evict", { userId: "u1", sessionId: "s1" }]]);
  // a canary key is unaffected by the browser shape (it needs the planted secret); a honey read with no browser
  // same-origin signal (curl, or an old browser's cross-site link) is blocked and recorded but never evicts / isolates
  const rec2 = recorder();
  const g2 = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec2.trap });
  await Promise.all((await g2.decide(req("203.0.113.82", "/", { authorization: `Bearer ${CANARY}`, ...ident }))).tasks);
  const hr = g2.honeyRead("cust_9999", { ip: "203.0.113.83", headers: { "x-user": "u2", "x-session": "s2" } });
  assert.equal(hr.decoyId, "d-record");
  await Promise.all(hr.tasks);
  assert.equal(g2.isBlocked("203.0.113.83"), true);
  assert.deepEqual(plain(rec2.calls).map((c) => c[0]), ["rotate", "evict"]);
});

test("honey read from another site (Lax cookie on a link) is recorded and blocked, but never evicts or isolates", async () => {
  const rec = recorder();
  const reported = [];
  const base = await decoys();
  const d = { ...base, report: async (id, info) => { reported.push([id, info.ip]); return 1; } };
  const rep = { attach: () => {}, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  const g = createLiveGuard({ mode: "block", contain: true, reporter: rep, decoys: d, rateLimit: false, trap: rec.trap });
  const ident = { "x-user": "victim", "x-session": "victim-s" };
  for (const h of [
    { "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" },  // a link on another site
    { "sec-fetch-site": "cross-site", "sec-fetch-mode": "no-cors", "sec-fetch-dest": "image" },      // an <img>
    { "sec-fetch-site": "same-site", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty" },          // a sibling subdomain
    { "sec-fetch-site": "same-origin", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }, // a same-origin link
  ]) {
    const r = g.honeyRead("cust_9999", { method: "GET", originalUrl: "/api/customers/cust_9999", headers: { ...ident, ...h }, ip: "203.0.113.84" });
    assert.equal(r.decoyId, "d-record", "still recorded");
    await Promise.all(r.tasks);
  }
  assert.equal(rec.calls.length, 0, "no evict, no isolate");
  assert.equal(reported.length, 4, "every read reported");
  assert.equal(g.isBlocked("203.0.113.84"), true);
  // your own page's script reading the row: the verified identity is evicted and the component isolated
  const r = g.honeyRead("cust_9999", { method: "GET", originalUrl: "/api/customers/cust_9999", headers: { "x-user": "u7", "x-session": "s7", ...sameSite }, ip: "203.0.113.85" });
  await Promise.all(r.tasks);
  assert.deepEqual(plain(rec.calls), [["isolate", "customers-api"], ["evict", { userId: "u7", sessionId: "s7" }]]);
});

test("route isolate needs a verified identity AND a same-origin script request: an anonymous curl cannot switch it off", async () => {
  const errors = [];
  const isolates = [];
  const trap = { identify: (r) => ({ userId: r.headers["x-user"] ?? null }), onIsolate: (c) => { isolates.push(c); }, components: { "d-route": "backups" }, isolateOnRoute: ["d-route"] };
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), rateLimit: false, blockSeconds: 0, trap, onError: (e) => errors.push(e.message) });
  // curl with no identity, spoofing every browser header: no isolate
  await Promise.all((await g.decide(req("203.0.113.86", "/admin/backup.zip", sameSite))).tasks);
  // a logged-in user's browser following a cross-site link (identity from the cookie): no isolate
  await Promise.all((await g.decide(req("203.0.113.87", "/admin/backup.zip", { "x-user": "victim", "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }))).tasks);
  assert.deepEqual(isolates, []);
  // a verified identity on a same-origin script request: isolates (a spoofing client can only spend its own identity)
  await Promise.all((await g.decide(req("203.0.113.88", "/admin/backup.zip", { "x-user": "u9", ...sameSite }))).tasks);
  assert.deepEqual(isolates, ["backups"]);
  assert.equal(errors.length, 0);
  // isolateOnRoute without identify: told once at start; no route ever isolates
  const errs2 = [];
  const g2 = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: { onIsolate: (c) => { isolates.push(c); }, components: { "d-route": "x" }, isolateOnRoute: ["d-route"] }, onError: (e) => errs2.push(e.message) });
  await Promise.all((await g2.decide(req("203.0.113.89", "/admin/backup.zip", sameSite))).tasks);
  assert.deepEqual(isolates, ["backups"]);
  assert.match(String(errs2[0]), /isolateOnRoute needs trap\.identify/);
});

test("async identify: no identity, onError told once, a rejection is caught (never unhandled)", async () => {
  const unhandled = [];
  const spy = (e) => unhandled.push(e);
  process.on("unhandledRejection", spy);
  try {
    const errors = [], evicts = [];
    const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), rateLimit: false, blockSeconds: 0, onError: (e) => errors.push(e.message),
      trap: { identify: (r) => (r.headers["x-bad"] ? Promise.reject(new Error("async boom")) : Promise.resolve({ userId: "u" })), onEvict: (w) => { evicts.push(w); } } });
    for (const h of [{}, { "x-bad": "1" }, {}]) await Promise.all((await g.decide(req("203.0.113.95", "/admin/backup.zip", { ...sameSite, ...h }))).tasks);
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(evicts, []);
    assert.equal(errors.filter((m) => /identify returned a promise/.test(m)).length, 1, "told once");
    assert.equal(unhandled.length, 0, "the rejection never goes unhandled");
  } finally { process.off("unhandledRejection", spy); }
});

test("a leaked canary rotates its key reference once per process, not every dedupeSeconds", async () => {
  let t = 1_000_000;
  const rotates = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => t, rateLimit: false, blockSeconds: 0,
    trap: { onRotate: (k) => { rotates.push(k); }, keys: { "d-canary": "stripe-live" }, dedupeSeconds: 10 } });
  for (let i = 0; i < 3; i++) {
    await Promise.all((await g.decide(req(`203.0.113.${100 + i}`, "/", { authorization: `Bearer ${CANARY}` }))).tasks);
    t += 3_600_000;  // an hour later, far past dedupeSeconds
  }
  assert.deepEqual(rotates, ["stripe-live"]);
  assert.equal(g.contain().hooks.deduped, 2);
});

test("a FAILED rotate is not marked done: it runs again after dedupeSeconds, then once a success lands, never again", async () => {
  let t = 2_000_000, fail = true;
  const rotates = [], errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => t, rateLimit: false, blockSeconds: 0, onError: (e) => errors.push(e.message),
    trap: { onRotate: (k) => { rotates.push(k); if (fail) throw new Error("vault down"); }, keys: { "d-canary": "stripe-live" }, dedupeSeconds: 10 } });
  const hit = async (i) => Promise.all((await g.decide(req(`203.0.113.${120 + i}`, "/", { authorization: `Bearer ${CANARY}` }))).tasks);
  await hit(0);                 // fails
  t += 60_000; fail = false;
  await hit(1);                 // retried, succeeds
  t += 3_600_000;
  await hit(2);                 // done: never again
  assert.deepEqual(rotates, ["stripe-live", "stripe-live"]);
  assert.ok(errors.some((m) => /vault down/.test(m)));
});

test("two concurrent hits run one rotate, not two", async () => {
  const rotates = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), rateLimit: false, blockSeconds: 0,
    trap: { onRotate: async (k) => { rotates.push(k); await gate; }, keys: { "d-canary": "stripe-live" }, dedupeSeconds: 10 } });
  const a = await g.decide(req("203.0.113.130", "/", { authorization: `Bearer ${CANARY}` }));
  const b = await g.decide(req("203.0.113.131", "/", { authorization: `Bearer ${CANARY}` }));
  release();
  await Promise.all([...a.tasks, ...b.tasks]);
  assert.deepEqual(rotates, ["stripe-live"]);
});

test("Worker: hook tasks go to waitUntil BEFORE the tarpit delay (a hang-up cannot cancel an evict)", async (t) => {
  keepAlive(t);
  const evicts = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(),
    trap: { identify: (r) => ({ sessionId: r.headers.get("x-session") }), onEvict: (w) => { evicts.push(w.sessionId); }, tarpit: { delayMs: 150 } } });
  const fetchHandler = g.worker(() => new Response("ok"));
  const headers = new Headers({ "x-session": "w1", "cf-connecting-ip": "203.0.113.110", ...sameSite });
  const request = { method: "GET", url: "https://app.example/admin/backup.zip", headers, signal: undefined, clone() { return this; } };
  let waitedAt = null, waited = null;
  const t0 = Date.now();
  const res = await fetchHandler(request, {}, { waitUntil: (p) => { waitedAt = Date.now() - t0; waited = p; } });
  const answeredAt = Date.now() - t0;
  assert.equal(res.status, 404);
  assert.ok(answeredAt >= 140, `tarpitted (${answeredAt} ms)`);
  assert.ok(waitedAt !== null && waitedAt < 100, `waitUntil before the delay (${waitedAt} ms)`);
  await waited;
  assert.deepEqual(evicts, ["w1"]);
});

test("honeyRead source IP: cf-connecting-ip is trusted only on a Worker guard; a trusted ip or ipOf wins", async () => {
  const fetchReq = (ip) => new Request("https://app.example/api/customers/9999", { headers: { "cf-connecting-ip": ip } });
  const node = createLiveGuard({ mode: "block", decoys: await decoys() });
  assert.equal(node.honeyRead("cust_9999", fetchReq("203.0.113.90")).decoyId, "d-record");
  assert.equal(node.isBlocked("203.0.113.90"), false, "off Cloudflare the header is anyone's to write: not read");
  node.honeyRead("cust_9999", fetchReq("203.0.113.91"), { ip: "198.51.100.9" });
  assert.equal(node.isBlocked("198.51.100.9"), true, "the trusted ip you pass is used");
  assert.equal(node.isBlocked("203.0.113.91"), false);
  const withIpOf = createLiveGuard({ mode: "block", decoys: await decoys(), ipOf: () => "198.51.100.10" });
  withIpOf.honeyRead("cust_9999", fetchReq("203.0.113.92"));
  assert.equal(withIpOf.isBlocked("198.51.100.10"), true, "your ipOf wins over the header");
  const cf = createLiveGuard({ mode: "block", decoys: await decoys() });
  cf.worker(() => new Response("ok"));
  cf.honeyRead("cust_9999", fetchReq("203.0.113.93"));
  assert.equal(cf.isBlocked("203.0.113.93"), true, "a Worker guard reads Cloudflare's own header");
});

// ---- XD026: the JS package catches up with the Python / Go ports (REVIEW-AUTO-XD025 items 3-9) ---------------------
const basicOf = (u, p) => `Basic ${Buffer.from(`${u}:${p}`).toString("base64")}`;
const ids = { "x-user": "u1", "x-session": "s1" };

test("XD026 item 3/7: a cross-site or browser-carried canary rotates but never evicts or isolates; a server client or same-origin script does", async () => {
  const run = async (headers, ip) => {
    const rec = recorder();
    rec.trap.components["d-canary"] = "payments";
    const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec.trap });
    const d = await g.decide(req(ip, "/api/charge", headers));
    await Promise.all(d.tasks);
    return plain(rec.calls).map((c) => c[0]);
  };
  const bearer = { authorization: `Bearer ${CANARY}`, ...ids };
  // cross-site navigation, a form post, a browser without Sec-Fetch but with an Origin from elsewhere
  assert.deepEqual(await run({ ...bearer, "sec-fetch-site": "cross-site", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }, "203.0.113.70"), ["rotate"]);
  assert.deepEqual(await run({ ...bearer, origin: "https://evil.example", host: "shop.example" }, "203.0.113.71"), ["rotate"]);
  // unmarked but carrying ambient browser credentials: a Cookie header, or the canary in HTTP Basic credentials
  assert.deepEqual(await run({ ...bearer, cookie: "sid=1" }, "203.0.113.72"), ["rotate"]);
  assert.deepEqual(await run({ authorization: basicOf("user", CANARY), ...ids }, "203.0.113.73"), ["rotate"]);
  // browser marks: Upgrade-Insecure-Requests, a cross-origin Referer (an empty header still counts as present)
  assert.deepEqual(await run({ ...bearer, "upgrade-insecure-requests": "1" }, "203.0.113.74"), ["rotate"]);
  assert.deepEqual(await run({ ...bearer, referer: "https://evil.example/x", host: "shop.example" }, "203.0.113.75"), ["rotate"]);
  assert.deepEqual(await run({ ...bearer, origin: "" }, "203.0.113.76"), ["rotate"]);
  // a same-origin Referer is not a mark; a server-side client with none of them evicts and isolates
  assert.deepEqual(await run({ ...bearer, referer: "https://shop.example/a", host: "shop.example" }, "203.0.113.77"), ["rotate", "isolate", "evict"]);
  assert.deepEqual(await run(bearer, "203.0.113.78"), ["rotate", "isolate", "evict"]);
  // a Basic canary from your own page's script still qualifies
  assert.deepEqual(await run({ authorization: basicOf("user", CANARY), ...who }, "203.0.113.79"), ["rotate", "isolate", "evict"]);
});

test("XD026 item 3: the decoy guard says when a canary came in HTTP Basic credentials", async () => {
  const dg = await decoys();
  assert.deepEqual(await dg.inspect({ url: "/x", headers: { authorization: basicOf("user", CANARY) } }), { decoyId: "d-canary", kind: "canary", header: "authorization", scheme: "basic", basic: true });
  assert.deepEqual(await dg.inspect({ url: "/x", headers: { authorization: `Bearer ${CANARY}` } }), { decoyId: "d-canary", kind: "canary", header: "authorization", scheme: "bearer" });
});

test("XD026 item 4: identities reach onEvict whole, never collide, and one over 4,096 bytes is refused (onError told)", async () => {
  const rec = recorder(), errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec.trap, onError: (e) => errors.push(e) });
  const long = "s".repeat(300) + "-A", long2 = "s".repeat(300) + "-B";
  for (const [i, s] of [long, long2].entries()) await Promise.all((await g.decide(req(`203.0.113.${80 + i}`, "/admin/backup.zip", { ...sameSite, "x-session": s }))).tasks);
  const ev = rec.calls.filter((c) => c[0] === "evict").map((c) => c[1].sessionId);
  assert.deepEqual(ev, [long, long2], "passed whole; two ids sharing a 256-character prefix are two evicts");
  // "a|b" + "" and "a" + "b|" never share a dedupe key
  for (const [i, [s, u]] of [["a|b", "c"], ["a", "b|c"]].entries()) await Promise.all((await g.decide(req(`203.0.113.${82 + i}`, "/admin/backup.zip", { ...sameSite, "x-session": s, "x-user": u }))).tasks);
  assert.equal(rec.calls.filter((c) => c[0] === "evict").length, 4);
  const huge = "é".repeat(2049);  // 4,098 UTF-8 bytes
  await Promise.all((await g.decide(req("203.0.113.84", "/admin/backup.zip", { ...sameSite, "x-session": huge }))).tasks);
  assert.equal(rec.calls.filter((c) => c[0] === "evict").length, 4, "refused, never cut short");
  assert.ok(errors.some((e) => /over 4096 bytes/.test(e.message)));
  // an id that is not a string or number is reported once
  const rec2 = recorder(), errs2 = [];
  rec2.trap.identify = () => ({ userId: { uuid: 1 }, sessionId: null });
  const g2 = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: rec2.trap, onError: (e) => errs2.push(e) });
  for (const ip of ["203.0.113.85", "203.0.113.86"]) await Promise.all((await g2.decide(req(ip, "/admin/backup.zip", sameSite))).tasks);
  assert.equal(errs2.filter((e) => /not a string or number/.test(e.message)).length, 1);
  assert.ok(!rec2.calls.some((c) => c[0] === "evict"));
});

test("XD026 item 5/9: a stalled hook never holds back a later one; each hook has its own running limit; start failure frees the call", async () => {
  const errors = [], calls = [];
  const never = new Promise(() => {});
  let i = 0;
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e), trap: {
    identify: (r) => ({ userId: r.headers["x-session"] ?? null, sessionId: r.headers["x-session"] ?? null }), onEvict: () => never, onRotate: (k) => { calls.push(k); },
    keys: { "d-canary": "stripe-live" }, maxPerMinute: 1000 } });
  for (; i < 257; i++) g.decide(req(`203.0.${113 + (i >> 8)}.${i & 255}`, "/admin/backup.zip", { ...sameSite, "x-session": `s${i}` }));
  await tick(); await tick();
  assert.equal(g.contain().hooks.failed, 1, "the 257th evict is not started while 256 are still running");
  assert.ok(errors.some((e) => /256 contain evict hooks still running/.test(e.message)));
  // stalled evicts never block a rotate
  const d = await g.decide(req("198.51.100.90", "/x", { authorization: `Bearer ${CANARY}` }));
  await Promise.all(d.tasks.slice(0, 1));
  assert.deepEqual(calls, ["stripe-live"]);
});

test("XD026 item 5: a hook that throws is counted failed and reported; the request is unaffected", async () => {
  const errors = [];
  let n = 0;
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e), trap: {
    onRotate: () => { n++; if (n === 1) throw new Error("boom"); }, keys: { "d-canary": "stripe-live" }, dedupeSeconds: 10 } });
  await Promise.all((await g.decide(req("198.51.100.91", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(g.contain().hooks.failed, 1);
  assert.ok(errors.some((e) => e.message === "boom"));
});

test("XD026 item 9: a hook promise that never settles is counted failed after the time limit and frees its slot", async (t) => {
  keepAlive(t);
  const errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e), trap: {
    identify: () => ({ userId: "u", sessionId: "s" }), onEvict: () => new Promise(() => {}), hookTimeoutMs: 50 } });
  const d = await g.decide(req("203.0.113.95", "/admin/backup.zip", sameSite));
  await Promise.all(d.tasks);
  assert.equal(g.contain().hooks.failed, 1);
  assert.ok(errors.some((e) => /timed out after 50 ms/.test(e.message)));
  // a rotate that settles after its limit still counts as done: a leaked canary never rotates the real key again
  let clock = 0, rotations = 0;
  const g2 = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: () => {}, trap: {
    onRotate: () => { rotations++; return new Promise((r) => setTimeout(r, 120)); }, keys: { "d-canary": "stripe-live" }, hookTimeoutMs: 30, dedupeSeconds: 10 } });
  await Promise.all((await g2.decide(req("198.51.100.95", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(g2.contain().hooks.failed, 1, "timed out");
  await new Promise((r) => setTimeout(r, 150));  // the hook resolves late
  clock = 60_000;
  await Promise.all((await g2.decide(req("198.51.100.96", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(rotations, 1);
});

test("XD026B (REVIEW-AUTO-XD026 item 1): a timed-out rotate still running keeps its key reserved; a late reject frees it", async (t) => {
  keepAlive(t);
  let clock = 0, rotations = 0, rejectFirst = false;
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: () => {}, trap: {
    onRotate: () => { rotations++; const bad = rejectFirst && rotations === 1; return new Promise((r, j) => setTimeout(() => (bad ? j(new Error("late no")) : r()), 200)); },
    keys: { "d-canary": "stripe-live" }, hookTimeoutMs: 30, dedupeSeconds: 10 } });
  await Promise.all((await g.decide(req("198.51.100.97", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(g.contain().hooks.failed, 1, "timed out");
  clock = 60_000;  // past dedupeSeconds, the first rotate still running
  await Promise.all((await g.decide(req("198.51.100.98", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(rotations, 1, "no second rotate while the first is still running");
  await new Promise((r) => setTimeout(r, 250));
  // a late REJECT frees the key: a later hit may retry
  rotations = 0; rejectFirst = true; clock = 0;
  const g2 = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: () => {}, trap: {
    onRotate: () => { rotations++; const bad = rotations === 1; return new Promise((r, j) => setTimeout(() => (bad ? j(new Error("late no")) : r()), 60)); },
    keys: { "d-canary": "stripe-live" }, hookTimeoutMs: 30, dedupeSeconds: 10 } });
  await Promise.all((await g2.decide(req("198.51.100.99", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  await new Promise((r) => setTimeout(r, 100));  // rejected late
  clock = 60_000;
  await Promise.all((await g2.decide(req("198.51.100.100", "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  assert.equal(rotations, 2, "a rotate that failed late may run again");
});

test("XD026 item 6: one wait per source key (/64, IPv4-mapped), not per raw address; guard.tarpit(signal, source)", async (t) => {
  keepAlive(t);
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), trap: { tarpit: { delayMs: 150, maxConcurrent: 8 } } });
  const a = g.tarpit(undefined, "2001:db8:1:2::1");
  assert.equal(await g.tarpit(undefined, "2001:db8:1:2::ffff"), false, "same /64: no second wait");
  const b = g.tarpit(undefined, "2001:db8:1:3::1");
  const c = g.tarpit(undefined, "198.51.100.7");
  assert.equal(await g.tarpit(undefined, "::ffff:198.51.100.7"), false, "IPv4-mapped is the IPv4 source");
  assert.deepEqual(await Promise.all([a, b, c]), [true, true, true]);
  // through decide + Express: many requests from one blocked source never hold more than one at once
  assert.equal(g.contain().tarpit.active, 0);
  const holds = [];
  for (let i = 0; i < 5; i++) holds.push(g.tarpit(undefined, "203.0.113.99"));
  assert.equal(g.contain().tarpit.active, 1);
  await Promise.all(holds);
});

test("XD026C (REVIEW-XD-PR84 M2): a rotate that never settles holds its key for 600 s at most; the late settle never frees the new call's hold", async (t) => {
  keepAlive(t);
  let clock = 0, rotations = 0;
  const ends = [];
  const errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: (e) => errors.push(e), trap: {
    onRotate: () => { rotations++; return new Promise((res, rej) => ends.push({ res, rej })); },
    keys: { "d-canary": "stripe-live" }, hookTimeoutMs: 30, dedupeSeconds: 10 } });
  const hit = async (ip) => Promise.all((await g.decide(req(ip, "/x", { authorization: `Bearer ${CANARY}` }))).tasks);
  await hit("198.51.100.110");
  assert.equal(rotations, 1);
  clock = 300_000;
  await hit("198.51.100.111");
  assert.equal(rotations, 1, "still held inside the bound");
  clock = 700_000;  // past 600 s: the hold is stale, a new canary rotates again
  await hit("198.51.100.112");
  assert.equal(rotations, 2, "re-armed after 600 s");
  assert.ok(errors.some((e) => /has not returned after \d+ s; started again/.test(e.message)), "told");
  ends[0].rej(new Error("late no"));  // the FIRST call fails late: it must not free the second call's hold
  await new Promise((r) => setTimeout(r, 10));
  clock = 720_000;  // past dedupeSeconds since the second started
  await hit("198.51.100.113");
  assert.equal(rotations, 2, "the second call (still running) keeps the key");
  ends[1].res();
  await new Promise((r) => setTimeout(r, 10));
  clock = 2_000_000;
  await hit("198.51.100.114");
  assert.equal(rotations, 2, "rotated once it returned: never again");
});

test("W11A item 2/5: an evict still running is not started again after dedupeSeconds; a hold older than 600 s re-arms (stats.rearmed)", async (t) => {
  keepAlive(t);
  let clock = 0, n = 0;
  const releases = [], errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: (e) => errors.push(e), trap: {
    identify: () => ({ userId: "u", sessionId: "s" }), onEvict: () => { n++; return new Promise((r) => releases.push(r)); }, hookTimeoutMs: 300_000, dedupeSeconds: 10 } });
  const tasks = [];
  tasks.push(...(await g.decide(req("203.0.113.120", "/admin/backup.zip", sameSite))).tasks);
  await tick(); await tick();
  assert.equal(n, 1);
  clock = 60_000;  // past dedupeSeconds, the first evict still running
  tasks.push(...(await g.decide(req("203.0.113.121", "/admin/backup.zip", sameSite))).tasks);
  await tick(); await tick();
  assert.equal(n, 1, "no second evict of the same identity while the first is still running");
  assert.equal(g.contain().hooks.rearmed, 0);
  clock = 700_000;  // the hold is stale (600 s): started again, onError told, counted
  tasks.push(...(await g.decide(req("203.0.113.122", "/admin/backup.zip", sameSite))).tasks);
  await tick(); await tick();
  assert.equal(n, 2);
  assert.equal(g.contain().hooks.rearmed, 1);
  assert.ok(errors.some((e) => /contain evict .*has not returned after 700 s; started again/.test(e.message)));
  for (const r of releases) r();
  await Promise.all(tasks);
});

test("W11A item 3: a timed-out JS hook keeps its running slot until its promise settles (at most 256 stalled)", async (t) => {
  keepAlive(t);
  const errors = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: (e) => errors.push(e), trap: {
    identify: (r) => ({ userId: r.headers["x-session"] ?? null, sessionId: r.headers["x-session"] ?? null }), onEvict: () => new Promise(() => {}),
    hookTimeoutMs: 10, maxPerMinute: 1000 } });
  const tasks = [];
  for (let i = 0; i < 256; i++) tasks.push(...(await g.decide(req(`203.0.${114 + (i >> 8)}.${i & 255}`, "/admin/backup.zip", { ...sameSite, "x-session": `t${i}` }))).tasks);
  await Promise.all(tasks);
  assert.equal(g.contain().hooks.failed, 256, "all 256 timed out");
  await Promise.all((await g.decide(req("203.0.120.1", "/admin/backup.zip", { ...sameSite, "x-session": "t-extra" }))).tasks);
  assert.equal(g.contain().hooks.failed, 257);
  assert.ok(errors.some((e) => /256 contain evict hooks still running/.test(e.message)), "the 257th is refused while 256 stalled promises still run");
});

test("W11A-2 (AUTO-SEC-W11A item 1): stalled hooks free their running slots after 600 s, so a new containment acts again; a late settle never frees a slot twice", async (t) => {
  keepAlive(t);
  const errors = [], ran = [], releases = [];
  let clock = 1_000_000;
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: (e) => errors.push(e.message), trap: {
    identify: (r) => ({ userId: r.headers["x-session"] ?? null, sessionId: r.headers["x-session"] ?? null }),
    onEvict: (who) => { ran.push(who.sessionId); return new Promise((r) => releases.push(r)); }, hookTimeoutMs: 10, maxPerMinute: 1000 } });
  const hit = async (n, session) => Promise.all((await g.decide(req(`198.18.${n >> 8}.${n & 255}`, "/admin/backup.zip", { ...sameSite, "x-session": session }))).tasks);
  for (let i = 0; i < 256; i++) await hit(i, `s${i}`);
  await hit(256, "refused-now");
  assert.ok(!ran.includes("refused-now"), "the 257th is refused while 256 stalled hooks hold every slot");
  clock += 600_001;
  await hit(257, "fresh");
  assert.ok(ran.includes("fresh"), "600 s later the stalled calls' slots are freed: a new containment for another identity runs");
  // W11A-3 (c): the freed slots are told once per start, with the count (was one onError per slot)
  assert.equal(errors.filter((e) => /256 contain evict hook call\(s\) have not returned after 600 s; their running slots are freed/.test(e)).length, 1);
  for (const r of releases.splice(0, 256)) r(); // the 256 stalled promises settle late: their slots are already free
  await tick(); await tick();
  for (let i = 0; i < 255; i++) await hit(300 + i, `n${i}`);
  assert.ok(ran.includes("n254"), "255 more fit next to 'fresh'");
  await hit(600, "over");
  assert.ok(!ran.includes("over"), "a late settle freed nothing twice: the 257th running call is refused again");
  for (const r of releases) r();
});

test("W11A-3 (b): reclaimed stalled hooks are still counted alive; at 4 x 256 pending a hook is not started (reported) while a block for a NEW source still applies; late settles never double-decrement", async (t) => {
  keepAlive(t);
  const errors = [], ran = [], releases = [];
  let clock = 1_000_000, n = 0;
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), now: () => clock, onError: (e) => errors.push(e.message), trap: {
    identify: (r) => ({ userId: r.headers["x-session"] ?? null, sessionId: r.headers["x-session"] ?? null }),
    onEvict: (who) => { ran.push(who.sessionId); return new Promise((r) => releases.push(r)); }, hookTimeoutMs: 10, maxPerMinute: 1000 } });
  const ipOf = (i) => `198.${18 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}`;
  const hit = async (session) => { const i = n++; const d = await g.decide(req(ipOf(i), "/admin/backup.zip", { ...sameSite, "x-session": session })); await Promise.all(d.tasks); return ipOf(i); };
  const fill = async (tag) => { for (let r = 0; r < 4; r++) { for (let i = 0; i < 256; i++) await hit(`${tag}${r}-${i}`); clock += 600_001; } };
  await fill("a");
  assert.equal(ran.length, 1024, "4 rounds of 256 stalled hooks, each round's slots reclaimed after 600 s");
  // W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
  assert.deepEqual(g.contain().hooks.alive, { evict: 1024, rotate: 0, isolate: 0 });
  assert.equal(g.contain().hooks.saturated, true);
  const overIp = await hit("over");
  assert.ok(!ran.includes("over"), "1,024 calls still pending: the hook is not started");
  assert.ok(errors.some((e) => /1024 contain evict hook calls still alive \(stalled ones included\); evict hook not started/.test(e)), "refusal reported");
  const after = await g.decide(req(overIp, "/"));
  assert.equal(after.respond && after.respond.status, 403, "the block for that NEW source still applies (never fail open)");
  for (const r of releases.splice(0)) r();
  await tick(); await tick();
  assert.deepEqual(g.contain().hooks.alive, { evict: 0, rotate: 0, isolate: 0 }, "the returns cleared alive");
  assert.equal(g.contain().hooks.saturated, false, "and saturated");
  clock += 600_001;
  await fill("b");
  assert.equal(ran.filter((x) => x.startsWith("b")).length, 1024, "after the late settles 1,024 fit again");
  const before = errors.filter((e) => /calls still alive/.test(e)).length;
  await hit("over2");
  assert.ok(!ran.includes("over2"), "late settles never decremented twice: the ceiling holds at exactly 1,024");
  assert.equal(errors.filter((e) => /calls still alive/.test(e)).length, before + 1);
  for (const r of releases) r();
});

test("W11A-3 (d): slot age runs on a monotonic clock: a wall-clock step forward never frees running slots", async (t) => {
  keepAlive(t);
  const realNow = Date.now; let skew = 0;
  Date.now = () => realNow() + skew;
  t.after(() => { Date.now = realNow; });
  const ran = [], releases = [];
  const g = createLiveGuard({ mode: "block", contain: true, decoys: await decoys(), onError: () => {}, trap: {
    identify: (r) => ({ userId: r.headers["x-session"] ?? null, sessionId: r.headers["x-session"] ?? null }),
    onEvict: (who) => { ran.push(who.sessionId); return new Promise((r) => releases.push(r)); }, hookTimeoutMs: 10, maxPerMinute: 1000 } });
  const hit = async (i, session) => Promise.all((await g.decide(req(`198.18.${i >> 8}.${i & 255}`, "/admin/backup.zip", { ...sameSite, "x-session": session }))).tasks);
  for (let i = 0; i < 256; i++) await hit(i, `s${i}`);
  skew += 700_000;
  await hit(300, "after-step");
  assert.ok(!ran.includes("after-step"), "the wall clock jumped 700 s but no slot is 600 s old on the monotonic clock");
  for (const r of releases) r();
});
