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
    },
  };
}
const plain = (calls) => calls.map((c) => [c[0], c[1] && typeof c[1] === "object" ? { ...c[1] } : c[1]]);
const who = { "x-user": "u1", "x-session": "s1" };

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
  const expressReq = { method: "GET", originalUrl: "/api/customers/9999", url: "/x", headers: {}, ip: "203.0.113.22", user: { id: 42 }, sessionID: "sess-a" };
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
  let d = await g.decide(req("203.0.113.23", "/admin/backup.zip"));
  await Promise.all(d.tasks);
  d = await g.decide(req("203.0.113.24", "/admin/backup.zip", { "x-boom": "1" }));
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
      components: { "d-route": "backups" }, maxPerMinute: 3, dedupeSeconds: 60 } });
  const hit = async (ip, s) => Promise.all((await g.decide(req(ip, "/admin/backup.zip", { "x-session": s }))).tasks);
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
