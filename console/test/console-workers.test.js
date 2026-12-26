// Workers isolates (REVIEW-XD-PR90 findings 1-4): a timer armed in a request context that ended never fires. Simulated
// here as in the reviewer's probe: while `kill` is on, setTimeout with a delay of 1 s or more is dropped (the
// reporter's closing, retry and drop timers), and Date.now can be moved forward (`skew`) so the once-a-second sweep and
// the lease clock run without real waits. Fake consoles only: nothing leaves the machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import v8 from "node:v8";
import vm from "node:vm";
// @ts-ignore: plain JS
import { createConsoleReporter } from "../console.js";

v8.setFlagsFromString("--expose-gc");
const gc = vm.runInNewContext("gc");
const realST = globalThis.setTimeout, realNow = Date.now;
let kill = false, skew = 0;
globalThis.setTimeout = (f, ms, ...a) => (kill && ms >= 1000 ? { unref() {}, ref() {} } : realST(f, ms, ...a));
Date.now = () => realNow() + skew;
const sleep = (ms) => new Promise((r) => realST(r, ms));

const ORG = randomUUID();
const TRIP = randomBytes(32);
const rep = (extra) => createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 0, coalesceMs: 0, ...extra });
const ev = (r, ip, extra = {}) => r.event("probe.secret-file", "observed", { ip, path: "/.env", ...extra });
/** a console that holds every POST until open(); records the peak in flight. */
function gate() {
  let cur = 0, peak = 0, open;
  const opened = new Promise((r) => { open = r; });
  const f = async () => { cur++; peak = Math.max(peak, cur); await opened; cur--; return new Response("{}", { status: 200 }); };
  return { f, open, peak: () => peak };
}

test("Workers (H1): 8 rounds x 5,000 sources whose closing timers died: closed entries are released; drain settles", async () => {
  let t = 1_700_000_000_000; const refs = [];
  const r = rep({ now: () => t, coalesceMs: 5000, fetch: async () => new Response("{}") });
  kill = true;
  try {
    for (let round = 0; round < 8; round++) {
      const w = [];
      for (let x = 0; x < 20; x++) for (let y = 0; y < 2; y++) for (let z = 1; z <= 125; z++) {
        const info = { ip: `10.${x + round * 20}.${y}.${z}`, path: "/" };
        w.push(r.event("sqli", "observe", info));
        // a repeat rides along: it returns the entry's closing-timer promise, a handle on what the reporter keeps
        refs.push(new WeakRef(r.event("sqli", "observe", info)));
      }
      assert.equal(w.filter((p) => p === undefined).length, 0, "the table takes 5,000 sources");
      await Promise.all(w);  // every first send done; each closing timer (5 s) died with its request
      for (let s = 0; s < 2; s++) {  // the repeat's batch, then the close
        t += 60_000; skew += 1100;  // every timer long overdue; the sweep may run
        await r.tick();  // the sweep flushes the dead timers
        await sleep(5);
      }
    }
    await sleep(0); gc(); await sleep(10); gc();
    const alive = refs.filter((w) => w.deref() !== undefined).length;
    assert.ok(alive < 5000, `${alive} of 40,000 dead timer promises of closed entries still retained (at most one table may be)`);
    const res = await Promise.race([r.drain(500), sleep(3000).then(() => "hung")]);
    assert.equal(res, true, "drain settles: nothing is left waiting");
  } finally { kill = false; }
});

test("Workers (H1): drain(timeoutMs) settles within its deadline with a POST that never settles", async () => {
  const r = rep({ timeoutMs: 100, fetch: () => new Promise(() => {}) });  // ignores its signal, never answers
  ev(r, "198.51.100.7");
  const t0 = realNow();
  const res = await Promise.race([r.drain(1500), sleep(5000).then(() => "hung")]);
  assert.equal(res, false, "still busy at the deadline: drain says so instead of hanging");
  assert.ok(realNow() - t0 < 3000, `drain took ${realNow() - t0} ms`);
});

test("Workers (M2): 256 trap events whose retry timers died do not hold the cap: the 257th is accepted after a sweep", async () => {
  let status = 503; const ids = new Map();
  const r = rep({ maxInFlight: 32, fetch: async (u, i) => { const b = JSON.parse(i.body); ids.set(b.eventId, (ids.get(b.eventId) ?? 0) + 1); return new Response("", { status }); } });
  kill = true;
  try {
    for (let i = 0; i < 256; i++) r.trap("slam_blocked", { ip: "10.0.0.1", path: "/x" });
    await sleep(200);  // every first attempt answered 503; each 1 s retry timer died with its request
    assert.equal(ids.size, 256);
    assert.equal(r.trap("slam_blocked", { ip: "10.0.0.2", path: "/y" }), undefined, "the cap is full");
    kill = false; status = 200; skew += 2000;  // a later, live request context; every retry overdue
    await r.tick();  // the sweep sends the overdue retries
    assert.equal([...ids.values()].filter((n) => n === 2).length, 256, "each retried once, with its event id");
    const p = r.trap("slam_blocked", { ip: "10.0.0.3", path: "/z" });
    assert.equal(typeof p?.then, "function", "the 257th trap event is accepted");
    assert.equal(await p, 200);
  } finally { kill = false; }
});

test("Workers (M3): drops after the drop report's timer died still reach onError", async () => {
  const g = gate(); const errs = [];
  const r = rep({ fetch: g.f, coalesceMs: 60000, onError: (e) => errs.push(String(e.message)) });
  kill = true;
  try {
    for (let i = 0; i < 400; i++) ev(r, `2001:db8:1:${i.toString(16)}::1`);  // one /48: 312, then 88 drops
    await sleep(50);
    assert.equal(errs.length, 0, "the report's timer died");
    kill = false; skew += 2500;  // a later, live request context, past the dead report's due time
    ev(r, `2001:db8:1:${(500).toString(16)}::1`);  // one more drop: the overdue report goes now
    for (let i = 0; i < 100 && !errs.length; i++) await sleep(10);
    assert.deepEqual(errs, ["console reporter: too many sources waiting from one network; 88 events dropped"]);
    // this drop starts a new spell with a live timer: told about 1 s later
    for (let i = 0; i < 200 && errs.length < 2; i++) await sleep(10);
    assert.deepEqual(errs.slice(1), ["console reporter: too many sources waiting from one network; 1 events dropped"]);
  } finally { kill = false; g.open(); }
});

test("Workers (M3, the reviewer's probe): a drop soon after the report's timer died re-arms it from its own call", async () => {
  const g = gate(); const errs = [];
  const r = rep({ fetch: g.f, coalesceMs: 60000, onError: (e) => errs.push(String(e.message)) });
  kill = true;
  try {
    for (let i = 0; i < 400; i++) ev(r, `2001:db8:2:${i.toString(16)}::1`);  // one /48: 312, then 88 drops
    await sleep(50);
    kill = false;  // a later, live request context, before the dead report's due time; the clock is not moved
    for (let i = 400; i < 410; i++) ev(r, `2001:db8:2:${i.toString(16)}::1`);  // 10 more drops
    for (let i = 0; i < 200 && !errs.length; i++) await sleep(10);
    assert.deepEqual(errs, ["console reporter: too many sources waiting from one network; 98 events dropped"]);
  } finally { kill = false; g.open(); }
});

test("(L4) a fractional maxInFlight rounds down: 1.5 = one POST in flight, the pull shares it", async () => {
  const g = gate();
  const r = rep({ fetch: g.f, maxInFlight: 1.5, pullSeconds: 30 });
  for (let i = 0; i < 3; i++) ev(r, `10.${i}.0.1`);
  r.pull();
  await sleep(50);
  assert.equal(g.peak(), 1);
  g.open(); await r.drain();
});
