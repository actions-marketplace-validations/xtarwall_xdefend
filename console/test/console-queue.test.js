// The console reporter's queue (XD032): FIFO slot hand-off (no timer re-arm busy loop on a slow console), the pull's
// own slot, the two-tier network share, newest answer only, event retries with the same event id, retries reset after
// an answer, drops told once a second, decoy caps. Fake consoles only: nothing leaves the machine.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
// @ts-ignore: plain JS
import { sourceKeys as coreSourceKeys } from "../../guard.js";  // the core this checkout ships (not exported from index.js)
// @ts-ignore: plain JS
import { createConsoleReporter, createDecoyReporter, sourceKeys } from "../console.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = randomUUID();
const TRIP = randomBytes(32);
const DKEY = defendKey(TRIP);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rep = (extra) => createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 0, coalesceMs: 0, ...extra });
const ev = (r, ip, extra = {}) => r.event("probe.secret-file", "observed", { ip, path: "/.env", ...extra });

/** a console that holds every POST until open(); records paths in arrival order and the peak in flight. */
function gate() {
  let cur = 0, peak = 0, open; const order = [];
  const opened = new Promise((r) => { open = r; });
  const f = async (url) => { cur++; peak = Math.max(peak, cur); order.push(url.split("/api/defend/")[1]); await opened; cur--; return new Response("{}", { status: 200 }); };
  return { f, order, open, peak: () => peak };
}

test("the copied sourceKeys equals the guard's", () => {
  for (const ip of ["203.0.113.5", "::ffff:203.0.113.5", "::ffff:cb00:7105", "2001:db8:1:2::1", "2001:0DB8:0001:0002:0000:0000:0000:0009", "::1", "::", "fe80::1:2.3.4.5", "1:2:3:4:5:6:7:8", "1::2::3", "x", "", "999.1.1.1", "1.2.3"]) {
    assert.deepEqual(sourceKeys(ip), coreSourceKeys(ip), ip);
  }
});

test("slow console, coalesceMs 0, a full in-flight cap: entries wait in the FIFO, no busy loop", async () => {
  const g = gate(); let reads = 0;
  const r = rep({ fetch: g.f, maxInFlight: 1, timeoutMs: 30000, now: () => { reads++; return Date.now(); } });
  for (let i = 0; i < 200; i++) ev(r, `10.${i}.0.1`);
  await sleep(300); reads = 0; await sleep(1000);
  assert.ok(reads < 2000, `clock read ${reads} times in 1 s while waiting`);
  assert.equal(g.peak(), 1);
  g.open(); await r.drain();
  assert.equal(g.order.filter((p) => p === "event").length, 200);
});

test("the pull never waits behind queued events or trap events (its own slot)", async () => {
  const g = gate();
  const r = rep({ fetch: g.f, maxInFlight: 4, pullSeconds: 30, timeoutMs: 30000 });
  for (let i = 0; i < 200; i++) ev(r, `10.${i}.0.1`);
  for (let i = 0; i < 20; i++) r.trap("slam_blocked", { ip: `203.0.113.${i}` });
  await sleep(200);
  assert.equal(g.peak(), 3, "events + trap events hold maxInFlight - 1");
  r.pull();
  await sleep(100);
  assert.ok(g.order.includes("pull"), "pull sent while 200+ posts wait");
  assert.ok(g.peak() <= 4);
  g.open(); await r.drain();
});

test("maxInFlight 1: the pull takes the head of the FIFO", async () => {
  const order = [];
  const r = rep({ fetch: async (u) => { order.push(u.split("/api/defend/")[1]); await sleep(30); return new Response("{}", { status: 200 }); }, maxInFlight: 1, pullSeconds: 30 });
  for (let i = 0; i < 10; i++) ev(r, `10.${i}.0.1`);
  await sleep(5);
  r.pull();
  await r.drain();
  assert.equal(order.length, 11); assert.equal(order[1], "pull", order.join(","));
});

test("two tiers: 18 /48s of one /32 stop at 500; IPv6 coalesces by /64 and IPv4-mapped as IPv4; drops told once a second", async () => {
  const g = gate(); const errs = [];
  const r = rep({ fetch: g.f, coalesceMs: 60000, onError: (e) => errs.push(String(e.message)) });
  for (let j = 0; j < 18; j++) for (let i = 0; i < 30; i++) ev(r, `2001:db8:${j.toString(16)}:${i.toString(16)}::1`);
  for (let i = 0; i < 400; i++) ev(r, `2001:db9:7:${i.toString(16)}::1`);  // one /48: 312
  ev(r, "2001:db8:0:0::2"); ev(r, "2001:db8:0:0:aaaa::1");  // same /64 as an entry: coalesced, never dropped
  assert.equal(errs.length, 0, "never told on the request path");
  for (let i = 0; i < 300 && errs.length < 2; i++) await sleep(10);
  assert.deepEqual(errs.sort(), ["console reporter: too many sources waiting from one network; 88 events dropped",
    "console reporter: too many sources waiting from one wide network; 40 events dropped"]);
  g.open();
});

test("an event retry keeps its event id and count; an answer resets the retries for the next batch", async () => {
  const st = [503, 200, 503, 503, 503, 200]; const sent = []; const errs = [];
  let skew = 0;  // every clock read jumps 20 s ahead: the 2/4/8 s backoffs pass at once (answers are unsigned)
  const r = rep({ fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}", { status: st.shift() ?? 200 }); }, now: () => Date.now() + (skew += 20000), onError: (e) => errs.push(e) });
  ev(r, "203.0.113.9"); await r.drain();
  ev(r, "203.0.113.9"); await r.drain();
  const ids = sent.map((b) => b.eventId);
  assert.equal(ids.length, 6, "the second batch gets its own 3 retries"); assert.equal(errs.length, 0);
  assert.equal(ids[0], ids[1]); assert.notEqual(ids[1], ids[2]); assert.ok(ids.slice(2).every((x) => x === ids[2]));
});

test("newest answer only: an older verified answer that finishes later is ignored; the same second re-applies", async () => {
  const applied = []; const t = Date.now();
  const answer = (mode, at) => { const b = JSON.stringify({ orgId: ORG, mode }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  const q = [];
  const r = rep({ fetch: () => new Promise((res) => q.push(res)), maxInFlight: 4, pullSeconds: 30 });
  r.attach({ apply: (j) => applied.push(j.mode) });
  ev(r, "203.0.113.1"); ev(r, "203.0.113.2");
  while (q.length < 2) await sleep(5);
  q[1](answer("block", t)); await sleep(20);   // the newer one lands first
  q[0](answer("observe", t - 10_000)); await sleep(20);  // valid, inside the window, but older: ignored
  assert.deepEqual(applied, ["block"]);
  r.pull(); while (q.length < 3) await sleep(5);
  q[2](answer("observe", t)); await r.drain();
  assert.deepEqual(applied, ["block", "observe"], "the same signed second re-applies");
});

test("event and decoy source strings are cut; decoy touches capped at 256 outstanding", async () => {
  const big = "A".repeat(10000); const sent = [];
  const r = rep({ fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  r.event("probe.secret-file", "observed", { ip: "2".repeat(200), country: "X".repeat(50), userAgent: big, method: "M".repeat(50), path: "/" + big });
  await r.drain();
  assert.deepEqual(["ip", "country", "userAgent", "method", "path"].map((k) => sent[0].source[k].length), [64, 8, 512, 16, 512]);
  let open; const opened = new Promise((x) => { open = x; }); const trips = []; const errs = [];
  const d = createDecoyReporter({ reportUrl: "https://console.test/api/trip", orgId: ORG, tripKey: TRIP.toString("base64url"), onError: (e) => errs.push(e),
    fetch: async (u, i) => { trips.push(JSON.parse(i.body)); await opened; return new Response("{}"); } });
  const ps = [];
  ps.push(d.trip(randomUUID(), { ip: "9".repeat(100), country: "NLNLNLNLNL", method: "GETGETGETGETGETGETGET", path: "/" + big, headers: { "user-agent": big } }));
  // XD035: one /16 holds at most 25 outstanding, so the 256 total is reached from many networks
  for (let i = 0; i < 260; i++) ps.push(d.trip(randomUUID(), { ip: `10.${i % 250}.${i >> 3}.1`, path: "/x" }));
  assert.equal(errs.length, 0, "drops never reach onError from inside trip()");
  await sleep(1100);
  assert.deepEqual(errs.map((e) => e.message), ["decoy reporter: too many reports outstanding; 5 dropped"]);
  open(); await Promise.all(ps);
  assert.equal(trips.length, 256);
  // the big touch by its path, not by position: signing is async, so the sends need not leave in trip() order
  const bigTrip = trips.find((t) => t.source.path.length > 2);
  assert.ok(bigTrip, "the touch with the long strings was sent");
  assert.deepEqual(["ip", "country", "userAgent", "method", "path"].map((k) => bigTrip.source[k].length), [64, 8, 512, 16, 512]);
});

// ---- XD032B: one batch in flight per entry, per-field freshness, Workers (promises, leases, dead timers) ---------------

test("one batch of an entry in flight: two failed batches never overwrite each other (coalesceMs 0, slow console)", async () => {
  const ok = new Map(); let posts = 0, cur = 0, peak = 0; const errs = [];
  let skew = 0;  // every clock read jumps 20 s ahead: the 2/4/8 s backoffs pass at once (answers are unsigned)
  const r = rep({ maxInFlight: 4, onError: (e) => errs.push(e), now: () => Date.now() + (skew += 20000),
    fetch: async (u, i) => {
      const n = ++posts; cur++; peak = Math.max(peak, cur);
      await sleep(100); cur--;
      const b = JSON.parse(i.body);
      if (n === 2 || n === 3) return new Response("{}", { status: 503 });  // on 5be0003 these two overlap
      ok.set(b.eventId, b.count); return new Response("{}", { status: 200 });
    } });
  let calls = 0;
  for (const end = Date.now() + 300; Date.now() < end;) { ev(r, "203.0.113.77"); calls++; await sleep(5); }
  await r.drain();
  assert.equal(errs.length, 0, String(errs[0]));
  assert.equal([...ok.values()].reduce((a, b) => a + b, 0), calls, "every match counted once by an answered event");
  assert.equal(peak, 1, "one POST of the entry at a time");
});

test("freshness per field: a later-arriving older pull still applies the fields no newer answer carried", async () => {
  const applied = []; const t = Date.now(); const q = [];
  const answer = (j, at) => { const b = JSON.stringify({ orgId: ORG, ...j }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  // each answer goes to the POST it answers, by path (the two fetches start in either order; a pull answer is read as one)
  const r = rep({ fetch: (u) => new Promise((res) => q.push({ pull: String(u).endsWith("/pull"), res })), maxInFlight: 4, pullSeconds: 30 });
  r.attach({ apply: (j) => applied.push(j) });
  ev(r, "203.0.113.1"); r.pull();
  while (q.length < 2) await sleep(5);
  const evQ = q.find((x) => !x.pull), pullQ = q.find((x) => x.pull);
  evQ.res(answer({ block: ["198.51.100.1"], blockSeconds: 60 }, t)); await sleep(20);  // the event answer, signed later, lands first
  pullQ.res(answer({ mode: "block", slam: [], block: ["198.51.100.2"] }, t - 10_000)); await sleep(20);
  // W13U-x5: a pull answer without `rising` carries rising: [] (no rules); no newer answer carried it, so it applies
  assert.deepEqual(applied, [{ block: ["198.51.100.1"], blockSeconds: 60 }, { mode: "block", slam: [], rising: [] }]);
  await r.drain();
});

test("a stale pull answer asks for one early re-pull (1 s), never a chain", async () => {
  let t = 1_700_000_000_000; const T = t; const paths = [];
  const answer = (j, at) => { const b = JSON.stringify({ orgId: ORG, ...j }); return new Response(b, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, at, b) } }); };
  const r = rep({ now: () => t, pullSeconds: 30, fetch: async (u) => {
    const p = u.split("/api/defend/")[1]; paths.push(p);
    return p === "event" ? answer({ mode: "block" }, T) : answer({ mode: "observe" }, T - 5000);  // every pull answer is older
  } });
  r.attach({ apply() {} });
  await ev(r, "203.0.113.1");
  await r.pull();
  t += 1000; await r.tick();  // the early re-pull
  for (let i = 0; i < 10; i++) { t += 1000; await r.tick(); }  // its stale answer asks for none
  assert.deepEqual(paths, ["event", "pull", "pull"]);
  t += 30_000; await r.tick();
  assert.deepEqual(paths, ["event", "pull", "pull", "pull"], "the regular cycle goes on");
  await r.drain();
});

test("Workers: awaiting only the returned promises sends every queued report (no drain)", async () => {
  const sent = [];
  const r = rep({ maxInFlight: 2, fetch: async (u, i) => { await sleep(20); sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  const waits = [];
  for (let i = 0; i < 6; i++) waits.push(ev(r, `198.51.100.${i}`));
  waits.push(r.trap("slam_blocked", { ip: "203.0.113.200" }));
  await Promise.all(waits);
  assert.equal(sent.length, 7, "each queued report's promise settles once it is sent");
  await r.drain();
});

test("Workers: a POST whose promise never settles loses its slot after timeoutMs + 1 s and is retried with its id", async () => {
  const bodies = []; let hang;
  let skew = 0;
  const r = rep({ maxInFlight: 2, timeoutMs: 100, now: () => Date.now() + (skew += 20000), fetch: async (u, i) => {
    const b = JSON.parse(i.body); bodies.push(b);
    if (bodies.length === 1) return new Promise((res) => { hang = res; });  // ignores its signal, never answers
    return new Response("{}");
  } });
  ev(r, "198.51.100.1"); ev(r, "198.51.100.2");
  await sleep(300);
  assert.equal(bodies.length, 1, "the second waits for the one slot");
  await sleep(1000);
  await r.tick();  // reclaims the dead lease: the waiting report goes, the dead one is retried
  for (let i = 0; i < 100 && bodies.length < 3; i++) await sleep(10);
  assert.equal(bodies[1].source.ip, "198.51.100.2");
  assert.equal(bodies[2].eventId, bodies[0].eventId, "the lost send is retried with the same event id");
  hang(new Response("{}")); await r.drain();
  assert.equal(bodies.length, 3, "the late answer of a reclaimed POST changes nothing");
});

test("Workers: an overdue closing timer is dead: the next event flushes within its own call; a full share evicts", async () => {
  let t = 1_700_000_000_000; const sent = []; const errs = [];
  const r = rep({ now: () => t, coalesceMs: 60000, onError: (e) => errs.push(e), fetch: async (u, i) => { sent.push(JSON.parse(i.body)); return new Response("{}"); } });
  await ev(r, "203.0.113.5"); ev(r, "203.0.113.5");  // the repeat waits for the 60 s timer
  t += 61_000 + 3000 + 1000 + 1;  // the timer never fired (a frozen isolate)
  await ev(r, "203.0.113.5");
  assert.deepEqual(sent.map((b) => b.count), [1, 2], "flushed within the call that found the timer dead");
  for (let i = 0; i < 312; i++) await ev(r, `2001:db8:5:${i.toString(16)}::1`);  // one /48 full
  t += 70_000;
  await ev(r, "2001:db8:5:ffff::1");  // the dead entries close at the cap check: no drop
  await sleep(1100);
  assert.equal(errs.length, 0, String(errs[0]));
  assert.equal(sent.at(-1).source.ip, "2001:db8:5:ffff::1");
});

// ---- XD035: decoy touches coalesced per (decoy, source key); per-network shares; ';params' never reported ------------

const decoyRep = (o = {}) => { const trips = []; const errs = []; const d = createDecoyReporter({ reportUrl: "https://console.test/api/trip", orgId: ORG, tripKey: TRIP.toString("base64url"), onError: (e) => errs.push(e), fetch: async (u, i) => { trips.push(JSON.parse(i.body)); return o.status ? new Response("{}", { status: o.status }) : new Response("{}"); }, ...o }); return { d, trips, errs }; };

test("XD035 decoy: repeats of one (decoy, source key) inside coalesceMs are sent once; 0 sends every touch; non-IP never merged", async () => {
  let t = 1_000_000;
  const { d, trips } = decoyRep({ now: () => t });
  const D1 = randomUUID(), D2 = randomUUID();
  assert.equal(await d.trip(D1, { ip: "203.0.113.7", url: "/admin" }), 200);
  assert.equal(await d.trip(D1, { ip: "203.0.113.7", url: "/admin" }), 0, "a repeat inside the window resolves 0");
  assert.equal(await d.trip(D1, { ip: "::ffff:203.0.113.7", url: "/admin" }), 0, "IPv4-mapped IPv6 is the same source key");
  await d.trip(D2, { ip: "203.0.113.7", url: "/admin" });
  await d.trip(D1, { ip: "203.0.113.8", url: "/admin" });
  await d.trip(D1, { url: "/admin" }); await d.trip(D1, { ip: "not-an-ip", url: "/admin" });
  assert.equal(trips.length, 5, "another decoy, another source and every non-IP touch are sent");
  t += 5000;
  await d.trip(D1, { ip: "203.0.113.7", url: "/admin" });
  assert.equal(trips.length, 6, "after the window the next touch is sent");
  const z = decoyRep({ coalesceMs: 0 });
  for (let i = 0; i < 3; i++) await z.d.trip(D1, { ip: "203.0.113.7", url: "/admin" });
  assert.equal(z.trips.length, 3);
  const f = decoyRep({ status: 503, maxRetries: 0 });
  await f.d.trip(D1, { ip: "203.0.113.7", url: "/a" }); await f.d.trip(D1, { ip: "203.0.113.7", url: "/a" });
  assert.equal(f.trips.length, 2, "a report that got no answer frees its pair");
});

test("XD035 decoy: per-network shares of the window (312 / 500) and of the outstanding (16 / 25, coalesceMs 0 too); drops told once a second", async () => {
  let t = 1_000_000;
  const { d, trips, errs } = decoyRep({ now: () => t });
  const ds = [];
  for (let i = 0; i < 320; i++) { ds.push(randomUUID()); await d.trip(ds[i], { ip: "198.51.100.9", url: "/x" }); }
  assert.equal(trips.length, 316, "each decoy is its own pair; past the /24's 312 pairs a touch is sent uncoalesced (XD035C), 4 at once per network (XD035D)");
  assert.equal(await d.trip(ds[0], { ip: "198.51.100.9", url: "/x" }), 0, "a pair inside the share still coalesces");
  assert.equal(await d.trip(ds[319], { ip: "198.51.100.9", url: "/x" }), 0, "the network's uncoalesced burst is spent");
  t += 500;
  assert.equal(await d.trip(ds[319], { ip: "198.51.100.9", url: "/x" }), 200, "2 a second per network: half a second later one more is sent");
  const n = decoyRep({ now: () => t });
  for (let i = 0; i < 320; i++) await n.d.trip("d", { ip: `198.51.100.${i % 250}`, url: "/x" });
  for (let i = 0; i < 70; i++) await n.d.trip("d", { ip: `198.51.101.${i}`, url: "/x" });
  assert.equal(n.trips.length, 250 + 70, "repeats of a source coalesce; another /24 has its own share");
  for (let c = 2; c < 10; c++) for (let i = 0; i < 100; i++) await n.d.trip("d", { ip: `198.51.${100 + c}.${i}`, url: "/x" });
  assert.equal(n.trips.length, 320 + 180 + 20, "past the /16's 500 pairs a touch is sent uncoalesced, 4 at once per /24 (XD035D) and 20 at once per /16 (W11B item 22)");
  await sleep(1100);
  assert.deepEqual(n.errs.map((e) => e.message).sort(), ["decoy reporter: too many uncoalesced reports from one network; 304 dropped", "decoy reporter: too many uncoalesced reports from one wide network; 296 dropped"]);
  let open; const opened = new Promise((x) => { open = x; });
  const o = decoyRep({ coalesceMs: 0, fetch: async () => { await opened; return new Response("{}"); } });
  const ps = [];
  for (let i = 0; i < 20; i++) ps.push(o.d.trip("d", { ip: "192.0.2.1", url: "/x" }));
  for (let i = 0; i < 20; i++) ps.push(o.d.trip("d", { ip: `192.0.${3 + (i % 2)}.1`, url: "/x" }));
  await sleep(1100);
  assert.deepEqual(o.errs.map((e) => e.message).sort(), ["decoy reporter: too many reports outstanding from one network; 4 dropped", "decoy reporter: too many reports outstanding from one wide network; 11 dropped"]);
  open(); await Promise.all(ps);
  await sleep(1100);
  assert.deepEqual(errs.map((e) => e.message), ["decoy reporter: too many uncoalesced reports from one network; 5 dropped"]);
});

test("XD035C decoy: a full window table (5,000 pairs) sends a new source's touch without coalescing, never drops it", async () => {
  const t = 1_000_000;
  const { d, trips, errs } = decoyRep({ now: () => t });
  // 10 /16s x 500 sources (two /24s of 250 each, under the 312 / 500 shares): 5,000 pairs held
  for (let w = 0; w < 10; w++) for (let i = 0; i < 500; i++) await d.trip("d", { ip: `10.${w}.${i < 250 ? 0 : 1}.${i % 250}`, url: "/x" });
  assert.equal(trips.length, 5000);
  assert.equal(await d.trip("d", { ip: "203.0.113.50", url: "/x" }), 200, "a different real source's first touch is reported");
  assert.equal(await d.trip("d", { ip: "203.0.113.50", url: "/x" }), 200, "no window held for it: each touch is sent (outstanding caps bound the load)");
  assert.equal(await d.trip("d", { ip: "10.0.0.1", url: "/x" }), 0, "a pair already held still coalesces");
  assert.equal(trips.length, 5002);
  await sleep(1100);
  assert.deepEqual(errs.map((e) => e.message), []);
});

// fills the 5,000-pair window table (10 /16s x two /24s of 250 sources), every report answered at once
const fullTable = async (d) => { for (let w = 0; w < 10; w++) for (let i = 0; i < 500; i++) await d.trip("d", { ip: `10.${w}.${i < 250 ? 0 : 1}.${i % 250}`, url: "/x" }); };

test("XD035D decoy: touches sent without a window are rate-bounded (2/s per network, 50/s in all); a quiet network's first touch still goes", async () => {
  let t = 1_000_000;
  const { d, trips, errs } = decoyRep({ now: () => t });
  await fullTable(d);
  assert.equal(trips.length, 5000);
  // a flood of new /32s inside the 20 flooding /24s (each holds windows): 4 per /24 at once, 50 in all
  for (let r = 0; r < 10; r++) for (let w = 0; w < 10; w++) for (const v of [0, 1]) await d.trip("d", { ip: `10.${w}.${v}.${250 + r % 5}`, url: "/x" });
  assert.equal(trips.length, 5050, "the global bucket bounds the windowless flood");
  assert.equal(await d.trip("d", { ip: "203.0.113.50", url: "/x" }), 200, "a quiet network's first touch goes (the quiet reserve)");
  assert.equal(await d.trip("d", { ip: "203.0.113.51", url: "/x" }), 0, "its next touch is no longer quiet: the global bucket is empty");
  for (let i = 0; i < 20; i++) await d.trip("d", { ip: `100.${64 + i}.0.1`, url: "/x" });
  assert.equal(trips.length, 5051 + 9, "the quiet reserve holds 10 first touches (each from its own quiet /16, W11B item 22)");
  t += 1000;  // one second: 50 more in all, 2 more per network, 10 more quiet first touches
  const before = trips.length;
  for (let r = 0; r < 10; r++) for (let w = 0; w < 10; w++) for (const v of [0, 1]) await d.trip("d", { ip: `10.${w}.${v}.${250 + r % 5}`, url: "/x" });
  assert.equal(trips.length - before, 50, "a second later: the global bucket's 50 again");
  for (let i = 0; i < 20; i++) await d.trip("d", { ip: `100.${84 + i}.0.1`, url: "/x" });
  assert.equal(trips.length - before, 60, "and 10 quiet first touches: at most 60 windowless touches a second");
  // a single network past its bucket: 4 at once (a fresh /24 while the global bucket has tokens)
  t += 2000;
  const b2 = trips.length;
  for (let i = 0; i < 10; i++) await d.trip("d", { ip: `192.0.2.${i}`, url: "/x" });
  assert.equal(trips.length - b2, 4, "one /24: a burst of 4");
  await sleep(1100);
  const dropped = {};
  for (const e of errs) { const m = /^decoy reporter: (.*); (\d+) dropped$/.exec(e.message); assert.ok(m, e.message); dropped[m[1]] = (dropped[m[1]] ?? 0) + Number(m[2]); }
  // second flood: the first 10 /24s had 1 token left (+2), spend 3 in the global 50 and are then empty for 7 rounds (70)
  assert.deepEqual(dropped, { "too many uncoalesced reports": 150 + 1 + 11 + 80 + 10, "too many uncoalesced reports from one network": 70 + 6 });
});

test("W11B item 22 decoy: windowless touches are bounded per /16 | /32 too, and rotating /24s or /48s inside one wide network are not quiet", async () => {
  let t = 1_000_000;
  const { d, trips, errs } = decoyRep({ now: () => t });
  await fullTable(d);
  // drain the global bucket with first touches from 50 quiet /16s
  for (let i = 0; i < 50; i++) await d.trip("d", { ip: `100.${64 + i}.0.1`, url: "/x" });
  assert.equal(trips.length, 5050);
  // rotating /48s inside one /32 (and /24s inside one /16): only the first is quiet; the rest cannot drain the reserve
  for (let i = 0; i < 20; i++) await d.trip("d", { ip: `2001:db8:${i.toString(16)}::1`, url: "/x" });
  for (let i = 0; i < 20; i++) await d.trip("d", { ip: `198.18.${i}.1`, url: "/x" });
  assert.equal(trips.length, 5052, "one quiet first touch per wide network");
  assert.equal(await d.trip("d", { ip: "203.0.113.50", url: "/x" }), 200, "a really quiet network's first touch still goes");
  // the wide bucket: 10/s (burst 20) per /16 | /32, whatever /24s or /48s the touches come from
  t += 2000;  // inside the table's 5 s windows: still windowless
  const b = trips.length;
  for (let i = 0; i < 40; i++) await d.trip("d", { ip: `2001:db8:${(i % 40).toString(16)}::2`, url: "/x" });
  assert.equal(trips.length - b, 20, "one /32: a burst of 20 across 40 /48s");
  await sleep(1100);
  const dropped = {};
  for (const e of errs) { const m = /^decoy reporter: (.*); (\d+) dropped$/.exec(e.message); assert.ok(m, e.message); dropped[m[1]] = (dropped[m[1]] ?? 0) + Number(m[2]); }
  assert.deepEqual(dropped, { "too many uncoalesced reports": 19 + 19, "too many uncoalesced reports from one wide network": 20 });
});

// conformance/decoy-uncoalesced-cases.json (Python twin: test_w11b3_decoy_paced_wide_network_quiet_limit)
const DU = JSON.parse(readFileSync(new URL("../../conformance/decoy-uncoalesced-cases.json", import.meta.url), "utf8"));
for (const c of DU.cases) test(`W11B-3 decoy ${c.id}: a paced wide network takes at most ~1 quiet-reserve touch a second (${c.about})`, async () => {
  let t = 1_000_000;
  const { d, trips } = decoyRep({ now: () => t, coalesceMs: DU.defaults.coalesceMs });
  await fullTable(d);
  let k = 0;
  const flood = async (n) => { for (let j = 0; j < n; j++, k++) await d.trip("d", { ip: `10.${k % 10}.${2 + Math.floor(k / 10)}.1`, url: "/x" }); };
  await flood(c.setupFlood);
  const sent = [];
  for (let i = 0; i < c.touches; i++) {
    t += c.everyMs;
    await flood(c.perStepFlood);
    const ip = c.attacker.replace("{i}", String(i)).replace("{x}", i.toString(16));
    const before = trips.length;
    if (await d.trip("d", { ip, url: "/x" }) === 200) sent.push(i);
    assert.equal(trips.length - before, sent.at(-1) === i ? 1 : 0);
  }
  assert.deepEqual(sent, c.sent);
});

test("XD035D decoy: the last 16 outstanding slots are kept for networks with none open (a flood of /32s cannot take them all)", async () => {
  let open; const opened = new Promise((x) => { open = x; });
  const { d, trips, errs } = decoyRep({ fetch: async (u, i) => { trips.push(JSON.parse(i.body)); await opened; return new Response("{}"); } });
  const ps = [];
  // 10 /16s x two /24s x 12 sources: 240 outstanding, every network with some open (under the 16 / 25 shares)
  for (let w = 0; w < 10; w++) for (const v of [0, 1]) for (let i = 0; i < 12; i++) ps.push(d.trip("d", { ip: `10.${w}.${v}.${i}`, url: "/x" }));
  ps.push(d.trip("d", { ip: "10.0.0.200", url: "/x" }));
  ps.push(d.trip("d", { ip: "10.9.1.200", url: "/x" }));
  for (let i = 0; i < 17; i++) ps.push(d.trip("d", { ip: `203.0.${113 + (i % 3)}.${i}`, url: "/x" }));  // quiet networks
  await sleep(50);
  assert.equal(trips.length, 240 + 3, "the flooding networks are refused past 240; one touch each from 3 quiet /24s");
  for (let i = 0; i < 20; i++) ps.push(d.trip("d", { ip: `198.18.${i}.1`, url: "/x" }));
  await sleep(50);
  assert.equal(trips.length, 256, "the reserve fills with first touches from quiet networks, then the 256 cap");
  open(); await Promise.all(ps);
  await sleep(1100);
  assert.deepEqual(errs.map((e) => e.message), ["decoy reporter: too many reports outstanding; 23 dropped"]);
});

test("XD035 decoy: the touch path is built from the raw target; ';params' (raw or encoded) never leave the server", async () => {
  const { d, trips } = decoyRep({ coalesceMs: 0 });
  for (const url of ["/a;token=x%2FS3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env?q=1", "/a%3btoken=x%2FS3CR3T/.env", "/a%253Btoken=S3CR3T/.env", "https://h.example/a;jsessionid=S3CR3T/.env#f"]) await d.trip("d", { ip: "203.0.113.9", url });
  await d.trip("d", { ip: "203.0.113.9", path: "/a;token=x/S3CR3T/.env" });
  assert.deepEqual(trips.map((x) => x.source.path), ["/a/.env", "/a/.env", "/a/.env", "/a/.env", "/a/.env", "/a"]);
});

test("W11B item 13 decoy: a fetch that ignores its signal (a hung DNS lookup) still ends the attempt at timeoutMs and frees its slot", async () => {
  const { d, errs } = decoyRep({ timeoutMs: 100, maxRetries: 0, fetch: () => new Promise(() => {}) });
  const start = Date.now();
  assert.equal(await d.trip("d", { ip: "203.0.113.9", url: "/x" }), 0, "unreachable: status 0");
  assert.ok(Date.now() - start < 1000, "bounded by timeoutMs");
  assert.ok(errs.some((e) => /no answer within 100 ms/.test(e.message)), errs.map((e) => e.message).join("; "));
});

