// The local hint (guard.js hintOnce): in local-only mode, the first rule match a process records (observe) or the first
// request it blocks (block mode) logs ONE console.info line saying what happened and what XShield adds. Proves: once
// per process across guards, never for ordinary requests, never with a reporter, off with hints: false (which does not
// use up the line), and the line never carries request data. Each test loads its own copy of guard.js (a fresh module
// = a fresh process as far as the once-only flag is concerned).
import { test } from "node:test";
import assert from "node:assert/strict";

let n = 0;
const freshGuard = async () => (await import(new URL(`../guard.js?hints=${n++}`, import.meta.url).href)).createLiveGuard;
const req = (url, ip = "203.0.113.5") => ({ method: "GET", url, headers: { "user-agent": "t" }, ip });

/** run fn with console.info captured; returns the captured lines */
async function captured(fn) {
  const real = console.info;
  const lines = [];
  console.info = (...a) => { lines.push(a.join(" ")); };
  try { await fn(lines); } finally { console.info = real; }
  return lines;
}

test("observe mode: one line on the first match, then never again in this process (across guards)", async () => {
  const createLiveGuard = await freshGuard();
  const lines = await captured(async (seen) => {
    const g = createLiveGuard();
    assert.equal((await g.decide(req("/"))).respond, null);
    assert.equal(seen.length, 0, "an ordinary request logs nothing");
    assert.equal((await g.decide(req("/.env"))).rule, "probe.secret-file");
    for (let i = 0; i < 5; i++) await g.decide(req("/.git/config", `198.51.100.${i}`));
    const g2 = createLiveGuard({ mode: "block" });
    assert.equal((await g2.decide(req("/.env"))).respond?.status, 403);
  });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^\[xdefend\] recorded a match and let the request through \(rule probe\.secret-file, observe mode\)/);
  assert.match(lines[0], /XShield from xtarwall\.com/);
  assert.match(lines[0], /early access/);
  assert.match(lines[0], /hints: false/);
});

test("block mode: one line on the first block", async () => {
  const createLiveGuard = await freshGuard();
  const lines = await captured(async () => {
    const g = createLiveGuard({ mode: "block" });
    assert.equal((await g.decide(req("/.env"))).respond?.status, 403);
    assert.equal((await g.decide(req("/.env", "203.0.113.6"))).respond?.status, 403);
  });
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^\[xdefend\] blocked a request with 403 \(rule probe\.secret-file, block mode\)/);
});

test("hints: false never logs, and does not use up the process's one line", async () => {
  const createLiveGuard = await freshGuard();
  const off = await captured(async () => {
    const g = createLiveGuard({ hints: false, mode: "block" });
    for (let i = 0; i < 3; i++) await g.decide(req("/.env", `198.51.100.${i}`));
  });
  assert.deepEqual(off, []);
  const on = await captured(async () => { await createLiveGuard().decide(req("/.env")); });
  assert.equal(on.length, 1, "a later guard with hints on still gets the one line");
});

test("with a reporter (a console is connected) the hint never shows", async () => {
  const createLiveGuard = await freshGuard();
  const reporter = { attach: () => {}, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  const lines = await captured(async () => {
    const g = createLiveGuard({ reporter, mode: "block" });
    await g.decide(req("/.env"));
    await createLiveGuard({ reporter }).decide(req("/.env"));
  });
  assert.deepEqual(lines, []);
});

test("the line carries no request data, and a throwing console never breaks the request", async () => {
  let createLiveGuard = await freshGuard();
  const lines = await captured(async () => {
    await createLiveGuard().decide({ method: "GET", url: "/a/.env?q=<script>alert(1)</script>", headers: { "user-agent": "evil\nagent" }, ip: "192.0.2.77" });
  });
  assert.equal(lines.length, 1);
  for (const bad of ["/a/.env", "script", "192.0.2.77", "evil"]) assert.ok(!lines[0].includes(bad), `line holds ${bad}`);
  createLiveGuard = await freshGuard();
  const real = console.info;
  console.info = () => { throw new Error("console down"); };
  try {
    const d = await createLiveGuard({ mode: "block" }).decide(req("/.env"));
    assert.equal(d.respond?.status, 403, "the decision stands");
  } finally { console.info = real; }
});
