// Slam in the core guard alone (no network code): a reporter that hands the guard an already-verified answer stands in
// for @xtarwall/xdefend-console (whose signature checks are tested in console/test/defend-slam.test.js). Proves: slam is
// off unless trap.slam is true; with it, only well-formed entries apply; a slam is reported through the reporter's
// optional trap() and the guard works without one; local-only guards never hold a slam.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { createLiveGuard, RULE_IDS } from "../index.js";

const req = (ip, url = "/", method = "GET") => ({ method, url, headers: { "user-agent": "t" }, ip });
function fakeReporter(withTrap = true) {
  const traps = [];
  let sink = null;
  const r = { attach: (s) => { sink = s; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {} };
  if (withTrap) r.trap = (kind, info) => { traps.push({ kind, ...info }); return undefined; };
  return { r, traps, answer: (j) => sink.apply(j) };
}

test("slam is off by default and in local-only mode", async () => {
  assert.deepEqual(createLiveGuard().trap(), { slam: false, slams: [] });
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r });
  f.answer({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }] });
  assert.deepEqual(g.trap(), { slam: false, slams: [] });
  assert.equal((await g.decide(req("203.0.113.5", "/api/export"))).respond, null);
  assert.equal(f.traps.length, 0);
});

test("trap.slam: a handed-over slam denies its path in observe mode and is reported once applied, once per block", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/api/export", method: "POST", seconds: 600 }, { id: randomUUID(), path: "/*", method: "POST", seconds: 600 }, { id: randomUUID(), ruleId: "no.such-rule", method: "POST", seconds: 600 }] });
  assert.equal(g.trap().slams.length, 1, "the wildcard and the unknown rule are dropped");
  assert.equal((await g.decide(req("203.0.113.6", "/api/export", "POST"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.6", "/api/export", "GET"))).respond, null, "only the proven method");
  assert.deepEqual(f.traps.map((t) => [t.kind, t.ref]), [["rule_slammed", id], ["slam_blocked", id]]);
  f.answer({ slam: [{ id, path: "/api/export", method: "POST", seconds: 600 }] });
  assert.equal(f.traps.filter((t) => t.kind === "rule_slammed").length, 1, "the same slam is reported as applied once");
});

test("trap.slam with a slammed shipped rule: blocks in observe mode; a reporter without trap() still works", async () => {
  const f = fakeReporter(false);  // a reporter without trap(): the guard still applies the slam
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const rule = RULE_IDS.find((r) => r.includes("secret")) ?? RULE_IDS[0];
  assert.equal((await g.decide(req("203.0.113.7", "/.env"))).respond, null, "observe mode: through before the slam");
  f.answer({ slam: [{ id: randomUUID(), ruleId: rule, method: "GET", seconds: 600 }] });
  const d = await g.decide(req("203.0.113.7", "/.env"));
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, rule);
  assert.equal((await g.decide(req("203.0.113.7", "/"))).respond, null);
});

// ---- slam fix round (engine f691e83): exact path, the one method, [] clears, no method refused, one clean-up step ----
import { slamPath } from "../guard.js";

test("slam fix round: exact path only, the slam's one method only, a no-method slam refused, [] clears the list", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const OK = randomUUID();
  f.answer({ slam: [{ id: OK, path: "/api/export", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/admin", seconds: 600 }, { id: randomUUID(), path: "/api/admin", method: null, seconds: 600 }] });
  assert.deepEqual(g.trap().slams.map((s) => s.id), [OK], "the slams with no method are dropped");
  assert.equal((await g.decide(req("203.0.113.8", "/api/export"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.8", "/api/export", "HEAD"))).respond?.status, 403, "HEAD is GET");
  for (const u of ["/api/export/x", "/api/export/all/2026", "/api/exporter"]) assert.equal((await g.decide(req("203.0.113.8", u))).respond, null, u);
  for (const m of ["POST", "DELETE"]) assert.equal((await g.decide(req("203.0.113.8", "/api/export", m))).respond, null, m);
  for (const m of ["GET", "DELETE"]) assert.equal((await g.decide(req("203.0.113.8", "/api/admin", m))).respond, null, `no-method slam: ${m} served`);
  f.answer({ slam: [] });
  assert.deepEqual(g.trap().slams, [], "an empty list clears every slam");
  assert.equal((await g.decide(req("203.0.113.8", "/api/export"))).respond, null);
});

test("slamPath is the engine guard's clean-up step: same results (engine f691e83 engine/src/defend/guard.js)", () => {
  // expected values computed with the engine's own slamPath at f691e83; any drift here means the two sides disagree
  const cases = [
    ["/api/export", false, "/api/export"], ["/API/Export", false, "/api/export"], ["/API/Export", true, "/API/Export"],
    ["//api//export/", false, "/api/export"], ["/api/x/../export", false, "/api/export"], ["/a/..;/admin", false, "/admin"],
    ["/api;y/export;x", false, "/api/export"], ["/api\\export", false, "/api/export"], ["/api/%2e%2e/api/export", false, "/api/export"],
    ["/static/../api", false, "/api"], ["/", false, null], ["/a/..", false, null], ["/%2e%2e/", false, null], ["/*", false, null],
    ["/api/*", false, null], ["/a?b=1", false, null], ["/a#b", false, null], ["/a b", false, null], ["api", false, null],
    ["/" + "a".repeat(256), false, null], [null, false, null],
  ];
  for (const [p, cs, want] of cases) assert.equal(slamPath(p, cs), want, String(p));
});

test("XD031: a slammed body-reading rule refuses an unscanned upload in observe mode; other slams do not", async () => {
  const up = (url, method = "POST") => ({ method, url, headers: { "user-agent": "t" }, ip: "203.0.113.20", unscanned: true });
  for (const [ruleId, want] of [["ssrf.metadata-host", 403], ["money.negative-amount", 403], ["probe.secret-file", null]]) {
    const f = fakeReporter();
    const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, strictUploads: true, hints: false });
    f.answer({ slam: [{ id: randomUUID(), ruleId, method: "POST", seconds: 600 }] });
    const d = await g.decide(up("/upload"));
    assert.equal(d.respond?.status ?? null, want, ruleId);
    assert.equal(d.rule, "body.unscanned");
    // the slam's one method only: a GET upload is not under the POST slam
    assert.equal((await g.decide(up("/upload", "PUT"))).respond, null, `${ruleId} other method`);
  }
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });  // strictUploads off: as block mode, never wider
  f.answer({ slam: [{ id: randomUUID(), ruleId: "ssrf.metadata-host", method: "POST", seconds: 600 }] });
  assert.equal((await g.decide(up("/upload"))).respond, null);
});

test("XD031: SLAM_BODY_RULES is every rule whose procedure reads the body", async () => {
  const { SLAM_BODY_RULES } = await import("../guard.js");
  const { readFileSync } = await import("node:fs");
  const spec = JSON.parse(readFileSync(new URL("../rules/rules.json", import.meta.url), "utf8"));
  assert.deepEqual([...SLAM_BODY_RULES].sort(), spec.rules.filter((r) => /\bbody\b/.test(r.procedure)).map((r) => r.id).sort());
});

test("XD031: a raw '#' or an over-long raw path is refused only while a slam is active, reported with ref null", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  f.answer({ slam: [{ id: randomUUID(), path: "/admin", method: "GET", seconds: 600 }] });
  assert.equal((await g.decide(req("203.0.113.21", "/x#/../admin"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.21", "/" + "a/".repeat(2047) + "../".repeat(2048) + "admin"))).respond?.status, 403);
  assert.deepEqual(f.traps.filter((t) => t.kind === "slam_blocked").map((t) => t.ref), [null]);  // coalesced: one source, one ref
  f.answer({ slam: [] });
  assert.equal((await g.decide(req("203.0.113.21", "/x#/../admin"))).respond, null);
});

test("XD031 fix round (HIGH): an observe-only match of another rule never skips the forced body refusal", async () => {
  const events = [];
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, strictUploads: true, hints: false, onEvent: (e) => events.push(e) });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  const d = await g.decide({ ...req("203.0.113.21", "/.env", "POST"), unscanned: true });
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, "probe.secret-file");
  // the matched rule is reported once, as observed (it did not block on its own)
  assert.deepEqual(events.filter((e) => e.type === "rule_match").map((e) => [e.ruleId, e.action]), [["probe.secret-file", "observed"]]);
  // a body cut at maxBody under the slammed body rule: refused even with strictUploads off and another rule matched
  const g2 = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  assert.equal((await g2.decide({ ...req("203.0.113.22", "/.env", "POST"), body: "a".repeat(16385) })).respond?.status, 403);
  assert.equal((await g2.decide({ ...req("203.0.113.22", "/.env", "POST"), body: "a".repeat(16384) })).respond, null);
});
