// Slam, end to end through this plug-in: a signed console answer carrying `slam` is passed to the guard untouched, and
// only a guard created with trap.slam applies it. Proves: a verified slam denies the proven path (observe mode too) and
// a slammed shipped rule blocks; forged answers, no opt-in, allowBlock: false, "/", wildcards, queries and unknown rules
// are refused; paths compare in one canonical form; a slam lasts at most a day per answer and expires; a later answer
// replaces the list; every slam applied and every request a slam denied is reported as a minimal signed trap event.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
// @ts-ignore: plain JS
import { createLiveGuard, RULE_IDS } from "@xtarwall/xdefend";
import { createConsoleReporter } from "../console.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = randomUUID();
const TRIP = randomBytes(32);
const DKEY = defendKey(TRIP);
const ATTACK = "/.env";
const req = (ip, url = "/", method = "GET") => ({ method, url, headers: { "user-agent": "t" }, ip });

/** a console that verifies every call and answers signed (or forged) with the given slam list (changeable). */
function fakeConsole(o = {}) {
  const sent = [];
  const state = { slam: o.slam };
  const fetch = async (url, init) => {
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(init.headers[DEFEND_SIGNATURE_HEADER] ?? "");
    assert.ok(m, "every call is signed");
    assert.equal(m[2], createHmac("sha256", DKEY).update(`${m[1]}.`).update(init.body).digest("hex"));
    if (o.trapDelay && url.endsWith("/trap")) await new Promise((r) => setTimeout(r, o.trapDelay));
    sent.push({ url, body: JSON.parse(init.body) });
    const ans = JSON.stringify({ orgId: ORG, mode: o.mode ?? "observe", ...(url.endsWith("/pull") ? { block: [], blockSeconds: 600, ...(state.slam !== undefined ? { slam: state.slam } : {}) } : {}) });
    return new Response(ans, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(o.sign === "bad" ? randomBytes(32) : DKEY, Date.now(), ans) } });
  };
  return { sent, state, reporter: () => createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), fetch, pullSeconds: 3600 }) };
}
const trapsOf = (c) => c.sent.filter((s) => s.url.endsWith("/api/defend/trap")).map((s) => s.body);

test("slam must-fire: a verified answer denies a proven path (observe mode too) and a slammed rule blocks; trap events are minimal", async () => {
  const SL = randomUUID(), SR = randomUUID();
  const rule = RULE_IDS.find((r) => r.includes("secret")) ?? RULE_IDS[0];
  const c = fakeConsole({ slam: [{ id: SL, path: "/api/export", method: "GET", seconds: 600 }, { id: SR, ruleId: rule, method: "GET", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  assert.equal(g.mode(), "observe");
  await g.pull(); await g.drain();
  assert.equal(g.trap().slam, true);
  assert.equal(g.trap().slams.length, 2);
  assert.equal((await g.decide(req("203.0.113.50", "/api/export"))).respond?.status, 403, "slammed path: 403 in observe mode");
  assert.equal((await g.decide(req("203.0.113.50", "/api/export/all"))).respond, null, "never the sub-tree below it (exact match)");
  assert.equal((await g.decide(req("203.0.113.50", "/api/exporter"))).respond, null, "a sibling path passes");
  assert.equal((await g.decide(req("203.0.113.50", "/api/export", "POST"))).respond, null, "another method passes");
  assert.equal((await g.decide(req("203.0.113.50", "/"))).respond, null, "ordinary traffic passes");
  const forced = await g.decide(req("203.0.113.51", ATTACK));
  assert.equal(forced.respond?.status, 403, "the slammed rule blocks in observe mode");
  assert.equal(forced.rule, rule);
  await g.drain();
  const traps = trapsOf(c);
  assert.deepEqual(new Set(traps.map((t) => t.kind)), new Set(["rule_slammed", "slam_blocked"]));
  assert.equal(traps.filter((t) => t.kind === "rule_slammed").length, 2, "one event per slam applied");
  for (const t of traps) {
    assert.deepEqual(Object.keys(t).sort(), ["count", "eventId", "kind", "observedAt", "orgId", "ref", "source", "v"]);
    assert.ok([SL, SR].includes(t.ref));
  }
  const ev = c.sent.filter((s) => s.url.endsWith("/api/defend/event")).map((s) => s.body);
  assert.ok(ev.some((e) => e.ruleId === rule && e.action === "blocked"), "a forced rule match is reported as blocked");
});

test("slam reports one trap event per block, per source and slam a minute; repeats ride along as a count", async () => {
  const SL = randomUUID();
  const c = fakeConsole({ slam: [{ id: SL, path: "/api/export", method: "GET", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  for (const ip of ["203.0.113.80", "203.0.113.81"]) assert.equal((await g.decide(req(ip, "/api/export"))).respond?.status, 403);
  await g.drain();
  let blocked = trapsOf(c).filter((t) => t.kind === "slam_blocked");
  assert.deepEqual(blocked.map((t) => t.source.ip).sort(), ["203.0.113.80", "203.0.113.81"], "one event for each blocked source");
  for (let i = 0; i < 3; i++) assert.equal((await g.decide(req("203.0.113.80", "/api/export"))).respond?.status, 403);
  await g.drain();
  assert.equal(trapsOf(c).filter((t) => t.kind === "slam_blocked").length, 2, "repeats within a minute are coalesced");
  assert.equal(trapsOf(c).filter((t) => t.kind === "slam_blocked")[0].count, 1);
});

test("slam must-not-fire: forged signature, no opt-in, allowBlock:false, '/' or wildcards or a query, unknown rule, bad ids", async () => {
  const good = [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }];
  const cases = [
    ["forged signature", fakeConsole({ slam: good, sign: "bad" }), { slam: true }],
    ["not opted in", fakeConsole({ slam: good }), {}],
    ["opted in with a non-true value", fakeConsole({ slam: good }), { slam: "yes" }],
    ["allowBlock:false", fakeConsole({ slam: good }), { slam: true, allowBlock: false }],
    ["root path", fakeConsole({ slam: [{ id: randomUUID(), path: "/", method: "GET", seconds: 600 }] }), { slam: true }],
    ["wildcard", fakeConsole({ slam: [{ id: randomUUID(), path: "/*", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/*", method: "GET", seconds: 600 }, { id: randomUUID(), path: "//", method: "GET", seconds: 600 }] }), { slam: true }],
    ["query or fragment", fakeConsole({ slam: [{ id: randomUUID(), path: "/a?b=1", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/export#x", method: "GET", seconds: 600 }] }), { slam: true }],
    ["unknown rule", fakeConsole({ slam: [{ id: randomUUID(), ruleId: "no.such-rule", method: "GET", seconds: 600 }] }), { slam: true }],
    ["not a uuid id", fakeConsole({ slam: [{ id: "slam-1", path: "/api/export", method: "GET", seconds: 600 }] }), { slam: true }],
    ["no seconds", fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 0 }, { id: randomUUID(), path: "/api/export", method: "GET" }] }), { slam: true }],
    ["no method", fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", seconds: 600 }, { id: randomUUID(), path: "/api/export", method: null, seconds: 600 }, { id: randomUUID(), path: "/api/export", method: "get", seconds: 600 }, { id: randomUUID(), ruleId: RULE_IDS[0], seconds: 600 }] }), { slam: true }],
  ];
  for (const [why, c, t] of cases) {
    const trap = Object.prototype.hasOwnProperty.call(t, "slam") ? { slam: t.slam } : {};
    const g = createLiveGuard({ reporter: c.reporter(), allowBlock: t.allowBlock, trap });
    await g.pull(); await g.drain();
    assert.equal(g.trap().slams.length, 0, why);
    assert.equal((await g.decide(req("203.0.113.60", "/api/export"))).respond, null, why);
    assert.equal((await g.decide(req("203.0.113.60", "/"))).respond, null, why);
    assert.equal(trapsOf(c).length, 0, `${why}: nothing reported`);
  }
  // no trap option at all: the default guard never applies a slam
  const c = fakeConsole({ slam: good });
  const g = createLiveGuard({ reporter: c.reporter() });
  await g.pull(); await g.drain();
  assert.deepEqual(g.trap(), { slam: false, slams: [] });
  assert.equal((await g.decide(req("203.0.113.61", "/api/export"))).respond, null);
});

test("slam paths are canonicalised on both sides: //, case, ;params, dot segments, %2e; HEAD counts as GET", async () => {
  const c = fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  for (const u of ["//api/export", "/api//export", "/API/Export", "/api/export;x", "/api;y/export", "/api/x/../export", "/api/x/..;/export",
    "/api/%2e%2e/api/export", "/api/%2E%2E/api/export", "/api/./export", "/api/export/", "/a/../api/export", "/api\\export", "/api/export?x=1"])
    assert.equal((await g.decide(req("203.0.113.70", u))).respond?.status, 403, u);
  assert.equal((await g.decide(req("203.0.113.70", "/api/export", "HEAD"))).respond?.status, 403, "HEAD is GET");
  assert.equal((await g.decide(req("203.0.113.70", "/api/exporter"))).respond, null, "a sibling path passes");
  assert.equal((await g.decide(req("203.0.113.70", "/api/export;j=1/all"))).respond, null, "a sub-path passes (exact match)");
  assert.equal((await g.decide(req("203.0.113.70", "/api/export", "POST"))).respond, null, "another method passes");
  const cs = fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }] });
  const g2 = createLiveGuard({ reporter: cs.reporter(), trap: { slam: true, caseSensitivePaths: true } });
  await g2.pull(); await g2.drain();
  assert.equal((await g2.decide(req("203.0.113.71", "/API/export"))).respond, null, "case-sensitive routes: another case passes");
  assert.equal((await g2.decide(req("203.0.113.71", "//api/./export"))).respond?.status, 403, "still canonical otherwise");
  assert.equal((await g2.decide(req("203.0.113.71", "/api/export", "DELETE"))).respond, null, "only the slam's own method");
  for (const p of ["/a/..", "/;x", "/./", "/a/../..", "/%2e%2e/"]) {
    const cb = fakeConsole({ slam: [{ id: randomUUID(), path: p, method: "GET", seconds: 600 }] });
    const g3 = createLiveGuard({ reporter: cb.reporter(), trap: { slam: true } });
    await g3.pull(); await g3.drain();
    assert.equal(g3.trap().slams.length, 0, `a slam that canonicalises to "/" is refused: ${p}`);
  }
});

test("slam expiry: each slam ends at its seconds, at most one day per answer, and a later answer replaces the list", async () => {
  let t = Date.now();
  const A = randomUUID(), B = randomUUID();
  // only the guard's clock moves; the reporter keeps real time, so the answers' signatures stay inside their window
  const c = fakeConsole({ slam: [{ id: A, path: "/api/export", method: "GET", seconds: 60 }, { id: B, path: "/api/report", method: "GET", seconds: 10 * 86_400 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true }, now: () => t });
  await g.pull(); await g.drain();
  assert.equal(g.trap().slams.length, 2);
  assert.ok(g.trap().slams.every((s) => s.until <= t + 86_400_000), "never more than a day");
  t += 61_000;
  assert.equal((await g.decide(req("203.0.113.90", "/api/export"))).respond, null, "expired after its seconds");
  assert.equal((await g.decide(req("203.0.113.90", "/api/report"))).respond?.status, 403, "the other one still holds");
  t += 86_400_000;
  assert.equal((await g.decide(req("203.0.113.90", "/api/report"))).respond, null, "ten days asked, one day given");
  assert.deepEqual(g.trap().slams, []);
  // collected again: on again (for at most a day); then the console drops it and the next answer clears it
  await g.pull(); await g.drain();
  assert.equal((await g.decide(req("203.0.113.91", "/api/report"))).respond?.status, 403, "re-collected while on the list");
  c.state.slam = [];
  await g.pull(); await g.drain();
  assert.equal((await g.decide(req("203.0.113.91", "/api/report"))).respond, null, "an answer with an empty list replaces it");
  // an answer with no `slam` field leaves the list alone
  c.state.slam = [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }];
  await g.pull(); await g.drain();
  c.state.slam = undefined;
  await g.pull(); await g.drain();
  assert.equal(g.trap().slams.length, 1);
});

test("the plug-in passes slam through untouched and never creates one; trap() sends only slam kinds", async () => {
  const sent = [];
  const fetch = async (url, init) => { sent.push({ url, body: JSON.parse(init.body) }); return new Response("", { status: 200 }); };
  const r = createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), fetch, pullSeconds: 3600 });
  r.attach({ apply() {}, onError() {} });
  assert.equal(r.trap("tarpit", { ip: "203.0.113.1" }), undefined, "not a slam kind: ignored");
  assert.equal(r.trap("evict_requested", { ip: "203.0.113.1" }), undefined);
  assert.equal(await r.trap("slam_blocked", { ip: "203.0.113.1", path: "/api/export", ref: "not-a-uuid", count: 2, sessionId: "sess-SECRET" }), 200);
  await r.drain();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].url, "https://console.test/api/defend/trap");
  assert.equal(sent[0].body.ref, null, "a ref that is not a slam id is dropped");
  assert.ok(!JSON.stringify(sent[0].body).includes("SECRET"), "only documented fields leave the app");
  // what the guard is handed: the verified answer's slam value, exactly as the console sent it
  const slam = [{ id: randomUUID(), path: "/api/export", seconds: 600, extra: { keep: true } }];
  const ans = JSON.stringify({ orgId: ORG, mode: "observe", slam });
  const got = [];
  const r2 = createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), pullSeconds: 3600,
    fetch: async () => new Response(ans, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(DKEY, Date.now(), ans) } }) });
  r2.attach({ apply: (j) => got.push(j), onError() {} });
  await r2.pull(); await r2.drain();
  assert.deepEqual(got[0].slam, slam);
});

// ---- slam fix round (engine f691e83, slam-review-2026-12-06 H2 + M2): the guard matches the engine guard ------------

test("exact match: a slam blocks its own path only, never the paths below it", async () => {
  const c = fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/wallet", method: "GET", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  assert.equal((await g.decide(req("203.0.113.100", "/api/export"))).respond?.status, 403, "the slammed path itself");
  assert.equal((await g.decide(req("203.0.113.100", "/api/wallet"))).respond?.status, 403, "the other slammed path itself");
  for (const u of ["/api/export/x", "/api/export/all", "/api/wallet/deposit", "/api/wallet/history/2026", "/api/wallet%2fdeposit", "/api/walletx", "/api/exports"])
    assert.equal((await g.decide(req("203.0.113.100", u))).respond, null, u);
});

test("method: a GET slam blocks GET (and HEAD) only; POST and DELETE on the same path are still served; a HEAD slam is GET", async () => {
  const c = fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/report", method: "HEAD", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  assert.equal((await g.decide(req("203.0.113.101", "/api/export", "GET"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.101", "/api/export", "HEAD"))).respond?.status, 403, "HEAD is GET");
  for (const m of ["POST", "DELETE", "PUT", "PATCH"])
    assert.equal((await g.decide(req("203.0.113.101", "/api/export", m))).respond, null, m);
  assert.equal(g.trap().slams.find((s) => s.path === "/api/report").method, "GET", "a HEAD slam is stored as GET");
  assert.equal((await g.decide(req("203.0.113.101", "/api/report", "GET"))).respond?.status, 403);
  assert.equal((await g.decide(req("203.0.113.101", "/api/report", "POST"))).respond, null);
});

test("an empty slam list from the console clears every active slam", async () => {
  const c = fakeConsole({ slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/report", method: "POST", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  assert.equal(g.trap().slams.length, 2);
  assert.equal((await g.decide(req("203.0.113.102", "/api/export"))).respond?.status, 403);
  c.state.slam = [];
  await g.pull(); await g.drain();
  assert.deepEqual(g.trap().slams, [], "slam: [] drops the whole list");
  assert.equal((await g.decide(req("203.0.113.102", "/api/export"))).respond, null, "served again");
  assert.equal((await g.decide(req("203.0.113.102", "/api/report", "POST"))).respond, null, "served again");
});

test("a slam with no method is refused; a well-formed one in the same answer still applies", async () => {
  const OK = randomUUID();
  const c = fakeConsole({ slam: [
    { id: randomUUID(), path: "/api/export", seconds: 600 },
    { id: randomUUID(), path: "/api/admin", method: null, seconds: 600 },
    { id: randomUUID(), ruleId: RULE_IDS[0], seconds: 600 },
    { id: OK, path: "/api/report", method: "GET", seconds: 600 },
  ] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull(); await g.drain();
  assert.deepEqual(g.trap().slams.map((s) => s.id), [OK], "only the slam with a method is kept");
  for (const m of ["GET", "POST", "DELETE"]) {
    assert.equal((await g.decide(req("203.0.113.103", "/api/export", m))).respond, null, `no-method slam never blocks ${m}`);
    assert.equal((await g.decide(req("203.0.113.103", "/api/admin", m))).respond, null, `null-method slam never blocks ${m}`);
  }
  assert.equal((await g.decide(req("203.0.113.103", "/api/report"))).respond?.status, 403, "the sibling slam blocks");
  await g.drain();
  assert.deepEqual(trapsOf(c).filter((t) => t.kind === "rule_slammed").map((t) => t.ref), [OK], "only the kept slam is reported as applied");
});

test("Workers: the pull's promise holds the rule_slammed trap events its answer started (waitUntil keeps them)", async () => {
  const c = fakeConsole({ trapDelay: 50, slam: [{ id: randomUUID(), path: "/api/export", method: "GET", seconds: 600 }, { id: randomUUID(), path: "/api/import", method: "POST", seconds: 600 }] });
  const g = createLiveGuard({ reporter: c.reporter(), trap: { slam: true } });
  await g.pull();  // no drain: only what the returned promise holds
  assert.equal(trapsOf(c).filter((t) => t.kind === "rule_slammed").length, 2, "both trap events sent before the pull's promise settles");
  await g.drain();
});
