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

test("XD031C (HIGH): a body the guard cannot read as text counts as unread: a slammed body-reading rule refuses it", async () => {
  const cyc = { amount: -5 }; cyc.self = cyc;
  let deep = { amount: -5 }; for (let i = 0; i < 200_000; i++) deep = { a: deep };
  const bodies = { cyc, deep, big: { n: 10n }, json: { toJSON() { throw new Error("x"); } }, u8: new Uint8Array([45, 53]), buf: Buffer.from('{"amount":-5}'), ab: new ArrayBuffer(4), dv: new DataView(new ArrayBuffer(4)) };
  for (const ruleId of ["money.negative-amount", "ssrf.metadata-host"]) {
    for (const [name, body] of Object.entries(bodies)) {
      const f = fakeReporter();
      const errs = [];
      const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, onError: (e) => errs.push(e) });
      f.answer({ slam: [{ id: randomUUID(), ruleId, method: "POST", seconds: 600 }] });
      const d = await g.decide({ ...req("203.0.113.23", "/pay", "POST"), body });
      assert.equal(d.respond?.status, 403, `${ruleId} ${name}`);
      assert.equal(d.rule, "body.unscanned", `${ruleId} ${name}`);
      assert.deepEqual(errs, [], `${ruleId} ${name}`);
    }
  }
  // no slam, or a slam on a rule that reads no body: the request goes on (observe mode)
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  assert.equal((await g.decide({ ...req("203.0.113.24", "/pay", "POST"), body: cyc })).respond, null);
  f.answer({ slam: [{ id: randomUUID(), ruleId: "probe.secret-file", method: "POST", seconds: 600 }] });
  assert.equal((await g.decide({ ...req("203.0.113.24", "/pay", "POST"), body: cyc })).respond, null);
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  assert.equal((await g.decide({ ...req("203.0.113.24", "/pay", "POST"), body: { amount: 5 } })).respond, null);
});

test("XD031C (HIGH): info.bodyTruncated (a caller that did not read the body whole) is refused under a slammed body rule", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  assert.equal((await g.decide({ ...req("203.0.113.25", "/pay", "POST"), body: "x", bodyTruncated: true })).respond?.status, 403);
  // another rule matched observe-only: still refused, that rule kept
  const d = await g.decide({ ...req("203.0.113.25", "/.env", "POST"), bodyTruncated: true });
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, "probe.secret-file");
  assert.equal((await g.decide({ ...req("203.0.113.25", "/pay", "POST"), body: "x" })).respond, null);
  f.answer({ slam: [] });
  assert.equal((await g.decide({ ...req("203.0.113.25", "/pay", "POST"), body: "x", bodyTruncated: true })).respond, null);
});

test("XD031C: a slammed rule refuses a split absolute-form target (empty authority, '\\' in the authority)", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "probe.secret-file", method: "GET", seconds: 600 }] });
  for (const url of ["http:///ok", "http://\\ok", "http://h.example\\a/ok"]) assert.equal((await g.decide(req("203.0.113.26", url))).respond?.status, 403, url);
  assert.equal((await g.decide(req("203.0.113.26", "http://h.example/ok"))).respond, null);
  f.answer({ slam: [] });
  assert.equal((await g.decide(req("203.0.113.26", "http:///ok"))).respond, null);
});

test("XD031C: the built-in Worker marks a body it did not read whole, so a slammed body rule refuses it", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, workerInspectBody: true, maxBody: 64 });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  const h = g.worker(async () => new Response("ok"));
  const post = (body, type = "application/json", extra = {}) => h(new Request("https://h.example/pay", { method: "POST", headers: { "content-type": type, "cf-connecting-ip": "203.0.113.27", ...extra }, body }), {}, {});
  assert.equal((await post('{"amount":5}')).status, 200);
  assert.equal((await post('{"amount":-5}')).status, 403);  // read and matched
  assert.equal((await post(JSON.stringify({ note: "a".repeat(80), amount: -5 }))).status, 403);  // Content-Length past maxBody: not read
  assert.equal((await post("amount=-5", "application/x-www-form-urlencoded")).status, 403);  // not JSON: not read
  assert.equal((await h(new Request("https://h.example/pay", { headers: { "cf-connecting-ip": "203.0.113.27" } }), {}, {})).status, 200);  // no body
  f.answer({ slam: [] });
  assert.equal((await post("amount=-5", "application/x-www-form-urlencoded")).status, 200);
});

// ---- XD031D (review REVIEW-XD-PR89) ----
import { gzipSync } from "node:zlib";
import { bodyText, decideViews } from "../front/shared.js";

test("XD031D M1: the built-in Worker marks a content-encoded, non-UTF-8 or doubly labelled body unread (403 under a slammed body rule)", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, workerInspectBody: true });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  const h = g.worker(async () => new Response("ok"));
  const post = (body, headers) => h(new Request("https://h.example/pay", { method: "POST", headers: { "cf-connecting-ip": "203.0.113.40", ...headers }, body }), {}, {});
  const neg = '{"amount":-5}', pos = '{"amount":5}';
  const u16 = (s) => Buffer.from(s, "utf16le");
  assert.equal((await post(gzipSync(pos), { "content-type": "application/json", "content-encoding": "gzip" })).status, 403, "gzip");
  assert.equal((await post(u16(pos), { "content-type": "application/json; charset=utf-16le" })).status, 403, "utf-16le");
  assert.equal((await post(pos, { "content-type": "application/json; charset=utf-8; charset=utf-16" })).status, 403, "two charsets");
  assert.equal((await post(pos, { "content-type": "application/json, text/plain" })).status, 403, "two Content-Type values");
  assert.equal((await post(pos, { "content-type": "application/json; charset=windows-1252" })).status, 403, "another charset");
  assert.equal((await post(pos, { "content-type": "application/json; charset=UTF-8", "content-encoding": "identity" })).status, 200, "utf-8 + identity");
  assert.equal((await post(neg, { "content-type": "application/json; charset=utf-8" })).status, 403, "read and matched");
  assert.equal((await post(u16(neg), { "content-type": "application/json" })).status, 403, "UTF-16 with no charset: NULs removed, read and matched");
  f.answer({ slam: [] });
  assert.equal((await post(gzipSync(neg), { "content-type": "application/json", "content-encoding": "gzip" })).status, 200, "no slam: unchanged");
});

test("XD031D M1 regression guard: with NO slam, a block-mode Worker still reads and matches a JSON body whose headers carry a problem (as main did)", async () => {
  const g = createLiveGuard({ mode: "block", allowBlock: true, hints: false, workerInspectBody: true });
  const h = g.worker(async () => new Response("ok"));
  const post = (body, headers) => h(new Request("https://h.example/pay", { method: "POST", headers: { "cf-connecting-ip": "203.0.113.41", ...headers }, body }), {}, {});
  const neg = '{"amount":-5}', pos = '{"amount":5}';
  assert.equal((await post(neg, { "content-type": "application/json; charset=windows-1252" })).status, 403, "windows-1252 label: still read, still matched");
  assert.equal((await post(neg, { "content-type": "application/json, text/plain" })).status, 403, "two Content-Type values: still read, still matched");
  assert.equal((await post(pos, { "content-type": "application/json; charset=windows-1252" })).status, 200, "a clean body with that label is not refused without a slam");
});

test("XD031D M1: the Worker's header checks stay in step with front/shared.js bodyText (any problem there is unread here)", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, workerInspectBody: true });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  const h = g.worker(async () => new Response("ok"));
  const body = '{"amount":5}';
  const types = ["application/json", "application/json; charset=utf-8", "application/json; charset=\"UTF-8\"", "application/json;charset=us-ascii",
    "application/json; charset=utf-7", "application/json; charset=utf-16", "application/json; charset=utf8; charset=utf8", "application/json, application/json",
    "application/json; charset=ebcdic"];
  const encs = [undefined, "identity", "gzip", "br", "identity, gzip", "deflate"];
  for (const ct of types) for (const ce of encs) {
    const headers = { "content-type": ct, "cf-connecting-ip": "203.0.113.41", ...(ce ? { "content-encoding": ce } : {}) };
    const r = bodyText({ contentType: ct, contentEncoding: ce, bytes: new TextEncoder().encode(body), more: false }, 65536);
    const status = (await h(new Request("https://h.example/pay", { method: "POST", headers, body }), {}, {})).status;
    if (r.cut || r.problem) assert.equal(status, 403, `${ct} | ${ce}: bodyText says ${r.problem?.reason}`);
    else if (r.views.length === 1) assert.equal(status, 200, `${ct} | ${ce}`);
  }
});

test("XD031D M2: Express: a body no parser consumed is unread under a slammed body rule (Express 4 {} and Express 5 undefined)", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false });
  const mw = g.express();
  const run = (r) => new Promise((resolve) => {
    const res = { statusCode: 200, setHeader() {}, end() { resolve(res.statusCode); } };
    mw({ method: "POST", url: "/pay", socket: { remoteAddress: "203.0.113.42" }, ...r }, res, () => resolve("next"));
  });
  const json = { "content-type": "application/json", "content-length": "15" };
  const cases = {
    express5Undefined: { headers: json, body: undefined },
    express4Empty: { headers: json, body: {} },
    chunkedUndefined: { headers: { "content-type": "application/json", "transfer-encoding": "chunked" }, body: undefined },
  };
  for (const [name, r] of Object.entries(cases)) assert.equal(await run(r), "next", `no slam: ${name}`);
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  for (const [name, r] of Object.entries(cases)) assert.equal(await run(r), 403, name);
  // read by a parser: Express 4 sets req._body, Express 5 ends the stream; a request with no body is never unread
  assert.equal(await run({ headers: json, body: {}, _body: true }), "next", "express 4 parsed {}");
  assert.equal(await run({ headers: { ...json, "content-length": "2" }, body: {}, readableEnded: true }), "next", "express 5 parsed {}");
  // 0.1.10 item 20: the stream ENDED because something else read it (busboy / multer / a manual read), then a parser left
  // {} with no req._body: the guard never saw those bytes, so it is unread (Express 4 and 5 alike)
  assert.equal(await run({ headers: json, body: {}, readableEnded: true }), 403, "stream read elsewhere, then a parser's {}");
  assert.equal(await run({ headers: json, body: Object.create(null), readableEnded: true }), 403, "multer's null-prototype {} for a file-only form");
  assert.equal(await run({ headers: { "content-type": "multipart/form-data; boundary=x", "transfer-encoding": "chunked" }, body: {}, readableEnded: true }), 403, "chunked, read elsewhere");
  // PR #116 review LOW: a 1-2 byte {} counts as read only when its stream ENDED (Express 5's parse); never read = unread
  assert.equal(await run({ headers: { ...json, "content-length": "1" }, body: {}, readableEnded: false }), 403, "a 1-byte body nobody read");
  assert.equal(await run({ headers: { ...json, "content-length": "1" }, body: {}, readableEnded: true }), "next", "a 1-byte body a parser read");
  assert.equal(await run({ headers: json, body: { amount: 5 } }), "next", "parsed body");
  assert.equal(await run({ headers: json, body: { amount: -5 } }), 403, "parsed and matched");
  assert.equal(await run({ headers: { "content-length": "0" }, body: undefined }), "next", "no body");
  assert.equal(await run({ headers: {}, body: {} }), "next", "no body, {}");
  // REVIEW-AUTO-XD031 13: HTTP/2 carries neither Content-Length nor Transfer-Encoding; a stream that did not end with
  // its headers has a body
  const h2 = { "content-type": "application/json" };
  assert.equal(await run({ headers: h2, body: undefined, httpVersionMajor: 2, stream: { endAfterHeaders: false } }), 403, "h2 unparsed body");
  assert.equal(await run({ headers: h2, body: {}, httpVersionMajor: 2, stream: { endAfterHeaders: false } }), 403, "h2 express 4 {}");
  assert.equal(await run({ headers: h2, body: {}, _body: true, httpVersionMajor: 2, stream: { endAfterHeaders: false } }), "next", "h2 parsed {}");
  assert.equal(await run({ headers: h2, body: { amount: 5 }, httpVersionMajor: 2, stream: { endAfterHeaders: false } }), "next", "h2 parsed body");
  assert.equal(await run({ headers: {}, body: undefined, httpVersionMajor: 2, stream: { endAfterHeaders: true } }), "next", "h2 no body");
});

test("XD031D M4: a body-rule slam on a guard with body inspection off warns once per slam (slam_ineffective), never refuses", async () => {
  for (const mk of [(o) => createLiveGuard({ ...o }), (o) => createLiveGuard({ ...o, inspectBody: false })]) {
    const f = fakeReporter();
    const errs = [];
    const g = mk({ reporter: f.r, trap: { slam: true }, hints: false, onError: (e) => errs.push(String(e.message)) });
    const id = randomUUID();
    f.answer({ slam: [{ id, ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
    const h = g.worker(async () => new Response("ok"));
    const post = () => h(new Request("https://h.example/pay", { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.43" }, body: '{"amount":-5}' }), {}, {});
    assert.equal((await post()).status, 200, "never refused: the body is not inspected");
    assert.equal((await post()).status, 200);
    assert.equal((await h(new Request("https://h.example/pay?amount=-5", { method: "POST", headers: { "cf-connecting-ip": "203.0.113.43" } }), {}, {})).status, 403, "the query half still enforces");
    const warned = errs.filter((m) => m.startsWith("slam_ineffective: body inspection off"));
    assert.equal(warned.length, 1, errs.join(" | "));
    f.answer({ slam: [{ id, ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });  // the console resends it
    await post();
    assert.equal(errs.filter((m) => m.startsWith("slam_ineffective")).length, 1, "once per slam, not per answer");
    f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
    await post();
    assert.equal(errs.filter((m) => m.startsWith("slam_ineffective")).length, 2, "a new slam warns again");
  }
  // inspection on, or a request with no body: no warning
  const f = fakeReporter();
  const errs = [];
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, onError: (e) => errs.push(String(e.message)) });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  await g.decide({ ...req("203.0.113.44", "/pay", "POST"), headers: { "content-length": "12" }, body: { amount: 5 } });
  await g.decide({ ...req("203.0.113.44", "/pay", "POST") }, { inspectBody: false });
  // a front/ adapter that read the body and marked it unread (gzip): refused, never warned as "inspection off"
  const d = await g.decide({ ...req("203.0.113.44", "/pay", "POST"), headers: { "content-length": "12" }, bodyTruncated: true }, { inspectBody: false });
  assert.equal(d.respond?.status, 403);
  assert.deepEqual(errs, []);
});

test("XD031D LOW: decideViews' slamRulesOnly pass never re-runs the identity deny-list (one identity_denied event)", async () => {
  const f = fakeReporter();
  const events = [];
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, hints: false, identityOf: () => "tok", denyList: ["tok"], onEvent: (e) => events.push(e) });
  f.answer({ slam: [{ id: randomUUID(), ruleId: "money.negative-amount", method: "POST", seconds: 600 }] });
  const info = { ...req("203.0.113.45", "/.env", "POST"), headers: { "user-agent": "t", "content-type": "application/json" } };
  const d = await decideViews(g, info, ['{"a":1}', '{"b":2}', '{"amount":-5}'], { inspectBody: true, maxBody: 65536 });
  assert.equal(d.respond?.status, 403, "the slammed rule matched a later view");
  assert.equal(events.filter((e) => e.type === "identity_denied").length, 1);
});

test("XD035 1: a slam also reads the RAW path with ';params' cut before decoding (raw and encoded ';')", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/admin", method: "GET", seconds: 600 }] });
  for (const url of ["/admin;%2Fx", "/admin%3B%2Fx", "/admin%3b%2Fx", "/admin%253B%2Fx", "/admin;jsessionid=1", "https://h.example/admin;%2Fx?q=1"]) {
    assert.equal((await g.decide(req("203.0.113.40", url))).respond?.status, 403, url);
  }
  for (const url of ["/admin%2Fx", "/adminx", "/other;%2Fadmin", "/x;y/admin%2Fz"]) {
    assert.equal((await g.decide(req("203.0.113.41", url))).respond, null, url);
  }
});

test("XD035B: a second raw reading cuts each raw segment at a literal ';' only, then decodes once (R2 keeps a decoded ';')", async () => {
  const { slamLiteralReading } = await import("../guard.js");
  assert.equal(slamLiteralReading("/api/x/..%3B/../../admin;%2Fx"), "/api/x/..;/../../admin");
  assert.equal(slamLiteralReading("/a%3Bb%2F..%2Fadmin;%2Fx?q=1"), "/a;b/../admin");
  assert.equal(slamLiteralReading("/admin%3B%2Fx"), null);
  for (const [path, url] of [["/api/admin", "/api/x/..%3B/../../admin;%2Fx"], ["/admin", "/a%3Bb%2F..%2Fadmin;%2Fx"]]) {
    const f = fakeReporter();
    const g = createLiveGuard({ reporter: f.r, trap: { slam: true } });
    f.answer({ slam: [{ id: randomUUID(), path, method: "GET", seconds: 600 }] });
    assert.equal((await g.decide(req("203.0.113.43", url))).respond?.status, 403, url);
  }
});

test("XD035 2: reporter and trap paths drop ';params' (built from the raw target); the local onEvent feed is unchanged", async () => {
  const events = [], local = [];
  const f = fakeReporter();
  f.r.event = (ruleId, action, info) => { events.push(info.path); return undefined; };
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, onEvent: (e) => { local.push(e.path); } });
  await g.decide(req("203.0.113.42", "/a;token=x%2FS3CR3T/.env"));
  await g.decide(req("203.0.113.43", "/a%3Btoken=x%2FS3CR3T/.env"));
  await g.decide(req("203.0.113.44", "/a%253Btoken=S3CR3T/.env?x=1"));
  await g.decide(req("203.0.113.45", "https://h.example/a;jsessionid=S3CR3T/.env"));
  assert.ok(events.length >= 3, `events: ${JSON.stringify(events)}`);
  for (const p of events) { assert.ok(!/S3CR3T|token|jsessionid|;/.test(p), p); assert.equal(p, "/a/.env"); }
  assert.ok(local.some((p) => p.includes("S3CR3T")), "onEvent keeps the decoded request path");
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/admin", method: "GET", seconds: 600 }] });
  await g.decide(req("203.0.113.46", "/admin;s=S3CR3T%2Fx"));
  const t = f.traps.find((x) => x.kind === "slam_blocked");
  assert.equal(t.path, "/admin");
});

test("XD035 2: reportPath cuts each raw segment at a raw or encoded ';' before decoding", async () => {
  const { reportPath } = await import("../guard.js");
  assert.equal(reportPath("/a;token=x%2FS3CR3T/.env"), "/a/.env");
  assert.equal(reportPath("/a%3Btoken=x%2FS3CR3T/.env"), "/a/.env");
  assert.equal(reportPath("/a%3btoken=x%2FS3CR3T/.env"), "/a/.env");
  assert.equal(reportPath("/a%253Btoken=S3CR3T/.env"), "/a/.env");
  assert.equal(reportPath("https://h.example/a;x=1/b?q=1#f"), "/a/b");
  assert.equal(reportPath(""), "/");
  assert.equal(reportPath("/caf%C3%A9/x"), "/caf/x", "non-ASCII dropped by the event path shape");
});

test("W11C item 18: 5,000 attacker sources in the trap table never crowd out rule_slammed for a newly applied slam", async () => {
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, rateLimit: false });
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/admin", method: "GET", seconds: 600 }] });
  for (let i = 0; i < 4999; i++) await g.decide(req(`10.${(i >> 8) & 255}.${i & 255}.1`, "/admin"));
  assert.equal(f.traps.filter((t) => t.kind === "slam_blocked").length, 4999, "the table is full: 4,999 sources + the first rule_slammed");
  const id2 = randomUUID();
  f.answer({ slam: [{ id, path: "/admin", method: "GET", seconds: 600 }, { id: id2, path: "/export", method: "GET", seconds: 600 }] });
  assert.deepEqual(f.traps.filter((t) => t.kind === "rule_slammed").map((t) => t.ref), [id, id2], "the new slam's notice is sent");
  assert.equal((await g.decide(req("10.200.0.1", "/admin"))).respond?.status, 403, "blocking is unaffected");
  assert.equal(f.traps.filter((t) => t.kind === "slam_blocked").length, 4999, "a new attacker source is still capped");
});

test("failClosedUnknownLength (0.1.10 item 21): off by default; on, a body with no Content-Length is unread under a slammed body rule", async () => {
  const run = async (opts, headers, body, slam = true) => {
    const { r, answer } = fakeReporter();
    const g = createLiveGuard({ reporter: r, trap: { slam: true }, hints: false, rateLimit: false, ...opts });
    if (slam) answer({ slam: [{ id: randomUUID(), seconds: 60, ruleId: "money.negative-amount", method: "POST" }] });
    // through the Express adapter: req.body is what express.json() produced
    const out = await new Promise((resolve) => {
      const res = { statusCode: 200, setHeader() {}, end() { resolve(this.statusCode); } };
      const rq = { method: "POST", originalUrl: "/pay", url: "/pay", headers: { "user-agent": "t", ...headers }, socket: { remoteAddress: "203.0.113.9" }, body, _body: true };
      g.express()(rq, res, () => resolve(200));
    });
    return out;
  };
  const chunked = { "transfer-encoding": "chunked" };
  assert.equal(await run({}, chunked, { amount: 5 }), 200, "off by default");
  assert.equal(await run({ failClosedUnknownLength: true }, chunked, { amount: 5 }), 403);
  assert.equal(await run({ failClosedUnknownLength: true }, chunked, { amount: 5 }, false), 200, "no slam: nothing changes");
  assert.equal(await run({ failClosedUnknownLength: true }, { "content-length": "12" }, { amount: 5 }), 200);
  assert.equal(await run({ failClosedUnknownLength: true }, {}, { amount: 5 }), 403, "a body with neither header (HTTP/2)");
  assert.equal(await run({ failClosedUnknownLength: true }, {}, {}), 200, "no body");
  assert.equal(await run({ failClosedUnknownLength: true, inspectBody: false }, chunked, { amount: 5 }), 200, "body inspection off: never refused for it");
});

test("W11D-3 (AUTO-SEC-W11D2 1): Transfer-Encoding wins over Content-Length; a malformed Content-Length is an unknown length", async () => {
  const run = async (headers, body) => {
    const { r, answer } = fakeReporter();
    const g = createLiveGuard({ reporter: r, trap: { slam: true }, hints: false, rateLimit: false, failClosedUnknownLength: true });
    answer({ slam: [{ id: randomUUID(), seconds: 60, ruleId: "money.negative-amount", method: "POST" }] });
    return new Promise((resolve) => {
      const res = { statusCode: 200, setHeader() {}, end() { resolve(this.statusCode); } };
      const rq = { method: "POST", originalUrl: "/pay", url: "/pay", headers: { "user-agent": "t", ...headers }, socket: { remoteAddress: "203.0.113.9" }, body, _body: true };
      g.express()(rq, res, () => resolve(200));
    });
  };
  assert.equal(await run({ "transfer-encoding": "chunked", "content-length": "12" }, { amount: 5 }), 403, "TE + CL: TE wins");
  for (const v of ["abc", "-12", "+12", "12, 12", "\u0661\u0662", "12\n"]) assert.equal(await run({ "content-length": v }, { amount: 5 }), 403, JSON.stringify(v));
  assert.equal(await run({ "content-length": "abc" }, {}), 403, "a malformed length with no body is still unknown");
  for (const v of [" 12\t", "0", "99999999999999999999999"]) assert.equal(await run({ "content-length": v }, { amount: 5 }), 200, JSON.stringify(v));
});
