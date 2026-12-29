// W13U-x6: the reporter's trip-release sender (the `send` an engine TripBuffer plugs into), against a fake console.
// Wire: POST <console>/api/defend/trip-release, header x-xtarwall-defend-org = body.orgId (lowercase), signature over the
// exact body bytes, body {v:1, orgId, kind:"trip_release", bufferId, trip:{seq, action, sourceKeySha256,
// source:{ip, asn, country}}, rows} and nothing else; 429 retried after retryAfterSeconds; 401 = re-pull the trip key.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createConsoleReporter } from "../index.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = "0b7c6c2e-6c55-4b8e-9d0e-2f3a4b5c6d7e";
const TRIP = Buffer.from(Array.from({ length: 32 }, (_, i) => i)).toString("base64url");
const KEY = defendKey(Buffer.from(TRIP, "base64url"));
const BUF = "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d";
const SK = "a".repeat(64);
const release = (over = {}) => ({ orgId: ORG, bufferId: BUF, trip: { seq: 7, action: "defend.incident_opened", sourceKeySha256: SK, source: { ip: "203.0.113.7", asn: 64500, country: "NL", userAgent: "x" } },
  rows: [{ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", method: "GET", path: "/admin", status: 200, bytes: 10, userAgent: null, user: null, sessionSha: null, provenance: "trip_buffer" }], ...over });

/** a fake console: checks every signature, answers from `answers` (status or [status, json]), signed with KEY. */
function fakeConsole(answers) {
  const calls = [];
  const fetch = async (url, init) => {
    const raw = Buffer.from(init.body);
    const m = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(init.headers[DEFEND_SIGNATURE_HEADER] || "");
    const ok = !!m && createHmac("sha256", KEY).update(`${m[1]}.`).update(raw).digest("hex") === m[2];
    calls.push({ url, headers: init.headers, raw, ok });
    const a = answers.length > 1 ? answers.shift() : answers[0];
    const [status, json] = Array.isArray(a) ? a : [a, a === 200 ? { orgId: ORG, bufferId: BUF, at: new Date().toISOString(), status: "recorded", releaseId: "r-1" } : { error: "x" }];
    const body = JSON.stringify(json);
    return new Response(body, { status, headers: { "content-type": "application/json", [DEFEND_SIGNATURE_HEADER]: signAnswer(KEY, Date.now(), body) } });
  };
  return { calls, fetch };
}
const make = (c, over = {}) => createConsoleReporter({ consoleUrl: "https://console.invalid", orgId: ORG, tripKey: TRIP, pullSeconds: 0, fetch: c.fetch, ...over });

test("off by default: tripRelease rejects and makes no network call", async () => {
  const c = fakeConsole([200]);
  const r = make(c);
  await assert.rejects(r.tripRelease(release()), /trip release is off/);
  assert.equal(c.calls.length, 0);
});

test("on: one signed POST with the org header and exactly the allow-listed body", async () => {
  const c = fakeConsole([200]);
  const r = make(c, { tripRelease: true });
  const out = await r.tripRelease(release());
  assert.deepEqual(out, { releaseId: "r-1", dropped: 0, pathCut: 0 });
  assert.equal(c.calls.length, 1);
  const k = c.calls[0];
  assert.equal(k.url, "https://console.invalid/api/defend/trip-release");
  assert.ok(k.ok, "signature over the exact raw body bytes");
  assert.equal(k.headers["x-xtarwall-defend-org"], ORG);
  assert.equal(k.headers["content-type"], "application/json");
  const b = JSON.parse(k.raw.toString("utf8"));
  assert.deepEqual(Object.keys(b), ["v", "orgId", "kind", "bufferId", "trip", "rows"]);
  assert.deepEqual(b, { v: 1, orgId: ORG, kind: "trip_release", bufferId: BUF, trip: { seq: 7, action: "defend.incident_opened", sourceKeySha256: SK, source: { ip: "203.0.113.7", asn: 64500, country: "NL" } }, rows: release().rows });
});

test("an upper-case release orgId is sent lower-case; another org is refused before sending", async () => {
  const c = fakeConsole([200]);
  const r = make(c, { tripRelease: true });
  await r.tripRelease(release({ orgId: ORG.toUpperCase() }));
  assert.equal(JSON.parse(c.calls[0].raw).orgId, ORG);
  await assert.rejects(r.tripRelease(release({ orgId: "00000000-0000-4000-8000-000000000000" })), /refused before sending/);
  assert.equal(c.calls.length, 1);
});

test("a bad shape is refused before sending", async () => {
  const c = fakeConsole([200]);
  const r = make(c, { tripRelease: true });
  const bad = [
    release({ bufferId: "nope" }), release({ rows: {} }),
    release({ trip: { ...release().trip, seq: 0 } }), release({ trip: { ...release().trip, seq: 1.5 } }),
    release({ trip: { ...release().trip, action: "defend.other" } }), release({ trip: { ...release().trip, sourceKeySha256: 5 } }),
    release({ trip: { ...release().trip, source: { ip: "", asn: null, country: null } } }),
    release({ trip: { ...release().trip, source: { ip: "1.2.3.4", asn: "64500", country: null } } }),
    release({ trip: { ...release().trip, source: { ip: "1.2.3.4", asn: null, country: 1 } } }),
    null,
  ];
  for (const x of bad) await assert.rejects(r.tripRelease(x), /refused before sending/);
  assert.equal(c.calls.length, 0);
});

test("429: waits retryAfterSeconds, re-signs and sends the same body bytes", async () => {
  const c = fakeConsole([[429, { status: "busy", retryAfterSeconds: 60 }], 200]);
  const waits = [];
  const r = make(c, { tripRelease: true, sleep: async (ms) => { waits.push(ms); } });
  assert.deepEqual(await r.tripRelease(release()), { releaseId: "r-1", dropped: 0, pathCut: 0 });
  assert.deepEqual(waits, [60_000]);
  assert.equal(c.calls.length, 2);
  assert.ok(c.calls.every((k) => k.ok));
  assert.deepEqual(c.calls[1].raw, c.calls[0].raw);
});

test("429 every time: rejects after 3 retries (the TripBuffer keeps its rows)", async () => {
  const c = fakeConsole([[429, { retryAfterSeconds: 1 }]]);
  const r = make(c, { tripRelease: true, sleep: async () => {} });
  await assert.rejects(r.tripRelease(release()), /status 429/);
  assert.equal(c.calls.length, 4);
});

test("401: no retry, rejects saying the trip key must be re-pulled", async () => {
  const c = fakeConsole([401]);
  const r = make(c, { tripRelease: true, sleep: async () => {} });
  await assert.rejects(r.tripRelease(release()), /re-pull the trip key/);
  assert.equal(c.calls.length, 1);
});

test("400 / 404 / 413 / 503 / unreachable / a 200 that does not verify: rejects, never resolves", async () => {
  for (const s of [400, 404, 413, 503]) {
    const c = fakeConsole([s]);
    await assert.rejects(make(c, { tripRelease: true, sleep: async () => {} }).tripRelease(release()), new RegExp(`status ${s}`));
    assert.equal(c.calls.length, 1);
  }
  await assert.rejects(make({ fetch: async () => { throw new Error("down"); } }, { tripRelease: true }).tripRelease(release()), /unreachable/);
  const forged = { fetch: async () => new Response(JSON.stringify({ orgId: ORG, status: "recorded", releaseId: "r-1" }), { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: `t=${Math.floor(Date.now() / 1000)},v1=${"0".repeat(64)}` } }) };
  await assert.rejects(make(forged, { tripRelease: true }).tripRelease(release()), /did not verify/);
});

test("too big: refused before sending", async () => {
  const c = fakeConsole([200]);
  const rows = Array.from({ length: 10000 }, (_, i) => ({ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", path: `/p${i}`, userAgent: "u".repeat(300) }));
  await assert.rejects(make(c, { tripRelease: true }).tripRelease(release({ rows })), /too big/);
  assert.equal(c.calls.length, 0);
});

// ---- W13U-x6F (AUTO-SEC W13UX6 items 1-3) -------------------------------------------------------------------------
const OTHER_BUF = "9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f";
const recordedAnswer = (over) => [200, { orgId: ORG, bufferId: BUF, at: new Date().toISOString(), status: "recorded", releaseId: "r-1", ...over }];
const hang = () => new Promise(() => {});

test("x6F item 1: a validly signed recorded answer naming another bufferId, no bufferId or an empty releaseId is refused", async () => {
  const c = fakeConsole([recordedAnswer({ bufferId: OTHER_BUF }), recordedAnswer({ bufferId: undefined }), recordedAnswer({ releaseId: "" }), 200]);
  const r = make(c, { tripRelease: true });
  for (let i = 0; i < 3; i++) await assert.rejects(r.tripRelease(release()), /did not verify/);
  assert.deepEqual(await r.tripRelease(release()), { releaseId: "r-1", dropped: 0, pathCut: 0 }, "the next release still goes through");
});

test("x6F item 2: a hung fetch, a hung body read or a hung backoff rejects by the deadline; the next release is still sent", async () => {
  const ok = fakeConsole([200]);
  const hungBody = { status: 200, headers: new Headers({ [DEFEND_SIGNATURE_HEADER]: `t=${Math.floor(Date.now() / 1000)},v1=` + "0".repeat(64) }), text: hang };
  const modes = [() => hang(), () => hungBody, () => new Response('{"retryAfterSeconds":1}', { status: 429 })];
  for (const m of modes) {
    let n = 0;
    const fetch = async (url, init) => (n++ === 0 ? m() : ok.fetch(url, init));
    const r = make({ fetch }, { tripRelease: true, tripReleaseDeadlineMs: 300, sleep: hang });
    const t0 = Date.now();
    await assert.rejects(r.tripRelease(release()), /deadline/);
    assert.ok(Date.now() - t0 < 2000, `settled by the deadline (${Date.now() - t0} ms)`);
    if (n === 1) assert.deepEqual(await r.tripRelease(release()), { releaseId: "r-1", dropped: 0, pathCut: 0 });
  }
  // a 429 asking for longer than the time left gives up at once (never sleeps past the deadline)
  const waits = [];
  const r = make(fakeConsole([[429, { retryAfterSeconds: 60 }]]), { tripRelease: true, tripReleaseDeadlineMs: 300, sleep: async (ms) => { waits.push(ms); } });
  await assert.rejects(r.tripRelease(release()), /deadline/);
  assert.deepEqual(waits, []);
});

test("x6F item 2: outstanding releases are capped by count (8) and bytes (8,000,000): over a cap rejects at once", async () => {
  const gates = [];
  const fetch = () => new Promise((res) => gates.push(() => res(new Response("no", { status: 500 }))));
  const free = async () => { gates.splice(0).forEach((g) => g()); await new Promise((res) => setTimeout(res, 20)); };
  const r = make({ fetch }, { tripRelease: true, tripReleaseDeadlineMs: 400 });
  const held = Array.from({ length: 8 }, () => r.tripRelease(release()));
  await assert.rejects(r.tripRelease(release()), /outstanding/);
  await Promise.allSettled(held);
  await free();
  const big = Array.from({ length: 7000 }, (_, i) => ({ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", path: `/p${i}`, userAgent: "u".repeat(300) }));
  const h2 = [r.tripRelease(release({ rows: big })), r.tripRelease(release({ rows: big }))];
  await assert.rejects(r.tripRelease(release({ rows: big })), /outstanding/);
  await Promise.allSettled(h2);
  await free();
  await assert.rejects(r.tripRelease(release()), /deadline/, "the slots came back once the transport returned");
  await free();
});

test("x6F item 3: rows go through the allow-list: unknown keys dropped, path through pathOnly, absent fields null", async () => {
  const c = fakeConsole([200]);
  await make(c, { tripRelease: true }).tripRelease(release({ rows: [{ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", path: "/a;jsessionid=S3CR3T/b?token=x", cookie: "sid=1", sessionSha: "b".repeat(64) }] }));
  assert.deepEqual(JSON.parse(c.calls[0].raw.toString("utf8")).rows, [{ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", method: null, path: "/a", status: null, bytes: null, userAgent: null, user: null, sessionSha: "b".repeat(64), provenance: "trip_buffer" }]);
});

// ---- W13U-x6G (AUTO-SEC W13UX6 items 4-5) -------------------------------------------------------------------------
const ROW = release().rows[0];
const sentRows = (c) => JSON.parse(c.calls[0].raw.toString("utf8")).rows;

test("x6G item 4: over-long userAgent, path, method and user are cut to their caps by code point; the release is still sent", async () => {
  const c = fakeConsole([200]);
  const out = await make(c, { tripRelease: true }).tripRelease(release({ rows: [
    { ...ROW, userAgent: "\u{1F600}".repeat(301), user: "u".repeat(129), method: "G".repeat(17), path: "/" + "p".repeat(600) },
    { ...ROW, userAgent: "u".repeat(5_000_000) }] }));
  assert.deepEqual(out, { releaseId: "r-1", dropped: 0, pathCut: 0 });
  const [a, b] = sentRows(c);
  assert.equal(a.userAgent, "\u{1F600}".repeat(300));
  assert.equal(a.user, "u".repeat(128));
  assert.equal(a.method, "G".repeat(16));
  assert.equal(a.path, "/" + "p".repeat(511));
  assert.equal(b.userAgent, "u".repeat(300));
});

test("x6G item 4: a row still malformed after that is dropped alone and counted; the rest of the release is sent", async () => {
  const c = fakeConsole([200]);
  const bads = ["x", null, 7, [ROW], { ...ROW, sessionSha: "abc" }, { ...ROW, sessionSha: "A".repeat(64) }, { ...ROW, status: "200" }, { ...ROW, status: 1000 },
    { ...ROW, bytes: -1 }, { ...ROW, bytes: 1.5 }, { ...ROW, user: 5 }, { ...ROW, userAgent: {} }, { ...ROW, method: 1 }, { ...ROW, path: 7 }, { ...ROW, at: 1 },
    { ...ROW, at: "" }, { ...ROW, at: "1".repeat(41) }, { ...ROW, ip: "" }, { ...ROW, ip: "1".repeat(65) }, { ...ROW, provenance: "evil" }];
  const out = await make(c, { tripRelease: true }).tripRelease(release({ rows: [ROW, ...bads, ROW] }));
  assert.deepEqual(out, { releaseId: "r-1", dropped: bads.length, pathCut: 0 });
  assert.equal(c.calls.length, 1);
  assert.deepEqual(sentRows(c), [ROW, ROW]);
});

test("x6G item 4: more than 10,000 rows still refuses the release before sending", async () => {
  const c = fakeConsole([200]);
  await assert.rejects(make(c, { tripRelease: true }).tripRelease(release({ rows: Array(10001).fill(ROW) })), /refused before sending/);
  assert.equal(c.calls.length, 0);
});

test("x6G item 5: row.path gets touchPath's req.path handling (cut from the first ';': matrix params, an encoded '/' in a parameter)", async () => {
  const c = fakeConsole([200]);
  const paths = ["/a;jsessionid=S3CR3T/b", "/a;token=x%2FS3CR3T/.env", "/a;token=x/S3CR3T/.env", "/a%3Btoken=x%2FS3CR3T/.env", "/api/v1;v=S3CR3T?q=S3CR3T"];
  await make(c, { tripRelease: true }).tripRelease(release({ rows: paths.map((path) => ({ ...ROW, path })) }));
  assert.deepEqual(sentRows(c).map((x) => x.path), ["/a", "/a", "/a", "/a", "/api/v1"]);  // x6H item 8: decoded once, then cut
  assert.ok(!c.calls[0].raw.toString("utf8").includes("S3CR3T"));
});

// ---- W13U-x6H (AUTO-SEC W13UX6 items 6-8) -------------------------------------------------------------------------
test("x6H item 6: a '%' before a multi-byte character or a sign is kept literal ('/%+5' is not %05)", async () => {
  const c = fakeConsole([200]);
  const paths = ["/%\u20AC", "/%a\u20AC", "/%\u{1F600}", "/%+5", "/%-5", "/%5"];
  await make(c, { tripRelease: true }).tripRelease(release({ rows: paths.map((path) => ({ ...ROW, path })) }));
  // W13U-x6L (AUTO-SEC W13UX6 11): a '%' still left after the one decode cuts the trip path (was "/%", "/%a", "/%", "/%+5", "/%-5", "/%5")
  assert.deepEqual(sentRows(c).map((x) => x.path), ["/", "/", "/", "/", "/", "/"]);
});

test("x6H item 7: a release the caller gave up on keeps its outstanding slot until the transport returns", async () => {
  const gates = [];
  const fetch = () => new Promise((res) => gates.push(() => res(new Response("no", { status: 500 }))));
  const r = make({ fetch }, { tripRelease: true, tripReleaseDeadlineMs: 100 });
  for (let i = 0; i < 8; i++) await assert.rejects(r.tripRelease(release()), /deadline/);
  assert.equal(gates.length, 8);
  await assert.rejects(r.tripRelease(release()), /outstanding/, "8 abandoned posts still hold the body: the 9th is refused at once");
  assert.equal(gates.length, 8);
  gates.splice(0).forEach((g) => g());
  await new Promise((res) => setTimeout(res, 20));
  await assert.rejects(r.tripRelease(release()), /deadline/);
  assert.equal(gates.length, 1, "once they returned, a release is sent again");
  gates.splice(0).forEach((g) => g());
});

test("x6H item 8: row.path is decoded once, then cut from its first ';' whatever its form; a cut that drops segments is counted", async () => {
  const c = fakeConsole([200]);
  const raw = ["/a;x=1/b", "/a%3Bx/b", "/a%2Fb;c", "/a%253Bx=S3CR3T/b", "/ok/path"];
  const decoded = ["/a;x=1/b", "/a;x/b", "/a/b;c", "/a%3Bx=S3CR3T/b", "/ok/path"];
  const out = await make(c, { tripRelease: true }).tripRelease(release({ rows: [...raw, ...decoded].map((path) => ({ ...ROW, path })) }));
  const got = sentRows(c).map((x) => x.path);
  assert.deepEqual(got.slice(0, 5), ["/a", "/a", "/a/b", "/a", "/ok/path"]);
  assert.deepEqual(got.slice(5), got.slice(0, 5), "the raw and the decoded form give the same path");
  assert.deepEqual(out, { releaseId: "r-1", dropped: 0, pathCut: 6 });
  assert.ok(!c.calls[0].raw.toString("utf8").includes("S3CR3T"));
});

// ---- W13U-x6J (AUTO-SEC W13UX6 items 9-10) ------------------------------------------------------------------------
test("x6J item 9: after decoding, row.path is also cut at its first '?' or '#', raw, decoded or still encoded (nested); the secret never leaves", async () => {
  const c = fakeConsole([200]);
  const raw = ["/a%3Ftoken=S3CR3T", "/a%253Ftoken=S3CR3T", "/a%23token=S3CR3T", "/a%25253ftoken=S3CR3T"];
  const decoded = ["/a?token=S3CR3T", "/a%3Ftoken=S3CR3T", "/a#token=S3CR3T", "/a%253ftoken=S3CR3T"];
  const out = await make(c, { tripRelease: true }).tripRelease(release({ rows: [...raw, ...decoded].map((path) => ({ ...ROW, path })) }));
  const got = sentRows(c).map((x) => x.path);
  assert.deepEqual(got, Array(8).fill("/a"), "the raw and the decoded form give the same path");
  assert.deepEqual(out, { releaseId: "r-1", dropped: 0, pathCut: 0 }, "no later segment was dropped");
  assert.ok(!c.calls[0].raw.toString("utf8").includes("S3CR3T"));
});

test("x6J item 10: a hold whose transport never settles is reclaimed after deadline + timeout + grace; a late settlement never frees a slot twice", async () => {
  const gates = [];
  let clock = Date.now();
  const fetch = () => new Promise((res) => gates.push(() => res(new Response("no", { status: 500 }))));
  const r = make({ fetch }, { tripRelease: true, tripReleaseDeadlineMs: 100, now: () => clock });
  for (let i = 0; i < 8; i++) await assert.rejects(r.tripRelease(release()), /deadline/);
  await assert.rejects(r.tripRelease(release()), /outstanding/);
  const bound = 100 + 100 + 5000;  // deadline + the transport timeout (never past the deadline) + 5 s grace
  clock += bound - 1;
  await assert.rejects(r.tripRelease(release()), /outstanding/, "not reclaimed before the bound");
  clock += 1;
  await assert.rejects(r.tripRelease(release()), /deadline/);
  assert.equal(gates.length, 9, "past the bound the 8 never-settling holds are reclaimed: a release is sent again");
  gates.splice(0, 8).forEach((g) => g());  // the 8 reclaimed posts settle late
  await new Promise((res) => setTimeout(res, 20));
  for (let i = 0; i < 7; i++) await assert.rejects(r.tripRelease(release()), /deadline/);
  assert.equal(gates.length, 8);
  await assert.rejects(r.tripRelease(release()), /outstanding/, "1 + 7 held: a late settlement after the reclaim freed nothing twice");
  gates.splice(0).forEach((g) => g());
});

// ---- W13U-x6L (AUTO-SEC W13UX6 item 11) -----------------------------------------------------------------------------
// the same table in console.js, Python, Go and Rust: a hidden byte (NUL, LF, space, a control, non-ASCII) between '%' and
// the hex digits is stripped BEFORE the cut, and any '%' left after the one decode cuts the path
const X6L_PATHS = ["/a%25%003Btoken=S3CR3T/x", "/a%25%0A3Ftoken=S3CR3T", "/a%\u20AC3Btoken=S3CR3T", "/a%25%003F", "/a%25%0A3B", "/a%253%2546", "/a%25%003Bx/S3CR3T", "/a%25%203Ftoken=S3CR3T", "/a%25%013Ftoken=S3CR3T", "/a%25%C3%A93ftoken=x"];
test("x6L item 11: row.path is stripped to printable ASCII BEFORE the cut, then cut at the first ';', '?', '#' or '%'; the secret never leaves", async () => {
  const c = fakeConsole([200]);
  const out = await make(c, { tripRelease: true }).tripRelease(release({ rows: X6L_PATHS.map((path) => ({ ...ROW, path })) }));
  assert.deepEqual(sentRows(c).map((x) => x.path), Array(X6L_PATHS.length).fill("/a"));
  assert.deepEqual(out, { releaseId: "r-1", dropped: 0, pathCut: 2 }, "only the two rows with a later segment count as cut");
  assert.ok(!c.calls[0].raw.toString("utf8").includes("S3CR3T"));
});
