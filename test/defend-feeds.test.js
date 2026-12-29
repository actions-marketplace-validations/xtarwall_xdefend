// onEvent (the local event sink) and the pure feed formatters (feeds.js). Proves: onEvent is off by default (no sink =
// no behaviour change, no tasks); it fires with the same minimal, PII-light fields the reporter gets (no body, no
// query) on a rule match, a decoy hit and a slam block, in local-only mode and with a reporter; a throwing or rejecting
// onEvent never breaks the request (onError is told); and toOcsf / toEcs / toSiemEvent produce the expected shapes.
// All local: the guard adds no network code (checked in exports.test.js, which now scans feeds.js too).
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { createLiveGuard, createDecoyGuard, toOcsf, toEcs, toSiemEvent, feedSeverity, describeFeedEvent, SIEM_COLUMNS } from "../index.js";

const OCSF_SCHEMA = JSON.parse(readFileSync(new URL("./fixtures/ocsf-1.10.0-detection_finding.json", import.meta.url), "utf8"));

const EVENT_KEYS = ["action", "asn", "country", "ip", "method", "path", "ref", "ruleId", "timestamp", "type", "userAgent"];
const req = (ip, url = "/", method = "GET") => ({ method, url, headers: { "user-agent": "ua/1" }, ip });
// A reporter that verifies nothing (stands in for @xtarwall/xdefend-console), so slam answers can be handed to the guard.
function fakeReporter() {
  let sink = null;
  const r = { attach: (s) => { sink = s; }, event: () => undefined, tick: () => undefined, pull: () => null, drain: async () => {}, trap: () => undefined };
  return { r, answer: (j) => sink.apply(j) };
}

test("onEvent off by default: no sink = no tasks and no behaviour change", async () => {
  const g = createLiveGuard({ now: () => 1000 });
  const d = await g.decide(req("203.0.113.1", "/.env"));
  assert.equal(d.rule !== null, true, "the request still matches a rule");
  assert.equal(d.respond, null, "observe mode: still lets it through");
  assert.equal(d.tasks.length, 0, "no onEvent, no reporter: nothing queued");
});

test("onEvent fires on a rule match with the minimal fields; path has no query; no body or secret leaks", async () => {
  const events = [];
  const g = createLiveGuard({ now: () => 2000, onEvent: (e) => events.push(e) });
  const d = await g.decide({ method: "POST", url: "/.env?token=SECRETQS", headers: { "user-agent": "ua/2" }, ip: "203.0.113.2", body: { note: "BODYSECRET" } });
  await Promise.allSettled(d.tasks);
  assert.equal(events.length, 1);
  const ev = events[0];
  assert.deepEqual(Object.keys(ev).sort(), EVENT_KEYS, "exactly the minimal fields");
  assert.equal(ev.type, "rule_match");
  assert.equal(ev.action, "observed");
  assert.equal(typeof ev.ruleId, "string");
  assert.equal(ev.ref, null);
  assert.equal(ev.method, "POST");
  assert.equal(ev.path, "/.env", "path carries no query string");
  assert.equal(ev.ip, "203.0.113.2");
  assert.equal(ev.userAgent, "ua/2");
  assert.equal(ev.timestamp, 2000, "the guard's own clock");
  const json = JSON.stringify(ev);
  assert.equal(json.includes("SECRETQS"), false, "no query string");
  assert.equal(json.includes("BODYSECRET"), false, "no request body");
  assert.equal(Object.isFrozen(ev), true, "the event is frozen");
});

test("onEvent fires in reporter mode too (block mode: action blocked)", async () => {
  const events = [];
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, mode: "block", now: () => 3000, onEvent: (e) => events.push(e) });
  const d = await g.decide(req("203.0.113.3", "/.env"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403);
  assert.equal(events.length, 1);
  assert.equal(events[0].action, "blocked");
  assert.equal(events[0].type, "rule_match");
});

test("onEvent fires on a decoy hit: ref is the decoy id, ruleId null, path without query", async () => {
  const events = [];
  const decoys = createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }] });
  const g = createLiveGuard({ decoys, now: () => 4000, onEvent: (e) => events.push(e) });
  const d = await g.decide(req("203.0.113.4", "/admin-old?x=1"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 404);
  assert.equal(events.length, 1);
  assert.deepEqual(Object.keys(events[0]).sort(), [...EVENT_KEYS, "decoyKind"].sort());
  assert.equal(events[0].decoyKind, "route");
  assert.equal(events[0].type, "decoy_hit");
  assert.equal(events[0].action, "blocked");
  assert.equal(events[0].ref, "d1");
  assert.equal(events[0].ruleId, null);
  assert.equal(events[0].path, "/admin-old");
});

test("onEvent fires on a slam block: type slam_blocked, ref is the slam id", async () => {
  const events = [];
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, trap: { slam: true }, now: () => 5000, onEvent: (e) => events.push(e) });
  const id = randomUUID();
  f.answer({ slam: [{ id, path: "/api/export", method: "GET", seconds: 600 }] });
  const d = await g.decide(req("203.0.113.5", "/api/export"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403);
  const blocked = events.filter((e) => e.type === "slam_blocked");
  assert.equal(blocked.length, 1);
  assert.equal(blocked[0].ref, id);
  assert.equal(blocked[0].ruleId, null);
  assert.equal(blocked[0].path, "/api/export");
});

test("a throwing onEvent never breaks the request and reaches onError", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", now: () => 6000, onError: (e) => errs.push(e), onEvent: () => { throw new Error("sync boom"); } });
  const d = await g.decide(req("203.0.113.6", "/.env"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403, "the request is still answered");
  assert.equal(errs.length, 1);
  assert.match(String(errs[0]), /sync boom/);
});

test("a rejecting (async) onEvent never breaks the request and reaches onError", async () => {
  const errs = [];
  const g = createLiveGuard({ now: () => 7000, onError: (e) => errs.push(e), onEvent: () => Promise.reject(new Error("async boom")) });
  const d = await g.decide(req("203.0.113.7", "/.env"));
  assert.equal(d.respond, null, "observe mode: still lets it through");
  assert.equal(d.tasks.length, 1, "the rejecting task is tracked (Worker waitUntil)");
  await Promise.allSettled(d.tasks);
  assert.equal(errs.length, 1);
  assert.match(String(errs[0]), /async boom/);
});

test("createLiveGuard refuses a non-function onEvent", () => {
  assert.throws(() => createLiveGuard({ onEvent: 42 }), /onEvent must be a function/);
});

// ---- the emit site is a lazy builder: unset = nothing built; a throw while building can never fail decide open ------
test("onEvent unset: the event object is never built on the match path (no now() for a timestamp)", async () => {
  let n = 0;
  const g = createLiveGuard({ mode: "block", rateLimit: false, hints: false, now: () => { n++; return 1000; } });
  const d = await g.decide(req("203.0.113.8", "/.env"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403, "still blocks");
  assert.equal(d.tasks.length, 0, "no sink: nothing queued");
  assert.equal(n, 0, "no onEvent: the event timestamp's now() is never reached, so no event is built");
});

test("a throwing event builder is caught by fire and never changes decide's response (no fail-open)", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", rateLimit: false, hints: false, now: () => { throw new Error("clock boom"); }, onError: (e) => errs.push(e), onEvent: () => {} });
  const d = await g.decide(req("203.0.113.9", "/.env"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403, "the 403 stands; building the event cannot flip the request open");
  assert.equal(errs.some((e) => /clock boom/.test(String(e))), true, "the builder throw reached onError");
});

test("a throwing clock with onEvent unset still returns the block (the match path builds nothing)", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", rateLimit: false, hints: false, now: () => { throw new Error("clock boom"); }, onError: (e) => errs.push(e) });
  const d = await g.decide(req("203.0.113.10", "/.env"));
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond?.status, 403, "no onEvent: the clock is never called on the match path, so 403 stands");
  assert.equal(errs.length, 0, "nothing threw");
});

// ---- formatters -----------------------------------------------------------------------------------------------------
const sample = { type: "rule_match", action: "blocked", ruleId: "sql.union", ref: null, method: "POST", path: "/api/pay", ip: "203.0.113.9", asn: 64500, country: "US", userAgent: "ua/9", timestamp: 1_700_000_000_000 };
const OCSF_REQUIRED = ["activity_id", "category_uid", "class_uid", "finding_info", "metadata", "severity_id", "time", "type_uid"];

test("feedSeverity: observe low, block medium, decoy/slam high", () => {
  assert.equal(feedSeverity({ type: "rule_match", action: "observed" }), "low");
  assert.equal(feedSeverity({ type: "rule_match", action: "blocked" }), "medium");
  assert.equal(feedSeverity({ type: "decoy_hit", action: "blocked" }), "high");
  assert.equal(feedSeverity({ type: "slam_blocked", action: "blocked" }), "high");
});

test("feeds: a not_scannable response tripwire is Informational and never renders as a recorded leak", () => {
  const ns = { type: "response_tripwire", action: "not_scannable", ruleId: null, ref: null, method: "GET", path: "/export", ip: "203.0.113.1", timestamp: 1 };
  assert.equal(feedSeverity(ns), "info", "a could-not-scan warning is not a detection");
  assert.equal(feedSeverity({ type: "response_tripwire", action: "blocked", ref: "2" }), "high");
  assert.equal(feedSeverity({ type: "response_tripwire", action: "observed", ref: "1" }), "medium");
  const msg = describeFeedEvent(ns);
  assert.doesNotMatch(msg, /carrying|planted marker/i, "it must NOT read as an outgoing marker leak");
  assert.match(msg, /could not scan|unscanned/i);
  // it is not an alert and produces schema-valid OCSF / ECS / Sentinel output
  assert.equal(toEcs(ns).event.kind, "event");
  assert.equal(toOcsf(ns).is_alert, false);
  assert.ok("Message" in toSiemEvent(ns));
});

test("feeds: a late_write_refused response tripwire (Go CheckWrap / Middleware) is Informational, not an alert, not a leak", () => {
  const lw = { type: "response_tripwire", action: "late_write_refused", ruleId: null, ref: null, method: "GET", path: "/late", ip: "203.0.113.1", timestamp: 1 };
  assert.equal(feedSeverity(lw), "info", "a refused late write is a mounting warning, not a detection");
  const msg = describeFeedEvent(lw);
  assert.doesNotMatch(msg, /carrying|planted marker/i, "it must NOT read as an outgoing marker leak");
  assert.match(msg, /after the guard had finished the response/);
  assert.match(msg, /nothing of it was sent/);
  assert.match(msg, /\(GET \/late\)\.$/);
  // the same sentence the Go feeds give (go/feeds.go DescribeFeedEvent)
  assert.equal(msg, "Refused a write the app made after the guard had finished the response (CheckWrap's done ran first, or the handler had returned); nothing of it was sent \u2014 call done only after the handler has finished writing (GET /late).");
  assert.equal(toEcs(lw).event.kind, "event");
  assert.equal(toOcsf(lw).is_alert, false);
  assert.equal(toOcsf(lw).severity, "Informational");
  assert.equal(toSiemEvent(lw).Severity, "Informational");
});

test("toOcsf: a Detection Finding with the required fields, the XWatch product envelope and the request details", () => {
  const o = toOcsf(sample, { productVersion: "0.1.4", repoId: "my-app" });
  for (const k of OCSF_REQUIRED) assert.ok(k in o, `OCSF missing required ${k}`);
  assert.equal(o.class_uid, 2004);
  assert.equal(o.category_uid, 2);
  assert.equal(o.type_uid, 200401);
  assert.equal(o.time, sample.timestamp);
  assert.equal(o.severity_id, 3, "a block is Medium");
  assert.equal(o.severity, "Medium");
  assert.equal(o.is_alert, true);
  assert.equal(o.metadata.product.name, "XDefend");
  assert.equal(o.metadata.product.vendor_name, "Xtarwall");
  assert.equal(o.metadata.product.version, "0.1.4");
  assert.equal(o.finding_info.analytic.name, "sql.union");
  assert.equal(o.evidences[0].http_request.http_method, "POST");
  assert.equal(o.evidences[0].http_request.url.path, "/api/pay");
  assert.equal(o.evidences[0].src_endpoint.ip, "203.0.113.9");
  assert.equal(o.evidences[0].src_endpoint.autonomous_system.number, 64500);
  assert.equal(JSON.stringify(o).includes("proven"), false, "XDefend never claims proven");
});

test("toOcsf: only schema-defined keys (the class is additionalProperties:false) for every event type", () => {
  const top = new Set(Object.keys(OCSF_SCHEMA.properties));
  const evDef = new Set(Object.keys(OCSF_SCHEMA.$defs.evidences.properties));
  for (const ev of [
    { type: "rule_match", action: "observed", ruleId: "x.y", ref: null, method: "GET", path: "/a", ip: "203.0.113.1", asn: 1, country: "US", userAgent: "u", timestamp: 1 },
    { type: "decoy_hit", action: "blocked", ruleId: null, ref: "d1", method: "GET", path: "/a", timestamp: 2 },
    { type: "slam_blocked", action: "blocked", ruleId: "x.y", ref: "id", method: "POST", path: "/b", ip: "203.0.113.2", timestamp: 3 },
  ]) {
    const o = toOcsf(ev);
    for (const k of Object.keys(o)) assert.ok(top.has(k), `OCSF top-level key not in schema: ${k}`);
    for (const k of Object.keys(o.evidences[0])) assert.ok(evDef.has(k), `OCSF evidence key not in schema: ${k}`);
  }
});

test("toOcsf: evidences[0] satisfies the Evidence Artifact anyOf, including for ip-less events", () => {
  // the Evidence Artifact ($defs.evidences) is additionalProperties:false AND anyOf-constrained: at least one of its
  // branch keys must be present. http_request is a valid property but NOT an anyOf branch, so an ip-less event whose
  // only evidence key is http_request is schema-INVALID (a strict SIEM rejects it). url and src_endpoint ARE branches.
  const anyOf = OCSF_SCHEMA.$defs.evidences.anyOf;
  const satisfies = (e) => anyOf.some((b) => b.required.every((k) => k in e));
  assert.equal(satisfies(toOcsf(sample).evidences[0]), true, "with ip: src_endpoint satisfies the anyOf");
  // ip-less (no ip / asn / country): a decoy_hit and an observe rule_match — both must still carry an anyOf branch key
  for (const ev of [
    { type: "decoy_hit", action: "blocked", ruleId: null, ref: "d1", method: "GET", path: "/admin-old", timestamp: 1 },
    { type: "rule_match", action: "observed", ruleId: "x.y", ref: null, method: "GET", path: "/a", timestamp: 2 },
  ]) {
    const e = toOcsf(ev).evidences[0];
    assert.equal(satisfies(e), true, `ip-less ${ev.type}: evidence needs an anyOf branch key, not only http_request (keys: ${Object.keys(e).join(",")})`);
  }
});

test("toOcsf: no productVersion = no version field (nothing hard-coded)", () => {
  const o = toOcsf(sample);
  assert.equal("version" in o.metadata.product, false);
});

test("toEcs: an ECS document with event, source, http, url, user_agent and observer", () => {
  const e = toEcs(sample, { productVersion: "0.1.4" });
  assert.equal(e["@timestamp"], new Date(sample.timestamp).toISOString());
  assert.equal(e.event.kind, "alert");
  assert.deepEqual(e.event.type, ["denied"]);
  assert.equal(e.event.module, "xdefend");
  assert.equal(e.rule.id, "sql.union");
  assert.equal(e.source.ip, "203.0.113.9");
  assert.equal(e.source.as.number, 64500);
  assert.equal(e.source.geo.country_iso_code, "US");
  assert.equal(e.http.request.method, "POST");
  assert.equal(e.url.path, "/api/pay");
  assert.equal(e.user_agent.original, "ua/9");
  assert.equal(e.observer.product, "XDefend");
  assert.equal(e.observer.type, "waf");
});

test("toEcs: an observed match is event.kind event, outcome unknown, type allowed", () => {
  const e = toEcs({ ...sample, action: "observed" });
  assert.equal(e.event.kind, "event");
  assert.equal(e.event.outcome, "unknown");
  assert.deepEqual(e.event.type, ["allowed"]);
});

test("toSiemEvent: a flat row with the stable columns and the Sentinel severity", () => {
  const row = toSiemEvent(sample, { productVersion: "0.1.4" });
  assert.deepEqual(Object.keys(row).sort(), [...SIEM_COLUMNS].sort());
  assert.equal(row.Tool, "XDefend");
  assert.equal(row.ToolVersion, "0.1.4");
  assert.equal(row.RuleId, "sql.union");
  assert.equal(row.Severity, "Medium");
  assert.equal(row.Method, "POST");
  assert.equal(row.Path, "/api/pay");
  assert.equal(row.SourceIp, "203.0.113.9");
  assert.equal(row.Asn, 64500);
  assert.equal(row.Country, "US");
});

test("feeds golden: every committed copy equals what scripts/gen-feeds-golden.mjs builds from feeds.js", async () => {
  const { buildGolden, GOLDEN_PATHS, buildTripGolden, TRIP_GOLDEN_PATH, buildResponseGolden, RESPONSE_GOLDEN_PATH } = await import("../scripts/gen-feeds-golden.mjs");
  const want = await buildGolden();
  assert.equal(readFileSync(new URL(`../${RESPONSE_GOLDEN_PATH}`, import.meta.url), "utf8"), buildResponseGolden(), `${RESPONSE_GOLDEN_PATH} drifted: run node scripts/gen-feeds-golden.mjs`);
  assert.equal(readFileSync(new URL(`../${TRIP_GOLDEN_PATH}`, import.meta.url), "utf8"), buildTripGolden(), `${TRIP_GOLDEN_PATH} drifted: run node scripts/gen-feeds-golden.mjs`);
  for (const p of GOLDEN_PATHS) {
    assert.equal(readFileSync(new URL(`../${p}`, import.meta.url), "utf8"), want, `${p} drifted: run node scripts/gen-feeds-golden.mjs`);
  }
});

test("feeds: a response event (the guard took an action) is High, an alert, names the action, carries expiry and keyed hash", () => {
  const ev = { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/account", ip: "198.51.100.4", timestamp: 1767000000000, expires: 1767003600000, identity: { kind: "session", hash: "a".repeat(64), hash_key_id: "k1" } };
  assert.equal(feedSeverity(ev), "high");
  assert.equal(describeFeedEvent(ev), "Took response action identity_quarantine: quarantined the identity until 2025-12-29T10:20:00.000Z (GET /account).");
  const o = toOcsf(ev);
  assert.equal(o.is_alert, true); assert.equal(o.severity, "High");
  assert.deepEqual(o.unmapped.identity, ev.identity); assert.equal(o.unmapped.expires, ev.expires);
  const e = toEcs(ev);
  assert.equal(e.event.kind, "alert"); assert.notDeepEqual(e.event.type, ["allowed"]);
  assert.equal(e.xdefend.response.expires, "2025-12-29T10:20:00.000Z"); assert.equal(e.xdefend.response.identity.hash, "a".repeat(64));
  assert.equal(toSiemEvent(ev).Severity, "High");
});
