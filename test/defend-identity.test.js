// The opt-in identity deny-list (default OFF) and the hashIdentity helper. The guard does no crypto and never sees a
// raw identity: identityOf returns opaque token(s), the deny-list holds opaque tokens, a match answers 403 in block
// mode / records in observe mode, it is never rate-limit-counted, and a throwing identityOf fails OPEN. hashIdentity
// (identity.js, not imported by guard.js) is HMAC-SHA-256 over the Web Crypto global; here it is checked byte-for-byte
// against node:crypto. node:crypto is used ONLY in this test, never in a shipped file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { createLiveGuard, hashIdentity } from "../index.js";

const EVENT_KEYS = ["action", "asn", "country", "ip", "method", "path", "ref", "ruleId", "timestamp", "type", "userAgent"];
const req = (ip, url = "/", method = "GET") => ({ method, url, headers: { "user-agent": "ua/1" }, ip });
const SECRET = "s3cr3t-key";
const token = (v) => createHmac("sha256", SECRET).update(v).digest("hex");
function fakeReporter() {
  let sink = null;
  const events = [];
  const r = { attach: (s) => { sink = s; }, event: (ruleId, action, src) => { events.push({ ruleId, action, src }); return undefined; }, tick: () => undefined, pull: () => null, drain: async () => {}, trap: () => undefined };
  return { r, events, answer: (j) => sink.apply(j) };
}

test("default off: no denyList, an empty denyList, or no identityOf = no-op; identityOf is never called", async () => {
  let calls = 0;
  const spy = () => { calls++; return "x"; };
  const g1 = createLiveGuard({ mode: "block", identityOf: spy });                 // no denyList
  const g2 = createLiveGuard({ mode: "block", identityOf: spy, denyList: [] });    // empty denyList
  const g3 = createLiveGuard({ mode: "block", denyList: ["x"] });                  // no identityOf
  assert.equal((await g1.decide(req("203.0.113.1"))).respond, null);
  assert.equal((await g2.decide(req("203.0.113.2"))).respond, null);
  assert.equal((await g3.decide(req("203.0.113.3"))).respond, null);
  assert.equal(calls, 0, "identityOf is never called while the feature is off");
});

test("block mode: a token on the deny-list answers 403; other / absent tokens pass to the rules", async () => {
  const bad = token("sess-leaked");
  const g = createLiveGuard({ mode: "block", denyList: [bad], identityOf: (info) => info.headers["x-sess"] ? token(info.headers["x-sess"]) : null });
  const d1 = await g.decide({ method: "GET", url: "/", headers: { "x-sess": "sess-leaked" }, ip: "203.0.113.4" });
  assert.equal(d1.respond?.status, 403);
  assert.equal(d1.rule, "identity.denied");
  assert.equal((await g.decide({ method: "GET", url: "/", headers: { "x-sess": "sess-ok" }, ip: "203.0.113.5" })).respond, null);
  assert.equal((await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.6" })).respond, null);
});

test("observe mode: a deny-list hit is recorded (onEvent + reporter), never blocked; fields are minimal, no query", async () => {
  const bad = token("user-42");
  const events = [];
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, now: () => 9000, onEvent: (e) => events.push(e), denyList: [bad], identityOf: () => ({ user: bad }) });
  const d = await g.decide({ method: "POST", url: "/account?token=QSSECRET", headers: { "user-agent": "ua/9" }, ip: "203.0.113.7" });
  await Promise.allSettled(d.tasks);
  assert.equal(d.respond, null, "observe mode never blocks");
  assert.equal(events.length, 1);
  const ev = events[0];
  assert.deepEqual(Object.keys(ev).sort(), EVENT_KEYS, "exactly the minimal fields");
  assert.equal(ev.type, "identity_denied");
  assert.equal(ev.action, "observed");
  assert.equal(ev.ruleId, null);
  assert.equal(ev.ref, null);
  assert.equal(ev.method, "POST");
  assert.equal(ev.path, "/account", "path carries no query string");
  assert.equal(ev.ip, "203.0.113.7");
  assert.equal(ev.userAgent, "ua/9");
  assert.equal(ev.timestamp, 9000);
  assert.equal(Object.isFrozen(ev), true);
  assert.equal(f.events[0].ruleId, "identity.denied");
  assert.equal(f.events[0].action, "observed");
});

test("the raw identity, and even the opaque token, never appear in an event or a reporter call", async () => {
  const RAW = "super-secret-session-id";
  const bad = token(RAW);
  const events = [];
  const f = fakeReporter();
  const g = createLiveGuard({ reporter: f.r, mode: "block", onEvent: (e) => events.push(e), denyList: [bad], identityOf: () => token(RAW) });
  const d = await g.decide(req("203.0.113.8", "/x"));
  await Promise.allSettled(d.tasks);
  const blob = JSON.stringify(events) + JSON.stringify(f.events);
  assert.equal(blob.includes(RAW), false, "the raw identity never leaks");
  assert.equal(blob.includes(bad), false, "the opaque token never leaves the process either");
});

test("async identityOf: a resolved deny-list hit blocks in block mode", async () => {
  const bad = token("async-user");
  const g = createLiveGuard({ mode: "block", denyList: [bad], identityOf: async () => hashIdentity(SECRET, "async-user") });
  assert.equal((await g.decide(req("203.0.113.9"))).respond?.status, 403);
});

test("a throwing identityOf fails OPEN: the request still reaches the rules; onError is told; response unchanged", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", onError: (e) => errs.push(e), denyList: ["anything"], identityOf: () => { throw new Error("boom"); } });
  const d1 = await g.decide(req("203.0.113.10", "/.env"));
  assert.equal(d1.respond?.status, 403, "the rule still fires (identity did not swallow it)");
  assert.notEqual(d1.rule, null, "blocked by the rule's own id");
  assert.notEqual(d1.rule, "identity.denied");
  assert.equal((await g.decide(req("203.0.113.11", "/"))).respond, null, "a benign request still passes");
  assert.ok(errs.length >= 1, "onError was told about the throw");
});

test("a rejecting async identityOf fails OPEN", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", onError: (e) => errs.push(e), denyList: ["anything"], identityOf: async () => { throw new Error("async boom"); } });
  assert.equal((await g.decide(req("203.0.113.12"))).respond, null);
  assert.ok(errs.length >= 1);
});

test("an identity deny is never rate-limit-counted and never blocks the source IP", async () => {
  const bad = token("spammer");
  const g = createLiveGuard({ mode: "block", rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 }, denyList: [bad], identityOf: (info) => info.headers["x-id"] === "bad" ? bad : null });
  for (let i = 0; i < 5; i++) {
    const d = await g.decide({ method: "GET", url: "/", headers: { "x-id": "bad" }, ip: "203.0.113.20" });
    assert.equal(d.respond?.status, 403, "always 403 from identity, never 429");
  }
  const s = g.sources();
  assert.equal(s.counting, 0, "no rate-limit counting entries");
  assert.equal(s.held, 0, "no holds");
  assert.equal(s.blocked, 0, "no blockIp lockouts");
  assert.equal(g.isBlocked("203.0.113.20"), false);
  assert.equal((await g.decide({ method: "GET", url: "/", headers: {}, ip: "203.0.113.20" })).respond, null, "a benign request from the same IP still passes");
});

test("identityOf receives info (method, url, headers), not a raw req", async () => {
  let seen = null;
  const g = createLiveGuard({ mode: "block", denyList: ["z"], identityOf: (info) => { seen = info; return null; } });
  await g.decide({ method: "DELETE", url: "/a/b?q=1", headers: { "user-agent": "ua/x" }, ip: "203.0.113.30" });
  assert.equal(seen.method, "DELETE");
  assert.equal(seen.url, "/a/b?q=1");
  assert.equal(seen.headers["user-agent"], "ua/x");
});

test("identityOf may return several tokens ({session,user,key}) or an array; any one on the list blocks", async () => {
  const badKey = token("revoked-key");
  const gObj = createLiveGuard({ mode: "block", denyList: [badKey], identityOf: () => ({ session: token("ok"), user: token("ok2"), key: badKey }) });
  assert.equal((await gObj.decide(req("203.0.113.40"))).respond?.status, 403);
  const badArr = token("arr-bad");
  const gArr = createLiveGuard({ mode: "block", denyList: [badArr], identityOf: () => [token("a"), badArr, token("c")] });
  assert.equal((await gArr.decide(req("203.0.113.41"))).respond?.status, 403);
});

test("construction: identityOf must be a function; denyList must be a non-string iterable", () => {
  assert.throws(() => createLiveGuard({ identityOf: "no" }), /identityOf must be a function/);
  assert.throws(() => createLiveGuard({ denyList: "abc" }), /denyList must be/);
  assert.throws(() => createLiveGuard({ denyList: 123 }), /denyList must be/);
  assert.doesNotThrow(() => createLiveGuard({ identityOf: () => null, denyList: new Set(["a"]) }));
});

test("hashIdentity: HMAC-SHA-256, stable, differs by secret, equals node:crypto, rejects empties", async () => {
  const a = await hashIdentity(SECRET, "alice@example.com");
  assert.equal(a, await hashIdentity(SECRET, "alice@example.com"), "stable for the same inputs");
  assert.equal(a, createHmac("sha256", SECRET).update("alice@example.com").digest("hex"), "matches node:crypto byte for byte");
  assert.notEqual(a, await hashIdentity("different-secret", "alice@example.com"), "differs by secret");
  assert.equal(a.length, 64, "sha-256 hex is 64 chars");
  await assert.rejects(() => hashIdentity("", "x"), /secret/);
  await assert.rejects(() => hashIdentity(SECRET, ""), /value/);
  await assert.rejects(() => hashIdentity(123, "x"), /secret/);
});
