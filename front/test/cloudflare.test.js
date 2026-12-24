// front/cloudflare: the Worker that guards and forwards to any origin. A fake fetch stands in for the network.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createOriginWorker, parseOrigin } from "../cloudflare/worker.js";

function fakeFetch() {
  const calls = [];
  const f = async (req) => {
    const body = req.body ? await req.text() : "";
    calls.push({ url: req.url, method: req.method, headers: Object.fromEntries(req.headers), body, redirect: req.redirect });
    return new Response("from origin", { status: 200, headers: { "x-origin": "1" } });
  };
  return { f, calls };
}
const env = (o = {}) => ({ XDEFEND_ORIGIN: "https://origin.example.com/base/", ...o });
const req = (url, init = {}) => new Request(url, { ...init, headers: { "cf-connecting-ip": "203.0.113.5", ...(init.headers || {}) } });

test("observe (default): a probe is forwarded to the origin and logged", async () => {
  const { f, calls } = fakeFetch();
  const logs = [];
  const w = createOriginWorker({ fetch: f, log: (r) => logs.push(r) });
  const r = await w.fetch(req("https://app.example.com/.env?x=1"), env(), {});
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "from origin");
  assert.equal(calls[0].url, "https://origin.example.com/base/.env?x=1");
  assert.equal(logs[0].rule, "probe.secret-file");
  assert.equal(logs[0].ip, "203.0.113.5");
  assert.equal(logs[0].path, "/.env");
});

test("block: a probe is answered 403 at the edge and fetch is never called", async () => {
  const { f, calls } = fakeFetch();
  const w = createOriginWorker({ fetch: f, log: false });
  const r = await w.fetch(req("https://app.example.com/item?id=1+UNION+SELECT+null%2Cnull"), env({ XDEFEND_MODE: "block" }), {});
  assert.equal(r.status, 403);
  assert.equal(await r.text(), "Forbidden");
  assert.equal(calls.length, 0);
  const ok = await w.fetch(req("https://app.example.com/products?page=2"), env({ XDEFEND_MODE: "block" }), {});
  assert.equal(ok.status, 200);
  assert.equal(calls[0].url, "https://origin.example.com/base/products?page=2");
});

test("forwarding: the origin's host always (a '//host' path cannot retarget), forwarding headers set, body and method kept", async () => {
  const { f, calls } = fakeFetch();
  const w = createOriginWorker({ fetch: f, log: false });
  await w.fetch(req("https://app.example.com//evil.example/x"), env(), {});
  assert.equal(new URL(calls[0].url).host, "origin.example.com");
  assert.equal(calls[0].url, "https://origin.example.com/base//evil.example/x");
  await w.fetch(req("https://app.example.com/api/items", { method: "POST", body: JSON.stringify({ a: 1 }), headers: { "content-type": "application/json", connection: "x-priv", "x-priv": "1" } }), env(), {});
  const c = calls[1];
  assert.equal(c.method, "POST");
  assert.equal(c.body, '{"a":1}');
  assert.equal(c.headers["x-forwarded-host"], "app.example.com");
  assert.equal(c.headers["x-forwarded-proto"], "https");
  assert.equal(c.headers["x-forwarded-for"], "203.0.113.5");
  assert.equal(c.headers["x-priv"], undefined, "a header Connection names is hop-by-hop");
  assert.equal(c.redirect, "manual", "redirects go back to the client, not followed at the edge");
});

test("body inspection (on by default; XDEFEND_OVERSIZE_BODY=pass): a probe in a JSON body is blocked; the forwarded body is intact", async () => {
  const { f, calls } = fakeFetch();
  const w = createOriginWorker({ fetch: f, log: false });
  const e = env({ XDEFEND_MODE: "block", XDEFEND_OVERSIZE_BODY: "pass" });
  const bad = await w.fetch(req("https://app.example.com/fetch", { method: "POST", body: JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }), headers: { "content-type": "application/json" } }), e, {});
  assert.equal(bad.status, 403);
  assert.equal(calls.length, 0);
  const big = JSON.stringify({ note: "x".repeat(100_000) });
  const ok = await w.fetch(req("https://app.example.com/notes", { method: "POST", body: big, headers: { "content-type": "application/json" } }), e, {});
  assert.equal(ok.status, 200);
  assert.equal(calls[0].body, big);
});

test("no XDEFEND_ORIGIN: the request goes on unchanged with fetch(request) (a route in front of your own zone)", async () => {
  const { f, calls } = fakeFetch();
  const w = createOriginWorker({ fetch: f, log: false });
  const r = await w.fetch(req("https://app.example.com/hello"), {}, {});
  assert.equal(r.status, 200);
  assert.equal(calls[0].url, "https://app.example.com/hello");
});

test("parseOrigin refuses what is not a plain http(s) origin", () => {
  assert.equal(parseOrigin("https://o.example/api/").href, "https://o.example/api");
  assert.throws(() => parseOrigin("o.example"), /http/);
  assert.throws(() => parseOrigin("https://o.example/?q=1"), /query/);
  assert.throws(() => parseOrigin("https://u:p@o.example"), /credentials/);
});

test("trap settings from Worker vars (XDA item 5): decoys, canary keys (Web Crypto), repeat limits; the response tripwire via the library's Worker scan", async () => {
  const MARK = "xd-marker-7f3a9c";
  const calls = [];
  const f = async (r) => { calls.push(r.url); return r.url.endsWith("/leak") ? new Response(`{"k":"${MARK}"}`, { headers: { "content-type": "application/json" } }) : new Response("ok"); };
  const logs = [];
  const w = createOriginWorker({ fetch: f, log: (x) => logs.push(x) });
  const e = env({ XDEFEND_MODE: "block", XDEFEND_DECOY_ROUTES: "/old-admin", XDEFEND_CANARY_KEYS: "ci=sk_live_canary_0123456789", XDEFEND_REPEAT_LIMIT: "2/60/60", XDEFEND_TRIPWIRE_MARKERS: MARK });
  const ctx = { waitUntil() {} };
  assert.equal((await w.fetch(req("https://app.example.com/old-admin"), e, ctx)).status, 404);
  assert.equal((await w.fetch(req("https://app.example.com/", { headers: { "cf-connecting-ip": "203.0.113.6", authorization: "Bearer sk_live_canary_0123456789" } }), e, ctx)).status, 401);
  const leak = await w.fetch(req("https://app.example.com/leak", { headers: { "cf-connecting-ip": "203.0.113.7" } }), e, ctx);
  assert.equal(leak.status, 403);
  assert.ok(!(await leak.text()).includes(MARK));
  assert.equal(logs.find((l) => l.rule === "response.tripwire")?.xdefend, "blocked");
  assert.equal((await w.fetch(req("https://app.example.com/ok", { headers: { "cf-connecting-ip": "203.0.113.7" } }), e, ctx)).status, 200);
  for (let i = 0; i < 2; i++) await w.fetch(req("https://app.example.com/.env", { headers: { "cf-connecting-ip": "203.0.113.8" } }), e, ctx);
  assert.equal((await w.fetch(req("https://app.example.com/", { headers: { "cf-connecting-ip": "203.0.113.8" } }), e, ctx)).status, 429);
  assert.ok(!JSON.stringify(logs).includes(MARK));
  // refused on the Worker: honey records, strict uploads, any *_FILE; a bad value fails the request with the message
  for (const [bad, why] of [[{ XDEFEND_HONEY_RECORDS: "vip=user-1" }, /not supported on the Cloudflare Worker/], [{ XDEFEND_STRICT_UPLOADS: "1" }, /not supported on the Cloudflare Worker/],
    [{ XDEFEND_CANARY_KEYS_FILE: "/k" }, /no file system/], [{ XDEFEND_TRIPWIRE_MARKERS: "short" }, /XDEFEND_TRIPWIRE_MARKERS: entry 1/]]) {
    await assert.rejects(createOriginWorker({ fetch: f }).fetch(req("https://app.example.com/"), env(bad), ctx), why);
  }
  // XDEFEND_TRIPWIRE_ON_TIMEOUT reaches the library's Worker scan: closed refuses a response that never ends, after ~1 s
  const endless = async () => new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("x")); } }));
  const t0 = Date.now();
  const r = await createOriginWorker({ fetch: endless, log: false }).fetch(req("https://app.example.com/poll"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }), ctx);
  assert.equal(r.status, 403);
  assert.ok(Date.now() - t0 >= 900 && Date.now() - t0 < 3000);
});

/* ---------- XDA4: tripwire mode per request, Range / If-Range / identity, 206, undecodable content-encoding ---------- */
test("Worker tripwire (FIX-LIST XDA 13-15): no Range / If-Range and Accept-Encoding identity to the origin; 206 refused in block, logged in observe", async () => {
  const MARK = "xd-marker-7f3a9c";
  const seen = [];
  const f = async (r) => { seen.push(Object.fromEntries(r.headers)); return new Response("slice", { status: 206, headers: { "content-range": "bytes 0-4/99" } }); };
  const logs = [];
  const r = await createOriginWorker({ fetch: f, log: (x) => logs.push(x) }).fetch(req("https://app.example.com/file", { headers: { range: "bytes=0-4", "if-range": '"v1"', "accept-encoding": "gzip, br" } }), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK }), {});
  assert.equal(r.status, 502);
  assert.equal(seen[0].range, undefined);
  assert.equal(seen[0]["if-range"], undefined);
  assert.equal(seen[0]["accept-encoding"], "identity");
  assert.equal(logs.find((l) => l.reason === "partial_content")?.xdefend, "blocked");
  const ologs = [];
  const o = await createOriginWorker({ fetch: f, log: (x) => ologs.push(x) }).fetch(req("https://app.example.com/file"), env({ XDEFEND_TRIPWIRE_MARKERS: MARK }), {});
  assert.equal(o.status, 206);
  assert.equal(ologs.find((l) => l.reason === "partial_content")?.xdefend, "observed");
  // the zone's own origin (no XDEFEND_ORIGIN) gets the same headers
  const z = [];
  await createOriginWorker({ fetch: async (rq) => { z.push(Object.fromEntries(rq.headers)); return new Response("ok"); }, log: false }).fetch(req("https://app.example.com/x", { headers: { range: "bytes=0-1" } }), { XDEFEND_TRIPWIRE_MARKERS: MARK }, {});
  assert.equal(z[0].range, undefined);
  assert.equal(z[0]["accept-encoding"], "identity");
  // tripwire off: Range passes through untouched
  const n = [];
  await createOriginWorker({ fetch: async (rq) => { n.push(Object.fromEntries(rq.headers)); return new Response("ok"); }, log: false }).fetch(req("https://app.example.com/x", { headers: { range: "bytes=0-1" } }), env(), {});
  assert.equal(n[0].range, "bytes=0-1");
});

test("Worker tripwire: a content-encoding the runtime does not decode is logged, and refused 502 with onTimeout closed", async () => {
  const MARK = "xd-marker-7f3a9c";
  const f = async () => new Response(`{"k":"${MARK}"}`, { status: 200, headers: { "content-encoding": "x-custom" } });
  const logs = [];
  const open = await createOriginWorker({ fetch: f, log: (x) => logs.push(x) }).fetch(req("https://app.example.com/a"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK }), {});
  assert.equal(logs.find((l) => l.reason === "content_encoding")?.xdefend, "not_scannable");
  assert.ok([200, 403].includes(open.status));   // the library still scans what it reads (here the bytes are plain)
  const clogs = [];
  const closed = await createOriginWorker({ fetch: f, log: (x) => clogs.push(x) }).fetch(req("https://app.example.com/a"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }), {});
  assert.equal(closed.status, 502);
  assert.deepEqual((({ xdefend, reason, status }) => ({ xdefend, reason, status }))(clogs.find((l) => l.reason === "content_encoding")), { xdefend: "blocked", reason: "content_encoding", status: 502 });
});

test("Worker tripwire: its mode follows the main guard per request (a console switch is honoured both ways; FIX-LIST XDA 15)", async () => {
  const MARK = "xd-marker-7f3a9c";
  let mode = "observe";
  const { createLiveGuard } = await import("@xtarwall/xdefend");
  const real = createLiveGuard({ mode: "observe", hints: false });
  const guard = { decide: (...a) => real.decide(...a), mode: () => mode };   // stands in for a console-switched guard
  const f = async () => new Response(`{"k":"${MARK}"}`, { status: 200, headers: { "content-type": "application/json" } });
  const logs = [];
  const w = createOriginWorker({ fetch: f, guard, tripwire: { markers: [MARK] }, log: (x) => logs.push(x) });
  const ctx = { waitUntil: () => {} };
  const a = await w.fetch(req("https://app.example.com/a"), env(), ctx);
  assert.equal(a.status, 200);   // started in observe: delivered
  mode = "block";
  const b = await w.fetch(req("https://app.example.com/a"), env(), ctx);
  assert.equal(b.status, 403);   // switched to block after the first request: refused
  assert.ok(!(await b.text()).includes(MARK));
  mode = "observe";
  assert.equal((await w.fetch(req("https://app.example.com/a"), env(), ctx)).status, 200);   // and back
});

/* ---------- XDA5: any non-identity content-encoding is unscannable; SSE logged / refused (FIX-LIST XDA 17-18) ---------- */
test("Worker tripwire (FIX-LIST XDA 17): identity was asked for, so ANY other content-encoding (gzip, x-gzip, deflate, br) is logged, and refused 502 with closed", async () => {
  const MARK = "xd-marker-7f3a9c";
  for (const enc of ["gzip", "x-gzip", "deflate", "br", "gzip, br"]) {
    const f = async () => new Response("opaque", { status: 200, headers: { "content-encoding": enc } });
    const logs = [];
    const open = await createOriginWorker({ fetch: f, log: (x) => logs.push(x) }).fetch(req("https://app.example.com/a"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK }), {});
    assert.equal(open.status, 200, enc);
    assert.equal(logs.find((l) => l.reason === "content_encoding")?.xdefend, "not_scannable", enc);
    const clogs = [];
    const closed = await createOriginWorker({ fetch: f, log: (x) => clogs.push(x) }).fetch(req("https://app.example.com/a"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }), {});
    assert.equal(closed.status, 502, enc);
    assert.equal(clogs.find((l) => l.reason === "content_encoding")?.xdefend, "blocked", enc);
  }
  // identity (or no header) is scanned as before: no content_encoding line, a marker still refused 403
  for (const h of [{ "content-encoding": "identity" }, {}]) {
    const logs = [];
    const r = await createOriginWorker({ fetch: async () => new Response(`{"k":"${MARK}"}`, { status: 200, headers: h }), log: (x) => logs.push(x) }).fetch(req("https://app.example.com/a"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }), {});
    assert.equal(r.status, 403);
    assert.equal(logs.find((l) => l.reason === "content_encoding"), undefined);
  }
});

test("Worker tripwire (FIX-LIST XDA 18): a text/event-stream response is never silent: refused 502 in block with closed, else delivered and logged not_scannable", async () => {
  const MARK = "xd-marker-7f3a9c";
  const f = async () => new Response(`data: ${MARK}\n\n`, { status: 200, headers: { "content-type": "text/event-stream; charset=utf-8" } });
  const clogs = [];
  const closed = await createOriginWorker({ fetch: f, log: (x) => clogs.push(x) }).fetch(req("https://app.example.com/events"), env({ XDEFEND_MODE: "block", XDEFEND_TRIPWIRE_MARKERS: MARK, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }), {});
  assert.equal(closed.status, 502);
  assert.ok(!(await closed.text()).includes(MARK));
  assert.deepEqual((({ xdefend, reason, status }) => ({ xdefend, reason, status }))(clogs.find((l) => l.reason === "sse")), { xdefend: "blocked", reason: "sse", status: 502 });
  for (const e of [{ XDEFEND_MODE: "block" }, {}]) {   // block with open, and observe
    const logs = [];
    const r = await createOriginWorker({ fetch: f, log: (x) => logs.push(x) }).fetch(req("https://app.example.com/events"), env({ ...e, XDEFEND_TRIPWIRE_MARKERS: MARK }), {});
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("content-type"), "text/event-stream; charset=utf-8");
    assert.equal(logs.find((l) => l.reason === "sse")?.xdefend, "not_scannable");
  }
});
