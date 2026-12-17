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
