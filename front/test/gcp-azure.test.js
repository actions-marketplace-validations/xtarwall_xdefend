// front/gcp (Cloud Functions wrapper) and front/azure (Azure Functions wrapper, v4 and v3 models). Fake requests only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { withXDefend as gcp } from "../gcp/index.js";
import { withXDefend as azure } from "../azure/index.js";

function fakeRes() {
  const r = { statusCode: 200, headers: {}, body: undefined, setHeader(k, v) { this.headers[k.toLowerCase()] = v; }, end(b) { this.body = b; } };
  return r;
}

test("GCP Cloud Functions: block answers 403 before the function; observe runs it and logs; parsed bodies are read", async () => {
  let ran = 0;
  const fn = (req, res) => { ran++; res.end("fn ran"); };
  const blocking = gcp(fn, { mode: "block", log: false });
  const res = fakeRes();
  await blocking({ method: "GET", url: "/.env", headers: {}, ip: "203.0.113.60" }, res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body, "Forbidden");
  assert.equal(ran, 0);
  const r2 = fakeRes();
  await blocking({ method: "POST", url: "/fetch", headers: { "content-type": "application/json" }, ip: "203.0.113.61", body: { url: "http://169.254.169.254/latest/meta-data/" } }, r2);
  assert.equal(r2.statusCode, 403);
  const r3 = fakeRes();
  await blocking({ method: "GET", url: "/hello", headers: {}, ip: "203.0.113.62" }, r3);
  assert.equal(r3.body, "fn ran");
  const logs = [];
  const observing = gcp(fn, { log: (x) => logs.push(x) });
  const r4 = fakeRes();
  await observing({ method: "GET", url: "/.env", headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.63" }, ip: "6.6.6.6" }, r4);
  assert.equal(r4.body, "fn ran");
  assert.equal(logs[0].ip, "203.0.113.63", "the right-most X-Forwarded-For entry (Google's front end appends it), never req.ip (the left-most)");
  const trusted = gcp(fn, { trustProxy: 1, log: (x) => logs.push(x) });
  await trusted({ method: "GET", url: "/.env", headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.64" }, socket: { remoteAddress: "10.0.0.1" } }, fakeRes());
  assert.equal(logs.at(-1).ip, "203.0.113.64");
});

test("Azure Functions v4 (request, context): 403 response object in block mode; body read from a clone, original intact", async () => {
  let ran = 0, seenBody = null;
  const h = azure(async (request) => { ran++; seenBody = await request.text(); return { status: 200, body: "fn ran" }; }, { mode: "block", log: false });
  const mk = (url, init = {}) => new Request(url, { ...init, headers: { "x-forwarded-for": "203.0.113.70:51234", ...(init.headers || {}) } });
  const r = await h(mk("https://fn.azurewebsites.net/api/.env"), {});
  assert.deepEqual(r, { status: 403, headers: { "content-type": "text/plain" }, body: "Forbidden" });
  const bad = await h(mk("https://fn.azurewebsites.net/api/fetch", { method: "POST", body: JSON.stringify({ url: "http://169.254.169.254/latest/" }), headers: { "content-type": "application/json" } }), {});
  assert.equal(bad.status, 403);
  assert.equal(ran, 0);
  const good = await h(mk("https://fn.azurewebsites.net/api/notes", { method: "POST", body: '{"a":1}', headers: { "content-type": "application/json" } }), {});
  assert.equal(good.body, "fn ran");
  assert.equal(seenBody, '{"a":1}', "the handler still reads the whole body");
  const logs = [];
  const o = azure(async () => ({ status: 200 }), { log: (x) => logs.push(x) });
  await o(mk("https://fn.azurewebsites.net/api/.env", { headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.71:443" } }), {});
  assert.equal(logs[0].ip, "203.0.113.71", "right-most X-Forwarded-For entry, port dropped");
});

test("Azure Functions v3 (context, req): the answer goes in context.res; ordinary requests reach the handler", async () => {
  let ran = 0;
  const h = azure(async (context) => { ran++; context.res = { status: 200, body: "fn ran" }; }, { mode: "block", log: false });
  const ctx = { log: () => {} };
  await h(ctx, { method: "GET", url: "https://fn.azurewebsites.net/api/item?id=1+UNION+SELECT+null%2Cnull", headers: { "x-forwarded-for": "203.0.113.80:1000" } });
  assert.equal(ctx.res.status, 403);
  assert.equal(ran, 0);
  const ctx2 = { log: () => {} };
  await h(ctx2, { method: "POST", url: "https://fn.azurewebsites.net/api/notes", headers: { "content-type": "application/json" }, rawBody: '{"a":1}', body: { a: 1 } });
  assert.equal(ctx2.res.body, "fn ran");
  // a non-HTTP trigger passes straight through
  await h({ log: () => {} }, { some: "queue message" });
  assert.equal(ran, 2);
});
