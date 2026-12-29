// Row 55: an identity caught by one guard is refused by the others. The in-app guard catches a canary presented by
// session A and quarantines A's keyed hash on the shared list; the front door (front/proxy) built with the SAME list
// refuses A and never forwards it, while B on the same IP still reaches the app (AVAD 0.2 §3.3). Another process (its
// own list) learns of A only from your console's signed order; a newer order releases A and the older one replayed
// never brings A back. Default off: a front door with no identityList forwards A.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createHmac } from "node:crypto";
import { createProxy } from "../proxy/proxy.js";
import { createLiveGuard, createDecoyGuard, canarySha256, createIdentityList } from "../../index.js";

const KEY = "id-key-for-tests";
const hash = (v) => createHmac("sha256", KEY).update(v).digest("hex");
const closers = [];
after(async () => { for (const c of closers) await c(); });

async function upstream() {
  const seen = [];
  const srv = http.createServer((req, res) => { seen.push(req.headers["x-session"]); res.end("app"); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  closers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen };
}
async function frontDoor(up, guardOptions) {
  const p = createProxy({ upstream: up.url, mode: "block", log: false, guardOptions });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  closers.push(() => p.close(200));
  return p.server.address().port;
}
const get = (port, session) => new Promise((resolve, reject) => {
  const req = http.request({ host: "127.0.0.1", port, path: "/account", headers: { "x-session": session }, agent: false }, (res) => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
  req.on("error", reject); req.end();
});

test("caught in-app, refused at the front door; another identity on the same IP passes; off by default", async () => {
  const list = createIdentityList();
  const canary = "ck_cross_guard_canary_1";
  const app = createLiveGuard({ mode: "block", decoys: createDecoyGuard({ canaries: [{ decoyId: "k", sha256: await canarySha256(canary) }] }),
    identityList: list, quarantine: { seconds: 600 }, quarantineIdentity: (i) => ({ kind: "session", hash: hash(i.headers["x-session"]), hash_key_id: "k1" }), hints: false });
  const d = await app.decide({ method: "GET", url: "/api", headers: { "x-session": "A", authorization: `Bearer ${canary}` }, ip: "127.0.0.1" });
  assert.equal(d.respond.status, 401);
  const up = await upstream();
  const identityOf = (info) => { const s = info.headers["x-session"]; return s ? hash(String(s)) : null; };
  const port = await frontDoor(up, { identityList: list, identityOf });
  assert.equal(await get(port, "A"), 403);
  assert.equal(await get(port, "B"), 200);
  assert.deepEqual(up.seen, ["B"], "the caught identity is never forwarded");
  // another process: its own list, fed only by the console's signed orders (the one cross-guard path)
  const ORG = "org-cross", OKEY = "order-key-for-cross-guard-test";
  const sign = (ts, body) => `t=${ts},v1=${createHmac("sha256", OKEY).update(`${ts}.${body}`).digest("hex")}`;
  const other = createIdentityList({ orgId: ORG, orderKey: OKEY });
  assert.throws(() => other.load(list.snapshot()), /own snapshot/, "a peer's snapshot is never merged");
  const s0 = Math.floor(Date.now() / 1000);
  const listA = JSON.stringify({ orgId: ORG, issuedAt: s0 - 1, identities: [{ token: hash("A"), ttlSeconds: 600 }] });
  assert.deepEqual(await other.applySignedOrder(listA, sign(s0 - 1, listA)), { ok: true, applied: 1 });
  const port2 = await frontDoor(up, { identityList: other, identityOf });
  assert.equal(await get(port2, "A"), 403);
  // the console releases A with a newer order; the older order replayed never brings A back
  const empty = JSON.stringify({ orgId: ORG, issuedAt: s0, identities: [] });
  assert.deepEqual(await other.applySignedOrder(empty, sign(s0, empty)), { ok: true, applied: 0 });
  assert.equal(await get(port2, "A"), 200);
  assert.deepEqual(await other.applySignedOrder(listA, sign(s0 - 1, listA)), { ok: false, reason: "replay" });
  assert.equal(await get(port2, "A"), 200, "an older order never undoes a newer one");
  // default off: the same front door with no list forwards A
  const port3 = await frontDoor(up, { identityOf });
  assert.equal(await get(port3, "A"), 200);
});
