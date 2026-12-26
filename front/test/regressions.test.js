// Regression tests for the front-door review of 17 Dec 2026 (REVIEW-FRONTDOOR.md, findings 1-16, and both proof
// scripts: review-frontdoor-poc.mjs and review-frontdoor-framing-poc.mjs). Each test names the finding it locks.
// In-process upstreams on 127.0.0.1 and fake fetches only.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { createProxy } from "../proxy/proxy.js";
import { createOriginForwarder, withXDefend as lambdaWrap, createEdgeHandler } from "../aws-lambda/index.js";
import { createOriginWorker } from "../cloudflare/worker.js";
import { withXDefend as gcp } from "../gcp/index.js";
import { withXDefend as azure } from "../azure/index.js";
import { safePath, bodyText, bodyGate, bodyPolicy, steeringValue, decideViews, MAX_BODY } from "../shared.js";
import { createLiveGuard } from "../../guard.js";
import { httpV2, alb, cloudfront, restV1 } from "./fixtures/aws-events.js";

const SSRF = JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" });
const closers = [];
after(async () => { for (const c of closers) await c(); });

/** an upstream that records requests; its upgrade answer is `upToken` (h2c, as in the proof script, by default) */
async function upstream(upToken = "h2c") {
  const seen = [];
  const srv = http.createServer((req, res) => { let n = 0; req.on("data", (c) => { n += c.length; }); req.on("end", () => { seen.push({ url: req.url, headers: req.headers, bytes: n }); res.end("ok"); }); });
  const socks = new Set();
  srv.on("upgrade", (req, sock) => {
    socks.add(sock);
    seen.push({ upgrade: true, url: req.url, headers: req.headers });
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: ${upToken}\r\nconnection: Upgrade\r\n\r\n`);
    sock.on("data", () => { seen.push({ tunnel: true }); sock.write("TUNNEL-OK"); });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  closers.push(() => new Promise((r) => { for (const s of socks) s.destroy(); srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen };
}
async function proxy(opts) {
  const logs = [];
  const p = createProxy({ mode: "block", log: (r) => logs.push(r), ...opts });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  closers.push(() => p.close(50));
  return { port: p.server.address().port, logs };
}
/** raw bytes in, first status line (and whether a tunnel answered) out */
function raw(port, s, wait = 300) {
  return new Promise((resolve) => {
    const c = net.connect(port, "127.0.0.1", () => c.write(s, "latin1"));
    let o = "";
    c.on("data", (d) => { o += d.toString("latin1"); });
    c.on("error", () => {});
    setTimeout(() => { c.destroy(); resolve({ line: o.split("\r\n")[0], tunnel: o.includes("TUNNEL-OK"), all: o }); }, wait);
  });
}
const post = (path, headers, body) => `POST ${path} HTTP/1.1\r\nHost: a\r\n${Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join("")}Content-Length: ${Buffer.byteLength(body, "latin1")}\r\nConnection: close\r\n\r\n${body}`;

// ---------- finding 1 (HIGH): Upgrade tunnels ----------
test("F1 proxy: Upgrade h2c + HTTP2-Settings is answered 400; nothing reaches the upstream and no tunnel opens", async () => {
  const u = await upstream("h2c");
  const { port } = await proxy({ upstream: u.url + "/api", trustProxy: { hops: 1 } });
  const r = await raw(port, "GET /x HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\nPRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
  assert.match(r.line, /^HTTP\/1\.1 400/);
  assert.equal(r.tunnel, false);
  assert.equal(u.seen.length, 0);
  for (const bad of ["Upgrade: websocket, h2c", "Upgrade: tls/1.2", "Upgrade: WebSocketX"]) {
    assert.match((await raw(port, `GET /x HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\n${bad}\r\n\r\n`)).line, /^HTTP\/1\.1 400/, bad);
  }
  // a websocket upgrade must be a GET
  assert.match((await raw(port, "POST /x HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 0\r\n\r\n")).line, /^HTTP\/1\.1 400/);
  assert.equal(u.seen.length, 0);
});

test("F1 proxy: a websocket upgrade the upstream answers with another protocol (101 h2c) is not piped: 502", async () => {
  const u = await upstream("h2c");
  const { port } = await proxy({ upstream: u.url });
  const r = await raw(port, "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\nHTTP2-Settings: AAMA\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nhello");
  assert.match(r.line, /^HTTP\/1\.1 502/);
  assert.equal(r.tunnel, false);
  const up = u.seen.find((x) => x.upgrade);
  assert.equal(up.headers.upgrade, "websocket", "the token sent upstream is the normalised one");
  assert.equal(up.headers["http2-settings"], undefined, "HTTP2-Settings is never forwarded");
});

test("F1/F13 proxy: a websocket tunnel works, and an idle one is closed after tunnelIdleMs", async () => {
  const u = await upstream("websocket");
  const { port } = await proxy({ upstream: u.url, tunnelIdleMs: 150 });
  const c = net.connect(port, "127.0.0.1");
  let o = "", closed = false;
  c.on("data", (d) => { o += d; }); c.on("close", () => { closed = true; }); c.on("error", () => {});
  await new Promise((r) => c.on("connect", r));
  c.write("GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
  await new Promise((r) => setTimeout(r, 80));
  c.write("ping");
  await new Promise((r) => setTimeout(r, 60));
  assert.match(o, /^HTTP\/1\.1 101/);
  assert.match(o, /TUNNEL-OK/);
  await new Promise((r) => setTimeout(r, 400));
  assert.equal(closed, true, "the idle tunnel was closed");
});

// ---------- finding 2: proxy forwarding headers with trustProxy ----------
test("F2 proxy: with trustProxy, client Forwarded / X-Forwarded-Host/Proto / True-Client-IP never pass; XFF and X-Real-IP rebuilt", async () => {
  const u = await upstream();
  const { port } = await proxy({ upstream: u.url + "/api", mode: "observe", trustProxy: { hops: 1 } });
  await raw(port, "GET /y HTTP/1.1\r\nHost: a\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\nForwarded: for=6.6.6.6;host=evil\r\nTrue-Client-IP: 6.6.6.6\r\nX-Client-IP: 6.6.6.6\r\nX-Original-URL: /admin\r\nX-Forwarded-For: 1.1.1.1, 6.6.6.6\r\nConnection: close\r\n\r\n");
  const h = u.seen.find((s) => s.url === "/api/y").headers;
  assert.equal(h["x-forwarded-host"], "a", "the Host this proxy received, not the client's X-Forwarded-Host");
  assert.equal(h["x-forwarded-proto"], "http");
  assert.equal(h.forwarded, undefined);
  assert.equal(h["true-client-ip"], undefined);
  assert.equal(h["x-client-ip"], undefined);
  assert.equal(h["x-original-url"], undefined);
  assert.equal(h["x-forwarded-for"], "6.6.6.6, 127.0.0.1", "the trusted right-most hop + our peer; the client-written left part is gone");
  assert.equal(h["x-real-ip"], "6.6.6.6");
  // explicit opt-in: the edge's forwarded host / proto pass (validated)
  const opt = await proxy({ upstream: u.url, mode: "observe", trustProxy: { hops: 1 }, trustForwardedHost: true });
  await raw(opt.port, "GET /z HTTP/1.1\r\nHost: a\r\nX-Forwarded-Host: shop.example\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n");
  const h2 = u.seen.find((s) => s.url === "/z").headers;
  assert.equal(h2["x-forwarded-host"], "shop.example");
  assert.equal(h2["x-forwarded-proto"], "https");
  await raw(opt.port, "GET /z2 HTTP/1.1\r\nHost: a\r\nX-Forwarded-Host: evil.example/x?y\r\nX-Forwarded-Proto: javascript\r\nConnection: close\r\n\r\n");
  const h3 = u.seen.find((s) => s.url === "/z2").headers;
  assert.equal(h3["x-forwarded-host"], "a", "a value that is not a host is never passed");
  assert.equal(h3["x-forwarded-proto"], "http");
  // a custom trusted header is consumed, not forwarded
  const hdr = await proxy({ upstream: u.url, mode: "observe", trustProxy: { header: "x-edge-client" } });
  await raw(hdr.port, "GET /z3 HTTP/1.1\r\nHost: a\r\nX-Edge-Client: 203.0.113.9\r\nConnection: close\r\n\r\n");
  const h4 = u.seen.find((s) => s.url === "/z3").headers;
  assert.equal(h4["x-edge-client"], undefined);
  assert.equal(h4["x-real-ip"], "203.0.113.9");
  assert.equal(h4["x-forwarded-for"], "203.0.113.9, 127.0.0.1");
});

// ---------- findings 3, 4, 5: body inspection on the proxy (proof script cases) ----------
test("F3/F4/F5 proxy (proof script): UTF-16 charset, gzip label, no Content-Type, 17 KB padding, GET body", async () => {
  const u = await upstream();
  const { port, logs } = await proxy({ upstream: u.url + "/api" });
  const b = (s) => s.toString("latin1");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json" }, SSRF))).line, / 403 /, "baseline");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json; charset=utf-16le" }, b(Buffer.from(SSRF, "utf16le"))))).line, / 403 /, "utf-16le decoded");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json" }, b(Buffer.from("﻿" + SSRF, "utf16le"))))).line, / 403 /, "utf-16 with a BOM, no charset");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json", "Content-Encoding": "gzip" }, SSRF))).line, / 415 /, "compressed: refused in block mode");
  assert.match((await raw(port, post("/x", {}, SSRF))).line, / 403 /, "no Content-Type: read as text");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/octet-stream" }, SSRF))).line, / 403 /, "a binary label does not skip reading");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json" }, " ".repeat(17_000) + SSRF))).line, / 403 /, "17 KB padding is inside the 64 KB bound");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json" }, " ".repeat(70_000) + SSRF), 600)).line, / 413 /, "past the bound: refused");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json; charset=x-unknown" }, SSRF))).line, / 415 /, "an unknown charset");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json; charset=utf-8; charset=utf-16le" }, SSRF))).line, / 415 /, "two charsets");
  assert.match((await raw(port, post("/x", { "Content-Type": "application/json; charset=iso-2022-jp" }, "{\"url\":\"http://169.254.\x1b(B169.254/latest/\"}"))).line, / 403 /, "the declared charset's view (escape sequences removed)");
  const getBody = `GET /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: ${SSRF.length}\r\nConnection: close\r\n\r\n${SSRF}`;
  assert.match((await raw(port, getBody)).line, / 403 /, "a GET body is read");
  const mp = "--XX\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\nhttp://169.254.169.254/latest/meta-data/\r\n--XX--\r\n";
  assert.match((await raw(port, post("/x", { "Content-Type": "multipart/form-data; boundary=XX" }, mp))).line, / 403 /, "multipart fields are read");
  assert.equal(u.seen.length, 0, "none of them reached the upstream");
  // a legitimate 40 KB windows-1252 body with one non-ASCII byte is NOT refused (the bound counts bytes, not both views)
  const n = u.seen.length;
  assert.match((await raw(port, post("/w", { "Content-Type": "text/plain; charset=windows-1252" }, "a".repeat(40_000) + "\xe9"), 500)).line, / 200 /);
  assert.equal(u.seen.length, n + 1);
  assert.ok(logs.some((l) => l.rule === "front.body-content-encoding" && l.xdefend === "blocked"), "a refusal is logged");
});

test("F5 proxy: oversizeBody pass / pass-binary forward the tail, logged (never silently)", async () => {
  const u = await upstream();
  const pass = await proxy({ upstream: u.url, oversizeBody: "pass" });
  assert.match((await raw(pass.port, post("/p", { "Content-Type": "application/json" }, " ".repeat(70_000) + "{}"), 600)).line, / 200 /);
  assert.ok(pass.logs.some((l) => l.rule === "front.body-body-too-large" && l.xdefend === "observed"));
  const bin = await proxy({ upstream: u.url, oversizeBody: "pass-binary" });
  assert.match((await raw(bin.port, post("/b", { "Content-Type": "image/png" }, "x".repeat(70_000)), 600)).line, / 200 /, "a declared upload passes");
  assert.match((await raw(bin.port, post("/b", { "Content-Type": "application/json" }, " ".repeat(70_000) + "{}"), 600)).line, / 413 /, "a text body does not");
  const obs = await proxy({ upstream: u.url, mode: "observe" });
  assert.match((await raw(obs.port, post("/o", { "Content-Type": "application/json", "Content-Encoding": "gzip" }, SSRF))).line, / 200 /, "observe mode never refuses");
  const optout = await proxy({ upstream: u.url, uninspectable: "pass" });
  assert.match((await raw(optout.port, post("/u", { "Content-Type": "application/json", "Content-Encoding": "gzip" }, "{}"))).line, / 200 /);
});

// ---------- finding 6: base-path escape on the proxy ----------
test("F6 proxy: '.' / '..' segments, however encoded, are answered 400 and never sent upstream", async () => {
  const u = await upstream();
  const { port } = await proxy({ upstream: u.url + "/api", mode: "observe" });
  for (const p of ["/../admin", "/%2e%2e/admin", "/x/..%2fadmin", "/%252e%252e/admin", "/x/..;/admin", "/x\\..\\admin", "/./x", "/%c0%ae%c0%ae/admin"]) {
    assert.match((await raw(port, `GET ${p} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n`)).line, /^HTTP\/1\.1 400/, p);
  }
  assert.match((await raw(port, "GET /../admin HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")).line, /^HTTP\/1\.1 400/, "upgrade too");
  assert.equal(u.seen.length, 0);
  assert.match((await raw(port, "GET /a.b/..c/x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")).line, / 200 /, "dots inside a name are fine");
  assert.equal(safePath("/files/v1.2/a..b"), true);
});

test("framing (proof script): CL+TE, two Content-Lengths, TE chunked+identity, obs-fold all 400; dot-dot never reaches the upstream", async () => {
  const u = await upstream();
  const { port } = await proxy({ upstream: u.url + "/api" });
  const b = '{"a":1}';
  assert.match((await raw(port, `POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 7\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n${b}\r\n0\r\n\r\n`)).line, / 400 /);
  assert.match((await raw(port, `POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 7\r\nContent-Length: 8\r\n\r\n${b} `)).line, / 400 /);
  assert.match((await raw(port, `POST /x HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked, identity\r\n\r\n7\r\n${b}\r\n0\r\n\r\n`)).line, / 400 /);
  assert.match((await raw(port, "GET /x HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n  folded\r\n\r\n")).line, / 400 /);
  assert.match((await raw(port, "GET /../admin HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")).line, / 400 /);
  assert.equal(u.seen.length, 0);
});

// ---------- findings 7, 8, 9: Lambda ----------
function lambdaFetch() {
  const calls = [];
  const f = async (url, init) => { calls.push({ url: new URL(url).href, headers: init.headers }); return new Response("ok", { headers: { "content-type": "text/plain" } }); };
  return { f, calls };
}
test("F7 Lambda forwarder: rawPath '/../admin' (and encoded forms) is 400 and the origin is never called", async () => {
  const { f, calls } = lambdaFetch();
  const fw = createOriginForwarder({ upstream: "https://origin.example/api", mode: "observe", log: false, fetch: f });
  for (const p of ["/../admin", "/%2e%2e/admin", "/x/..%2Fadmin"]) {
    const r = await fw(httpV2({ rawPath: p }));
    assert.equal(r.statusCode, 400, p);
  }
  assert.equal((await fw(restV1({ path: "/../admin" }))).statusCode, 400);
  assert.equal(calls.length, 0);
  await fw(httpV2({ rawPath: "/ok" }));
  assert.equal(calls[0].url, "https://origin.example/api/ok");
});

test("F8 Lambda forwarder: every client forwarding header is dropped (true-client-ip, x-client-ip, x-forwarded-port, ...)", async () => {
  const { f, calls } = lambdaFetch();
  const fw = createOriginForwarder({ upstream: "https://origin.example/api", mode: "block", log: false, fetch: f });
  await fw(httpV2({ requestContext: { http: { method: "GET", sourceIp: "1.2.3.4" } }, headers: { host: "h", "true-client-ip": "6.6.6.6", "x-client-ip": "6.6.6.6", "x-forwarded-port": "1", "cf-connecting-ip": "6.6.6.6", "x-original-url": "/admin", "x-forwarded-for": "6.6.6.6", "x-forwarded-proto": "javascript" } }));
  const h = calls[0].headers;
  assert.deepEqual(Object.keys(h).filter((k) => /client|port|original|cf-/.test(k)), []);
  assert.equal(h["x-forwarded-for"], "1.2.3.4");
  assert.equal(h["x-real-ip"], "1.2.3.4");
  assert.equal(h["x-forwarded-proto"], "https", "only http or https");
});

test("F9 Lambda: duplicated Content-Type / Content-Encoding: 400 in block mode; observe takes the last value deterministically", async () => {
  const { f, calls } = lambdaFetch();
  const fw = createOriginForwarder({ upstream: "https://origin.example", mode: "block", log: false, fetch: f });
  const ev = (o = {}) => alb({ httpMethod: "POST", path: "/x", headers: undefined, multiValueHeaders: { host: ["h"], "x-forwarded-for": ["1.2.3.4"], "content-type": ["application/json", "text/plain"] }, body: SSRF, ...o });
  assert.equal((await fw(ev())).statusCode, 400);
  assert.equal((await fw(ev({ multiValueHeaders: { host: ["h"], "content-type": ["application/json"], "content-encoding": ["identity", "gzip"] } }))).statusCode, 400);
  assert.equal((await fw(httpV2({ requestContext: { http: { method: "POST", sourceIp: "1.2.3.4" } }, headers: { host: "h", "content-type": "application/json,text/plain" }, body: SSRF }))).statusCode, 400, "HTTP API joins duplicates with a comma");
  assert.equal(calls.length, 0);
  const obs = createOriginForwarder({ upstream: "https://origin.example", mode: "observe", log: false, fetch: f });
  await obs(ev({ body: "{}" }));
  assert.equal(calls[0].headers["content-type"], "text/plain", "the last value, not 'a, b'");
  // the edge handler reads CloudFront's header lists the same way
  const edge = createEdgeHandler({ mode: "block", log: false });
  const out = await edge(cloudfront({ method: "POST", headers: { host: [{ key: "Host", value: "d" }], "content-type": [{ key: "Content-Type", value: "application/json" }, { key: "Content-Type", value: "text/plain" }] }, body: { data: Buffer.from("{}").toString("base64"), encoding: "base64", inputTruncated: false } }));
  assert.equal(out.status, "400");
  assert.deepEqual(steeringValue(["a", "b"]), { dup: true, value: "b" });
  assert.equal(steeringValue('multipart/form-data; boundary="a,b"').dup, false, "a comma inside parameters is not a duplicate");
});

test("Lambda withXDefend: the handler gets the event with client forwarding headers dropped and XFF / X-Real-IP = the client", async () => {
  let seen = null;
  const h = lambdaWrap(async (e) => { seen = e; return { statusCode: 200 }; }, { log: false });
  await h(restV1({ headers: { Host: "x", "X-Forwarded-For": "6.6.6.6, 203.0.113.10", "True-Client-IP": "6.6.6.6", "X-Forwarded-Proto": "https" }, multiValueHeaders: { "X-Forwarded-For": ["6.6.6.6, 203.0.113.10"], "True-Client-IP": ["6.6.6.6"] } }));
  assert.equal(seen.headers["True-Client-IP"], undefined);
  assert.equal(seen.headers["x-forwarded-for"], "203.0.113.10");
  assert.equal(seen.headers["X-Forwarded-For"], undefined);
  assert.equal(seen.headers["X-Forwarded-Proto"], "https", "API Gateway's own header is kept");
  assert.deepEqual(seen.multiValueHeaders["x-forwarded-for"], ["203.0.113.10"]);
  assert.equal(seen.multiValueHeaders["True-Client-IP"], undefined);
});

test("Lambda@Edge: a truncated or missing body is 413 in block mode; client forwarding headers are removed from the request", async () => {
  const edge = createEdgeHandler({ mode: "block", log: false });
  const trunc = await edge(cloudfront({ method: "POST", headers: { host: [{ key: "Host", value: "d" }], "content-type": [{ key: "Content-Type", value: "application/json" }] }, body: { data: Buffer.from("{}").toString("base64"), encoding: "base64", inputTruncated: true } }));
  assert.equal(trunc.status, "413");
  const missing = await edge(cloudfront({ method: "POST", headers: { host: [{ key: "Host", value: "d" }], "content-length": [{ key: "Content-Length", value: "20" }] } }));
  assert.equal(missing.status, "413", "Include body not ticked: the body cannot be read");
  const passed = await edge(cloudfront({ headers: { host: [{ key: "Host", value: "d" }], "true-client-ip": [{ key: "True-Client-IP", value: "6.6.6.6" }], "x-forwarded-host": [{ key: "X-Forwarded-Host", value: "evil" }], "x-real-ip": [{ key: "X-Real-IP", value: "6.6.6.6" }] } }));
  assert.equal(passed.headers["true-client-ip"], undefined);
  assert.equal(passed.headers["x-forwarded-host"], undefined);
  assert.ok(passed.headers["x-real-ip"], "CloudFront does not let a function touch X-Real-IP: left, documented");
});

// ---------- findings 10, 12: Worker ----------
test("F10 Worker: client forwarding headers never reach the origin; XFF / X-Real-IP only from cf-connecting-ip", async () => {
  const wc = [];
  const W = createOriginWorker({ origin: "https://o.example", log: false, fetch: async (r) => { wc.push(r); return new Response("ok"); } });
  await W.fetch(new Request("https://a.example/z", { headers: { "x-real-ip": "6.6.6.6", forwarded: "for=6.6.6.6", "x-forwarded-for": "6.6.6.6", "true-client-ip": "6.6.6.6", "x-original-url": "/admin" } }), { XDEFEND_MODE: "block" }, {});
  const h = Object.fromEntries(wc[0].headers);
  assert.equal(h["x-real-ip"], undefined);
  assert.equal(h.forwarded, undefined);
  assert.equal(h["x-forwarded-for"], undefined, "no cf-connecting-ip: neither header is sent");
  assert.equal(h["true-client-ip"], undefined);
  assert.equal(h["x-original-url"], undefined);
  await W.fetch(new Request("https://a.example/z", { headers: { "cf-connecting-ip": "203.0.113.5", "x-forwarded-for": "6.6.6.6" } }), {}, {});
  const h2 = Object.fromEntries(wc[1].headers);
  assert.equal(h2["x-forwarded-for"], "203.0.113.5");
  assert.equal(h2["x-real-ip"], "203.0.113.5");
  assert.equal(h2["cf-connecting-ip"], undefined);
  // no XDEFEND_ORIGIN: the zone's origin gets the cleaned headers too
  const zc = [];
  const Z = createOriginWorker({ log: false, fetch: async (r) => { zc.push(r); return new Response("ok"); } });
  await Z.fetch(new Request("https://a.example/z", { headers: { "true-client-ip": "6.6.6.6", "cf-connecting-ip": "203.0.113.6" } }), {}, {});
  assert.equal(zc[0].headers.get("true-client-ip"), null);
  assert.equal(zc[0].headers.get("x-real-ip"), "203.0.113.6");
});

test("F12 Worker: body inspection is on by default (no XDEFEND_INSPECT_BODY), off with XDEFEND_INSPECT_BODY=0", async () => {
  const calls = [];
  const f = async (r) => { calls.push(r); return new Response("ok"); };
  const W = createOriginWorker({ origin: "https://o.example", log: false, fetch: f });
  const mk = () => new Request("https://a.example/f", { method: "POST", body: SSRF, headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.5" } });
  assert.equal((await W.fetch(mk(), { XDEFEND_MODE: "block" }, {})).status, 403);
  const Off = createOriginWorker({ origin: "https://o.example", log: false, fetch: f });
  assert.equal((await Off.fetch(mk(), { XDEFEND_MODE: "block", XDEFEND_INSPECT_BODY: "0" }, {})).status, 200);
  const Dot = createOriginWorker({ origin: "https://o.example/api", log: false, fetch: f });
  assert.equal((await Dot.fetch(new Request("https://a.example/x/..%2fadmin"), {}, {})).status, 400);
});

// ---------- finding 11: GCP client IP ----------
test("F11 GCP: the default client IP is the right-most X-Forwarded-For entry, never req.ip (the client-written left-most)", async () => {
  const logs = [];
  let seen = null;
  const h = gcp((req, res) => { seen = req; res.end("ok"); }, { log: (x) => logs.push(x) });
  const res = { statusCode: 200, setHeader() {}, end() {} };
  await h({ method: "GET", url: "/.env", ip: "6.6.6.6", headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.90", "true-client-ip": "6.6.6.6", "x-forwarded-proto": "https" } }, res);
  assert.equal(logs[0].ip, "203.0.113.90");
  assert.equal(seen.headers["x-forwarded-for"], "203.0.113.90", "the function sees the same IP");
  assert.equal(seen.headers["true-client-ip"], undefined);
  assert.equal(seen.headers["x-forwarded-proto"], "https");
  const lb = gcp((req, res) => res.end("ok"), { trustProxy: 2, log: (x) => logs.push(x) });
  await lb({ method: "GET", url: "/.env", headers: { "x-forwarded-for": "6.6.6.6, 203.0.113.91, 35.191.0.1" } }, res);
  assert.equal(logs.at(-1).ip, "203.0.113.91", "behind a load balancer: trustProxy 2");
});

// ---------- finding 14: Azure reads a prefix only ----------
test("F14 Azure v4: only the first maxBody bytes are read (a 100 KB body is 413 in block mode; the handler never runs)", async () => {
  let ran = 0;
  const h = azure(async () => { ran++; return { status: 200 }; }, { mode: "block", log: false });
  const r = await h(new Request("https://fn.example/api/x", { method: "POST", body: "x".repeat(100_000), headers: { "content-type": "text/plain" } }), {});
  assert.equal(r.status, 413);
  assert.equal(ran, 0);
});

test("shared bodyText: problems are reported in a fixed order and observe still gets the text", () => {
  const r = bodyText({ contentType: ["text/plain", "application/json"], bytes: Buffer.from(SSRF) }, 1000);
  assert.equal(r.problem.status, 400);
  assert.match(r.text, /169\.254/);
  assert.equal(bodyText({ contentType: "application/json", contentEncoding: "br", bytes: Buffer.from("x") }, 1000).problem.status, 415);
  assert.equal(bodyText({ contentType: "application/json", bytes: Buffer.from("{}") }, 1000).problem, null);
});

// Both readings of a declared non-UTF-8 body are checked WHOLE, each on its own (never joined and cut at MAX_BODY):
// a long windows-1252 view (one character per byte) must not push the UTF-8 view out of what the rules read.
const W1252 = "text/plain; charset=windows-1252";
const UTF8_ONLY = Buffer.from('{"u":"http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/latest"}', "utf8");   // fullwidth digits: a metadata host as UTF-8, junk as windows-1252
const W1252_ONLY = Buffer.concat([Buffer.from('{"u":"http://'), Buffer.from([0xb9]), Buffer.from('69.254.169.254/latest"}')]);   // 0xb9 = superscript one in windows-1252, invalid alone in UTF-8
const padTo = (atk, n) => Buffer.concat([Buffer.alloc(n - atk.length, 0x61), atk]);
async function viewsDecide(mode, bytes) {
  const g = createLiveGuard({ mode, hints: false });
  const r = bodyText({ contentType: W1252, bytes, more: bytes.length > MAX_BODY }, MAX_BODY);
  const info = { method: "POST", url: "/x", headers: {}, ip: "203.0.113.9", body: r.text };
  return { r, d: await decideViews(g, info, r.views, { inspectBody: true, maxBody: MAX_BODY }) };
}

test("views: a UTF-8-only probe after 60 KB of windows-1252 padding is blocked (the UTF-8 view is read whole)", async () => {
  const { r, d } = await viewsDecide("block", padTo(UTF8_ONLY, 60_000 + UTF8_ONLY.length));
  assert.equal(r.views.length, 2);
  assert.equal(r.problem, null);
  assert.equal(d.rule, "ssrf.metadata-host");
  assert.equal(d.respond?.status, 403);
});

test("views: the mirror, a windows-1252-only probe after 60 KB of padding, is blocked", async () => {
  const { r, d } = await viewsDecide("block", padTo(W1252_ONLY, 60_000 + W1252_ONLY.length));
  assert.equal(r.problem, null);
  assert.equal(d.rule, "ssrf.metadata-host");
  assert.equal(d.respond?.status, 403);
});

test("views: a body of exactly MAX_BODY bytes with the UTF-8 probe in its last bytes is blocked, not 413 (nothing cuts a view later)", async () => {
  for (const atk of [UTF8_ONLY, W1252_ONLY]) {
    const bytes = padTo(atk, MAX_BODY);
    assert.equal(bytes.length, MAX_BODY);
    const { r, d } = await viewsDecide("block", bytes);
    assert.equal(r.problem, null);
    for (const v of r.views) assert.ok(v.length <= MAX_BODY);
    assert.equal(d.respond?.status, 403);
  }
});

test("views: observe mode reports the match of the second view and lets the request on", async () => {
  const { d } = await viewsDecide("observe", padTo(UTF8_ONLY, 60_000 + UTF8_ONLY.length));
  assert.equal(d.rule, "ssrf.metadata-host");
  assert.equal(d.respond, null);
  const clean = await viewsDecide("block", padTo(Buffer.from("plain text \xe9", "latin1"), 60_000));
  assert.equal(clean.d.respond, null);
  assert.equal(clean.d.rule, null);
});

test("XD031 fix round: decideViews refuses an unscanned body under a slammed body-reading rule even when a view matched another rule observe-only", async () => {
  for (const [ruleId, want] of [["money.negative-amount", 403], ["probe.scanner-ua", null]]) {
    const events = [];
    let sink = null;
    const reporter = { attach(s) { sink = s; }, event() {}, tick() {}, pull() {}, drain: async () => {} };
    const g = createLiveGuard({ reporter, trap: { slam: true }, strictUploads: true, hints: false, rateLimit: false, onEvent: (e) => events.push(e) });
    sink.apply({ slam: [{ id: "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", seconds: 600, ruleId, method: "POST" }] });
    const info = { method: "POST", url: "/.env", headers: { "user-agent": "t" }, ip: "203.0.113.40", unscanned: true };
    const d = await decideViews(g, info, ["café", "cafÃ©"], { inspectBody: true, maxBody: MAX_BODY });
    assert.equal(d.respond?.status ?? null, want, ruleId);
    assert.equal(d.rule, "probe.secret-file");
    // the matched rule is decided (and reported) once
    assert.equal(events.filter((e) => e.type === "rule_match").length, 1, ruleId);
  }
});

test("XD031C (HIGH): decideViews keeps trying slammed rules on later views after an observe-only match of another rule", async () => {
  const events = [];
  let sink = null;
  const reporter = { attach(s) { sink = s; }, event() {}, tick() {}, pull() {}, drain: async () => {} };
  const g = createLiveGuard({ reporter, trap: { slam: true }, hints: false, rateLimit: false, onEvent: (e) => events.push(e) });
  sink.apply({ slam: [{ id: "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", seconds: 600, ruleId: "money.negative-amount", method: "POST" }] });
  const info = () => ({ method: "POST", url: "/.env", headers: { "user-agent": "t" }, ip: "203.0.113.41" });
  const d = await decideViews(g, info(), ["café", '{"amount":-5}'], { inspectBody: true, maxBody: MAX_BODY });
  assert.equal(d.respond?.status, 403);
  assert.equal(d.rule, "money.negative-amount");
  // the observe-only match was reported once; the slammed rule's block once
  assert.deepEqual(events.filter((e) => e.type === "rule_match").map((e) => [e.ruleId, e.action]), [["probe.secret-file", "observed"], ["money.negative-amount", "blocked"]]);
  const clean = await decideViews(g, info(), ["café", '{"amount":5}'], { inspectBody: true, maxBody: MAX_BODY });
  assert.equal(clean.respond, null);
  assert.equal(clean.rule, "probe.secret-file");
  assert.equal(events.filter((e) => e.type === "rule_match").length, 3);
});

test("XD031C (HIGH): every front adapter's body problem reaches the guard as info.bodyTruncated: refused under a slammed body rule in observe mode", async () => {
  let sink = null;
  const reporter = { attach(s) { sink = s; }, event() {}, tick() {}, pull() {}, drain: async () => {} };
  const g = createLiveGuard({ reporter, trap: { slam: true }, hints: false, rateLimit: false });
  const policy = bodyPolicy({});
  const run = async (b, slam = true) => {
    sink.apply({ slam: slam ? [{ id: "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b", seconds: 600, ruleId: "money.negative-amount", method: "POST" }] : [] });
    const info = { method: "POST", url: "/pay", headers: { "user-agent": "t" }, ip: "203.0.113.42" };
    const r = bodyText(b, MAX_BODY);
    info.body = r.text;
    assert.equal(bodyGate(r, policy, false, null, info), null);  // observe mode: the gate itself lets it on
    const d = await decideViews(g, info, r.views, { inspectBody: info.body !== undefined, maxBody: MAX_BODY });
    return d.respond?.status ?? 200;
  };
  const big = new Uint8Array(MAX_BODY + 1).fill(97);
  assert.equal(await run({ contentType: "text/plain", bytes: big, more: true }), 403);                                   // 413 body-too-large
  assert.equal(await run({ contentType: "application/json", contentEncoding: "gzip", bytes: new Uint8Array([31, 139, 8]) }), 403);  // 415 content-encoding
  assert.equal(await run({ contentType: "text/plain; charset=utf-7", bytes: Buffer.from("+AC0-5") }), 403);              // 415 charset
  assert.equal(await run({ contentType: ["text/plain", "application/json"], contentEncoding: "gzip", bytes: big, more: true }), 403);  // 400 first, cut too
  assert.equal(await run({ contentType: "application/json", bytes: Buffer.from('{"amount":5}') }), 200);
  assert.equal(await run({ contentType: "text/plain", bytes: big, more: true }, false), 200);                            // no slam
  assert.equal(bodyText({ contentType: ["a/b", "c/d"], bytes: big, more: true }, MAX_BODY).cut, true);
});
