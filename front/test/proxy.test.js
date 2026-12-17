// front/proxy: the reverse proxy in front of any app. Every test runs an in-process upstream on 127.0.0.1; no other
// network is used.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { createProxy, parseUpstream } from "../proxy/proxy.js";
import { parseTrust, parseMode, cleanIp, inspectableBody } from "../shared.js";

const servers = [];
after(async () => { for (const s of servers) await s(); });

/** an upstream that records each request and answers per path */
async function upstream() {
  const seen = [];
  const srv = http.createServer((req, res) => {
    const h = createHash("sha256");
    let n = 0;
    req.on("data", (c) => { h.update(c); n += c.length; });
    req.on("end", () => {
      const rec = { method: req.method, url: req.url, headers: req.headers, bytes: n, sha: h.digest("hex") };
      seen.push(rec);
      if (req.url === "/big") {   // an 8 MB streamed answer
        res.writeHead(200, { "content-type": "application/octet-stream", connection: "x-up-secret", "x-up-secret": "1" });
        let i = 0;
        const chunk = Buffer.alloc(64 * 1024, 7);
        const pump = () => { while (i < 128) { i++; if (!res.write(chunk)) { res.once("drain", pump); return; } } res.end(); };
        pump();
        return;
      }
      if (req.url === "/slow") { setTimeout(() => res.end("slow done"), 300); return; }
      res.writeHead(200, { "content-type": "application/json", "set-cookie": ["a=1", "b=2"] });
      res.end(JSON.stringify(rec));
    });
  });
  const socks = new Set();
  srv.on("upgrade", (req, socket) => {
    socks.add(socket);
    seen.push({ method: req.method, url: req.url, headers: req.headers, upgrade: true });
    socket.write("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n");
    socket.on("data", (c) => socket.write(c));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { for (const k of socks) k.destroy(); srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen, srv };
}

async function front(opts) {
  const logs = [];
  const p = createProxy({ log: (r) => logs.push(r), ...opts });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  servers.push(() => p.close(200));
  return { p, port: p.server.address().port, logs };
}

/** one HTTP request; body may be a string, a Buffer or an async iterable (sent chunked) */
function send(port, { method = "GET", path = "/", headers = {}, body, agent = false } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers, agent }, (res) => {
      const h = createHash("sha256");
      const parts = [];
      let n = 0;
      res.on("data", (c) => { h.update(c); n += c.length; if (n < 1_000_000) parts.push(c); });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(parts).toString("utf8"), bytes: n, sha: h.digest("hex") }));
      res.on("error", reject);
    });
    req.on("error", reject);
    if (body && typeof body[Symbol.asyncIterator] === "function") {
      (async () => { for await (const c of body) { if (!req.write(c)) await new Promise((r) => req.once("drain", r)); } req.end(); })().catch(reject);
    } else req.end(body);
  });
}

async function* chunks(count, size, fill = 65) {
  const c = Buffer.alloc(size, fill);
  for (let i = 0; i < count; i++) yield c;
}
const shaOf = (count, size, fill = 65) => { const h = createHash("sha256"); const c = Buffer.alloc(size, fill); for (let i = 0; i < count; i++) h.update(c); return h.digest("hex"); };

test("observe (default): a probe goes through to the app and is logged", async () => {
  const u = await upstream();
  const { port, logs } = await front({ upstream: u.url });
  const r = await send(port, { path: "/.env" });
  assert.equal(r.status, 200);
  assert.equal(u.seen.at(-1).url, "/.env");
  assert.equal(logs.length, 1);
  assert.equal(logs[0].rule, "probe.secret-file");
  assert.equal(logs[0].xdefend, "observed");
  assert.equal(logs[0].path, "/.env");
});

test("block: a probe is answered 403 here and never reaches the app; an ordinary request passes", async () => {
  const u = await upstream();
  const { port, logs } = await front({ upstream: u.url, mode: "block" });
  const before = u.seen.length;
  const r = await send(port, { path: "/item?id=1%27%20OR%20%271%27%3D%271" });
  assert.equal(r.status, 403);
  assert.equal(r.text, "Forbidden");
  assert.equal(u.seen.length, before);
  assert.equal(logs[0].xdefend, "blocked");
  assert.equal(logs[0].path, "/item", "the log line carries the path without the query");
  const ok = await send(port, { path: "/hello?x=1" });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.text).url, "/hello?x=1");
  assert.deepEqual(ok.headers["set-cookie"], ["a=1", "b=2"]);
});

test("block: a probe in a JSON body is caught with Content-Length and when sent chunked", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url, mode: "block" });
  const before = u.seen.length;
  const body = JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" });
  const a = await send(port, { method: "POST", path: "/fetch", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) }, body });
  assert.equal(a.status, 403);
  async function* one() { yield Buffer.from(body.slice(0, 10)); yield Buffer.from(body.slice(10)); }
  const b = await send(port, { method: "POST", path: "/fetch", headers: { "content-type": "application/json" }, body: one() });
  assert.equal(b.status, 403);
  assert.equal(u.seen.length, before);
  const clean = await send(port, { method: "POST", path: "/fetch", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: "https://example.com/" }) });
  assert.equal(clean.status, 200);
  assert.equal(JSON.parse(clean.text).sha, createHash("sha256").update(JSON.stringify({ url: "https://example.com/" })).digest("hex"));
});

test("large bodies stream both ways, byte for byte (8 MB up chunked, 8 MB up with a text type, 8 MB down), with oversizeBody: pass", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url, mode: "block", oversizeBody: "pass" });
  const up = await send(port, { method: "PUT", path: "/upload", headers: { "content-type": "application/octet-stream" }, body: chunks(128, 64 * 1024) });
  assert.equal(up.status, 200);
  const rec = JSON.parse(up.text);
  assert.equal(rec.bytes, 128 * 64 * 1024);
  assert.equal(rec.sha, shaOf(128, 64 * 1024));
  // a text type: the first 64 KB are read for the rules, the rest streams on after them (oversizeBody: pass)
  const t = await send(port, { method: "POST", path: "/upload", headers: { "content-type": "text/plain" }, body: chunks(128, 64 * 1024, 66) });
  assert.equal(t.status, 200);
  assert.equal(JSON.parse(t.text).sha, shaOf(128, 64 * 1024, 66));
  const down = await send(port, { path: "/big" });
  assert.equal(down.status, 200);
  assert.equal(down.bytes, 8 * 1024 * 1024);
  assert.equal(down.sha, shaOf(128, 64 * 1024, 7));
  assert.equal(down.headers["x-up-secret"], undefined, "a header the upstream's Connection names is hop-by-hop: dropped");
});

test("headers: Host is the upstream's (client host in X-Forwarded-Host), X-Forwarded-* rebuilt, hop-by-hop dropped", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url });
  const r = await send(port, { path: "/h", headers: { host: "shop.example", connection: "x-private", "x-private": "1", "keep-alive": "timeout=5", te: "trailers", "x-app": "kept",
    "x-forwarded-for": "6.6.6.6", "x-forwarded-host": "evil.example", "x-forwarded-proto": "https", forwarded: "for=6.6.6.6", "x-real-ip": "6.6.6.6", "true-client-ip": "6.6.6.6" } });
  const h = JSON.parse(r.text).headers;
  assert.equal(h.host, new URL(u.url).host);
  assert.equal(h["x-forwarded-host"], "shop.example");
  assert.equal(h["x-forwarded-for"], "127.0.0.1", "a client-written X-Forwarded-For is replaced, not appended");
  assert.equal(h["x-forwarded-proto"], "http");
  assert.equal(h["x-real-ip"], "127.0.0.1");
  assert.equal(h.forwarded, undefined);
  assert.equal(h["true-client-ip"], undefined);
  assert.equal(h["x-private"], undefined);
  assert.equal(h["keep-alive"], undefined);
  assert.equal(h.te, undefined);
  assert.equal(h["x-app"], "kept");
  // preserveHost keeps the client's Host
  const { port: p2 } = await front({ upstream: u.url, preserveHost: true });
  assert.equal(JSON.parse((await send(p2, { path: "/h", headers: { host: "shop.example" } })).text).headers.host, "shop.example");
});

test("client IP: the socket peer by default (a spoofed X-Forwarded-For changes nothing); trusted only when told", async () => {
  const u = await upstream();
  const off = await front({ upstream: u.url });
  await send(off.port, { path: "/.env", headers: { "x-forwarded-for": "203.0.113.9", "cf-connecting-ip": "203.0.113.9" } });
  assert.equal(off.logs.at(-1).ip, "127.0.0.1");
  // trust 1 hop: the right-most X-Forwarded-For entry is the client; the app gets the trusted end of the chain + our peer
  const hops = await front({ upstream: u.url, trustProxy: parseTrust("1") });
  const r = await send(hops.port, { path: "/.env", headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.9" } });
  assert.equal(hops.logs.at(-1).ip, "203.0.113.9");
  assert.equal(JSON.parse(r.text).headers["x-forwarded-for"], "203.0.113.9, 127.0.0.1", "the client-written left part is dropped");
  // trust a header your edge sets
  const hdr = await front({ upstream: u.url, trustProxy: parseTrust("cf-connecting-ip") });
  await send(hdr.port, { path: "/.env", headers: { "cf-connecting-ip": "203.0.113.50" } });
  assert.equal(hdr.logs.at(-1).ip, "203.0.113.50");
  // a header that is not an address falls back to the peer
  await send(hdr.port, { path: "/.env", headers: { "cf-connecting-ip": "not-an-ip" } });
  assert.equal(hdr.logs.at(-1).ip, "127.0.0.1");
});

test("blocks key on the trusted client IP: a blocked source does not lock out others behind the same edge", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url, mode: "block", trustProxy: parseTrust("1"), guardOptions: { rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 } } });
  for (let i = 0; i < 3; i++) await send(port, { path: "/.env", headers: { "x-forwarded-for": "203.0.113.70" } });
  assert.equal((await send(port, { path: "/ok", headers: { "x-forwarded-for": "203.0.113.70" } })).status, 429);
  assert.equal((await send(port, { path: "/ok", headers: { "x-forwarded-for": "203.0.113.71" } })).status, 200);
});

test("the upstream cannot be changed by the request: absolute-form and CONNECT are refused, '//host/x' stays a path", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url + "/base/" });
  const raw = (line) => new Promise((resolve) => {
    const s = net.connect(port, "127.0.0.1", () => s.write(`${line}\r\nhost: x\r\n\r\n`));
    let out = ""; s.on("data", (c) => { out += c; }); s.on("end", () => resolve(out)); s.on("close", () => resolve(out));
  });
  assert.match(await raw("GET http://169.254.169.254/latest HTTP/1.1"), /^HTTP\/1\.1 400/);
  assert.match(await raw("CONNECT 169.254.169.254:80 HTTP/1.1"), /^HTTP\/1\.1 400/);
  const r = await send(port, { path: "//evil.example/x" });
  assert.equal(r.status, 200);
  assert.equal(JSON.parse(r.text).url, "/base//evil.example/x");
  assert.equal(JSON.parse(r.text).headers.host, new URL(u.url).host);
});

test("health endpoint, upstream down (502), upstream too slow (504)", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url, mode: "block", timeoutMs: 100 });
  const h = await send(port, { path: "/__xdefend/health" });
  assert.equal(h.status, 200);
  assert.deepEqual(JSON.parse(h.text), { ok: true, mode: "block" });
  assert.equal((await send(port, { path: "/slow" })).status, 504);
  const dead = await front({ upstream: "http://127.0.0.1:9" });
  const r = await send(dead.port, { path: "/" });
  assert.equal(r.status, 502);
  assert.equal(r.text, "Bad Gateway");
});

test("Upgrade: websocket: guarded, then tunnelled; a probe is refused in block mode", async () => {
  const u = await upstream();
  const { port } = await front({ upstream: u.url, mode: "block" });
  const upgrade = (path) => new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, headers: { connection: "Upgrade", upgrade: "websocket" } });
    req.on("upgrade", (res, socket) => { socket.write("ping"); socket.once("data", (c) => { socket.destroy(); resolve({ status: res.statusCode, echo: String(c) }); }); });
    req.on("response", (res) => { res.resume(); resolve({ status: res.statusCode }); });
    req.on("error", reject);
    req.end();
  });
  assert.deepEqual(await upgrade("/ws"), { status: 101, echo: "ping" });
  assert.equal((await upgrade("/ws/.git/config")).status, 403);
});

test("graceful close: a request in flight finishes; new connections are refused", async () => {
  const u = await upstream();
  const p = createProxy({ upstream: u.url, log: false });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  const port = p.server.address().port;
  const inflight = send(port, { path: "/slow" });
  await new Promise((r) => setTimeout(r, 50));
  const closing = p.close(5000);
  const r = await inflight;
  assert.equal(r.status, 200);
  assert.equal(r.text, "slow done");
  await closing;
  await assert.rejects(send(port, { path: "/" }));
});

test("config parsing: upstream, mode, trust, IPs, body types", () => {
  assert.throws(() => parseUpstream("app:8000"), /http/);
  assert.throws(() => parseUpstream(""), /absolute http/);
  assert.throws(() => parseUpstream("ftp://x"), /http/);
  assert.throws(() => parseUpstream("http://u:p@x"), /credentials/);
  assert.equal(parseUpstream("https://origin.example/api/").base, "/api");
  assert.equal(parseUpstream("https://origin.example").port, 443);
  const warned = [];
  assert.equal(parseMode("BLOCK"), "block");
  assert.equal(parseMode("blok", (m) => warned.push(m)), "observe");
  assert.equal(warned.length, 1);
  assert.equal(parseTrust(undefined), null);
  assert.equal(parseTrust("0"), null);
  assert.deepEqual(parseTrust("2"), { hops: 2 });
  assert.deepEqual(parseTrust("X-Real-IP"), { header: "x-real-ip" });
  assert.throws(() => parseTrust("a b"), /hop count/);
  assert.equal(cleanIp("203.0.113.5:51234"), "203.0.113.5");
  assert.equal(cleanIp("[2001:db8::1]:443"), "2001:db8::1");
  assert.equal(cleanIp("999.1.1.1"), undefined);
  assert.equal(cleanIp("evil"), undefined);
  assert.equal(inspectableBody("application/json; charset=utf-8"), true);
  assert.equal(inspectableBody("application/vnd.api+json"), true);
  assert.equal(inspectableBody("application/x-www-form-urlencoded"), true);
  assert.equal(inspectableBody("multipart/form-data; boundary=x"), false);
  assert.equal(inspectableBody("application/json", "gzip"), false);
  assert.equal(inspectableBody("image/png"), false);
});

test("server.js: fails fast without XDEFEND_UPSTREAM", async () => {
  const child = spawn(process.execPath, [new URL("../proxy/server.js", import.meta.url).pathname], { env: { PATH: process.env.PATH }, stdio: ["ignore", "ignore", "pipe"] });
  let err = "";
  child.stderr.on("data", (c) => { err += c; });
  const code = await new Promise((r) => child.on("exit", r));
  assert.equal(code, 2);
  assert.match(err, /XDEFEND_UPSTREAM/);
});

test("server.js: starts from env, answers health, stops cleanly on SIGTERM", async () => {
  const u = await upstream();
  const child = spawn(process.execPath, [new URL("../proxy/server.js", import.meta.url).pathname], { env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: u.url, XDEFEND_MODE: "block", XDEFEND_PORT: "0", XDEFEND_HOST: "127.0.0.1", XDEFEND_LOG: "off" }, stdio: ["ignore", "pipe", "pipe"] });
  const line = await new Promise((resolve) => { let out = ""; child.stdout.on("data", (c) => { out += c; if (out.includes("\n")) resolve(JSON.parse(out.split("\n")[0])); }); });
  assert.equal(line.xdefend, "listening");
  assert.equal(line.mode, "block");
  const h = await send(line.port, { path: "/__xdefend/health" });
  assert.deepEqual(JSON.parse(h.text), { ok: true, mode: "block" });
  assert.equal((await send(line.port, { path: "/.env" })).status, 403);
  const code = await new Promise((r) => { child.on("exit", r); child.kill("SIGTERM"); });
  assert.equal(code, 0);
});
