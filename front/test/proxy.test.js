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

/* ---------- trap settings (front/traps.js): parsing, refusals, and one request each through the proxy ---------- */
import { trapOptions, LIMITS } from "../traps.js";
import { GUARD } from "../../guard.js";
import { writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const SECRET_MARKER = "xd-marker-7f3a9c";
const CANARY = "sk_live_canary_0123456789";

/** an upstream for the trap tests: /leak answers a body with the marker, /honey names a honey record, the rest "ok" */
async function trapUpstream() {
  const seen = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers });
      if (req.url === "/leak") { res.writeHead(200, { "content-type": "application/json" }); res.write('{"rows":[{"k":"'); res.end(`${SECRET_MARKER}"}]}`); return; }
      if (req.url === "/honey") { res.writeHead(200, { "content-type": "application/json", "x-xdefend-honey": "user-4242" }); res.end('{"id":"user-4242"}'); return; }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen };
}
async function trapFront(env, mode = "block") {
  const u = await trapUpstream();
  const t = await trapOptions(env, "proxy");
  const f = await front({ upstream: u.url, mode, guardOptions: t.guardOptions, tripwire: t.tripwire, honey: t.honey });
  return { ...f, u, t };
}

test("traps: the front door's ranges match the library's (guard.js GUARD)", () => {
  assert.equal(LIMITS.blockSeconds.min, GUARD.blockSeconds.min);
  assert.equal(LIMITS.blockSeconds.max, GUARD.blockSeconds.max);
  for (const k of ["matches", "perSeconds", "holdSeconds"]) {
    assert.equal(LIMITS.repeat[k].min, GUARD.rateLimit[k].min, k);
    assert.equal(LIMITS.repeat[k].max, GUARD.rateLimit[k].max, k);
  }
});

test("traps: nothing set = nothing on", async () => {
  const t = await trapOptions({}, "proxy");
  assert.deepEqual(t.guardOptions, {});
  assert.equal(t.tripwire, null);
  assert.equal(t.honey, null);
});

test("traps: every setting parses (env and files), canary keys hashed and never kept in plain", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xd-traps-"));
  writeFileSync(join(dir, "canaries"), `# planted keys\nbilling=${CANARY}\n\nold=sha256:${"a".repeat(64)}\n`);
  writeFileSync(join(dir, "markers"), `${SECRET_MARKER}\nanother,marker-with-comma\n`);
  const t = await trapOptions({ XDEFEND_DECOY_ROUTES: "/wp-admin-old, backup=/backup.zip", XDEFEND_CANARY_KEYS_FILE: join(dir, "canaries"), XDEFEND_CANARY_HEADERS: "authorization,x-api-key,x-token",
    XDEFEND_HONEY_RECORDS: "vip=user-4242", XDEFEND_BLOCK_SECONDS: "120", XDEFEND_REPEAT_LIMIT: "3/30/90", XDEFEND_STRICT_UPLOADS: "1",
    XDEFEND_TRIPWIRE_MARKERS_FILE: join(dir, "markers"), XDEFEND_TRIPWIRE_MAX_SCAN: "4096" }, "proxy");
  assert.deepEqual(t.summary, { decoyRoutes: 2, canaryKeys: 2, honeyRecords: 1, tripwireMarkers: 2, strictUploads: true, repeatLimit: "3/30/90", blockSeconds: 120 });
  assert.equal(t.guardOptions.blockSeconds, 120);
  assert.deepEqual(t.guardOptions.rateLimit, { matches: 3, perSeconds: 30, holdSeconds: 90 });
  assert.equal(t.guardOptions.strictUploads, true);
  assert.deepEqual(t.tripwire, { markers: [SECRET_MARKER, "another,marker-with-comma"], maxScan: 4096, onTimeout: "open" });
  assert.deepEqual(t.honey, { header: "x-xdefend-honey" });
  assert.equal(await t.guardOptions.decoys.inspect({ url: "/backup.zip", headers: {} }).then((h) => h.decoyId), "backup");
  assert.equal(await t.guardOptions.decoys.inspect({ url: "/wp-admin-old", headers: {} }).then((h) => h.decoyId), "route:/wp-admin-old");
  assert.deepEqual(await t.guardOptions.decoys.inspect({ url: "/", headers: { "x-token": CANARY } }), { decoyId: "billing", kind: "canary", header: "x-token", scheme: "plain" });
  assert.equal(t.guardOptions.decoys.recordOf("user-4242"), "vip");
  assert.ok(!JSON.stringify(t.summary).includes(CANARY));
  assert.deepEqual((await trapOptions({ XDEFEND_REPEAT_LIMIT: "off" })).guardOptions.rateLimit, false);
});

test("traps: a bad value stops the start with a clear message, never echoing a key or a marker", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xd-traps-"));
  writeFileSync(join(dir, "m"), "x");
  const bad = [
    [{ XDEFEND_DECOY_ROUTES: "wp-admin" }, /XDEFEND_DECOY_ROUTES: entry 1/],
    [{ XDEFEND_DECOY_ROUTES: "/a/../b" }, /'\.' segments/],
    [{ XDEFEND_DECOY_ROUTES: "/a,/a" }, /repeats a path/],
    [{ XDEFEND_CANARY_KEYS: "k=short7" }, /entry 1 is 6 characters/],
    [{ XDEFEND_CANARY_KEYS: CANARY }, /"id=key"/],
    [{ XDEFEND_CANARY_KEYS: `k=${CANARY}`, XDEFEND_CANARY_KEYS_FILE: "/nope" }, /not both/],
    [{ XDEFEND_CANARY_KEYS_FILE: join(dir, "missing") }, /cannot read/],
    [{ XDEFEND_CANARY_HEADERS: "authorization" }, /no canary keys/],
    [{ XDEFEND_HONEY_HEADER: "x-honey" }, /XDEFEND_HONEY_RECORDS is not/],
    [{ XDEFEND_BLOCK_SECONDS: "-1" }, /0 to 86400/],
    [{ XDEFEND_BLOCK_SECONDS: "90000" }, /0 to 86400/],
    [{ XDEFEND_REPEAT_LIMIT: "10/60" }, /matches\/perSeconds\/holdSeconds/],
    [{ XDEFEND_REPEAT_LIMIT: "1/60/60" }, /matches must be a whole number from 2 to 10000/],
    [{ XDEFEND_REPEAT_LIMIT: "10/0/60" }, /perSeconds must be a whole number from 1 to 3600/],
    [{ XDEFEND_STRICT_UPLOADS: "yes please" }, /XDEFEND_STRICT_UPLOADS must be 1 or 0/],
    [{ XDEFEND_STRICT_UPLOADS: "1", XDEFEND_INSPECT_BODY: "0" }, /needs body reading/],
    [{ XDEFEND_TRIPWIRE_MARKERS: `${SECRET_MARKER},short` }, /entry 2 is 5 characters; each marker must be 8-512/],
    [{ XDEFEND_TRIPWIRE_MARKERS: "y".repeat(513) }, /entry 1 is 513 characters/],
    [{ XDEFEND_TRIPWIRE_MARKERS: Array.from({ length: 257 }, (_, i) => `marker-${String(i).padStart(4, "0")}`).join(",") }, /at most 256 markers/],
    [{ XDEFEND_TRIPWIRE_MARKERS_FILE: join(dir, "m") }, /XDEFEND_TRIPWIRE_MARKERS_FILE: entry 1 is 1 characters/],
    [{ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_MAX_SCAN: "255" }, /256 to 262144/],
    [{ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_MAX_SCAN: "262145" }, /256 to 262144/],
    [{ XDEFEND_TRIPWIRE_MAX_SCAN: "4096" }, /no markers are/],
    [{ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_ON_TIMEOUT: "maybe" }, /XDEFEND_TRIPWIRE_ON_TIMEOUT must be "open" or "closed"/],
    [{ XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" }, /XDEFEND_TRIPWIRE_ON_TIMEOUT is set but no markers are/],
  ];
  for (const [env, re] of bad) {
    await assert.rejects(trapOptions(env, "proxy"), (e) => {
      assert.match(e.message, re, JSON.stringify(Object.keys(env)));
      assert.ok(!e.message.includes(CANARY) && !e.message.includes(SECRET_MARKER), `secret echoed: ${e.message}`);
      return true;
    });
  }
});

test("traps: forward-auth refuses the proxy-only settings (tripwire, honey records, strict uploads)", async () => {
  for (const env of [{ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER }, { XDEFEND_TRIPWIRE_ON_TIMEOUT: "open" }, { XDEFEND_HONEY_RECORDS: "a=b" }, { XDEFEND_STRICT_UPLOADS: "1" }]) {
    await assert.rejects(trapOptions(env, "auth"), /reverse proxy only/);
  }
  const t = await trapOptions({ XDEFEND_DECOY_ROUTES: "/old-admin", XDEFEND_REPEAT_LIMIT: "2/60/60" }, "auth");
  assert.equal(t.summary.decoyRoutes, 1);
});

test("traps e2e: a decoy route is answered 404 and never forwarded; the source then gets 403 (block mode)", async () => {
  const { port, u } = await trapFront({ XDEFEND_DECOY_ROUTES: "/wp-admin-old" });
  assert.equal((await send(port, { path: "/wp-admin-old" })).status, 404);
  assert.equal(u.seen.length, 0);
  assert.equal((await send(port, { path: "/" })).status, 403);
  assert.equal(u.seen.length, 0);
});

test("traps e2e: a canary key is answered 401 and never forwarded; observe mode answers it too but blocks nothing", async () => {
  const b = await trapFront({ XDEFEND_CANARY_KEYS: `billing=${CANARY}` });
  assert.equal((await send(b.port, { path: "/", headers: { authorization: `Bearer ${CANARY}` } })).status, 401);
  assert.equal(b.u.seen.length, 0);
  assert.ok(!JSON.stringify(b.logs).includes(CANARY));
  const o = await trapFront({ XDEFEND_CANARY_KEYS: `billing=${CANARY}` }, "observe");
  assert.equal((await send(o.port, { path: "/", headers: { "x-api-key": CANARY } })).status, 401);
  assert.equal((await send(o.port, { path: "/" })).status, 200);
});

test("traps e2e: the tripwire refuses a marked upstream response in block mode (403, body never delivered)", async () => {
  const { port, u, logs } = await trapFront({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const r = await send(port, { path: "/leak", headers: { "accept-encoding": "gzip, br" } });
  assert.equal(r.status, 403);
  assert.equal(r.text, "Forbidden");
  assert.ok(!r.text.includes(SECRET_MARKER));
  assert.equal(u.seen[0].headers["accept-encoding"], "identity");   // asked for plaintext: the scan can read it
  const ok = await send(port, { path: "/" });
  assert.equal(ok.status, 200);
  assert.equal(ok.text, "ok");
  await new Promise((r2) => setTimeout(r2, 20));
  const line = logs.find((l) => l.rule === "response.tripwire");
  assert.deepEqual({ xdefend: line.xdefend, status: line.status, path: line.path, markers: line.markers }, { xdefend: "blocked", status: 403, path: "/leak", markers: 1 });
  assert.ok(!JSON.stringify(logs).includes(SECRET_MARKER));
});

test("traps e2e: with the tripwire on, a client Range / If-Range never reaches the upstream; an unasked 206 is refused in block mode", async () => {
  const body = `{"pad":"${"p".repeat(40)}","k":"${SECRET_MARKER}"}`;
  const seen = [];
  const srv = http.createServer((req, res) => {
    seen.push(req.headers);
    const m = /^bytes=(\d+)-(\d+)$/.exec(req.headers.range || "");
    if (req.url === "/always-206" || m) {   // a slice: here, the bytes just before the marker
      const [a, b] = m ? [Number(m[1]), Number(m[2])] : [0, 10];
      res.writeHead(206, { "content-type": "application/json", "content-range": `bytes ${a}-${b}/${body.length}` });
      res.end(body.slice(a, b + 1));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const b = await front({ upstream: url, mode: "block", tripwire: t.tripwire });
  const r = await send(b.port, { path: "/rows", headers: { range: "bytes=0-20", "if-range": '"v1"' } });
  assert.equal(r.status, 403);
  assert.equal(seen[0].range, undefined);
  assert.equal(seen[0]["if-range"], undefined);
  const r2 = await send(b.port, { path: "/always-206" });
  assert.equal(r2.status, 502);
  assert.equal(b.logs.find((l) => l.reason === "partial_content")?.xdefend, "blocked");
  const o = await front({ upstream: url, mode: "observe", tripwire: t.tripwire });
  const r3 = await send(o.port, { path: "/always-206" });
  assert.equal(r3.status, 206);
  assert.equal(o.logs.find((l) => l.reason === "partial_content")?.xdefend, "observed");
  // tripwire off: Range passes through untouched
  const n = await front({ upstream: url, mode: "block" });
  assert.equal((await send(n.port, { path: "/rows", headers: { range: "bytes=0-9" } })).status, 206);
});

test("traps e2e: the tripwire in observe mode delivers the response and logs one line (count only)", async () => {
  const { port, logs } = await trapFront({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER }, "observe");
  const r = await send(port, { path: "/leak" });
  assert.equal(r.status, 200);
  assert.ok(r.text.includes(SECRET_MARKER));
  await new Promise((r2) => setTimeout(r2, 20));
  const lines = logs.filter((l) => l.rule === "response.tripwire");
  assert.equal(lines.length, 1);
  assert.equal(lines[0].xdefend, "observed");
  assert.equal(lines[0].markers, 1);
  assert.ok(!JSON.stringify(logs).includes(SECRET_MARKER));
});

test("traps e2e: a honey record named by the upstream is stripped from the response and blocks its reader (block mode)", async () => {
  const { port, u, logs } = await trapFront({ XDEFEND_HONEY_RECORDS: "vip=user-4242" });
  const r = await send(port, { path: "/honey", headers: { "x-xdefend-honey": "user-4242" } });
  assert.equal(r.status, 200);
  assert.equal(r.headers["x-xdefend-honey"], undefined);
  assert.equal(u.seen[0].headers["x-xdefend-honey"], undefined);   // a client cannot send it upstream
  assert.equal(logs.find((l) => l.rule === "front.honey-record").decoyId, "vip");
  assert.equal((await send(port, { path: "/" })).status, 403);
  assert.equal(u.seen.length, 1);
});

/** an upstream whose responses never end on their own: /stall sends 11 clean bytes, /stall-leak the marker first,
 *  /sse an event-stream line; each then waits (closed at teardown). `closed` counts the upstream sockets that closed. */
async function stallUpstream() {
  const st = { closed: 0 };
  const srv = http.createServer((req, res) => {
    req.resume();
    req.socket.on("close", () => { st.closed++; });
    if (req.url === "/sse") { res.writeHead(200, { "content-type": "text/event-stream" }); res.write("data: x\n\n"); return; }
    res.writeHead(200, { "content-type": "application/json" });
    res.write(req.url === "/stall-leak" ? `{"k":"${SECRET_MARKER}"` : "hello-clean");
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, st };
}
/** GET through the front door; resolves at the first body bytes (or the end): { status, text, ms } */
const firstBytes = (port, path) => new Promise((resolve, reject) => {
  const t0 = Date.now();
  const req = http.get({ host: "127.0.0.1", port, path, agent: false }, (res) => {
    let b = "";
    const done = () => { req.destroy(); resolve({ status: res.statusCode, text: b, ms: Date.now() - t0 }); };
    res.once("data", (c) => { b += c; done(); });
    res.on("end", done);
  });
  req.on("error", reject);
});

test("traps e2e: block-mode tripwire scan bound: a stalled response is released after ~1 s (open: scanned bytes then live; closed: 403)", async () => {
  const u = await stallUpstream();
  const open = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const errs = [];
  const o = await front({ upstream: u.url, mode: "block", tripwire: open.tripwire, onError: (e) => errs.push(e) });
  const r = await firstBytes(o.port, "/stall");   // the upstream never ends: the bytes arrive before it does
  assert.equal(r.status, 200);
  assert.equal(r.text, "hello-clean");
  assert.ok(r.ms >= 900 && r.ms < 3000, `released after ${r.ms} ms`);
  const line = o.logs.find((l) => l.reason === "scan_timeout");
  assert.deepEqual({ xdefend: line.xdefend, status: line.status, bytesScanned: line.bytesScanned, rule: line.rule }, { xdefend: "not_scannable", status: null, bytesScanned: 11, rule: "response.tripwire" });
  // closed: refused 403, the held bytes never delivered, the upstream connection dropped
  const closed = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" });
  const c = await front({ upstream: u.url, mode: "block", tripwire: closed.tripwire, onError: (e) => errs.push(e) });
  const before = u.st.closed;
  const r2 = await send(c.port, { path: "/stall" });
  assert.equal(r2.status, 403);
  assert.equal(r2.text, "Forbidden");
  assert.equal(c.logs.find((l) => l.reason === "scan_timeout")?.xdefend, "blocked");
  await new Promise((r3) => setTimeout(r3, 100));
  assert.ok(u.st.closed > before, "upstream socket closed");
  // a marker in what was held is a normal hit under both settings (the held bytes are scanned first)
  for (const f of [o, c]) {
    const h = await send(f.port, { path: "/stall-leak" });
    assert.equal(h.status, 403);
    assert.ok(!h.text.includes(SECRET_MARKER));
    assert.equal(f.logs.filter((l) => l.rule === "response.tripwire" && l.markers === 1 && l.xdefend === "blocked").length, 1);
  }
  assert.ok(!JSON.stringify([...o.logs, ...c.logs]).includes(SECRET_MARKER));
  await new Promise((r3) => setTimeout(r3, 50));
  assert.equal(errs.length, 0, `onError on our own destroy: ${errs.map((e) => e.message).join("; ")}`);   // dropping the upstream is not an error
  // an event stream is never held: under "open" it goes out at once (scanned live); under "closed" the scan cannot
  // hold it, so it is refused 502 with one line (XDA4: never a silent fail-open)
  const sse = await firstBytes(o.port, "/sse");
  assert.equal(sse.status, 200);
  assert.ok(sse.ms < 800, `sse held ${sse.ms} ms`);
  const sseClosed = await send(c.port, { path: "/sse" });
  assert.equal(sseClosed.status, 502);
  assert.deepEqual((({ xdefend, reason, status }) => ({ xdefend, reason, status }))(c.logs.find((l) => l.reason === "sse")), { xdefend: "blocked", reason: "sse", status: 502 });
  // observe mode holds nothing either
  const ob = await front({ upstream: u.url, mode: "observe", tripwire: closed.tripwire });
  const r4 = await firstBytes(ob.port, "/stall");
  assert.equal(r4.text, "hello-clean");
  assert.ok(r4.ms < 800, `observe held ${r4.ms} ms`);
});

test("traps e2e: a 206 refused in block mode still reads (and strips) the honey header first", async () => {
  const srv = http.createServer((_q, res) => { res.writeHead(206, { "content-type": "application/json", "content-range": "bytes 0-1/10", "x-xdefend-honey": "user-4242" }); res.end("{}"); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_HONEY_RECORDS: "vip=user-4242" });
  const f = await front({ upstream: `http://127.0.0.1:${srv.address().port}`, mode: "block", guardOptions: t.guardOptions, tripwire: t.tripwire, honey: t.honey });
  const r = await send(f.port, { path: "/rows" });
  assert.equal(r.status, 502);
  assert.equal(r.headers["x-xdefend-honey"], undefined);
  assert.equal(f.logs.find((l) => l.rule === "front.honey-record")?.decoyId, "vip");
  assert.equal((await send(f.port, { path: "/" })).status, 403);   // the reader's source is blocked
});

test("traps e2e: a refused upgrade with an endless body is answered 502 at once and the upstream connection is dropped, never drained", async () => {
  const st = { closed: 0, writes: 0 };
  const srv = http.createServer((_q, res) => res.end("no"));
  srv.on("upgrade", (req, socket) => {
    socket.on("error", () => {});
    socket.write("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n");
    const iv = setInterval(() => { if (socket.writable) { socket.write("4000\r\n" + "z".repeat(0x4000) + "\r\n"); st.writes++; } }, 5);
    socket.on("close", () => { clearInterval(iv); st.closed++; });
    if (req.url === "/hang") clearInterval(iv);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const f = await front({ upstream: `http://127.0.0.1:${srv.address().port}`, mode: "block", tripwire: t.tripwire });
  const t0 = Date.now();
  const r = await wsUpgrade(f.port, "/endless");
  assert.equal(r.status, 502);
  assert.ok(Date.now() - t0 < 1000);
  await new Promise((r2) => setTimeout(r2, 150));
  assert.equal(st.closed, 1, "upstream socket closed");
  // the client leaving before the upgrade completes drops the upstream request too
  const srv2 = http.createServer((_q, res) => res.end("no"));
  const st2 = { closed: 0, opened: 0 };
  const held = [];
  srv2.on("upgrade", (_q, socket) => { st2.opened++; held.push(socket); socket.on("error", () => {}); let seen = false; const gone = () => { if (!seen) { seen = true; st2.closed++; } }; socket.on("end", gone); socket.on("close", gone); socket.resume(); });   // never answers (read, so the proxy leaving is seen)
  await new Promise((r) => srv2.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { for (const k of held) k.destroy(); srv2.closeAllConnections(); srv2.close(() => r()); }));
  const g = await front({ upstream: `http://127.0.0.1:${srv2.address().port}`, mode: "block" });
  const req = http.request({ host: "127.0.0.1", port: g.port, path: "/ws", headers: { connection: "Upgrade", upgrade: "websocket" } });
  req.on("error", () => {});
  req.end();
  for (let i = 0; i < 50 && st2.opened === 0; i++) await new Promise((r2) => setTimeout(r2, 10));
  assert.equal(st2.opened, 1);
  req.destroy();
  for (let i = 0; i < 50 && st2.closed === 0; i++) await new Promise((r2) => setTimeout(r2, 10));
  assert.equal(st2.closed, 1, "upstream request dropped when the client left");
});

/** a WebSocket handshake through the front door: { status, headers, text } (a 101 is closed at once) */
const wsUpgrade = (port, path, headers = {}) => new Promise((resolve, reject) => {
  const req = http.request({ host: "127.0.0.1", port, path, headers: { connection: "Upgrade", upgrade: "websocket", ...headers } });
  req.on("upgrade", (res, socket) => { socket.destroy(); resolve({ status: res.statusCode, headers: res.headers, text: "" }); });
  req.on("response", (res) => { let b = ""; res.on("data", (c) => { b += c; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: b })); });
  req.on("error", reject);
  req.end();
});

test("traps e2e: a refused upgrade never relays a marked body or a honey header (fixed 502); a 101's honey header is stripped and read", async () => {
  const t = await trapFront({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER }, "observe");
  const r = await wsUpgrade(t.port, "/leak");   // the upstream answers the upgrade with a 200 carrying the marker
  assert.equal(r.status, 502);
  assert.ok(!r.text.includes(SECRET_MARKER));
  const h = await trapFront({ XDEFEND_HONEY_RECORDS: "vip=user-4242" });
  const r2 = await wsUpgrade(h.port, "/honey");
  assert.equal(r2.status, 502);
  assert.equal(r2.headers["x-xdefend-honey"], undefined);
  assert.equal(h.logs.find((l) => l.rule === "front.honey-record")?.decoyId, "vip");
  assert.equal((await send(h.port, { path: "/" })).status, 403);   // the reader's source is blocked
  // nothing on: the refused answer is passed on as before
  const plain = await trapFront({});
  const r3 = await wsUpgrade(plain.port, "/");
  assert.equal(r3.status, 200);
  assert.equal(r3.text, "ok");
  // an upstream that switches (101) and names a honey record: the header never reaches the client, the source is blocked
  const srv = http.createServer((_q, res) => res.end("no"));
  srv.on("upgrade", (_q, socket) => { socket.end("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nx-xdefend-honey: user-4242\r\n\r\n"); });
  await new Promise((r4) => srv.listen(0, "127.0.0.1", r4));
  servers.push(() => new Promise((r4) => { srv.closeAllConnections(); srv.close(() => r4()); }));
  const tt = await trapOptions({ XDEFEND_HONEY_RECORDS: "vip=user-4242" });
  const f = await front({ upstream: `http://127.0.0.1:${srv.address().port}`, mode: "block", guardOptions: tt.guardOptions, honey: tt.honey });
  const r5 = await wsUpgrade(f.port, "/ws");
  assert.equal(r5.status, 101);
  assert.equal(r5.headers["x-xdefend-honey"], undefined);
  assert.equal(f.logs.find((l) => l.rule === "front.honey-record")?.decoyId, "vip");
  assert.equal((await send(f.port, { path: "/" })).status, 403);
});

test("traps e2e: strict uploads refuses an opaque binary upload in block mode (body.unscanned); off, it passes", async () => {
  const png = Buffer.concat([Buffer.from("--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0xfe]), Buffer.from("\r\n--XX--\r\n")]);
  const mp = { "content-type": "multipart/form-data; boundary=XX" };
  const s = await trapFront({ XDEFEND_STRICT_UPLOADS: "1" });
  assert.equal((await send(s.port, { method: "POST", path: "/up", headers: mp, body: png })).status, 403);
  assert.equal(s.u.seen.length, 0);
  assert.equal(s.logs.find((l) => l.rule === "body.unscanned")?.xdefend, "blocked");
  assert.equal((await send(s.port, { method: "POST", path: "/up", headers: mp, body: "--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XX--\r\n" })).status, 200);
  const n = await trapFront({});
  assert.equal((await send(n.port, { method: "POST", path: "/up", headers: mp, body: png })).status, 200);
  // with pass-binary, an upload past maxBody would pass unread: strict uploads still refuses it
  const u2 = await trapUpstream();
  const t = await trapOptions({ XDEFEND_STRICT_UPLOADS: "1" });
  const f = await front({ upstream: u2.url, mode: "block", oversizeBody: "pass-binary", maxBody: 1024, guardOptions: t.guardOptions });
  assert.equal((await send(f.port, { method: "POST", path: "/up", headers: { "content-type": "application/octet-stream" }, body: Buffer.alloc(4096, 0x61) })).status, 403);
});

test("traps e2e: strict uploads judges the bytes, never the label (zip, Office, no Content-Type refused; clean text in its charset passes)", async () => {
  const zip = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00]), Buffer.from("word/document.xml"), Buffer.from([0x00, 0xff, 0x9c, 0x01])]);
  const s = await trapFront({ XDEFEND_STRICT_UPLOADS: "1" });
  const post = (headers, body) => send(s.port, { method: "POST", path: "/up", headers, body }).then((r) => r.status);
  assert.equal(await post({ "content-type": "application/x-zip-compressed" }, zip), 403);
  assert.equal(await post({ "content-type": "application/vnd.openxmlformats-officedocument.wordprocessingml.document" }, zip), 403);
  assert.equal(await post({ "content-type": "application/msword" }, zip), 403);
  assert.equal(await post({}, zip), 403);   // no Content-Type at all
  assert.equal(await post({ "content-type": "text/plain" }, Buffer.from([0x68, 0x69, 0xc3, 0x28])), 403);   // labelled text, not UTF-8
  assert.equal(await post({ "content-type": "application/json" }, Buffer.from('{"a":"\u0000b"}')), 403);   // a NUL
  assert.equal(s.u.seen.length, 0);
  assert.ok(s.logs.filter((l) => l.rule === "body.unscanned").length >= 6);
  // clean text passes, whatever its label: JSON with no Content-Type, a declared UTF-16 body (its zero bytes are UTF-16), latin-1
  assert.equal(await post({}, '{"q":"hello"}'), 200);
  assert.equal(await post({ "content-type": "text/plain; charset=utf-16le" }, Buffer.from("hello world", "utf16le")), 200);
  assert.equal(await post({ "content-type": "text/plain; charset=iso-8859-1" }, Buffer.from([0x63, 0x61, 0x66, 0xe9])), 200);
  assert.equal(await post({ "content-type": "multipart/form-data; boundary=XX" }, "--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n--XX--\r\n"), 200);
  // observe mode reports it and lets it through
  const o = await trapFront({ XDEFEND_STRICT_UPLOADS: "1" }, "observe");
  assert.equal((await send(o.port, { method: "POST", path: "/up", headers: { "content-type": "application/x-zip-compressed" }, body: zip })).status, 200);
  assert.equal(o.logs.find((l) => l.rule === "body.unscanned")?.xdefend, "observed");
  // a text body past maxBody that oversizeBody lets through is still unscanned under strict
  const u2 = await trapUpstream();
  const t = await trapOptions({ XDEFEND_STRICT_UPLOADS: "1" });
  const f = await front({ upstream: u2.url, mode: "block", oversizeBody: "pass", maxBody: 1024, guardOptions: t.guardOptions });
  assert.equal((await send(f.port, { method: "POST", path: "/up", headers: { "content-type": "application/json" }, body: `{"a":"${"x".repeat(4096)}"}` })).status, 403);
  // a compressed body that uninspectable: "pass" lets through is still unscanned under strict
  const g = await front({ upstream: u2.url, mode: "block", uninspectable: "pass", guardOptions: t.guardOptions });
  assert.equal((await send(g.port, { method: "POST", path: "/up", headers: { "content-type": "application/json", "content-encoding": "gzip" }, body: Buffer.from([0x1f, 0x8b, 0x08, 0x00]) })).status, 403);
});

test("shared: unscannedBody (strict uploads) by bytes and declared charset", async () => {
  const { unscannedBody, bodyText } = await import("../shared.js");
  const j = (ct, bytes, more = false) => unscannedBody(bodyText({ contentType: ct, bytes, more }, 1024), bytes, more, 1024);
  assert.equal(j("application/json", Buffer.from('{"a":1}')), false);
  assert.equal(j(undefined, Buffer.from([0, 1, 2])), true);
  assert.equal(j("text/plain; charset=utf-7", Buffer.from("+AGE-")), true);   // cannot decode: unscanned
  assert.equal(j("text/plain; charset=a; charset=b", Buffer.from("x")), true);
  assert.equal(j("text/plain", Buffer.from("x"), true), true);
  assert.equal(j("text/plain", Buffer.alloc(0)), false);
  assert.equal(j("text/plain; charset=utf-16le", Buffer.from([0x00, 0x00])), true);   // decodes to a NUL
});

test("traps e2e: repeat-source limit 2/60/60 answers the third match 429", async () => {
  const { port } = await trapFront({ XDEFEND_REPEAT_LIMIT: "2/60/60" });
  assert.equal((await send(port, { path: "/.env" })).status, 403);
  assert.equal((await send(port, { path: "/.env" })).status, 403);
  const r = await send(port, { path: "/" });
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers["retry-after"]) > 0);
});

test("server.js: trap settings from env; a bad one exits 2 without echoing it", async () => {
  const u = await trapUpstream();
  const bad = spawn(process.execPath, [new URL("../proxy/server.js", import.meta.url).pathname], { env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: u.url, XDEFEND_TRIPWIRE_MARKERS: "short" }, stdio: ["ignore", "ignore", "pipe"] });
  let err = ""; bad.stderr.on("data", (c) => { err += c; });
  assert.equal(await new Promise((r) => bad.on("exit", r)), 2);
  assert.match(err, /XDEFEND_TRIPWIRE_MARKERS: entry 1 is 5 characters/);
  assert.ok(!err.includes("short"));
  const child = spawn(process.execPath, [new URL("../proxy/server.js", import.meta.url).pathname], { env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: u.url, XDEFEND_MODE: "block", XDEFEND_PORT: "0", XDEFEND_HOST: "127.0.0.1", XDEFEND_LOG: "off",
    XDEFEND_DECOY_ROUTES: "/old-admin", XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER }, stdio: ["ignore", "pipe", "pipe"] });
  const line = await new Promise((resolve) => { let out = ""; child.stdout.on("data", (c) => { out += c; if (out.includes("\n")) resolve(JSON.parse(out.split("\n")[0])); }); });
  assert.equal(line.traps.decoyRoutes, 1);
  assert.equal(line.traps.tripwireMarkers, 1);
  assert.ok(!JSON.stringify(line).includes(SECRET_MARKER));
  assert.equal((await send(line.port, { path: "/leak" })).status, 403);
  assert.equal((await send(line.port, { path: "/old-admin" })).status, 404);
  const code = await new Promise((r) => { child.on("exit", r); child.kill("SIGTERM"); });
  assert.equal(code, 0);
});

test("shared: strict uploads ignores a client charset on binary and multipart, and catches controls and binary signatures (XDA item 8)", async () => {
  const { unscannedBody, bodyText } = await import("../shared.js");
  const j = (ct, bytes, more = false) => unscannedBody(bodyText({ contentType: ct, bytes, more }, 1024), bytes, more, 1024);
  // a binary type naming utf-16le: the charset is the client's word, the bytes are judged as UTF-8 (raw NULs)
  assert.equal(j("application/octet-stream; charset=utf-16le", Buffer.from([0x41, 0x00, 0x42, 0x00, 0x9c, 0x33])), true);
  // NUL-free binary on a binary type naming windows-1252 (where every byte decodes): judged as UTF-8, invalid
  assert.equal(j("application/octet-stream; charset=windows-1252", Buffer.from([0xe9, 0x81, 0x9d, 0xff, 0x41])), true);
  // a text type naming windows-1252, but the bytes start like a PDF (high bytes, no control): the signature decides
  assert.equal(j("text/plain; charset=windows-1252", Buffer.concat([Buffer.from("%PDF-1.7 "), Buffer.from([0xe2, 0xe3, 0xcf, 0xd3])])), true);
  // windows-1252 text with C0 control bytes
  assert.equal(j("text/plain; charset=windows-1252", Buffer.from([0x61, 0x01, 0x02, 0x62, 0xe9])), true);
  // a declared UTF-16 text body whose code units are controls (binary with isolated NULs)
  assert.equal(j("text/plain; charset=utf-16le", Buffer.from([0x01, 0x00, 0x7f, 0x00, 0x41, 0x00])), true);
  // multipart naming windows-1252 with a binary part: judged as UTF-8
  const mp = Buffer.concat([Buffer.from("--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n"), Buffer.from([0xe9, 0xff, 0xfe, 0x80, 0x41]), Buffer.from("\r\n--XX--\r\n")]);
  assert.equal(j("multipart/form-data; boundary=XX; charset=windows-1252", mp), true);
  // still clean: tab / CR / LF / FF in windows-1252 text, latin-1 accents, UTF-16 text, a UTF-8 BOM
  assert.equal(j("text/plain; charset=windows-1252", Buffer.from([0x61, 0x09, 0x62, 0x0d, 0x0a, 0x63, 0x0c, 0xe9])), false);
  assert.equal(j("text/plain; charset=utf-16le", Buffer.from("hello world", "utf16le")), false);
  assert.equal(j("application/json", Buffer.from("﻿{\"a\":\"café\"}")), false);
  // XDA item 9: an earlier problem never masks a later one
  const dupGz = bodyText({ contentType: ["text/plain", "application/json"], contentEncoding: "gzip", bytes: Buffer.from("hello") }, 1024);
  assert.equal(dupGz.problem.reason, "duplicate-header");
  assert.equal(dupGz.encoded, true);
  assert.equal(unscannedBody(dupGz, Buffer.from("hello"), false, 1024), true);
  const dupCs = bodyText({ contentType: ["text/plain", "text/plain; charset=utf-7"], bytes: Buffer.from("hello") }, 1024);
  assert.equal(unscannedBody(dupCs, Buffer.from("hello"), false, 1024), true);   // two Content-Types: the app may read the other
});

test("traps e2e: strict uploads never hides a real rule hit in a later body view (XDA item 10)", async () => {
  // odd length: not valid UTF-16LE (unscanned), but its UTF-8 view carries the probe
  const body = JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }) + (JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" }).length % 2 ? "" : " ");
  assert.equal(Buffer.byteLength(body) % 2, 1);
  const headers = { "content-type": "application/json; charset=utf-16le" };
  const o = await trapFront({ XDEFEND_STRICT_UPLOADS: "1" }, "observe");
  assert.equal((await send(o.port, { method: "POST", path: "/x", headers, body })).status, 200);
  const rec = o.logs.find((l) => l.path === "/x");
  assert.ok(rec && rec.rule !== "body.unscanned" && !rec.rule.startsWith("front."), `real rule reported, got ${rec?.rule}`);
  // block mode: the real rule is the answer, so the repeat-source limit counts it (2/60/60: the third request is 429)
  const b = await trapFront({ XDEFEND_STRICT_UPLOADS: "1", XDEFEND_REPEAT_LIMIT: "2/60/60" });
  assert.equal((await send(b.port, { method: "POST", path: "/x", headers, body })).status, 403);
  assert.equal((await send(b.port, { method: "POST", path: "/x", headers, body })).status, 403);
  assert.equal((await send(b.port, { path: "/" })).status, 429);
  // an unscanned body with no rule hit in any view is still body.unscanned
  const c = await trapFront({ XDEFEND_STRICT_UPLOADS: "1" });
  assert.equal((await send(c.port, { method: "POST", path: "/y", headers, body: "hello" })).status, 403);
  assert.equal(c.logs.find((l) => l.path === "/y")?.rule, "body.unscanned");
});

/** an upstream that answers `first`, then sends chunks for ever (or as `script` says); counts closed sockets */
async function dripUpstream(script) {
  const st = { closed: 0 };
  const srv = http.createServer((req, res) => {
    req.resume();
    req.socket.on("close", () => { st.closed++; });
    res.writeHead(200, { "content-type": "text/plain" });
    script(req, res);
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, st };
}
/** GET, the whole body until it ends or the connection breaks: { status, text, broken } */
const collect = (port, path) => new Promise((resolve, reject) => {
  const req = http.get({ host: "127.0.0.1", port, path, agent: false }, (res) => {
    let b = "", fin = false;
    const done = (broken) => { if (fin) return; fin = true; resolve({ status: res.statusCode, text: b, broken }); };
    res.on("data", (c) => { b += c; });
    res.on("end", () => done(false)); res.on("error", () => done(true)); res.on("close", () => done(!res.complete));
  });
  req.on("error", reject);
});

test("traps e2e: a response the tripwire refused at maxScan drops the upstream, never reads it to the end (XDA2 residual 6)", async () => {
  const u = await dripUpstream((_q, res) => {
    res.write(`{"k":"${SECRET_MARKER}"`);
    const iv = setInterval(() => { if (res.writable) res.write("z".repeat(16_384)); }, 5);
    res.on("close", () => clearInterval(iv));
  });
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const f = await front({ upstream: u.url, mode: "block", tripwire: t.tripwire });
  const t0 = Date.now();
  const r = await send(f.port, { path: "/endless" });
  assert.equal(r.status, 403);
  assert.ok(Date.now() - t0 < 1000);
  await new Promise((r2) => setTimeout(r2, 200));
  assert.equal(u.st.closed, 1, "upstream connection dropped");
});

test("traps e2e: onTimeout open keeps scanning the live stream up to maxScan; a marker split across the bound is never delivered (XDA item 11)", async () => {
  const half = SECRET_MARKER.length / 2;
  const u = await dripUpstream((req, res) => {
    if (req.url === "/split") {   // a marker cut in two by a pause past the scan bound
      res.write("hello-world-clean-" + SECRET_MARKER.slice(0, half));
      setTimeout(() => { if (res.writable) res.write(SECRET_MARKER.slice(half) + "-rest"); }, 350);
      return;
    }
    if (req.url === "/late") {   // a marker well after the bound, in a later chunk
      res.write("start-");
      setTimeout(() => { if (res.writable) res.write("x".repeat(100)); }, 300);
      setTimeout(() => { if (res.writable) res.write(`{"k":"${SECRET_MARKER}"}`); }, 450);
      return;
    }
    // a clean slow stream: arrives whole
    res.write("part1-");
    setTimeout(() => res.write("part2-" + "y".repeat(40)), 300);
    setTimeout(() => res.end("-end"), 450);
  });
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const errs = [];
  const f = await front({ upstream: u.url, mode: "block", tripwire: { ...t.tripwire, scanTimeoutMs: 200 }, onError: (e) => errs.push(e) });
  const a = await collect(f.port, "/split");
  assert.equal(a.status, 200);
  assert.ok(a.broken, "the response is cut, not ended");
  assert.ok(!a.text.includes(SECRET_MARKER.slice(0, half)), `no marker bytes delivered: ${a.text}`);
  assert.ok(a.text.startsWith("hello"), "the clean bytes before it were delivered");
  const b = await collect(f.port, "/late");
  assert.ok(b.broken && !b.text.includes(SECRET_MARKER));
  assert.equal(f.logs.filter((l) => l.reason === "live_scan" && l.xdefend === "blocked").length, 2);
  await new Promise((r2) => setTimeout(r2, 100));
  assert.equal(u.st.closed, 2, "both upstream connections dropped");
  const c = await collect(f.port, "/clean");
  assert.deepEqual(c, { status: 200, text: "part1-part2-" + "y".repeat(40) + "-end", broken: false });
  assert.ok(!JSON.stringify(f.logs).includes(SECRET_MARKER));
  assert.equal(errs.length, 0, errs.map((e) => e.message).join("; "));
});

test("traps: the pure parser has no node: import; the synchronous sha256 equals the library's canarySha256 (non-ASCII too)", async () => {
  const src = (await import("node:fs")).readFileSync(new URL("../traps-core.js", import.meta.url), "utf8");
  assert.ok(!/from\s+["']node:/.test(src));
  const { sha256Hex } = await import("../traps.js");
  const { canarySha256 } = await import("@xtarwall/xdefend");
  for (const v of ["sk_live_canary_0123456789", "kлюч-é\u{1f511}-canary"]) assert.equal(sha256Hex(v), await canarySha256(v));
});

/* ---------- XDA4: review fix round (REVIEW-XD-PR48 M1-M4 + LOWs) ---------- */
import { parseTraps } from "../traps-core.js";
import { createLiveGuard as liveGuard4 } from "@xtarwall/xdefend";

async function rawUpstream(handler) {
  const st = { seen: [], closed: 0 };
  const srv = http.createServer((q, s) => { st.seen.push({ url: q.url, headers: q.headers }); q.socket.on("close", () => { st.closed++; }); q.resume(); handler(q, s); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, st };
}
const lineOf = (logs, pred) => { const l = logs.find(pred); return l ? (({ xdefend, reason, status, markers }) => ({ xdefend, reason, status, markers }))(l) : null; };

test("XDA4 parser: a mistyped canary hash is refused (never kept as a plain key), and the message carries no key", () => {
  for (const v of ["sha256:" + "a".repeat(63), "sha256:" + "a".repeat(65), "SHA256:" + "a".repeat(63) + "g", "sha256: " + "a".repeat(64)]) {
    assert.throws(() => parseTraps({ XDEFEND_CANARY_KEYS: `ci=${v}` }), (e) => /entry 1 looks like a sha256 hash/.test(e.message) && !e.message.includes("aaaa"));
  }
  assert.equal(parseTraps({ XDEFEND_CANARY_KEYS: "ci=sha256:" + "A".repeat(64) }).decoys.canaries[0].sha256, "a".repeat(64));
});

test("XDA4 parser: markers are measured in UTF-8 bytes and must fit maxScan; unknown trap names and reserved honey headers stop it", () => {
  assert.throws(() => parseTraps({ XDEFEND_TRIPWIRE_MARKERS: "m".repeat(300), XDEFEND_TRIPWIRE_MAX_SCAN: "256" }), /300 bytes, longer than XDEFEND_TRIPWIRE_MAX_SCAN \(256\)/);
  assert.throws(() => parseTraps({ XDEFEND_TRIPWIRE_MARKERS: "é".repeat(300) }), /at most 512 bytes in UTF-8 \(this one is 600 bytes\)/);
  assert.equal(parseTraps({ XDEFEND_TRIPWIRE_MARKERS: "é".repeat(200) }).tripwire.markers.length, 1);
  for (const n of ["XDEFEND_TRIPWIRE_MARKER", "XDEFEND_DECOY_ROUTE", "XDEFEND_CANARY_KEY_FILE", "XDEFEND_HONEY_RECORD", "XDEFEND_STRICT_UPLOAD", "XDEFEND_REPEAT_LIMITS"]) {
    assert.throws(() => parseTraps({ [n]: "x" }), new RegExp(`unknown setting ${n}\\b`));
  }
  assert.equal(parseTraps({ XDEFEND_UPSTREAM: "http://x", XDEFEND_HINTS: "0", XDEFEND_TRIPWIRE_MARKER: "" }).tripwire, null);   // other adapters' names, and unset ones, pass
  for (const h of ["authorization", "cookie", "set-cookie", "content-length", "content-type", "host", "transfer-encoding", "location", "x-forwarded-for", "x-api-key"]) {
    assert.throws(() => parseTraps({ XDEFEND_HONEY_RECORDS: "vip=user-1", XDEFEND_HONEY_HEADER: h }), /XDEFEND_HONEY_HEADER cannot be/, h);
  }
  assert.throws(() => parseTraps({ XDEFEND_CANARY_KEYS: `k=${CANARY}`, XDEFEND_CANARY_HEADERS: "x-token", XDEFEND_HONEY_RECORDS: "vip=u", XDEFEND_HONEY_HEADER: "x-token" }), /cannot be "x-token"/);
  assert.equal(parseTraps({ XDEFEND_HONEY_RECORDS: "vip=user-1", XDEFEND_HONEY_HEADER: "x-app-honey" }).honey.header, "x-app-honey");
});

test("XDA4 parser: decoy routes and honey records take a _FILE; a route's trailing '/' is dropped; repeats are caught in any case", () => {
  const dir = mkdtempSync(join(tmpdir(), "xd4-"));
  writeFileSync(join(dir, "routes"), "# decoys\n/wp-admin-old\nbk=/backup/\n");
  writeFileSync(join(dir, "records"), "vip=user-4242\n");
  const t = parseTraps({ XDEFEND_DECOY_ROUTES_FILE: join(dir, "routes"), XDEFEND_HONEY_RECORDS_FILE: join(dir, "records") }, { readFile: (p) => readFileSync4(p) });
  assert.deepEqual(t.decoys.routes.map((r) => r.path), ["/wp-admin-old", "/backup"]);
  assert.equal(t.decoys.records[0].ref, "user-4242");
  assert.equal(t.decoys.ignoreCase, true);
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES: "/a,/A/" }), /repeats a path/);
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES_FILE: "/r" }, { front: "worker" }), /no file system/);
});
import { readFileSync as readFileSync4 } from "node:fs";

test("XDA4 decoys: spellings of a decoy route are answered 404 and never forwarded (block and observe); a '/trap/' route matches '/trap'", async () => {
  for (const mode of ["block", "observe"]) {
    const u = await rawUpstream((_q, s) => { s.writeHead(200); s.end("upstream"); });
    const t = await trapOptions({ XDEFEND_DECOY_ROUTES: "/wp-admin-old,/trap/", XDEFEND_BLOCK_SECONDS: "0" }, "proxy");   // 0: each spelling is answered as a decoy, not as a blocked source
    const f = await front({ upstream: u.url, mode, guardOptions: t.guardOptions });
    // XD042: the shared canonical form ("//", unreserved escapes, raw ';params', "." and ".."); %2F is never decoded
    for (const path of ["//wp-admin-old", "/%77p-admin-old", "/wp-admin-old;x=1", "/WP-ADMIN-OLD", "/;x/wp-admin-old", "/WP-ADMIN-OLD%3Bx", "/wp-admin-old/", "/trap", "/TRAP/", "/trap/;x"]) {
      const r = await send(f.port, { path });
      assert.equal(r.status, 404, `${mode} ${path}`);
    }
    assert.equal(u.st.seen.length, 0, `${mode}: nothing forwarded`);
    assert.equal((await send(f.port, { path: "/wp-admin-older" })).status, 200);
    // XD042: %2F, %5C and '\\' never become a '/' (on Express, Go 1.22+ or Rails these name a different resource)
    for (const path of ["/wp-admin-old%2f", "/wp-admin-old%5C", "/%2Fwp-admin-old"]) assert.equal((await send(f.port, { path })).status, 200, `${mode} ${path}`);
  }
});

test("XDA4 tripwire: a marker in a UTF-16 / UTF-32 / declared-charset body is refused in block mode and logged in observe mode", async () => {
  const M = SECRET_MARKER, NM = "xd-märker-7f3a9c";
  const bodies = {
    "/u16le": [Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`{"k":"${M}"}`, "utf16le")]), "text/plain; charset=utf-16le"],
    "/u16be": [Buffer.from(`{"k":"${M}"}`, "utf16le").swap16(), "application/json; charset=UTF-16BE"],
    "/u16nolabel": [Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`{"k":"${M}"}`, "utf16le")]), "application/json"],
    "/u32": [Buffer.from([...`{"k":"${M}"}`].flatMap((c) => [0, 0, 0, c.charCodeAt(0)])), "text/plain; charset=utf-32be"],
    "/latin1": [Buffer.from(`{"k":"${NM}"}`, "latin1"), "text/plain; charset=iso-8859-1"],
    "/clean16": [Buffer.from("all clean here", "utf16le"), "text/plain; charset=utf-16le"],
  };
  const u = await rawUpstream((q, s) => { const [b, ct] = bodies[q.url] || [Buffer.from("ok"), "text/plain"]; s.writeHead(200, { "content-type": ct }); s.end(b); });
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: `${M},${NM}` });
  const b = await front({ upstream: u.url, mode: "block", tripwire: t.tripwire });
  for (const p of ["/u16le", "/u16be", "/u16nolabel", "/u32", "/latin1"]) {
    const r = await send(b.port, { path: p });
    assert.equal(r.status, 403, p);
    assert.equal(r.text, "Forbidden");
  }
  assert.equal((await send(b.port, { path: "/clean16" })).status, 200);
  assert.equal(b.logs.filter((l) => l.rule === "response.tripwire" && l.xdefend === "blocked" && l.status === 403 && l.markers === 1).length, 5);
  const o = await front({ upstream: u.url, mode: "observe", tripwire: t.tripwire });
  for (const p of ["/u16le", "/u32", "/latin1"]) assert.equal((await send(o.port, { path: p })).status, 200);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(o.logs.filter((l) => l.rule === "response.tripwire" && l.xdefend === "observed" && l.markers === 1).length, 3);
  assert.ok(!JSON.stringify([...b.logs, ...o.logs]).includes(M) && !JSON.stringify([...b.logs, ...o.logs]).includes(NM));
});

test("XDA4 tripwire: an unknown charset or a content-encoding the scan cannot read is refused 502 under closed, logged under open and observe", async () => {
  const u = await rawUpstream((q, s) => {
    if (q.url === "/enc") { s.writeHead(200, { "content-type": "text/plain", "content-encoding": "x-none" }); s.end(`k=${SECRET_MARKER}`); return; }
    s.writeHead(200, { "content-type": "text/plain; charset=x-made-up" }); s.end("hello");
  });
  const closed = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_ON_TIMEOUT: "closed" });
  const c = await front({ upstream: u.url, mode: "block", tripwire: closed.tripwire });
  assert.equal((await send(c.port, { path: "/cs" })).status, 502);
  assert.equal((await send(c.port, { path: "/enc" })).status, 502);
  assert.deepEqual(lineOf(c.logs, (l) => l.reason === "charset"), { xdefend: "blocked", reason: "charset", status: 502, markers: 0 });
  assert.deepEqual(lineOf(c.logs, (l) => l.reason === "content_encoding"), { xdefend: "blocked", reason: "content_encoding", status: 502, markers: 0 });
  const open = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER });
  const o = await front({ upstream: u.url, mode: "block", tripwire: open.tripwire });
  assert.equal((await send(o.port, { path: "/cs" })).status, 200);
  assert.equal(lineOf(o.logs, (l) => l.reason === "charset")?.xdefend, "not_scannable");
  const ob = await front({ upstream: u.url, mode: "observe", tripwire: closed.tripwire });
  assert.equal((await send(ob.port, { path: "/cs" })).status, 200);
  assert.equal((await send(ob.port, { path: "/enc" })).status, 200);
  assert.equal(lineOf(ob.logs, (l) => l.reason === "charset")?.xdefend, "not_scannable");
  assert.equal(lineOf(ob.logs, (l) => l.reason === "content_encoding")?.xdefend, "not_scannable");
});

test("XDA4 tripwire: its mode follows the main guard per request (REVIEW M3): observe->block refuses, block->observe delivers", async () => {
  let mode = "observe";
  const real = liveGuard4({ mode: "observe", hints: false });
  const guard = { decide: (...a) => real.decide(...a), honeyRead: (...a) => real.honeyRead(...a), mode: () => mode };
  const u = await rawUpstream((_q, s) => { s.writeHead(200, { "content-type": "application/json" }); s.end(`{"k":"${SECRET_MARKER}"}`); });
  const f = await front({ upstream: u.url, guard, tripwire: { markers: [SECRET_MARKER] } });
  const a = await send(f.port, { path: "/leak" });
  assert.equal(a.status, 200);
  mode = "block";
  const b = await send(f.port, { path: "/leak" });
  assert.equal(b.status, 403);
  assert.ok(!b.text.includes(SECRET_MARKER));
  mode = "observe";
  assert.equal((await send(f.port, { path: "/leak" })).status, 200);
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(f.logs.filter((l) => l.rule === "response.tripwire").map((l) => l.xdefend), ["observed", "blocked", "observed"]);
});

test("XDA4 tripwire observe: a marker is logged at a full window or when the response is aborted, not only at its end", async () => {
  const u = await rawUpstream((q, s) => {
    s.writeHead(200, { "content-type": "text/plain" });
    if (q.url === "/window") { s.write(`k=${SECRET_MARKER}`); s.write("z".repeat(400)); return; }   // never ends
    s.write(`k=${SECRET_MARKER}`);   // /abort: never ends; the client leaves
  });
  const t = await trapOptions({ XDEFEND_TRIPWIRE_MARKERS: SECRET_MARKER, XDEFEND_TRIPWIRE_MAX_SCAN: "256" });
  const o = await front({ upstream: u.url, mode: "observe", tripwire: t.tripwire });
  const w = await firstBytes(o.port, "/window");
  assert.equal(w.status, 200);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(o.logs.filter((l) => l.xdefend === "observed" && l.path === "/window").length, 1);
  const a = await firstBytes(o.port, "/abort");
  assert.equal(a.status, 200);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(o.logs.filter((l) => l.xdefend === "observed" && l.path === "/abort").length, 1);
});

test("XD042B: XDEFEND_DECOY_ROUTES refuses a route that is not already canonical (conformance/decoy-path-cases.json routeChecks)", async () => {
  const { readFileSync } = await import("node:fs");
  const d = JSON.parse(readFileSync(new URL("../../conformance/decoy-path-cases.json", import.meta.url), "utf8"));
  for (const [path, refused] of d.routeChecks) {
    const run = () => parseTraps({ XDEFEND_DECOY_ROUTES: path });
    if (refused) assert.throws(run, (e) => /XDEFEND_DECOY_ROUTES: entry 1/.test(e.message), path);
    else assert.doesNotThrow(run, path);
  }
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES: "/admin-old,home=/..;/" }), /entry 2 \("\/\.\.;\/"\) resolves to "\/"/);
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES: "/trap//" }), /resolves to "\/trap\/"/);
  assert.equal(parseTraps({ XDEFEND_DECOY_ROUTES: "/trap/" }).decoys.routes[0].path, "/trap");
  // XD045: "/" is canonical but would trap the homepage: refused at start-up, naming the entry
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES: "/admin-old,home=/" }), /XDEFEND_DECOY_ROUTES: entry 2 \("\/"\) is the site root/);
  assert.throws(() => parseTraps({ XDEFEND_DECOY_ROUTES: "/" }), /XDEFEND_DECOY_ROUTES: entry 1/);
});
