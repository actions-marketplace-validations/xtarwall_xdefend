// Row 67 exporters (OTLP logs over HTTP, syslog RFC 5424 over TCP/TLS) against LOCAL endpoints only: off until built,
// bounded queue that drops and never blocks, egress only to the configured endpoint (no redirects), TLS always verified,
// and no secret (header value, token, query string) in any error.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { createServer as createTlsServer } from "node:tls";
import { spawnSync, spawn } from "node:child_process";
import { createServer as createHttpsServer } from "node:https";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createOtlpLogExporter, createSyslogExporter, formatSyslog } from "../exporters.js";

const EV = { type: "response", action: "identity_quarantine", method: "GET", path: "/admin-old", ip: "203.0.113.9", timestamp: 1767000000000, expires: 1767003600000, identity: { kind: "session", hash: "a".repeat(64), hash_key_id: "k1" }, body: "SECRET-BODY", headers: { cookie: "sid=SECRET" } };

function listen(server) { return new Promise((r) => server.listen(0, "127.0.0.1", () => r(server.address().port))); }

test("OTLP: one POST to the exact endpoint, OTLP JSON shape, allow-listed fields only, headers sent", async () => {
  const got = [];
  const srv = createServer((req, res) => { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => { got.push({ url: req.url, auth: req.headers.authorization, type: req.headers["content-type"], body: JSON.parse(b) }); res.end("{}"); }); });
  const port = await listen(srv);
  try {
    const x = createOtlpLogExporter({ endpoint: `http://127.0.0.1:${port}/v1/logs`, headers: { Authorization: "Bearer TOKEN-1" }, serviceName: "shop" });
    assert.equal(x.push(EV), true);
    await x.flush();
    assert.equal(got.length, 1);
    assert.equal(got[0].url, "/v1/logs"); assert.equal(got[0].auth, "Bearer TOKEN-1"); assert.equal(got[0].type, "application/json");
    const rl = got[0].body.resourceLogs[0];
    assert.deepEqual(rl.resource.attributes, [{ key: "service.name", value: { stringValue: "shop" } }]);
    const rec = rl.scopeLogs[0].logRecords[0];
    assert.equal(rec.timeUnixNano, "1767000000000000000"); assert.equal(rec.severityNumber, 17); assert.equal(rec.severityText, "ERROR");
    const keys = rec.attributes.map((a) => a.key);
    assert.ok(keys.includes("xdefend.identity.hash") && keys.includes("xdefend.expires"));
    assert.ok(!JSON.stringify(got[0].body).includes("SECRET"));
    assert.deepEqual(x.stats, { queued: 0, sent: 1, dropped: 0, failed: 0 });
  } finally { srv.close(); }
});

test("OTLP: https only (plain http just for loopback), no credentials in the URL, no CR/LF header values", () => {
  for (const bad of ["http://collector.example/v1/logs", "http://localhost.evil.com/v1/logs", "https://u:p@collector.example/v1/logs", "not a url"]) assert.throws(() => createOtlpLogExporter({ endpoint: bad }), /otlp exporter/);
  assert.throws(() => createOtlpLogExporter({ endpoint: "https://c.example/v1/logs", headers: { "x-k": "a\r\nInjected: 1" } }), /not a valid header/);
  assert.ok(createOtlpLogExporter({ endpoint: "https://c.example/v1/logs" }));
});

test("OTLP: a redirect is never followed, a failure drops the batch, and the error names the host only", async () => {
  let hits = 0, other = 0;
  const elsewhere = createServer((req, res) => { other++; res.end(); });
  const op = await listen(elsewhere);
  const srv = createServer((req, res) => { hits++; res.writeHead(307, { location: `http://127.0.0.1:${op}/steal` }); res.end(); });
  const port = await listen(srv);
  try {
    const errs = [];
    const x = createOtlpLogExporter({ endpoint: `http://127.0.0.1:${port}/v1/logs?token=QSECRET`, headers: { authorization: "Bearer HSECRET" }, onError: (e) => errs.push(String(e.message)) });
    x.push(EV); await x.flush();
    assert.equal(hits, 1); assert.equal(other, 0);
    assert.equal(x.stats.failed, 1); assert.equal(x.stats.sent, 0);
    assert.equal(errs.length, 1);
    assert.ok(!/SECRET/.test(errs[0]), errs[0]);
  } finally { srv.close(); elsewhere.close(); }
});

test("bounded queue: push never blocks; a full queue drops (counted, told once a second); nothing retried", async () => {
  const errs = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  let calls = 0;
  const x = createOtlpLogExporter({ endpoint: "https://c.example/v1/logs", maxQueue: 3, batchSize: 1, onError: (e) => errs.push(e.message), fetch: async () => { calls++; await gate; return new Response("", { status: 503 }); } });
  const t0 = performance.now();
  const r = [];
  for (let i = 0; i < 10; i++) r.push(x.push({ ...EV, timestamp: EV.timestamp + i }));
  assert.ok(performance.now() - t0 < 50, "push is synchronous");
  // the first push starts a send (batchSize 1), 3 wait in the queue, the rest are dropped
  assert.deepEqual(r, [true, true, true, true, false, false, false, false, false, false]);
  assert.equal(x.stats.dropped, 6);
  assert.equal(errs.filter((m) => /queue full/.test(m)).length, 1);
  release();
  await x.close();
  assert.equal(calls, 4); assert.equal(x.stats.failed, 4); assert.equal(x.push(EV), false, "closed");
  assert.ok(errs.some((m) => /HTTP 503 from c\.example/.test(m)));
});

test("syslog: RFC 5424 message with structured data, escaped and inert; no secrets", () => {
  const m = formatSyslog({ ts: 1767000000000, sev: "high", msg: "line\nbreak", fields: { type: "response", path: '/a"b]c\\', "identity.hash": "a".repeat(64) } }, { hostname: "web-1", procId: "42" });
  assert.equal(m, `<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type="response" path="/a\\"b\\]c\\\\" identity.hash="${"a".repeat(64)}"] \ufefflinebreak`);
});

test("syslog: plain TCP only to loopback, TLS checks cannot be turned off; octet-counted frames reach a local server", async () => {
  assert.throws(() => createSyslogExporter({ host: "logs.example", tls: false }), /plain TCP/);
  assert.throws(() => createSyslogExporter({ host: "logs.example", rejectUnauthorized: false }), /cannot be turned off/);
  let buf = "";
  const srv = createNetServer((s) => s.on("data", (c) => { buf += c.toString("utf8"); }));
  const port = await listen(srv);
  try {
    const x = createSyslogExporter({ host: "127.0.0.1", port, tls: false, hostname: "web-1", batchSize: 2 });
    x.push(EV); x.push({ ...EV, type: "decoy_hit", action: "blocked" });
    await x.flush(); await x.close();
    await new Promise((r) => setTimeout(r, 50));
    const frames = [];
    let rest = Buffer.from(buf, "utf8");
    while (rest.length) { const sp = rest.indexOf(32); const n = Number(rest.subarray(0, sp).toString()); frames.push(rest.subarray(sp + 1, sp + 1 + n).toString("utf8")); rest = rest.subarray(sp + 1 + n); }
    assert.equal(frames.length, 2);
    assert.match(frames[0], /^<107>1 2025-12-29T09:20:00\.000Z web-1 xdefend \d+ response \[xdefend@32473 /);
    assert.match(frames[1], / decoy_hit \[/);
    assert.ok(!buf.includes("SECRET"));
    assert.equal(x.stats.sent, 2);
  } finally { srv.close(); }
});

test("syslog over TLS: an unknown certificate is refused (batch dropped); with its CA the frame arrives", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "xd-syslog-"));
  try {
    const r = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { encoding: "utf8" });
    if (r.status !== 0) { t.skip("openssl not available"); return; }
    const key = readFileSync(join(dir, "k.pem")), cert = readFileSync(join(dir, "c.pem"));
    let buf = "";
    const srv = createTlsServer({ key, cert }, (s) => s.on("data", (c) => { buf += c.toString("utf8"); }));
    srv.on("tlsClientError", () => {});
    const port = await listen(srv);
    try {
      const errs = [];
      const bad = createSyslogExporter({ host: "localhost", port, onError: (e) => errs.push(e.message) });
      bad.push(EV); await bad.flush();
      assert.equal(bad.stats.failed, 1); assert.equal(buf, "");
      assert.match(errs[0], /send failed/);
      const good = createSyslogExporter({ host: "localhost", port, ca: cert });
      good.push(EV); await good.flush(); await good.close();
      await new Promise((r2) => setTimeout(r2, 50));
      assert.match(buf, /^\d+ <107>1 /);
      assert.equal(good.stats.sent, 1);
    } finally { srv.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("formatters see the cut reportPath, never the raw path with a path parameter (AUTO-SEC-W13M 19)", async () => {
  const raw = { ...EV, path: "/admin-old;jsessionid=SECRET-SID", reportPath: "/admin-old" };
  const got = [];
  const srv = createServer((req, res) => { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => { got.push(b); res.end("{}"); }); });
  const port = await listen(srv);
  try {
    const x = createOtlpLogExporter({ endpoint: `http://127.0.0.1:${port}/v1/logs` });
    assert.equal(x.push(raw), true);
    await x.flush();
    assert.equal(got.length, 1);
    assert.ok(got[0].includes("/admin-old"), "the cut path is still sent");
    assert.ok(!got[0].includes("jsessionid") && !got[0].includes("SECRET-SID"), "default describe/fields never see the raw path");
    const seen = [];
    const y = createOtlpLogExporter({
      endpoint: `http://127.0.0.1:${port}/v1/logs`,
      describe: (e) => { seen.push(e.path); return `d ${e.path}`; },
      severity: (e) => { seen.push(e.path); return "high"; },
      fields: (e) => { seen.push(e.path); return { p: e.path }; },
    });
    assert.equal(y.push(raw), true);
    await y.flush();
    assert.deepEqual(seen, ["/admin-old", "/admin-old", "/admin-old"]);
    assert.ok(!got[1].includes("jsessionid"));
    assert.equal(raw.path, "/admin-old;jsessionid=SECRET-SID", "the caller's event is not changed");
    // an event without reportPath keeps its path
    const z = createOtlpLogExporter({ endpoint: `http://127.0.0.1:${port}/v1/logs`, fields: (e) => { seen.push(e.path); return {}; } });
    z.push(EV); await z.flush();
    assert.equal(seen.at(-1), "/admin-old");
  } finally { srv.close(); }
});

// REVIEW-XD-PR130 LOW: the JS OTLP exporter ignores process-wide proxy and TLS settings (egress only to the endpoint,
// TLS always verified). Run in a child process with the environment under test.
const EXPORTERS = new URL("../exporters.js", import.meta.url).href;
function childPush(endpoint, env) {
  const code = `import { createOtlpLogExporter } from ${JSON.stringify(EXPORTERS)};
    const errs = []; const x = createOtlpLogExporter({ endpoint: process.argv[1], timeoutMs: 2000, onError: (e) => errs.push(String(e.message)) });
    x.push({ type: "decoy_hit", path: "/", timestamp: 1767000000000 }); await x.flush();
    console.log(JSON.stringify({ stats: x.stats, errs }));`;
  return new Promise((resolve) => {
    const c = spawn(process.execPath, ["--input-type=module", "-e", code, endpoint], { env: { ...process.env, NO_PROXY: "", no_proxy: "", ...env } });
    let out = "";
    const kill = setTimeout(() => c.kill("SIGKILL"), 8000);
    c.stdout.on("data", (d) => { out += d; });
    c.on("close", () => { clearTimeout(kill); try { resolve(JSON.parse(out.trim().split("\n").pop())); } catch { resolve({ out }); } });
  });
}

test("OTLP: NODE_USE_ENV_PROXY + HTTP(S)_PROXY never reroute the export (egress only to the endpoint)", async () => {
  let proxied = 0, direct = 0;
  const proxy = createServer((req, res) => { proxied++; res.end("{}"); });
  proxy.on("connect", (req, sock) => { proxied++; sock.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"); });
  const pp = await listen(proxy);
  const srv = createServer((req, res) => { req.resume(); req.on("end", () => { direct++; res.end("{}"); }); });
  const port = await listen(srv);
  try {
    const r = await childPush(`http://127.0.0.1:${port}/v1/logs`, { NODE_USE_ENV_PROXY: "1", HTTP_PROXY: `http://127.0.0.1:${pp}`, HTTPS_PROXY: `http://127.0.0.1:${pp}`, http_proxy: `http://127.0.0.1:${pp}`, https_proxy: `http://127.0.0.1:${pp}` });
    assert.equal(proxied, 0, JSON.stringify(r));
    assert.equal(direct, 1, JSON.stringify(r));
    assert.equal(r.stats.sent, 1);
  } finally { proxy.closeAllConnections?.(); srv.closeAllConnections?.(); proxy.close(); srv.close(); }
});

test("OTLP: NODE_TLS_REJECT_UNAUTHORIZED=0 never turns certificate checks off", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "xd-otlp-"));
  try {
    const r0 = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { encoding: "utf8" });
    if (r0.status !== 0) { t.skip("openssl not available"); return; }
    let got = 0;
    const srv = createHttpsServer({ key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) }, (req, res) => { got++; req.resume(); res.end("{}"); });
    srv.on("tlsClientError", () => {});
    const port = await listen(srv);
    try {
      const r = await childPush(`https://127.0.0.1:${port}/v1/logs`, { NODE_TLS_REJECT_UNAUTHORIZED: "0" });
      assert.equal(got, 0, JSON.stringify(r));
      assert.equal(r.stats.failed, 1);
      assert.ok(r.errs.length >= 1 && !/SECRET/.test(r.errs[0]));
    } finally { srv.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

