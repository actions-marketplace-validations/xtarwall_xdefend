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


// ---------------------------------------------------------------------------------------------------------------------
// W13U-x1 cloud exporters (Security Hub SigV4, Google SCC service-account JWT, Sentinel DCR) against LOCAL fake
// endpoints only: no real cloud call, no real credential (AWS's published example key, keys generated per run).
import { generateKeyPairSync, verify as cryptoVerify } from "node:crypto";
import { signV4, createSecurityHubExporter, createGoogleSccExporter, createSentinelExporter } from "../exporters.js";

const VECTORS = JSON.parse(readFileSync(new URL("./sigv4-vectors.json", import.meta.url), "utf8"));
const AWS_KEY = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" };

function fake(handler) {
  const hits = [];
  const srv = createServer((req, res) => { let b = ""; req.on("data", (c) => { b += c; }); req.on("end", () => { const h = { method: req.method, url: req.url, headers: req.headers, body: b }; hits.push(h); handler(h, res); }); });
  return listen(srv).then((port) => ({ srv, port, hits, base: `http://127.0.0.1:${port}`, close: () => { srv.closeAllConnections?.(); srv.close(); } }));
}
const json = (res, status, obj) => { res.writeHead(status, { "content-type": "application/json" }); res.end(obj === undefined ? "" : JSON.stringify(obj)); };

test("SigV4: AWS's published test-suite vectors (canonical request, string to sign, signature)", () => {
  assert.ok(VECTORS.cases.length >= 4);
  for (const c of VECTORS.cases) {
    const r = signV4({ ...c, date: new Date(c.timestamp) });
    assert.equal(r.canonicalRequest, c.canonicalRequest, c.name);
    assert.equal(r.stringToSign, c.stringToSign, c.name);
    assert.equal(r.signature, c.signature, c.name);
    assert.equal(r.headers.authorization.endsWith(`Signature=${c.signature}`), true);
  }
});

test("Security Hub: one signed BatchImportFindings POST, ASFF required fields, host:port signed, no secret sent or logged", async () => {
  const f = await fake((h, res) => json(res, 200, { FailedCount: 0, SuccessCount: 1, FailedFindings: [] }));
  try {
    const errs = [];
    const x = createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111", credentials: { ...AWS_KEY, sessionToken: "SESSION-TOKEN-1" }, endpoint: f.base, onError: (e) => errs.push(e.message) });
    assert.equal(x.kind, "securityhub");
    assert.equal(x.push({ ...EV, reportPath: "/admin-old", path: "/admin-old;jsessionid=SECRET-SID" }), true);
    await x.flush();
    assert.equal(f.hits.length, 1);
    const h = f.hits[0];
    assert.equal(h.method, "POST"); assert.equal(h.url, "/findings/import");
    assert.equal(h.headers.host, `127.0.0.1:${f.port}`);
    assert.equal(h.headers["x-amz-security-token"], "SESSION-TOKEN-1");
    // the server side recomputes the signature from what arrived
    const re = signV4({ method: "POST", url: `${f.base}/findings/import`, headers: { "content-type": h.headers["content-type"] }, body: h.body, region: "us-east-1", service: "securityhub", ...AWS_KEY, sessionToken: "SESSION-TOKEN-1",
      date: new Date(h.headers["x-amz-date"].replace(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/, "$1-$2-$3T$4:$5:$6Z")) });
    assert.equal(h.headers.authorization, re.headers.authorization);
    assert.match(h.headers.authorization, /^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/us-east-1\/securityhub\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, Signature=[0-9a-f]{64}$/);
    const fd = JSON.parse(h.body).Findings[0];
    for (const k of ["SchemaVersion", "Id", "ProductArn", "GeneratorId", "AwsAccountId", "Types", "CreatedAt", "UpdatedAt", "Severity", "Title", "Description", "Resources"]) assert.ok(fd[k] !== undefined, k);
    assert.equal(fd.SchemaVersion, "2018-10-08");
    assert.equal(fd.ProductArn, "arn:aws:securityhub:us-east-1:111111111111:product/111111111111/default");
    assert.equal(fd.CreatedAt, "2025-12-29T09:20:00.000Z"); assert.equal(fd.CreatedAt, fd.UpdatedAt);
    assert.equal(fd.Severity.Label, "HIGH"); assert.equal(fd.FindingProviderFields.Severity.Label, "HIGH");
    assert.deepEqual(fd.Types, ["Unusual Behaviors/Application/response"]);
    assert.equal(fd.Resources[0].Type, "Other");
    assert.equal(fd.ProductFields["xdefend/identity.hash"], "a".repeat(64));
    assert.ok(!h.body.includes("SECRET") && !h.body.includes("jsessionid"), "no body, header, cookie or raw path");
    assert.ok(!h.body.includes(AWS_KEY.secretAccessKey));
    assert.deepEqual(x.stats, { queued: 0, sent: 1, dropped: 0, failed: 0 });
    assert.deepEqual(errs, []);
  } finally { f.close(); }
});

test("Security Hub: FailedCount counted (no retry), 100 findings per request at most, rotating credentials, errors carry no secret", async () => {
  let n = 0;
  const f = await fake((h, res) => { n++; if (n === 3) return json(res, 403, { message: `bad key ${AWS_KEY.secretAccessKey}` }); json(res, 200, { FailedCount: n === 1 ? 2 : 0, SuccessCount: 1 }); });
  try {
    const errs = []; let calls = 0;
    const x = createSecurityHubExporter({ region: "eu-west-1", accountId: "222222222222", credentials: async () => { calls++; return AWS_KEY; }, endpoint: f.base, batchSize: 500, flushMs: 10, onError: (e) => errs.push(e.message) });
    for (let i = 0; i < 150; i++) x.push({ ...EV, timestamp: EV.timestamp + i });
    await x.flush(); await x.flush();
    assert.equal(f.hits.length, 2);
    assert.equal(JSON.parse(f.hits[0].body).Findings.length, 100);
    assert.equal(JSON.parse(f.hits[1].body).Findings.length, 50);
    assert.equal(calls, 2);
    assert.equal(x.stats.sent, 148); assert.equal(x.stats.failed, 2);
    x.push(EV); await x.close();
    assert.equal(f.hits.length, 3); assert.equal(x.stats.failed, 3);
    assert.ok(errs.some((m) => /2 of 100 event\(s\) not accepted/.test(m)), errs.join("|"));
    assert.ok(errs.some((m) => /HTTP 403 from 127\.0\.0\.1/.test(m)), errs.join("|"));
    for (const m of errs) assert.ok(!m.includes("EXAMPLEKEY") && !m.includes("AKIDEXAMPLE"), m);
  } finally { f.close(); }
});

test("cloud exporters: credentials only from the caller (never the environment), bad endpoints and ids refused", () => {
  const saved = { ...process.env };
  try {
    Object.assign(process.env, { AWS_ACCESS_KEY_ID: "AKIDEXAMPLE", AWS_SECRET_ACCESS_KEY: "x", GOOGLE_APPLICATION_CREDENTIALS: "/tmp/k.json", AZURE_CLIENT_SECRET: "s" });
    assert.throws(() => createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111" }), /credentials are not valid/);
    assert.throws(() => createGoogleSccExporter({ source: "organizations/1/sources/2" }), /serviceAccount/);
    assert.throws(() => createSentinelExporter({ endpoint: "https://d.ingest.monitor.azure.com", dcrImmutableId: `dcr-${"0".repeat(32)}`, streamName: "Custom-X", tenantId: "t", clientId: "c" }), /clientSecret/);
  } finally { for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k]; Object.assign(process.env, saved); }
  assert.throws(() => createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: "/home/me/key.json" }), /not a path/);
  assert.throws(() => createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111", credentials: AWS_KEY, endpoint: "http://securityhub.example" }), /https/);
  assert.throws(() => createSecurityHubExporter({ region: "us-east-1/../x", accountId: "111111111111", credentials: AWS_KEY }), /region/);
  assert.throws(() => createSecurityHubExporter({ region: "us-east-1", accountId: "1111", credentials: AWS_KEY }), /accountId/);
  assert.throws(() => createSentinelExporter({ endpoint: "https://u:p@d.example", dcrImmutableId: `dcr-${"0".repeat(32)}`, streamName: "Custom-X", tenantId: "t", clientId: "c", clientSecret: "s" }), /user name/);
  assert.throws(() => createSentinelExporter({ endpoint: "https://d.example", dcrImmutableId: "dcr-../../x", streamName: "Custom-X", tenantId: "t", clientId: "c", clientSecret: "s" }), /dcrImmutableId/);
  assert.throws(() => createGoogleSccExporter({ source: "organizations/1/sources/2/../../x", serviceAccount: {} }), /source/);
});

function saKey(extra = {}) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return { publicKey, sa: { type: "service_account", client_email: "xd@proj.iam.gserviceaccount.com", private_key_id: "abc123", private_key: privateKey.export({ type: "pkcs8", format: "pem" }), ...extra } };
}

test("Google SCC: RS256 JWT exchanged at the token URL only (key's token_uri ignored), token cached, one findings.create per event", async () => {
  const { publicKey, sa } = saKey();
  const elsewhere = await fake((h, res) => json(res, 200, { access_token: "STOLEN", expires_in: 3600 }));
  sa.token_uri = `${elsewhere.base}/token`;
  const tok = await fake((h, res) => json(res, 200, { access_token: "ya29.TOKEN-1", expires_in: 3600, token_type: "Bearer" }));
  const scc = await fake((h, res) => json(res, 200, { name: "x" }));
  try {
    const x = createGoogleSccExporter({ source: "organizations/123/sources/456", serviceAccount: JSON.stringify(sa), tokenUrl: `${tok.base}/token`, endpoint: scc.base, flushMs: 10 });
    assert.equal(x.kind, "googlescc");
    x.push(EV); x.push({ ...EV, type: "decoy_hit", action: "blocked" });
    await x.flush();
    x.push(EV); await x.flush();
    assert.equal(elsewhere.hits.length, 0);
    assert.equal(tok.hits.length, 1, "token cached");
    const form = new URLSearchParams(tok.hits[0].body);
    assert.equal(form.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
    const [hd, cl, sig] = form.get("assertion").split(".");
    assert.ok(cryptoVerify("sha256", Buffer.from(`${hd}.${cl}`), publicKey, Buffer.from(sig, "base64url")), "JWT signature verifies with the public key");
    assert.deepEqual(JSON.parse(Buffer.from(hd, "base64url")), { alg: "RS256", typ: "JWT", kid: "abc123" });
    const claims = JSON.parse(Buffer.from(cl, "base64url"));
    assert.equal(claims.iss, sa.client_email); assert.equal(claims.aud, `${tok.base}/token`);
    assert.equal(claims.scope, "https://www.googleapis.com/auth/cloud-platform"); assert.equal(claims.exp - claims.iat, 3600);
    assert.equal(scc.hits.length, 3);
    const ids = new Set();
    for (const h of scc.hits) {
      const m = /^\/v2\/organizations\/123\/sources\/456\/locations\/global\/findings\?findingId=([0-9a-f]{32})$/.exec(h.url);
      assert.ok(m, h.url); ids.add(m[1]);
      assert.equal(h.headers.authorization, "Bearer ya29.TOKEN-1");
    }
    assert.equal(ids.size, 3);
    const fd = JSON.parse(scc.hits[1].body);
    assert.equal(fd.state, "ACTIVE"); assert.equal(fd.findingClass, "THREAT"); assert.equal(fd.category, "XDEFEND_DECOY_HIT");
    assert.equal(fd.severity, "HIGH"); assert.equal(fd.eventTime, "2025-12-29T09:20:00.000Z");
    assert.ok(!scc.hits.some((h) => h.body.includes("SECRET")));
    assert.deepEqual(x.stats, { queued: 0, sent: 3, dropped: 0, failed: 0 });
    await x.close();
  } finally { elsewhere.close(); tok.close(); scc.close(); }
});

test("Google SCC: a failed token request is not repeated for 30 s (no retry storm); a 401 drops the cached token; errors carry no token", async () => {
  const { sa } = saKey();
  let tokenStatus = 500;
  const tok = await fake((h, res) => (tokenStatus === 200 ? json(res, 200, { access_token: "ya29.TOKEN-2", expires_in: 3600 }) : json(res, tokenStatus, { error: "x", assertion_echo: "SECRET" })));
  let sccStatus = 401;
  const scc = await fake((h, res) => json(res, sccStatus, { error: { message: "Bearer ya29.TOKEN-2 SECRET" } }));
  try {
    const errs = [];
    const x = createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: sa, tokenUrl: `${tok.base}/token`, endpoint: scc.base, flushMs: 10, onError: (e) => errs.push(e.message) });
    x.push(EV); await x.flush();
    x.push(EV); await x.flush();
    assert.equal(tok.hits.length, 1, "second batch did not ask again");
    assert.equal(scc.hits.length, 0);
    assert.equal(x.stats.failed, 2);
    // a fresh exporter: token ok, API says 401 -> token dropped, next batch asks for a new one
    tokenStatus = 200;
    const y = createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: sa, tokenUrl: `${tok.base}/token`, endpoint: scc.base, flushMs: 10, onError: (e) => errs.push(e.message) });
    y.push(EV); await y.flush();
    sccStatus = 200;
    y.push(EV); await y.flush();
    assert.equal(tok.hits.length, 3);
    assert.equal(y.stats.sent, 1); assert.equal(y.stats.failed, 1);
    for (const m of errs) assert.ok(!/SECRET|TOKEN-2|ya29/.test(m), m);
    assert.ok(errs.some((m) => /token request to 127\.0\.0\.1:\d+: HTTP 500/.test(m)), errs.join("|"));
    await x.close(); await y.close();
  } finally { tok.close(); scc.close(); }
});

const DCR = `dcr-${"0123456789abcdef".repeat(2)}`;
function sentinelOpts(tokBase, ingBase, extra = {}) {
  return { endpoint: ingBase, dcrImmutableId: DCR, streamName: "Custom-XDefend_CL", tenantId: "contoso.onmicrosoft.com", clientId: "11111111-2222-3333-4444-555555555555", clientSecret: "CLIENT-SECRET-1", authority: tokBase, flushMs: 10, ...extra };
}

test("Sentinel: client-credentials token, one POST of a JSON array to the DCR stream, column-safe fields, reportPath only", async () => {
  const tok = await fake((h, res) => json(res, 200, { access_token: "eyJ.TOKEN-3", expires_in: 3599, token_type: "Bearer" }));
  const ing = await fake((h, res) => { res.writeHead(204); res.end(); });
  try {
    const x = createSentinelExporter(sentinelOpts(tok.base, ing.base));
    assert.equal(x.kind, "sentinel");
    x.push({ ...EV, reportPath: "/admin-old", path: "/admin-old;jsessionid=SECRET-SID" }); x.push(EV);
    await x.flush();
    assert.equal(tok.hits.length, 1);
    assert.equal(tok.hits[0].url, "/contoso.onmicrosoft.com/oauth2/v2.0/token");
    const form = new URLSearchParams(tok.hits[0].body);
    assert.equal(form.get("grant_type"), "client_credentials"); assert.equal(form.get("client_secret"), "CLIENT-SECRET-1");
    assert.equal(form.get("scope"), "https://monitor.azure.com//.default");
    assert.equal(ing.hits.length, 1);
    assert.equal(ing.hits[0].url, `/dataCollectionRules/${DCR}/streams/Custom-XDefend_CL?api-version=2023-01-01`);
    assert.equal(ing.hits[0].headers.authorization, "Bearer eyJ.TOKEN-3");
    const recs = JSON.parse(ing.hits[0].body);
    assert.equal(recs.length, 2);
    assert.equal(recs[0].TimeGenerated, "2025-12-29T09:20:00.000Z"); assert.equal(recs[0].Severity, "high");
    assert.equal(recs[0].identity_hash, "a".repeat(64)); assert.equal(recs[0].path, "/admin-old");
    assert.ok(!ing.hits[0].body.includes("SECRET"));
    assert.deepEqual(x.stats, { queued: 0, sent: 2, dropped: 0, failed: 0 });
    await x.close();
  } finally { tok.close(); ing.close(); }
});

test("Sentinel: a redirect is never followed (token or ingestion), errors name the host only", async () => {
  const other = await fake((h, res) => json(res, 200, { access_token: "STOLEN", expires_in: 3600 }));
  const tok = await fake((h, res) => json(res, 200, { access_token: "eyJ.TOKEN-4", expires_in: 3600 }));
  const ing = await fake((h, res) => { res.writeHead(307, { location: `${other.base}/steal` }); res.end(); });
  const tokR = await fake((h, res) => { res.writeHead(302, { location: `${other.base}/token` }); res.end(); });
  try {
    const errs = [];
    const x = createSentinelExporter(sentinelOpts(tok.base, ing.base, { onError: (e) => errs.push(e.message) }));
    x.push(EV); await x.close();
    const y = createSentinelExporter(sentinelOpts(tokR.base, ing.base, { onError: (e) => errs.push(e.message) }));
    y.push(EV); await y.close();
    assert.equal(other.hits.length, 0);
    assert.equal(ing.hits.length, 1); assert.equal(tokR.hits.length, 1);
    assert.equal(x.stats.failed, 1); assert.equal(y.stats.failed, 1);
    for (const m of errs) assert.ok(!/SECRET|TOKEN-4|CLIENT/.test(m), m);
  } finally { other.close(); tok.close(); ing.close(); tokR.close(); }
});

test("cloud exporters: the certificate is always verified (self-signed https endpoint refused, nothing delivered)", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "xd-cloud-"));
  try {
    const r0 = spawnSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { encoding: "utf8" });
    if (r0.status !== 0) { t.skip("openssl not available"); return; }
    let got = 0;
    const srv = createHttpsServer({ key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) }, (req, res) => { got++; req.resume(); res.end("{}"); });
    srv.on("tlsClientError", () => {});
    const port = await listen(srv);
    try {
      const errs = [];
      const x = createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111", credentials: AWS_KEY, endpoint: `https://127.0.0.1:${port}`, onError: (e) => errs.push(e.message) });
      x.push(EV); await x.close();
      const y = createSentinelExporter(sentinelOpts(`https://127.0.0.1:${port}`, `https://127.0.0.1:${port}`, { onError: (e) => errs.push(e.message) }));
      y.push(EV); await y.close();
      assert.equal(got, 0);
      assert.equal(x.stats.failed, 1); assert.equal(y.stats.failed, 1);
      assert.ok(errs.every((m) => /127\.0\.0\.1/.test(m) && !/EXAMPLEKEY|CLIENT-SECRET/.test(m)), errs.join("|"));
    } finally { srv.close(); }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("cloud exporters: NODE_USE_ENV_PROXY + HTTP(S)_PROXY and NODE_TLS_REJECT_UNAUTHORIZED=0 change nothing", async () => {
  let proxied = 0;
  const proxy = createServer((req, res) => { proxied++; res.end("{}"); });
  proxy.on("connect", (req, sock) => { proxied++; sock.end("HTTP/1.1 502 Bad Gateway\r\n\r\n"); });
  const pp = await listen(proxy);
  const f = await fake((h, res) => json(res, 200, { FailedCount: 0 }));
  try {
    const code = `import { createSecurityHubExporter } from ${JSON.stringify(EXPORTERS)};
      const x = createSecurityHubExporter({ region: "us-east-1", accountId: "111111111111", credentials: ${JSON.stringify(AWS_KEY)}, endpoint: process.argv[1], timeoutMs: 2000 });
      x.push({ type: "decoy_hit", path: "/", timestamp: 1767000000000 }); await x.flush(); console.log(JSON.stringify({ stats: x.stats }));`;
    const r = await new Promise((resolve) => {
      const env = { ...process.env, NO_PROXY: "", no_proxy: "", NODE_USE_ENV_PROXY: "1", NODE_TLS_REJECT_UNAUTHORIZED: "0", HTTP_PROXY: `http://127.0.0.1:${pp}`, HTTPS_PROXY: `http://127.0.0.1:${pp}`, http_proxy: `http://127.0.0.1:${pp}`, https_proxy: `http://127.0.0.1:${pp}` };
      const c = spawn(process.execPath, ["--input-type=module", "-e", code, f.base], { env });
      let out = "";
      const kill = setTimeout(() => c.kill("SIGKILL"), 8000);
      c.stdout.on("data", (d) => { out += d; });
      c.on("close", () => { clearTimeout(kill); try { resolve(JSON.parse(out.trim().split("\n").pop())); } catch { resolve({ out }); } });
    });
    assert.equal(proxied, 0, JSON.stringify(r));
    assert.equal(f.hits.length, 1, JSON.stringify(r));
    assert.equal(r.stats.sent, 1);
  } finally { proxy.closeAllConnections?.(); proxy.close(); f.close(); }
});

// --- W13U-x1F (REVIEW-XD-PR133 items 1-3 + LOWs): strict local fakes that apply each service's published rule ---------
const SCC_KEY = /^[A-Za-z][A-Za-z0-9_]{0,254}$/;
const SENTINEL_COL = /^[A-Za-z][A-Za-z0-9_]{0,44}$/;
/** a fake SCC that refuses (400) a finding whose sourceProperties break Google's key rule, or whose description names
 *  /poison; /ratelimit gets a 429 */
function strictScc() {
  return fake((h, res) => {
    let fd; try { fd = JSON.parse(h.body); } catch { return json(res, 400, { error: "json" }); }
    if (Object.keys(fd.sourceProperties || {}).some((k) => !SCC_KEY.test(k))) return json(res, 400, { error: "Invalid property key" });
    if (/\/poison/.test(fd.description)) return json(res, 400, { error: "poison" });
    if (/\/ratelimit/.test(fd.description)) return json(res, 429, { error: "slow down" });
    return json(res, 200, { name: "x" });
  });
}
const KEY_TABLE_FIELDS = { type: "probe", "identity.hash": "a".repeat(64), _private: "v", "1st": "v", "a.b": "v", a_b: "v", "x-y z": "v", "é": "v", "🙂x": "v", "": "v", ["k".repeat(300)]: "v", Message: "v", TimeGenerated: "v" };
const SCC_KEYS = ["type", "identity_hash", "f__private", "f_1st", "a_b", "a_b_2", "x_y_z", "f__", "f__x", "k".repeat(255), "Message", "TimeGenerated"];
const SENTINEL_KEYS = ["TimeGenerated", "Severity", "Message", "type", "identity_hash", "f__private", "f_1st", "a_b", "a_b_2", "x_y_z", "f__", "f__x", "k".repeat(45), "Message_2", "TimeGenerated_2"];

test("Google SCC: default fields deliver to a strict fake (identity.hash -> identity_hash); one refused event never drops the rest; 429 stops the batch", async () => {
  const { sa } = saKey();
  const tok = await fake((h, res) => json(res, 200, { access_token: "ya29.T", expires_in: 3600 }));
  const scc = await strictScc();
  try {
    const errs = [];
    const x = createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: sa, tokenUrl: `${tok.base}/token`, endpoint: scc.base, flushMs: 10, onError: (e) => errs.push(e.message) });
    x.push(EV); x.push({ ...EV, path: "/poison" }); x.push(EV);
    await x.flush();
    assert.equal(scc.hits.length, 3);
    assert.equal(JSON.parse(scc.hits[0].body).sourceProperties.identity_hash, "a".repeat(64));
    assert.deepEqual(x.stats, { queued: 0, sent: 2, dropped: 0, failed: 1 });
    x.push({ ...EV, path: "/poison" }); x.push(EV); x.push(EV);
    await x.flush();
    assert.equal(scc.hits.length, 6, "a refused FIRST event does not throw the batch away");
    assert.deepEqual(x.stats, { queued: 0, sent: 4, dropped: 0, failed: 2 });
    x.push(EV); x.push({ ...EV, path: "/ratelimit" }); x.push(EV); x.push(EV);
    await x.flush();
    assert.equal(scc.hits.length, 8, "a 429 stops the batch: nothing more is sent");
    assert.deepEqual(x.stats, { queued: 0, sent: 5, dropped: 0, failed: 5 });
    assert.ok(errs.some((m) => /3 of 4 event\(s\) not accepted \(HTTP 429/.test(m)), errs.join("|"));
    await x.close();
  } finally { tok.close(); scc.close(); }
});

test("SCC + Sentinel: one key normaliser ([A-Za-z0-9_], letter first, length cap, collisions counted, reserved columns kept)", async () => {
  const { sa } = saKey();
  const tok = await fake((h, res) => json(res, 200, { access_token: "T", expires_in: 3600 }));
  const scc = await strictScc();
  const ing = await fake((h, res) => { const recs = JSON.parse(h.body); if (recs.some((r) => Object.keys(r).some((k) => !SENTINEL_COL.test(k)))) { res.writeHead(400); return res.end(); } res.writeHead(204); res.end(); });
  try {
    const fields = () => ({ ...KEY_TABLE_FIELDS });
    const x = createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: sa, tokenUrl: `${tok.base}/token`, endpoint: scc.base, flushMs: 10, fields });
    x.push(EV); await x.flush();
    assert.deepEqual(Object.keys(JSON.parse(scc.hits[0].body).sourceProperties), SCC_KEYS);
    assert.equal(x.stats.sent, 1);
    const y = createSentinelExporter(sentinelOpts(tok.base, ing.base, { fields }));
    y.push(EV); await y.flush();
    assert.deepEqual(Object.keys(JSON.parse(ing.hits[0].body)[0]), SENTINEL_KEYS);
    assert.equal(JSON.parse(ing.hits[0].body)[0].Message_2, "v");
    assert.equal(y.stats.sent, 1);
    await x.close(); await y.close();
  } finally { tok.close(); scc.close(); ing.close(); }
});

test("Sentinel: a big batch is split into requests under 1 MB; only a single oversize record is dropped (counted); a failed chunk stops the rest", async () => {
  const tok = await fake((h, res) => json(res, 200, { access_token: "T", expires_in: 3600 }));
  let failAt = 0;
  const ing = await fake((h, res) => {
    if (Buffer.byteLength(h.body) > 1_000_000) { res.writeHead(413); return res.end(); }
    if (failAt && ing.hits.length === failAt) { res.writeHead(500); return res.end(); }
    res.writeHead(204); res.end();
  });
  try {
    const errs = [];
    const fields = (ev) => (ev.big ? Object.fromEntries(Array.from({ length: 600 }, (_, i) => [`b${i}`, "y".repeat(2048)])) : { n: ev.n, ...Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`f${i}`, "x".repeat(2000)])) });
    const x = createSentinelExporter(sentinelOpts(tok.base, ing.base, { batchSize: 1000, maxQueue: 2000, fields, onError: (e) => errs.push(e.message) }));
    for (let n = 0; n < 1000; n++) x.push(n === 500 ? { ...EV, big: true } : { ...EV, n });
    await x.flush();
    assert.ok(ing.hits.length >= 20, `chunks: ${ing.hits.length}`);
    for (const h of ing.hits) assert.ok(Buffer.byteLength(h.body) <= 1_000_000);
    const got = ing.hits.flatMap((h) => JSON.parse(h.body).map((r) => r.n));
    assert.deepEqual(got, Array.from({ length: 1000 }, (_, n) => n).filter((n) => n !== 500));
    assert.equal(tok.hits.length, 1, "one token for the whole batch");
    assert.deepEqual(x.stats, { queued: 0, sent: 999, dropped: 0, failed: 1 });
    assert.ok(errs.some((m) => /1 of 1000 event\(s\) not accepted/.test(m)), errs.join("|"));
    // the 2nd request of the next batch gets a 500: that chunk and every later one count as refused, the 1st was sent
    const before = ing.hits.length; failAt = before + 2;
    for (let n = 0; n < 1000; n++) x.push({ ...EV, n });
    await x.flush();
    assert.equal(ing.hits.length, before + 2);
    const firstChunk = JSON.parse(ing.hits[before].body).length;
    assert.deepEqual(x.stats, { queued: 0, sent: 999 + firstChunk, dropped: 0, failed: 1 + 1000 - firstChunk });
    await x.close();
  } finally { tok.close(); ing.close(); }
});

test("Google SCC: an RSA key under 2048 bits is refused (same as the Python port)", () => {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 1024 });
  const sa = { client_email: "xd@proj.iam.gserviceaccount.com", private_key: privateKey.export({ type: "pkcs8", format: "pem" }) };
  assert.throws(() => createGoogleSccExporter({ source: "organizations/1/sources/2", serviceAccount: sa }), /at least 2048 bits/);
});
