// Agent honeytokens (front/proxy/honeytokens.js + the proxy's hook): fake AI-model API keys minted under a secret,
// detected on the customer's own proxy, answered 401, never forwarded, logged as one decoy_hit line with a fingerprint
// of the caller; a real-shaped key we did not mint is forwarded untouched. No network beyond 127.0.0.1.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { createProxy } from "../proxy/proxy.js";
import { mintHoneytoken, createHoneytokens, mintCommand, fingerprint, HONEYTOKEN_KINDS } from "../proxy/honeytokens.js";

const SECRET = "test-secret-0123456789-abcdefghijklmnop";
const OTHER = "another-secret-0123456789-abcdefghijkl";
const servers = [];
after(async () => { for (const s of servers.reverse()) await s(); });

const b64 = (n) => randomBytes(n).toString("base64url");
/** keys shaped exactly like ours that we did not mint (a real customer key looks like this) */
const realOpenAI = () => { const b = b64(111); return `sk-proj-${b.slice(0, 74)}T3BlbkFJ${b.slice(74)}`; };
const realAnthropic = () => `sk-ant-api03-${b64(69)}AA`;

async function upstream() {
  const seen = [];
  const srv = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => { seen.push({ url: req.url, headers: req.headers }); res.end("from the upstream"); });
  });
  // a WebSocket upgrade that reaches the upstream is recorded and answered 101 (so "never reached" is really checked)
  srv.on("upgrade", (req, socket) => {
    socket.on("error", () => {});
    seen.push({ url: req.url, headers: req.headers, upgrade: true });
    socket.end("HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n");
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen };
}
async function front(opts) {
  const logs = [];
  const p = createProxy({ log: (r) => logs.push(r), ...opts });
  await new Promise((r) => p.server.listen(0, "127.0.0.1", r));
  servers.push(() => p.close(200));
  return { port: p.server.address().port, logs };
}
function send(port, { method = "GET", path = "/", headers = {}, body, agent = false } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers, agent }, (res) => {
      let text = "";
      res.on("data", (c) => { text += c; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

test("mint: OpenAI- and Anthropic-shaped keys, random each time, an id per key; bad kind or short secret refused", () => {
  const o = mintHoneytoken("openai", SECRET), a = mintHoneytoken("anthropic", SECRET);
  assert.match(o.key, /^sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}$/);
  assert.equal(o.key.length, 164);
  assert.match(a.key, /^sk-ant-api03-[A-Za-z0-9_-]{92}AA$/);
  assert.match(o.id, /^[0-9a-f]{12}$/);
  assert.notEqual(mintHoneytoken("openai", SECRET).key, o.key);
  assert.deepEqual(HONEYTOKEN_KINDS, ["openai", "anthropic"]);
  assert.throws(() => mintHoneytoken("gemini", SECRET), /kind must be one of/);
  assert.throws(() => mintHoneytoken("openai", "short"), /at least 32 characters/);
  assert.throws(() => createHoneytokens({ secret: "short" }), /at least 32 characters/);
});

test("detect: our keys are found (kind + id), anywhere in a value; real-shaped keys we did not mint, other secrets and edited keys are not", () => {
  const h = createHoneytokens({ secret: SECRET });
  const o = mintHoneytoken("openai", SECRET), a = mintHoneytoken("anthropic", SECRET);
  assert.deepEqual(h.check(o.key), { kind: "openai", id: o.id });
  assert.deepEqual(h.check(`Bearer ${a.key}`), { kind: "anthropic", id: a.id });
  for (let i = 0; i < 200; i++) {   // no false hit on a real-shaped key not minted by us
    assert.equal(h.check(realOpenAI()), null);
    assert.equal(h.check(realAnthropic()), null);
  }
  assert.equal(h.check(mintHoneytoken("openai", OTHER).key), null, "a key minted under another secret");
  const flipped = o.key.slice(0, 40) + (o.key[40] === "A" ? "B" : "A") + o.key.slice(41);
  assert.equal(h.check(flipped), null, "one character changed");
  assert.equal(h.check(o.key + "x"), null, "a longer token that only starts like ours");
  // rotation: keys minted under an older secret are still honoured while listed as previous
  assert.deepEqual(createHoneytokens({ secret: OTHER, previous: [SECRET] }).check(o.key), { kind: "openai", id: o.id });
  // scan: header values (arrays too) and the target, decoded
  assert.deepEqual(h.scan({ "x-api-key": a.key }, "/v1/messages"), { kind: "anthropic", id: a.id, where: "header:x-api-key" });
  assert.deepEqual(h.scan({ cookie: ["x=1", `k=${o.key}`] }, "/"), { kind: "openai", id: o.id, where: "header:cookie" });
  assert.deepEqual(h.scan({}, `/v1/models?key=${encodeURIComponent(o.key)}`), { kind: "openai", id: o.id, where: "target" });
  assert.equal(h.scan({ authorization: `Bearer ${realOpenAI()}` }, "/"), null);
});

test("proxy: a minted key is answered 401 (the vendor's bad-key answer), never forwarded, and logged as decoy_hit with a fingerprint and never the key", async () => {
  const up = await upstream();
  const { port, logs } = await front({ upstream: up.url, mode: "observe", honeytokens: { secret: SECRET, ja4Header: "X-JA4" } });
  const o = mintHoneytoken("openai", SECRET), a = mintHoneytoken("anthropic", SECRET);

  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  assert.equal((await send(port, { path: "/v1/models", agent })).status, 200, "an ordinary request on the same connection first");
  const r = await send(port, { method: "GET", path: "/v1/chat/completions", agent,
    headers: { authorization: `Bearer ${o.key}`, "user-agent": "OpenAI/Python 1.55.0", "x-stainless-lang": "python", "x-stainless-package-version": "1.55.0", "x-ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1" } });
  agent.destroy();
  assert.equal(r.status, 401);
  assert.equal(JSON.parse(r.text).error.code, "invalid_api_key");
  assert.match(r.headers["content-type"], /application\/json/);

  const ra = await send(port, { method: "POST", path: "/v1/messages", headers: { "x-api-key": a.key, "anthropic-version": "2023-06-01", "content-type": "application/json" }, body: '{"model":"x","messages":[]}' });
  assert.equal(ra.status, 401);
  assert.equal(JSON.parse(ra.text).error.type, "authentication_error");
  assert.equal(ra.headers.connection, "close", "an unread body is never forwarded: the connection closes");

  assert.equal((await send(port, { path: `/v1/models?key=${o.key}` })).status, 401, "in the query string too");

  assert.deepEqual(up.seen.map((s) => s.url), ["/v1/models"], "no request carrying a honeytoken reached the upstream");
  const hits = logs.filter((l) => l.xdefend === "decoy_hit");
  assert.equal(hits.length, 3);
  const [h1, h2, h3] = hits;
  assert.equal(h1.trap, "honeytoken");
  assert.deepEqual(h1.token, { kind: "openai", id: o.id, where: "header:authorization" });
  assert.deepEqual(h2.token, { kind: "anthropic", id: a.id, where: "header:x-api-key" });
  assert.equal(h3.token.where, "target");
  assert.equal(h3.path, "/v1/models", "the logged path drops the query (where the key was)");
  assert.equal(h1.ip, "127.0.0.1");
  assert.equal(h1.fingerprint.headers["user-agent"], "OpenAI/Python 1.55.0");
  assert.equal(h1.fingerprint.headers["x-stainless-lang"], "python");
  assert.equal(h1.fingerprint.headers.authorization, undefined, "never a credential header's value");
  assert.ok(h1.fingerprint.headerOrder.includes("authorization"), "header names in the order sent");
  assert.equal(h1.fingerprint.ja4, "t13d1516h2_8daaf6152771_e5627efa2ab1");
  assert.equal(h1.fingerprint.http, "1.1");
  assert.equal(h1.fingerprint.tls, null, "plain HTTP: no TLS facts");
  assert.equal(h1.fingerprint.timing.requestsOnConnection, 2, "the second request on its keep-alive connection");
  assert.ok(h1.fingerprint.timing.connectionAgeMs >= 0);
  assert.equal(h2.fingerprint.headers["anthropic-version"], "2023-06-01");
  const all = JSON.stringify(logs);
  for (const k of [o.key, a.key]) assert.ok(!all.includes(k) && !all.includes(k.slice(8, 60)), "the key never appears in the log");
});

test("proxy: a real-shaped key we did not mint is forwarded untouched; with no secret the feature is off", async () => {
  const up = await upstream();
  const { port, logs } = await front({ upstream: up.url, mode: "block", honeytokens: { secret: SECRET } });
  const real = realOpenAI();
  const r = await send(port, { path: "/v1/models", headers: { authorization: `Bearer ${real}` } });
  assert.equal(r.status, 200);
  assert.equal(up.seen[0].headers.authorization, `Bearer ${real}`);
  assert.equal(logs.filter((l) => l.xdefend === "decoy_hit").length, 0);

  const up2 = await upstream();
  const off = await front({ upstream: up2.url, mode: "block" });
  const minted = mintHoneytoken("openai", SECRET).key;
  assert.equal((await send(off.port, { path: "/", headers: { authorization: `Bearer ${minted}` } })).status, 200, "off by default");
  assert.equal(up2.seen.length, 1);
  assert.throws(() => createProxy({ upstream: up.url, honeytokens: { secret: "short" } }), /at least 32 characters/);
});

test("fingerprint: TLS facts when the socket is TLS; header values capped and cleaned", () => {
  const fake = { rawHeaders: ["User-Agent", "x\u0000y".repeat(200), "Authorization", "Bearer z"], headers: { "user-agent": "x\u0000y".repeat(200), authorization: "Bearer z" },
    httpVersion: "1.1", socket: { encrypted: true, getProtocol: () => "TLSv1.3", getCipher: () => ({ name: "TLS_AES_128_GCM_SHA256" }), alpnProtocol: "http/1.1", servername: "api.example.com" } };
  const f = fingerprint(fake, { receivedAt: 1000, connectedAt: 400, requestsOnConnection: 1 });
  assert.deepEqual(f.tls, { protocol: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256", alpn: "http/1.1", sni: "api.example.com" });
  assert.equal(f.headers["user-agent"].length, 256);
  assert.ok(!f.headers["user-agent"].includes("\u0000"));
  assert.deepEqual(f.headerOrder, ["user-agent", "authorization"]);
  assert.equal(f.timing.connectionAgeMs, 600);
});

test("mint command: `xdefend-front mint-honeytoken openai` prints kind, id and key; no secret = usage, exit 2", () => {
  const out = [], err = [];
  assert.equal(mintCommand(["openai"], { XDEFEND_HONEYTOKEN_SECRET: SECRET }, (s) => out.push(s), (s) => err.push(s)), 0);
  const t = JSON.parse(out[0]);
  assert.equal(t.kind, "openai");
  assert.deepEqual(createHoneytokens({ secret: SECRET }).check(t.key), { kind: "openai", id: t.id });
  assert.equal(mintCommand(["anthropic"], {}, () => {}, (s) => err.push(s)), 2);
  assert.match(err.join("\n"), /usage: XDEFEND_HONEYTOKEN_SECRET/);
  // the real bin, as installed
  const bin = fileURLToPath(new URL("../server.js", import.meta.url));
  const line = execFileSync(process.execPath, [bin, "mint-honeytoken", "anthropic"], { encoding: "utf8", env: { PATH: process.env.PATH, XDEFEND_HONEYTOKEN_SECRET: SECRET } });
  assert.equal(JSON.parse(line).kind, "anthropic");
});

test("the xdefend-front command starts with XDEFEND_HONEYTOKEN_SECRET set (not taken for a trap-setting typo) and says honeytokens are on", async () => {
  const { spawn } = await import("node:child_process");
  const bin = fileURLToPath(new URL("../server.js", import.meta.url));
  const child = spawn(process.execPath, [bin], { env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: "http://127.0.0.1:9", XDEFEND_HOST: "127.0.0.1", XDEFEND_PORT: "0",
    XDEFEND_HONEYTOKEN_SECRET: SECRET, XDEFEND_HONEYTOKEN_PREVIOUS: OTHER }, stdio: ["ignore", "pipe", "pipe"] });
  let out = "", err = "";
  child.stderr.on("data", (c) => { err += c; });
  const line = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no listening line; stderr=${err}`)), 10_000);
    child.stdout.on("data", (c) => { out += c; const m = /^\{.*"xdefend":"listening".*\}$/m.exec(out); if (m) { clearTimeout(t); resolve(JSON.parse(m[0])); } });
    child.on("exit", (code) => { clearTimeout(t); reject(new Error(`exited ${code}; stderr=${err}`)); });
  });
  child.kill("SIGTERM");
  assert.equal(line.honeytokens, true);
});

/** a hand-written Upgrade request on a raw socket: the whole answer as text (Node's client keeps only one content-type) */
function rawUpgrade(port, path, headers) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1");
    let text = "";
    sock.on("data", (c) => { text += c; if (/^HTTP\/1\.1 101/.test(text) && text.includes("\r\n\r\n")) sock.destroy(); });
    sock.on("close", () => resolve(text));
    sock.on("error", reject);
    const lines = Object.entries({ host: "127.0.0.1", connection: "Upgrade", upgrade: "websocket", "sec-websocket-version": "13", "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==", ...headers }).map(([k, v]) => `${k}: ${v}\r\n`).join("");
    sock.write(`GET ${path} HTTP/1.1\r\n${lines}\r\n`);
  });
}

test("proxy: a minted key on a WebSocket Upgrade (Bearer, or OpenAI Realtime's Sec-WebSocket-Protocol) is answered 401 with ONE JSON content-type, logged once, never reaches the upstream", async () => {
  const up = await upstream();
  const { port, logs } = await front({ upstream: up.url, mode: "observe", honeytokens: { secret: SECRET } });
  const o = mintHoneytoken("openai", SECRET), o2 = mintHoneytoken("openai", SECRET);
  assert.match(await rawUpgrade(port, "/v1/realtime", { authorization: `Bearer ${realOpenAI()}` }), /^HTTP\/1\.1 101/, "a key we did not mint is tunnelled as normal");
  for (const [h, k] of [[{ authorization: `Bearer ${o.key}` }, o], [{ "sec-websocket-protocol": `realtime, openai-insecure-api-key.${o2.key}, openai-beta.realtime-v1` }, o2]]) {
    const r = await rawUpgrade(port, "/v1/realtime?model=gpt-4o-realtime-preview", h);
    assert.match(r, /^HTTP\/1\.1 401 /);
    assert.equal((r.match(/^content-type:/gim) || []).length, 1, "one content-type");
    assert.match(r, /^content-type: application\/json\r$/im);
    assert.equal(JSON.parse(r.slice(r.indexOf("\r\n\r\n") + 4)).error.code, "invalid_api_key");
  }
  assert.equal(up.seen.length, 1, "only the unminted upgrade reached the upstream");
  const hits = logs.filter((l) => l.xdefend === "decoy_hit");
  assert.equal(logs.length, 2, "one decoy_hit line per hit, no decision line");
  assert.deepEqual(hits.map((x) => x.token), [{ kind: "openai", id: o.id, where: "header:authorization" }, { kind: "openai", id: o2.id, where: "header:sec-websocket-protocol" }]);
  assert.equal(hits[0].path, "/v1/realtime");
  const all = JSON.stringify(logs);
  for (const k of [o.key, o2.key]) assert.ok(!all.includes(k.slice(8, 60)), "the key never appears in the log");
});

test("fingerprint: a minted key carried in a kept client header (user-agent, accept) is redacted, never logged", async () => {
  const up = await upstream();
  const { port, logs } = await front({ upstream: up.url, mode: "observe", honeytokens: { secret: SECRET } });
  const o = mintHoneytoken("openai", SECRET);
  const r = await send(port, { path: "/v1/models", headers: { "user-agent": o.key, accept: `text/plain, ${o.key}`, "x-stainless-lang": "python" } });
  assert.equal(r.status, 401);
  assert.equal(up.seen.length, 0);
  const [h] = logs.filter((l) => l.xdefend === "decoy_hit");
  assert.equal(h.fingerprint.headers["user-agent"], "[redacted]");
  assert.equal(h.fingerprint.headers.accept, "[redacted]");
  assert.equal(h.fingerprint.headers["x-stainless-lang"], "python", "other client headers kept");
  assert.ok(!JSON.stringify(logs).includes(o.key.slice(8, 40)), "the key never appears in the log");
});

test("detect: one malformed % escape in the query cannot hide a percent-encoded key; a key inside Authorization: Basic is found", () => {
  const h = createHoneytokens({ secret: SECRET });
  const o = mintHoneytoken("openai", SECRET), a = mintHoneytoken("anthropic", SECRET);
  const enc = o.key.replace(/-/g, "%2D");
  assert.equal(h.scan({}, `/v1/models?x=%ZZ&k=${enc}`)?.id, o.id, "a bad escape elsewhere does not stop the decode");
  assert.equal(h.scan({}, `/v1/models?k=${enc}&y=%E0%A4%A`)?.id, o.id, "a truncated escape after the key too");
  const basic = (u, p) => `Basic ${Buffer.from(`${u}:${p}`).toString("base64")}`;
  assert.deepEqual(h.scan({ authorization: basic("user", a.key) }, "/"), { kind: "anthropic", id: a.id, where: "header:authorization" });
  assert.deepEqual(h.scan({ authorization: basic(o.key, "") }, "/"), { kind: "openai", id: o.id, where: "header:authorization" });
  assert.equal(h.scan({ authorization: basic("user", realAnthropic()) }, "/"), null, "a real key in Basic passes");
  assert.equal(h.scan({ authorization: "Basic !!not-base64!!" }, "/"), null);
});
