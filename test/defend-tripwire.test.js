// The opt-in RESPONSE TRIPWIRE (default OFF): inspect the OUTGOING response for operator-planted honey-markers and, in
// block mode, refuse the response in flight (403) so a data dump carrying a marker never leaves the app; observe mode
// records it and sends the body unchanged. Default off = the response path is not wrapped. Fail-OPEN: a wrapper error
// delivers the original response untouched; the scan is bounded at maxScan (a marker past it is not seen).
//
// The Express / node:http cases run against a REAL http.createServer (a fake `res` cannot exercise Node's own internal
// writeHead/_implicitHeader path), hit with fetch. node:http and fetch are used ONLY in this test, never in a shipped
// file (see test/exports.test.js, which bans network code in the shipped files). The Worker cases use Node 20's global
// Request / Response / ReadableStream. The one injected-error fail-open case uses a fake `res` on purpose.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import zlib from "node:zlib";
import { createLiveGuard } from "../index.js";

const MARK = "CANARY_7f3a9b2c4d";   // >= 8 chars
const EVENT_KEYS = ["action", "asn", "country", "ip", "method", "path", "ref", "ruleId", "timestamp", "type", "userAgent"];

/** mount guard.express() in a real node:http server; appHandler runs on next() (the let-through path). */
function serve(guard, appHandler) {
  const mw = guard.express();
  return http.createServer((req, res) => {
    mw(req, res, (err) => { if (err) { res.statusCode = 500; res.end("mw-err"); return; } appHandler(req, res); });
  });
}
async function hit(server, path = "/", opts = {}) {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const port = server.address().port;
    // undici (global fetch) keeps the socket alive, which would make server.close() hang; ask for Connection: close.
    const res = await fetch(`http://127.0.0.1:${port}${path}`, { ...opts, headers: { connection: "close", ...(opts.headers || {}) } });
    const text = await res.text();
    return { status: res.status, text, ct: res.headers.get("content-type"), cl: res.headers.get("content-length") };
  } finally { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
}

// ---- option validation / default off --------------------------------------------------------------------------------
test("default off: absent, false, or empty markers = no-op; a too-short / string markers throws", () => {
  assert.doesNotThrow(() => createLiveGuard({ mode: "block" }));
  assert.doesNotThrow(() => createLiveGuard({ mode: "block", responseTripwire: false }));
  assert.doesNotThrow(() => createLiveGuard({ mode: "block", responseTripwire: { markers: [] } }));
  assert.throws(() => createLiveGuard({ responseTripwire: { markers: MARK } }), /not a string/);  // a bare string iterates per char
  assert.throws(() => createLiveGuard({ responseTripwire: { markers: ["short"] } }), /no usable marker/);  // < 8 chars
  assert.throws(() => createLiveGuard({ responseTripwire: 7 }), /markers, maxScan/);
});

// ---- Express / node:http: block ------------------------------------------------------------------------------------
test("express block: writeHead(200,{gzip}) then writeHead(500) then a marker body -> 403 (the replayed head rules lookups)", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => { res.writeHead(200, { "content-encoding": "gzip" }); res.writeHead(500); res.end(MARK); });
  const r = await hit(server);
  assert.equal(r.status, 403);
  assert.doesNotMatch(r.text, /CANARY/);
});

test("express block: a marker in the response body -> 403, the original body is NOT sent", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => { res.setHeader("content-type", "application/json"); res.setHeader("x-secret", "1"); res.end(JSON.stringify({ apiKey: MARK, rows: 9999 })); });
  const r = await hit(server);
  assert.equal(r.status, 403);
  assert.equal(r.text, "Forbidden");
  assert.equal(r.ct, "text/plain");
  assert.doesNotMatch(r.text, /CANARY/, "the leaking body never leaves the app");
});

test("express block: no marker -> the response is delivered untouched with a correct content-length", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => { res.statusCode = 200; res.end("hello world"); });
  const r = await hit(server);
  assert.equal(r.status, 200);
  assert.equal(r.text, "hello world");
  assert.equal(r.cl, "11", "content-length framing is preserved (not switched to chunked)");
});

test("express block: a marker split across two res.write chunks is still caught", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => { res.write(MARK.slice(0, 6)); res.end(MARK.slice(6)); });
  const r = await hit(server);
  assert.equal(r.status, 403);
});

test("express block: explicit res.writeHead then a marker body -> 403 (deferred head is discarded)", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(`{"k":"${MARK}"}`); });
  const r = await hit(server);
  assert.equal(r.status, 403);
});

test("express block: a marker past maxScan is NOT scanned (bounded), within it IS", async () => {
  const pad = "x".repeat(400);
  const far = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], maxScan: 256 } });
  const s1 = serve(far, (req, res) => res.end(pad + MARK));          // marker begins past byte 256
  const r1 = await hit(s1);
  assert.equal(r1.status, 200, "a marker beyond maxScan is not seen (documented bound)");
  assert.match(r1.text, /CANARY/, "and the response is delivered");
  const near = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], maxScan: 256 } });
  const s2 = serve(near, (req, res) => res.end(MARK + pad));          // marker within the first 256 bytes
  const r2 = await hit(s2);
  assert.equal(r2.status, 403);
});

// ---- Express / node:http: observe --------------------------------------------------------------------------------
test("express observe: a marker is recorded (minimal fields, no query) and the body is sent unchanged", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", now: () => 9000, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const body = JSON.stringify({ apiKey: MARK });
  const server = serve(g, (req, res) => { res.setHeader("content-type", "application/json"); res.end(body); });
  const r = await hit(server, "/export?token=SECRET");
  assert.equal(r.status, 200, "observe never blocks");
  assert.equal(r.text, body, "the body is sent unchanged");
  assert.equal(events.length, 1);
  const ev = events[0];
  assert.deepEqual(Object.keys(ev).sort(), EVENT_KEYS, "exactly the minimal fields");
  assert.equal(ev.type, "response_tripwire");
  assert.equal(ev.action, "observed");
  assert.equal(ev.ruleId, null);
  assert.equal(ev.ref, "1", "the count of distinct markers, as a string; never a marker value");
  assert.equal(ev.method, "GET");
  assert.equal(ev.path, "/export", "path carries no query string");
  assert.doesNotMatch(JSON.stringify(ev), /CANARY|SECRET/, "no marker value and no query in the event");
});

test("off (no responseTripwire): a marker body is delivered and nothing is recorded", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", onEvent: (e) => events.push(e) });
  const server = serve(g, (req, res) => res.end(`{"k":"${MARK}"}`));
  const r = await hit(server);
  assert.equal(r.status, 200, "off = no wrapping, no block");
  assert.match(r.text, /CANARY/);
  assert.equal(events.length, 0);
});

// ---- fail-open (injected error) ----------------------------------------------------------------------------------
test("express block: a wrapper error delivers the ORIGINAL response (fail-open), onError told", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  const mw = g.express();
  // a fake res whose statusCode setter throws inside the block path (an error the inner guards do not swallow)
  let _status = 200, ended = null; const headers = new Map(); const written = [];
  const res = {
    headersSent: false,
    get statusCode() { return _status; },
    set statusCode(v) { throw new Error("status setter boom"); },
    setHeader(k, v) { headers.set(k.toLowerCase(), v); },
    getHeader(k) { return headers.get(k.toLowerCase()); },
    getHeaderNames() { return [...headers.keys()]; },
    removeHeader(k) { headers.delete(k.toLowerCase()); },
    writeHead(s) { return res; },
    write(c) { written.push(c); return true; },
    end(c) { if (c != null) written.push(c); ended = written.map((x) => x.toString()).join(""); return res; },
  };
  const req = { method: "GET", url: "/", headers: {}, socket: { remoteAddress: "203.0.113.1" } };
  await new Promise((resolve) => { mw(req, res, () => { res.end(`{"k":"${MARK}"}`); resolve(); }); });
  assert.match(ended ?? "", /CANARY/, "the original body is delivered when the block path throws (fail-open)");
  assert.ok(errs.length >= 1, "the error reached onError");
});

// ---- Cloudflare Worker --------------------------------------------------------------------------------------------
const wreq = (p = "/x") => new Request(`https://app.example${p}`, { headers: { "cf-connecting-ip": "203.0.113.2", "user-agent": "ua/1" } });
const jsonResp = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });

test("worker block: a marker in the handler's Response -> 403, original cancelled", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const fetchFn = g.worker(async () => jsonResp({ apiKey: MARK, rows: 5000 }));
  const tasks = [];
  const res = await fetchFn(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 403);
  assert.equal(await res.text(), "Forbidden");
  await Promise.allSettled(tasks);
});

test("worker observe: original returned at once, scan recorded via onEvent (waitUntil)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const body = JSON.stringify({ apiKey: MARK });
  const fetchFn = g.worker(async () => new Response(body, { status: 200, headers: { "content-type": "application/json" } }));
  const tasks = [];
  const res = await fetchFn(wreq("/dump"), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 200);
  assert.equal(await res.text(), body, "observe returns the original body intact");
  await Promise.allSettled(tasks);
  assert.equal(events.length, 1);
  assert.equal(events[0].type, "response_tripwire");
  assert.equal(events[0].action, "observed");
  assert.equal(events[0].path, "/dump");
});

test("worker: no marker, and OFF, deliver the handler's Response untouched", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const clean = g.worker(async () => jsonResp({ ok: true }));
  const r1 = await clean(wreq(), {}, { waitUntil: () => {} });
  assert.equal(r1.status, 200);
  assert.equal(await r1.text(), JSON.stringify({ ok: true }));

  const off = createLiveGuard({ mode: "block" }).worker(async () => jsonResp({ apiKey: MARK }));
  const r2 = await off(wreq(), {}, { waitUntil: () => {} });
  assert.equal(r2.status, 200, "off = handler response passes through");
  assert.match(await r2.text(), /CANARY/);
});

test("worker block: a handler exception propagates (not swallowed by the tripwire)", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const fetchFn = g.worker(async () => { throw new Error("app boom"); });
  await assert.rejects(() => fetchFn(wreq(), {}, { waitUntil: () => {} }), /app boom/);
});

test("worker block: a marker past maxScan is not scanned (bounded)", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], maxScan: 256 } });
  const fetchFn = g.worker(async () => new Response("x".repeat(400) + MARK, { status: 200 }));
  const res = await fetchFn(wreq(), {}, { waitUntil: () => {} });
  assert.equal(res.status, 200, "a marker beyond maxScan is not seen");
  assert.match(await res.text(), /CANARY/, "and the original response is delivered intact");
});

// ---- FIX 1: post-block write-after-end (no crash, callbacks fire) ------------------------------------------------
test("express block: res.write()/res.end() after a block do NOT crash and their callbacks all fire", { timeout: 10000 }, async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], maxScan: 256 } });
  const cbs = []; const errs = [];
  const big = MARK + "y".repeat(300);   // >= 256 bytes and carries the marker, so the block fires from write()
  const server = serve(g, (req, res) => {
    res.on("error", (e) => errs.push(e));           // without this listener the write-after-end would crash the process
    res.write(big, () => cbs.push("w1"));           // trips the block
    res.write("after-block", () => cbs.push("w2")); // these would hit an already-ended stream on the buggy code
    res.end("tail", () => cbs.push("w3"));
  });
  const r = await hit(server);
  await new Promise((done) => setImmediate(done));
  assert.equal(r.status, 403, "the leaking response is refused");
  assert.doesNotMatch(r.text, /CANARY/, "the leaking body never leaves the app");
  assert.equal(errs.length, 0, "no write-after-end error on the response (no process crash)");
  assert.deepEqual(cbs.sort(), ["w1", "w2", "w3"], "every write/end callback fired, including the one that tripped the block");
});

test("express block: a wrapper error on the WRITE path fails open (replays the buffered write, cbs fire, onError told)", async () => {
  const errs = [];
  const g = createLiveGuard({ mode: "block", onError: (e) => errs.push(e), responseTripwire: { markers: [MARK], maxScan: 256 } });
  const mw = g.express();
  let _status = 200, ended = null; const headers = new Map(); const written = []; const cbs = [];
  const res = {
    headersSent: false,
    get statusCode() { return _status; },
    set statusCode(v) { throw new Error("status setter boom"); },   // throws inside the block path, reached from write()
    setHeader(k, v) { headers.set(k.toLowerCase(), v); },
    getHeader(k) { return headers.get(k.toLowerCase()); },
    getHeaderNames() { return [...headers.keys()]; },
    removeHeader(k) { headers.delete(k.toLowerCase()); },
    writeHead() { return res; },
    write(c, e, cb) { if (typeof e === "function") cb = e; written.push(c); if (cb) cb(); return true; },   // throws on a non-string/Buffer chunk via end()'s toString
    end(c, e, cb) { if (typeof c === "function") { cb = c; c = undefined; } else if (typeof e === "function") cb = e; if (c != null) written.push(c); ended = written.map((x) => x.toString()).join(""); if (cb) cb(); return res; },
  };
  const req = { method: "GET", url: "/", headers: {}, socket: { remoteAddress: "203.0.113.1" } };
  const big = MARK + "y".repeat(300);   // >= 256 bytes -> the block is reached from write()
  await new Promise((resolve) => { mw(req, res, () => { res.write(big, () => cbs.push("w1")); res.end("tail", () => cbs.push("w2")); resolve(); }); });
  await new Promise((r) => setImmediate(r));
  assert.match(ended ?? "", /CANARY/, "the original body is delivered when the block path throws on write (fail-open, no origWrite(undefined))");
  assert.ok(errs.length >= 1, "the error reached onError");
  assert.deepEqual(cbs.sort(), ["w1", "w2"], "both callbacks fired");
});

// ---- FIX 2: raw-node SSE declared via writeHead must stream live (not buffer/stall) ------------------------------
test("express block: raw-node SSE via writeHead(200,{'content-type':'text/event-stream'}) streams live, not stalled", { timeout: 10000 }, async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const server = serve(g, (req, res) => {
    res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" });
    res.write("data: first\n\n");   // never end: a true live stream
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const ac = new AbortController();
  try {
    // fetch() itself does not resolve until the headers flush; if the body is buffered, writeHead is deferred and this stalls
    const got = await Promise.race([
      (async () => {
        const res = await fetch(`http://127.0.0.1:${port}/sse`, { signal: ac.signal, headers: { connection: "close" } });
        const { value } = await res.body.getReader().read();
        return { status: res.status, first: Buffer.from(value).toString() };
      })(),
      new Promise((r) => setTimeout(() => r({ timedOut: true }), 1500)),
    ]);
    assert.ok(!got.timedOut, "the SSE first chunk must arrive live (the response must not be buffered/stalled)");
    assert.equal(got.status, 200);
    assert.match(got.first, /data: first/);
  } finally { ac.abort(); server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
});

// ---- FIX 3: a content-encoding'd response is passed through UNSCANNED with a warning (not acted on) --------------
test("express block: a content-encoding:gzip response is passed through unscanned, warns (not_scannable + onError)", async () => {
  const events = []; const errs = [];
  const g = createLiveGuard({ mode: "block", onEvent: (e) => events.push(e), onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK, rows: 9999 }), { level: 0 });   // level 0 = stored: MARK is raw in the bytes
  const server = serve(g, (req, res) => { res.setHeader("content-type", "application/json"); res.setHeader("content-encoding", "gzip"); res.end(gz); });
  const r = await hit(server);
  assert.equal(r.status, 200, "a compressed body is NOT scanned/blocked (fail-open), even though the raw marker sits in its bytes");
  assert.match(r.text, /CANARY/, "the original (decoded) body is delivered");
  assert.ok(events.some((e) => e.action === "not_scannable"), "a not_scannable event is recorded");
  assert.ok(!events.some((e) => e.action === "blocked"), "and nothing is blocked");
  assert.ok(errs.some((e) => /not scanned|compress/i.test(String(e && e.message))), "onError warns the operator about the mounting");
});

test("express observe: a content-encoding:gzip response is passed through and warned (not_scannable), not recorded as observed", async () => {
  const events = []; const errs = [];
  const g = createLiveGuard({ mode: "observe", onEvent: (e) => events.push(e), onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK }), { level: 0 });
  const server = serve(g, (req, res) => { res.setHeader("content-type", "application/json"); res.setHeader("content-encoding", "gzip"); res.end(gz); });
  const r = await hit(server);
  assert.equal(r.status, 200);
  assert.ok(events.some((e) => e.action === "not_scannable"), "a not_scannable event is recorded");
  assert.ok(!events.some((e) => e.action === "observed"), "the compressed body is not falsely recorded as an observed marker");
  assert.ok(errs.length >= 1, "onError warned");
});

test("express block: a content-encoding declared via writeHead (not setHeader) is detected -> passed through unscanned", async () => {
  const events = []; const errs = [];
  const g = createLiveGuard({ mode: "block", onEvent: (e) => events.push(e), onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK }), { level: 0 });
  const server = serve(g, (req, res) => { res.writeHead(200, { "Content-Type": "application/json", "Content-Encoding": "gzip" }); res.end(gz); });
  const r = await hit(server);
  assert.equal(r.status, 200, "the writeHead-declared encoding is seen (getHeader would miss it), so the body is not scanned");
  assert.match(r.text, /CANARY/);
  assert.ok(events.some((e) => e.action === "not_scannable"));
  assert.ok(!events.some((e) => e.action === "blocked"));
  assert.ok(errs.length >= 1);
});

test("express observe: a content-encoding declared via writeHead is detected -> warned, not recorded as observed", async () => {
  const events = []; const errs = [];
  const g = createLiveGuard({ mode: "observe", onEvent: (e) => events.push(e), onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK }), { level: 0 });
  const server = serve(g, (req, res) => { res.writeHead(200, { "Content-Type": "application/json", "Content-Encoding": "gzip" }); res.end(gz); });
  const r = await hit(server);
  assert.equal(r.status, 200);
  assert.ok(events.some((e) => e.action === "not_scannable"));
  assert.ok(!events.some((e) => e.action === "observed"));
  assert.ok(errs.length >= 1);
});

test("worker block: a body that merely starts with the gzip magic cannot switch the scan off (always scanned as read)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK }), { level: 0 });   // gzip magic 1f 8b first, MARK raw inside
  const fetchFn = g.worker(async () => new Response(gz, { status: 200, headers: { "content-encoding": "gzip" } }));
  const tasks = [];
  const res = await fetchFn(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 403, "a gzip-magic prefix is not a skip: the raw marker in the bytes is seen and refused");
  await Promise.allSettled(tasks);
  assert.ok(events.some((e) => e.action === "blocked"));
  assert.ok(!events.some((e) => e.action === "not_scannable"), "no encoding skip exists in the Worker path");
});

test("worker block: a genuinely compressed body (no plaintext marker) is delivered intact (fail-open, inherent limit)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const gz = zlib.gzipSync(JSON.stringify({ apiKey: MARK, pad: "x".repeat(200) }), { level: 9 });
  assert.ok(!Buffer.from(gz).includes(MARK), "precondition: the marker is not visible in the compressed bytes");
  const fetchFn = g.worker(async () => new Response(gz, { status: 200, headers: { "content-encoding": "gzip" } }));
  const tasks = [];
  const res = await fetchFn(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 200);
  const out = new Uint8Array(await res.arrayBuffer());
  assert.equal(out[0], 0x1f); assert.equal(out[1], 0x8b, "the original gzip bytes are delivered intact");
  await Promise.allSettled(tasks);
  assert.ok(!events.some((e) => e.action === "blocked" || e.action === "not_scannable"));
});

// ---- FIX 4: a never-closing non-SSE stream must not hang the Worker (time-bounded scan, fail-open) ---------------
test("worker block: a slow/never-ending non-SSE stream still returns promptly (does not hang)", { timeout: 15000 }, async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });   // default maxScan 64KB
  const enc = new TextEncoder();
  const fetchFn = g.worker(async () => new Response(new ReadableStream({
    start(c) { c.enqueue(enc.encode("data chunk (small, stream never closes) ")); },   // one small chunk, then open forever
  }), { status: 200, headers: { "content-type": "application/json" } }));
  const t0 = Date.now();
  const res = await fetchFn(wreq(), {}, { waitUntil: () => {} });
  const dt = Date.now() - t0;
  assert.equal(res.status, 200, "fail-open: a stream that never closes is delivered, not held");
  assert.ok(dt < 6000, `the response returns promptly on a hung stream (took ${dt}ms, must be well under the 15s test timeout)`);
  const reader = res.body.getReader();
  const { value } = await reader.read();
  assert.ok(value && value.byteLength > 0, "the original stream is still readable after the scan gives up");
  await reader.cancel();
});

// ---- scan TIMEOUT: fail-open by default, but never silent; onTimeout: "closed" refuses ------------------------------
const TIMEOUT_KEYS = [...EVENT_KEYS, "bytesScanned", "limit", "reason", "timeoutMs"].sort();
const hungStream = (first = "data chunk (small, stream never closes) ") => new Response(new ReadableStream({
  start(c) { c.enqueue(new TextEncoder().encode(first)); },   // one small chunk, then open forever
}), { status: 200, headers: { "content-type": "application/json" } });

test("worker block, onTimeout default (open): EVERY timeout emits a scan_timeout event and the response passes through", { timeout: 15000 }, async () => {
  const events = [], errors = [];
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] }, onEvent: (e) => events.push(e), onError: (e) => errors.push(e) });
  const fetchFn = g.worker(async () => hungStream());
  for (let i = 0; i < 2; i++) {
    const tasks = [];
    const res = await fetchFn(wreq("/poll?secret=1"), {}, { waitUntil: (p) => tasks.push(p) });
    await Promise.allSettled(tasks);
    assert.equal(res.status, 200, "fail-open: delivered");
    const r = res.body.getReader(); const { value } = await r.read(); assert.ok(value && value.byteLength > 0); await r.cancel();
  }
  assert.equal(events.length, 2, "one event per timeout, not once per guard");
  const ev = events[0];
  assert.deepEqual(Object.keys(ev).sort(), TIMEOUT_KEYS);
  assert.equal(ev.type, "response_tripwire");
  assert.equal(ev.action, "not_scannable");
  assert.equal(ev.reason, "scan_timeout");
  assert.equal(ev.ref, null);
  assert.equal(ev.bytesScanned, 40);
  assert.equal(ev.limit, 65536);
  assert.equal(ev.timeoutMs, 1000);
  assert.equal(ev.path, "/poll");
  assert.equal(errors.length, 1, "onError warned once per guard, not per request");
});

test("worker observe: a scan timeout is recorded (not_scannable, scan_timeout) and never blocks, even with onTimeout closed", { timeout: 15000 }, async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", responseTripwire: { markers: [MARK], onTimeout: "closed" }, onEvent: (e) => events.push(e), onError: () => {} });
  const tasks = [];
  const res = await g.worker(async () => hungStream())(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 200);
  await Promise.allSettled(tasks);
  assert.equal(events.length, 1);
  assert.equal(events[0].action, "not_scannable");
  assert.equal(events[0].reason, "scan_timeout");
  await res.body.cancel();
});

test("worker block, onTimeout closed: a timeout refuses the response (403) and emits a blocked scan_timeout event", { timeout: 15000 }, async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], onTimeout: "closed" }, onEvent: (e) => events.push(e), onError: () => {} });
  const tasks = [];
  const t0 = Date.now();
  const res = await g.worker(async () => hungStream())(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.ok(Date.now() - t0 < 6000, "still returns promptly");
  assert.equal(res.status, 403);
  assert.equal(await res.text(), "Forbidden");
  await Promise.allSettled(tasks);
  assert.equal(events.length, 1);
  assert.equal(events[0].action, "blocked");
  assert.equal(events[0].reason, "scan_timeout");
  assert.equal(events[0].ref, null);
});

test("worker block, onTimeout closed: a response that completes in time is unaffected (no marker -> delivered, no event)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], onTimeout: "closed" }, onEvent: (e) => events.push(e) });
  const res = await g.worker(async () => jsonResp({ ok: true }))(wreq(), {}, { waitUntil: () => {} });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });
  assert.equal(events.length, 0);
});

test("onTimeout: 'open' / 'closed' / absent accepted; any other value throws at create time", () => {
  for (const v of ["open", "closed", undefined, null]) assert.doesNotThrow(() => createLiveGuard({ responseTripwire: { markers: [MARK], onTimeout: v } }));
  for (const v of ["Closed", "fail-closed", true, 1, {}]) assert.throws(() => createLiveGuard({ responseTripwire: { markers: [MARK], onTimeout: v } }), /onTimeout must be "open" or "closed"/);
});

test("feeds: a scan_timeout event is never rendered as a marker leak (info when delivered, low when refused)", async () => {
  const { feedSeverity, describeFeedEvent } = await import("../feeds.js");
  const base = { type: "response_tripwire", ruleId: null, ref: null, reason: "scan_timeout", bytesScanned: 40, limit: 65536, timeoutMs: 1000, method: "GET", path: "/poll", timestamp: 1 };
  assert.equal(feedSeverity({ ...base, action: "not_scannable" }), "info");
  assert.equal(feedSeverity({ ...base, action: "blocked" }), "low");
  assert.match(describeFeedEvent({ ...base, action: "blocked" }), /timed out \(onTimeout: closed\): only the first 40 of 65536 bytes were checked/);
  assert.match(describeFeedEvent({ ...base, action: "not_scannable" }), /only the first 40 of 65536 bytes were checked/);
  for (const action of ["blocked", "not_scannable"]) {
    assert.doesNotMatch(describeFeedEvent({ ...base, action }), /planted marker/);
    assert.doesNotMatch(describeFeedEvent({ ...base, action }), /no marker was seen/);
  }
});

// ---- scan TIMEOUT with a marker ALREADY in the buffered bytes: a normal hit, never a scan_timeout ------------------
test("worker block: timeout with a marker in the buffered part -> normal hit (403, blocked, no scan_timeout), even onTimeout open", { timeout: 15000 }, async () => {
  for (const onTimeout of ["open", "closed"]) {
    const events = [];
    const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK], onTimeout }, onEvent: (e) => events.push(e), onError: () => {} });
    const tasks = [];
    const res = await g.worker(async () => hungStream(`{"dump":"${MARK}",`))(wreq("/dump"), {}, { waitUntil: (p) => tasks.push(p) });
    assert.equal(res.status, 403, `onTimeout ${onTimeout}: refused as a hit`);
    assert.equal(await res.text(), "Forbidden");
    await Promise.allSettled(tasks);
    assert.equal(events.length, 1);
    assert.equal(events[0].type, "response_tripwire");
    assert.equal(events[0].action, "blocked");
    assert.equal(events[0].reason, undefined, "a hit is never reported as scan_timeout");
    assert.equal(events[0].ref, "1");
  }
});

test("worker observe: timeout with a marker in the buffered part -> observed hit (delivered, no scan_timeout)", { timeout: 15000 }, async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", responseTripwire: { markers: [MARK] }, onEvent: (e) => events.push(e), onError: () => {} });
  const tasks = [];
  const res = await g.worker(async () => hungStream(`{"dump":"${MARK}",`))(wreq("/dump"), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 200, "observe never blocks");
  await Promise.allSettled(tasks);
  assert.equal(events.length, 1);
  assert.equal(events[0].action, "observed");
  assert.equal(events[0].reason, undefined);
  await res.body.cancel();
});

// ---- NEVER SILENT (parity with the ports' expectStrict) ---------------------------------------------------------------
const settle = () => new Promise((r) => setTimeout(r, 10));
const trips = (events) => events.filter((e) => e.type === "response_tripwire");
/** a raw node:http client (fetch adds its own Accept-Encoding, e.g. identity beside a Range, and decodes gzip) */
async function rawHit(server, headers = {}) {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await new Promise((resolve, reject) => {
      const rq = http.request({ host: "127.0.0.1", port: server.address().port, path: "/", headers: { ...headers, connection: "close" } }, (res) => {
        const parts = []; res.on("data", (d) => parts.push(d)); res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(parts) }));
      });
      rq.on("error", reject); rq.end();
    });
  } finally { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
}

test("express block: EVERY content-encoded response gets a not_scannable event (reason encoding); onError warns once", async () => {
  const events = [], errs = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), onError: (e) => errs.push(e), responseTripwire: { markers: [MARK] } });
  for (let i = 0; i < 2; i++) {
    const r = await rawHit(serve(g, (req, res) => { res.setHeader("content-encoding", "gzip"); res.end(zlib.gzipSync(`plaintext ${MARK}`)); }));
    assert.equal(r.status, 200);
  }
  await settle();
  assert.deepEqual(trips(events).map((e) => [e.action, e.reason, e.ref]), [["not_scannable", "encoding", null], ["not_scannable", "encoding", null]]);
  assert.equal(errs.filter((e) => /encoded/.test(String(e.message))).length, 1, "the operator warning is once per guard");
});

test("express block: a flushHeaders() after a marker was written refuses (scans what is held first)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await hit(serve(g, (req, res) => { res.setHeader("x-secret", "1"); res.write(`dump ${MARK}`); res.flushHeaders(); res.write(" more"); res.end(); }));
  await settle();
  assert.equal(r.status, 403);
  assert.equal(r.text, "Forbidden");
  assert.deepEqual(trips(events).map((e) => e.action), ["blocked"]);
});

test("express block: a clean flush goes live, a marker written after it is delivered AND recorded as observed", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await hit(serve(g, (req, res) => { res.write("clean head "); res.flushHeaders(); res.end(MARK); }));
  await settle();
  assert.equal(r.status, 200);
  assert.equal(r.text, `clean head ${MARK}`);
  assert.deepEqual(trips(events).map((e) => [e.action, e.ref]), [["observed", "1"]]);
});

test("express block: an SSE response streams live and a delivered marker is recorded as observed", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await hit(serve(g, (req, res) => { res.setHeader("content-type", "text/event-stream"); res.write("data: hi\n\n"); res.end(`data: ${MARK}\n\n`); }));
  await settle();
  assert.equal(r.status, 200);
  assert.match(r.text, /CANARY/);
  assert.deepEqual(trips(events).map((e) => e.action), ["observed"]);
});

test("express block: the app sees no Range / If-Range / Accept-Charset, no charset in Accept, Accept-Encoding identity; an outer middleware sees the originals at writeHead", async () => {
  const g = createLiveGuard({ mode: "block", hints: false, responseTripwire: { markers: [MARK] } });
  const mw = g.express();
  let seen = null, outerAtHead = null, after = null;
  const server = http.createServer((req, res) => {
    // an OUTER middleware (like compression()) deciding at writeHead time
    const ow = res.writeHead;
    res.writeHead = function (...a) { outerAtHead = req.headers["accept-encoding"]; return ow.apply(res, a); };
    res.on("finish", () => { after = { ...req.headers }; });
    mw(req, res, () => { seen = { ...req.headers }; res.end("ok"); });
  });
  const r = await rawHit(server, { range: "bytes=0-3", "if-range": "\"e1\"", "accept-charset": "utf-16", accept: "text/html;charset=utf-16, */*", "accept-encoding": "gzip, br" });
  await settle();
  assert.equal(r.status, 200);
  assert.equal(seen.range, undefined);
  assert.equal(seen["if-range"], undefined);
  assert.equal(seen["accept-charset"], undefined);
  assert.equal(seen.accept, "text/html, */*");
  assert.equal(seen["accept-encoding"], "identity");
  assert.equal(outerAtHead, "gzip, br", "restored before the head leaves the guard");
  assert.equal(after.range, "bytes=0-3");
  assert.equal(after["accept-charset"], "utf-16");
});

test("express observe: the request is never changed", async () => {
  const g = createLiveGuard({ mode: "observe", hints: false, responseTripwire: { markers: [MARK] } });
  let seen = null;
  await rawHit(serve(g, (req, res) => { seen = { ...req.headers }; res.end("ok"); }), { range: "bytes=0-3", "accept-encoding": "gzip" });
  assert.equal(seen.range, "bytes=0-3");
  assert.equal(seen["accept-encoding"], "gzip");
});

test("express: a clean 206 partial response is delivered with a not_scannable event (reason partial); a marker in it is refused", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r1 = await hit(serve(g, (req, res) => { res.statusCode = 206; res.setHeader("content-range", "bytes 0-9/100"); res.end("0123456789"); }));
  const r2 = await hit(serve(g, (req, res) => { res.statusCode = 206; res.setHeader("content-range", "bytes 0-16/100"); res.end(MARK); }));
  await settle();
  assert.equal(r1.status, 206);
  assert.equal(r2.status, 403);
  assert.deepEqual(trips(events).map((e) => [e.action, e.reason]), [["not_scannable", "partial"], ["blocked", undefined]]);
});

test("express: a body in its declared charset is scanned in it (UTF-16); an undecodable charset is not_scannable when clean", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r1 = await hit(serve(g, (req, res) => { res.setHeader("content-type", "text/plain; charset=utf-16le"); res.end(Buffer.from(`k=${MARK}`, "utf16le")); }));
  const be = Buffer.from(`k=${MARK}`, "utf16le").swap16();
  const r2 = await hit(serve(g, (req, res) => { res.setHeader("content-type", "text/plain; charset=utf-16"); res.end(be); }));
  const r3 = await hit(serve(g, (req, res) => { res.setHeader("content-type", "text/plain; charset=x-no-such"); res.end("clean"); }));
  await settle();
  assert.equal(r1.status, 403, "UTF-16LE marker refused");
  assert.equal(r2.status, 403, "BOM-less big-endian UTF-16 marker refused");
  assert.equal(r3.status, 200);
  assert.deepEqual(trips(events).map((e) => [e.action, e.reason]), [["blocked", undefined], ["blocked", undefined], ["not_scannable", "charset"]]);
});

test("express observe: records at a full maxScan window, and on close when the app never ends (no skip on disconnect)", { timeout: 10000 }, async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK], maxScan: 256 } });
  for (const body of [MARK + "y".repeat(300), MARK]) {
    const server = serve(g, (req, res) => { res.write(body); /* never ends */ });
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
    const ac = new AbortController();
    try {
      const res = await fetch(`http://127.0.0.1:${server.address().port}/`, { signal: ac.signal, headers: { connection: "close" } });
      await res.body.getReader().read();
    } finally { ac.abort(); server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
    await settle();
  }
  assert.deepEqual(trips(events).map((e) => e.action), ["observed", "observed"]);
});

test("worker block: the handler gets a Request without Range / If-Range / Accept-Charset and with Accept-Encoding identity", async () => {
  const g = createLiveGuard({ mode: "block", hints: false, responseTripwire: { markers: [MARK] } });
  let seen = null;
  const fetchFn = g.worker(async (req) => { seen = req.headers; return new Response("ok"); });
  const req = new Request("https://app.example/x", { headers: { "cf-connecting-ip": "203.0.113.2", range: "bytes=0-3", "if-range": "x", "accept-charset": "utf-16", accept: "text/html; charset=utf-16", "accept-encoding": "gzip" } });
  const res = await fetchFn(req, {}, { waitUntil: () => {} });
  assert.equal(res.status, 200);
  assert.equal(seen.get("range"), null);
  assert.equal(seen.get("if-range"), null);
  assert.equal(seen.get("accept-charset"), null);
  assert.equal(seen.get("accept"), "text/html");
  assert.equal(seen.get("accept-encoding"), "identity");
});

test("worker block: an SSE is returned live and a delivered marker is recorded as observed; a clean 206 and an undecodable charset are not_scannable; UTF-16 is scanned", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const run = async (resp) => { const tasks = []; const r = await g.worker(async () => resp)(wreq(), {}, { waitUntil: (p) => tasks.push(p) }); const text = await r.text(); await Promise.allSettled(tasks); return { status: r.status, text }; };
  const sse = await run(new Response(`data: ${MARK}\n\n`, { headers: { "content-type": "text/event-stream" } }));
  assert.equal(sse.status, 200);
  assert.match(sse.text, /CANARY/);
  const part = await run(new Response("0123456789", { status: 206, headers: { "content-range": "bytes 0-9/100" } }));
  assert.equal(part.status, 206);
  const bad = await run(new Response("clean", { headers: { "content-type": "text/plain; charset=x-no-such" } }));
  assert.equal(bad.status, 200);
  const u16 = await run(new Response(Buffer.from(`k=${MARK}`, "utf16le"), { headers: { "content-type": "text/plain; charset=utf-16le" } }));
  assert.equal(u16.status, 403);
  assert.deepEqual(trips(events).map((e) => [e.action, e.reason]), [["observed", undefined], ["not_scannable", "partial"], ["not_scannable", "charset"], ["blocked", undefined]]);
});

// ---- XD-JS2: an OUTER middleware that changes the shared res (the README's compression()-outside setup) ---------------
/** mount guard.express() INSIDE an outer middleware that sets Content-Encoding: gzip in its writeHead wrapper, the way
 *  compression() decides at head time (installed BEFORE the guard wraps res, so it runs after the guard's wrapper). */
function serveOuterGzip(guard, appHandler) {
  const mw = guard.express();
  return http.createServer((req, res) => {
    const ow = res.writeHead;
    res.writeHead = function (...a) { if (!res.getHeader("content-encoding")) res.setHeader("content-encoding", "gzip"); return ow.apply(res, a); };
    mw(req, res, (err) => { if (err) { res.statusCode = 500; res.end("mw-err"); return; } appHandler(req, res); });
  });
}

test("outer gzip middleware: observe write('head ') + end(MARK) is scanned -> observed (not flagged encoding)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "observe", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await rawHit(serveOuterGzip(g, (req, res) => { res.write("head "); res.end(MARK); }));
  await settle();
  assert.equal(r.status, 200);
  assert.deepEqual(trips(events).map((e) => e.action), ["observed"]);
});

test("outer gzip middleware: block write('clean ') + flushHeaders() + end(MARK) is scanned -> observed (not flagged encoding)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await rawHit(serveOuterGzip(g, (req, res) => { res.write("clean "); res.flushHeaders(); res.end(MARK); }));
  await settle();
  assert.equal(r.status, 200);
  assert.deepEqual(trips(events).map((e) => e.action), ["observed"]);
});

test("outer gzip middleware: an APP-set content-encoding is still not_scannable (block and observe)", async () => {
  for (const mode of ["block", "observe"]) {
    const events = [];
    const g = createLiveGuard({ mode, hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
    const r = await rawHit(serveOuterGzip(g, (req, res) => { res.setHeader("content-encoding", "gzip"); res.end(zlib.gzipSync(`plaintext ${MARK}`)); }));
    await settle();
    assert.equal(r.status, 200, mode);
    assert.deepEqual(trips(events).map((e) => [e.action, e.reason]), [["not_scannable", "encoding"]], mode);
  }
});

test("block: a header declared only via writeHead is still read after the response went live (charset after a flush)", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await rawHit(serve(g, (req, res) => { res.writeHead(200, { "content-type": "text/plain; charset=x-no-such" }); res.flushHeaders(); res.end("clean"); }));
  await settle();
  assert.equal(r.status, 200);
  assert.deepEqual(trips(events).map((e) => [e.action, e.reason]), [["not_scannable", "charset"]]);
});

test("block: a marker in a response whose headers were already sent (by an outer layer) is delivered and recorded as observed", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const mw = g.express();
  const server = http.createServer((req, res) => {
    http.ServerResponse.prototype.writeHead.call(res, 200); res.flushHeaders();   // the head is on the wire before the guard
    mw(req, res, () => res.end(`dump ${MARK}`));
  });
  const r = await rawHit(server);
  await settle();
  assert.equal(r.status, 200);
  assert.match(r.body.toString(), /CANARY/);
  assert.deepEqual(trips(events).map((e) => e.action), ["observed"]);
});

test("block: charset parameters are removed from Accept by parsing (quoted-string aware); a leftover 'charset' falls back to */*", async () => {
  const cases = [
    ["text/html;charset=utf-16, */*", "text/html, */*"],
    ["text/html; foo=\"a,b;c\"; charset=utf-16, application/json;q=0.9", "text/html;foo=\"a,b;c\", application/json;q=0.9"],
    ["text/plain; CHARSET = x, */*", "text/plain, */*"],
    ["text/html;charcharset=xset=utf-16", "*/*"],                    // reassembly attempt: never left half-stripped
    ["text/html; foo=\"x\\\"; charset=utf-16\"", "*/*"],               // a charset hidden inside a quoted value
    ["text/html; charset", "text/html"],
  ];
  const g = createLiveGuard({ mode: "block", hints: false, responseTripwire: { markers: [MARK] } });
  for (const [accept, want] of cases) {
    let seen = null;
    await rawHit(serve(g, (req, res) => { seen = req.headers.accept; res.end("ok"); }), { accept });
    assert.equal(seen, want, `express: ${accept}`);
    let wseen = null;
    const fetchFn = g.worker(async (req) => { wseen = req.headers.get("accept"); return new Response("ok"); });
    await fetchFn(new Request("https://app.example/x", { headers: { "cf-connecting-ip": "203.0.113.2", accept } }), {}, { waitUntil: () => {} });
    assert.equal(wseen, want, `worker: ${accept}`);
  }
});

test("express block: a non-ASCII marker is found in a Latin-1 and a Shift_JIS body (Node's TextDecoder)", async () => {
  const L1 = "CANARY_café_7f3a9b", SJ = "CANARY_日本語_7f3a9b";
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [L1, SJ] } });
  const sjBytes = Buffer.from(new Uint8Array([...Buffer.from("k=CANARY_"), 0x93, 0xfa, 0x96, 0x7b, 0x8c, 0xea, ...Buffer.from("_7f3a9b")]));
  assert.equal(new TextDecoder("shift_jis").decode(sjBytes), `k=${SJ}`, "fixture is Shift_JIS");
  const r1 = await rawHit(serve(g, (req, res) => { res.setHeader("content-type", "text/plain; charset=iso-8859-1"); res.end(Buffer.from(`k=${L1}`, "latin1")); }));
  const r2 = await rawHit(serve(g, (req, res) => { res.setHeader("content-type", "text/plain; charset=Shift_JIS"); res.end(sjBytes); }));
  await settle();
  assert.equal(r1.status, 403, "Latin-1 marker refused");
  assert.equal(r2.status, 403, "Shift_JIS marker refused");
  assert.deepEqual(trips(events).map((e) => e.action), ["blocked", "blocked"]);
});

// ---- review fix round (RF-1): BOM sniff, offloaded responses, writeHead after the head left ------------------------
const bom16le = (s) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);
const bom32be = (s) => Buffer.concat([Buffer.from([0x00, 0x00, 0xfe, 0xff]), ...[...s].map((ch) => { const b = Buffer.alloc(4); b.writeUInt32BE(ch.codePointAt(0)); return b; })]);
/** a real server whose app sets `headers` and ends with `body`; returns the response and the tripwire events */
async function tripRun(mode, headers, body) {
  const events = [];
  const g = createLiveGuard({ mode, hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await hit(serve(g, (req, res) => { for (const [k, v] of Object.entries(headers)) res.setHeader(k, v); res.end(body); }));
  await new Promise((s) => setTimeout(s, 5));
  return { r, events: events.filter((e) => e.type === "response_tripwire") };
}

test("express block: a UTF-16 BOM body labelled charset=utf-8, or with no charset, is read in UTF-16 -> 403", async () => {
  for (const ct of ["text/html; charset=utf-8", "text/html", undefined]) {
    const { r, events } = await tripRun("block", ct ? { "content-type": ct } : {}, bom16le(`<p>${MARK}</p>`));
    assert.equal(r.status, 403, String(ct));
    assert.deepEqual(events.map((e) => e.action), ["blocked"]);
  }
  const u32 = await tripRun("block", { "content-type": "text/plain; charset=utf-8" }, bom32be(`k=${MARK}`));
  assert.equal(u32.r.status, 403, "UTF-32BE BOM");
});

test("express block: a clean UTF-16 BOM body labelled utf-8 is delivered with no event (the sniff never flags)", async () => {
  const { r, events } = await tripRun("block", { "content-type": "text/html; charset=utf-8" }, bom16le("nothing to see here"));
  assert.equal(r.status, 200);
  assert.deepEqual(events, []);
});

test("worker block: a UTF-16 BOM body labelled charset=utf-8 -> 403", async () => {
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const fetchFn = g.worker(async () => new Response(bom16le(`<p>${MARK}</p>`), { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }));
  const tasks = [];
  const res = await fetchFn(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
  assert.equal(res.status, 403);
  await Promise.allSettled(tasks);
});

test("express: an offloaded response (X-Accel-Redirect / X-Sendfile / ...) gets ONE not_scannable event, reason offload", async () => {
  for (const [mode, h] of [["block", "x-accel-redirect"], ["block", "x-sendfile"], ["observe", "x-litespeed-location"], ["observe", "x-lighttpd-send-file"]]) {
    const { r, events } = await tripRun(mode, { [h]: "/protected/report.csv" }, "");
    assert.equal(r.status, 200, `${mode} ${h}`);
    assert.deepEqual(events.map((e) => [e.action, e.reason, e.ref]), [["not_scannable", "offload", null]], `${mode} ${h}`);
    assert.doesNotMatch(JSON.stringify(events), /protected|report/, "the event never carries the header value");
  }
  // an empty header value is not an offload
  const none = await tripRun("block", { "x-accel-redirect": "" }, "plain body");
  assert.deepEqual(none.events, []);
});

test("express block: an offloaded response whose own body carries a marker is refused (no offload event)", async () => {
  const { r, events } = await tripRun("block", { "x-accel-redirect": "/files/a" }, `x ${MARK}`);
  assert.equal(r.status, 403);
  assert.deepEqual(events.map((e) => e.action), ["blocked"]);
});

test("express block: an offload header declared only through writeHead(...) is seen", async () => {
  const events = [];
  const g = createLiveGuard({ mode: "block", hints: false, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
  const r = await hit(serve(g, (req, res) => { res.writeHead(200, { "X-Sendfile": "/srv/a" }); res.end(); }));
  await new Promise((s) => setTimeout(s, 5));
  assert.equal(r.status, 200);
  assert.deepEqual(events.map((e) => e.reason), ["offload"]);
});

test("worker: an offloaded response gets a not_scannable offload event, body-less or not; a marker in its body is refused", async () => {
  for (const [mode, body] of [["block", null], ["block", "see file"], ["observe", null]]) {
    const events = [];
    const g = createLiveGuard({ mode, onEvent: (e) => events.push(e), responseTripwire: { markers: [MARK] } });
    const fetchFn = g.worker(async () => new Response(body, { status: 200, headers: { "x-accel-redirect": "/protected/a" } }));
    const tasks = [];
    const res = await fetchFn(wreq(), {}, { waitUntil: (p) => tasks.push(p) });
    await Promise.allSettled(tasks);
    assert.equal(res.status, 200, `${mode} ${body}`);
    assert.deepEqual(events.filter((e) => e.type === "response_tripwire").map((e) => [e.action, e.reason]), [["not_scannable", "offload"]], `${mode} ${body}`);
  }
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const fetchFn = g.worker(async () => new Response(`x ${MARK}`, { status: 200, headers: { "x-sendfile": "/srv/a" } }));
  const res = await fetchFn(wreq(), {}, { waitUntil: () => {} });
  assert.equal(res.status, 403);
});

test("worker: the shared offload cases (conformance/tripwire-cases.json) give the express() answers, in the same event order", async () => {
  const { readFileSync } = await import("node:fs");
  const doc = JSON.parse(readFileSync(new URL("../conformance/tripwire-cases.json", import.meta.url), "utf8"));
  const cases = doc.responses.filter((c) => (c.requires || []).includes("offload"));
  assert.ok(cases.some((c) => c.id === "observe-offload-hit"), "the observe-offload-hit case is in the shared file");
  const bytes = (ch) => (typeof ch === "string" ? Buffer.from(ch, "utf8") : ch.hex !== undefined ? Buffer.from(ch.hex, "hex") : Buffer.alloc(ch.pad, "x"));
  for (const c of cases) {
    if (c.flushAfter !== undefined) continue;   // a Worker has no explicit flush
    const events = [];
    const g = createLiveGuard({ mode: c.mode, hints: false, onEvent: (e) => events.push(e), responseTripwire: c.tripwire });
    const original = Buffer.concat(c.response.chunks.map(bytes));
    const fetchFn = g.worker(async () => new Response(original.length ? original : null, { status: c.response.status, headers: c.response.headers }));
    const tasks = [];
    const res = await fetchFn(new Request("https://app.example/export?token=SECRET", { headers: { "user-agent": "tripwire-conformance/1" } }), {}, { waitUntil: (p) => tasks.push(p) });
    const body = Buffer.from(await res.arrayBuffer());
    await Promise.allSettled(tasks);
    assert.equal(res.status, c.expect.status, c.id);
    assert.equal(body.equals(original) ? "original" : body.toString("utf8") === "Forbidden" ? "Forbidden" : "OTHER", c.expect.body, c.id);
    assert.deepEqual(events.filter((e) => e.type === "response_tripwire").map((e) => ({ action: e.action, ref: e.ref })), c.expect.events, c.id);
  }
});

test("express block: a writeHead after the head left throws ERR_HTTP_HEADERS_SENT like plain Node (while buffering the last one wins)", async () => {
  const seen = [];
  const g = createLiveGuard({ mode: "block", responseTripwire: { markers: [MARK] } });
  const appFor = (kind) => (req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    if (kind === "flush") res.flushHeaders();
    if (kind === "full") res.write("a".repeat(70_000));
    try { res.writeHead(500); seen.push([kind, "no throw", res.headersSent]); } catch (e) { seen.push([kind, e.code, res.headersSent]); }
    res.end("ok");
  };
  for (const kind of ["flush", "full"]) await hit(serve(g, appFor(kind)));
  assert.deepEqual(seen, [["flush", "ERR_HTTP_HEADERS_SENT", true], ["full", "ERR_HTTP_HEADERS_SENT", true]]);
  seen.length = 0;
  const r = await hit(serve(g, appFor("buffering")));
  assert.deepEqual(seen, [["buffering", "no throw", false]], "while block mode buffers, the head has not left: the last writeHead wins");
  assert.equal(r.status, 500);
});

test("conformance/tripwire-cases.json matches what the guard answers (gen-tripwire-cases.mjs --check)", async () => {
  const { execFileSync } = await import("node:child_process");
  const out = execFileSync(process.execPath, [new URL("../conformance/test/gen-tripwire-cases.mjs", import.meta.url).pathname, "--check"], { encoding: "utf8" });
  assert.match(out, /matches the guard/);
});
