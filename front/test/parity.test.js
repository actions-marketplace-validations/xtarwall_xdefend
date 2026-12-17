// Parity table: the same requests through every front-door adapter, each with its DEFAULT options in block mode, must
// get the same answer. A row that cannot apply to an adapter says why (never silently left out).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createProxy } from "../proxy/proxy.js";
import { createOriginForwarder, withXDefend as lambdaWrap, createEdgeHandler } from "../aws-lambda/index.js";
import { createOriginWorker } from "../cloudflare/worker.js";
import { withXDefend as gcp } from "../gcp/index.js";
import { withXDefend as azure } from "../azure/index.js";
import { httpV2, cloudfront } from "./fixtures/aws-events.js";

const closers = [];
after(async () => { for (const c of closers) await c(); });

const SSRF = JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" });
const JSONT = { "content-type": "application/json" };
const MP = "--XX\r\nContent-Disposition: form-data; name=\"url\"\r\n\r\nhttp://169.254.169.254/latest/meta-data/\r\n--XX--\r\n";
const CLIENT = { "x-forwarded-for": "6.6.6.6", "x-real-ip": "6.6.6.6", "true-client-ip": "6.6.6.6", "x-client-ip": "6.6.6.6", forwarded: "for=6.6.6.6;host=evil.example", "x-forwarded-host": "evil.example", "x-original-url": "/admin" };

const ROWS = [
  { id: "clean JSON", method: "POST", headers: JSONT, body: '{"a":1}', want: 200 },
  { id: "probe in JSON", method: "POST", headers: JSONT, body: SSRF, want: 403 },
  { id: "probe in UTF-16LE JSON (charset)", method: "POST", headers: { "content-type": "application/json; charset=utf-16le" }, body: Buffer.from(SSRF, "utf16le"), want: 403 },
  { id: "gzip label on a plain body", method: "POST", headers: { ...JSONT, "content-encoding": "gzip" }, body: SSRF, want: 415, na: { gcp: "the functions framework undoes Content-Encoding before the function (a false gzip label is its own 400)" } },
  { id: "probe, no Content-Type", method: "POST", headers: {}, body: SSRF, want: 403 },
  { id: "probe in a multipart field", method: "POST", headers: { "content-type": "multipart/form-data; boundary=XX" }, body: MP, want: 403 },
  { id: "probe in a GET body", method: "GET", headers: JSONT, body: SSRF, want: 403,
    na: { worker: "a fetch Request cannot carry a GET body (the Worker never forwards one)", "azure-v4": "Azure Functions v4 requests are fetch Requests: no GET body" } },
  { id: "UTF-8-only probe after 60 KB, windows-1252 declared", method: "POST", headers: { "content-type": "text/plain; charset=windows-1252" }, body: Buffer.concat([Buffer.alloc(60_000, 0x61), Buffer.from('{"u":"http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/"}', "utf8")]), want: 403 },
  { id: "windows-1252-only probe after 60 KB, windows-1252 declared", method: "POST", headers: { "content-type": "text/plain; charset=windows-1252" }, body: Buffer.concat([Buffer.alloc(60_000, 0x61), Buffer.from('{"u":"http://'), Buffer.from([0xb9]), Buffer.from('69.254.169.254/"}')]), want: 403 },
  { id: "70 KB body (past maxBody)", method: "POST", headers: JSONT, body: " ".repeat(70_000) + SSRF, want: 413 },
  { id: "unknown charset", method: "POST", headers: { "content-type": "application/json; charset=x-unknown" }, body: SSRF, want: 415, na: { gcp: "the functions framework decodes the charset (an unknown one is its own 415)" } },
  { id: "'..' segment in the path", method: "GET", path: "/x/..%2fadmin", headers: {}, want: 400, na: { "lambda-wrap": "withXDefend does not forward: your handler routes the path", gcp: "in-process wrapper: no forwarding", "azure-v4": "in-process wrapper: no forwarding", "azure-v3": "in-process wrapper: no forwarding", edge: "CloudFront forwards the path itself" } },
];

/** each driver: (row) => Promise<{ status, seen?: object }>; seen = the headers the origin / handler received */
async function drivers() {
  const up = { seen: [] };
  const srv = http.createServer((req, res) => { req.resume(); req.on("end", () => { up.seen.push(req.headers); res.end("ok"); }); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  closers.push(() => new Promise((r) => { srv.closeAllConnections(); srv.close(() => r()); }));
  const px = createProxy({ upstream: `http://127.0.0.1:${srv.address().port}`, mode: "block", log: false });
  await new Promise((r) => px.server.listen(0, "127.0.0.1", r));
  closers.push(() => px.close(50));
  const buf = (b) => (b === undefined ? undefined : Buffer.isBuffer(b) ? b : Buffer.from(b, "utf8"));
  const fake = () => { const calls = []; return { calls, f: async (u, i) => { calls.push(u instanceof Request ? Object.fromEntries(u.headers) : i.headers); return new Response("ok", { headers: { "content-type": "text/plain" } }); } }; };
  const res = () => ({ statusCode: 200, setHeader() {}, end() {} });

  const W = fake(), worker = createOriginWorker({ origin: "https://o.example", fetch: W.f, log: false });
  const L = fake(), fwd = createOriginForwarder({ upstream: "https://o.example", mode: "block", fetch: L.f, log: false });
  let lseen = null; const lw = lambdaWrap(async (e) => { lseen = e.headers; return { statusCode: 200, body: "ok" }; }, { mode: "block", log: false });
  const edge = createEdgeHandler({ mode: "block", log: false });
  let gseen = null; const g = gcp((req, r) => { gseen = req.headers; r.statusCode = 200; r.end("ok"); }, { mode: "block", log: false });
  let a4seen = null; const a4 = azure(async (r) => { a4seen = Object.fromEntries(r.headers); return { status: 200 }; }, { mode: "block", log: false });
  let a3seen = null; const a3 = azure(async (ctx, r) => { a3seen = r.headers; ctx.res = { status: 200 }; }, { mode: "block", log: false });
  const v2 = (row, extra = {}) => { const b = buf(row.body); return httpV2({ rawPath: row.path || "/x", requestContext: { http: { method: row.method, sourceIp: "203.0.113.20" } }, headers: { host: "h", ...row.headers, ...extra }, body: b ? b.toString("base64") : undefined, isBase64Encoded: !!b }); };

  return {
    proxy: (row, extra = {}) => new Promise((resolve, reject) => {
      const b = buf(row.body);
      const n = up.seen.length;
      const rq = http.request({ host: "127.0.0.1", port: px.server.address().port, method: row.method, path: row.path || "/x", headers: { ...row.headers, ...extra, ...(b ? { "content-length": b.length } : {}), connection: "close" }, agent: false },
        (r) => { r.resume(); r.on("end", () => resolve({ status: r.statusCode, seen: up.seen.length > n ? up.seen.at(-1) : null })); });
      rq.on("error", reject); rq.end(b);
    }),
    worker: async (row, extra = {}) => {
      const n = W.calls.length;
      const r = await worker.fetch(new Request("https://a.example" + (row.path || "/x"), { method: row.method, headers: { "cf-connecting-ip": "203.0.113.5", ...row.headers, ...extra }, body: buf(row.body) }), { XDEFEND_MODE: "block" }, {});
      return { status: r.status, seen: W.calls.length > n ? W.calls.at(-1) : null };
    },
    "lambda-forwarder": async (row, extra = {}) => { const n = L.calls.length; const r = await fwd(v2(row, extra)); return { status: r.statusCode, seen: L.calls.length > n ? L.calls.at(-1) : null }; },
    "lambda-wrap": async (row, extra = {}) => { lseen = null; const r = await lw(v2(row, extra)); return { status: r.statusCode, seen: lseen }; },
    edge: async (row, extra = {}) => {
      const b = buf(row.body);
      const headers = { host: [{ key: "Host", value: "d" }] };
      for (const [k, v] of Object.entries({ ...row.headers, ...extra, ...(b ? { "content-length": String(b.length) } : {}) })) headers[k] = [{ key: k, value: v }];
      const out = await edge(cloudfront({ method: row.method, uri: row.path || "/x", querystring: "", headers, ...(b ? { body: { data: b.toString("base64"), encoding: "base64", inputTruncated: false } } : {}) }));
      if (out.uri) return { status: 200, seen: Object.fromEntries(Object.entries(out.headers).map(([k, l]) => [k, l[0].value])) };
      return { status: Number(out.status) };
    },
    gcp: async (row, extra = {}) => {
      gseen = null; const r = res(); const b = buf(row.body);
      await g({ method: row.method, url: row.path || "/x", headers: { ...row.headers, ...extra, "x-forwarded-for": [extra["x-forwarded-for"], "203.0.113.50"].filter(Boolean).join(", ") }, rawBody: b, body: undefined }, r);
      return { status: r.statusCode, seen: gseen };
    },
    "azure-v4": async (row, extra = {}) => {
      a4seen = null;
      const r = await a4(new Request("https://fn.example/api" + (row.path || "/x"), { method: row.method, headers: { ...row.headers, ...extra, "x-forwarded-for": [extra["x-forwarded-for"], "203.0.113.60:1"].filter(Boolean).join(", ") }, body: buf(row.body) }), {});
      return { status: r.status, seen: a4seen };
    },
    "azure-v3": async (row, extra = {}) => {
      a3seen = null; const ctx = {};
      await a3(ctx, { method: row.method, url: "https://fn.example/api" + (row.path || "/x"), headers: { ...row.headers, ...extra, "x-forwarded-for": [extra["x-forwarded-for"], "203.0.113.61:1"].filter(Boolean).join(", ") }, rawBody: buf(row.body) });
      return { status: ctx.res?.status ?? 200, seen: a3seen };
    },
  };
}

test("parity: every adapter, default options, block mode, gives the same answer to the same request", async () => {
  const d = await drivers();
  const table = [];
  for (const row of ROWS) {
    for (const [name, run] of Object.entries(d)) {
      if (row.na?.[name]) { table.push(`${row.id} | ${name} | n/a: ${row.na[name]}`); continue; }
      const { status } = await run(row);
      table.push(`${row.id} | ${name} | ${status}`);
      assert.equal(status, row.want, `${row.id} through ${name}: got ${status}, want ${row.want}`);
    }
  }
  assert.ok(table.length === ROWS.length * Object.keys(d).length);
});

test("parity: client forwarding headers never reach the origin or the handler, in any adapter", async () => {
  const d = await drivers();
  // the edge handler cannot change X-Forwarded-For / X-Real-IP (CloudFront; documented): those two are checked elsewhere
  const edgeExempt = new Set(["x-forwarded-for", "x-real-ip"]);
  for (const [name, run] of Object.entries(d)) {
    const { status, seen } = await run({ method: "GET", headers: {} }, CLIENT);
    assert.equal(status, 200, name);
    assert.ok(seen, `${name}: the request reached the origin / handler`);
    const lower = Object.fromEntries(Object.entries(seen).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join(", ") : String(v)]));
    for (const [k, v] of Object.entries(CLIENT)) {
      if (name === "edge" && edgeExempt.has(k)) continue;
      assert.ok(!(lower[k] ?? "").includes(v === "/admin" ? "/admin" : v.includes("evil") ? "evil" : v), `${name}: client ${k} leaked: ${lower[k]}`);
    }
    if (name !== "edge") assert.ok(lower["x-forwarded-for"] && !lower["x-forwarded-for"].includes("6.6.6.6"), `${name}: X-Forwarded-For rebuilt (${lower["x-forwarded-for"]})`);
  }
});
