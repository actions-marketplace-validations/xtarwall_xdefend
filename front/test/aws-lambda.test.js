// front/aws-lambda: withXDefend, the origin forwarder and the CloudFront edge handler, on fixture events. A fake fetch
// stands in for the network; no AWS account is used.
import { test } from "node:test";
import assert from "node:assert/strict";
import { withXDefend, createOriginForwarder, createEdgeHandler, eventInfo, eventKind } from "../aws-lambda/index.js";
import { restV1, httpV2, alb, cloudfront } from "./fixtures/aws-events.js";

const ok = async () => ({ statusCode: 200, body: "handler ran" });

test("event shapes: REST v1, HTTP API v2, ALB are told apart and read (method, path, query, client IP)", () => {
  assert.equal(eventKind(restV1()), "v1");
  assert.equal(eventKind(httpV2()), "v2");
  assert.equal(eventKind(alb()), "alb");
  assert.equal(eventKind({}), null);
  // REST API hands the query DECODED: it is encoded again so the rules see what was sent
  const v1 = eventInfo(restV1({ multiValueQueryStringParameters: { id: ["1' OR '1'='1"], tag: ["a", "b"] } })).info;
  assert.equal(v1.url, "/my/path?id=1'%20OR%20'1'%3D'1&tag=a&tag=b");
  assert.equal(v1.ip, "203.0.113.10");
  assert.equal(v1.headers.host, "abc123.execute-api.us-east-1.amazonaws.com");
  const v2 = eventInfo(httpV2({ rawQueryString: "a=1&b=%27" })).info;
  assert.equal(v2.url, "/my/path?a=1&b=%27");
  assert.equal(v2.ip, "203.0.113.20");
  assert.equal(v2.headers.cookie, "session=abc");
  // ALB: the query as received; the client is the RIGHT-most X-Forwarded-For entry (the left one is client-written)
  const a = eventInfo(alb({ queryStringParameters: { q: "%27x" }, headers: { ...alb().headers, "x-forwarded-for": "6.6.6.6, 203.0.113.31" } })).info;
  assert.equal(a.url, "/lambda?q=%27x");
  assert.equal(a.ip, "203.0.113.31");
});

test("withXDefend, block: a probe gets 403 in each event's own response shape and the handler never runs", async () => {
  let ran = 0;
  const h = withXDefend(async () => { ran++; return { statusCode: 200 }; }, { mode: "block", log: false });
  const r1 = await h(restV1({ path: "/.env" }), {});
  assert.deepEqual(r1, { statusCode: 403, headers: { "content-type": "text/plain" }, body: "Forbidden", isBase64Encoded: false });
  const r2 = await h(httpV2({ rawPath: "/.git/config" }), {});
  assert.equal(r2.statusCode, 403);
  const r3 = await h(alb({ path: "/.env" }), {});
  assert.equal(r3.statusCode, 403);
  assert.equal(r3.statusDescription, "403 Forbidden");
  assert.deepEqual(r3.headers, { "content-type": "text/plain" });
  const r4 = await h(alb({ path: "/.env", headers: undefined, multiValueHeaders: { "x-forwarded-for": ["203.0.113.32"] } }), {});
  assert.deepEqual(r4.multiValueHeaders, { "content-type": ["text/plain"] }, "a multi-value ALB target answers in multiValueHeaders");
  assert.equal(ran, 0);
  assert.deepEqual(await h(restV1(), {}), { statusCode: 200 });
  assert.equal(ran, 1);
});

test("withXDefend, observe (default): the handler runs and the match is logged; base64 JSON bodies are read", async () => {
  const logs = [];
  const h = withXDefend(ok, { log: (r) => logs.push(r) });
  assert.equal((await h(httpV2({ rawPath: "/.env" }), {})).body, "handler ran");
  assert.equal(logs[0].rule, "probe.secret-file");
  assert.equal(logs[0].ip, "203.0.113.20");
  const blocking = withXDefend(ok, { mode: "block", log: false });
  const body = Buffer.from(JSON.stringify({ url: "http://169.254.169.254/latest/meta-data/" })).toString("base64");
  const r = await blocking(httpV2({ requestContext: { ...httpV2().requestContext, http: { ...httpV2().requestContext.http, method: "POST" } }, headers: { ...httpV2().headers, "content-type": "application/json" }, body, isBase64Encoded: true }), {});
  assert.equal(r.statusCode, 403);
  // an event that is not an HTTP event passes straight to the handler (fail open)
  assert.equal((await blocking({ Records: [{ eventSource: "aws:sqs" }] }, {})).body, "handler ran");
});

function fakeFetch(answer) {
  const calls = [];
  const f = async (url, init) => { calls.push({ url, ...init }); return answer ? answer() : new Response('{"ok":true}', { status: 201, headers: { "content-type": "application/json", "content-encoding": "gzip", "x-up": "1" } }); };
  return { f, calls };
}

test("origin forwarder: forwards to the configured origin only, with forwarding headers; answers in the event's shape", async () => {
  const { f, calls } = fakeFetch();
  const fw = createOriginForwarder({ upstream: "https://backend.example.com/api/", fetch: f, log: false });
  const r = await fw(httpV2({ rawPath: "//evil.example/x", rawQueryString: "a=1", headers: { ...httpV2().headers, connection: "x-p", "x-p": "1", "x-forwarded-for": "6.6.6.6" } }));
  assert.equal(calls[0].url, "https://backend.example.com/api//evil.example/x?a=1");
  assert.equal(new URL(calls[0].url).host, "backend.example.com");
  assert.equal(calls[0].redirect, "manual");
  assert.equal(calls[0].headers["x-forwarded-for"], "203.0.113.20", "the client-written X-Forwarded-For is replaced by API Gateway's source IP");
  assert.equal(calls[0].headers["x-forwarded-host"], "abc123.execute-api.us-east-1.amazonaws.com");
  assert.equal(calls[0].headers["x-p"], undefined);
  assert.equal(calls[0].headers.host, undefined, "fetch sets Host from the origin URL");
  assert.equal(r.statusCode, 201);
  assert.equal(r.body, '{"ok":true}');
  assert.equal(r.isBase64Encoded, false);
  assert.equal(r.headers["x-up"], "1");
  assert.equal(r.headers["content-encoding"], undefined, "fetch already decoded the body");
});

test("origin forwarder: block mode never calls the origin; binary answers come back base64; cookies per shape; 502 / 504", async () => {
  const { f, calls } = fakeFetch(() => {
    const h = new Headers({ "content-type": "image/png" });
    h.append("set-cookie", "a=1"); h.append("set-cookie", "b=2");
    return new Response(new Uint8Array([137, 80, 78, 71]), { status: 200, headers: h });
  });
  const fw = createOriginForwarder({ upstream: "http://10.0.0.5:8080", fetch: f, mode: "block", log: false });
  assert.equal((await fw(restV1({ path: "/.env" }))).statusCode, 403);
  assert.equal(calls.length, 0);
  const v1 = await fw(restV1({ httpMethod: "POST", headers: { ...restV1().headers, "content-type": "application/octet-stream" }, body: Buffer.from([1, 2, 3]).toString("base64"), isBase64Encoded: true }));
  assert.deepEqual([...calls[0].body], [1, 2, 3]);
  assert.equal(v1.isBase64Encoded, true);
  assert.deepEqual([...Buffer.from(v1.body, "base64")], [137, 80, 78, 71]);
  assert.deepEqual(v1.multiValueHeaders["set-cookie"], ["a=1", "b=2"]);
  const v2 = await fw(httpV2());
  assert.deepEqual(v2.cookies, ["a=1", "b=2"]);
  const down = createOriginForwarder({ upstream: "http://10.0.0.5", fetch: async () => { throw new TypeError("fetch failed"); }, log: false });
  assert.equal((await down(alb())).statusCode, 502);
  const slow = createOriginForwarder({ upstream: "http://10.0.0.5", fetch: async () => { const e = new Error("t"); e.name = "TimeoutError"; throw e; }, log: false });
  assert.equal((await slow(alb())).statusCode, 504);
  assert.throws(() => createOriginForwarder({ upstream: "backend:8080" }), /http/);
});

test("CloudFront viewer-request (Lambda@Edge): returns the request to pass it on, or a 403 response", async () => {
  const logs = [];
  const edge = createEdgeHandler({ mode: "block", log: (r) => logs.push(r) });
  const pass = cloudfront();
  assert.equal(await edge(pass), pass.Records[0].cf.request);
  const r = await edge(cloudfront({ uri: "/.env", querystring: "" }));
  assert.equal(r.status, "403");
  assert.equal(r.statusDescription, "Forbidden");
  assert.deepEqual(r.headers["content-type"], [{ key: "Content-Type", value: "text/plain" }]);
  assert.equal(logs.at(-1).ip, "203.0.113.40");
  const sqli = await edge(cloudfront({ uri: "/item", querystring: "id=1+UNION+SELECT+null%2Cnull" }));
  assert.equal(sqli.status, "403");
  // body (with "Include body" on the association)
  const body = await edge(cloudfront({ method: "POST", uri: "/fetch", querystring: "", headers: { "content-type": [{ key: "Content-Type", value: "application/json" }] },
    body: { inputTruncated: false, action: "read-only", encoding: "base64", data: Buffer.from('{"url":"http://169.254.169.254/latest/"}').toString("base64") } }));
  assert.equal(body.status, "403");
  // observe passes the probe on
  const observe = createEdgeHandler({ log: false });
  const ev = cloudfront({ uri: "/.env" });
  assert.equal(await observe(ev), ev.Records[0].cf.request);
});

test("trap settings (XDA item 5): withXDefend and the forwarder read env; Lambda@Edge takes them as opts.env; refused settings stop it", async () => {
  const env = { XDEFEND_MODE: "block", XDEFEND_DECOY_ROUTES: "/old-admin", XDEFEND_CANARY_KEYS: "ci=sha256:" + (await import("../traps.js")).sha256Hex("sk_live_canary_0123456789") };
  const h = withXDefend(ok, { env, log: false });
  const ev = httpV2({ rawPath: "/old-admin" });
  assert.equal((await h(ev, {})).statusCode, 404);
  const ev2 = httpV2({ rawPath: "/", headers: { host: "abc123.execute-api.us-east-1.amazonaws.com", "x-api-key": "sk_live_canary_0123456789" } });
  ev2.requestContext.http.sourceIp = "203.0.113.90";
  assert.equal((await h(ev2, {})).statusCode, 401);
  const fwd = createOriginForwarder({ env: { ...env, XDEFEND_UPSTREAM: "https://origin.example.com" }, fetch: async () => new Response("x"), log: false });
  assert.equal((await fwd(httpV2({ rawPath: "/old-admin" }), {})).statusCode, 404);
  const edge = createEdgeHandler({ mode: "block", env: { XDEFEND_DECOY_ROUTES: "/old-admin" }, log: false });
  assert.equal((await edge(cloudfront({ uri: "/old-admin", querystring: "" }))).status, "404");
  assert.throws(() => withXDefend(ok, { env: { XDEFEND_TRIPWIRE_MARKERS: "xd-marker-7f3a9c" } }), /not supported by this wrapper/);
  assert.throws(() => createEdgeHandler({ env: { XDEFEND_STRICT_UPLOADS: "1" } }), /not supported by this wrapper/);
  assert.throws(() => createEdgeHandler({ env: { XDEFEND_CANARY_KEYS_FILE: "/etc/keys" } }), /XDEFEND_CANARY_KEYS_FILE: this runtime has no file system/);
});

test("Lambda@Edge reads XDEFEND_MODE, XDEFEND_DISABLE and the body settings from opts.env (FIX-LIST XDA 16); an option in code wins", async () => {
  const probe = () => cloudfront({ uri: "/.env", querystring: "" });
  assert.equal((await createEdgeHandler({ env: { XDEFEND_MODE: "block" }, log: false })(probe())).status, "403");
  const ev = probe();
  assert.equal(await createEdgeHandler({ env: { XDEFEND_MODE: "block" }, mode: "observe", log: false })(ev), ev.Records[0].cf.request);
  const ev2 = probe();
  assert.equal(await createEdgeHandler({ env: { XDEFEND_MODE: "block", XDEFEND_DISABLE: "probe.secret-file" }, log: false })(ev2), ev2.Records[0].cf.request);
  // body reading off from opts.env: a body CloudFront did not include is no longer refused as too large
  const noBody = () => cloudfront({ method: "POST", uri: "/upload", querystring: "", headers: { "content-length": [{ key: "Content-Length", value: "10" }] } });
  assert.equal((await createEdgeHandler({ env: { XDEFEND_MODE: "block" }, log: false })(noBody())).status, "413");
  const ev3 = noBody();
  assert.equal(await createEdgeHandler({ env: { XDEFEND_MODE: "block", XDEFEND_INSPECT_BODY: "0" }, log: false })(ev3), ev3.Records[0].cf.request);
  // a misspelt trap setting in opts.env stops it, naming it
  assert.throws(() => createEdgeHandler({ env: { XDEFEND_DECOY_ROUTE: "/old-admin" } }), /unknown setting XDEFEND_DECOY_ROUTE/);
});
