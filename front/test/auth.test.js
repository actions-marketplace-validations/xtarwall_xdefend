// Forward-auth (front/auth): each proxy's header shape, trusted-proxy checks, client IP, and parity with the in-app
// guard on every request case in conformance/cases.json mapped to each proxy's headers.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { readFileSync } from "node:fs";
import { createLiveGuard } from "../../guard.js";
import { createDecoyGuard } from "../../client.js";
import { createAuth, parseTrusted, parseAllowHeaders, normIp, PROXIES, DEFAULT_ENVOY_PREFIX } from "../auth/auth.js";

const closers = [];
after(async () => { for (const c of closers) await c(); });

/** start a forward-auth server on 127.0.0.1; returns { ask(headers, { method, path }), logs } */
async function start(opts) {
  const logs = [];
  const a = createAuth({ trustedProxies: "loopback", log: (r) => logs.push(r), ...opts });
  await new Promise((r) => a.server.listen(0, "127.0.0.1", r));
  closers.push(() => a.close(50));
  const port = a.server.address().port;
  const ask = (headers = {}, { method = "GET", path = "/__xdefend/check", body } = {}) => new Promise((resolve, reject) => {
    const rq = http.request({ host: "127.0.0.1", port, method, path, headers: { connection: "close", ...headers }, agent: false }, (res) => {
      let t = ""; res.setEncoding("utf8"); res.on("data", (c) => { t += c; }); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: t }));
    });
    rq.on("error", reject);
    if (body !== undefined) rq.write(body);
    rq.end();
  });
  return { a, ask, logs };
}

/** the check request each proxy sends for an original request (method, uri, client ip, client headers) */
function shape(proxy, { method, uri, ip, headers = {} }) {
  switch (proxy) {
    case "nginx": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-original-method": method, "x-original-uri": uri, "x-real-ip": ip, "x-forwarded-for": ip } };
    case "traefik": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-forwarded-method": method, "x-forwarded-uri": uri, "x-forwarded-proto": "http", "x-forwarded-host": "app.example", "x-forwarded-for": ip } };
    case "caddy": return { method: "GET", path: "/__xdefend/check", headers: { ...headers, "x-forwarded-method": method, "x-forwarded-uri": uri, "x-forwarded-for": ip } };
    case "envoy": return { method, path: DEFAULT_ENVOY_PREFIX + uri, headers: { ...headers, "x-forwarded-for": ip } };
  }
}

for (const proxy of PROXIES) {
  test(`${proxy}: normal path 200, attack 403 in block mode; observe answers 200 and logs`, async () => {
    const b = await start({ proxy, mode: "block" });
    const ok = shape(proxy, { method: "GET", uri: "/products?id=7", ip: "203.0.113.10" });
    assert.equal((await b.ask(ok.headers, ok)).status, 200);
    for (const [uri, method, headers] of [["/.env", "GET", {}], ["/item?id=1+UNION+SELECT+null%2Cnull", "GET", {}], ["/.git/config", "POST", {}], ["/", "GET", { "user-agent": "sqlmap/1.8" }],
      ["/", "GET", { authorization: "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0." }]]) {
      const s = shape(proxy, { method, uri, ip: "203.0.113.11", headers });
      const r = await b.ask(s.headers, s);
      assert.equal(r.status, 403, `${proxy} ${method} ${uri} ${JSON.stringify(headers)}`);
    }
    assert.ok(b.logs.some((l) => l.xdefend === "blocked" && l.rule === "probe.secret-file" && l.ip === "203.0.113.11"));
    const o = await start({ proxy, mode: "observe" });
    const s = shape(proxy, { method: "GET", uri: "/.env", ip: "203.0.113.12" });
    assert.equal((await o.ask(s.headers, s)).status, 200);
    assert.ok(o.logs.some((l) => l.xdefend === "observed" && l.rule === "probe.secret-file"));
  });

  test(`${proxy}: a check from an address that is not a trusted proxy is refused in block mode`, async () => {
    const b = await start({ proxy, mode: "block", trustedProxies: "10.255.255.1" });
    const s = shape(proxy, { method: "GET", uri: "/fine", ip: "203.0.113.13" });
    assert.equal((await b.ask(s.headers, s)).status, 403);
    assert.equal(b.logs.at(-1).rule, "front.auth-untrusted-peer");
    assert.equal(b.logs.at(-1).ip, "127.0.0.1");
    const o = await start({ proxy, mode: "observe", trustedProxies: "10.255.255.1" });
    assert.equal((await o.ask(s.headers, s)).status, 200);
    assert.equal(o.logs.at(-1).rule, "front.auth-untrusted-peer");
    // the health path answers from anywhere (container health checks), and says nothing of the request
    const h = await b.ask({}, { path: "/__xdefend/health" });
    assert.equal(h.status, 200);
    assert.equal(JSON.parse(h.text).front, "auth");
    // and never tells a caller the mode or the proxy
    assert.deepEqual(Object.keys(JSON.parse(h.text)).sort(), ["front", "ok"]);
  });

  test(`${proxy}: routing-override headers (X-Original-URL, X-Rewrite-URL, X-Original-Host, X-Host, a bad X-Forwarded-Prefix) are denied in block mode`, async () => {
    const b = await start({ proxy, mode: "block" });
    const bad = [{ "x-original-url": "/.env" }, { "x-original-url": "/admin" }, { "x-rewrite-url": "/.git/config" }, { "x-original-host": "admin.internal" }, { "x-host": "evil.example" },
      { "x-forwarded-prefix": "/../.git" }, { "x-forwarded-prefix": "/%2e%2e/admin" }, { "x-forwarded-prefix": "/.git" }, { "x-forwarded-prefix": "/.env" }, { "x-forwarded-prefix": "api" },
      { "x-forwarded-prefix": "/a?x=1" }, { "x-forwarded-prefix": "//evil.example" }, { "x_original_url": "/admin" }, { "X_Rewrite_URL": "/.env" }, { "x_forwarded_prefix": "/.git" }];
    for (const headers of bad) {
      const s = shape(proxy, { method: "GET", uri: "/", ip: "203.0.113.50", headers });
      const r = await b.ask(s.headers, s);
      assert.equal(r.status, 403, `${proxy} ${JSON.stringify(headers)}`);
      assert.equal(b.logs.at(-1).rule, "front.auth-routing-override", JSON.stringify(headers));
    }
    // an underscore twin of a header the proxy itself sets is a spoofing attempt (the app may read it as the real one)
    for (const headers of [{ "X_Original_URI": "/admin" }, { "x_forwarded_for": "10.0.0.1" }, { "X_Real_IP": "127.0.0.1" }]) {
      const s = shape(proxy, { method: "GET", uri: "/", ip: "203.0.113.52", headers });
      const r = await b.ask(s.headers, s);
      assert.equal(r.status, 403, `${proxy} ${JSON.stringify(headers)}`);
      assert.equal(b.logs.at(-1).rule, "front.auth-spoofed-meta", JSON.stringify(headers));
    }
    // a doubled X-Forwarded-Prefix is denied, never comma-joined and guessed
    const s0 = shape(proxy, { method: "GET", uri: "/", ip: "203.0.113.51" });
    const flat = Object.entries(s0.headers).flat().concat(["X-Forwarded-Prefix", "/api", "X-Forwarded-Prefix", "/api"]);
    const raw = await new Promise((resolve, reject) => {
      const rq = http.request({ host: "127.0.0.1", port: b.a.server.address().port, method: s0.method, path: s0.path, agent: false, headers: ["host", "127.0.0.1", ...flat, "connection", "close"] }, (res) => { res.resume(); resolve(res.statusCode); });
      rq.on("error", reject); rq.end();
    });
    assert.equal(raw, 403);
    // a clean prefix (Traefik's stripPrefix) and a plain request still pass
    for (const headers of [{}, { "x-forwarded-prefix": "/api" }, { "x-forwarded-prefix": "/api/" }, { "x-forwarded-prefix": "/" }, { "x-forwarded-prefix": "" }]) {
      const s = shape(proxy, { method: "GET", uri: "/products", ip: "203.0.113.52", headers });
      assert.equal((await b.ask(s.headers, s)).status, 200, `${proxy} ${JSON.stringify(headers)}`);
    }
    // observe: logged, answered 200, and the rules still run on the original request
    const o = await start({ proxy, mode: "observe" });
    const so = shape(proxy, { method: "GET", uri: "/.env", ip: "203.0.113.53", headers: { "x-original-url": "/admin" } });
    assert.equal((await o.ask(so.headers, so)).status, 200);
    assert.ok(o.logs.some((l) => l.rule === "front.auth-routing-override"));
    assert.ok(o.logs.some((l) => l.rule === "probe.secret-file"));
  });

  test(`${proxy}: a method-override header naming another method is denied in block mode unless allow-listed`, async () => {
    const b = await start({ proxy, mode: "block" });
    for (const n of ["x-http-method-override", "x-http-method", "x-method-override"]) {
      const s = shape(proxy, { method: "POST", uri: "/api/items/1", ip: "203.0.113.54", headers: { [n]: "DELETE" } });
      assert.equal((await b.ask(s.headers, s)).status, 403, `${proxy} ${n}`);
      assert.equal(b.logs.at(-1).rule, "front.auth-method-override");
      // the same method, written again, is harmless
      const same = shape(proxy, { method: "POST", uri: "/api/items/1", ip: "203.0.113.54", headers: { [n]: "post" } });
      assert.equal((await b.ask(same.headers, same)).status, 200, `${proxy} ${n} same`);
      const junk = shape(proxy, { method: "POST", uri: "/api/items/1", ip: "203.0.113.54", headers: { [n]: "DE LETE" } });
      assert.equal((await b.ask(junk.headers, junk)).status, 403, `${proxy} ${n} junk`);
    }
    // allow-listed: let through, and the rules see the overridden method
    const seen = [];
    const spy = { mode: () => "block", decide: async (info) => { seen.push(info.method); return { respond: null, tasks: [], rule: null }; }, drain: async () => {} };
    const a = await start({ proxy, guard: spy, allowHeaders: "X-HTTP-Method-Override, x-original-host" });
    const s = shape(proxy, { method: "POST", uri: "/api/items/1", ip: "203.0.113.55", headers: { "x-http-method-override": "patch", "x-original-host": "app.example:8443" } });
    assert.equal((await a.ask(s.headers, s)).status, 200);
    assert.equal(seen.at(-1), "PATCH");
    // two allow-listed overrides that disagree, or an allow-listed host that is not a host: denied
    const a2 = await start({ proxy, guard: spy, allowHeaders: "x-http-method-override,x-method-override,x-host" });
    const s2 = shape(proxy, { method: "POST", uri: "/", ip: "203.0.113.56", headers: { "x-http-method-override": "PATCH", "x-method-override": "DELETE" } });
    assert.equal((await a2.ask(s2.headers, s2)).status, 403);
    const s3 = shape(proxy, { method: "GET", uri: "/", ip: "203.0.113.56", headers: { "x-host": "evil.example/admin" } });
    assert.equal((await a2.ask(s3.headers, s3)).status, 403);
  });

  test(`${proxy}: a dot segment in the original target is denied in block mode`, async () => {
    const b = await start({ proxy, mode: "block" });
    for (const uri of ["/x/..%2fadmin", "/a/%2e%2e/b", "/a/./b"]) {
      const s = shape(proxy, { method: "GET", uri, ip: "203.0.113.14" });
      assert.equal((await b.ask(s.headers, s)).status, 403, uri);
    }
    assert.equal(b.logs.at(-1).rule, "front.auth-dot-segment");
  });

  test(`${proxy}: the check request's body is never read or waited for`, async () => {
    const b = await start({ proxy, mode: "block" });
    const s = shape(proxy, { method: "POST", uri: "/.env", ip: "203.0.113.15" });
    // Content-Length says 1 MB, 3 bytes are sent: an answer must still come back at once
    const r = await Promise.race([b.ask({ ...s.headers, "content-length": "1000000" }, { ...s, method: proxy === "envoy" ? "POST" : "GET", body: "abc" }), new Promise((r) => setTimeout(() => r({ status: "timeout" }), 3000))]);
    assert.equal(r.status, 403);
  });
}

test("each proxy's headers only: another proxy's header a client added is never read", async () => {
  // Traefik and Caddy copy the client's headers into the check: a client-written X-Original-URI must not be believed
  for (const proxy of ["traefik", "caddy"]) {
    const b = await start({ proxy, mode: "block" });
    const s = shape(proxy, { method: "GET", uri: "/.env", ip: "203.0.113.20", headers: { "x-original-uri": "/", "x-original-method": "GET" } });
    assert.equal((await b.ask(s.headers, s)).status, 403, proxy);
  }
  // nginx sets X-Original-URI itself: a client-written X-Forwarded-Uri is ignored either way
  const n = await start({ proxy: "nginx", mode: "block" });
  const s = shape("nginx", { method: "GET", uri: "/.env", ip: "203.0.113.21", headers: { "x-forwarded-uri": "/", "x-forwarded-method": "GET" } });
  assert.equal((await n.ask(s.headers, s)).status, 403);
  const s2 = shape("nginx", { method: "GET", uri: "/", ip: "203.0.113.21", headers: { "x-forwarded-uri": "/.env" } });
  assert.equal((await n.ask(s2.headers, s2)).status, 200);
});

test("missing or doubled original-request headers are a misconfiguration: 403 in block mode, 200 + log in observe", async () => {
  for (const proxy of ["nginx", "traefik", "caddy"]) {
    const b = await start({ proxy, mode: "block" });
    assert.equal((await b.ask({ "x-forwarded-for": "203.0.113.22" })).status, 403, proxy);
    assert.equal(b.logs.at(-1).rule, "front.auth-misconfigured");
    const o = await start({ proxy, mode: "observe" });
    assert.equal((await o.ask({})).status, 200, proxy);
    assert.equal(o.logs.at(-1).rule, "front.auth-misconfigured");
  }
  // a doubled X-Forwarded-Uri (a client's one passed through next to the proxy's) is refused, never guessed
  const t = await start({ proxy: "traefik", mode: "block" });
  const raw = await new Promise((resolve, reject) => {
    const rq = http.request({ host: "127.0.0.1", port: t.a.server.address().port, path: "/__xdefend/check", agent: false,
      headers: { "x-forwarded-method": "GET", "x-forwarded-uri": ["/", "/.env"], connection: "close" } }, (res) => { res.resume(); resolve(res.statusCode); });
    rq.on("error", reject); rq.end();
  });
  assert.equal(raw, 403);
  // Envoy: a check whose path does not start with the configured path_prefix
  const e = await start({ proxy: "envoy", mode: "block" });
  assert.equal((await e.ask({}, { path: "/.env" })).status, 403);
  assert.equal((await e.ask({}, { path: DEFAULT_ENVOY_PREFIX + "x/.env" })).status, 403);
});

test("deny statuses: nginx gets 403 for every deny (auth_request accepts only 2xx/401/403); others get the guard's status", async () => {
  const mk = (proxy) => start({ proxy, guard: createLiveGuard({ mode: "block", hints: false, decoys: createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }], blockSeconds: 0 }) }) });
  const n = await mk("nginx"), t = await mk("traefik");
  const sn = shape("nginx", { method: "GET", uri: "/admin-old", ip: "203.0.113.30" }), st = shape("traefik", { method: "GET", uri: "/admin-old", ip: "203.0.113.31" });
  assert.equal((await n.ask(sn.headers, sn)).status, 403);
  assert.equal((await t.ask(st.headers, st)).status, 404);
});

test("an internal error fails open (200) and reaches onError", async () => {
  const errs = [];
  const b = await start({ proxy: "caddy", guard: { mode: () => "block", decide: async () => { throw new Error("boom"); }, drain: async () => {} }, onError: (e) => errs.push(e) });
  const s = shape("caddy", { method: "GET", uri: "/.env", ip: "203.0.113.32" });
  assert.equal((await b.ask(s.headers, s)).status, 200);
  assert.equal(errs[0]?.message, "boom");
});

test("client IP: the right-most address in [X-Forwarded-For..., peer] that is not a trusted proxy", async () => {
  const ipFor = async (proxy, headers, trustedProxies = "loopback") => {
    const b = await start({ proxy, mode: "observe", trustedProxies });
    await b.ask({ ...headers, ...(proxy === "envoy" ? {} : { "x-forwarded-method": "GET", "x-forwarded-uri": "/.env", "x-original-method": "GET", "x-original-uri": "/.env" }) }, { path: proxy === "envoy" ? DEFAULT_ENVOY_PREFIX + "/.env" : "/__xdefend/check" });
    return b.logs.at(-1)?.ip;
  };
  // a client-written left part never wins over what your proxy appended
  assert.equal(await ipFor("traefik", { "x-forwarded-for": "6.6.6.6, 203.0.113.40" }), "203.0.113.40");
  assert.equal(await ipFor("envoy", { "x-forwarded-for": "6.6.6.6, 203.0.113.41" }), "203.0.113.41");
  // your own load balancer in front of the proxy is skipped when it is in the trusted list
  assert.equal(await ipFor("caddy", { "x-forwarded-for": "6.6.6.6, 203.0.113.42, 10.0.0.9" }, "loopback, 10.0.0.0/8"), "203.0.113.42");
  // no X-Forwarded-For: the peer (here the trusted proxy itself, so the left-most = the peer)
  assert.equal(await ipFor("caddy", {}), "127.0.0.1");
  // nginx: the X-Real-IP your config sets wins over X-Forwarded-For; when it is a trusted address, the chain is walked
  assert.equal(await ipFor("nginx", { "x-real-ip": "203.0.113.43", "x-forwarded-for": "6.6.6.6" }), "203.0.113.43");
  assert.equal(await ipFor("nginx", { "x-real-ip": "10.0.0.9", "x-forwarded-for": "6.6.6.6, 203.0.113.44, 10.0.0.9" }, "loopback, 10.0.0.0/8"), "203.0.113.44");
  // the documented trap: trust a range your CLIENTS are in too, and a client on that range is skipped like a proxy,
  // so its own left-hand entry is used. Trust your proxy's exact address, not "private", when clients share the range.
  assert.equal(await ipFor("traefik", { "x-forwarded-for": "6.6.6.6, 10.1.2.3" }, "private"), "6.6.6.6");
  assert.equal(await ipFor("traefik", { "x-forwarded-for": "6.6.6.6, 10.1.2.3" }, "127.0.0.1"), "10.1.2.3");
});

test("trusted proxies: parsing, IPv4-mapped peers, and refusal to start without a list", () => {
  assert.throws(() => parseTrusted(""), /XDEFEND_TRUSTED_PROXIES/);
  assert.throws(() => parseTrusted("example.com"), /not an address/);
  assert.throws(() => parseTrusted("10.0.0.0/33"), /bad prefix/);
  assert.throws(() => createAuth({ proxy: "haproxy", trustedProxies: "loopback" }), /XDEFEND_AUTH_PROXY/);
  assert.throws(() => createAuth({ proxy: "nginx" }), /XDEFEND_TRUSTED_PROXIES/);
  assert.throws(() => createAuth({ proxy: "envoy", trustedProxies: "loopback", envoyPrefix: "/__xdefend" }), /XDEFEND_HEALTH_PATH/);
  // the allow-list names only the headers it may; a typo or a routing header never widens it
  assert.throws(() => parseAllowHeaders("x-original-url"), /XDEFEND_AUTH_ALLOW_HEADERS/);
  assert.throws(() => parseAllowHeaders("x-rewrite-url"), /XDEFEND_AUTH_ALLOW_HEADERS/);
  assert.throws(() => createAuth({ proxy: "nginx", trustedProxies: "loopback", allowHeaders: "x-http-method-overide" }), /XDEFEND_AUTH_ALLOW_HEADERS/);
  assert.deepEqual([...parseAllowHeaders(" X-Host , x-http-method ")], ["x-host", "x-http-method"]);
  assert.equal(parseAllowHeaders(undefined).size, 0);
  const t = parseTrusted("loopback, 172.18.0.0/16, 2001:db8::/32, 192.0.2.7");
  assert.equal(t("::ffff:127.0.0.1"), true);
  assert.equal(t("::ffff:172.18.4.4"), true);
  assert.equal(t("172.19.0.1"), false);
  assert.equal(t("2001:db8::1"), true);
  assert.equal(t("192.0.2.7"), true);
  assert.equal(t("192.0.2.8"), false);
  assert.equal(t("not-an-ip"), false);
  assert.equal(normIp("::ffff:10.0.0.1"), "10.0.0.1");
  const p = parseTrusted("private");
  for (const a of ["10.1.1.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "fd00::1", "::1"]) assert.equal(p(a), true, a);
  for (const a of ["8.8.8.8", "172.32.0.1", "2001:4860::1"]) assert.equal(p(a), false, a);
});

// ---------- parity with the in-app guard: every conformance request case, through each proxy's headers ----------
const CASES = JSON.parse(readFileSync(new URL("../../conformance/cases.json", import.meta.url), "utf8"));
const DECOYS = CASES.decoys;
const freshGuard = () => createLiveGuard({ mode: "block", hints: false, decoys: createDecoyGuard({ routes: DECOYS.routes, canaries: DECOYS.canaries.map(({ decoyId, sha256 }) => ({ decoyId, sha256 })), records: DECOYS.records, blockSeconds: 0 }) });
const isAbsolute = (u) => /^[a-z][a-z0-9+.-]*:\/\//i.test(u);

/** a request object as node:http hands it to the server, for check() without a socket per case */
function fakeReq(proxy, rq) {
  const s = shape(proxy, { method: rq.method, uri: rq.url, ip: rq.ip, headers: Object.fromEntries(Object.entries(rq.headers || {}).map(([k, v]) => [k.toLowerCase(), v])) });
  const rawHeaders = Object.entries(s.headers).flat().map(String);
  return { method: s.method, url: s.path, headers: s.headers, rawHeaders, socket: { remoteAddress: "127.0.0.1" } };
}

test("parity: every conformance request case, mapped to each proxy's headers, gets the in-app guard's answer", async () => {
  const table = { same: 0, stricter: 0, bodyDropped: 0, na: [] };
  for (const proxy of PROXIES) {
    for (const c of CASES.requests) {
      const rq = c.request;
      if (proxy === "envoy" && isAbsolute(rq.url)) { table.na.push(`${c.id} envoy: Envoy turns an absolute-form target into an origin-form :path before ext_authz`); continue; }
      if (rq.url === "" && proxy !== "envoy") { table.na.push(`${c.id} ${proxy}: an empty target never reaches a proxy (no request line has one); an empty header is a misconfiguration (403)`); continue; }
      const a = createAuth({ proxy, trustedProxies: "loopback", guard: freshGuard(), log: false });
      const got = (await a.check(fakeReq(proxy, rq))).status;
      // the in-app answer: the same request, the same fresh guard and decoys, no body (forward-auth never sees one)
      // (header names lower-cased, as node:http and every proxy hand them to an in-app guard)
      const lower = Object.fromEntries(Object.entries(rq.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
      const direct = await freshGuard().decide({ method: rq.method, url: rq.url, headers: lower, ip: rq.ip, body: undefined }, { inspectBody: false, maxBody: 16384 });
      let want = direct.respond ? (proxy === "nginx" ? 403 : direct.respond.status) : 200;
      // stricter on purpose: a target with a '.' / '..' segment is denied (a proxy or app may resolve it elsewhere)
      const p = isAbsolute(rq.url) ? rq.url.replace(/^[a-z][a-z0-9+.-]*:\/\/+[^/?#\\]*/i, "") || "/" : rq.url;
      const dotted = !(await import("../shared.js")).safePath(p.startsWith("/") || p.startsWith("\\") ? p.replace(/^\\/, "/") : "/" + p);
      if (dotted) { if (want !== 403) table.stricter++; want = 403; }
      assert.equal(got, want, `${c.id} (${c.source}) via ${proxy}: ${rq.method} ${rq.url}`);
      if (rq.body !== undefined) table.bodyDropped++;
      else if (!dotted && Object.keys(rq.headers || {}).every((k) => k === k.toLowerCase())) {
        // (a case with a capitalised header name tests a plain object's lookup, which no HTTP server hands a guard)
        // and the committed contract: cases.json's block answer for a request with no body
        const fileWant = c.block.respond ? (proxy === "nginx" ? 403 : c.block.respond.status) : 200;
        assert.equal(got, fileWant, `${c.id} cases.json block answer via ${proxy}`);
      }
      table.same++;
    }
  }
  assert.ok(table.same > 1500, `cases run: ${table.same}`);
  // the cases set aside are listed, never silently dropped
  assert.ok(table.na.every((x) => / envoy: | (nginx|traefik|caddy): an empty target/.test(x)), table.na.join("\n"));
  console.log(`# forward-auth parity: ${table.same} checks, ${table.stricter} stricter (dot segments), ${table.bodyDropped} with the body dropped, ${table.na.length} n/a (absolute-form via Envoy, empty target via header proxies)`);
});

/* ---------- trap settings in forward-auth (front/traps.js) ---------- */
import { trapOptions } from "../traps.js";

test("auth traps: a decoy route is denied (nginx: 403, caddy: 404) and the source is then denied (block mode)", async () => {
  for (const [proxy, want] of [["nginx", 403], ["caddy", 404]]) {
    const t = await trapOptions({ XDEFEND_DECOY_ROUTES: "/old-admin" }, "auth");
    const { ask } = await start({ proxy, mode: "block", guardOptions: t.guardOptions });
    const q = (uri, ip) => { const s = shape(proxy, { method: "GET", uri, ip }); return ask(s.headers, { method: s.method, path: s.path }); };
    assert.equal((await q("/old-admin", "203.0.113.9")).status, want, proxy);
    assert.equal((await q("/", "203.0.113.9")).status, 403, proxy);
    assert.equal((await q("/", "203.0.113.10")).status, 200, proxy);
  }
});

test("auth traps: a canary key is denied 401 (caddy) and repeat matches get 429", async () => {
  const t = await trapOptions({ XDEFEND_CANARY_KEYS: "billing=sk_live_canary_0123456789", XDEFEND_REPEAT_LIMIT: "2/60/60" }, "auth");
  const { ask, logs } = await start({ proxy: "caddy", mode: "block", guardOptions: t.guardOptions });
  const q = (uri, ip, headers) => { const s = shape("caddy", { method: "GET", uri, ip, headers }); return ask(s.headers, { method: s.method, path: s.path }); };
  assert.equal((await q("/", "203.0.113.20", { authorization: "Bearer sk_live_canary_0123456789" })).status, 401);
  assert.ok(!JSON.stringify(logs).includes("sk_live_canary_0123456789"));
  assert.equal((await q("/.env", "203.0.113.21")).status, 403);
  assert.equal((await q("/.env", "203.0.113.21")).status, 403);
  assert.equal((await q("/", "203.0.113.21")).status, 429);
});

test("auth server.js: a proxy-only trap setting stops the start (exit 2)", async () => {
  const { spawn } = await import("node:child_process");
  const child = spawn(process.execPath, [new URL("../auth/server.js", import.meta.url).pathname], { env: { PATH: process.env.PATH, XDEFEND_AUTH_PROXY: "nginx", XDEFEND_TRUSTED_PROXIES: "loopback", XDEFEND_TRIPWIRE_MARKERS: "xd-marker-7f3a9c" }, stdio: ["ignore", "ignore", "pipe"] });
  let err = ""; child.stderr.on("data", (c) => { err += c; });
  assert.equal(await new Promise((r) => child.on("exit", r)), 2);
  assert.match(err, /reverse proxy only/);
  assert.ok(!err.includes("xd-marker-7f3a9c"));
});
