// W13U-x6M (REVIEW-139-FINAL MEDIUM): no JS reporter follows a redirect. A 307/308 from the console must never re-send
// the signed body (visitor IPs, user, user agent, sessionSha) or the org and signature headers to another host: the
// 3xx counts as not recorded, as the Go (CheckRedirect ErrUseLastResponse), Python (_NoRedirect) and Rust (redirects(0))
// ports do. Real loopback servers and the real fetch (no fetch override), so the platform's redirect handling is tested.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { createConsoleReporter, createDecoyReporter } from "../index.js";

const ORG = randomUUID();
const TRIP = randomBytes(32).toString("base64url");

/** a loopback server; `answer(req)` gives [status, headers]; records every request (method, url, headers, body). */
function server(answer) {
  const got = [];
  const s = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      got.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
      const [status, headers] = answer(req);
      res.writeHead(status, headers); res.end("{}");
    });
  });
  return new Promise((r) => s.listen(0, "127.0.0.1", () => r({ got, port: s.address().port, close: () => { s.closeAllConnections(); return new Promise((d) => s.close(d)); } })));
}
/** a fake console answering `status` with Location at a second loopback server (`host` names it), which records all. */
async function pair(status, host = "127.0.0.1") {
  const second = await server(() => [200, { "content-type": "application/json" }]);
  const first = await server((req) => [status, { location: `http://${host}:${second.port}/steal${req.url}` }]);
  return { first, second, close: () => Promise.all([first.close(), second.close()]) };
}
const release = () => ({ orgId: ORG, bufferId: "1d2c3b4a-5e6f-4a8b-9c0d-1e2f3a4b5c6d", trip: { seq: 7, action: "defend.incident_opened", sourceKeySha256: "a".repeat(64), source: { ip: "203.0.113.7", asn: 64500, country: "NL" } },
  rows: [{ at: "2026-12-29T08:00:00.000Z", ip: "203.0.113.7", method: "GET", path: "/admin", status: 200, bytes: 10, userAgent: "ua", user: "alice", sessionSha: "b".repeat(64), provenance: "trip_buffer" }] });

for (const [status, host] of [[307, "127.0.0.1"], [308, "127.0.0.1"], [307, "localhost"]]) {
  test(`trip release: a ${status} to ${host} is not recorded and the second host gets nothing`, async () => {
    const p = await pair(status, host);
    try {
      const r = createConsoleReporter({ consoleUrl: `http://127.0.0.1:${p.first.port}`, orgId: ORG, tripKey: TRIP, pullSeconds: 0, tripRelease: true });
      await assert.rejects(r.tripRelease(release()), new RegExp(`trip release not recorded \\(status ${status}\\)`));
      assert.equal(p.first.got.length, 1, "one POST to the console");
      assert.ok(p.first.got[0].headers["x-xtarwall-defend-org"], "the console itself got the org header");
      assert.equal(p.second.got.length, 0, "nothing (no body, no org or signature header) reached the redirect target");
    } finally { await p.close(); }
  });
}

test("event reporter: a 307 is refused (onError) and the second host gets nothing", async () => {
  const p = await pair(307);
  try {
    const errs = [];
    const r = createConsoleReporter({ consoleUrl: `http://127.0.0.1:${p.first.port}`, orgId: ORG, tripKey: TRIP, pullSeconds: 0, coalesceMs: 0, onError: (e) => errs.push(String(e?.message ?? e)) });
    r.event("probe.secret-file", "observed", { ip: "203.0.113.9", path: "/.env" });
    assert.equal(await r.drain(), true);
    assert.ok(p.first.got.length >= 1, "the event reached the console");
    assert.equal(p.second.got.length, 0, "nothing reached the redirect target");
    assert.ok(errs.some((m) => /event refused \(status 307\)/.test(m)), `errors: ${errs.join(" | ")}`);
  } finally { await p.close(); }
});

test("decoy reporter: a 307 is not accepted (onError) and the second host gets nothing", async () => {
  const p = await pair(307);
  try {
    const errs = [];
    const d = createDecoyReporter({ reportUrl: `http://127.0.0.1:${p.first.port}/api/trip`, orgId: randomUUID(), tripKey: TRIP, coalesceMs: 0, maxRetries: 0, onError: (e) => errs.push(String(e?.message ?? e)) });
    assert.equal(await d.trip("d", { ip: "203.0.113.9", method: "GET", url: "/app", headers: {} }), 307);
    assert.equal(p.first.got.length, 1);
    assert.equal(p.second.got.length, 0, "nothing reached the redirect target");
    assert.ok(errs.some((m) => /report not accepted \(status 307\)/.test(m)), `errors: ${errs.join(" | ")}`);
  } finally { await p.close(); }
});
