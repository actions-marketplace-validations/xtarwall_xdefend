// Writes the shared feeds golden FROM feeds.js and identity.js, so JavaScript stays the one source of truth for every
// port's feeds formatters (toOcsf / toEcs / toSiemEvent / describeFeedEvent / feedSeverity) and the hashIdentity vector.
// Master: python/tests/fixtures/feeds_golden.json (Go, JVM, .NET and Rust read it in place); byte-identical copies go to
// php/tests/fixtures and ruby/test/fixtures (those packages ship their own test tree).
// Run: node scripts/gen-feeds-golden.mjs  (check only, no write: --check; exits 1 on drift).
// test/defend-feeds.test.js fails when a committed copy drifts. Expected output is NEVER hand-written: add a case to
// CASES below (input only) and re-run.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SIEM_COLUMNS, feedSeverity, describeFeedEvent, toOcsf, toEcs, toSiemEvent } from "../feeds.js";
import { hashIdentity } from "../identity.js";

const root = new URL("../", import.meta.url);
export const GOLDEN_PATHS = [
  "python/tests/fixtures/feeds_golden.json",
  "php/tests/fixtures/feeds_golden.json",
  "ruby/test/fixtures/feeds_golden.json",
];

// Inputs only. A JSON null and a missing key are both JS "absent"; an explicit "" or 0 is PRESENT where feeds.js reads
// `??` / Number.isFinite, and dropped where it reads truthiness — the edge cases below pin each split.
const CASES = {
  "block-full": {
    ev: { type: "rule_match", action: "blocked", ruleId: "sql.union", ref: null, method: "POST", path: "/api/pay", ip: "203.0.113.9", asn: 64500, country: "US", userAgent: "ua/9", timestamp: 1700000000000 },
    opts: { productVersion: "0.1.4", repoId: "my-app" },
  },
  "observe-ipless": { ev: { type: "rule_match", action: "observed", ruleId: "x.y", ref: null, method: "GET", path: "/a", timestamp: 2 }, opts: {} },
  "decoy-ipless": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "d1", method: "GET", path: "/admin-old", timestamp: 4000 }, opts: {} },
  "slam-ip-noasn": {
    ev: { type: "slam_blocked", action: "blocked", ruleId: "api.rule", ref: "slam-id-1", method: "GET", path: "/api/export", ip: "203.0.113.2", timestamp: 5000 },
    opts: { productVersion: "9.9.9" },
  },
  "empty-ruleid": {
    ev: { type: "rule_match", action: "blocked", ruleId: "", ref: null, method: "PUT", path: "/x", ip: "198.51.100.7", asn: 7, country: "DE", userAgent: "", timestamp: 6000 },
    opts: {},
  },
  "product-override": {
    ev: { type: "rule_match", action: "observed", ruleId: "r1", ref: "ignored", method: "GET", path: "/p", ip: "203.0.113.5", timestamp: 7000 },
    opts: { product: { name: "MyWAF", vendor: "Acme", url: "https://acme.test", version: "2.0" } },
  },
  "slam-noruleid": { ev: { type: "slam_blocked", action: "blocked", ruleId: null, ref: "slam-2", method: "GET", path: "/secret", timestamp: 8000 }, opts: {} },
  "identity-observed": {
    ev: { type: "identity_denied", action: "observed", ruleId: null, ref: null, method: "POST", path: "/account", ip: "203.0.113.7", asn: 64500, country: "US", userAgent: "ua/x", timestamp: 9000 },
    opts: {},
  },
  // explicit "" ref: `ref ?? "?"` / `ruleId ?? ref ?? "-"` keep it, `ev.ref ? …` (ECS rule, unmapped.ref) drops it
  "empty-ref": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "", method: "GET", path: "/decoy", ip: "203.0.113.11", timestamp: 10000 }, opts: {} },
  // explicit "" ip: `ip ?? "-"` (uid) and SourceIp keep it, `ev.ip ? …` (src_endpoint / source.ip) drops it
  "empty-ip": { ev: { type: "rule_match", action: "observed", ruleId: "x.ip", ref: null, method: "GET", path: "/e", ip: "", timestamp: 11000 }, opts: {} },
  // asn 0: Number.isFinite(0) is true, so autonomous_system / source.as / Asn carry 0 (and alone open src_endpoint)
  "asn-zero": { ev: { type: "rule_match", action: "blocked", ruleId: "sql.union", ref: null, method: "POST", path: "/z", asn: 0, timestamp: 12000 }, opts: {} },
};

const HMAC = { secret: "s3cr3t-key", value: "alice@example.com" };

// response_tripwire events (inputs only): every formatter's output for observed / blocked / not_scannable with each
// reason a port emits, and the JS Worker's scan_timeout. One master copy, read in place by the Python, Go, JVM and .NET
// feeds tests, and by the PHP, Ruby and Rust feeds tests.
export const TRIP_GOLDEN_PATH = "python/tests/fixtures/tripwire_feed_golden.json";
const TRIP_EVENTS = [
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "observed", "ref": "1"},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "blocked", "ref": "2"},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "observed", "ref": null},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "not_scannable", "ref": null},
  {"type": "response_tripwire", "ruleId": null, "method": "", "path": "", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "not_scannable", "ref": null},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "not_scannable", "ref": null, "reason": "scan_timeout", "bytesScanned": 4096, "limit": 65536, "timeoutMs": 50},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "blocked", "ref": null, "reason": "scan_timeout", "bytesScanned": 100, "limit": 256, "timeoutMs": 50},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "blocked", "ref": null, "reason": "scan_timeout"},
  {"type": "response_tripwire", "ruleId": null, "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000, "action": "not_scannable", "ref": null, "reason": "scan_timeout", "bytesScanned": "12", "limit": 300.5},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "charset", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "partial", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "encoding", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "offload", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "upgrade", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "unscanned", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "async", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "file", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "stream", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000},
  {"type": "response_tripwire", "action": "not_scannable", "ruleId": null, "ref": null, "reason": "buffer", "method": "GET", "path": "/export", "ip": "203.0.113.5", "asn": null, "country": null, "userAgent": "ua", "timestamp": 1766563200000}
];

// response events (W13M-2F, AVAD class response): read by the JavaScript and Python feeds tests (other ports: W13M-3)
export const RESPONSE_GOLDEN_PATH = "python/tests/fixtures/response_feed_golden.json";
const H = "d".repeat(64);
const RESPONSE_EVENTS = [
  { type: "response", action: "session_kill", ruleId: null, ref: null, method: "GET", path: "/admin-old", ip: "203.0.113.5", userAgent: "agent/2", timestamp: 1767000000000 },  // evict used no keyed identity: none on the event (AUTO-SEC-W13M 22)
  { type: "response", action: "key_rotate", ruleId: null, ref: null, method: "POST", path: "/v1/charges", timestamp: 1767000000001 },
  { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/account", ip: "198.51.100.4", asn: 64500, country: "DE", timestamp: 1767000000002, expires: 1767003600002, identity: { kind: "user", hash: H, hash_key_id: "k1" } },
  { type: "response", action: "component_isolate", ruleId: null, ref: null, method: "GET", path: "/", timestamp: 1767000000003 },
  { type: "response", action: "Wipe Disk!<script>", ruleId: null, ref: null, method: "GET", path: "/", timestamp: 1767000000004 },
  { type: "response", action: null, ruleId: null, ref: null, method: "", path: "", timestamp: 1767000000005, expires: "1767003600005", identity: { kind: "user", hash: "not-a-keyed-hash" } },
  { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/x", timestamp: 1767000000006, expires: 9e15, identity: { hash: H, kind: 7 } },
  { type: "response", action: "toString", ruleId: null, ref: null, method: "GET", path: "/y", timestamp: 1767000000007, expires: 1767000000007.9 },
  { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/z", timestamp: 1767000000008, expires: 3e14 },
  { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/z", timestamp: 1767000000009, expires: 253402300799999 },
  { type: "response", action: "identity_quarantine", ruleId: null, ref: null, method: "GET", path: "/z", timestamp: 1767000000010, expires: -1 },
];

/** the response-event golden as the exact text the copy holds (1-space JSON + newline). */
export function buildResponseGolden() {
  const rows = RESPONSE_EVENTS.map((ev) => ({ ev, severity: feedSeverity(ev), message: describeFeedEvent(ev), ocsf: toOcsf(ev), ecs: toEcs(ev), siem: toSiemEvent(ev) }));
  return JSON.stringify(rows, null, 1) + "\n";
}

/** the response_tripwire golden as the exact text the copy holds (1-space JSON + newline). */
export function buildTripGolden() {
  const rows = TRIP_EVENTS.map((ev) => ({ ev, severity: feedSeverity(ev), message: describeFeedEvent(ev), ocsf: toOcsf(ev), ecs: toEcs(ev), siem: toSiemEvent(ev) }));
  return JSON.stringify(rows, null, 1) + "\n";
}

/** the golden as the exact text every copy holds (2-space JSON + newline). */
export async function buildGolden() {
  const cases = {};
  for (const [name, { ev, opts }] of Object.entries(CASES)) {
    cases[name] = {
      ev, opts,
      severity: feedSeverity(ev),
      describe: describeFeedEvent(ev),
      ocsf: toOcsf(ev, opts),
      ecs: toEcs(ev, opts),
      siem: toSiemEvent(ev, opts),
    };
  }
  const hmac = { ...HMAC, token: await hashIdentity(HMAC.secret, HMAC.value) };
  return JSON.stringify({ columns: SIEM_COLUMNS, cases, hmac }, null, 2) + "\n";
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const text = await buildGolden();
  const trip = buildTripGolden();
  const resp = buildResponseGolden();
  const check = process.argv.includes("--check");
  let drift = 0;
  for (const p of [...GOLDEN_PATHS, TRIP_GOLDEN_PATH, RESPONSE_GOLDEN_PATH]) {
    const text2 = p === TRIP_GOLDEN_PATH ? trip : p === RESPONSE_GOLDEN_PATH ? resp : text;
    const file = fileURLToPath(new URL(p, root));
    let cur = null;
    try { cur = readFileSync(file, "utf8"); } catch { /* missing = drift */ }
    if (cur === text2) continue;
    if (check) { console.error(`drift: ${p} differs from feeds.js (run node scripts/gen-feeds-golden.mjs)`); drift++; }
    else { writeFileSync(file, text2); console.log(`wrote ${p}`); }
  }
  if (drift) process.exit(1);
  if (check) console.log(`feeds golden: ${GOLDEN_PATHS.length + 2} copies match feeds.js`);
}
