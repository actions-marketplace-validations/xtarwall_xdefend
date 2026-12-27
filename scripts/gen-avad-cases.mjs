// Writes conformance/avad-cases.json FROM avad.js and identity.js, so JavaScript stays the one source of truth for
// every port's AVAD 0.2 mapper (toAvad / avadInert) and its keyed identity block (avadIdentity). Every port's tests
// read the file in place (from the repo root). Expected output is NEVER hand-written: add an input below and re-run.
// Run: node scripts/gen-avad-cases.mjs   (check only, no write: --check; exits 1 on drift)
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { toAvad, avadInert, AVAD_SPEC, AVAD_CAPS } from "../avad.js";
import { avadIdentity } from "../identity.js";

const root = new URL("../", import.meta.url);
export const AVAD_CASES_PATH = "conformance/avad-cases.json";

const H = "3f0c" + "a1".repeat(30);  // a well-formed 64-hex keyed hash (the value itself is opaque to the mapper)
const ID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const LONG_PATH = "/" + "a\u{1F600}".repeat(400);  // 801 code points: capped at 512 code points, never mid-pair
const LONG_UA = "Mozilla/5.0 " + "\u00e9".repeat(300);

// inputs only: { ev, opts }. opts.id pins the event id so the expected output is deterministic.
const EVENTS = {
  "decoy-route": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "old-admin", decoyKind: "route", method: "GET", path: "/wp-admin-old", ip: "203.0.113.9", asn: 64500, country: "US", userAgent: "curl/8.4", timestamp: 1766800000000 }, opts: { id: ID(1) } },
  "decoy-canary-identity": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "stripe-canary", decoyKind: "canary", method: "post", path: "/v1/charges?amount=1#frag", ip: "198.51.100.4", userAgent: "agent/1", timestamp: 1766800000123, identity: { kind: "session", hash: H, hash_key_id: "k2026-12" } }, opts: { id: ID(2) } },
  "decoy-honey": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "honey-7", decoyKind: "honey", method: "GET", path: "/api/users/7", timestamp: 5 }, opts: { id: ID(3) } },
  "decoy-unknown-kind": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "d9", method: "GET", path: "/x", timestamp: 6 }, opts: { id: ID(4) } },
  "decoy-no-ref": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: null, decoyKind: "route", method: "GET", path: "/y", timestamp: 7 }, opts: { id: ID(5) } },
  "rule-observed": { ev: { type: "rule_match", action: "observed", ruleId: "sql.union", ref: null, method: "GET", path: "/search", ip: "2001:db8::1", asn: 0, country: "DE", userAgent: "", timestamp: 1700000000000 }, opts: { id: ID(6) } },
  "slam": { ev: { type: "slam_blocked", action: "blocked", ruleId: "api.rule", ref: "slam-1", method: "GET", path: "/api/export", timestamp: 8 }, opts: { id: ID(7) } },
  "identity-denied": { ev: { type: "identity_denied", action: "observed", ruleId: null, ref: null, method: "POST", path: "/account", timestamp: 9, identity: { kind: "user", hash: H, hash_key_id: "k1" } }, opts: { id: ID(8) } },
  "tripwire-hit": { ev: { type: "response_tripwire", action: "blocked", ruleId: null, ref: "2", method: "GET", path: "/export.csv", timestamp: 10 }, opts: { id: ID(9) } },
  "tripwire-unscanned": { ev: { type: "response_tripwire", action: "not_scannable", ruleId: null, ref: null, reason: "encoding", method: "GET", path: "/big", timestamp: 11 }, opts: { id: ID(10) } },
  "tripwire-timeout-observed": { ev: { type: "response_tripwire", action: "observed", ruleId: null, ref: null, reason: "scan_timeout", bytesScanned: 10, limit: 20, timeoutMs: 5, method: "GET", path: "/t", timestamp: 12 }, opts: { id: ID(11) } },
  "unknown-type": { ev: { type: "weird-Type!", action: "observed", method: "GET", path: "/w", timestamp: 13 }, opts: { id: ID(12) } },
  // the inert rule (§4.1): controls, line breaks and text-direction characters go, then the cap (code points)
  "hostile-strings": { ev: { type: "rule_match", action: "blocked", ruleId: "x", ref: null, method: "g\u00e9t\r\n", path: "/a\u0000b\u001b[31m\u2028c\u202ed\u2066e\u061cf\u200eg\u0085h", ip: "203.0.113.1\n", country: "U\u202eS", userAgent: "ua\r\nInjected: 1\u2029\u202a\u2069", timestamp: 14 }, opts: { id: ID(13) } },
  "long-strings": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GETGETGETGETGETGETGET", path: LONG_PATH, userAgent: LONG_UA, timestamp: 15 }, opts: { id: ID(14) } },
  "empty-path": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "", path: "?only=query", timestamp: 16 }, opts: { id: ID(15) } },
  // §4.2: only a keyed hash with a kind and a key id is carried; anything else (a raw email, upper-case hex, no key
  // id, an empty kind, a non-object) is dropped, never passed through
  "identity-raw-email-dropped": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "route", method: "GET", path: "/d", timestamp: 17, identity: { kind: "user", hash: "alice@example.com", hash_key_id: "k1" } }, opts: { id: ID(16) } },
  "identity-uppercase-dropped": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "route", method: "GET", path: "/d", timestamp: 18, identity: { kind: "user", hash: H.toUpperCase(), hash_key_id: "k1" } }, opts: { id: ID(17) } },
  "identity-no-key-id-dropped": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "route", method: "GET", path: "/d", timestamp: 19, identity: { kind: "user", hash: H } }, opts: { id: ID(18) } },
  "identity-empty-kind-dropped": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "route", method: "GET", path: "/d", timestamp: 20, identity: { kind: "", hash: H, hash_key_id: "k1" } }, opts: { id: ID(19) } },
  "identity-string-dropped": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "route", method: "GET", path: "/d", timestamp: 21, identity: H }, opts: { id: ID(20) } },
  "identity-opts-wins": { ev: { type: "decoy_hit", action: "blocked", ref: "d1", decoyKind: "canary", method: "GET", path: "/d", timestamp: 22, identity: { kind: "user", hash: H, hash_key_id: "old" } }, opts: { id: ID(21), identity: { kind: "api_key", hash: "b".repeat(64), hash_key_id: "k2027-01" } } },
  "identity-kind-inert": { ev: { type: "decoy_hit", action: "blocked", ref: "d\u202e1", decoyKind: "route", method: "GET", path: "/d", timestamp: 23, identity: { kind: "us\ner", hash: H, hash_key_id: "k\u20281" } }, opts: { id: ID(22) } },
  "asn-not-integer-dropped": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/n", asn: 1.5, timestamp: 24 }, opts: { id: ID(23) } },
  "asn-negative-dropped": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/n", asn: -1, timestamp: 25 }, opts: { id: ID(24) } },
  "id-uppercase-lowered": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/u", timestamp: 26 }, opts: { id: "ABCDEF00-0000-4000-8000-0000000000AA" } },
  // path parameters (§4.1 "no secret"): a guard event's reportPath (cut from the RAW target) wins over its decoded path;
  // without one, every segment is still cut at ";" and at "%3B" (any case) as a second guard
  "path-param-jsessionid": { ev: { type: "rule_match", action: "observed", ruleId: "traversal.parent-dir", ref: null, method: "GET", path: "/x/../etc/passwd;jsessionid=SECRET4", timestamp: 28 }, opts: { id: ID(25) } },
  "path-param-encoded-semicolon": { ev: { type: "rule_match", action: "observed", ruleId: "traversal.parent-dir", ref: null, method: "GET", path: "/x/../etc/passwd%3Btoken=SECRET2", timestamp: 29 }, opts: { id: ID(26) } },
  "path-param-encoded-semicolon-lower": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/a%3btoken=SECRET5/b", timestamp: 30 }, opts: { id: ID(27) } },
  "path-param-encoded-slash-raw": { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/a;token=x%2FS3CR3T/.env", timestamp: 31 }, opts: { id: ID(28) } },
  "path-param-report-path-wins": { ev: { type: "rule_match", action: "observed", ruleId: "traversal.parent-dir", ref: null, method: "GET", path: "/a;token=x/S3CR3T/../../etc/passwd", reportPath: "/a/../../etc/passwd", timestamp: 32 }, opts: { id: ID(29) } },
  "path-param-decoy-report-path": { ev: { type: "decoy_hit", action: "blocked", ruleId: null, ref: "d", decoyKind: "route", method: "GET", path: "/old;jsessionid=SECRET1", reportPath: "/old", timestamp: 33 }, opts: { id: ID(30) } },
};

// opts.id that is not a UUID is ignored and a random v4-shaped UUID is used: the port checks the shape only
const RANDOM_ID = { ev: { type: "rule_match", action: "observed", ruleId: "x", ref: null, method: "GET", path: "/r", timestamp: 27 }, opts: { id: "not-a-uuid" } };

const INERT = [
  ["plain", 128], ["a\u0000b\u0009c\u000ad\u000de\u001ff\u007fg\u0080h\u009fi", 128], ["x\u2028y\u2029z", 128],
  ["\u202aa\u202bb\u202cc\u202dd\u202ee\u2066f\u2067g\u2068h\u2069i\u200ej\u200fk\u061cl", 128],
  ["\u{1F600}\u{1F600}\u{1F600}", 2], ["\u00e9\u00e9\u00e9", 2], ["abc", 0], ["", 5], ["zero\u200bwidth-space-kept", 128],
];

async function build() {
  const events = {};
  for (const [name, { ev, opts }] of Object.entries(EVENTS)) events[name] = { ev, opts, avad: toAvad(ev, opts) };
  const inert = INERT.map(([input, cap]) => ({ input, cap, out: avadInert(input, cap) }));
  const identity = { kind: "user", value: "alice@example.com", secret: "s3cr3t-key", keyId: "k2026-12" };
  identity.out = await avadIdentity(identity.kind, identity.value, identity.secret, identity.keyId);
  return {
    about: "AVAD 0.2 (open agent-defence spec) level-1 mapper vectors. Generated by node scripts/gen-avad-cases.mjs from avad.js; never hand-edit.",
    formatVersion: 1,
    spec: AVAD_SPEC,
    caps: AVAD_CAPS,
    events,
    randomId: { ...RANDOM_ID, idPattern: "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" },
    inert,
    identity,
  };
}

export async function render() { return JSON.stringify(await build(), null, 2) + "\n"; }

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const text = await render();
  const file = fileURLToPath(new URL(AVAD_CASES_PATH, root));
  if (process.argv.includes("--check")) {
    let cur = ""; try { cur = readFileSync(file, "utf8"); } catch { /* missing */ }
    if (cur !== text) { console.error(`${AVAD_CASES_PATH} drifted: run node scripts/gen-avad-cases.mjs`); process.exit(1); }
    console.log(`${AVAD_CASES_PATH} up to date`);
  } else { writeFileSync(file, text); console.log(`wrote ${AVAD_CASES_PATH}`); }
}
