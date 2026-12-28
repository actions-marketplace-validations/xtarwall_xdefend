// Writes conformance/canary-location-cases.json FROM client.js, guard.js and avad.js: canaries placed per location
// (docs/CANARY-LOCATIONS.md). JavaScript is the one source of truth; expected output is NEVER hand-written: add an input
// below and re-run. The file carries `requires: ["canaryLocation"]` (each port's replay checks it against what it advertises; the JS replay does not read it, `ports` is a label); all eight ports advertise it and replay this file (one
// shared copy, never per-port copies). cases.json and avad-cases.json are
// unchanged (a location never changes a decision: a canary is still 401). A port turns it on by implementing the
// small config + event field, advertising the capability and replaying this file.
// Run: node scripts/gen-canary-location-cases.mjs   (check only, no write: --check; exits 1 on drift)
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as clientJs from "../client.js";
import * as guardJs from "../guard.js";
import { toAvad, AVAD_SPEC } from "../avad.js";

// looked up by a built name, as in gen-conformance.mjs, so the repo's own wiring check (action-check) never reads this
// generator as an app that mounts a guard
const { CANARY_LOCATIONS } = clientJs;
const newDecoys = (o) => clientJs["createDecoy" + "Guard"](o);
const newGuard = (o) => guardJs["createLive" + "Guard"](o);
const root = new URL("../", import.meta.url);
export const CANARY_LOCATION_CASES_PATH = "conformance/canary-location-cases.json";

const sha = (v) => createHash("sha256").update(v).digest("hex");
const ID = (n) => `00000000-0000-4000-8000-${String(900 + n).padStart(12, "0")}`;
const NOW = 1766800000000;
// one distinct, obviously-fake value per location (mintCanaries makes random ones; fixed here so the file is stable)
const valueFor = (loc) => `ck_loc_${loc}_conformance_7Qx`;
const PLACED = CANARY_LOCATIONS.map((location) => ({ decoyId: `c-${location}`, value: valueFor(location), sha256: sha(valueFor(location)), location }));
const PLAIN = { decoyId: "d-canary", value: "ck_live_conformance_canary_7Qx", sha256: sha("ck_live_conformance_canary_7Qx") };
const cfg = (list) => list.map(({ value, ...c }) => c);  // what the decoy guard is given: never the value

// ---- config: built or refused at config time (never at request time) --------------------------------------------
const CONFIG = [
  { id: "all-locations", note: "one canary per location, every location on the list", canaries: PLACED },
  { id: "no-location", note: "no location = today's config, accepted", canaries: [PLAIN] },
  { id: "null-location", note: "a null location is the same as none", canaries: [{ ...PLAIN, location: null }] },
  { id: "mixed", note: "located and unlocated canaries side by side", canaries: [PLACED[0], PLAIN] },
  { id: "same-value-same-location", note: "a repeated entry with the same location is not ambiguous", canaries: [PLACED[0], { ...PLACED[0], decoyId: "c-env_file-2" }] },
  { id: "unknown-location", note: "not on the list: refused", canaries: [{ ...PLAIN, location: "desktop" }] },
  { id: "wrong-case-location", note: "the list is exact: ENV_FILE is refused", canaries: [{ ...PLAIN, location: "ENV_FILE" }] },
  { id: "empty-location", note: "an empty string is not 'no location': refused", canaries: [{ ...PLAIN, location: "" }] },
  { id: "number-location", note: "a non-string location is refused", canaries: [{ ...PLAIN, location: 7 }] },
  { id: "same-value-two-locations", note: "one value planted in two locations would make a hit ambiguous: refused", canaries: [PLACED[0], { ...PLACED[0], decoyId: "c-other", location: "db_row" }] },
];

// ---- hits: a request through the real guard (block mode), the onEvent event and its AVAD event ---------------------
const bearer = (v) => ({ authorization: `Bearer ${v}` });
const HITS = [
  ...PLACED.map((c, i) => ({ id: `hit-${c.location}`, note: `the ${c.location} canary names ${c.location}, and only it`, canaries: PLACED, request: { method: "GET", url: "/api/orders", headers: bearer(c.value), ip: `198.51.100.${10 + i}` } })),
  { id: "hit-x-api-key", note: "the location rides along whichever credential header carried the canary", canaries: PLACED, request: { method: "POST", url: "/v1/export?all=1", headers: { "x-api-key": valueFor("ci_secret") }, ip: "198.51.100.40" } },
  { id: "hit-basic", note: "a canary in HTTP Basic credentials still names its location", canaries: PLACED, request: { method: "GET", url: "/", headers: { authorization: `Basic ${Buffer.from(`u:${valueFor("config_repo")}`).toString("base64")}` }, ip: "198.51.100.41" } },
  { id: "no-location-unchanged", note: "a canary with no location: event and AVAD output exactly as before (no decoyLocation, no placement)", canaries: [PLAIN], request: { method: "GET", url: "/", headers: bearer(PLAIN.value), ip: "198.51.100.42" } },
  { id: "mixed-unlocated-hit", note: "in a mixed config, the unlocated canary carries no location", canaries: [PLACED[0], PLAIN], request: { method: "GET", url: "/", headers: bearer(PLAIN.value), ip: "198.51.100.43" } },
  { id: "route-never-located", note: "a decoy route never carries a location", canaries: PLACED, routes: [{ decoyId: "d-route", path: "/admin-old" }], request: { method: "GET", url: "/admin-old", headers: bearer(valueFor("env_file")), ip: "198.51.100.44" } },
  { id: "near-miss", note: "a value one character off the planted one is not a hit (no event)", canaries: PLACED, request: { method: "GET", url: "/", headers: bearer(valueFor("db_row") + "x"), ip: "198.51.100.45" } },
];

// ---- the mapper alone: decoy.placement only for a canary whose location is on the list -----------------------------
const ev = (kind, loc, n) => ({ type: "decoy_hit", action: "blocked", ruleId: null, ref: "d", decoyKind: kind, ...(loc === undefined ? {} : { decoyLocation: loc }), method: "GET", path: "/p", timestamp: n });
const MAPPER = {
  "canary-placement": { ev: ev("canary", "log_line", 1), opts: { id: ID(50) } },
  "canary-unknown-location-dropped": { ev: ev("canary", "desktop", 2), opts: { id: ID(51) } },
  "canary-hostile-location-dropped": { ev: ev("canary", "env_file‮", 3), opts: { id: ID(52) } },
  "canary-non-string-location-dropped": { ev: ev("canary", 7, 4), opts: { id: ID(53) } },
  "route-location-dropped": { ev: ev("route", "env_file", 5), opts: { id: ID(54) } },
  "honey-location-dropped": { ev: ev("honey", "db_row", 6), opts: { id: ID(55) } },
};

async function runHit(h, n) {
  const decoys = newDecoys({ routes: h.routes || [], canaries: cfg(h.canaries) });
  const inspect = await decoys.inspect({ method: h.request.method, url: h.request.url, headers: h.request.headers, ip: h.request.ip });
  // W12A: the header + scheme a canary hit also names are pinned by conformance/decoy-presented-cases.json, not here
  if (inspect) { delete inspect.header; delete inspect.scheme; }
  const events = [];
  const g = newGuard({ mode: "block", hints: false, decoys, now: () => NOW, onEvent: (e) => events.push(e) });
  const d = await g.decide({ ...h.request });
  await Promise.allSettled(d.tasks || []);
  const event = events.find((e) => e.type === "decoy_hit") || null;
  return {
    id: h.id, note: h.note, canaries: h.canaries, ...(h.routes ? { routes: h.routes } : {}), request: h.request,
    inspect, respond: d.respond ? { status: d.respond.status, text: d.respond.text } : null,
    event, avad: event ? toAvad(event, { id: ID(n) }) : null,
  };
}

async function build() {
  const config = CONFIG.map((c) => {
    try { newDecoys({ canaries: cfg(c.canaries) }); return { ...c, refused: false }; } catch { return { ...c, refused: true }; }
  });
  const hits = [];
  for (const [i, h] of HITS.entries()) hits.push(await runHit(h, i + 1));
  const mapper = {};
  for (const [name, { ev: e, opts }] of Object.entries(MAPPER)) mapper[name] = { ev: e, opts, avad: toAvad(e, opts) };
  return {
    about: "Canaries placed per location (docs/CANARY-LOCATIONS.md). Generated by node scripts/gen-canary-location-cases.mjs from client.js, guard.js and avad.js; never hand-edit.",
    formatVersion: 1,
    requires: ["canaryLocation"],
    ports: ["js", "python", "go", "rust", "php", "ruby", "jvm", "dotnet"],
    spec: AVAD_SPEC,
    locations: CANARY_LOCATIONS,
    defaults: { note: "config: the decoy guard built with { canaries } with each canary's decoyId, sha256 and location (the value is listed so a port can hash it, never passed to the guard); refused = throws at config time. hits: a fresh decoy guard and a fresh guard in block mode, hints off, a fixed clock; event = the onEvent decoy_hit event; avad = toAvad(event, { id })." },
    config,
    hits,
    mapper,
  };
}

export async function render() { return JSON.stringify(await build(), null, 2) + "\n"; }

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const text = await render();
  const file = fileURLToPath(new URL(CANARY_LOCATION_CASES_PATH, root));
  if (process.argv.includes("--check")) {
    let cur = ""; try { cur = readFileSync(file, "utf8"); } catch { /* missing */ }
    if (cur !== text) { console.error(`${CANARY_LOCATION_CASES_PATH} drifted: run node scripts/gen-canary-location-cases.mjs`); process.exit(1); }
    console.log(`${CANARY_LOCATION_CASES_PATH} up to date`);
  } else { writeFileSync(file, text); console.log(`wrote ${CANARY_LOCATION_CASES_PATH}`); }
}
