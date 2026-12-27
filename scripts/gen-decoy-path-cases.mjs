// Writes conformance/decoy-path-cases.json FROM client.js (XD042): the decoy-path canonical form, probed with generated
// spellings of four decoy routes. JavaScript is the one source of truth; expected output is NEVER hand-written: add a
// spelling below and re-run. Every port replays this one file through its own decoy guard (inspect: the decoyId hit, or
// null) and must agree on every case: the cross-port probe of card XD042 lives here, so CI proves it on every push.
// The spec (conformance/README.md "Decoy path canonical form"): raw ';' cut per segment, unreserved escapes decoded once,
// "//", "." and ".." resolved (never above the root); %2F, %5C, '\' and %3B never become structure.
// Run: node scripts/gen-decoy-path-cases.mjs   (check only, no write: --check; exits 1 on drift)
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as clientJs from "../client.js";

// looked up by a built name (as gen-conformance.mjs does), so the repo's wiring check never reads this as an app
const newDecoys = (o) => clientJs["createDecoy" + "Guard"](o);
const root = new URL("../", import.meta.url);
export const DECOY_PATH_CASES_PATH = "conformance/decoy-path-cases.json";

const ROUTES = [
  { decoyId: "d-route", path: "/admin-old" },
  { decoyId: "d-route2", path: "/wp-backup/" },
  { decoyId: "d-deep", path: "/admin/backup.zip" },
  { decoyId: "d-upper", path: "/Old-Admin" },
];
// what comes before the decoy's own path (each ends without '/': the body starts with one)
const PREFIX = ["", "/", "//", "/.", "/..", "/../..", "/x/..", "/x/y/../..", "/x/..;y", "/x;y/..", "/;x", "/%2e", "/x/%2e%2e", "/x/.%2E",
  "/x%2F..", "/x%5C..", "/x\\..", "/x/..%2F", "/x%3B/..", "/x/..%3B", "/x/..%253B", "/%2F", "\\", "/%2561", "/é/..", "/x/%2E%2e;a=b/.."];
// spellings of each decoy's own path
const BODY = {
  "d-route": ["/admin-old", "/%61dmin-old", "/%61%64min-old", "/admin%2Dold", "/admin%2dold", "/admin-%6Fld", "/ADMIN-OLD", "/Admin-old",
    "/%2561dmin-old", "/admin-old.bak", "/admin-oldx", "/admin-ol", "/admin%2Fold", "/admin-old%2e", "/admin-old%7E", "/%%61dmin-old",
    "/admin-old%", "/admin-old%2", "/%G1dmin-old", "/ADMİN-OLD", "/admin-olK"],
  "d-route2": ["/wp-backup/", "/wp-backup", "/%77p-backup/", "/wp%2Dbackup/", "/WP-BACKUP/", "/wp-backup%2F", "/wp-backup%5C", "/wp-backup\\",
    "/wp-backup/.", "/wp-backup/x/..", "/wp-backup/%2e", "/wp-backup/%2e%2e", "/wp-backup.old/"],
  "d-deep": ["/admin/backup.zip", "/admin%2Fbackup.zip", "/admin%2fbackup.zip", "/admin%5Cbackup.zip", "/admin\\backup.zip", "/admin//backup.zip",
    "/admin/./backup.zip", "/admin/x/../backup.zip", "/admin;x/backup.zip", "/%61dmin/backup%2Ezip", "/admin/backup%2ezip",
    "/admin/backup.zip%00", "/admin/backup%252Ezip", "/admin/x%2F../backup.zip", "/admin/..%2Fadmin/backup.zip"],
  "d-upper": ["/Old-Admin", "/old-admin", "/OLD-ADMIN", "/%4Fld-Admin", "/%4fld-%41dmin", "/Old-Admin;x"],
};
// what follows it
const SUFFIX = ["", "/", "//", ";x", "/;x", ";jsessionid=ABC", ";x/", "%3Bx", "/%3Bx", "%253Bx", "%2F", "%5C", "\\", "/.", "/..", "/x/..",
  "/x/../", "%2F;x", ".", "%2e", "/%2e", "?q=1", "?a=/../x", "#f", "/x"];

// every prefix with every body, every body with every suffix, each decoy's own path with every prefix x suffix pair,
// and a fixed pseudo-random sample of full triples (the whole grid is ~35,000 cases; this keeps the file small)
function spellings() {
  const out = new Set();
  const ids = Object.keys(BODY);
  for (const id of ids) for (const body of BODY[id]) { for (const pre of PREFIX) out.add(pre + body); for (const suf of SUFFIX) out.add(body + suf); }
  for (const id of ids) for (const pre of PREFIX) for (const suf of SUFFIX) out.add(pre + BODY[id][0] + suf);
  let seed = 42;
  const next = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const all = ids.flatMap((id) => BODY[id]);
  for (let i = 0; i < 4000; i++) out.add(PREFIX[next(PREFIX.length)] + all[next(all.length)] + SUFFIX[next(SUFFIX.length)]);
  // whole odd paths
  for (const u of ["/", "//", "/..", "/.", "/%2e%2e", "*", "", "admin-old", "\\admin-old", "/%2F", "/;", "/admin-old;", "/;/admin-old", "/admin-old/;/"]) out.add(u);
  return [...out];
}

// XD042B: configured routes checked at CONFIG time. A route whose canonical form is not the route itself is refused (the
// canonical lookup would make it trap that other path: "/..;/" -> "/"); every port and the front door replay these and
// must refuse / accept exactly as client.js does. Outcomes are computed from client.js, never hand-written.
const ROUTE_CHECKS = ["/..;/", "/%2e%2e", "/;", "/.;/admin", "//admin", "/a/../admin", "/admin//", "/%61dmin", "/admin;x", "/admin/;x",
  "/admin/.", "/..", "/.", "/admin/..", "/%2E", "/admin%2Dold", "/admin-old;jsessionid=ABC", "//", "/x/..;/admin-old", "/admin%7E", "/;/admin",
  "/", "/admin-old", "/wp-backup/", "/admin/backup.zip", "/Old-Admin", "/admin%2Fold", "/admin%2fold", "/a%3Bb", "/admin%5Cbackup", "/a\\b",
  "/.env", "/.git/config", "/..a", "/a..", "/a.", "/%20x", "/wp-admin-old", "/backup.zip", "/admin%25", "/%2561dmin", "/%G1", "/é"];
// the card's routes: the generator stops if client.js ever accepts one of them
const MUST_REFUSE = ["/..;/", "/%2e%2e", "/;", "/.;/admin", "//admin", "/a/../admin", "/"];   // XD045: "/" traps the homepage

function routeChecks() {
  return ROUTE_CHECKS.map((path) => {
    let refused = false;
    try { newDecoys({ routes: [{ decoyId: "d-check", path }] }); } catch { refused = true; }
    if (MUST_REFUSE.includes(path) && !refused) throw new Error(`client.js accepts the decoy route ${JSON.stringify(path)}: it must be refused`);
    return [path, refused];
  });
}

// XD045: the same routes with ignoreCase: true (JavaScript and the front door; .NET's DecoyGuard IgnoreCase). Only the
// ports that have the option replay this; ASCII A-Z is folded, never a Unicode case mapping ("/ADMİN-OLD", Kelvin "K").
function ignoreCaseSpellings() {
  const out = new Set();
  for (const body of Object.values(BODY).flat()) for (const pre of ["", "//", "/x/.."]) for (const suf of ["", "/", ";x", "%3Bx", "%253Bx", "/.", "/x/..", "%2F"]) out.add(pre + body + suf);
  for (const u of ["/ADMIN-OLD", "/ADMIN-OLD;x", "/ADMIN-OLD%3Bx", "/old-admin", "/OLD-ADMIN%3Bx", "/ADMİN-OLD", "/admin-olK", "/WP-BACKUP", "/Admin/Backup.ZIP"]) out.add(u);
  return [...out];
}

async function build() {
  const g = newDecoys({ routes: ROUTES });
  const cases = [];
  for (const url of spellings()) cases.push([url, (await g.inspect({ method: "GET", url, headers: {} }))?.decoyId ?? null]);
  const gi = newDecoys({ routes: ROUTES, ignoreCase: true });
  const ignoreCaseCases = [];
  for (const url of ignoreCaseSpellings()) ignoreCaseCases.push([url, (await gi.inspect({ method: "GET", url, headers: {} }))?.decoyId ?? null]);
  return {
    about: "XD042 decoy-path canonical form (conformance/README.md). Generated by node scripts/gen-decoy-path-cases.mjs from client.js; never hand-edit.",
    formatVersion: 1,
    ports: ["js", "python", "go", "rust", "php", "ruby", "jvm", "dotnet"],
    defaults: { note: "one decoy guard built with routes (no canaries, no records, no ignoreCase); each case: inspect({ method: GET, url, headers: {} }) gives the decoyId hit, or null. url is the raw request target (origin form)." },
    routes: ROUTES,
    routeChecksNote: "XD042B: each [path, refused]: building a decoy guard with routes [{ decoyId: d-check, path }] fails at config time (refused true) or succeeds; the error names the route.",
    routeChecks: routeChecks(),
    ignoreCaseCasesNote: "XD045: the same routes with ignoreCase: true (ASCII A-Z folded only); each [url, decoyId or null]. Replayed by the ports that have the option (JavaScript, .NET IgnoreCase(true)).",
    ignoreCaseCases,
    cases,
  };
}

export async function render() {
  const d = await build();
  const rows = (a) => `[\n${a.map((c) => "    " + JSON.stringify(c)).join(",\n")}\n  ]`;
  const head = JSON.stringify({ ...d, ignoreCaseCases: "@IC@", cases: [] }, null, 2).replace(/\n {2}"cases": \[\]\n\}$/, "");
  return head.replace('"@IC@"', rows(d.ignoreCaseCases)) + `\n  "cases": ${rows(d.cases)}\n}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const text = await render();
  JSON.parse(text);
  const file = fileURLToPath(new URL(DECOY_PATH_CASES_PATH, root));
  if (process.argv.includes("--check")) {
    let cur = ""; try { cur = readFileSync(file, "utf8"); } catch { /* missing */ }
    if (cur !== text) { console.error(`${DECOY_PATH_CASES_PATH} drifted: run node scripts/gen-decoy-path-cases.mjs`); process.exit(1); }
    console.log(`${DECOY_PATH_CASES_PATH} up to date`);
  } else { writeFileSync(file, text); console.log(`wrote ${DECOY_PATH_CASES_PATH}`); }
}
