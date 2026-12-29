// AVAD 0.2 L2 / L3 conformance runner: ONE runner for every port. It reads the MUST checklist
// (conformance/avad-l2-l3-checklist.json), runs each wired port's evidence (shared vectors from
// conformance/avad-l2-l3-cases.json, named tests, documentation lines) and prints, per port, which MUSTs hold and
// which level may be claimed: a level only when every MUST of it (and of L2 for L3) holds with passing evidence.
// A MUST with a `gap`, or with no evidence for a port, is NOT met for that port.
//
// Run:  node scripts/avad-conformance.mjs [--ports js,python] [--pytest "<command>"] [--port <name>=<command>] [--json]
//   js      in-process: the shared vectors regenerated from identity-list.js + avad.js must match the file
//           case for case, plus the named tests of test/*.test.js (node --test, TAP).
//   python  the named pytest tests plus test_sequences / test_orders / test_responses per vector id, from a JUnit XML
//           report (--pytest is the pytest command run in python/, default "python3 -m pytest").
//   other ports (go, rust, php, ruby, jvm, dotnet): --port go="<command>" runs <command> in the repo root; it must print
//           one JSON object { "vectors": { "<id>": true|false }, "tests": { "<name>": true|false } } on stdout. A port
//           with no command is "not run" and claims nothing. See conformance/README.md "AVAD L2/L3 runner".
// Exit 1 when any evidence that ran failed, or when README.md claims a level the runner did not grant.
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
export const CHECKLIST_PATH = "conformance/avad-l2-l3-checklist.json";
export const PORTS = ["js", "python", "go", "rust", "php", "ruby", "jvm", "dotnet"];
const JS_TEST_FILES = ["test/identity-list.test.js", "test/defend-contain.test.js"];
const PY_TEST_FILES = ["tests/test_identity_list.py", "tests/test_contain.py"];

export function loadChecklist() { return JSON.parse(readFileSync(join(root, CHECKLIST_PATH), "utf8")); }
export function loadCases() { return JSON.parse(readFileSync(join(root, "conformance/avad-l2-l3-cases.json"), "utf8")); }

/** every vector id in the cases file (sequences, orders, responses) */
export function vectorIds(cases) { return new Set([...cases.sequences, ...cases.orders, ...cases.responses].map((c) => c.id)); }

/** the JS port, vectors only: a vector passes when identity-list.js + avad.js give exactly the recorded case */
export async function jsVectors() {
  const { buildCases } = await import("./gen-avad-l2-l3-cases.mjs");
  const want = loadCases(), got = await buildCases();
  const out = {};
  for (const k of ["sequences", "orders", "responses"]) {
    const g = new Map(got[k].map((c) => [c.id, JSON.stringify(c)]));
    for (const c of want[k]) out[c.id] = g.get(c.id) === JSON.stringify(c);
  }
  return out;
}

/** TAP lines "ok N - name" / "not ok N - name" (top level only) -> { name: pass } */
export function parseTap(text) {
  const out = {};
  for (const m of text.matchAll(/^(not ok|ok) \d+ - (.+?)(?: # (SKIP|TODO).*)?$/gm)) out[m[2]] = m[1] === "ok" && !m[3];
  return out;
}

/** JUnit XML from pytest -> { "tests/test_x.py::name": pass } */
export function parseJunit(xml) {
  const out = {};
  for (const m of xml.matchAll(/<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g)) {
    const cls = /classname="([^"]*)"/.exec(m[1]), name = /\sname="([^"]*)"/.exec(m[1]);
    if (!cls || !name) continue;
    const un = (s) => s.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
    const file = cls[1].split(".").join("/") + ".py";
    out[`${file}::${un(name[1])}`] = !/<(failure|error|skipped)\b/.test(m[3] || "");
  }
  return out;
}

function runJs() {
  const r = spawnSync(process.execPath, ["--test", "--test-reporter=tap", "--test-concurrency=1", ...JS_TEST_FILES], { cwd: root, encoding: "utf8", maxBuffer: 64 << 20 });
  return parseTap(r.stdout || "");
}

function runPython(cmd) {
  const dir = mkdtempSync(join(tmpdir(), "avad-l2l3-"));
  try {
    const xml = join(dir, "r.xml");
    const [bin, ...args] = cmd.split(" ").filter(Boolean);
    spawnSync(bin, [...args, "-q", "-p", "no:cacheprovider", `--junitxml=${xml}`, ...PY_TEST_FILES], { cwd: join(root, "python"), encoding: "utf8", maxBuffer: 64 << 20 });
    let text = "";
    try { text = readFileSync(xml, "utf8"); } catch { return null; }
    const tests = parseJunit(text);
    const vectors = {};
    for (const [k, ok] of Object.entries(tests)) {
      const v = /^tests\/test_identity_list\.py::test_(?:sequences|orders|responses)\[(.+)\]$/.exec(k);
      if (v) vectors[v[1]] = ok;
    }
    return { vectors, tests };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

function runExternal(cmd) {
  const r = spawnSync("/bin/sh", ["-c", cmd], { cwd: root, encoding: "utf8", maxBuffer: 64 << 20 });
  try { const j = JSON.parse(r.stdout); return { vectors: j.vectors || {}, tests: j.tests || {} }; } catch { return null; }
}

/** status of one MUST for one port: "met" | "failed" | "gap" | "not run" (+ the evidence that failed or is missing) */
export function judge(must, port, res, docOk) {
  if (must.gap) return { status: "gap", why: must.gap };
  if (!res) return { status: "not run", why: "port not wired" };
  const ev = must[port] || {};
  const vecs = must.vectors || [], tests = ev.tests || [], docs = must.docs || [];
  if (!vecs.length && !tests.length && !docs.length) return { status: "gap", why: `no evidence for ${port}` };
  const bad = [], missing = [];
  for (const v of vecs) { if (!(v in res.vectors)) missing.push(`vector ${v}`); else if (res.vectors[v] !== true) bad.push(`vector ${v}`); }
  for (const t of tests) { if (!(t in res.tests)) missing.push(`test ${t}`); else if (res.tests[t] !== true) bad.push(`test ${t}`); }
  for (const d of docs) if (!docOk(d)) bad.push(`doc ${d.file}`);
  if (bad.length) return { status: "failed", why: bad.join("; ") };
  if (missing.length) return { status: "not run", why: missing.join("; ") };
  return { status: "met" };
}

/** the levels a port may claim from its statuses: L2 when every L2 MUST is met, L3 when L2 and every L3 MUST are */
export function levels(checklist, statuses) {
  const all = (lv) => checklist.musts.filter((m) => m.level === lv).every((m) => statuses[m.id]?.status === "met");
  const l2 = all("L2");
  return { L2: l2, L3: l2 && all("L3") };
}

export async function run({ ports = ["js", "python"], pytest = "python3 -m pytest", external = {} } = {}) {
  const checklist = loadChecklist();
  // whitespace-insensitive: a README line break never decides a MUST
  const flat = (x) => String(x).replace(/\s+/g, " ");
  const docOk = (d) => { try { return flat(readFileSync(join(root, d.file), "utf8")).includes(flat(d.contains)); } catch { return false; } };
  const results = {};
  for (const p of PORTS) {
    let res = null;
    if (external[p]) res = runExternal(external[p]);
    else if (p === "js" && ports.includes("js")) res = { vectors: await jsVectors(), tests: runJs() };
    else if (p === "python" && ports.includes("python")) res = runPython(pytest);
    const statuses = {};
    for (const m of checklist.musts) statuses[m.id] = judge(m, p, res, docOk);
    results[p] = { ran: !!res, statuses, levels: res ? levels(checklist, statuses) : { L2: false, L3: false } };
  }
  return { spec: checklist.spec, checklist, results };
}

/** README must not claim a level the runner did not grant to every port it names (a plain text check) */
export function readmeClaims(results, text = readFileSync(join(root, "README.md"), "utf8")) {
  const wrong = [];
  for (const lv of ["L2", "L3"]) if (new RegExp(`AVAD 0\\.2 ${lv}[^\\n]*: met`).test(text) && !Object.values(results).some((r) => r.levels[lv])) wrong.push(lv);
  return wrong;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const a = process.argv.slice(2);
  const opt = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  const external = {};
  a.forEach((x, i) => { if (x === "--port") { const [k, ...v] = (a[i + 1] || "").split("="); if (k) external[k] = v.join("="); } });
  const out = await run({ ports: (opt("--ports") || "js,python").split(","), pytest: opt("--pytest") || "python3 -m pytest", external });
  let failed = false;
  if (a.includes("--json")) console.log(JSON.stringify(out.results, null, 2));
  else {
    for (const [p, r] of Object.entries(out.results)) {
      if (!r.ran) { console.log(`${p}: not run (no runner wired; claims nothing)`); continue; }
      const met = Object.values(r.statuses).filter((s) => s.status === "met").length;
      console.log(`${p}: ${met}/${out.checklist.musts.length} MUSTs met; ${out.spec} L2 ${r.levels.L2 ? "MET" : "not claimed"}, L3 ${r.levels.L3 ? "MET" : "not claimed"}`);
      for (const m of out.checklist.musts) { const s = r.statuses[m.id]; if (s.status !== "met") console.log(`  ${m.level} ${m.id}: ${s.status}${s.why ? ` (${s.why})` : ""}`); }
    }
  }
  for (const r of Object.values(out.results)) if (Object.values(r.statuses).some((s) => s.status === "failed")) failed = true;
  const wrong = readmeClaims(out.results);
  if (wrong.length) { console.error(`README.md claims ${wrong.join(", ")} but no port met it`); failed = true; }
  process.exit(failed ? 1 : 0);
}
