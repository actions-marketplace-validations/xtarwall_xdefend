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
// Exit 1 (fails closed) when any evidence failed, when a port asked for (--ports / --port) gives no results, when a port
// that ran lacks a vector or named test its MUSTs need, or when any README.md in the repo claims a level for a port the
// runner did not grant it.
import { readFileSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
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

/** TAP lines "ok N - name" / "not ok N - name" (top level only) -> { name: pass }; a name seen twice passes only when
 *  every copy passed (a later passing test never hides a failing one of the same name) */
export function parseTap(text) {
  const out = {};
  for (const m of text.matchAll(/^(not ok|ok) \d+ - (.+?)(?: # (SKIP|TODO).*)?$/gm)) { const ok = m[1] === "ok" && !m[3]; out[m[2]] = m[2] in out ? out[m[2]] && ok : ok; }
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

/** status of one MUST for one port: "met" | "failed" | "gap" | "not run" (+ the evidence that failed or is missing).
 *  "not run" only for a port that gave no results at all; evidence missing from a port that ran (a renamed or deleted
 *  test, a vector the port did not replay) is "failed", never a quiet "not run". */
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
  if (bad.length || missing.length) return { status: "failed", why: [...bad, ...missing.map((x) => `missing ${x}`)].join("; ") };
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
  const requested = new Set([...ports.filter(Boolean), ...Object.keys(external)]);
  const unknown = [...requested].filter((p) => !PORTS.includes(p));
  for (const p of PORTS) {
    let res = null;
    if (external[p]) res = runExternal(external[p]);
    else if (p === "js" && ports.includes("js")) res = { vectors: await jsVectors(), tests: runJs() };
    else if (p === "python" && ports.includes("python")) res = runPython(pytest);
    const statuses = {};
    for (const m of checklist.musts) statuses[m.id] = judge(m, p, res, docOk);
    results[p] = { ran: !!res, requested: requested.has(p), statuses, levels: res ? levels(checklist, statuses) : { L2: false, L3: false } };
  }
  return { spec: checklist.spec, checklist, results, unknown };
}

const PORT_NAMES = [["js", /\b(?:JavaScript|JS|Node\.js|TypeScript)\b/], ["python", /\bPython\b/], ["go", /\bGo\b/], ["rust", /\bRust\b/],
  ["php", /\bPHP\b/], ["ruby", /\bRuby\b/], ["jvm", /\b(?:Java|Kotlin|JVM)\b/], ["dotnet", /\.NET\b|\bC#|\bdotnet\b/]];

/** every level claim in one README text (whitespace flattened). Fails closed: ANY mention of "AVAD 0.2 L2" / "L3" (also
 *  "L2 and L3", "L2/L3", "L1, L2 and L3") counts as a claim unless the words right after it say "not" ("L2 and L3: not
 *  claimed", "L3 is not met"). The ports a claim covers are the ones named in its sentence; a sentence naming none
 *  covers `defaultPorts` (every port for the root README, the port itself for python/README.md and the like). */
export function findClaims(text, defaultPorts = PORTS) {
  const flat = String(text).replace(/\s+/g, " ");
  const out = [];
  for (const m of flat.matchAll(/AVAD 0\.2 (L[123](?: ?(?:,|and|&|\/|or) ?L[123])*)\b/gi)) {
    const lvs = [...new Set([...m[1].matchAll(/L([23])/gi)].map((x) => `L${x[1]}`))];
    if (!lvs.length) continue;
    const endAt = m.index + m[0].length;
    if (/^\W*(?:\([^)]*\)\W*)?(?:(?:is|are|still|yet)\s+)*not\b/i.test(flat.slice(endAt, endAt + 80))) continue;
    const head = flat.slice(Math.max(0, m.index - 400), m.index), cut = Math.max(head.lastIndexOf(". "), head.lastIndexOf("! "), head.lastIndexOf("? "));
    const tail = flat.slice(endAt, endAt + 400), stop = tail.search(/[.!?](?:\s|$)/);
    const sentence = (cut >= 0 ? head.slice(cut + 2) : head) + m[0] + (stop >= 0 ? tail.slice(0, stop) : tail);
    const named = PORT_NAMES.filter(([, re]) => re.test(sentence)).map(([p]) => p);
    for (const lv of lvs) out.push({ level: lv, ports: named.length ? named : defaultPorts, text: sentence.trim().slice(0, 160) });
  }
  return out;
}

/** every README.md in the repo (dot folders, node_modules, vendor and build output skipped) -> [{ file, ports }] where
 *  ports is what a claim naming no port covers: the port for <port>/..., every port elsewhere */
export function readmeFiles(dir = root, rel = "", depth = 0) {
  const out = [];
  let ents = [];
  try { ents = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    if (e.name.startsWith(".") || ["node_modules", "vendor", "target", "bin", "obj", "build", "dist"].includes(e.name)) continue;
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory() && depth < 4) out.push(...readmeFiles(join(dir, e.name), r, depth + 1));
    else if (e.isFile() && e.name === "README.md") { const top = r.split("/")[0]; out.push({ file: r, ports: PORTS.includes(top) ? [top] : PORTS }); }
  }
  return out;
}

/** README claims the runner did not grant: each claimed level must be met by EVERY port the claim covers. `text` checks
 *  one text as the root README; without it every README.md in the repo is read. -> ["L2 for python (README.md)", ...] */
export function readmeClaims(results, text) {
  const docs = text === undefined ? readmeFiles().map((f) => ({ ...f, text: readFileSync(join(root, f.file), "utf8") })) : [{ file: "README.md", ports: PORTS, text }];
  const wrong = [];
  for (const d of docs) for (const c of findClaims(d.text, d.ports)) for (const p of c.ports) {
    if (results[p]?.levels?.[c.level] !== true) wrong.push(`${c.level} for ${p} (${d.file})`);
  }
  return [...new Set(wrong)];
}

/** why the runner must exit 1 (empty = exit 0): unknown ports, a requested port with no results, failed evidence,
 *  README claims not granted */
export function verdict(out, readme) {
  const why = [];
  for (const p of out.unknown || []) why.push(`unknown port ${p}`);
  for (const [p, r] of Object.entries(out.results)) {
    if (r.requested && !r.ran) why.push(`${p}: asked for but gave no results (command failed or printed no report)`);
    const f = Object.entries(r.statuses).filter(([, s]) => s.status === "failed").map(([id]) => id);
    if (f.length) why.push(`${p}: failed ${f.join(", ")}`);
  }
  for (const w of readmeClaims(out.results, readme)) why.push(`README claims ${w} but the runner did not grant it`);
  return why;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const a = process.argv.slice(2);
  const opt = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  const external = {};
  a.forEach((x, i) => { if (x === "--port") { const [k, ...v] = (a[i + 1] || "").split("="); if (k) external[k] = v.join("="); } });
  const out = await run({ ports: (opt("--ports") || "js,python").split(","), pytest: opt("--pytest") || "python3 -m pytest", external });
  if (a.includes("--json")) console.log(JSON.stringify(out.results, null, 2));
  else {
    for (const [p, r] of Object.entries(out.results)) {
      if (!r.ran) { console.log(`${p}: not run (${r.requested ? "ASKED FOR, gave no results" : "no runner wired; claims nothing"})`); continue; }
      const met = Object.values(r.statuses).filter((s) => s.status === "met").length;
      console.log(`${p}: ${met}/${out.checklist.musts.length} MUSTs met; ${out.spec} L2 ${r.levels.L2 ? "MET" : "not claimed"}, L3 ${r.levels.L3 ? "MET" : "not claimed"}`);
      for (const m of out.checklist.musts) { const s = r.statuses[m.id]; if (s.status !== "met") console.log(`  ${m.level} ${m.id}: ${s.status}${s.why ? ` (${s.why})` : ""}`); }
    }
  }
  const why = verdict(out);
  for (const w of why) console.error(`FAIL: ${w}`);
  process.exit(why.length ? 1 : 0);
}
