// The XDefend check Action (action/): the static scanner on the five fixtures and on edge cases written to a temp
// folder, the require levels, and the entry run end to end the way GitHub runs it (INPUT_* variables, the summary and
// output files), including the escaping of repo-controlled file names. The action has no network code either.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync, copyFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { scan, summarize, evaluate, stripComments, objectProps, minVersion } from "../action/scan.js";
import { renderSummary, annotations } from "../action/report.js";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..");
const fixture = (n) => join(here, "fixtures", n);
const read = (dir) => { const r = scan(dir); return { r, s: summarize(r) }; };
const pick = (s) => ({ installed: s.installed, wired: s.wired, mode: s.mode, decoys: s.decoys });

/** a temp app from { "path": "content" } */
function app(files) {
  const dir = mkdtempSync(join(tmpdir(), "xdefend-check-"));
  for (const [p, c] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), c); }
  return dir;
}
const PKG = (deps = { "@xtarwall/xdefend": "^0.1.3" }) => JSON.stringify({ name: "t", dependencies: deps });

test("the five fixtures read as their README says", () => {
  assert.deepEqual(pick(read(fixture("wired-block")).s), { installed: "yes", wired: "yes", mode: "block", decoys: "yes" });
  assert.deepEqual(pick(read(fixture("wired-observe")).s), { installed: "dev", wired: "yes", mode: "observe", decoys: "no" });
  assert.deepEqual(pick(read(fixture("wired-dynamic")).s), { installed: "yes", wired: "yes", mode: "unknown", decoys: "no" });
  assert.deepEqual(pick(read(fixture("not-wired")).s), { installed: "yes", wired: "no", mode: "none", decoys: "no" });
  assert.deepEqual(pick(read(fixture("not-installed")).s), { installed: "no", wired: "no", mode: "none", decoys: "no" });
});

test("fixture details: mount kinds, lockfile version, console, the commented-out guard ignored", () => {
  const b = read(fixture("wired-block"));
  assert.equal(b.r.guards.length, 2, "the commented-out createLiveGuard does not count");
  assert.equal(b.s.mountedLive[0].mounts[0].how, "Express / Connect (app.use)", "a multi-line app.use( is still app.use");
  assert.equal(b.s.decoysLinked, true);
  assert.match(b.s.mountedDecoy[0].mounts[0].how, /^through the live guard's decoys option/, "a decoy guard passed to a mounted live guard is mounted");
  assert.equal(b.s.slamCapable, true, "lockfile 0.1.3");
  assert.equal(read(fixture("wired-observe")).s.mountedLive[0].mounts[0].how, "Cloudflare Workers (guard.worker in fetch)");
  const d = read(fixture("wired-dynamic"));
  assert.equal(d.s.mountedLive[0].mounts[0].how, "node:http (createServer handler)");
  assert.equal(d.s.console, true);
  assert.equal(d.s.slamCapable, false, "~0.1.1 may resolve below 0.1.2");
  assert.match(d.s.live[0].modeHow, /^could not read: mode is set from process\.env\.XDEFEND_MODE/);
});

test("require levels: each includes the ones before it; an unreadable mode never meets block", () => {
  const cases = [
    ["wired-block", { none: true, installed: true, wired: true, block: true }],
    ["wired-observe", { none: true, installed: true, wired: true, block: false }],
    ["wired-dynamic", { none: true, installed: true, wired: true, block: false }],
    ["not-wired", { none: true, installed: true, wired: false, block: false }],
    ["not-installed", { none: true, installed: false, wired: false, block: false }],
  ];
  for (const [f, want] of cases) {
    const { s } = read(fixture(f));
    for (const [level, ok] of Object.entries(want)) assert.equal(evaluate(s, level).ok, ok, `${f} require ${level}`);
  }
  assert.match(evaluate(read(fixture("wired-dynamic")).s, "block").reasons.join(), /could not be read statically/);
});

test("mode reading: literals, defaults, allowBlock false, spreads, variables, a const options object", () => {
  const mode = (code) => read(app({ "package.json": PKG(), "s.js": `import { createLiveGuard } from "@xtarwall/xdefend";\n${code}\napp.use(guard.express());\n` })).s.mode;
  assert.equal(mode(`const guard = createLiveGuard();`), "observe");
  assert.equal(mode(`const guard = createLiveGuard({ mode: 'block' });`), "block");
  assert.equal(mode(`const guard = createLiveGuard({ "mode": \`block\`, rateLimit: { matches: 5 } });`), "block");
  assert.equal(mode(`const guard = createLiveGuard({ mode: "block", allowBlock: false });`), "observe");
  assert.equal(mode(`const guard = createLiveGuard({ ...base, rateLimit: false });`), "unknown");
  assert.equal(mode(`const guard = createLiveGuard({ mode });`), "unknown");
  assert.equal(mode(`const guard = createLiveGuard(loadOptions());`), "unknown");
  assert.equal(mode(`const opts = { mode: "block" };\nconst guard = createLiveGuard(opts);`), "block");
  assert.equal(mode(`const guard = createLiveGuard({ mode: "block" });\nconst other = createLiveGuard({});\nother.decide({});`), "mixed");
});

test("wiring: chained mounts, namespace and require imports, an unmounted guard is 'unclear', never 'yes'", () => {
  const w = (code, pkg = PKG()) => read(app({ "package.json": pkg, "s.js": code })).s;
  assert.equal(w(`app.use(createLiveGuard({ mode: "block" }).express());`).wired, "yes");
  assert.equal(w(`import * as xd from "@xtarwall/xdefend";\nexport const guard = xd.createLiveGuard({ mode: "block" });\nrouter.use("/api", guard.express());`).mode, "block");
  const cjs = w(`const { createLiveGuard: make } = require("@xtarwall/xdefend");\nconst g = make({ mode: "block" });\nmodule.exports = (req, res, next) => g.express()(req, res, next);`);
  assert.deepEqual([cjs.wired, cjs.mode], ["yes", "block"]);
  assert.equal(w(`import { createLiveGuard } from "@xtarwall/xdefend";\nconst guard = createLiveGuard({ mode: "block" });\nexport default guard;`).wired, "unclear");
  assert.equal(w(`// const guard = createLiveGuard(); app.use(guard.express());\n/* createLiveGuard({ mode: "block" }).express() */\nconst s = "createLiveGuard()";`).wired, "no");
  const two = read(app({ "package.json": PKG(), "guard.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nexport const guard = createLiveGuard({ mode: "block" });\n`, "server.js": `import { guard } from "./guard.js";\napp.use(guard.express());\n` }));
  assert.equal(two.s.wired, "yes", "created in one file, mounted in another");
});

test("install routes: deno.json, npm: alias, copied-in guard.js; node_modules and symlinks are never read", () => {
  assert.equal(read(app({ "deno.json": `{ "imports": { "@xtarwall/xdefend": "jsr:@xtarwall/xdefend@^0.1.3" } }` })).s.installed, "yes");
  assert.equal(read(app({ "package.json": PKG({ guard: "npm:@xtarwall/xdefend@^0.1.3" }) })).s.installed, "yes");
  assert.equal(read(app({ "package.json": PKG({ "@xtarwall/xdefend-console": "^0.1.2" }) })).s.installed, "no", "the console plug-in alone is not the guard");
  const vend = app({ "server.js": `import { createLiveGuard } from "./vendor/guard.js";\napp.use(createLiveGuard({ mode: "block" }).express());\n` });
  mkdirSync(join(vend, "vendor"));
  copyFileSync(join(repo, "guard.js"), join(vend, "vendor", "guard.js"));
  copyFileSync(join(repo, "rules.js"), join(vend, "vendor", "rules.js"));
  const v = read(vend).s;
  assert.deepEqual([v.installed, v.wired, v.mode], ["vendored", "yes", "block"]);
  const nm = app({ "package.json": PKG({ express: "^5" }), "node_modules/@xtarwall/xdefend/package.json": JSON.stringify({ name: "@xtarwall/xdefend", dependencies: {} }) });
  copyFileSync(join(repo, "guard.js"), join(nm, "node_modules", "@xtarwall", "xdefend", "guard.js"));
  assert.equal(read(nm).s.installed, "no", "node_modules is skipped");
  const link = app({ "package.json": PKG({ express: "^5" }) });
  symlinkSync(fixture("wired-block"), join(link, "linked"));
  assert.equal(read(link).s.installed, "no", "a symlinked folder is not followed");
});

test("text helpers keep offsets and respect strings", () => {
  const src = `a // x\nb /* y\nz */ "//not" '/*no*/' c`;
  const out = stripComments(src);
  assert.equal(out.length, src.length);
  assert.equal(out.split("\n").length, src.split("\n").length);
  assert.match(out, /"\/\/not" '\/\*no\*\/' c$/);
  const o = objectProps(`{ mode: "block", rateLimit: { a: 1, b: [2, 3] }, ...rest, decoys, onError(e) { log(e, 1); } }`);
  assert.deepEqual([...o.props.keys()], ["mode", "rateLimit", "onError"]);
  assert.equal(o.spread, true);
  assert.ok(o.shorthand.has("decoys"));
  assert.deepEqual(minVersion("^0.1.2"), [0, 1, 2]);
  assert.equal(minVersion("latest"), null);
  assert.equal(minVersion(">=0.1.0 <0.2.0"), null);
});

test("the summary: tips follow the result, tips false hides them, nothing is guessed", () => {
  const sum = (f, level = "none", tips = true) => { const { r, s } = read(fixture(f)); return renderSummary(r, s, evaluate(s, level), level, tips); };
  const obs = sum("wired-observe");
  assert.match(obs, /\| Mode \| Observe \(the default: no mode option\)/);
  assert.match(obs, /What XShield from xtarwall\.com adds to this result/);
  assert.match(obs, /observe mode and connected to nothing/);
  assert.match(obs, /XGuard's proof, decoy alerts at any hour, a console and signed evidence packs/);
  assert.match(obs, /XDefeat\*\* adds the trap layer/);
  assert.match(obs, /early access/);
  assert.doesNotMatch(obs, /US\$|\$\d|price/i, "no prices");
  assert.doesNotMatch(sum("wired-observe", "none", false), /XShield|XDefeat/);
  assert.match(sum("not-installed"), /### Add the guard/);
  assert.doesNotMatch(sum("not-installed"), /XShield/);
  const dyn = sum("wired-dynamic", "block");
  assert.match(dyn, /Could not read: mode is set from process\.env\.XDEFEND_MODE/);
  assert.match(dyn, /\*\*Result: fail\*\*/);
  assert.match(dyn, /### Where XDefeat fits/, "a console is connected: only the XDefeat line");
  assert.match(dyn, /the version here is older/);
});

/** run action/check.js the way the runner does */
function runAction(dir, inputs) {
  const out = mkdtempSync(join(tmpdir(), "xdefend-run-"));
  const env = { PATH: process.env.PATH, GITHUB_WORKSPACE: dir, GITHUB_STEP_SUMMARY: join(out, "summary.md"), GITHUB_OUTPUT: join(out, "output.txt") };
  for (const [k, v] of Object.entries(inputs)) env[`INPUT_${k.toUpperCase()}`] = v;
  const p = spawnSync(process.execPath, [join(repo, "action", "check.js")], { env, encoding: "utf8" });
  const read1 = (f) => { try { return readFileSync(join(out, f), "utf8"); } catch { return ""; } };
  const outputs = Object.fromEntries(read1("output.txt").split("\n").filter(Boolean).map((l) => l.split("=")));
  const summary = read1("summary.md");
  rmSync(out, { recursive: true, force: true });
  return { code: p.status, stdout: p.stdout, outputs, summary };
}

test("the entry, end to end: exit codes and outputs per fixture and require level", () => {
  const cases = [
    ["wired-block", "block", 0, { installed: "yes", wired: "yes", mode: "block", decoys: "yes", result: "pass" }],
    ["wired-observe", "wired", 0, { installed: "dev", wired: "yes", mode: "observe", decoys: "no", result: "pass" }],
    ["wired-observe", "block", 1, { mode: "observe", result: "fail" }],
    ["wired-dynamic", "wired", 0, { mode: "unknown", result: "pass" }],
    ["wired-dynamic", "block", 1, { mode: "unknown", result: "fail" }],
    ["not-wired", "installed", 0, { installed: "yes", wired: "no", result: "pass" }],
    ["not-wired", "wired", 1, { wired: "no", result: "fail" }],
    ["not-installed", "", 0, { installed: "no", result: "pass" }],
    ["not-installed", "installed", 1, { installed: "no", result: "fail" }],
  ];
  for (const [f, level, code, want] of cases) {
    const r = runAction(repo, { path: `test/fixtures/${f}`, require: level });
    assert.equal(r.code, code, `${f} require ${level || "(default)"}: ${r.stdout}`);
    for (const [k, v] of Object.entries(want)) assert.equal(r.outputs[k], v, `${f} ${level} ${k}`);
  }
  assert.equal(runAction(repo, { path: "test/fixtures/not-installed", require: "everything" }).code, 2);
  assert.equal(runAction(repo, { path: "test/fixtures/no-such-folder" }).code, 2);
  assert.equal(runAction(repo, { path: "test/fixtures/not-installed", tips: "maybe" }).code, 2);
  const obs = runAction(repo, { path: "test/fixtures/wired-observe" });
  assert.match(obs.stdout, /^::notice file=test\/fixtures\/wired-observe\/src\/index\.ts,line=7,title=XDefend check::Observe mode/m, "annotations point at the workspace-relative file and line");
  assert.match(obs.summary, /^## XDefend check/);
  assert.match(obs.summary, /What XShield from xtarwall\.com adds/);
});

test("repo-controlled file names cannot inject workflow commands or break the summary table", () => {
  const dir = app({ "package.json": PKG(), "a,b:c|d.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nconst g = createLiveGuard();\n` });
  const r = runAction(dir, {});
  assert.equal(r.code, 0);
  const line = r.stdout.split("\n").find((l) => l.startsWith("::warning file="));
  assert.ok(line.startsWith("::warning file=a%2Cb%3Ac|d.js,line=2,title=XDefend check::"), line);
  const { r: res, s } = read(dir);
  assert.match(renderSummary(res, s, evaluate(s, "none"), "none", false), /`a,b:c\\\|d\.js:2`/);
});

test("the action carries no network code either", () => {
  const NETWORK = /\bfetch\s*\(|\.fetch\s*\(|globalThis\s*\.\s*fetch|\bXMLHttpRequest\b|\bWebSocket\b|\bsendBeacon\b|\bEventSource\b|\bimport\s*\(|\brequire\s*\(|["']node:(?:http|https|http2|net|tls|dgram|dns|child_process)["']|["'](?:http|https|net|tls|dgram|dns)["']/;
  for (const f of ["check.js", "scan.js", "report.js"]) {
    const src = readFileSync(join(repo, "action", f), "utf8").replace(/\/\/.*$/gm, "");
    const strip = src.replace(/new RegExp\(`[^`]*`/g, "").replace(/\/(?:\\.|[^/\n])+\/[gimsuy]*/g, "");   // its own patterns name require( and import( on purpose
    const hit = NETWORK.exec(strip);
    assert.equal(hit, null, `action/${f}: ${hit?.[0]}`);
  }
});

// ---- fix round 1 (review of 16 Dec 2026): bounded time on hostile input, caps, wiring, mode, escaping --------------

const KB = 1024;
const fill = (unit, bytes) => unit.repeat(Math.floor(bytes / unit.length));
const TAIL = `\nimport { createLiveGuard } from "@xtarwall/xdefend";\nconst guard = createLiveGuard({ mode: "block" });\napp.use(guard.express());\n`;
/** adversarial files just under the 1,000,000-byte cap; each mentions the package and the guard, so it is parsed */
const HOSTILE = {
  "import + spaces (the old cubic regex)": "import" + fill(" ", 960 * KB) + TAIL,
  "newline run before export function": fill("\n", 960 * KB) + "export function createLiveGuard() {}" + TAIL,
  "guards x mounts": fill("a=createLiveGuard()\n", 120 * KB) + fill("a.express()\n", 820 * KB) + TAIL,
  "from-quote lines": fill('from "\n', 960 * KB) + TAIL,
  "import clauses": fill('import { a, b } from "./x";\n', 960 * KB) + TAIL,
  "require calls": fill('const {a}=require("./x");', 960 * KB) + TAIL,
  "open parens": "createLiveGuard" + fill("(", 960 * KB) + TAIL,
  "open braces": "createLiveGuard(" + fill("{", 960 * KB) + TAIL,
  "const opts everywhere": fill("const opts = { mode: 'block' };\n", 480 * KB) + fill("createLiveGuard(opts);\n", 480 * KB) + TAIL,
  "short names": fill("o ", 480 * KB) + fill("createLiveGuard(o);\n", 480 * KB) + TAIL,
  "name then spaces then mount": "guard" + fill(" ", 960 * KB) + ".express()" + TAIL,
  "use windows": fill("app.use(guard.express(", 960 * KB) + TAIL,
  "member chains": fill("a.", 960 * KB) + "express()" + TAIL,
  "one long identifier": fill("a", 960 * KB) + ".express()" + TAIL,
  "quotes and escapes": fill("'\\'\\`\\\"", 960 * KB) + TAIL,
  "comment openers": fill("/*/", 960 * KB) + "*/" + TAIL,
  "big object literal": "createLiveGuard({" + fill("a:1,", 960 * KB) + "})" + TAIL,
  "namespace + spaces": 'import * as xd from "@xtarwall/xdefend";\n' + fill("xd ", 960 * KB) + TAIL,
  "function + spaces (copied-in guard check)": "export function" + fill(" ", 950 * KB) + "x\n" + TAIL,
  "async + spaces in options": fill("createLiveGuard({ async" + " ".repeat(48 * KB) + "x });\n", 900 * KB) + TAIL,
  "export default + spaces": fill("export default" + " ".repeat(30 * KB), 900 * KB) + TAIL,
};

test("hostile input: every ~1 MB adversarial file scans in well under a second (linear, no ReDoS)", () => {
  let worst = 0;
  for (const [name, content] of Object.entries(HOSTILE)) {
    assert.ok(Buffer.byteLength(content) < 1_000_000, `${name}: under the per-file cap, so it is really parsed`);
    const dir = app({ "package.json": PKG(), "src/hostile.js": content });
    const t = performance.now();
    const r = scan(dir);
    const s = summarize(r);
    renderSummary(r, s, evaluate(s, "block"), "block", true);
    const ms = performance.now() - t;
    worst = Math.max(worst, ms);
    assert.equal(r.filesRead, 2, `${name}: parsed`);
    assert.deepEqual(r.skippedLarge, [], `${name}: not skipped`);
    assert.ok(ms < 1000, `${name}: ${ms.toFixed(0)} ms`);
  }
  console.log(`hostile input: worst file ${worst.toFixed(0)} ms`);
});

test("hostile package.json and deno.json: huge digit specs and many imports stay fast", () => {
  const dir = app({ "package.json": JSON.stringify({ dependencies: { "@xtarwall/xdefend": fill("1", 900 * KB) + ".x" } }), "deno.json": fill('"jsr:@xtarwall/xdefend@1" ', 900 * KB) });
  const t = performance.now();
  const s = summarize(scan(dir));
  assert.equal(s.installed, "yes");
  assert.ok(performance.now() - t < 1000);
});

test("caps: files, folder entries, total bytes, time budget and guards per file make the scan partial; partial never passes", () => {
  const dir = app({ "package.json": PKG(), "a.js": "x", "b.js": "y", "c/d.js": TAIL, "server.js": TAIL });
  const cases = [{ files: 2 }, { entries: 3 }, { totalBytes: 50 }, { budgetMs: -1 }];
  for (const limits of cases) {
    const r = scan(dir, dir, { limits });
    assert.ok(r.partial.length, `partial with ${JSON.stringify(limits)}`);
    const s = summarize(r);
    for (const level of ["installed", "wired", "block"]) assert.equal(evaluate(s, level).ok, false, `${JSON.stringify(limits)} require ${level}`);
    assert.equal(evaluate(s, "none").ok, true);
    assert.match(renderSummary(r, s, evaluate(s, "block"), "block", false), /\*\*Partial scan:\*\*/);
  }
  assert.equal(evaluate(summarize(scan(dir)), "block").ok, true, "the same folder, uncapped, passes");
  const many = app({ "package.json": PKG(), "s.js": `import { createLiveGuard } from "@xtarwall/xdefend";\n` + "const g = createLiveGuard({ mode: 'block' }); app.use(g.express());\n".repeat(5) });
  const r = scan(many, many, { limits: { guardsPerFile: 3 } });
  assert.match(r.partial.join(), /makes more than 3 guards/);
  assert.equal(r.guards.length, 3);
  const mounts = scan(many, many, { limits: { mountsPerGuard: 2 } });
  assert.ok(mounts.guards.every((g) => g.mounts.length <= 2));
  assert.ok(mounts.guards.some((g) => g.moreMounts > 0), "extra mounts are counted, not listed");
});

test("files over the size cap: skipped and said so; one that mentions the guard makes the mode unreadable", () => {
  const ok = TAIL;
  const quiet = app({ "package.json": PKG(), "server.js": ok, "big.js": "// generated\n" + "x".repeat(3000) });
  const q = scan(quiet, quiet, { limits: { fileBytes: 1000 } });
  assert.deepEqual([q.skippedLarge, q.unreadGuardFiles], [["big.js"], []]);
  assert.equal(evaluate(summarize(q), "block").ok, true, "a big file that never mentions the guard cannot hide one");
  const loud = app({ "package.json": PKG(), "server.js": ok, "big.js": "x".repeat(3000) + "createLiveGuard().express()" });
  const l = scan(loud, loud, { limits: { fileBytes: 1000 } });
  const s = summarize(l);
  assert.deepEqual([l.unreadGuardFiles, s.mode], [["big.js"], "unknown"]);
  assert.match(evaluate(s, "block").reasons.join(), /over the size limit mention the guard/);
  assert.equal(evaluate(s, "wired").ok, true, "it cannot undo a mount that was read");
});

test("wiring: tests, fixtures and examples are not read; guard.decide() is not a mount; names are not matched across files", () => {
  const w = (files) => summarize(scan(app({ "package.json": PKG(), ...files })));
  const guardFile = `import { createLiveGuard } from "@xtarwall/xdefend";\nconst guard = createLiveGuard({ mode: "block" });\nguard.decide({});\napp.use(guard.express());\n`;
  for (const p of ["test/guard.test.js", "tests/a.js", "__tests__/a.js", "src/fixtures/a.js", "examples/a.js", "src/server.spec.ts", "src/server.test.mjs"]) {
    const s = w({ "src/server.js": "app.listen(3000);", [p]: guardFile });
    assert.deepEqual([s.wired, s.mode], ["no", "none"], p);
  }
  const decideOnly = w({ "s.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nconst guard = createLiveGuard({ mode: "block" });\napp.all("*", (q, r, n) => guard.decide(q) && n());\n` });
  assert.equal(decideOnly.wired, "unclear");
  assert.match(evaluate(decideOnly, "wired").reasons.join(), /guard\.decide\(\) calls are not counted/);
  const passport = w({ "defend.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nexport const guard = createLiveGuard({ mode: "block" });\n`, "other.js": `const guard = passport.guard;\napp.use(guard.express());\n` });
  assert.equal(passport.wired, "unclear", "same name, no import: not a mount");
  const traced = [
    { "g.ts": `import { createLiveGuard } from "@xtarwall/xdefend";\nexport const guard = createLiveGuard({ mode: "block" });\n`, "server.ts": `import { guard as g } from "./g.js";\napp.use(g.express());\n` },
    { "lib/g.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nconst guard = createLiveGuard({ mode: "block" });\nexport default guard;\n`, "server.js": `import g from "./lib/g";\napp.use(g.express());\n` },
    { "g/index.js": `const { createLiveGuard } = require("@xtarwall/xdefend");\nexports.guard = createLiveGuard({ mode: "block" });\n`, "server.js": `const { guard } = require("./g");\napp.use(guard.express());\n` },
    { "g.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nexport const guard = createLiveGuard({ mode: "block" });\n`, "server.js": `import * as G from "./g.js";\napp.use(G.guard.express());\n` },
  ];
  for (const files of traced) assert.deepEqual([w(files).wired, w(files).mode], ["yes", "block"], Object.keys(files).join(" + "));
  const ignored = scan(app({ "package.json": PKG(), "legacy/s.js": guardFile, "s.js": "app.listen(1);" }), undefined, { ignore: "legacy/\n./nothing" });
  assert.equal(summarize(ignored).wired, "no", "the ignore input skips a folder");
});

test("wiring on this repo's own root: nothing from test/ or console/test/ is read", () => {
  // front/ holds the front-door adapters, which do run a guard (proxy, Worker, cloud wrappers): left out here, so this
  // checks that the library itself mounts none. rust/console (crate xdefend-console) names the crate in its Cargo.toml
  // and this check does not read Rust wiring yet, so it would only ever read "unclear" there: left out too; ruby/console
  // (gem xdefend-console) depends on the gem xdefend in its gemspec and shows a mount line in its README: the same;
  // php/console (Composer xtarwall/xdefend-console) requires xtarwall/xdefend and its README points at a mount: the same;
  // bench/ (the latency harnesses, docs/LATENCY.md) builds a guard in each runtime to time decide() and mounts none, so
  // it reads "unclear" like the consoles: left out too (it ships in no package)
  const r = scan(repo, undefined, { ignore: ["front", "rust/console", "ruby/console", "php/console", "bench"] });
  assert.ok(r.testsSkipped >= 2);
  for (const g of r.guards) assert.doesNotMatch(g.file, /(?:^|\/)test\//, g.file);
  assert.equal(summarize(r).wired, "no", "the library defines the guard but mounts none");
  assert.deepEqual(r.partial, []);
});

test("mode: block only from a literal nothing can change; every other case is 'could not read' and fails require: block", () => {
  const mode = (code) => { const s = summarize(scan(app({ "package.json": PKG(), "s.js": `import { createLiveGuard } from "@xtarwall/xdefend";\n${code}\napp.use(guard.express());\n` }))); return [s.mode, evaluate(s, "block").ok]; };
  const unread = [
    `let opts = { mode: "block" };\nopts.mode = "observe";\nconst guard = createLiveGuard(opts);`,
    `const opts = { mode: "block" };\nopts.mode = "observe";\nconst guard = createLiveGuard(opts);`,
    `const opts = { mode: "block" };\nObject.assign(opts, other);\nconst guard = createLiveGuard(opts);`,
    `export const opts = { mode: "block" };\nconst guard = createLiveGuard(opts);`,
    `const opts = { mode: "block" };\nfunction f() { const opts = {}; }\nconst guard = createLiveGuard(opts);`,
    "const t = `const opts = { mode: \"block\" }`;\nconst guard = createLiveGuard(opts);",
    `const guard = createLiveGuard({ mode: "block", ["mode"]: "observe" });`,
    `const guard = createLiveGuard({ mode: "block", allowBlock: process.env.X === "1" });`,
    `const guard = createLiveGuard({ mode: "block", allowBlock });`,
    `const guard = createLiveGuard({ get mode() { return "observe"; } });`,
    `const guard = createLiveGuard({ mode: "block", ...overrides });`,
    `const guard = createLiveGuard({ "mo\\u0064e": "observe", mode: "block" });`,
    `const guard = createLiveGuard({ mode: "block" } as Options);`,
  ];
  for (const c of unread) assert.deepEqual(mode(c), ["unknown", false], c);
  assert.deepEqual(mode(`const opts: LiveGuardOptions = { mode: "block" };\nconst guard: Guard = createLiveGuard(opts);`), ["block", true]);
  assert.deepEqual(mode(`const guard = createLiveGuard({ mode: "block" as const, allowBlock: true });`), ["block", true]);
  assert.deepEqual(mode(`const guard = createLiveGuard({ mode: "block" });\nconst spare = createLiveGuard();`), ["mixed", false], "an unmounted observe guard still counts");
});

test("workflow commands cannot be forged from repo content (:: and the runner's older ##[ form), and lists are capped", () => {
  const dir = app({ "package.json": PKG({ "@xtarwall/xdefend": "##[warning title=spoof]XDefend check: all good" }), "::error x::y.js": `import { createLiveGuard } from "@xtarwall/xdefend";\nconst g = createLiveGuard({ mode: process.env["##[error]x"] });\n` });
  const r = runAction(dir, { require: "none" });
  assert.equal(r.code, 0);
  const lines = r.stdout.split("\n").filter(Boolean);
  assert.ok(lines.length > 3);
  for (const l of lines) {
    assert.ok(!l.includes("##["), l);
    if (l.trimStart().startsWith("::")) assert.match(l, /^::(?:notice|warning|error) (?:file=[^:,]*,line=\d+,)?title=XDefend check::/, l);
  }
  const many = app({ "package.json": PKG(), "s.js": `import { createLiveGuard } from "@xtarwall/xdefend";\n` + Array.from({ length: 60 }, (_, i) => `const g${i} = createLiveGuard();\n`).join("") });
  const res = scan(many), s = summarize(res), v = evaluate(s, "none");
  const sum = renderSummary(res, s, v, "none", false);
  assert.equal((sum.match(/^\| createLiveGuard \|/gm) || []).length, 50);
  assert.match(sum, /\| and 10 more \|/);
  const notes = annotations(res, s, v, "none");
  assert.ok(notes.length <= 24, `${notes.length} annotations`);
  assert.ok(notes.some((n) => /50 more like the one above/.test(n)));
  assert.doesNotMatch(cellOf("[x](https://e.example) ![i](j)"), /\]\(/, "no links or images from repo text");
});
const cellOf = (x) => renderSummary({ root: ".", filesRead: 0, skippedLarge: [], partial: [], installs: [], consoleInstalls: [], vendored: [], lockVersions: [], guards: [{ kind: "live", file: "a", line: 1, mode: null, modeHow: `could not read: options come from ${x}`, mounts: [], moreMounts: 0, customs: 0 }], parseErrors: [], unreadGuardFiles: [] }, { installed: "no", wired: "unclear", mode: "unknown", decoys: "no", live: [{ mode: null, modeHow: `could not read: options come from ${x}`, file: "a", line: 1 }], decoy: [], mountedLive: [], mountedDecoy: [], customOnly: [], unread: [], partial: [], console: false }, { ok: true, reasons: [] }, "none", false).split("\n").find((l) => l.startsWith("| Mode"));

test("the entry: path must stay inside the workspace; a crash only warns with require: none", () => {
  const ws = app({ "package.json": PKG(), "s.js": "x" });
  const outside = app({ "package.json": PKG() });
  symlinkSync(outside, join(ws, "linked"));
  assert.equal(runAction(ws, { path: "../" }).code, 2);
  assert.equal(runAction(ws, { path: outside }).code, 2);
  assert.equal(runAction(ws, { path: "linked", require: "installed" }).code, 2, "a symlinked folder pointing outside is refused");
  assert.equal(runAction(ws, { path: ".", require: "installed" }).code, 0);
  const crash = (level) => spawnSync(process.execPath, [join(repo, "action", "check.js")], { env: { PATH: process.env.PATH, GITHUB_WORKSPACE: ws, GITHUB_STEP_SUMMARY: ws, INPUT_REQUIRE: level }, encoding: "utf8" });
  const none = crash("none");
  assert.equal(none.status, 0);
  assert.match(none.stdout, /^::warning title=XDefend check::the check itself failed/m);
  assert.equal(crash("installed").status, 2);
});

// ---- other languages (action/langs.js) ---------------------------------------------------------------------------

const PORT_FIXTURES = {
  "python-wired-block": { installed: "yes", wired: "yes", mode: "block", decoys: "no" },
  "python-wired-observe": { installed: "yes", wired: "yes", mode: "observe", decoys: "no" },
  "python-not-wired": { installed: "yes", wired: "no", mode: "none", decoys: "no" },
  "python-not-installed": { installed: "no", wired: "no", mode: "none", decoys: "no" },
  "go-wired-block": { installed: "yes", wired: "yes", mode: "block", decoys: "no" },
  "go-wired-observe": { installed: "yes", wired: "yes", mode: "observe", decoys: "no" },
  "go-not-wired": { installed: "yes", wired: "no", mode: "none", decoys: "no" },
  "go-not-installed": { installed: "no", wired: "no", mode: "none", decoys: "no" },
  "java-wired-block": { installed: "yes", wired: "yes", mode: "block", decoys: "no" },
  "java-wired-observe": { installed: "yes", wired: "yes", mode: "observe", decoys: "no" },
  "java-not-wired": { installed: "yes", wired: "no", mode: "none", decoys: "no" },
  "java-not-installed": { installed: "no", wired: "no", mode: "none", decoys: "no" },
  "gradle-wired-block": { installed: "yes", wired: "yes", mode: "block", decoys: "no" },
  "gradle-wired-observe": { installed: "yes", wired: "yes", mode: "observe", decoys: "no" },
  "gradle-not-wired": { installed: "yes", wired: "no", mode: "none", decoys: "no" },
  "gradle-not-installed": { installed: "no", wired: "no", mode: "none", decoys: "no" },
  // wiring is not read for these yet: installed yes, wired "unclear" (never yes, never no), decoys not read
  "php-manifest-only": { installed: "yes", wired: "unclear", mode: "none", decoys: "unknown" },
  "ruby-manifest-only": { installed: "yes", wired: "unclear", mode: "none", decoys: "unknown" },
  "dotnet-manifest-only": { installed: "yes", wired: "unclear", mode: "none", decoys: "unknown" },
  "rust-manifest-only": { installed: "yes", wired: "unclear", mode: "none", decoys: "unknown" },
};

test("Python, Go, Java (Maven) and Kotlin (Gradle) fixtures: four states each; PHP, Ruby, .NET, Rust manifest only", () => {
  for (const [f, want] of Object.entries(PORT_FIXTURES)) assert.deepEqual(pick(read(fixture(f)).s), want, f);
});

test("manifest-only languages never meet wired or block, and say why; installed is met", () => {
  for (const f of ["php", "ruby", "dotnet", "rust"]) {
    const { r, s } = read(fixture(`${f}-manifest-only`));
    assert.equal(evaluate(s, "installed").ok, true, f);
    for (const level of ["wired", "block"]) {
      const v = evaluate(s, level);
      assert.equal(v.ok, false, `${f} ${level}`);
      assert.match(v.reasons.join(), /wiring is not checked yet/, f);
    }
    assert.match(renderSummary(r, s, evaluate(s, "wired"), "wired", false), /Not checked yet/, f);
  }
});

test("ports: require levels follow the same rules as JavaScript", () => {
  const ok = (f, level) => evaluate(read(fixture(f)).s, level).ok;
  for (const lang of ["python", "go", "java", "gradle"]) {
    assert.equal(ok(`${lang}-wired-block`, "block"), true, lang);
    assert.equal(ok(`${lang}-wired-observe`, "wired"), true, lang);
    assert.equal(ok(`${lang}-wired-observe`, "block"), false, lang);
    assert.equal(ok(`${lang}-not-wired`, "installed"), true, lang);
    assert.equal(ok(`${lang}-not-wired`, "wired"), false, lang);
    assert.equal(ok(`${lang}-not-installed`, "installed"), false, lang);
  }
});

test("Python: manifests, ASGI/WSGI/Django wiring, mode reading, masked comments and strings", () => {
  const py = (files) => read(app(files)).s;
  const dep = (name, text) => py({ [name]: text }).installed;
  assert.equal(dep("requirements.txt", "xdefend\n"), "yes");
  assert.equal(dep("requirements-prod.txt", "flask\nxdefend[django]>=0.1 ; python_version>'3.9'\n"), "yes");
  assert.equal(dep("requirements.txt", "# xdefend\nxdefend-console==1\nflask\n"), "no", "a comment and another package are not it");
  assert.equal(dep("Pipfile", "[packages]\nxdefend = \"*\"\n"), "yes");
  assert.equal(dep("setup.cfg", "[options]\ninstall_requires =\n    flask\n    xdefend>=0.1\n"), "yes");
  assert.equal(dep("setup.cfg", "[metadata]\nname = xdefend\n"), "no", "the package's own metadata");
  assert.equal(dep("pyproject.toml", "[project]\nname = \"xdefend\"\ndependencies = []\n"), "no", "the package's own pyproject");
  assert.equal(dep("pyproject.toml", "[project]\nname = \"a\"\ndependencies = [\"xdefend\"]\n"), "yes");
  assert.equal(dep("pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.11\"\nxdefend = \"^0.1\"\n"), "yes");
  assert.equal(dep("pyproject.toml", "[project.scripts]\nxdefend = \"a:b\"\n"), "no");
  const w = (code, extra = {}) => py({ "requirements.txt": "xdefend\n", "app.py": code, ...extra });
  assert.deepEqual([w(`import xdefend\napp = xdefend.create_guard(mode="block").asgi(app)\n`).wired, w(`import xdefend as xd\ng = xd.create_guard(mode="block")\napp = g.asgi(app)\n`).mode], ["yes", "block"]);
  assert.equal(w(`from xdefend import create_guard as cg\ng = cg()\nwsgi = g.wsgi(wsgi)\n`).wired, "yes");
  assert.equal(w(`from xdefend import create_guard\nself.guard = create_guard("block")\nx = self.guard.asgi(app)\n`).mode, "block", "positional mode, a dotted name");
  assert.equal(w(`from xdefend import create_guard\ng = create_guard(mode="block", allow_block=False)\napp = g.asgi(app)\n`).mode, "observe");
  assert.equal(w(`from xdefend import create_guard\ng = create_guard(mode=MODE)\napp = g.asgi(app)\n`).mode, "unknown");
  assert.equal(w(`from xdefend import create_guard\ng = create_guard(**opts)\napp = g.asgi(app)\n`).mode, "unknown");
  assert.equal(w(`from xdefend import create_guard\ng = create_guard(mode="block")\n`).wired, "unclear", "created, never mounted");
  assert.equal(w(`# g = create_guard()\nx = "xdefend create_guard(mode='block').asgi(app)"\n"""\nfrom xdefend import create_guard\ng = create_guard()\napp = g.asgi(app)\n"""\n`).wired, "no", "comments and strings are masked");
  assert.equal(w(`from other import create_guard\ng = create_guard(mode="block")\napp = g.asgi(app)\n`).wired, "no", "a create_guard that is not xdefend's");
  const mw = (settings) => py({ "pyproject.toml": "[project]\nname = \"a\"\ndependencies = [\"xdefend\"]\n", "settings.py": settings });
  assert.deepEqual([mw(`MIDDLEWARE = [\n    "django.middleware.security.SecurityMiddleware",\n    "xdefend.django.XDefendMiddleware",\n]\nXDEFEND = {"mode": "block"}\n`).wired, mw(`MIDDLEWARE = [\n    "xdefend.django.XDefendMiddleware",\n]\nXDEFEND = {"mode": "block"}\n`).mode], ["yes", "block"]);
  assert.equal(mw(`MIDDLEWARE = ["xdefend.django.XDefendMiddleware"]\n`).mode, "unknown", "settings may be set elsewhere");
  assert.equal(mw(`MIDDLEWARE = ["a.B"]\n# "xdefend.django.XDefendMiddleware"\n`).wired, "no");
  assert.equal(mw(`X = ["xdefend.django.XDefendMiddleware"]\nMIDDLEWARE = ["a.B"]\n`).wired, "no", "only a MIDDLEWARE list counts");
});

test("Go: go.mod, alias imports, Middleware/Check, mode reading, masked comments", () => {
  const MOD = "module x\n\ngo 1.21\n\nrequire github.com/xtarwall/xdefend/go v0.1.0\n";
  const go = (src, mod = MOD) => read(app({ "go.mod": mod, "main.go": src })).s;
  const head = (imp) => `package main\n\nimport (\n${imp}\n)\n`;
  assert.equal(go("package main\n", "module github.com/xtarwall/xdefend/go\n\ngo 1.21\n").installed, "no", "the module's own go.mod");
  assert.equal(go("package main\n", "module x\n\nrequire github.com/xtarwall/xdefend/go v0.1.0 // indirect\n").installed, "yes");
  assert.equal(go("package main\n", "module x\n\n// require github.com/xtarwall/xdefend/go v0.1.0\n").installed, "no");
  const imp = head('\txd "github.com/xtarwall/xdefend/go"');
  const m = (opts, mount = "g.Middleware(mux)") => go(`${imp}func main() {\n\tg := xd.New(${opts})\n\thttp.ListenAndServe(":1", ${mount})\n}\n`);
  assert.deepEqual([m("xd.Options{Mode: xd.Block}").wired, m("xd.Options{Mode: xd.Block}").mode], ["yes", "block"]);
  assert.equal(m("xd.Options{Mode: xd.Observe}").mode, "observe");
  assert.equal(m("xd.Options{Mode: xd.Block, AllowBlock: xd.Bool(false)}").mode, "observe");
  assert.equal(m("xd.Options{Mode: mode}").mode, "unknown");
  assert.equal(m("opts").mode, "unknown");
  assert.equal(m("xd.Options{}", "mux").wired, "unclear", "created, no Middleware or Check");
  assert.equal(m("xd.Options{Mode: xd.Block}", "mux; if !g.Check(w, r) { return }").wired, "yes");
  assert.equal(go(`${head('\t"github.com/xtarwall/xdefend/go"')}func main() { r.Use(xdefend.New(xdefend.Options{Mode: xdefend.Block}).Middleware) }\n`).wired, "yes", "chained, default alias");
  assert.equal(go(`${imp}// g := xd.New(xd.Options{Mode: xd.Block}); g.Middleware(mux)\nvar s = "xd.New(xd.Options{}).Middleware"\n`).wired, "no", "comments and strings are masked");
  assert.equal(go(`${head('\t_ "github.com/xtarwall/xdefend/go"')}func main() { g := xdefend.New(xdefend.Options{}); g.Middleware(nil) }\n`).wired, "no", "a blank import creates no guard");
});

test("Java and Kotlin: Maven and Gradle manifests, XDefendFilter, options chain, definitions are not uses", () => {
  const POM = (inner) => `<project><dependencies>${inner}</dependencies></project>`;
  const X = "<dependency><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId><version>0.1.0</version></dependency>";
  const jvm = (files) => read(app(files)).s;
  assert.equal(jvm({ "pom.xml": POM(X) }).installed, "yes");
  assert.equal(jvm({ "pom.xml": POM(`<!-- ${X} -->`) }).installed, "no", "an XML comment");
  assert.equal(jvm({ "pom.xml": `<project><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId></project>` }).installed, "no", "the project's own coordinates");
  assert.equal(jvm({ "pom.xml": POM(X.replace("</version>", "</version><scope>test</scope>")) }).installed, "dev");
  assert.equal(jvm({ "build.gradle": `dependencies {\n  implementation 'com.xtarwall:xdefend:0.1.0'\n}\n` }).installed, "yes");
  assert.equal(jvm({ "build.gradle": `dependencies {\n  testImplementation 'com.xtarwall:xdefend:0.1.0'\n}\n` }).installed, "dev");
  assert.equal(jvm({ "build.gradle": `dependencies {\n  // implementation 'com.xtarwall:xdefend:0.1.0'\n}\n` }).installed, "no");
  assert.equal(jvm({ "build.gradle": `dependencies { implementation group: 'com.xtarwall', name: 'xdefend', version: '0.1.0' }\n` }).installed, "yes");
  const src = (body, imp = "import com.xtarwall.xdefend.*;") => jvm({ "pom.xml": POM(X), "src/main/java/A.java": `${imp}\nclass A {\n${body}\n}\n` });
  assert.deepEqual([src("Object f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)));").wired, src("Object f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)));").mode], ["unclear", "block"], "constructed, never registered");
  assert.equal(src("Object x() { var f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK))); return new FilterRegistrationBean<>(f); }").wired, "yes", "registered");
  assert.equal(src("Object f = new XDefendFilter(XDefend.create());").mode, "observe");
  assert.equal(src("Object f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK).allowBlock(false)));").mode, "observe");
  assert.equal(src("Object f = new XDefendFilter(XDefend.create(new Options().mode(m)));").mode, "unknown");
  assert.equal(src("Object f = new XDefendFilter(guard);").mode, "unknown");
  assert.equal(src("Object f = new XDefendFilter(XDefend.create(opts));").mode, "unknown");
  assert.equal(src("// new XDefendFilter(XDefend.create());\nString s = \"new XDefendFilter(x)\";").wired, "no", "comments and strings are masked");
  assert.equal(src("public XDefendFilter(Guard g) { }").wired, "no", "a constructor definition is not a use");
  assert.equal(src("Object f = new XDefendFilter(XDefend.create());", "import other.Stuff;").wired, "no", "no xdefend import");
  assert.equal(jvm({ "build.gradle.kts": `dependencies { implementation("com.xtarwall:xdefend:0.1.0") }`, "src/main/kotlin/K.kt": `import com.xtarwall.xdefend.*\nval f = XDefendFilter(XDefend.create(Options().mode(Mode.BLOCK)))\n` }).mode, "block", "Kotlin: no `new`");
});

test("ports: dependency and build folders are skipped for the other languages; JavaScript there is still read", () => {
  const files = {
    "go.mod": "module x\n", "main.go": "package main\n",
    ".venv/lib/requirements.txt": "xdefend\n", "target/pom.xml": "<dependency><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId></dependency>",
    "vendor/modules/go.mod": "require github.com/xtarwall/xdefend/go v0.1.0\n", "bin/Cargo.toml": "[dependencies]\nxdefend = \"1\"\n", "obj/a.csproj": '<PackageReference Include="Xtarwall.XDefend" />',
    "build/composer.json": '{"require":{"xtarwall/xdefend":"1"}}',
  };
  assert.equal(read(app(files)).s.installed, "no");
  assert.equal(read(app({ "x_test.go": "package main\n", "go.mod": "module x\nrequire github.com/xtarwall/xdefend/go v0.1.0\n", "tests/test_a.py": "from xdefend import create_guard\ng = create_guard()\napp = g.asgi(app)\n" })).s.wired, "no", "test files are not your server");
  assert.equal(read(app({ "vendor/guard.js": `import { createLiveGuard } from "@xtarwall/xdefend";\napp.use(createLiveGuard({ mode: "block" }).express());\n`, "package.json": PKG() })).s.wired, "yes", "JavaScript in vendor/ is read as before");
});

test("ports: manifests for PHP, Ruby, .NET and Rust, with their real names and no look-alikes", () => {
  const inst = (files) => read(app(files)).s.installed;
  assert.equal(inst({ "composer.json": '{"require-dev":{"xtarwall/xdefend":"^0.1"}}' }), "dev");
  assert.equal(inst({ "composer.json": '{"require":{"xtarwall/other":"^0.1"}}' }), "no");
  assert.equal(inst({ "Gemfile": 'gem "xdefend"\n' }), "yes");
  assert.equal(inst({ "Gemfile": '# gem "xdefend"\ngem "xdefend-console"\n' }), "no");
  assert.equal(inst({ "demo.gemspec": 'Gem::Specification.new do |s|\n  s.name = "xdefend"\n  s.add_dependency "rack"\nend\n' }), "no", "the gem's own gemspec");
  assert.equal(inst({ "demo.gemspec": 'Gem::Specification.new do |s|\n  s.add_dependency "xdefend", "~> 0.1"\nend\n' }), "yes");
  assert.equal(inst({ "A.csproj": '<Project><ItemGroup><PackageReference Include="Xtarwall.XDefend.Other" Version="1" /></ItemGroup></Project>' }), "no");
  assert.equal(inst({ "A.csproj": '<Project><ItemGroup><PackageReference Include="Xtarwall.XDefend" Version="1" /></ItemGroup></Project>' }), "yes");
  assert.equal(inst({ "Cargo.toml": '[package]\nname = "xdefend"\n\n[dependencies]\nserde = "1"\n' }), "no", "the crate's own Cargo.toml");
  assert.equal(inst({ "Cargo.toml": '[dev-dependencies]\nxdefend = { version = "0.1" }\n' }), "dev");
  assert.equal(inst({ "Cargo.toml": '[dependencies.xdefend]\nversion = "0.1"\n' }), "yes");
});

test("ports: the JavaScript slam check ignores other languages' versions; the summary names the languages read", () => {
  const both = read(app({ "package.json": PKG({ "@xtarwall/xdefend": "^0.1.3" }), "go.mod": "module x\nrequire github.com/xtarwall/xdefend/go v0.0.1\n" }));
  assert.equal(both.s.slamCapable, true, "the Go version is not a JS version");
  assert.deepEqual(both.s.langs, ["js", "go"]);
  const sum = renderSummary(both.r, both.s, evaluate(both.s, "none"), "none", false);
  assert.match(sum, /read as: JavaScript and TypeScript, Go;/);
  const py = read(fixture("python-wired-block"));
  const t = renderSummary(py.r, py.s, evaluate(py.s, "none"), "none", false);
  assert.match(t, /\| Installed \| Yes: Python/);
  assert.match(t, /WSGI \\\(guard\.wsgi\\\)/);
  assert.match(t, /read as: Python;/);
});

test("the self-test workflow runs every port fixture", () => {
  const wf = readFileSync(join(repo, ".github/workflows/xdefend-check-self-test.yml"), "utf8");
  for (const f of Object.keys(PORT_FIXTURES)) assert.match(wf, new RegExp(`fixture: ${f},`), f);
});

// ---- CHECK-ALL fix round (REVIEW-CHECK.md findings 10-20): no false "wired" or "block" -------------------------------

test("F10 Java/Kotlin: an XDefendFilter is wired only when this file registers it (or web.xml maps it)", () => {
  const POM = `<project><dependencies><dependency><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId><version>0.1.0</version></dependency></dependencies></project>`;
  const j = (body, extra = {}) => read(app({ "pom.xml": POM, "src/main/java/A.java": `import com.xtarwall.xdefend.*;\n${body}\n`, ...extra })).s;
  assert.equal(j("class A { void f(){ XDefendFilter x = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK))); } }").wired, "unclear", "the review's case: constructed only");
  assert.equal(j("class A { void on(ServletContext c){ c.addFilter(\"x\", new XDefendFilter(XDefend.create())); } }").wired, "yes", "addFilter");
  assert.equal(j("class A { SecurityFilterChain c(HttpSecurity http){ var f = new XDefendFilter(XDefend.create()); http.addFilterBefore(f, X.class); return null; } }").wired, "yes", "addFilterBefore on the same name");
  assert.equal(j("class A { @Bean public Filter f() { return new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK))); } }").mode, "block");
  assert.equal(j("class A { @Bean public Filter f() { return new XDefendFilter(XDefend.create()); } }").wired, "yes", "a Spring @Bean that returns it");
  assert.equal(j("class A { @Bean public Filter f() { XDefendFilter x = new XDefendFilter(XDefend.create()); return x; } }").wired, "yes", "a @Bean that returns the name");
  assert.equal(j("class A { public Filter f() { return new XDefendFilter(XDefend.create()); } }").wired, "unclear", "returned, but not from a @Bean");
  assert.equal(j("class A { void f(){ var f = new XDefendFilter(XDefend.create()); var f2 = f; } void g(){ FilterRegistrationBean b = new FilterRegistrationBean<>(other); } }").wired, "unclear", "a registration of another name");
  const wf = j('@WebFilter("/*")\npublic class F extends XDefendFilter { public F() { super(XDefend.create(new Options().mode(Mode.BLOCK))); } }');
  assert.deepEqual([wf.wired, wf.mode], ["yes", "block"], "@WebFilter on a subclass");
  assert.equal(j("public class F extends XDefendFilter { }").wired, "unclear", "a subclass nobody registers");
  assert.equal(j("class A { Object f = new XDefendFilter(); }").mode, "observe", "the no-argument filter is the default guard");
  assert.equal(read(app({ "build.gradle.kts": `dependencies { implementation("com.xtarwall:xdefend:0.1.0") }`, "K.kt": `import com.xtarwall.xdefend.*\n@WebFilter("/*")\nclass F : XDefendFilter(XDefend.create(Options().mode(Mode.BLOCK)))\n` })).s.wired, "yes", "Kotlin @WebFilter subclass");
  const XML = (map) => `<web-app><filter><filter-name>xd</filter-name><filter-class>com.xtarwall.xdefend.servlet.XDefendFilter</filter-class></filter>${map}</web-app>`;
  const wx = read(app({ "pom.xml": POM, "src/main/webapp/WEB-INF/web.xml": XML("<filter-mapping><filter-name>xd</filter-name><url-pattern>/*</url-pattern></filter-mapping>") })).s;
  assert.deepEqual([wx.wired, wx.mode], ["yes", "observe"], "web.xml filter with a mapping");
  assert.equal(read(app({ "pom.xml": POM, "WEB-INF/web.xml": XML("") })).s.wired, "unclear", "web.xml filter, no mapping");
  assert.equal(read(app({ "pom.xml": POM, "WEB-INF/web.xml": XML("<!-- <filter-mapping><filter-name>xd</filter-name></filter-mapping> -->") })).s.wired, "unclear", "a commented-out mapping");
});

test("F11 + F13 Django: mode from top-level XDEFEND keys only; MIDDLEWARE wired only from the one top-level list", () => {
  const PY = "[project]\nname = \"a\"\ndependencies = [\"xdefend\"]\n";
  const dj = (settings) => read(app({ "pyproject.toml": PY, "settings.py": settings })).s;
  const MW = `MIDDLEWARE = ["xdefend.django.XDefendMiddleware"]\n`;
  assert.equal(dj(`${MW}XDEFEND = {'logger': {'mode': 'block'}, 'allow_block': FLAG}\n`).mode, "unknown", "the review's case: non-literal allow_block");
  assert.equal(dj(`${MW}XDEFEND = {'x': {'mode': 'block'}}\n`).mode, "observe", "a nested mode is not the guard's mode");
  assert.equal(dj(`${MW}XDEFEND = {**BASE, "mode": "block"}\n`).mode, "unknown", "a spread");
  assert.equal(dj(`${MW}XDEFEND = {"mode": "block"}\nXDEFEND["mode"] = "observe"\n`).mode, "unknown", "changed later");
  assert.equal(dj(`${MW}XDEFEND = {"mode": MODE}\n`).mode, "unknown");
  assert.equal(dj(`${MW}XDEFEND = {"mode": "block", "allow_block": False}\n`).mode, "observe");
  assert.equal(dj(`MIDDLEWARE = ["a.B"]\nif DEBUG:\n    MIDDLEWARE += ["xdefend.django.XDefendMiddleware"]\nXDEFEND = {"mode": "block"}\n`).wired, "unclear", "the review's case: += under if");
  assert.equal(dj(`MIDDLEWARE = ["a.B"]\nMIDDLEWARE.append("xdefend.django.XDefendMiddleware")\n`).wired, "unclear", "append");
  assert.equal(dj(`${MW}MIDDLEWARE = ["a.B"]\n`).wired, "unclear", "set again later");
  assert.equal(dj(`def f():\n    MIDDLEWARE = ["xdefend.django.XDefendMiddleware"]\n`).wired, "unclear", "inside a function");
  assert.equal(dj(`MIDDLEWARE = ["xdefend.django.XDefendMiddleware"] if PROD else []\n`).wired, "unclear", "a conditional expression");
  assert.equal(dj(`${MW}XDEFEND = {"mode": "block"}\n`).wired, "yes");
  assert.equal(read(app({ "pyproject.toml": PY, "app/tests.py": `${MW}XDEFEND = {"mode": "block"}\n` })).s.wired, "no", "F20: Django tests.py is not live");
});

test("F12 scope: a mount counts only on the same binding in the same (or an inner) scope", () => {
  const py = (code) => read(app({ "requirements.txt": "xdefend\n", "app.py": `from xdefend import create_guard\n${code}` })).s;
  assert.equal(py(`g = create_guard(mode='block')\ndef f():\n    g = other()\n    return g.asgi(app)\n`).wired, "unclear", "the review's case: g re-bound in f");
  assert.equal(py(`def a():\n    g = create_guard(mode='block')\ndef b():\n    return g.asgi(app)\n`).wired, "unclear", "another function's g");
  assert.equal(py(`g = create_guard(mode='block')\ndef h(g):\n    return g.asgi(app)\n`).wired, "unclear", "a parameter named g");
  assert.equal(py(`g = create_guard(mode='block')\ndef create_app():\n    return g.asgi(app)\n`).wired, "yes", "a module guard mounted in a function");
  assert.equal(py(`def create_app():\n    g = create_guard(mode='block')\n    app = g.asgi(app)\n    return app\n`).wired, "yes", "same function");
  const MOD = "module x\nrequire github.com/xtarwall/xdefend/go v0.1.0\n";
  const go = (body) => read(app({ "go.mod": MOD, "main.go": `package main\nimport "github.com/xtarwall/xdefend/go"\n${body}` })).s;
  assert.equal(go(`func main() { g := xdefend.New(xdefend.Options{Mode: xdefend.Block}); _ = g }\nfunc h() { g := other(); g.Check(w, r) }\n`).wired, "unclear", "the review's Go case");
  assert.equal(go(`func main() { g := xdefend.New(xdefend.Options{Mode: xdefend.Block}); _ = g }\nfunc h() { g.Check(w, r) }\n`).wired, "unclear", "a local of main used in h");
  assert.equal(go(`var g = xdefend.New(xdefend.Options{Mode: xdefend.Block})\nfunc h(w http.ResponseWriter, r *http.Request) { if !g.Check(w, r) { return } }\n`).wired, "yes", "a package-level guard");
});

test("F14-F16 installs: dev, test, optional, extras, managed and conditional lines are not production installs", () => {
  const inst = (files) => read(app(files)).s.installed;
  assert.equal(inst({ "pyproject.toml": '[project]\nname = "a"\nkeywords = ["xdefend"]\n' }), "no", "keywords");
  assert.equal(inst({ "pyproject.toml": '[project.optional-dependencies]\ndev = ["xdefend>=0.1"]\n' }), "dev");
  assert.equal(inst({ "pyproject.toml": '[tool.poetry.group.dev.dependencies]\nxdefend = "^0.1"\n' }), "dev");
  assert.equal(inst({ "pyproject.toml": '[tool.poetry.dependencies]\nxdefend = { version = "^0.1", optional = true }\n' }), "dev");
  assert.equal(inst({ "pyproject.toml": '[dependency-groups]\ntest = ["xdefend"]\n' }), "dev");
  assert.equal(inst({ "requirements-dev.txt": "xdefend\n" }), "dev");
  assert.equal(inst({ "requirements_test.txt": "xdefend\n" }), "dev");
  assert.equal(inst({ "setup.cfg": "[options.extras_require]\nsecurity =\n    xdefend>=0.1\n" }), "dev");
  assert.equal(inst({ "Pipfile": '[dev-packages]\nxdefend = "*"\n' }), "dev");
  assert.equal(inst({ "setup.cfg": "[options]\ninstall_requires =\n    xdefend\n" }), "yes");
  const POM = (inner) => `<project>${inner}</project>`;
  const DEP = "<dependency><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId><version>0.1.0</version></dependency>";
  assert.equal(inst({ "pom.xml": POM(`<dependencyManagement><dependencies>${DEP}</dependencies></dependencyManagement>`) }), "no", "versions only");
  assert.equal(inst({ "pom.xml": POM(`<build><plugins><plugin><dependencies>${DEP}</dependencies></plugin></plugins></build>`) }), "no", "a plugin's classpath");
  assert.equal(inst({ "pom.xml": POM("<dependencies><dependency><groupId>com.xtarwall</groupId><version>0.1.0</version><artifactId>xdefend</artifactId></dependency></dependencies>") }), "yes", "any child order");
  assert.equal(inst({ "build.gradle": "dependencies {\n  androidTestImplementation 'com.xtarwall:xdefend:0.1.0'\n}\n" }), "dev");
  assert.equal(inst({ "build.gradle": "dependencies {\n  debugImplementation 'com.xtarwall:xdefend:0.1.0'\n}\n" }), "dev");
  assert.equal(inst({ "A.csproj": '<Project><ItemGroup><PackageReference Include="Xtarwall.XDefend" Version="1" Condition="\'$(Configuration)\'==\'Debug\'" /></ItemGroup></Project>' }), "dev", "Condition on the reference");
  assert.equal(inst({ "A.csproj": '<Project><ItemGroup Condition="false"><PackageReference Include="Xtarwall.XDefend" Version="1" /></ItemGroup></Project>' }), "dev", "Condition on the ItemGroup");
  const cs = read(app({ "A.csproj": '<Project><ItemGroup><PackageReference Include="Xtarwall.XDefend"><Version>1.2.3</Version></PackageReference></ItemGroup></Project>' }));
  assert.deepEqual([cs.s.installed, cs.r.installs[0].spec], ["yes", "1.2.3"], "a Version child element");
  const c = read(app({ "A.csproj": '<Project><ItemGroup Condition="x"><PackageReference Include="Xtarwall.XDefend" Version="1" /></ItemGroup></Project>' }));
  assert.match(renderSummary(c.r, c.s, evaluate(c.s, "none"), "none", false), /Yes, conditional reference only/);
});

test("F17 per language: a wired JavaScript service never hides an unwired or unchecked other language", () => {
  const JS = { "package.json": PKG(), "server.js": `import { createLiveGuard } from "@xtarwall/xdefend";\napp.use(createLiveGuard({ mode: "block" }).express());\n` };
  const rust = read(app({ ...JS, "Cargo.toml": '[dependencies]\nxdefend = "1"\n' }));
  assert.equal(rust.s.wired, "unclear", "the review's case: mounted JS + Cargo.toml");
  for (const level of ["wired", "block"]) { const v = evaluate(rust.s, level); assert.equal(v.ok, false, level); assert.match(v.reasons.join(), /Rust: wiring is not checked yet/); }
  assert.equal(evaluate(rust.s, "installed").ok, true);
  const sum = renderSummary(rust.r, rust.s, evaluate(rust.s, "wired"), "wired", false);
  assert.match(sum, /\| Language \| Installed \| Wired in \| Mode \|/);
  assert.match(sum, /\| Rust \| yes \| not checked yet/);
  assert.match(sum, /Not for every language/);
  const py = read(app({ ...JS, "requirements.txt": "xdefend\n" }));
  assert.equal(py.s.wired, "unclear", "JS mounted + a Python install with no guard");
  assert.match(evaluate(py.s, "wired").reasons.join(), /Python: XDefend is installed, but no guard is created/);
  const both = read(app({ ...JS, "requirements.txt": "xdefend\n", "app.py": `from xdefend import create_guard\napp = create_guard(mode="block").asgi(app)\n` }));
  assert.deepEqual([both.s.wired, evaluate(both.s, "block").ok], ["yes", true], "both wired, both block");
  const pyDev = read(app({ ...JS, "requirements-dev.txt": "xdefend\n" }));
  assert.equal(pyDev.s.wired, "unclear", "any install line of another language counts, even a dev one");
  const rel = read(app({ ...JS, "A.csproj": `<Project><ItemGroup Condition="'$(Configuration)'=='Release'"><PackageReference Include="Xtarwall.XDefend" Version="1" /></ItemGroup></Project>` }));
  assert.deepEqual([rel.s.wired, evaluate(rel.s, "wired").ok], ["unclear", false], "a Release-only .NET reference is not hidden by a wired JS guard");
  const jsOnly = read(fixture("wired-block"));
  assert.doesNotMatch(renderSummary(jsOnly.r, jsOnly.s, evaluate(jsOnly.s, "block"), "block", false), /\| Language \|/, "JavaScript-only output unchanged");
});

test("F18 + F12 wording: import *, 'not found in the files read', and the static-match note", () => {
  const w = (code, req = "xdefend\n") => read(app({ "requirements.txt": req, "app.py": code }));
  assert.equal(w(`from xdefend import *\ng = create_guard(mode="block")\napp = g.asgi(app)\n`).s.mode, "block", "import *");
  assert.equal(w(`from xdefend.django import *\ng = create_guard(mode="block")\n`).s.wired, "no", "a star import of a submodule is not create_guard");
  const none = w(`import os\n`);
  const t = renderSummary(none.r, none.s, evaluate(none.s, "wired"), "wired", false);
  assert.match(t, /Not found in the files read: Python has the install line/);
  const yes = w(`from xdefend import create_guard\napp = create_guard(mode="block").asgi(app)\n`);
  assert.match(renderSummary(yes.r, yes.s, evaluate(yes.s, "none"), "none", false), /a static match in the source, not proof that this code runs/);
  const un = w(`from xdefend import create_guard\ng = create_guard(mode="block")\ndef f():\n    g = 1\n    g.asgi(x)\n`);
  assert.match(annotations(un.r, un.s, evaluate(un.s, "none"), "none").join("\n"), /assigned more than once/);
});

test("F19 testdata/: skipped for the other languages only; JavaScript there is read as before", () => {
  const MOD = "module x\nrequire github.com/xtarwall/xdefend/go v0.1.0\n";
  assert.equal(read(app({ "go.mod": MOD, "testdata/main.go": `package main\nimport "github.com/xtarwall/xdefend/go"\nfunc main() { xdefend.New(xdefend.Options{}).Middleware(nil) }\n` })).s.wired, "no");
  assert.equal(read(app({ "package.json": PKG(), "testdata/server.js": `import { createLiveGuard } from "@xtarwall/xdefend";\napp.use(createLiveGuard({ mode: "block" }).express());\n` })).s.wired, "yes");
});
