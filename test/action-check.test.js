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
import { renderSummary } from "../action/report.js";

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
