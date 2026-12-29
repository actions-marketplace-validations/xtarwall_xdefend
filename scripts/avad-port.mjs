// One port's evidence for the AVAD 0.2 L2/L3 runner (scripts/avad-conformance.mjs --port <name>="node scripts/avad-port.mjs <name>").
// Runs that port's identity-list and contain tests with XDEFEND_AVAD_REPORT set, then prints ONE JSON object on stdout:
//   { "vectors": { "<id>": true|false }, "tests": { "<name>": true|false } }
// vectors: every id in conformance/avad-l2-l3-cases.json; true only when the port's own replay of that case gave the recorded
//   answer (the replay writes the id to the report file after its last check). A case the port never reached (a test that
//   stopped at an earlier failure, a build that did not compile) stays false: the runner then fails closed.
// tests: the port's test results by name, in the form conformance/avad-l2-l3-checklist.json names them:
//   go      TestName (subtests TestName/sub)            rust    <test file>::<fn>
//   php     the T::test title                           ruby    Class#test_name
//   jvm     Class#method                                dotnet  Class.Method (every framework in
//                                                               XDEFEND_AVAD_DOTNET_FRAMEWORKS must pass, default net8.0,net10.0,net11.0)
// The port's own output goes to stderr (its tail only when a command failed). Usage: node scripts/avad-port.mjs <port>
import { readFileSync, readdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));

export function caseIds() {
  const c = JSON.parse(readFileSync(join(root, "conformance/avad-l2-l3-cases.json"), "utf8"));
  return [...c.sequences, ...c.orders, ...c.responses].map((x) => x.id);
}

/** `go test -json` lines -> { TestName[/sub]: pass } (skip = false) */
export function parseGoJson(text) {
  const out = {};
  for (const line of String(text).split("\n")) {
    if (!line.startsWith("{")) continue;
    let j; try { j = JSON.parse(line); } catch { continue; }
    if (j.Test && (j.Action === "pass" || j.Action === "fail" || j.Action === "skip")) out[j.Test] = j.Action === "pass";
  }
  return out;
}

/** libtest lines "test name ... ok|FAILED|ignored" -> { "<prefix>::name": pass } */
export function parseLibtest(text, prefix) {
  const out = {};
  for (const m of String(text).matchAll(/^test (\S+) \.\.\. (ok|FAILED|ignored)\s*$/gm)) out[`${prefix}::${m[1]}`] = m[2] === "ok";
  return out;
}

/** php tests/run.php lines "ok   <title> (0.01s)" / "FAIL <title>" -> { title: pass } */
export function parsePhp(text) {
  const out = {};
  for (const m of String(text).matchAll(/^(ok  |FAIL) (.+?)(?: \(\d+\.\d+s\))?$/gm)) out[m[2]] = m[1] === "ok  ";
  return out;
}

/** minitest -v lines "Class#test_x = 0.01 s = ." -> { "Class#test_x": pass } */
export function parseMinitest(text) {
  const out = {};
  for (const m of String(text).matchAll(/^(\w+#\w+) = [\d.]+ s = ([.FES])$/gm)) out[m[1]] = m[2] === ".";
  return out;
}

const unXml = (s) => s.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** surefire TEST-*.xml -> { "Class#method": pass } */
export function parseSurefire(xml) {
  const out = {};
  for (const m of String(xml).matchAll(/<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g)) {
    const cls = /classname="([^"]*)"/.exec(m[1]), name = /\sname="([^"]*)"/.exec(m[1]);
    if (!cls || !name) continue;
    out[`${unXml(cls[1]).split(".").pop()}#${unXml(name[1]).replace(/\(.*\)$/, "")}`] = !/<(failure|error|skipped)\b/.test(m[3] || "");
  }
  return out;
}

/** VSTest .trx -> { "Class.Method": pass } */
export function parseTrx(xml) {
  const out = {};
  for (const m of String(xml).matchAll(/<UnitTestResult\b([^>]*)>/g)) {
    const name = /\stestName="([^"]*)"/.exec(m[1]), outcome = /\soutcome="([^"]*)"/.exec(m[1]);
    if (!name) continue;
    const parts = unXml(name[1]).replace(/\(.*\)$/, "").split(".");
    out[parts.slice(-2).join(".")] = outcome?.[1] === "Passed";
  }
  return out;
}

function sh(cmd, args, cwd, env) {
  const r = spawnSync(cmd, args, { cwd, env: { ...process.env, ...env }, encoding: "utf8", maxBuffer: 256 << 20 });
  if (r.error || r.status !== 0) {
    const tail = `${r.stdout || ""}\n${r.stderr || ""}`.split("\n").slice(-60).join("\n");
    process.stderr.write(`avad-port: ${cmd} ${args.join(" ")} (in ${cwd}) exited ${r.error ? r.error.message : r.status}\n${tail}\n`);
  }
  return r;
}

const readMarks = (file) => { try { return new Set(readFileSync(file, "utf8").split("\n").filter(Boolean)); } catch { return new Set(); } };

/** runs one port; -> { vectors, tests } */
export function runPort(port) {
  const dir = mkdtempSync(join(tmpdir(), `avad-${port}-`));
  try {
    const report = join(dir, "marks.txt"), env = { XDEFEND_AVAD_REPORT: report };
    let tests = {}, marks;
    if (port === "go") {
      tests = parseGoJson(sh("go", ["test", "-count=1", "-json", "."], join(root, "go"), env).stdout);
    } else if (port === "rust") {
      for (const t of ["identity_list", "identity_guard", "contain"]) {
        Object.assign(tests, parseLibtest(sh("cargo", ["test", "--quiet", "--test", t, "--", "--format=pretty"], join(root, "rust"), env).stdout, t));
      }
    } else if (port === "php") {
      for (const f of ["identity list", "contain: "]) Object.assign(tests, parsePhp(sh("php", ["-n", "tests/run.php", f], join(root, "php"), env).stdout));
    } else if (port === "ruby") {
      const files = ["test/test_identity_list.rb", "test/test_contain.rb"].map((f) => `require File.expand_path(${JSON.stringify(f)})`).join("; ");
      const bundled = existsSync(join(root, "ruby/Gemfile.lock"));
      const [cmd, ...pre] = bundled ? ["bundle", "exec", "ruby"] : ["ruby"];
      tests = parseMinitest(sh(cmd, [...pre, "-Ilib", "-e", files, "--", "-v"], join(root, "ruby"), env).stdout);
    } else if (port === "jvm") {
      const reports = join(root, "jvm/target/surefire-reports");
      rmSync(reports, { recursive: true, force: true });
      sh("mvn", ["-B", "-ntp", "-q", "test", "-Dtest=IdentityListTest,ContainTest", "-Dsurefire.failIfNoSpecifiedTests=false"], join(root, "jvm"), env);
      let files = [];
      try { files = readdirSync(reports).filter((f) => /^TEST-.*\.xml$/.test(f)); } catch { /* no reports: every test missing */ }
      for (const f of files) Object.assign(tests, parseSurefire(readFileSync(join(reports, f), "utf8")));
    } else if (port === "dotnet") {
      // every framework must pass: a vector or test counts only when it passed on each of them
      const fws = (process.env.XDEFEND_AVAD_DOTNET_FRAMEWORKS || "net8.0,net10.0,net11.0").split(",").filter(Boolean);
      const per = fws.map((fw) => {
        const rep = join(dir, `marks-${fw}.txt`), trx = join(dir, `r-${fw}.trx`);
        sh("dotnet", ["test", "tests/Xtarwall.XDefend.Tests/Xtarwall.XDefend.Tests.csproj", "-c", "Release", "-f", fw,
          "--filter", "FullyQualifiedName~IdentityListTests|FullyQualifiedName~ContainTests",
          "--logger", `trx;LogFileName=${trx}`], join(root, "dotnet"), { XDEFEND_AVAD_REPORT: rep });
        let x = ""; try { x = readFileSync(trx, "utf8"); } catch { /* no report */ }
        return { tests: parseTrx(x), marks: readMarks(rep) };
      });
      const names = new Set(per.flatMap((p) => Object.keys(p.tests)));
      for (const n of names) tests[n] = per.every((p) => p.tests[n] === true);
      marks = new Set(caseIds().filter((id) => per.length && per.every((p) => p.marks.has(id))));
    } else {
      throw new Error(`unknown port ${port} (go, rust, php, ruby, jvm, dotnet)`);
    }
    marks ??= readMarks(report);
    const vectors = {};
    for (const id of caseIds()) vectors[id] = marks.has(id);
    return { vectors, tests };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const port = process.argv[2];
  if (!port) { process.stderr.write("usage: node scripts/avad-port.mjs <go|rust|php|ruby|jvm|dotnet>\n"); process.exit(2); }
  const out = runPort(port);
  const v = Object.values(out.vectors), t = Object.values(out.tests);
  process.stderr.write(`avad-port ${port}: vectors ${v.filter(Boolean).length}/${v.length}, tests ${t.filter(Boolean).length}/${t.length} passed\n`);
  process.stdout.write(JSON.stringify(out) + "\n");
}
