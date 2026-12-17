// XDefend check, the other languages (action/langs.js): every pathological input from the CHECK-ALL review
// (REVIEW-CHECK.md findings 1-9, plus a go.mod one) scans in well under a second, through scan() as the Action runs it.
// Each file is ~200-500 KB, under the 1 MB per-file cap, so it is really parsed. Where a cap stops the reader, the scan
// says so (partial), and a partial scan never meets a require level.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { scan, summarize, evaluate } from "../action/scan.js";
import { renderSummary } from "../action/report.js";
import { readSourceLang, readManifest } from "../action/langs.js";

function app(files) {
  const dir = mkdtempSync(join(tmpdir(), "xdefend-timing-"));
  for (const [p, c] of Object.entries(files)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), c); }
  return dir;
}
const R = (s, n) => s.repeat(n);
const MOD = "module x\nrequire github.com/xtarwall/xdefend/go v0.1.0\n";
const POM = "<project><dependencies><dependency><groupId>com.xtarwall</groupId><artifactId>xdefend</artifactId><version>0.1.0</version></dependency></dependencies></project>";
const GOIMP = 'package main\nimport "github.com/xtarwall/xdefend/go"\n';
const JIMP = "import com.xtarwall.xdefend.*;\n";

/** review finding -> files; `partial: true` = a cap must stop the reader and say so */
const CASES = {
  "F1 python: create_guard( x20000, none closes": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\n" + R("create_guard(", 20000) }, partial: true },
  "F1 go: xdefend.New( x20000": { files: { "go.mod": MOD, "main.go": GOIMP + R("xdefend.New(", 20000) }, partial: true },
  "F1 java: new XDefendFilter( x20000": { files: { "pom.xml": POM, "A.java": JIMP + R("new XDefendFilter(", 20000) }, partial: true },
  "F1 django: MIDDLEWARE=[ x20000": { files: { "requirements.txt": "xdefend\n", "settings.py": 'X = "xdefend.django.XDefendMiddleware"\n' + R("MIDDLEWARE=[", 20000) } },
  "F1 django: MIDDLEWARE=[ lines x20000": { files: { "requirements.txt": "xdefend\n", "settings.py": 'X = "xdefend.django.XDefendMiddleware"\n' + R("MIDDLEWARE=[\n", 20000) }, partial: true },
  "F2 python: a = create_guard() x20000 (mount search per guard)": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\n" + R("a = create_guard()\n", 20000) }, partial: true },
  "F2 python: one guard, a.asgi( x40000": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\na = create_guard()\n" + R("a.asgi(x)\n", 40000) }, partial: true },
  "F2 go: a := xdefend.New(...) x20000": { files: { "go.mod": MOD, "main.go": GOIMP + R("a := xdefend.New(xdefend.Options{})\n", 12000) }, partial: true },
  "F3 python: from xdefend import ( x20000": { files: { "requirements.txt": "xdefend\n", "app.py": R("from xdefend import (\n", 20000) } },
  "F4 .csproj: repeated Include attributes": { files: { "A.csproj": "<PackageReference " + R('Include="Xtarwall.XDefend" ', 15000) + "x" } },
  "F4 .csproj: <ItemGroup  x50000, none closes": { files: { "A.csproj": R("<ItemGroup ", 50000) } },
  "F5 gradle: a x100000 then the coordinate": { files: { "build.gradle": R("a", 100000) + '"com.xtarwall:xdefend"' } },
  "F5 gradle: the coordinate x20000 on one line": { files: { "build.gradle": R('"com.xtarwall:xdefend" ', 20000) } },
  "F5 gradle: 30000 spaces": { files: { "build.gradle": "a" + R(" ", 30000) + '"com.xtarwall:xdefend"' } },
  "F6 pyproject: xdefend=1 x20000": { files: { "pyproject.toml": "[tool.poetry.dependencies]\n" + R("xdefend=1\n", 20000) } },
  "F6 pyproject: blank lines x200000 then a table": { files: { "pyproject.toml": R("\n", 200000) + '[tool.poetry.dependencies]\nxdefend = "1"\n' } },
  "F7 pyproject: 'xdefend[ x20000 on one line": { files: { "pyproject.toml": "[project]\ndependencies = [" + R("'xdefend[", 20000) + "\n" } },
  "F7 setup.cfg: =xdefend[ x20000": { files: { "setup.cfg": "[options]\ninstall_requires " + R("=xdefend[", 20000) + "\n" } },
  "F8 pom.xml: <!-- x100000, none closes": { files: { "pom.xml": R("<!--", 100000) } },
  "F8 .csproj: <!-- x100000": { files: { "A.csproj": R("<!--", 100000) } },
  "F8 pom.xml: <dependency> x40000, none closes": { files: { "pom.xml": R("<dependency>", 40000) } },
  "go.mod: the require line x20000": { files: { "go.mod": R("require github.com/xtarwall/xdefend/go v1\n", 20000) } },
  "Gemfile / Cargo.toml: the install line x20000": { files: { "Gemfile": R('gem "xdefend"\n', 20000), "Cargo.toml": "[dependencies]\n" + R('xdefend = "1"\n', 20000) } },
  "python: a dotted name a.a.a... x100000 (assignments)": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\ng = create_guard()\n" + R("a.", 100000) + "a = 1\n" } },
  "python: a spaced chain a . a . ... then .asgi(": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\ng = create_guard()\n" + R("a . ", 60000) + "asgi(x)\n" } },
  "python: import create_guard under 20000 names": { files: { "requirements.txt": "xdefend\n", "app.py": R("from xdefend import create_guard as c\n", 1) + Array.from({ length: 12000 }, (_, i) => `from xdefend import create_guard as c${i}\n`).join("") }, partial: true },
  "python: def lines with long parameter lists": { files: { "requirements.txt": "xdefend\n", "app.py": "from xdefend import create_guard\ng = create_guard()\n" + R("def f(" + R("a,", 300) + "\n", 600) } },
  "java: FilterRegistrationBean< x20000": { files: { "pom.xml": POM, "A.java": JIMP + "class A { Object f = new XDefendFilter(); }\n" + R("FilterRegistrationBean<", 20000) } },
  "java: .addFilter( x20000": { files: { "pom.xml": POM, "A.java": JIMP + "class A { Object f = new XDefendFilter(); }\n" + R("c.addFilter(", 20000) }, partial: true },
  "java: @Bean x30000 before a filter": { files: { "pom.xml": POM, "A.java": JIMP + R("@Bean ", 30000) + "Filter f() { return new XDefendFilter(); }\n" } },
  "web.xml: <filter> x20000": { files: { "pom.xml": POM, "web.xml": "XDefendFilter\n" + R("<filter><filter-class>com.xtarwall.xdefend.servlet.XDefendFilter</filter-class></filter>", 4000) + R("<filter>", 20000) }, partial: true },
};

test("CHECK-ALL timing: every pathological input for the other languages scans in well under a second", () => {
  let worst = 0, worstName = "";
  for (const [name, { files, partial }] of Object.entries(CASES)) {
    for (const c of Object.values(files)) assert.ok(Buffer.byteLength(c) < 1_000_000, `${name}: under the per-file cap, so it is really parsed`);
    const dir = app(files);
    const t = performance.now();
    const r = scan(dir);
    const s = summarize(r);
    renderSummary(r, s, evaluate(s, "block"), "block", true);
    const ms = performance.now() - t;
    if (ms > worst) { worst = ms; worstName = name; }
    assert.deepEqual(r.skippedLarge, [], `${name}: not skipped`);
    assert.ok(ms < 1000, `${name}: ${ms.toFixed(0)} ms`);
    if (partial) {
      assert.ok(s.partial.length > 0, `${name}: the cap is said`);
      for (const level of ["installed", "wired", "block"]) assert.equal(evaluate(s, level).ok, false, `${name}: a partial scan never passes ${level}`);
    }
  }
  console.log(`CHECK-ALL timing: worst ${worst.toFixed(0)} ms (${worstName})`);
});

test("CHECK-ALL timing: a tight deadline stops a slow file inside the reader, not only between files", () => {
  const msgs = [];
  const ctx = { deadline: Date.now() - 1, max: 1_000_000, partial: (m) => msgs.push(m), timeMsg: "the time budget ran out" };
  const gs = readSourceLang("app.py", "from xdefend import create_guard\n" + R("g = create_guard()\n", 5000), "app.py", ctx);
  assert.ok(gs.length < 5000, `stopped inside the file (${gs.length} guards read)`);
  assert.deepEqual(msgs, ["the time budget ran out"]);
  const ms = [];
  readManifest("pyproject.toml", "[project]\ndependencies = [\n" + R('"a",\n', 20000), "pyproject.toml", { ...ctx, partial: (m) => ms.push(m) });
  assert.deepEqual(ms, ["the time budget ran out"], "manifests too");
});
