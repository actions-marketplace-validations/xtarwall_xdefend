// The AVAD 0.2 L2/L3 runner (scripts/avad-conformance.mjs): the checklist names only evidence that exists, the JS port
// passes every shared vector, the parsers read node TAP and pytest JUnit, a gap or a missing test never counts as met,
// and README.md claims no level the runner does not grant.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { loadChecklist, loadCases, vectorIds, jsVectors, parseTap, parseJunit, judge, levels, readmeClaims, findClaims, readmeFiles, verdict, PORTS } from "../scripts/avad-conformance.mjs";

test("every MUST has evidence or a written gap, and every vector it names exists", () => {
  const c = loadChecklist(), ids = vectorIds(loadCases());
  const seen = new Set();
  for (const m of c.musts) {
    assert.ok(!seen.has(m.id), m.id); seen.add(m.id);
    assert.match(m.level, /^L[23]$/);
    const has = (m.vectors || []).length || (m.docs || []).length || PORTS.some((p) => (m[p]?.tests || []).length);
    assert.ok(m.gap ? !has : has, `${m.id}: evidence or a gap, not both`);
    for (const v of m.vectors || []) assert.ok(ids.has(v), `${m.id}: unknown vector ${v}`);
  }
});

test("the JavaScript port passes every shared L2/L3 vector", async () => {
  const r = await jsVectors();
  assert.ok(Object.keys(r).length >= 40);
  assert.deepEqual(Object.entries(r).filter(([, ok]) => !ok), []);
});

test("TAP and JUnit parsing; a gap, a failure or missing evidence is never met", () => {
  assert.deepEqual(parseTap("ok 1 - a b\nnot ok 2 - c\nok 3 - d # SKIP x\n"), { "a b": true, c: false, d: false });
  const x = '<testcase classname="tests.test_x" name="test_a[q&amp;r]" time="0"/><testcase classname="tests.test_x" name="test_b"><failure>no</failure></testcase>';
  assert.deepEqual(parseJunit(x), { "tests/test_x.py::test_a[q&r]": true, "tests/test_x.py::test_b": false });
  const must = { id: "m", level: "L2", vectors: ["v1"], js: { tests: ["t1"] } };
  const ok = () => true;
  assert.equal(judge(must, "js", { vectors: { v1: true }, tests: { t1: true } }, ok).status, "met");
  assert.equal(judge(must, "js", { vectors: { v1: false }, tests: { t1: true } }, ok).status, "failed");
  // REVIEW-XD-PR130 MEDIUM (fails open): evidence missing from a port that ran is a failure, never "not run"
  assert.equal(judge(must, "js", { vectors: { v1: true }, tests: {} }, ok).status, "failed");
  assert.equal(judge(must, "js", { vectors: {}, tests: { t1: true } }, ok).status, "failed");
  assert.equal(judge(must, "go", null, ok).status, "not run");
  assert.equal(judge({ id: "g", gap: "x" }, "js", { vectors: {}, tests: {} }, ok).status, "gap");
  assert.equal(judge({ id: "d", docs: [{ file: "README.md", contains: "x" }] }, "js", { vectors: {}, tests: {} }, () => false).status, "failed");
  const cl = { musts: [{ id: "a", level: "L2" }, { id: "b", level: "L3" }] };
  assert.deepEqual(levels(cl, { a: { status: "met" }, b: { status: "gap" } }), { L2: true, L3: false });
  assert.deepEqual(levels(cl, { a: { status: "gap" }, b: { status: "met" } }), { L2: false, L3: false });
});

test("README.md claims no AVAD level the runner does not grant", () => {
  const none = { js: { levels: { L2: false, L3: false } } };
  assert.deepEqual(readmeClaims(none), []);
  assert.deepEqual(readmeClaims(none, "**AVAD 0.2 L2 (Respond): met in JavaScript**"), ["L2 for js (README.md)"]);
});

// REVIEW-XD-PR130 MEDIUM: the README claim check is per port and per level, whitespace-normalised, and fails closed
test("README claims: per port and per level, wrapped lines, joint levels, any wording; every README in the repo", () => {
  const lv = (L2, L3) => ({ levels: { L2, L3 } });
  const r = Object.fromEntries(PORTS.map((p) => [p, lv(false, false)]));
  r.js = lv(true, false);
  // the reviewer's four probes, each was [] before
  assert.ok(readmeClaims(r, "AVAD 0.2 L2 and L3: met in JavaScript").includes("L3 for js (README.md)"), "a joint claim tests L3 too");
  assert.deepEqual(readmeClaims(r, "AVAD 0.2 L2: met in Python"), ["L2 for python (README.md)"], "JS holding L2 never clears a Python claim");
  assert.deepEqual(readmeClaims(r, "**AVAD 0.2\nL2 and L3: met** in\nRuby"), ["L2 for ruby (README.md)", "L3 for ruby (README.md)"], "a wrapped line");
  assert.ok(readmeClaims(r, "XDefend meets AVAD 0.2 L2.").includes("L2 for python (README.md)"), "any wording, no port named = every port");
  assert.deepEqual(readmeClaims(r, "AVAD 0.2 L2/L3 in JavaScript"), ["L3 for js (README.md)"]);
  // what the runner did grant, and negations, pass
  assert.deepEqual(readmeClaims(r, "AVAD 0.2 L2 (Respond): met in\n  JavaScript."), []);
  assert.deepEqual(readmeClaims(r, "**AVAD 0.2 L2 and L3: not claimed.** AVAD 0.2 L3 is not met. AVAD 0.2 L1 (Detect): met in Go."), []);
  // a port README covers its own port when it names none
  assert.deepEqual(findClaims("AVAD 0.2 L2: met.", ["php"]).map((c) => c.ports), [["php"]]);
  const files = readmeFiles().map((f) => f.file);
  for (const f of ["README.md", "python/README.md", "php/README.md", "ruby/README.md"]) assert.ok(files.includes(f), f);
  assert.ok(!files.some((f) => f.includes("node_modules") || f.split("/").some((x) => x.startsWith("."))));
  assert.deepEqual(readmeFiles().find((f) => f.file === "python/README.md").ports, ["python"]);
  // the real READMEs claim nothing the runner does not grant
  assert.deepEqual(readmeClaims(Object.fromEntries(PORTS.map((p) => [p, lv(false, false)]))), []);
});

// REVIEW-XD-PR130 MEDIUM: a port asked for that gives nothing, or that lacks named evidence, fails the run (exit 1)
test("runner fails closed: a requested port with no report, a port missing evidence, an unknown port", () => {
  const ran = (st) => ({ ran: true, requested: true, statuses: { a: { status: st } }, levels: { L2: false, L3: false } });
  assert.deepEqual(verdict({ results: { js: ran("met") }, unknown: [] }, ""), []);
  assert.equal(verdict({ results: { python: { ran: false, requested: true, statuses: { a: { status: "not run" } }, levels: {} } }, unknown: [] }, "").length, 1);
  assert.equal(verdict({ results: { go: { ran: false, requested: false, statuses: { a: { status: "not run" } }, levels: {} } }, unknown: [] }, "").length, 0);
  assert.equal(verdict({ results: { js: ran("failed") }, unknown: [] }, "").length, 1);
  assert.equal(verdict({ results: {}, unknown: ["pyhton"] }, "").length, 1);
  const runner = fileURLToPath(new URL("../scripts/avad-conformance.mjs", import.meta.url));
  const go = (...args) => spawnSync(process.execPath, [runner, ...args], { encoding: "utf8" });
  const noPy = go("--ports", "python", "--pytest", "/nonexistent/python -m pytest");
  assert.equal(noPy.status, 1, noPy.stdout + noPy.stderr); assert.match(noPy.stderr, /python: asked for but gave no results/);
  const notJson = go("--ports", "go", "--port", "go=echo not-json");
  assert.equal(notJson.status, 1); assert.match(notJson.stderr, /go: asked for but gave no results/);
  const empty = go("--ports", "go", "--port", "go=echo {}");
  assert.equal(empty.status, 1); assert.match(empty.stderr, /go: failed .*l2-/);
  assert.equal(go("--ports", "pyhton").status, 1);
});

// W13U-x2: the other ports report through scripts/avad-port.mjs; each runner's output is read by name, a skip or a
// failure is never a pass, and a vector the port never marked is false (the runner then fails closed)
test("avad-port parsers: go -json, libtest, php run.php, minitest -v, surefire, trx", async () => {
  const p = await import("../scripts/avad-port.mjs");
  const go = ['{"Action":"pass","Test":"TestA"}', '{"Action":"fail","Test":"TestB/sub-1"}', '{"Action":"skip","Test":"TestC"}', '{"Action":"output","Test":"TestD"}', "not json"].join("\n");
  assert.deepEqual(p.parseGoJson(go), { TestA: true, "TestB/sub-1": false, TestC: false });
  assert.deepEqual(p.parseLibtest("test a_b ... ok\ntest c ... FAILED\ntest d ... ignored\n", "contain"), { "contain::a_b": true, "contain::c": false, "contain::d": false });
  assert.deepEqual(p.parsePhp("ok   contain: one; two (0.01s)\nFAIL identity list: x (y)\n     msg\n"), { "contain: one; two": true, "identity list: x (y)": false });
  assert.deepEqual(p.parseMinitest("TestX#test_a = 0.00 s = .\nTestX#test_b = 0.10 s = F\nTestX#test_c = 0.00 s = S\n"), { "TestX#test_a": true, "TestX#test_b": false, "TestX#test_c": false });
  const sf = '<testcase name="a()" classname="com.x.IdentityListTest" time="0"/><testcase name="b" classname="com.x.ContainTest"><failure/></testcase><testcase name="c" classname="com.x.ContainTest"><skipped/></testcase>';
  assert.deepEqual(p.parseSurefire(sf), { "IdentityListTest#a": true, "ContainTest#b": false, "ContainTest#c": false });
  const trx = '<UnitTestResult testName="Xtarwall.XDefend.Tests.ContainTests.OffByDefault" outcome="Passed"><UnitTestResult testName="Xtarwall.XDefend.Tests.IdentityListTests.Orders" outcome="Failed"><UnitTestResult testName="N.C.Skipped" outcome="NotExecuted">';
  assert.deepEqual(p.parseTrx(trx), { "ContainTests.OffByDefault": true, "IdentityListTests.Orders": false, "C.Skipped": false });
  assert.ok(p.caseIds().length >= 40);
});

test("every port test the checklist names is in that port's form (the runner fails a renamed test as missing)", () => {
  const form = { go: /^Test\w+(\/\S+)?$/, rust: /^\w+::\w+$/, php: /^(contain|identity list): /, ruby: /^Test\w+#test_\w+$/, jvm: /^\w+Test#\w+$/, dotnet: /^\w+Tests\.\w+$/ };
  for (const m of loadChecklist().musts) for (const [port, re] of Object.entries(form)) for (const t of m[port]?.tests || []) assert.match(t, re, `${m.id} ${port}`);
});
