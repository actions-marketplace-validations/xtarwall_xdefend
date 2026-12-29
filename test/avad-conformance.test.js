// The AVAD 0.2 L2/L3 runner (scripts/avad-conformance.mjs): the checklist names only evidence that exists, the JS port
// passes every shared vector, the parsers read node TAP and pytest JUnit, a gap or a missing test never counts as met,
// and README.md claims no level the runner does not grant.
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadChecklist, loadCases, vectorIds, jsVectors, parseTap, parseJunit, judge, levels, readmeClaims, PORTS } from "../scripts/avad-conformance.mjs";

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
  assert.equal(judge(must, "js", { vectors: { v1: true }, tests: {} }, ok).status, "not run");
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
  assert.deepEqual(readmeClaims(none, "**AVAD 0.2 L2 (Respond): met in JavaScript**"), ["L2"]);
});
