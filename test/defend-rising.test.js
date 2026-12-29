// W13U-x5: the guard applies the `rising` field of a VERIFIED console pull answer (shared vectors:
// conformance/rising-cases.json). An observe rule tags a match (one more event, ruleId = the rising id); a block rule also
// blocks, even in observe mode, never with allowBlock: false; anything malformed = no rules.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createLiveGuard, parseRising, RISING_ID_RE, RISING_MAX, RISING_TAGS_MAX } from "../guard.js";

const V = JSON.parse(readFileSync(new URL("../conformance/rising-cases.json", import.meta.url), "utf8"));

function guardWith(o = {}) {
  let sink = null; const events = []; const local = [];
  const reporter = { attach: (s) => { sink = s; }, event: (ruleId, action) => { events.push({ ruleId, action }); }, tick: () => undefined, pull: () => null, drain: async () => {} };
  const g = createLiveGuard({ hints: false, rateLimit: false, reporter, onEvent: (e) => { local.push(e); }, ...o });
  return { g, events, local, apply: (j) => sink.apply(j) };
}
const req = (r) => ({ method: r.method, url: r.url, headers: { "user-agent": V.defaults.userAgent, ...(r.headers ?? {}) }, ip: V.defaults.ip });

test("rising vectors: limits match the guard's", () => {
  assert.equal(V.limits.maxRules, RISING_MAX);
  assert.equal(V.limits.maxTagsPerRequest, RISING_TAGS_MAX);
  assert.equal(V.limits.idPattern, RISING_ID_RE.source);
});

for (const c of V.parse) {
  test(`rising parse: ${c.name}`, () => {
    assert.deepEqual(parseRising(c.input).map((r) => ({ id: r.id, match: [...r.match], action: r.action })), c.expect);
  });
}

for (const c of V.decide) {
  test(`rising decide: ${c.name}`, async () => {
    const o = c.options ?? {};
    const { g, events, local, apply } = guardWith({ ...(o.mode ? { mode: o.mode } : {}), ...(o.allowBlock === false ? { allowBlock: false } : {}) });
    apply({ rising: c.rising, ...(c.disable ? { disable: c.disable } : {}) });
    const d = await g.decide(req(c.request));
    assert.equal(d.respond ? d.respond.status : 200, c.expect.status);
    assert.equal(d.rule, c.expect.rule);
    await new Promise((r) => setTimeout(r, 5));
    if (c.expect.rule === null) { assert.deepEqual(events, []); return; }
    assert.deepEqual(events, [{ ruleId: c.expect.rule, action: c.expect.action }, ...c.expect.tags.map((t) => ({ ruleId: t, action: c.expect.action }))]);
    assert.deepEqual(local.map((e) => [e.type, e.ruleId, e.action]), events.map((e) => ["rule_match", e.ruleId, e.action]));
  });
}

test("rising: each answer carrying the field replaces the list; [] and malformed clear it; an answer without it keeps it", () => {
  const { g, apply } = guardWith();
  apply({ rising: [{ id: "g2.v1.a", match: ["xss.script-tag"], action: "block" }] });
  assert.deepEqual(g.rising(), [{ id: "g2.v1.a", match: ["xss.script-tag"], action: "block" }]);
  apply({ mode: "observe" });
  assert.equal(g.rising().length, 1, "an answer without `rising` (an event answer) leaves the list alone");
  apply({ rising: [] });
  assert.deepEqual(g.rising(), []);
  apply({ rising: [{ id: "g2.v1.a", match: ["xss.script-tag"] }] });
  apply({ rising: "nope" });
  assert.deepEqual(g.rising(), [], "a malformed value = no rules, never the old list");
});

test("rising: a hostile value never stops the other fields of the same answer and never keeps the old list", () => {
  const errs = [];
  const { g, apply } = guardWith({ onError: (e) => errs.push(e) });
  apply({ rising: [{ id: "g2.v1.a", match: ["xss.script-tag"], action: "block" }] });
  const hostile = [{ get id() { throw new Error("boom"); } }];
  apply({ mode: "block", disable: [], rising: hostile });
  assert.equal(g.mode(), "block", "mode still applied");
  assert.deepEqual(g.rising(), [], "a throw while reading = no rules");
  assert.equal(errs.length, 1);
});
