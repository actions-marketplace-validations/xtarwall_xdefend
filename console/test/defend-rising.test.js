// W13U-x5: the reporter hands the guard the `rising` field of a VERIFIED pull answer (signature checked first); a pull
// answer without it = no rules; an event answer never clears it; a forged answer changes nothing; a rising tag goes to
// the console as one more signed event with ruleId = the rising id.
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { createLiveGuard } from "@xtarwall/xdefend";
import { createConsoleReporter } from "../console.js";
import { defendKey, signAnswer, DEFEND_SIGNATURE_HEADER } from "./console-helpers.js";

const ORG = randomUUID();
const TRIP = randomBytes(32);
const DKEY = defendKey(TRIP);
const BLK = { id: "g2.v1.cwe-89-sql-injection", attack: "CWE-89/sql-injection", week: "2026-W52", match: ["sqli.tautology", "sqli.union-select"], action: "block" };
const SQ = { method: "GET", url: "/search?q=%27%20OR%201%3D1--", headers: { "user-agent": "t" }, ip: "203.0.113.9" };

function fakeConsole() {
  const sent = [];
  const state = { rising: [BLK], sign: "good", omit: false };
  const fetch = async (url, init) => {
    sent.push({ url, body: JSON.parse(init.body) });
    const pull = url.endsWith("/pull");
    const ans = JSON.stringify({ orgId: ORG, mode: "observe", ...(pull ? { disable: [], block: [], blockSeconds: 600, slam: [], ...(state.omit ? {} : { rising: state.rising }) } : { status: "recorded" }) });
    return new Response(ans, { status: 200, headers: { [DEFEND_SIGNATURE_HEADER]: signAnswer(state.sign === "bad" ? randomBytes(32) : DKEY, Date.now(), ans) } });
  };
  const reporter = createConsoleReporter({ consoleUrl: "https://console.test", orgId: ORG, tripKey: TRIP.toString("base64url"), fetch, pullSeconds: 3600 });
  return { sent, state, reporter };
}

test("rising through the real reporter: a verified pull applies, blocks in observe mode, and the tag is sent as a signed event", async () => {
  const c = fakeConsole();
  const g = createLiveGuard({ hints: false, reporter: c.reporter });
  await g.pull(); await g.drain();
  assert.deepEqual(g.rising(), [{ id: BLK.id, match: BLK.match, action: "block" }]);
  const d = await g.decide(SQ);
  assert.equal(d.respond?.status, 403);
  await g.drain();
  const evs = c.sent.filter((s) => s.url.endsWith("/api/defend/event")).map((s) => [s.body.ruleId, s.body.action]);
  assert.deepEqual(evs.sort(), [["g2.v1.cwe-89-sql-injection", "blocked"], ["sqli.tautology", "blocked"]]);
  for (const s of c.sent.filter((x) => x.url.endsWith("/api/defend/event"))) assert.deepEqual(Object.keys(s.body).sort(), ["action", "count", "eventId", "observedAt", "orgId", "ruleId", "source", "v"]);
  assert.deepEqual(g.rising().length, 1, "the event answers (no `rising`) left the list in force");
});

test("rising through the real reporter: a forged answer changes nothing; a verified pull without the field clears it", async () => {
  const c = fakeConsole();
  const g = createLiveGuard({ hints: false, reporter: c.reporter });
  c.state.sign = "bad";
  await g.pull(); await g.drain();
  assert.deepEqual(g.rising(), [], "an unverified answer is never applied");
  c.state.sign = "good";
  await new Promise((r) => setTimeout(r, 1100));  // a later signed second (answers older than the newest are dropped)
  await g.pull(); await g.drain();
  assert.equal(g.rising().length, 1);
  c.state.omit = true;
  await new Promise((r) => setTimeout(r, 1100));
  await g.pull(); await g.drain();
  assert.deepEqual(g.rising(), [], "a pull answer without `rising` = no rules");
  assert.equal((await g.decide(SQ)).respond, null, "and nothing is blocked by it");
});

test("rising through the real reporter: a malformed field = no rules", async () => {
  const c = fakeConsole();
  c.state.rising = { id: BLK.id, match: BLK.match, action: "block" };
  const g = createLiveGuard({ hints: false, reporter: c.reporter });
  await g.pull(); await g.drain();
  assert.deepEqual(g.rising(), []);
  assert.equal((await g.decide(SQ)).respond, null);
});
