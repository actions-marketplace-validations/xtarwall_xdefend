// Latency micro-bench for the JavaScript guard: the per-request cost of guard.decide(), the one call every framework
// adapter (Express middleware, the Worker wrapper) makes per request. Not part of the npm package (package.json "files").
//
//   node bench/latency/js.mjs [--passes 50] [--warmup 10] [--out bench/latency/results-javascript.json]
//
// Method (the same in every runtime; docs/LATENCY.md):
// - corpus: every request case in conformance/cases.json (409 today: benign, attack and decoy hits), in file order;
// - ONE long-lived guard, as an app has: mode "block", contain: true, hints: false, no reporter (console off), every
//   other option at its default; the decoy guard from the same file (blockSeconds 0, as conformance builds it);
// - an injected clock that moves 60,000 ms per decide call: the corpus reuses about 250 source IPs, so a source comes
//   back only after about 250 calls (over 4 hours of guard time), past the default block (600 s) and the rate-limit
//   window (10 matches in 60 s). Every request is then decided on its own merits, as the conformance file expects,
//   instead of on the cheap 403/429 short-cut for a source already held;
// - validation: every decision must equal the case's "block" answer, before AND after the timed passes, or it exits 1;
// - warm-up passes, then N timed passes; each pass times every request once with the guard, then once with a no-op of
//   the same shape (the "guard off" baseline: the same object copy, the same await, the same timer);
// - added cost = guard minus baseline at each percentile (a per-percentile difference, not the distribution of the
//   difference). Microseconds, always rounded UP. requests/s on one core = 1e6 / mean guard microseconds (rounded down).
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import os from "node:os";
import { createLiveGuard, createDecoyGuard } from "../../index.js";

const arg = (name, dflt) => { const i = process.argv.indexOf(`--${name}`); return i > 0 ? process.argv[i + 1] : dflt; };
const PASSES = Number(arg("passes", 50)), WARMUP = Number(arg("warmup", 10));
const root = new URL("../../", import.meta.url);
const OUT = arg("out", new URL("bench/latency/results-javascript.json", root).pathname);

const raw = readFileSync(new URL("conformance/cases.json", root));
const cases = JSON.parse(raw);
const D = cases.decoys;
const decoys = createDecoyGuard({ routes: D.routes, canaries: D.canaries.map(({ decoyId, sha256 }) => ({ decoyId, sha256 })), records: D.records, blockSeconds: 0 });
let t = 1_700_000_000_000;
const now = () => (t += 60_000);
const guard = createLiveGuard({ mode: "block", contain: true, hints: false, decoys, now });

const classOf = (c) => (c.block.rule ? "attack" : c.block.respond ? "decoy" : "benign");
const reqs = cases.requests.map((c) => ({ info: c.request, want: c.block, cls: classOf(c), id: c.id }));
const same = (d, w) => (d.rule ?? null) === w.rule && (d.respond ? d.respond.status === w.respond?.status && d.respond.text === w.respond?.text : w.respond === null);

async function validate() {
  const bad = [];
  for (const r of reqs) { const d = await guard.decide({ ...r.info }); if (!same(d, r.want)) bad.push(`${r.id}: got ${JSON.stringify({ rule: d.rule, status: d.respond?.status })} want ${JSON.stringify({ rule: r.want.rule, status: r.want.respond?.status })}`); }
  return bad;
}

const PASS = Object.freeze({ respond: null, rule: null });
const off = async (_info) => PASS;
const loadavg = () => os.loadavg().map((x) => Math.round(x * 100) / 100);
const load0 = loadavg();

const before = await validate();
if (before.length) { console.error(`validation failed before timing (${before.length}):\n${before.slice(0, 20).join("\n")}`); process.exit(1); }

const n = reqs.length;
const G = new Float64Array(n * PASSES), B = new Float64Array(n * PASSES);
const hr = process.hrtime.bigint;
for (let p = 0; p < WARMUP + PASSES; p++) {
  const k0 = (p - WARMUP) * n, timed = p >= WARMUP;
  for (let i = 0; i < n; i++) { const info = reqs[i].info; const a = hr(); await guard.decide({ ...info }); const b = hr(); if (timed) G[k0 + i] = Number(b - a) / 1000; }
  for (let i = 0; i < n; i++) { const info = reqs[i].info; const a = hr(); await off({ ...info }); const b = hr(); if (timed) B[k0 + i] = Number(b - a) / 1000; }
}
const after = await validate();
if (after.length) { console.error(`validation failed after timing (${after.length}):\n${after.slice(0, 20).join("\n")}`); process.exit(1); }
const load1 = loadavg();

const up = (x) => Math.ceil(x * 10) / 10;
function stats(arr) {
  const s = Float64Array.from(arr).sort();
  const pct = (q) => s[Math.max(0, Math.ceil(q * s.length) - 1)];
  let sum = 0; for (const x of s) sum += x;
  return { n: s.length, p50: pct(0.5), p95: pct(0.95), p99: pct(0.99), max: s[s.length - 1], mean: sum / s.length };
}
const rounded = (st) => ({ n: st.n, p50: up(st.p50), p95: up(st.p95), p99: up(st.p99), max: up(st.max), mean: up(st.mean) });
const results = {};
for (const cls of ["all", "benign", "attack", "decoy"]) {
  const gs = [], bs = [];
  for (let p = 0; p < PASSES; p++) for (let i = 0; i < n; i++) if (cls === "all" || reqs[i].cls === cls) { gs.push(G[p * n + i]); bs.push(B[p * n + i]); }
  const g = stats(gs), b = stats(bs);
  results[cls] = { guard: rounded(g), baseline: rounded(b), added: { p50: up(g.p50 - b.p50), p95: up(g.p95 - b.p95), p99: up(g.p99 - b.p99), max: up(g.max - b.max), mean: up(g.mean - b.mean) } };
}
const pkg = JSON.parse(readFileSync(new URL("package.json", root)));
const cpus = os.cpus();
const out = {
  format: "xdefend-latency", formatVersion: 1, runtime: "javascript", runtimeVersion: `node ${process.version}`, guardVersion: pkg.version,
  call: "await guard.decide(info)", generatedAt: new Date().toISOString(),
  machine: { os: `${os.type()} ${os.release()}`, arch: os.arch(), cpu: cpus[0]?.model ?? "unknown", cores: cpus.length, memoryGB: Math.round(os.totalmem() / 2 ** 30) },
  loadAverage: { before: load0, after: load1 },
  corpus: { file: "conformance/cases.json", sha256: createHash("sha256").update(raw).digest("hex"), requests: n, classes: Object.fromEntries(["benign", "attack", "decoy"].map((c) => [c, reqs.filter((r) => r.cls === c).length])) },
  options: { mode: "block", contain: true, hints: false, reporter: "none (console off)", decoys: "conformance decoys, blockSeconds 0", clock: "injected, +60000 ms per decide call", other: "defaults" },
  method: { warmupPasses: WARMUP, timedPasses: PASSES, timedCallsPerSide: n * PASSES, timer: "process.hrtime.bigint()", percentile: "nearest rank", rounding: "up to 0.1 us", added: "guard minus baseline at each percentile" },
  validation: { checked: n * 2, mismatches: 0 },
  unit: "microseconds",
  results,
  requestsPerSecondOneCore: Math.floor(1e6 / stats(G).mean),
};
writeFileSync(OUT, JSON.stringify(out, null, 1) + "\n");
console.log(`javascript: all p50 +${results.all.added.p50} us, p99 +${results.all.added.p99} us | benign p50 +${results.benign.added.p50} us, p99 +${results.benign.added.p99} us | ${out.requestsPerSecondOneCore} req/s one core | load ${load0[0]} -> ${load1[0]} | ${OUT}`);
