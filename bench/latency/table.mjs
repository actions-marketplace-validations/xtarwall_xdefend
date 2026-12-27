// Prints the latency table from bench/latency/results-*.json (Markdown, as docs/LATENCY.md shows it).
//   node bench/latency/table.mjs [dir]
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2] ?? new URL(".", import.meta.url).pathname;
const files = readdirSync(dir).filter((f) => /^results-.+\.json$/.test(f)).sort();
if (!files.length) { console.error(`no results-*.json in ${dir}`); process.exit(1); }
const runs = files.map((f) => JSON.parse(readFileSync(join(dir, f), "utf8")));
const f1 = (x) => (Number.isInteger(x) ? `${x}.0` : String(x));
const row = (cells) => `| ${cells.join(" | ")} |`;

console.log("Added cost of one decide call (guard minus guard-off baseline), microseconds, rounded up:\n");
console.log(row(["Runtime", "Traffic", "Calls", "p50", "p95", "p99", "max", "req/s one core (all)"]));
console.log(row(["---", "---", "---:", "---:", "---:", "---:", "---:", "---:"]));
for (const r of runs) {
  for (const cls of ["all", "benign", "attack", "decoy"]) {
    const a = r.results[cls].added, n = r.results[cls].guard.n;
    console.log(row([cls === "all" ? `**${r.runtime}**` : "", cls === "all" ? "all (corpus mix)" : cls, n, f1(a.p50), f1(a.p95), f1(a.p99), f1(a.max), cls === "all" ? r.requestsPerSecondOneCore : ""]));
  }
}
console.log("\nMeasured on:\n");
for (const r of runs) {
  const m = r.machine, l = r.loadAverage;
  console.log(`- ${r.runtime}: ${r.runtimeVersion}, guard ${r.guardVersion}; ${r.where ? `${r.where}: ` : ""}${m.cpu}, ${m.cores} cores, ${m.os} ${m.arch}; load average ${JSON.stringify(l.before)} before, ${JSON.stringify(l.after)} after; ${r.method.timedPasses} timed passes after ${r.method.warmupPasses} warm-up; corpus sha256 ${r.corpus.sha256.slice(0, 12)}`);
}
for (const r of runs) {
  const pr = r.perRequestGuard;
  if (!pr) continue;
  console.log(`\n${r.runtime}, guard built per request (${pr.note}): construction p50 ${f1(pr.construction.p50)} µs, p99 ${f1(pr.construction.p99)} µs; ${pr.rulesLoad ? `rules load p50 ${f1(pr.rulesLoad.p50)} µs, p99 ${f1(pr.rulesLoad.p99)} µs; ` : ""}fresh process (first request) p50 ${f1(pr.coldProcess.p50)} µs, p99 ${f1(pr.coldProcess.p99)} µs (${pr.coldProcess.n} runs).`);
}
