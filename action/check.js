// XDefend check: the entry of the GitHub Action (action.yml runs it with runs.using node24; the code itself needs only
// Node 20+). It reads the checked-out repo, writes the job summary, annotations and outputs, and fails the job only when
// the `require` input is not met. Static and offline: nothing from the repo is run, and there is no network code.
import { appendFileSync, existsSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { scan, summarize, evaluate, REQUIRE_LEVELS } from "./scan.js";
import { renderSummary, renderLog, annotations, annotation, plain } from "./report.js";

const input = (name, def) => { const v = String(process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim(); return v === "" ? def : v; };
const fail = (msg) => { console.log(annotation("error", msg)); process.exitCode = 2; };

function main() {
  const workspace = resolve(process.env.GITHUB_WORKSPACE || process.cwd());
  const level = input("require", "none").toLowerCase();
  if (!REQUIRE_LEVELS.includes(level)) return fail(`require must be one of ${REQUIRE_LEVELS.join(", ")} (got "${plain(level)}")`);
  const tips = input("tips", "true").toLowerCase();
  if (tips !== "true" && tips !== "false") return fail(`tips must be true or false (got "${plain(tips)}")`);
  const target = resolve(workspace, input("path", "."));
  if (!existsSync(target) || !statSync(target).isDirectory()) return fail(`path is not a folder: ${plain(input("path", "."))}`);

  const r = scan(target, workspace);
  const s = summarize(r);
  const v = evaluate(s, level);
  for (const line of renderLog(r, s, v, level)) console.log(line);
  for (const line of annotations(r, s, v, level)) console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummary(r, s, v, level, tips === "true"));
  if (process.env.GITHUB_OUTPUT) {
    const out = { installed: s.installed, wired: s.wired, mode: s.mode, decoys: s.decoys, result: level === "none" || v.ok ? "pass" : "fail" };
    appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(out).map(([k, val]) => `${k}=${val}\n`).join(""));
  }
  process.exitCode = v.ok ? 0 : 1;
}

try { main(); } catch (e) { fail(`the check itself failed: ${plain(e?.message ?? e)}`); }
