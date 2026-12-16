// XDefend check: the entry of the GitHub Action (action.yml runs it with runs.using node24; the code itself needs only
// Node 20+). It reads the checked-out repo, writes the job summary, annotations and outputs, and fails the job only when
// the `require` input is not met. Static and offline: nothing from the repo is run, and there is no network code.
import { appendFileSync, realpathSync, statSync } from "node:fs";
import { resolve, relative, isAbsolute, sep } from "node:path";
import { scan, summarize, evaluate, REQUIRE_LEVELS } from "./scan.js";
import { renderSummary, renderLog, annotations, annotation, plain } from "./report.js";

const input = (name, def) => { const v = String(process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim(); return v === "" ? def : v; };
let level = "none";
/** a wrong input (require, tips, path): exit 2 */
const fail = (msg) => { console.log(annotation("error", msg)); process.exitCode = 2; };
/** the check itself crashed: exit 2, except with require: none, which only ever reports (a warning, exit 0) */
const crashed = (msg) => {
  if (level === "none") { console.log(annotation("warning", `${msg} (require: none, so the job is not failed)`)); process.exitCode = 0; return; }
  fail(msg);
};

function main() {
  const workspace = realpathSync(resolve(process.env.GITHUB_WORKSPACE || process.cwd()));
  const req = input("require", "none").toLowerCase();
  if (!REQUIRE_LEVELS.includes(req)) return fail(`require must be one of ${REQUIRE_LEVELS.join(", ")} (got "${plain(req)}")`);
  level = req;
  const tips = input("tips", "true").toLowerCase();
  if (tips !== "true" && tips !== "false") return fail(`tips must be true or false (got "${plain(tips)}")`);
  // the folder must exist and, with symlinks resolved, sit inside the workspace
  let target;
  try { target = realpathSync(resolve(workspace, input("path", "."))); } catch { return fail(`path is not a folder: ${plain(input("path", "."))}`); }
  const inside = relative(workspace, target);
  if (inside === ".." || inside.startsWith(".." + sep) || isAbsolute(inside)) return fail(`path must be a folder inside the workspace: ${plain(input("path", "."))}`);
  if (!statSync(target).isDirectory()) return fail(`path is not a folder: ${plain(input("path", "."))}`);

  const r = scan(target, workspace, { ignore: input("ignore", "") });
  const s = summarize(r);
  const v = evaluate(s, level);
  for (const line of renderLog(r, s, v, level)) console.log(line);
  for (const line of annotations(r, s, v, level)) console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummary(r, s, v, level, tips === "true"));
  if (process.env.GITHUB_OUTPUT) {
    const out = { installed: s.installed, wired: s.wired, mode: s.mode, decoys: s.decoys, result: level === "none" || v.ok ? "pass" : "fail", partial: s.partial.length ? "yes" : "no" };
    appendFileSync(process.env.GITHUB_OUTPUT, Object.entries(out).map(([k, val]) => `${k}=${val}\n`).join(""));
  }
  process.exitCode = v.ok ? 0 : 1;
}

try { main(); } catch (e) { crashed(`the check itself failed: ${plain(e?.message ?? e)}`); }
