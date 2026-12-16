// XDefend check: the job summary, the annotations and the closing tips block. Every string that comes from the scanned
// repo (file names, option expressions) is cleaned before it is printed: workflow-command characters are escaped in
// annotations, and table cells lose control characters, pipes, backticks and HTML. No network code.
import { PKG } from "./scan.js";

export const escData = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
export const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
/** a repo-derived value for a Markdown table cell */
export const cell = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/`/g, "'").replace(/\|/g, "\\|").replace(/</g, "&lt;").replace(/>/g, "&gt;").slice(0, 160);
/** a repo-derived value for a plain log line: one line, no control characters */
export const plain = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200);
const at = (x) => `${x.file}:${x.line}`;
const where = (list) => list.length ? list.slice(0, 3).map((x) => `\`${cell(at(x))}\``).join(", ") + (list.length > 3 ? ` and ${list.length - 3} more` : "") : "";

/** one workflow-command annotation line */
export function annotation(level, message, pos) {
  const props = [];
  if (pos?.file) props.push(`file=${escProp(pos.file)}`);
  if (pos?.file && pos?.line) props.push(`line=${Number(pos.line) || 1}`);
  props.push(`title=${escProp("XDefend check")}`);
  return `::${level} ${props.join(",")}::${escData(message)}`;
}

/** the annotations: notices and warnings on the files themselves, then one error per unmet requirement */
export function annotations(r, s, v, level) {
  const out = [];
  if (s.installed === "no") out.push(annotation("warning", `XDefend (${PKG}) is not installed here: no package.json dependency, deno.json import or copied-in guard.js was found.`));
  if (s.installed === "dev") { const i = r.installs[0]; out.push(annotation("notice", `${PKG} is only in devDependencies: fine when a bundler (Wrangler, esbuild) builds it into your app, but a production install that leaves dev dependencies out will not have it.`, i)); }
  for (const g of r.guards) {
    const what = g.kind === "live" ? "createLiveGuard" : "createDecoyGuard";
    if (!g.mounts.length) out.push(annotation("warning", `${what}: this guard is created, but no mount was found (guard.express() in app.use or a node:http handler, guard.worker(handler) in a Worker, or guard.decide()). A guard that is never mounted checks nothing.`, g));
    if (g.kind !== "live") continue;
    if (g.mode === "observe") out.push(annotation("notice", `Observe mode (${plain(g.modeHow)}): matching requests are recorded and let through; nothing is blocked. Set mode: "block" when you are ready.`, g));
    if (g.mode === null) out.push(annotation("notice", `Mode ${plain(g.modeHow)}. This check reads the source only, so it does not guess a mode built at run time.`, g));
  }
  if (!v.ok) for (const why of v.reasons) out.push(annotation("error", `require: ${level} not met: ${why}.`));
  return out;
}

function installedCell(r, s) {
  const lock = r.lockVersions.length ? ` (lockfile: ${cell(r.lockVersions[0].version)})` : "";
  if (s.installed === "yes" || s.installed === "dev") {
    const i = r.installs.find((x) => s.installed === "dev" || x.field !== "devDependencies");
    const label = s.installed === "dev" ? "Yes, devDependencies only" : "Yes";
    return [`${label}: \`${cell(i.spec)}\` in ${cell(i.field)}${lock}`, where(r.installs)];
  }
  if (s.installed === "vendored") return ["Copied-in guard.js (no npm dependency)", where(r.vendored)];
  return ["No", ""];
}

function wiredCell(r, s) {
  if (s.wired === "yes") {
    const mounts = [...s.mountedLive, ...s.mountedDecoy].flatMap((g) => g.mounts);
    return [`Yes: ${[...new Set(mounts.map((m) => m.how))].map(cell).join("; ")}`, where(mounts)];
  }
  if (s.wired === "unclear") return ["Unclear: a guard is created, but no mount was found", where(r.guards)];
  return ["No: no createLiveGuard or createDecoyGuard call found", ""];
}

function modeCell(s) {
  const pool = s.mountedLive.length ? s.mountedLive : s.live;
  const consoleNote = s.console ? "; a reporter is passed, so this is the starting mode: a verified console answer can switch it" : "";
  if (s.mode === "none") return ["No live guard", ""];
  if (s.mode === "unknown") { const g = pool.find((x) => x.mode === null); return [`Could not read: ${cell(g.modeHow.replace(/^could not read: /, ""))}`, where([g])]; }
  if (s.mode === "mixed") return [`Mixed: ${pool.map((g) => `${g.mode} at ${cell(at(g))}`).join(", ")}`, where(pool)];
  const label = s.mode === "block" ? "Block" : "Observe";
  return [`${label} (${cell(pool[0].modeHow)})${consoleNote}`, where(pool)];
}

function decoysCell(s) {
  const linked = s.decoysLinked ? "; linked to the live guard (touchers blocked in block mode)" : "";
  const yes = s.decoy.filter((g) => g.decoys === "yes");
  if (s.decoys === "yes") return [`Yes: ${[...new Set(yes.flatMap((g) => g.decoyKinds))].join(", ")}${linked}`, where(yes)];
  if (s.decoys === "unknown") { const g = s.decoy.find((x) => x.decoys === "unknown"); return [`Could not read: ${cell(g.decoysHow.replace(/^could not read: /, ""))}`, where([g])]; }
  return ["None set", ""];
}

function consoleCell(r, s) {
  if (s.console) return ["Connected (a reporter is passed to the guard)", where(s.live.filter((g) => g.console))];
  if (s.consoleInstalled) return ["Plug-in installed; no reporter passed in the code read", where(r.consoleInstalls.map((c) => ({ file: c.file, line: 1 })))];
  return ["Not connected: local-only, nothing leaves the process", ""];
}

/** the closing block: what the paid products add to THIS result, in xtarwall.com's own words. tips: false hides it. */
export function tipsBlock(s) {
  const L = [];
  if (s.installed === "no") {
    L.push("### Add the guard", "",
      "XDefend is the guard that runs inside your own app. It observes by default, blocking is optional, and it can set decoys. No dependencies, and no network code in the guard. Free, Apache-2.0: `npm install @xtarwall/xdefend` ([github.com/xtarwall/xdefend](https://github.com/xtarwall/xdefend)).");
    return L.join("\n");
  }
  const xdefeat = `**XDefeat** adds the trap layer: tarpits, contain and evict hooks, and sealed trap actions, all inside your own app. Its Slam the hole blocks the exact path and method Xtarwall proved for your workspace, while you ship the fix. It needs @xtarwall/xdefend 0.1.2 or later${s.slamCapable === true ? " (the version here qualifies)" : s.slamCapable === false ? " (the version here is older: update first)" : ""}.`;
  if (s.console) {
    if (!s.live.length) return "";
    L.push("### Where XDefeat fits", "", xdefeat, "", "Hosted and in early access: [xtarwall.com/products/xdefeat](https://xtarwall.com/products/xdefeat/). Hide this block with `tips: false`.");
    return L.join("\n");
  }
  const lead = s.wired !== "yes" ? "" : s.mode === "block"
    ? "This guard blocks inside this process, and the record of what it blocked stays there. "
    : s.mode === "observe" ? "This guard is in observe mode and connected to nothing, so the matches it records stay in this process. " : "";
  L.push("### What XShield from xtarwall.com adds to this result", "",
    `${lead}XShield is the paid, hosted product that uses XDefend, adding XGuard's proof, decoy alerts at any hour, a console and signed evidence packs.`, "",
    "- **Live blocking for your live app.** Known attacks on your live app are blocked and repeat sources slowed. It is opt-in and starts in observe mode.",
    "- **Alerts at any hour.** Alerts go out at any hour, and breach alerts go out as soon as possible on every plan.",
    "- **Signed evidence packs.** After an incident you get a signed evidence pack and draft reports. The signed ledger behind them verifies without us.");
  if (s.live.length && s.wired === "yes") L.push("", xdefeat);
  L.push("", "XShield and XDefeat are hosted, paid and in early access: [XShield](https://xtarwall.com/products/xshield/) · [XDefeat](https://xtarwall.com/products/xdefeat/). Hide this block with `tips: false`.");
  return L.join("\n");
}

/** the job summary (Markdown) */
export function renderSummary(r, s, v, level, tips) {
  const rows = [["Installed", ...installedCell(r, s)], ["Wired in", ...wiredCell(r, s)], ["Mode", ...modeCell(s)], ["Decoys", ...decoysCell(s)], ["Console plug-in", ...consoleCell(r, s)]];
  const verdict = level === "none" ? "**Result: report only** (`require: none`: this check never fails the job)" : v.ok ? `**Result: pass** (\`require: ${level}\` is met)` : `**Result: fail** (\`require: ${level}\` is not met)`;
  const L = ["## XDefend check", "", verdict, "", "| Check | Result | Where |", "|---|---|---|", ...rows.map(([a, b, c]) => `| ${a} | ${b} | ${c || "-"} |`)];
  if (r.guards.length > 1) {
    L.push("", "| Guard | Where | Mode | Mounted |", "|---|---|---|---|");
    for (const g of r.guards) L.push(`| ${g.kind === "live" ? "createLiveGuard" : "createDecoyGuard"} | \`${cell(at(g))}\` | ${g.kind === "live" ? (g.mode ?? "could not read") : "-"} | ${g.mounts.length ? cell(g.mounts[0].how) : "no mount found"} |`);
  }
  if (!v.ok) L.push("", "**Why it failed**", "", ...v.reasons.map((x) => `- ${cell(x)}`));
  const notes = [];
  if (r.skippedLarge.length) notes.push(`${r.skippedLarge.length} file(s) over 1 MB were not read`);
  if (r.truncated) notes.push("the file limit (20,000) was reached, so some files were not read");
  if (r.parseErrors.length) notes.push(`${r.parseErrors.length} package.json file(s) could not be parsed`);
  L.push("", `<sub>Read statically and offline: ${r.filesRead} file(s) under \`${cell(r.root)}\` (node_modules, .git and build output skipped${notes.length ? "; " + notes.join("; ") : ""}). Nothing from this repo was run and nothing left the runner. Options built at run time (an environment variable, a variable, a spread) show as "could not read": they are never guessed.</sub>`);
  const t = tips ? tipsBlock(s) : "";
  if (t) L.push("", "---", "", t);
  return L.join("\n") + "\n";
}

/** the same answers as plain log lines */
export function renderLog(r, s, v, level) {
  const rows = [["Installed", installedCell(r, s)[0]], ["Wired in", wiredCell(r, s)[0]], ["Mode", modeCell(s)[0]], ["Decoys", decoysCell(s)[0]], ["Console", consoleCell(r, s)[0]]];
  const L = [`XDefend check (require: ${level}) on ${plain(r.root)}: ${r.filesRead} file(s) read`];
  for (const [a, b] of rows) L.push(`  ${a.padEnd(10)} ${plain(b.replace(/`/g, "").replace(/\\\|/g, "|").replace(/&lt;/g, "<").replace(/&gt;/g, ">"))}`);
  L.push(level === "none" ? "  Result     report only (require: none)" : v.ok ? "  Result     pass" : "  Result     FAIL");
  return L;
}
