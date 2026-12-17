// XDefend check: the job summary, the annotations and the closing tips block. Every string that comes from the scanned
// repo (file names, option expressions, version specs) is cleaned before it is printed: annotations escape the
// workflow-command characters, log lines lose control characters and cannot start or carry a workflow command (:: and
// the runner's older ##[ form), and table cells lose control characters, pipes, backticks, HTML and link syntax.
// Long lists are capped (top N, "and M more") so a big or hostile repo cannot flood the log or the summary.
import { PKG, LIMITS, fmt, DEV_FIELDS } from "./scan.js";
import { LANG_NAMES } from "./langs.js";

/** the workflow-command forms the runner acts on: "::" (and its older "##[" form, found anywhere in a line) */
const defuse = (s) => s.replace(/::/g, ": :").replace(/##\[/g, "## [");
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
export const escData = (s) => defuse(String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A"));
export const escProp = (s) => String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A").replace(/:/g, "%3A").replace(/,/g, "%2C").replace(/##\[/g, "## [");
/** a repo-derived value for a Markdown table cell (outside a code span) */
export const cell = (s) => String(s).slice(0, 200).replace(CONTROL, " ").replace(/\\/g, "\\\\").replace(/`/g, "'").replace(/\|/g, "\\|").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/([[\]()!])/g, "\\$1");
/** a repo-derived value inside a code span in a table cell: backticks and pipes cannot close it */
export const code = (s) => "`" + String(s).slice(0, 160).replace(CONTROL, " ").replace(/`/g, "'").replace(/\|/g, "\\|") + "`";
/** a repo-derived value for a plain log line: one line, no control characters, no workflow command */
export const plain = (s) => defuse(String(s).slice(0, 200).replace(CONTROL, " "));
const at = (x) => `${x.file}:${x.line}`;
const where = (list) => list.length ? list.slice(0, 3).map((x) => code(at(x))).join(", ") + (list.length > 3 ? ` and ${fmt(list.length - 3)} more` : "") : "";
export const MAX_ROWS = 50;          // per-guard rows in the summary
export const MAX_NOTES = 10;         // file annotations per kind

/** one workflow-command annotation line */
export function annotation(level, message, pos) {
  const props = [];
  if (pos?.file) props.push(`file=${escProp(pos.file)}`);
  if (pos?.file && pos?.line) props.push(`line=${Number(pos.line) || 1}`);
  props.push(`title=${escProp("XDefend check")}`);
  return `::${level} ${props.join(",")}::${escData(message)}`;
}

/** the annotations: notices and warnings on the files themselves (at most MAX_NOTES per kind, then one line saying how
 *  many more), a warning per partial-scan reason, then one error per unmet requirement */
export function annotations(r, s, v, level) {
  const out = [];
  if (s.installed === "no") out.push(annotation("warning", `XDefend is not installed here: no package.json dependency (${PKG}), deno.json import, copied-in guard.js, or Python, Go, Java/Kotlin, PHP, Ruby, .NET or Rust manifest line was found.`));
  for (const l of s.unchecked ?? []) out.push(annotation("notice", `${LANG_NAMES[l]}: XDefend is in the manifest, but this check does not read ${LANG_NAMES[l]} wiring yet, so "wired" is unclear. Not a claim that it is missing.`, r.installs.find((i) => i.lang === l)));
  if (s.installed === "dev") { const i = r.installs[0]; out.push(annotation("notice", `${PKG} is only in devDependencies: fine when a bundler (Wrangler, esbuild) builds it into your app, but a production install that leaves dev dependencies out will not have it.`, i)); }
  const kinds = { unmounted: [], observe: [], unread: [] };
  for (const g of r.guards) {
    const what = g.lang ? g.what : g.kind === "live" ? "createLiveGuard" : "createDecoyGuard";
    if (!g.mounts.length) kinds.unmounted.push(annotation("warning", `${what}: this guard is created, but no mount was found (${g.lang ? `in this file; a guard made in one file and mounted in another is not followed for this language${g.mountNote ? `; ${plain(g.mountNote)}` : ""}` : "guard.express() in app.use or a node:http handler, or guard.worker(handler) in a Worker, in this file or a file that imports the guard from it"})${g.customs ? "; guard.decide() is used, but it is not counted, since this check cannot tell whether it runs on every request" : ""}. A guard that is never mounted checks nothing.`, g));
    if (g.kind !== "live") continue;
    if (g.mode === "observe") kinds.observe.push(annotation("notice", `Observe mode (${plain(g.modeHow)}): matching requests are recorded and let through; nothing is blocked. Set mode: "block" when you are ready.`, g));
    if (g.mode === null) kinds.unread.push(annotation("notice", `Mode ${plain(g.modeHow)}. This check reads the source only, so it does not guess a mode built at run time.`, g));
  }
  for (const list of Object.values(kinds)) {
    out.push(...list.slice(0, MAX_NOTES));
    if (list.length > MAX_NOTES) out.push(annotation("notice", `${fmt(list.length - MAX_NOTES)} more like the one above are not annotated; the job summary lists the guards.`));
  }
  for (const f of s.unread.slice(0, MAX_NOTES)) out.push(annotation("warning", `This file is over the ${fmt(r.limits?.fileBytes ?? LIMITS.fileBytes)}-byte limit and mentions the guard, so it was not read and the mode is "could not read". Split it, or list it in the ignore input if it holds no guard.`, { file: f, line: 1 }));
  for (const why of s.partial) out.push(annotation("warning", `Partial scan: ${why}. A partial scan never meets a require level.`));
  if (!v.ok) for (const why of v.reasons) out.push(annotation("error", `require: ${level} not met: ${why}.`));
  return out;
}

function installedCell(r, s) {
  if (s.installed === "yes" || s.installed === "dev") {
    const i = r.installs.find((x) => s.installed === "dev" || !DEV_FIELDS.has(x.field));
    if (i.lang) return [`${s.installed === "dev" ? (i.field === "optional-dependencies" ? "Yes, optional extra only" : i.field === "conditional" ? "Yes, conditional reference only" : "Yes, dev/test dependency only") : "Yes"}: ${LANG_NAMES[i.lang]}, ${code(i.spec)} in ${cell(i.file)}`, where(r.installs)];
    const lockOf = r.lockVersions.filter((l) => l.dir === "." || i.dir === l.dir || (i.dir ?? "").startsWith(l.dir + "/")).sort((a, b) => b.dir.length - a.dir.length)[0];
    const lock = lockOf ? ` (lockfile: ${code(lockOf.version)})` : "";
    const label = s.installed === "dev" ? "Yes, devDependencies only" : "Yes";
    return [`${label}: ${code(i.spec)} in ${cell(i.field)}${lock}`, where(r.installs)];
  }
  if (s.installed === "vendored") return ["Copied-in guard.js (no npm dependency)", where(r.vendored)];
  return ["No", ""];
}

const WIRED_WORDS = { yes: "yes", unclear: "a guard is created, no mount found", no: "not found in the files read", "not checked": "not checked yet (install line only)" };
/** Python, Go and Java/Kotlin mounts are a static match in one file: said so, so "yes" is never read as proof it runs */
const STATIC_NOTE = " (a static match in the source, not proof that this code runs)";

function wiredCell(r, s) {
  if ((s.considered?.length ?? 0) > 1) {
    const head = s.wired === "yes" ? "Yes, every language" : s.wired === "no" ? "No" : "Not for every language";
    const mounts = [...s.mountedLive, ...s.mountedDecoy].flatMap((g) => g.mounts);
    return [`${head}: ${s.considered.map((x) => `${LANG_NAMES[x.lang]}: ${WIRED_WORDS[x.wired]}`).join("; ")}${mounts.length && [...s.mountedLive, ...s.mountedDecoy].some((g) => g.lang) ? STATIC_NOTE : ""}`, where(mounts.length ? mounts : r.guards.length ? r.guards : r.installs)];
  }
  if (s.wired === "yes") {
    const mounted = [...s.mountedLive, ...s.mountedDecoy], mounts = mounted.flatMap((g) => g.mounts);
    return [`Yes: ${[...new Set(mounts.map((m) => m.how))].slice(0, 5).map(cell).join("; ")}${mounted.some((g) => g.lang) ? STATIC_NOTE : ""}`, where(mounts)];
  }
  if (s.wired === "unclear" && !r.guards.length && s.unchecked?.length) return [`Not checked yet: the ${s.unchecked.map((l) => LANG_NAMES[l]).join(", ")} wiring is not read, only the install line`, where(r.installs.filter((i) => s.unchecked.includes(i.lang)))];
  if (s.wired === "unclear") return [`Unclear: a guard is created, but no mount was found${s.customOnly.length ? " (guard.decide() calls are not counted)" : ""}`, where(r.guards)];
  const port = s.considered?.length === 1 && s.considered[0].lang !== "js" && s.considered[0].installs ? s.considered[0].lang : null;
  if (port) return [`Not found in the files read: ${LANG_NAMES[port]} has the install line, but no guard call (Python create_guard or XDefendMiddleware, Go xdefend.New, Java/Kotlin XDefendFilter) was found outside tests, fixtures and examples`, where(r.installs)];
  return ["No: no guard call found (createLiveGuard, createDecoyGuard, Python create_guard, Go xdefend.New or XDefendFilter)", ""];
}

function modeCell(s) {
  const consoleNote = s.console ? "; a reporter is passed, so this is the starting mode: a verified console answer can switch it" : "";
  if (s.mode === "unknown" && s.unread.length) return [`Could not read: ${fmt(s.unread.length)} file(s) over the size limit mention the guard`, where(s.unread.map((f) => ({ file: f, line: 1 })))];
  if (s.mode === "none") return ["No live guard", ""];
  if (s.mode === "unknown") { const g = s.live.find((x) => x.mode === null); return [`Could not read: ${cell(g.modeHow.replace(/^could not read: /, ""))}`, where([g])]; }
  if (s.mode === "mixed") return [`Mixed: ${s.live.slice(0, 5).map((g) => `${g.mode} at ${code(at(g))}`).join(", ")}${s.live.length > 5 ? ` and ${fmt(s.live.length - 5)} more` : ""}`, where(s.live)];
  const label = s.mode === "block" ? "Block" : "Observe";
  return [`${label} (${cell(s.live[0].modeHow)})${consoleNote}`, where(s.live)];
}

function decoysCell(s) {
  const linked = s.decoysLinked ? "; linked to the live guard (touchers blocked in block mode)" : "";
  const yes = s.decoy.filter((g) => g.decoys === "yes");
  if (s.decoys === "yes") return [`Yes: ${[...new Set(yes.flatMap((g) => g.decoyKinds))].join(", ")}${linked}`, where(yes)];
  if (s.decoys === "unknown") { const g = s.decoy.find((x) => x.decoys === "unknown"); if (!g) return [`Not checked yet: decoys are not read for ${s.unchecked.map((l) => LANG_NAMES[l]).join(", ")}`, ""]; return [`Could not read: ${cell(g.decoysHow.replace(/^could not read: /, ""))}`, where([g])]; }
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
  const L = ["## XDefend check", "", verdict, ""];
  if (s.partial.length) L.push(`**Partial scan:** ${s.partial.map(cell).join("; ")}. The answers below cover only what was read, and a partial scan never meets a require level.`, "");
  L.push("| Check | Result | Where |", "|---|---|---|", ...rows.map(([a, b, c]) => `| ${a} | ${b} | ${c || "-"} |`));
  if ((s.byLang?.length ?? 0) > 1) {
    // each language's own answers: a wired one never stands in for another
    const INST = { yes: "yes", dev: "dev, test, optional or conditional only", vendored: "copied-in guard.js", no: "no" };
    L.push("", "| Language | Installed | Wired in | Mode |", "|---|---|---|---|");
    for (const x of s.byLang) L.push(`| ${LANG_NAMES[x.lang]} | ${INST[x.installed]} | ${WIRED_WORDS[x.wired]} | ${x.wired === "not checked" ? "not read" : x.mode === "unknown" ? "could not read" : x.mode} |`);
  }
  if (r.guards.length > 1) {
    L.push("", "| Guard | Where | Mode | Mounted |", "|---|---|---|---|");
    for (const g of r.guards.slice(0, MAX_ROWS)) {
      const mounted = g.mounts.length ? `${cell(g.mounts[0].how)}${g.mounts.length + g.moreMounts > 1 ? ` (+${fmt(g.mounts.length + g.moreMounts - 1)} more)` : ""}` : g.customs ? "no mount found (guard.decide() not counted)" : "no mount found";
      L.push(`| ${g.lang ? g.what : g.kind === "live" ? "createLiveGuard" : "createDecoyGuard"} | ${code(at(g))} | ${g.kind === "live" ? (g.mode ?? "could not read") : "-"} | ${mounted} |`);
    }
    if (r.guards.length > MAX_ROWS) L.push(`| and ${fmt(r.guards.length - MAX_ROWS)} more | | | |`);
  }
  if (!v.ok) L.push("", "**Why it failed**", "", ...v.reasons.map((x) => `- ${cell(x)}`));
  const lim = r.limits ?? LIMITS;
  const notes = [];
  if (r.testsSkipped) notes.push(`${fmt(r.testsSkipped)} test, fixture or example folder(s) and file(s) skipped`);
  if (r.ignore?.length) notes.push(`ignored: ${r.ignore.slice(0, 5).map(code).join(", ")}${r.ignore.length > 5 ? ` and ${r.ignore.length - 5} more` : ""}`);
  if (r.skippedLarge.length) notes.push(`${fmt(r.skippedLarge.length)} file(s) over ${fmt(lim.fileBytes)} bytes were not parsed (${fmt(s.unread.length)} of them mention the guard)`);
  if (r.parseErrors.length) notes.push(`${fmt(r.parseErrors.length)} package.json file(s) could not be parsed`);
  L.push("", `<sub>Read statically and offline in ${fmt(r.ms ?? 0)} ms: ${fmt(r.filesRead)} file(s) under ${code(r.root)} (${s.langs?.length ? `read as: ${s.langs.map((l) => LANG_NAMES[l]).join(", ")}; ` : ""}node_modules, vendor, virtualenvs, target, build, bin, obj, .git, build output, tests, fixtures and examples skipped${notes.length ? "; " + notes.join("; ") : ""}). Nothing from this repo was run and nothing left the runner. Options built at run time (an environment variable, a variable, a spread) show as "could not read": they are never guessed.</sub>`);
  const t = tips ? tipsBlock(s) : "";
  if (t) L.push("", "---", "", t);
  return L.join("\n") + "\n";
}

/** the same answers as plain log lines */
export function renderLog(r, s, v, level) {
  const rows = [["Installed", installedCell(r, s)[0]], ["Wired in", wiredCell(r, s)[0]], ["Mode", modeCell(s)[0]], ["Decoys", decoysCell(s)[0]], ["Console", consoleCell(r, s)[0]]];
  const L = [`XDefend check (require: ${level}) on ${plain(r.root)}: ${r.filesRead} file(s) read in ${r.ms ?? 0} ms`];
  for (const why of s.partial) L.push(`  PARTIAL    ${plain(why)}`);
  for (const [a, b] of rows) L.push(`  ${a.padEnd(10)} ${plain(b.replace(/`/g, "").replace(/\\([|[\]()!\\])/g, "$1").replace(/&lt;/g, "<").replace(/&gt;/g, ">"))}`);
  L.push(level === "none" ? "  Result     report only (require: none)" : v.ok ? "  Result     pass" : "  Result     FAIL");
  return L;
}
