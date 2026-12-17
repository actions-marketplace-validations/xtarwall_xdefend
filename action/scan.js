// XDefend check: the static, offline scanner behind the GitHub Action (action.yml at the repo root). It READS files
// only: nothing from the scanned repo is run, nothing is installed and nothing leaves the runner (no network code).
// Plain JavaScript for Node 20+, no dependencies. It is not part of the @xtarwall/xdefend package (npm or JSR).
//
// It runs in other people's CI on pull-request content, so every step is linear in its input and bounded. Sites are
// found with indexOf or one token pass and then read in a bounded window; no regular expression with overlapping
// repeats runs over a whole file. Files, bytes, folder entries, guards and mounts are capped, and the whole scan has a
// time budget. When a cap or the budget stops it, the scan is "partial", and a partial scan never meets `require`.
//
// Other languages (action/langs.js): Python, Go and Java/Kotlin are read for install AND wiring (a manifest names the
// package, the source mounts the guard); PHP, Ruby, .NET and Rust only for the manifest line (wiring: "not checked yet").
// Their guards join the JavaScript ones below (kind "live", with `lang` set), so the same answers and require levels hold.
//
// What it reports, and how sure it is:
//   installed  @xtarwall/xdefend in a package.json (any, outside node_modules), a deno.json import, or a copied-in
//              guard.js (the README allows copying the files into an app);
//   wired      a guard made with createLiveGuard / createDecoyGuard and mounted with guard.express() (Express /
//              Connect app.use, or a node:http handler) or guard.worker(handler) (a Worker's fetch), in the file that
//              makes the guard or in a file that imports it from there by a relative path. guard.decide() is not
//              counted: a text reader cannot tell whether it runs on every request;
//   mode       read from a literal options object only, or from a const holding one that nothing else in the file
//              touches: mode: "block" / "observe", no mode = observe (the default), allowBlock: false = observe.
//              Anything else (an env var, a variable, a spread, a computed key, a getter) is "could not read";
//   decoys     a createDecoyGuard call (routes, canaries, honey records) or a decoys option on the live guard.
// Tests, fixtures and examples (test, tests, __tests__, fixtures, examples, ... folders and *.test.* / *.spec.* files)
// are not read: a guard there is not your server's. It is a text reader, not a JavaScript engine: it catches mistakes,
// not code written to fool it. What it cannot follow comes out as "could not read" or "unclear", never as "yes".

import { opendirSync, readFileSync, lstatSync, openSync, readSync, closeSync } from "node:fs";
import { join, relative, sep, posix } from "node:path";
import { kindOf, readManifest, readSourceLang, WIRING_READ, LANG_NAMES } from "./langs.js";

export const PKG = "@xtarwall/xdefend";
export const CONSOLE_PKG = "@xtarwall/xdefend-console";
/** folders never read: installed packages, version control, and build output (a bundle would count a guard twice) */
export const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "out", "coverage", ".next", ".nuxt", ".svelte-kit", ".turbo", ".wrangler", ".vercel", ".output", ".cache", "bower_components", "jspm_packages"]);
/** folders the OTHER languages never read (dependencies and build output of Python, Go, Java/Kotlin and the manifests of PHP,
 *  Ruby, .NET and Rust, and Go's testdata/); JavaScript inside them is still read, as before */
const OTHER_SKIP = new Set(["vendor", ".venv", "venv", "target", "bin", "obj", "__pycache__", ".gradle", ".tox", "site-packages", "testdata"]);
/** folders of tests, fixtures and examples, at any depth below the folder checked: a guard there is not your server's */
export const TEST_DIRS = new Set(["test", "tests", "__tests__", "__mocks__", "__fixtures__", "fixtures", "spec", "e2e", "examples", "example"]);
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$/;
/** the caps; scan() takes overrides (the tests use tiny ones) */
export const LIMITS = Object.freeze({
  fileBytes: 1_000_000,      // a source file larger than this is not parsed, only searched for the guard's names
  jsonBytes: 50_000_000,     // package.json, lockfiles and deno.json (JSON.parse is linear; real lockfiles pass 1 MB)
  files: 20_000,             // files read
  entries: 500_000,          // folder entries visited
  totalBytes: 256_000_000,   // bytes read in all
  guardsPerFile: 200,
  guards: 2_000,
  mountsPerGuard: 20,        // mounts listed per guard; more are only counted
  sitesPerFile: 1_000,       // guard.express() / .worker() / .decide() call sites kept per file
  sites: 50_000,
  budgetMs: 60_000,          // the whole scan
});
const SOURCE_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const DTS_RE = /\.d\.[cm]?ts$/;
const JSON_NAMES = new Set(["package.json", "package-lock.json", "deno.json", "deno.jsonc"]);
const DEP_FIELDS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
/** install fields that are not a production install: dev/test lists, optional extras and conditional .NET references */
export const DEV_FIELDS = new Set(["devDependencies", "test scope", "require-dev", "development", "dev-dependencies", "dev-packages", "optional-dependencies", "conditional"]);
const isJsInstall = (i) => i.via === "npm" || i.via === "deno";
const SLAM_MIN = [0, 1, 2];  // slam ("Slam the hole" on XDefeat) needs @xtarwall/xdefend 0.1.2 or later
const MARKERS = ["createLiveGuard", "createDecoyGuard", PKG];

export const fmt = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, ",");
const mb = (b) => `${Math.round(b / 1e6)} MB`;
const timeMsg = (lim) => `the time budget (${Math.round(lim.budgetMs / 1000)} s) ran out`;
const partial = (out, msg) => { if (!out.partial.includes(msg)) out.partial.push(msg); };

// ---- text helpers (each one linear) ------------------------------------------------------------------------------

/** the source with every comment blanked out (same length, newlines kept, so offsets and line numbers still hold).
 *  Strings are respected; a regex literal holding a quote can confuse it for the rest of that line only. */
export function stripComments(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i], d = src[i + 1];
    if (c === "/" && d === "/") { while (i < n && src[i] !== "\n") { out.push(" "); i++; } continue; }
    if (c === "/" && d === "*") {
      out.push("  "); i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) { out.push(src[i] === "\n" ? "\n" : " "); i++; }
      if (i < n) { out.push("  "); i += 2; }
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      out.push(c); i++;
      while (i < n && src[i] !== c) {
        if (src[i] === "\\" && i + 1 < n) { out.push(src[i], src[i + 1]); i += 2; continue; }
        if (c !== "`" && src[i] === "\n") break;
        out.push(src[i]); i++;
      }
      if (i < n && src[i] === c) { out.push(c); i++; }
      continue;
    }
    out.push(c); i++;
  }
  return out.join("");
}

/** comment-stripped source with every string's contents blanked (quotes kept, same length): where calls are looked for,
 *  so a string that merely mentions createLiveGuard() never counts as a guard */
export function blankStrings(src) {
  const out = [];
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    out.push(c);
    if (c !== '"' && c !== "'" && c !== "`") continue;
    for (i++; i < src.length && src[i] !== c; i++) {
      if (src[i] === "\\" && i + 1 < src.length) { out.push("  "); i++; continue; }
      if (c !== "`" && src[i] === "\n") { out.push("\n"); break; }
      out.push(src[i] === "\n" ? "\n" : " ");
    }
    if (i < src.length && src[i] === c) out.push(c);
  }
  return out.join("");
}

/** offset -> 1-based line: the newline offsets are found once, then each lookup is a binary search */
export function lineIndex(text) {
  const nl = [];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) nl.push(i);
  return (at) => { let lo = 0, hi = nl.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (nl[mid] < at) lo = mid + 1; else hi = mid; } return lo + 1; };
}

const isWs = (c) => c === 32 || (c >= 9 && c <= 13) || c === 160 || c === 0xfeff || c === 0x2028 || c === 0x2029;
const isId = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95;
const isDigit = (c) => c >= 48 && c <= 57;
/** first non-space index at or after i */
const fwd = (s, i) => { while (i < s.length && isWs(s.charCodeAt(i))) i++; return i; };
/** last non-space index at or before i (-1 if none) */
const back = (s, i) => { while (i >= 0 && isWs(s.charCodeAt(i))) i--; return i; };
/** the identifier that ends at index i (inclusive), or null */
function identEnding(s, i) {
  if (i < 0 || !isId(s.charCodeAt(i))) return null;
  let k = i;
  while (k > 0 && i - k < 200 && isId(s.charCodeAt(k - 1))) k--;
  return isDigit(s.charCodeAt(k)) ? null : { name: s.slice(k, i + 1), start: k };
}
const wordEnding = (s, i) => identEnding(s, i)?.name ?? null;
/** the identifier that starts at index i, or null */
function identAt(s, i) {
  if (i >= s.length || !isId(s.charCodeAt(i)) || isDigit(s.charCodeAt(i))) return null;
  let k = i;
  while (k < s.length && k - i < 200 && isId(s.charCodeAt(k))) k++;
  return s.slice(i, k);
}

/** index of the bracket closing the one at `open` ((, [ or {), strings respected; -1 if not found within 50,000 chars */
export function closing(src, open) {
  const pairs = { "(": ")", "[": "]", "{": "}" };
  const stack = [];
  for (let i = open; i < src.length && i < open + 50_000; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === "`") {
      for (i++; i < src.length && src[i] !== c; i++) if (src[i] === "\\") i++;
      continue;
    }
    if (pairs[c]) stack.push(pairs[c]);
    else if (c === ")" || c === "]" || c === "}") { if (stack.pop() !== c) return -1; if (!stack.length) return i; }
  }
  return -1;
}

/** split text on commas at nesting depth 0 (strings respected) */
export function splitTop(text) {
  const parts = [];
  let depth = 0, start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'" || c === "`") { for (i++; i < text.length && text[i] !== c; i++) if (text[i] === "\\") i++; continue; }
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "," && depth === 0) { parts.push(text.slice(start, i)); start = i + 1; }
  }
  parts.push(text.slice(start));
  return parts.map((p) => p.trim()).filter(Boolean);
}

/** the top-level entries of an object literal "{ ... }": key -> value text, shorthand keys, spreads, and every entry
 *  it cannot read (a computed key, a getter or setter, an escaped or numeric key), which makes the options unreadable */
export function objectProps(text) {
  const props = new Map(), shorthand = new Set(), unreadable = [];
  let spread = false;
  for (const e of splitTop(text.trim().slice(1, -1))) {
    if (e.startsWith("...")) { spread = true; continue; }
    const kv = /^(["']?)([A-Za-z_$][\w$]*)\1\s*:([\s\S]*)$/.exec(e);
    if (kv) { props.set(kv[2], kv[3].trim()); continue; }
    if (/^[A-Za-z_$][\w$]*$/.test(e)) { shorthand.add(e); continue; }
    const m = /^(?:async\s+)?(?:\*\s*)?([A-Za-z_$][\w$]*)\s*\(/.exec(e);   // a method: onError(e) { ... }
    if (m) { props.set(m[1], "(method)"); continue; }
    unreadable.push(short(e));
  }
  return { props, shorthand, spread, unreadable };
}

const LITERAL = (v, words) => { const m = /^(["'`])([a-z]+)\1(?:\s+as\s+const)?$/.exec(v); return m && words.includes(m[2]) ? m[2] : null; };
const short = (s) => String(s).slice(0, 400).replace(/\s+/g, " ").slice(0, 80);

// ---- walking the repo --------------------------------------------------------------------------------------------

/** ignore input -> clean relative path prefixes ("src/legacy", "scripts/seed.js"); absolute and ../ entries dropped */
export function normIgnore(list) {
  const raw = Array.isArray(list) ? list : String(list ?? "").split(/[\n,]/);
  return raw.map((x) => String(x).trim().replace(/\\/g, "/").replace(/^(?:\.\/)+/, "").replace(/\/+$/, ""))
    .filter((x) => x && x !== "." && !x.startsWith("/") && !x.split("/").includes("..")).slice(0, 100);
}

/** every file to read under root: never follows a symlink; skips SKIP_DIRS, tests, fixtures, examples and `ignore`;
 *  stops the whole walk at the entry cap, the file cap or the deadline */
export function walk(root, lim = LIMITS, ignore = [], deadline = Infinity) {
  const files = [];
  let stopped = null, entries = 0, testsSkipped = 0;
  const skip = (p) => { if (!ignore.length) return false; const r = relative(root, p).split(sep).join("/"); return ignore.some((x) => r === x || r.startsWith(x + "/")); };
  const stack = [root];
  const noOther = new Set();   // folders at or below one of OTHER_SKIP
  outer: while (stack.length) {
    const dir = stack.pop();
    let d;
    try { d = opendirSync(dir); } catch { continue; }
    const names = [];
    try {
      for (let e = d.readSync(); e; e = d.readSync()) {
        if (++entries > lim.entries) { stopped = `the folder-entry limit (${fmt(lim.entries)}) was reached`; break; }
        names.push(e.name);
      }
    } catch { /* unreadable folder: what was listed is kept */ } finally { try { d.closeSync(); } catch { /* already closed */ } }
    if (stopped) break;
    if (Date.now() > deadline) { stopped = "time"; break; }
    names.sort();
    for (const name of names) {
      const p = join(dir, name);
      if (skip(p)) continue;
      let st;
      try { st = lstatSync(p); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(name)) continue;
        if (TEST_DIRS.has(name)) { testsSkipped++; continue; }
        if (OTHER_SKIP.has(name) || noOther.has(dir)) noOther.add(p);
        stack.push(p); continue;
      }
      if (!st.isFile()) continue;
      const json = JSON_NAMES.has(name);
      const js = !json && SOURCE_RE.test(name) && !DTS_RE.test(name);
      const other = json || js || noOther.has(dir) ? null : kindOf(name);   // Python, Go, Java/Kotlin and the manifests of the other languages
      if (!json && !js && !other) continue;
      if (js && TEST_FILE_RE.test(name)) { testsSkipped++; continue; }
      if (files.length >= lim.files) { stopped = `the file limit (${fmt(lim.files)} files) was reached`; break outer; }
      files.push({ path: p, name, size: st.size, json, other });
    }
  }
  return { files, stopped, testsSkipped };
}

/** a file too big to parse: does it mention the guard? Read in 1 MB chunks; true, false, or null when a cap stopped it */
function mentionsGuard(path, out, lim, deadline, markers = MARKERS) {
  let fd;
  try { fd = openSync(path, "r"); } catch { return null; }
  try {
    const buf = Buffer.alloc(1 << 20);
    let tail = "";
    for (let pos = 0; ; ) {
      if (out.bytesRead + buf.length > lim.totalBytes || Date.now() > deadline) return null;
      const n = readSync(fd, buf, 0, buf.length, pos);
      if (n <= 0) return false;
      pos += n; out.bytesRead += n;
      const chunk = tail + buf.toString("latin1", 0, n);
      if (markers.some((m) => chunk.includes(m))) return true;
      tail = chunk.slice(-64);
    }
  } catch { return null; } finally { try { closeSync(fd); } catch { /* ignore */ } }
}

// ---- the scan ----------------------------------------------------------------------------------------------------

/** parse a version spec ("^0.1.2", "~0.1.3", "0.1.2", "npm:@xtarwall/xdefend@^0.1.2") into its lowest x.y.z, or null */
export function minVersion(spec) {
  const s = String(spec ?? "").slice(0, 200);
  const m = /(\d{1,9})\.(\d{1,9})\.(\d{1,9})/.exec(s);
  if (!m || /[<|]|\s-\s|^\s*\*\s*$|latest|workspace:|file:|link:|git/.test(s)) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}
const atLeast = (v, min) => { for (let i = 0; i < 3; i++) { if (v[i] !== min[i]) return v[i] > min[i]; } return true; };

/**
 * Scan a folder. `base` is what reported paths are relative to (the workspace, so annotations land on the right file).
 * options: { limits: {...overrides of LIMITS}, ignore: ["path/prefix", ...] }
 * @returns the raw findings: installs, console installs, copied-in guards, guards with their options and mounts, and
 *          `partial` (why the scan stopped early; empty when it read everything it meant to)
 */
export function scan(root, base = root, options = {}) {
  const lim = { ...LIMITS, ...(options.limits || {}) };
  const t0 = Date.now(), deadline = t0 + lim.budgetMs;
  const rel = (p) => relative(base, p).split(sep).join("/") || ".";
  const ignore = normIgnore(options.ignore);
  const { files, stopped, testsSkipped } = walk(root, lim, ignore, deadline);
  const out = { root: rel(root), filesRead: 0, bytesRead: 0, testsSkipped, ignore, skippedLarge: [], unreadGuardFiles: [], partial: [], installs: [], consoleInstalls: [], vendored: [], lockVersions: [], guards: [], parseErrors: [], sites: 0, limits: lim, ms: 0 };
  if (stopped) partial(out, stopped === "time" ? timeMsg(lim) : stopped);
  const recs = [];
  // the other languages' readers stop at the same per-file cap and deadline, and say so through partial()
  const ctx = { deadline, max: lim.guardsPerFile, sites: lim.sitesPerFile, timeMsg: timeMsg(lim), partial: (m) => partial(out, m) };
  for (const f of files) {
    if (Date.now() > deadline) { partial(out, timeMsg(lim)); break; }
    const file = rel(f.path);
    if (f.size > (f.json ? lim.jsonBytes : lim.fileBytes)) {
      out.skippedLarge.push(file);
      if (f.json) { if (f.name !== "package-lock.json") partial(out, `${file} is over ${mb(lim.jsonBytes)} and was not read`); continue; }
      if (mentionsGuard(f.path, out, lim, deadline, f.other ? ["xdefend", "XDefend"] : MARKERS) !== false) out.unreadGuardFiles.push(file);
      continue;
    }
    if (out.bytesRead + f.size > lim.totalBytes) { partial(out, `the read limit (${mb(lim.totalBytes)} in all) was reached`); break; }
    let text;
    try { text = readFileSync(f.path, "utf8"); } catch { continue; }
    out.bytesRead += f.size;
    out.filesRead++;
    if (f.name === "package.json") readPackageJson(text, file, out);
    else if (f.name === "package-lock.json") readLock(text, file, out);
    else if (f.json) readDeno(text, file, out);
    else if (f.other === "manifest") out.installs.push(...readManifest(f.name, text, file, ctx));
    else if (f.other) {
      for (const g of readSourceLang(f.name, text, file, ctx)) {
        if (out.guards.length >= lim.guards) { partial(out, `more than ${fmt(lim.guards)} guards were found; the rest were not read`); break; }
        out.guards.push(g);
      }
    }
    else { const rec = readSource(text, file, out, lim, deadline); if (rec) recs.push(rec); }
  }
  link(recs, out, lim);
  out.ms = Date.now() - t0;
  return out;
}

function readPackageJson(text, file, out) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { out.parseErrors.push(file); return; }
  if (!pkg || typeof pkg !== "object") return;
  const lineOf = lineIndex(text);
  const dir = posix.dirname(file);
  for (const field of DEP_FIELDS) {
    const deps = pkg[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, spec] of Object.entries(deps)) {
      const aliased = typeof spec === "string" && (spec === `npm:${PKG}` || spec.startsWith(`npm:${PKG}@`));
      if (name === PKG || aliased) { const i = text.indexOf(`"${name}"`); out.installs.push({ file, dir, field, spec: String(spec).slice(0, 200), via: "npm", line: i < 0 ? 1 : lineOf(i) }); }
      else if (name === CONSOLE_PKG) out.consoleInstalls.push({ file, field, spec: String(spec).slice(0, 200) });
    }
  }
}

function readLock(text, file, out) {
  let lock;
  try { lock = JSON.parse(text); } catch { return; }
  const v = lock?.packages?.[`node_modules/${PKG}`]?.version ?? lock?.dependencies?.[PKG]?.version;
  if (typeof v === "string") out.lockVersions.push({ file, dir: posix.dirname(file), version: v.slice(0, 50) });
}

function readDeno(text, file, out) {
  const lineOf = lineIndex(text);
  const re = /["'](?:jsr|npm):@xtarwall\/xdefend(?:@[^"'\n]{0,50})?["']/g;
  let k = 0;
  for (const m of text.matchAll(re)) {
    if (++k > 50) break;
    out.installs.push({ file, dir: posix.dirname(file), field: "imports", spec: m[0].slice(1, -1), via: "deno", line: lineOf(m.index) });
  }
}

const isPkgSpec = (s) => s === PKG || s === `npm:${PKG}` || s === `jsr:${PKG}` || /^(?:npm:|jsr:)?@xtarwall\/xdefend@[^/]*$/.test(s);
const isRelSpec = (s) => s === "." || s === ".." || s.startsWith("./") || s.startsWith("../");

/** one source file -> the small record linking needs (its guards, its relative imports, its mount sites), or null.
 *  The file's text is dropped when this returns. */
function readSource(text, file, out, lim, deadline) {
  const hasMake = text.includes("createLiveGuard") || text.includes("createDecoyGuard");
  const hasPkg = text.includes(PKG);
  const hasSite = text.includes("express") || text.includes("worker") || text.includes("decide");
  if (!hasMake && !hasPkg && !hasSite) return null;
  const src = stripComments(text), code = blankStrings(src), lineOf = lineIndex(src);
  const imports = readImports(src, code);
  const hasServer = /\bcreateServer\s*\(/.test(code);
  const rec = { file, imports: imports.filter((i) => i.rel), guards: [], sites: [], defaultName: null };
  if (hasMake) {
    const def = /^[ \t]*export[ \t]+(?:async[ \t]+)?function[ \t]*(?:\*[ \t]*)?createLiveGuard[ \t]*\(/m.exec(code);
    if (def) out.vendored.push({ file, line: lineOf(def.index) });
  }
  if (hasMake || hasPkg) findGuards(src, code, lineOf, imports, rec, out, lim, deadline, hasServer);
  if (rec.guards.length) {
    const d = /\bexport\s+default\s+([A-Za-z_$][\w$]*)/.exec(code) ?? /\bmodule\s*\.\s*exports\s*=\s*([A-Za-z_$][\w$]*)/.exec(code);
    if (d && !/^[.(]/.test(code.slice(fwd(code, d.index + d[0].length), fwd(code, d.index + d[0].length) + 1))) rec.defaultName = d[1];
  }
  if (hasSite) rec.sites = findSites(code, lineOf, hasServer, out, lim);
  return rec.guards.length || rec.sites.length ? rec : null;
}

/** the imports of a file whose specifier is the package or a relative path: { spec, pkg, rel, named: [[orig, local]],
 *  def, ns, whole }: import / export ... from, and a require or dynamic import call assigned to a destructure or a name */
function readImports(src, code) {
  const list = [];
  const KW = /\b(?:import|export|from|require)\b/g;
  let kwEnd = -1, kwKind = null;
  const stringAt = (q) => {
    const c = code[q];
    if (c !== '"' && c !== "'") return null;
    const e = code.indexOf(c, q + 1);
    if (e < 0 || e - q > 512) return null;
    const s = src.slice(q + 1, e);
    return s.includes("\n") ? null : { s, end: e };
  };
  const want = (s) => isPkgSpec(s) || isRelSpec(s);
  for (let m; (m = KW.exec(code)) && list.length < 500; ) {
    const w = m[0], at = m.index, end = at + w.length;
    if (code[at - 1] === "$" || code[end] === "$" || code[back(code, at - 1)] === ".") continue;   // a property: x.from, Array.from
    if (w === "import" || w === "export") {
      const j = fwd(code, end);
      if (w === "import" && code[j] === "(") { callImport(at, j); continue; }
      kwEnd = end; kwKind = w; continue;
    }
    if (w === "require") { const j = fwd(code, end); if (code[j] === "(") callImport(at, j); continue; }
    // from "spec": the clause since the last import / export keyword
    const str = stringAt(fwd(code, end));
    if (!str || !want(str.s) || kwEnd < 0 || at - kwEnd > 2000) continue;
    const clause = code.slice(kwEnd, at);
    if (!/^[\w$\s,{}*]*$/.test(clause)) continue;
    const entry = { spec: str.s, pkg: isPkgSpec(str.s), rel: isRelSpec(str.s), named: [], def: null, ns: null, whole: null };
    if (kwKind === "import") Object.assign(entry, parseClause(clause));
    list.push(entry);
  }
  return list;

  // a require or dynamic import call on a string, with what it is assigned to: const { a, b: c } = ..., or const name = ...
  function callImport(at, paren) {
    const str = stringAt(fwd(code, paren + 1));
    if (!str || !want(str.s) || code[fwd(code, str.end + 1)] !== ")") return;
    const entry = { spec: str.s, pkg: isPkgSpec(str.s), rel: isRelSpec(str.s), named: [], def: null, ns: null, whole: null };
    list.push(entry);
    let i = back(code, at - 1);
    if (wordEnding(code, i) === "await") i = back(code, i - 5);
    if (code[i] !== "=" || "=!<>".includes(code[i - 1] ?? "")) return;
    i = back(code, i - 1);
    if (code[i] === "}") {
      const from = Math.max(0, i - 1000), open = code.lastIndexOf("{", i);
      if (open < from) return;
      for (const part of code.slice(open + 1, i).split(",")) {
        const [orig, local] = part.split("=")[0].split(":").map((x) => x.trim());
        if (/^[A-Za-z_$][\w$]*$/.test(orig ?? "")) entry.named.push([orig, /^[A-Za-z_$][\w$]*$/.test(local ?? "") ? local : orig]);
      }
      return;
    }
    const w = identEnding(code, i);
    if (w) entry.whole = w.name;
  }
}

/** an import clause ("def, { a as b, c }", "* as ns", "type { X }") -> { named, def, ns }; type-only imports bind nothing */
function parseClause(clause) {
  let c = clause.trim();
  const r = { named: [], def: null, ns: null };
  if (/^type\s/.test(c)) return r;
  const b1 = c.indexOf("{"), b2 = c.indexOf("}");
  if (b1 >= 0 && b2 > b1) {
    for (const part of c.slice(b1 + 1, b2).split(",")) {
      const t = part.trim();
      if (!t || /^type\s/.test(t)) continue;
      const bits = t.split(/\s+as\s+/);
      if (/^[A-Za-z_$][\w$]*$/.test(bits[0]) && /^[A-Za-z_$][\w$]*$/.test(bits[1] ?? bits[0])) r.named.push([bits[0], bits[1] ?? bits[0]]);
    }
    c = c.slice(0, b1) + c.slice(b2 + 1);
  }
  const star = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(c);
  if (star) { r.ns = star[1]; c = c.replace(star[0], ""); }
  const def = /^\s*([A-Za-z_$][\w$]*)/.exec(c);
  if (def) r.def = def[1];
  return r;
}

/** what the guard call at `at` is assigned to: { name, member, exportName, defaultExport } (all optional) */
function assignedTo(code, at) {
  let i = back(code, at - 1);
  if (wordEnding(code, i) === "await") i = back(code, i - 5);
  if (wordEnding(code, i) === "default" && wordEnding(code, back(code, i - 7)) === "export") return { defaultExport: true };
  if (code[i] !== "=") return {};
  const p = code[i - 1] ?? "";
  if (p === "?" || p === "|" || p === "&") { if (code[i - 2] !== p) return {}; i -= 2; }   // ??=, ||=, &&=
  else if ("=!<>+-*/%^".includes(p) && p !== "") return {};                                 // ==, !=, <=, +=, ...
  i = back(code, i - 1);
  const chain = [];
  for (let n = 0; n < 8; n++) {
    const w = identEnding(code, i);
    if (!w) break;
    chain.unshift(w.name);
    const j = back(code, w.start - 1);
    if (code[j] === "." && code[j - 1] !== ".") { i = back(code, j - 1); continue; }
    i = j;
    break;
  }
  if (!chain.length) return {};
  if (chain.length === 1 && code[i] === ":") {   // const guard: Guard = ...
    const w = identEnding(code, back(code, i - 1));
    if (!w) return {};
    chain[0] = w.name;
  }
  const name = chain[chain.length - 1];
  if (chain.length === 1) return { name, member: false, exportName: name };
  if (chain.length === 2 && chain[0] === "module" && chain[1] === "exports") return { defaultExport: true };
  const cjs = (chain[0] === "exports" && chain.length === 2) || (chain[0] === "module" && chain[1] === "exports" && chain.length === 3);
  return { name, member: true, exportName: cjs ? name : null };
}

/** the options of a guard call: the first argument, read only when it is a literal object, or a const holding one
 *  that is declared once, not exported and used nowhere else in the file (so nothing can change it first) */
function readOptions(src, code, open, close, consts) {
  if (close < 0) return { kind: "expr", why: "the call is too long or unbalanced to read" };
  const first = splitTop(src.slice(open + 1, close))[0] ?? "";
  if (!first) return { kind: "none" };
  if (first.startsWith("{") && first.endsWith("}")) return { kind: "object", ...objectProps(first) };
  if (/^[A-Za-z_$][\w$]*$/.test(first)) {
    if (!consts.has(first)) consts.set(first, constObject(src, code, first));
    const c = consts.get(first);
    return c.text ? { kind: "object", via: first, ...objectProps(c.text) } : { kind: "expr", why: c.why };
  }
  return { kind: "expr", why: `options come from ${short(first)}` };
}

function constObject(src, code, name) {
  let decl = -1, refs = 0, why = null;
  for (let i = code.indexOf(name); i !== -1; i = code.indexOf(name, i + name.length)) {
    if (isId(code.charCodeAt(i - 1)) || isId(code.charCodeAt(i + name.length))) continue;
    const p = back(code, i - 1);
    if (code[p] === "." && code[p - 1] !== ".") continue;   // someone's property: x.opts
    const kw = wordEnding(code, p);
    if (kw === "const" || kw === "let" || kw === "var") {
      if (decl >= 0) why = `options come from ${name}, which is declared more than once in this file`;
      else if (kw !== "const") why = `options come from ${name}, a ${kw} (it can be reassigned)`;
      else if (wordEnding(code, back(code, p - kw.length)) === "export") why = `options come from ${name}, which is exported (another file can change it)`;
      decl = i;
      continue;
    }
    refs++;
  }
  if (why) return { why };
  if (decl < 0) return { why: `options come from ${name}, which is not a const object declared in this file` };
  if (refs !== 1) return { why: `options come from ${name}, which is used elsewhere in this file (it may be changed before the guard is made)` };
  let j = fwd(code, decl + name.length);
  if (code[j] === ":") { const t = fwd(code, j + 1), type = identAt(code, t); if (!type) return { why: `options come from ${name}, whose type this check cannot read` }; j = fwd(code, t + type.length); }
  if (code[j] !== "=" || code[j + 1] === "=") return { why: `options come from ${name}, which is not a const object` };
  const k = fwd(code, j + 1);
  if (code[k] !== "{") return { why: `options come from ${name}, which is not set to an object literal` };
  const end = closing(src, k);
  if (end < 0) return { why: `options come from ${name}, an object too long or unbalanced to read` };
  return { text: src.slice(k, end + 1) };
}

function liveSettings(o) {
  const g = { mode: null, modeHow: "", console: false, decoysLinked: false, decoysRef: null, slam: false };
  if (o.kind === "none") { g.mode = "observe"; g.modeHow = "the default: no options"; return g; }
  if (o.kind === "expr") { g.modeHow = `could not read: ${o.why}`; return g; }
  const has = (k) => o.props.has(k) || o.shorthand.has(k);
  const val = (k) => o.props.get(k);
  const via = o.via ? ` (via ${o.via})` : "";
  g.console = has("reporter") && !/^(?:null|undefined)$/.test(val("reporter") ?? "");
  g.decoysLinked = has("decoys") && !/^(?:null|undefined)$/.test(val("decoys") ?? "");
  g.decoysRef = o.shorthand.has("decoys") ? "decoys" : /^[A-Za-z_$][\w$]*$/.test(val("decoys") ?? "") ? val("decoys") : null;
  g.slam = /\bslam\s*:\s*true\b/.test(String(val("trap") ?? "").slice(0, 2000));
  if (o.spread) { g.modeHow = "could not read: options are spread from another object"; return g; }
  if (o.unreadable.length) { g.modeHow = `could not read: an option this check cannot read (${o.unreadable[0]})`; return g; }
  if (o.shorthand.has("mode")) { g.modeHow = "could not read: mode is set from a variable"; return g; }
  if (o.shorthand.has("allowBlock")) { g.modeHow = "could not read: allowBlock is set from a variable"; return g; }
  if (o.props.has("allowBlock")) {
    const ab = val("allowBlock");
    if (ab === "false") { g.mode = "observe"; g.modeHow = `allowBlock: false (never blocks)${via}`; return g; }
    if (ab !== "true") { g.modeHow = `could not read: allowBlock is set from ${short(ab)}`; return g; }
  }
  if (o.props.has("mode")) {
    const lit = LITERAL(val("mode"), ["observe", "block"]);
    if (lit) { g.mode = lit; g.modeHow = `mode: "${lit}"${via}`; }
    else g.modeHow = `could not read: mode is set from ${short(val("mode"))}`;
  } else { g.mode = "observe"; g.modeHow = `the default: no mode option${via}`; }
  return g;
}

function decoySettings(o) {
  if (o.kind === "none") return { decoys: "no", decoyKinds: [], decoysHow: "no options given" };
  if (o.kind === "expr") return { decoys: "unknown", decoyKinds: [], decoysHow: `could not read: ${o.why}` };
  const kinds = ["routes", "canaries", "records"].filter((k) => o.props.has(k) || o.shorthand.has(k));
  if (kinds.length) return { decoys: "yes", decoyKinds: kinds, decoysHow: kinds.join(", ") };
  if (o.spread || o.unreadable.length) return { decoys: "unknown", decoyKinds: [], decoysHow: "could not read: options are spread from another object or hold an entry this check cannot read" };
  return { decoys: "no", decoyKinds: [], decoysHow: "no routes, canaries or records given" };
}

/** every createLiveGuard / createDecoyGuard call in a file (renamed, namespaced and required names too), in one pass
 *  over its identifiers */
function findGuards(src, code, lineOf, imports, rec, out, lim, deadline, hasServer) {
  const live = new Set(["createLiveGuard"]), decoy = new Set(["createDecoyGuard"]), ns = new Set();
  for (const im of imports) {
    if (!im.pkg) continue;
    for (const [orig, local] of im.named) { if (orig === "createLiveGuard") live.add(local); else if (orig === "createDecoyGuard") decoy.add(local); }
    for (const n of [im.ns, im.def, im.whole]) if (n) ns.add(n);
  }
  const consts = new Map();
  const ID = /[A-Za-z_$][\w$]*/g;
  let made = 0;
  for (let m; (m = ID.exec(code)); ) {
    const id = m[0];
    let kind = live.has(id) ? "live" : decoy.has(id) ? "decoy" : null, end = ID.lastIndex;
    if (kind) { if (code[back(code, m.index - 1)] === ".") continue; }       // someone else's method: x.createLiveGuard
    else if (ns.has(id)) {                                                     // xd.createLiveGuard
      const d = fwd(code, end);
      if (code[d] !== ".") continue;
      const k = fwd(code, d + 1), fn = identAt(code, k);
      if (fn !== "createLiveGuard" && fn !== "createDecoyGuard") continue;
      kind = fn === "createLiveGuard" ? "live" : "decoy";
      end = k + fn.length; ID.lastIndex = end;
    } else continue;
    const open = fwd(code, end);
    if (code[open] !== "(") continue;
    let p = back(code, m.index - 1);
    if (code[p] === "*") p = back(code, p - 1);
    if (wordEnding(code, p) === "function") continue;                          // its definition
    if (++made > lim.guardsPerFile) { partial(out, `${rec.file} makes more than ${fmt(lim.guardsPerFile)} guards; the rest were not read`); break; }
    if (out.guards.length >= lim.guards) { partial(out, `more than ${fmt(lim.guards)} guards were found; the rest were not read`); break; }
    if ((made & 15) === 0 && Date.now() > deadline) { partial(out, timeMsg(lim)); break; }
    const close = closing(src, open);
    if (close > 0 && code[fwd(code, close + 1)] === "{") continue;            // a method definition: createLiveGuard(o) { }
    const a = assignedTo(code, m.index);
    const guard = { kind, file: rec.file, line: lineOf(m.index), name: a.name ?? null, member: !!a.member, exportName: a.exportName ?? null, defaultExport: !!a.defaultExport, mounts: [], moreMounts: 0, customs: 0 };
    Object.assign(guard, kind === "live" ? liveSettings(readOptions(src, code, open, close, consts)) : decoySettings(readOptions(src, code, open, close, consts)));
    if (close > 0) {                                                           // chained: createLiveGuard(...).express()
      let d = fwd(code, close + 1);
      if (code[d] === "?" && code[d + 1] === ".") d++;
      if (code[d] === ".") {
        const k = fwd(code, d + 1), meth = identAt(code, k);
        if ((meth === "express" || meth === "worker" || meth === "decide") && code[fwd(code, k + meth.length)] === "(") {
          if (meth === "decide") guard.customs++;
          else guard.mounts.push({ file: rec.file, line: lineOf(d), how: mountHow(code, d, meth, hasServer) });
        }
      }
    }
    rec.guards.push(guard);
    out.guards.push(guard);
  }
}

/** what a mount is, from the call and the code around it */
function mountHow(code, at, method, hasServer) {
  if (method === "worker") return "Cloudflare Workers (guard.worker in fetch)";
  // an unclosed app.use( / router.use( in the 160 characters before the mount: the mount is its argument
  if (/\.\s*use\s*\([^;]*$/.test(code.slice(Math.max(0, at - 160), at))) return "Express / Connect (app.use)";
  if (hasServer) return "node:http (createServer handler)";
  return "Node middleware (guard.express())";
}

/** every <name>.express( / .worker( / .decide( call site in a file, with the name chain before it ("guard",
 *  "this.guard", "ns.guard"); a call on a call result or an index is left out (it cannot be traced to a guard) */
function findSites(code, lineOf, hasServer, out, lim) {
  const sites = [];
  const METH = /\b(?:express|worker|decide)\b/g;
  for (let m; (m = METH.exec(code)); ) {
    const meth = m[0];
    if (code[m.index + meth.length] === "$" || code[fwd(code, m.index + meth.length)] !== "(") continue;
    const d = back(code, m.index - 1);
    if (code[d] !== "." || code[d - 1] === ".") continue;
    let e = back(code, d - 1);
    if (code[e] === "?") e = back(code, e - 1);
    const chain = [];
    for (let n = 0; n < 6; n++) {
      const w = identEnding(code, e);
      if (!w) break;
      chain.unshift(w.name);
      const j = back(code, w.start - 1);
      if (code[j] === "." && code[j - 1] !== ".") { e = back(code, j - 1); continue; }
      e = j;
      break;
    }
    if (!chain.length || code[e] === "." || code[e] === ")" || code[e] === "]") continue;
    if (sites.length >= lim.sitesPerFile || out.sites >= lim.sites) break;
    out.sites++;
    sites.push({ chain, method: meth, line: lineOf(d), how: meth === "decide" ? "custom (guard.decide)" : mountHow(code, d, meth, hasServer) });
  }
  return sites;
}

const EXTS = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"];
const SWAP = { ".js": [".ts", ".tsx"], ".jsx": [".tsx"], ".mjs": [".mts"], ".cjs": [".cts"] };
/** a relative specifier from file `from` -> the record of the file it names, if that file makes guards */
function resolveSpec(from, spec, byFile) {
  const p = posix.normalize(posix.join(posix.dirname(from), spec)).replace(/\/$/, "");
  const ext = posix.extname(p), stem = p.slice(0, p.length - ext.length);
  for (const c of [p, ...EXTS.map((e) => p + e), ...EXTS.map((e) => `${p}/index${e}`), ...(SWAP[ext] || []).map((e) => stem + e)]) if (byFile.has(c)) return byFile.get(c);
  return null;
}

/** the guards a file exports under `name` ("default" for a default export / module.exports) */
function exported(rec, name) {
  if (name === "default") return rec.guards.filter((g) => g.defaultExport || (rec.defaultName && !g.member && g.name === rec.defaultName));
  return rec.guards.filter((g) => g.exportName === name);
}

/** mounts: a call site counts for a guard only in the guard's own file, or in a file that imports that guard from the
 *  guard's file by a relative path (named, default, namespace or require). Bare names are never matched across files. */
function link(recs, out, lim) {
  const byFile = new Map(recs.filter((r) => r.guards.length).map((r) => [r.file, r]));
  const add = (g, site, file) => {
    if (site.method === "decide") { g.customs++; return; }
    if (g.mounts.length < lim.mountsPerGuard) g.mounts.push({ file, line: site.line, how: site.how });
    else g.moreMounts++;
  };
  for (const r of recs) {
    if (!r.sites.length) continue;
    const local = new Map();
    for (const im of r.imports) {
      const t = resolveSpec(r.file, im.spec, byFile);
      if (!t) continue;
      for (const [orig, loc] of im.named) local.set(loc, { t, name: orig });
      if (im.def) local.set(im.def, { t, name: "default" });
      if (im.whole) local.set(im.whole, { t, name: "default", ns: true });
      if (im.ns) local.set(im.ns, { t, ns: true });
    }
    const own = byFile.get(r.file);
    for (const site of r.sites) {
      const c = site.chain, last = c[c.length - 1];
      const hits = new Set();
      if (own) for (const g of own.guards) if (g.name === last && (c.length === 1 ? !g.member : g.member)) hits.add(g);
      const L = local.get(c[0]);
      if (L && c.length === 1 && L.name) for (const g of exported(L.t, L.name)) hits.add(g);
      if (L && c.length === 2 && L.ns) for (const g of exported(L.t, last)) hits.add(g);
      for (const g of hits) add(g, site, r.file);
    }
  }
  // a decoy guard handed to a mounted live guard (its decoys option, same file) is mounted through it
  for (const d of out.guards.filter((g) => g.kind === "decoy" && g.name && !g.mounts.length)) {
    const host = out.guards.find((g) => g.kind === "live" && g.file === d.file && g.decoysRef === d.name && g.mounts.length);
    if (host) d.mounts.push({ ...host.mounts[0], how: `through the live guard's decoys option (${host.mounts[0].how})` });
  }
}

// ---- the verdict -------------------------------------------------------------------------------------------------

export const REQUIRE_LEVELS = ["none", "installed", "wired", "block"];

/** the four answers, each with its evidence. Values: installed yes|dev|vendored|no, wired yes|unclear|no,
 *  mode block|observe|mixed|unknown|none (over every live guard found, mounted or not), decoys yes|unknown|no. */
export function summarize(r) {
  const prod = r.installs.filter((i) => !DEV_FIELDS.has(i.field));
  const installed = prod.length ? "yes" : r.installs.length ? "dev" : r.vendored.length ? "vendored" : "no";
  const live = r.guards.filter((g) => g.kind === "live"), decoy = r.guards.filter((g) => g.kind === "decoy");
  const mountedLive = live.filter((g) => g.mounts.length), mountedDecoy = decoy.filter((g) => g.mounts.length);
  // languages whose manifest is read but whose wiring is not (yet): never reported as wired, never as "no"
  const unchecked = [...new Set(r.installs.filter((i) => i.lang && !WIRING_READ.has(i.lang)).map((i) => i.lang))];
  // wired, per language: JavaScript as before (any mounted guard), each other language on its own guards, and the
  // manifest-only languages "not checked". A language counts when it has a guard, a production install or (JavaScript)
  // a copied-in guard.js; when none does, every language with any install counts. The repo is "yes" only when EVERY
  // counted language is yes, "no" only when every one is no, else "unclear": a wired JavaScript service never hides
  // an unwired Python service or a manifest-only Rust crate.
  const langs = [...new Set([...r.installs.map((i) => i.lang ?? "js"), ...(r.vendored.length ? ["js"] : []), ...r.guards.map((g) => g.lang ?? "js")])].sort((a, b) => (a === "js" ? -1 : b === "js" ? 1 : a < b ? -1 : 1));
  const byLang = langs.map((l) => {
    const ins = r.installs.filter((i) => (i.lang ?? "js") === l), gs = r.guards.filter((g) => (g.lang ?? "js") === l);
    const prodL = ins.filter((i) => !DEV_FIELDS.has(i.field));
    const lv = gs.filter((g) => g.kind === "live"), lm = new Set(lv.map((g) => g.mode ?? "unknown"));
    return {
      lang: l, guards: gs.length, installs: ins.length,
      installed: prodL.length ? "yes" : ins.length ? "dev" : l === "js" && r.vendored.length ? "vendored" : "no",
      wired: l !== "js" && !WIRING_READ.has(l) ? "not checked" : gs.some((g) => g.mounts.length) ? "yes" : gs.length ? "unclear" : "no",
      mode: !lv.length ? "none" : lm.has("unknown") ? "unknown" : lm.size > 1 ? "mixed" : [...lm][0],
    };
  });
  let considered = byLang.filter((x) => x.guards || x.installed === "yes" || x.installed === "vendored");
  if (!considered.length) considered = byLang.filter((x) => x.installs);
  const ws = considered.map((x) => (x.wired === "not checked" ? "unclear" : x.wired));
  const wired = !ws.length ? "no" : ws.every((w) => w === "yes") ? "yes" : ws.every((w) => w === "no") ? "no" : "unclear";
  // every live guard counts for the mode, mounted or not: one this check saw no mount for may still be mounted
  // through a helper it cannot follow. A file too big to read that mentions the guard makes the mode unreadable.
  let mode = "none";
  if (live.length) {
    const modes = new Set(live.map((g) => g.mode ?? "unknown"));
    mode = modes.has("unknown") ? "unknown" : modes.size > 1 ? "mixed" : [...modes][0];
  }
  const unread = r.unreadGuardFiles ?? [];
  if (unread.length) mode = "unknown";
  const decoyView = [...decoy, ...live.filter((g) => g.lang)];        // a port's guard carries its decoys answer itself
  const anyDecoys = decoyView.some((g) => g.decoys === "yes"), unknownDecoys = decoyView.some((g) => g.decoys === "unknown");
  const decoys = anyDecoys ? "yes" : unknownDecoys || unchecked.length ? "unknown" : "no";
  const linked = live.some((g) => g.decoysLinked);
  const consoleOn = live.some((g) => g.console), consoleInstalled = r.consoleInstalls.length > 0;
  // slam needs 0.1.2+: per install, the version in the nearest lockfile above it, else the lowest its spec allows
  let slamCapable = null;
  const vs = r.installs.filter(isJsInstall).map((i) => {
    const lock = r.lockVersions.filter((l) => l.dir === "." || i.dir === l.dir || (i.dir ?? "").startsWith(l.dir + "/")).sort((a, b) => b.dir.length - a.dir.length)[0];
    return minVersion(lock ? lock.version : i.spec);
  }).filter(Boolean);
  if (installed !== "vendored" && vs.length) slamCapable = vs.every((v) => atLeast(v, SLAM_MIN));
  const customOnly = r.guards.filter((g) => !g.mounts.length && g.customs > 0);
  return { installed, wired, mode, decoys, decoysLinked: linked, console: consoleOn, consoleInstalled, slamCapable, live, decoy: decoyView, langs, byLang, considered, unchecked, guardCount: r.guards.length, mountedLive, mountedDecoy, customOnly, unread, partial: r.partial ?? [] };
}

/** does the result meet `require`? Each level includes the ones before it. An unreadable mode never meets "block",
 *  and a partial scan (a cap or the time budget stopped it) never meets any level. */
export function evaluate(s, level) {
  const reasons = [];
  if (level === "none") return { ok: true, reasons };
  if (s.partial?.length) reasons.push(`the scan is partial (${s.partial.join("; ")}), and this check never passes a require level on a partial scan`);
  if (s.installed === "no") reasons.push(`XDefend is not installed here: ${PKG} is not in any package.json or deno.json, no copied-in guard.js was found, and no manifest names it for Python, Go, Java/Kotlin, PHP, Ruby, .NET or Rust`);
  if ((level === "wired" || level === "block") && (s.considered?.length ?? 0) > 1 && s.wired !== "yes") {
    // more than one language: one reason per language that is not wired (a wired one never covers for another)
    for (const x of s.considered) {
      const L = LANG_NAMES[x.lang];
      if (x.wired === "not checked") reasons.push(`${L}: wiring is not checked yet (this check reads only the install line), so it cannot say a guard is wired; every language found must be wired for require: ${level}, so use require: installed`);
      else if (x.wired === "no") reasons.push(`${L}: XDefend is installed, but no guard is created in the files read (outside tests, fixtures and examples); every language found must be wired for require: ${level}`);
      else if (x.wired === "unclear") reasons.push(`${L}: a guard is created, but no mount was found (see the guard table); every language found must be wired for require: ${level}`);
    }
  } else if (level === "wired" || level === "block") {
    if (s.wired === "unclear" && s.unchecked?.length && !s.guardCount) reasons.push(`wiring is not checked yet for ${s.unchecked.map((l) => LANG_NAMES[l]).join(", ")}: this check reads only the install line for ${s.unchecked.length > 1 ? "them" : "it"}, so it cannot say a guard is wired; use require: installed`);
    else if (s.wired === "no") reasons.push("no guard is created (no createLiveGuard or createDecoyGuard call, and no Python create_guard, Go xdefend.New or Java/Kotlin XDefendFilter, was found outside tests, fixtures and examples)");
    else if (s.wired === "unclear") reasons.push(`a guard is created, but no mount was found (JavaScript: guard.express() or guard.worker(handler), in the guard's own file or a file that imports it; Python: guard.asgi / guard.wsgi in the same file; Go: g.Middleware or g.Check in the same function; Java/Kotlin: an XDefendFilter registered in the same file, or web.xml)${s.customOnly?.length ? "; guard.decide() calls are not counted, since this check cannot tell whether they run on every request" : ""}; if you mount it in a way this check cannot follow, use require: installed`);
  }
  if (level === "block") {
    if (s.mode === "none") reasons.push("no live guard (createLiveGuard) was found, so nothing is in block mode");
    else if (s.mode === "observe") reasons.push("the live guard is in observe mode (it records matches and blocks nothing)");
    else if (s.mode === "mixed") reasons.push("one live guard is in observe mode and another in block mode (every live guard found counts, mounted or not)");
    else if (s.mode === "unknown" && s.unread?.length) reasons.push(`${s.unread.length} file(s) over the size limit mention the guard and were not read (${s.unread.slice(0, 3).join(", ")}), so the mode cannot be read in full; split the file, or list it in the ignore input if it holds no guard`);
    else if (s.mode === "unknown") reasons.push("the mode could not be read statically (it is set at run time); require: block needs mode: \"block\" written as a literal in the options, or in a const object that nothing else touches");
  }
  return { ok: reasons.length === 0, reasons };
}
