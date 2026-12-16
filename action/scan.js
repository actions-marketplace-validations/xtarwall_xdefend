// XDefend check: the static, offline scanner behind the GitHub Action (action.yml at the repo root). It READS files
// only: nothing from the scanned repo is run, nothing is installed and nothing leaves the runner (no network code).
// Plain JavaScript for Node 20+, no dependencies. It is not part of the @xtarwall/xdefend package (npm or JSR).
//
// What it reports, and how sure it is:
//   installed  @xtarwall/xdefend in a package.json (any, outside node_modules), a deno.json import, an npm:/jsr:
//              import in code, or a copied-in guard.js (the README allows copying the files into an app);
//   wired      a guard made with createLiveGuard / createDecoyGuard and mounted: guard.express() (Express / Connect
//              app.use, or a node:http handler), guard.worker(handler) (Cloudflare Workers fetch) or guard.decide();
//   mode       read from a literal options object only: mode: "block" / "observe", no mode = observe (the default),
//              allowBlock: false = observe in effect. Anything built at run time (an env var, a variable, a spread)
//              is "could not read", never a guess;
//   decoys     a createDecoyGuard call (routes, canaries, honey records) or a decoys option on the live guard.
// It is a text reader, not a JavaScript engine: comments are skipped, strings are respected, and it can miss a guard
// passed through helpers it cannot follow. Such cases come out as "could not read" or "unclear", never as "yes".

import { readdirSync, readFileSync, lstatSync } from "node:fs";
import { join, relative, sep } from "node:path";

export const PKG = "@xtarwall/xdefend";
export const CONSOLE_PKG = "@xtarwall/xdefend-console";
/** folders never read: installed packages, version control, and build output (a bundle would count a guard twice) */
export const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "out", "coverage", ".next", ".nuxt", ".svelte-kit", ".turbo", ".wrangler", ".vercel", ".output", ".cache", "bower_components", "jspm_packages"]);
export const MAX_FILES = 20_000;
export const MAX_BYTES = 1_000_000;
const SOURCE_RE = /\.(?:[cm]?[jt]s|[jt]sx)$/;
const DTS_RE = /\.d\.[cm]?ts$/;
const DEP_FIELDS = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"];
const SLAM_MIN = [0, 1, 2];  // slam ("Slam the hole" on XDefeat) needs @xtarwall/xdefend 0.1.2 or later

// ---- text helpers ------------------------------------------------------------------------------------------------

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

/** 1-based line of offset i */
export function lineAt(src, i) { let l = 1; for (let k = 0; k < i && k < src.length; k++) if (src.charCodeAt(k) === 10) l++; return l; }

/** index of the bracket closing the one at `open` ((, [ or {), strings respected; -1 if not found */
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

/** the top-level properties of an object literal "{ ... }": key -> value text, plus spreads and shorthand keys */
export function objectProps(text) {
  const props = new Map(), shorthand = new Set();
  let spread = false;
  for (const e of splitTop(text.trim().slice(1, -1))) {
    if (e.startsWith("...")) { spread = true; continue; }
    const kv = /^(["']?)([A-Za-z_$][\w$]*)\1\s*:\s*([\s\S]*)$/.exec(e);
    if (kv) { props.set(kv[2], kv[3].trim()); continue; }
    if (/^[A-Za-z_$][\w$]*$/.test(e)) { shorthand.add(e); continue; }
    const m = /^(?:async\s+)?\*?\s*([A-Za-z_$][\w$]*)\s*\(/.exec(e);   // a method: onError(e) { ... }
    if (m) props.set(m[1], "(method)");
  }
  return { props, shorthand, spread };
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const LITERAL = (v, words) => { const m = /^(["'`])([a-z]+)\1$/.exec(v); return m && words.includes(m[2]) ? m[2] : null; };
const short = (s) => String(s).replace(/\s+/g, " ").slice(0, 80);

// ---- walking the repo --------------------------------------------------------------------------------------------

/** every file to read under root: never follows a symlink, skips SKIP_DIRS, at most MAX_FILES */
export function walk(root) {
  const files = [];
  let truncated = false;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let names;
    try { names = readdirSync(dir).sort(); } catch { continue; }
    for (const name of names) {
      const p = join(dir, name);
      let st;
      try { st = lstatSync(p); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) { if (!SKIP_DIRS.has(name)) stack.push(p); continue; }
      if (!st.isFile()) continue;
      const wanted = name === "package.json" || name === "package-lock.json" || name === "deno.json" || name === "deno.jsonc" || (SOURCE_RE.test(name) && !DTS_RE.test(name));
      if (!wanted) continue;
      if (files.length >= MAX_FILES) { truncated = true; break; }
      files.push({ path: p, size: st.size });
    }
  }
  return { files, truncated };
}

// ---- the scan ----------------------------------------------------------------------------------------------------

/** parse a version spec ("^0.1.2", "~0.1.3", "0.1.2", "npm:@xtarwall/xdefend@^0.1.2") into its lowest x.y.z, or null */
export function minVersion(spec) {
  const m = /(\d+)\.(\d+)\.(\d+)/.exec(String(spec ?? ""));
  if (!m || /[<|]|\s-\s|\|\||^\s*\*\s*$|latest|workspace:|file:|link:|git/.test(String(spec))) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}
const atLeast = (v, min) => { for (let i = 0; i < 3; i++) { if (v[i] !== min[i]) return v[i] > min[i]; } return true; };

/**
 * Scan a folder. `base` is what reported paths are relative to (the workspace, so annotations land on the right file).
 * @returns the raw findings: installs, console installs, copied-in guards, guards with their options and mounts.
 */
export function scan(root, base = root) {
  const rel = (p) => relative(base, p).split(sep).join("/") || ".";
  const { files, truncated } = walk(root);
  const out = { root: rel(root), filesRead: 0, skippedLarge: [], truncated, installs: [], consoleInstalls: [], vendored: [], lockVersions: [], guards: [], parseErrors: [] };
  const sources = [];
  for (const f of files) {
    if (f.size > MAX_BYTES) { out.skippedLarge.push(rel(f.path)); continue; }
    let text;
    try { text = readFileSync(f.path, "utf8"); } catch { continue; }
    out.filesRead++;
    const name = f.path.slice(f.path.lastIndexOf(sep) + 1);
    if (name === "package.json") readPackageJson(text, rel(f.path), out);
    else if (name === "package-lock.json") readLock(text, rel(f.path), out);
    else if (name === "deno.json" || name === "deno.jsonc") readDeno(text, rel(f.path), out);
    else { const src = stripComments(text); sources.push({ file: rel(f.path), src, code: blankStrings(src) }); }
  }
  for (const s of sources) findGuards(s, out);
  findMounts(sources, out);
  return out;
}

function readPackageJson(text, file, out) {
  let pkg;
  try { pkg = JSON.parse(text); } catch { out.parseErrors.push(file); return; }
  if (!pkg || typeof pkg !== "object") return;
  for (const field of DEP_FIELDS) {
    const deps = pkg[field];
    if (!deps || typeof deps !== "object") continue;
    for (const [name, spec] of Object.entries(deps)) {
      const aliased = typeof spec === "string" && new RegExp(`^npm:${esc(PKG)}(?:@|$)`).test(spec);
      if (name === PKG || aliased) out.installs.push({ file, field, spec: String(spec), via: "npm", line: lineOfKey(text, name) });
      else if (name === CONSOLE_PKG) out.consoleInstalls.push({ file, field, spec: String(spec) });
    }
  }
}
const lineOfKey = (text, key) => { const i = text.indexOf(`"${key}"`); return i < 0 ? 1 : lineAt(text, i); };

function readLock(text, file, out) {
  let lock;
  try { lock = JSON.parse(text); } catch { return; }
  const v = lock?.packages?.[`node_modules/${PKG}`]?.version ?? lock?.dependencies?.[PKG]?.version;
  if (typeof v === "string") out.lockVersions.push({ file, version: v });
}

function readDeno(text, file, out) {
  const re = new RegExp(`["'](?:jsr|npm):${esc(PKG)}(@[^"']*)?["']`, "g");
  for (const m of text.matchAll(re)) out.installs.push({ file, field: "imports", spec: m[0].slice(1, -1), via: "deno", line: lineAt(text, m.index) });
}

const FROM_PKG = `["'](?:npm:|jsr:)?${esc(PKG)}(?:@[^"'/]*)?["']`;

/** the names this file calls createLiveGuard / createDecoyGuard by (aliases, namespaces, require, dynamic import) */
function calleeNames(src) {
  const live = new Set(["createLiveGuard"]), decoy = new Set(["createDecoyGuard"]), ns = new Set();
  let imports = false;
  const addSpec = (list, sepRe) => {
    for (const part of list.split(",")) {
      const [orig, alias] = part.trim().split(sepRe).map((x) => x.trim());
      const name = alias || orig;
      if (orig === "createLiveGuard" && name) live.add(name);
      if (orig === "createDecoyGuard" && name) decoy.add(name);
    }
  };
  for (const m of src.matchAll(new RegExp(`import\\s+(?:type\\s+)?([^;]*?)\\s*from\\s*${FROM_PKG}`, "g"))) {
    imports = true;
    const spec = m[1];
    const braces = /\{([^}]*)\}/.exec(spec);
    if (braces) addSpec(braces[1], /\s+as\s+/);
    const star = /\*\s*as\s+([A-Za-z_$][\w$]*)/.exec(spec);
    if (star) ns.add(star[1]);
  }
  for (const m of src.matchAll(new RegExp(`(?:const|let|var)\\s*\\{([^}]*)\\}\\s*=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*${FROM_PKG}\\s*\\)`, "g"))) { imports = true; addSpec(m[1], /\s*:\s*/); }
  for (const m of src.matchAll(new RegExp(`(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*${FROM_PKG}\\s*\\)`, "g"))) { imports = true; ns.add(m[1]); }
  if (!imports && new RegExp(FROM_PKG).test(src)) imports = true;
  return { live, decoy, ns, imports };
}

/** the options of a guard call: the first argument, read only when it is a literal object (or a const holding one) */
function readOptions(src, argText) {
  const first = splitTop(argText)[0] ?? "";
  if (!first) return { kind: "none" };
  if (first.startsWith("{")) return { kind: "object", ...objectProps(first) };
  if (/^[A-Za-z_$][\w$]*$/.test(first)) {
    const m = new RegExp(`(?:const|let|var)\\s+${esc(first)}\\s*=\\s*\\{`).exec(src);
    if (m) {
      const open = m.index + m[0].length - 1, close = closing(src, open);
      if (close > 0) return { kind: "object", via: first, ...objectProps(src.slice(open, close + 1)) };
    }
  }
  return { kind: "expr", expr: short(first) };
}

function liveSettings(o) {
  const g = { mode: null, modeHow: "", console: false, decoysLinked: false, slam: false, allowBlockFalse: false };
  if (o.kind === "none") { g.mode = "observe"; g.modeHow = "the default: no options"; return g; }
  if (o.kind === "expr") { g.modeHow = `could not read: options come from ${o.expr}`; return g; }
  const has = (k) => o.props.has(k) || o.shorthand.has(k);
  const val = (k) => o.props.get(k);
  const via = o.via ? ` (via ${o.via})` : "";
  if (o.props.has("mode")) {
    const lit = LITERAL(val("mode"), ["observe", "block"]);
    if (lit) { g.mode = lit; g.modeHow = `mode: "${lit}"${via}`; }
    else g.modeHow = `could not read: mode is set from ${short(val("mode"))}`;
  } else if (o.shorthand.has("mode")) g.modeHow = "could not read: mode is set from a variable";
  else if (o.spread) g.modeHow = "could not read: options are spread from another object";
  else { g.mode = "observe"; g.modeHow = `the default: no mode option${via}`; }
  if (o.props.has("allowBlock") && val("allowBlock") === "false") { g.allowBlockFalse = true; g.mode = "observe"; g.modeHow = "allowBlock: false (never blocks)"; }
  g.console = has("reporter") && !/^(?:null|undefined)$/.test(val("reporter") ?? "");
  g.decoysLinked = has("decoys") && !/^(?:null|undefined)$/.test(val("decoys") ?? "");
  g.decoysRef = o.shorthand.has("decoys") ? "decoys" : /^[A-Za-z_$][\w$]*$/.test(val("decoys") ?? "") ? val("decoys") : null;
  g.slam = /\bslam\s*:\s*true\b/.test(val("trap") ?? "");
  return g;
}

function decoySettings(o) {
  if (o.kind === "none") return { decoys: "no", decoyKinds: [], decoysHow: "no options given" };
  if (o.kind === "expr") return { decoys: "unknown", decoyKinds: [], decoysHow: `could not read: options come from ${o.expr}` };
  const kinds = ["routes", "canaries", "records"].filter((k) => o.props.has(k) || o.shorthand.has(k));
  if (kinds.length) return { decoys: "yes", decoyKinds: kinds, decoysHow: kinds.join(", ") };
  return o.spread ? { decoys: "unknown", decoyKinds: [], decoysHow: "could not read: options are spread from another object" } : { decoys: "no", decoyKinds: [], decoysHow: "no routes, canaries or records given" };
}

function findGuards(s, out) {
  const { src, code, file } = s;
  const names = calleeNames(src);
  // a copied-in guard.js: it defines createLiveGuard itself
  const def = /(?:^|\n)\s*export\s+(?:async\s+)?function\s+createLiveGuard\s*\(/.exec(src);
  if (def) out.vendored.push({ file, line: lineAt(src, def.index + 1) });
  const callees = [
    ...[...names.live].map((n) => ({ re: `(?<![\\w$.])${esc(n)}`, kind: "live" })),
    ...[...names.decoy].map((n) => ({ re: `(?<![\\w$.])${esc(n)}`, kind: "decoy" })),
    ...[...names.ns].flatMap((n) => [{ re: `(?<![\\w$.])${esc(n)}\\s*\\.\\s*createLiveGuard`, kind: "live" }, { re: `(?<![\\w$.])${esc(n)}\\s*\\.\\s*createDecoyGuard`, kind: "decoy" }]),
  ];
  for (const c of callees) {
    for (const m of code.matchAll(new RegExp(`${c.re}\\s*\\(`, "g"))) {
      const before = code.slice(Math.max(0, m.index - 200), m.index);
      if (/function\s*\*?\s*$/.test(before) || /\.\s*$/.test(before)) continue;   // a definition, or someone else's method
      const open = m.index + m[0].length - 1, close = closing(src, open);
      if (close < 0) continue;
      const o = readOptions(src, src.slice(open + 1, close));
      const assign = /(?:(?:const|let|var)\s+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:=|\?\?=|\|\|=)\s*(?:await\s+)?$/.exec(before);
      let name = assign ? (assign[1] || assign[2]) : null;
      if (assign && assign[2]) { const chain = assign[0].split(/\s*(?:=|\?\?=|\|\|=)/)[0].split(".").map((x) => x.trim()); name = chain[chain.length - 1]; }
      const guard = { kind: c.kind, file, line: lineAt(src, m.index), name, imports: names.imports, mounts: [] };
      Object.assign(guard, c.kind === "live" ? liveSettings(o) : decoySettings(o));
      const chained = /^\s*\.\s*(express|worker|decide)\s*\(/.exec(code.slice(close + 1, close + 200));
      if (chained) guard.mounts.push({ file, line: lineAt(src, close + 1), how: mountHow(src, close + 1, chained[1]) });
      out.guards.push(guard);
    }
  }
}

/** what a mount is, from the call and the code around it */
function mountHow(src, at, method) {
  if (method === "worker") return "Cloudflare Workers (guard.worker in fetch)";
  if (method === "decide") return "custom (guard.decide)";
  // an unclosed app.use( / router.use( in the 160 characters before the mount: the mount is its argument
  if (/\.\s*use\s*\([^;]*$/.test(src.slice(Math.max(0, at - 160), at))) return "Express / Connect (app.use)";
  if (/\bcreateServer\s*\(/.test(src)) return "node:http (createServer handler)";
  return "Node middleware (guard.express())";
}

/** mounts of named guards anywhere in the scanned code: <name>.express() / .worker( / .decide(; a decoy guard handed
 *  to a mounted live guard (its decoys option) is mounted through it */
function findMounts(sources, out) {
  linkDecoys(sources, out);
}
function linkDecoys(sources, out) {
  findNamedMounts(sources, out);
  for (const d of out.guards.filter((g) => g.kind === "decoy" && g.name)) {
    const host = out.guards.find((g) => g.kind === "live" && g.decoysRef === d.name && g.mounts.length);
    if (host && !d.mounts.length) d.mounts.push({ ...host.mounts[0], how: `through the live guard's decoys option (${host.mounts[0].how})` });
  }
}
function findNamedMounts(sources, out) {
  const named = out.guards.filter((g) => g.name);
  for (const s of sources) {
    for (const g of named) {
      if (!s.code.includes(g.name)) continue;
      for (const m of s.code.matchAll(new RegExp(`(?<![\\w$])${esc(g.name)}\\s*\\.\\s*(express|worker|decide)\\s*\\(`, "g"))) {
        g.mounts.push({ file: s.file, line: lineAt(s.src, m.index), how: mountHow(s.src, m.index, m[1]) });
      }
    }
  }
}

// ---- the verdict -------------------------------------------------------------------------------------------------

export const REQUIRE_LEVELS = ["none", "installed", "wired", "block"];

/** the four answers, each with its evidence. Values: installed yes|dev|vendored|no, wired yes|unclear|no,
 *  mode block|observe|mixed|unknown|none, decoys yes|unknown|no. */
export function summarize(r) {
  const prod = r.installs.filter((i) => i.field !== "devDependencies");
  const installed = prod.length ? "yes" : r.installs.length ? "dev" : r.vendored.length ? "vendored" : "no";
  const live = r.guards.filter((g) => g.kind === "live"), decoy = r.guards.filter((g) => g.kind === "decoy");
  const mountedLive = live.filter((g) => g.mounts.length), mountedDecoy = decoy.filter((g) => g.mounts.length);
  const wired = mountedLive.length || mountedDecoy.length ? "yes" : r.guards.length ? "unclear" : "no";
  const pool = mountedLive.length ? mountedLive : live;
  let mode = "none";
  if (pool.length) {
    const modes = new Set(pool.map((g) => g.mode ?? "unknown"));
    mode = modes.has("unknown") ? "unknown" : modes.size > 1 ? "mixed" : [...modes][0];
  }
  const anyDecoys = decoy.some((g) => g.decoys === "yes"), unknownDecoys = decoy.some((g) => g.decoys === "unknown");
  const decoys = anyDecoys ? "yes" : unknownDecoys ? "unknown" : "no";
  const linked = live.some((g) => g.decoysLinked);
  const consoleOn = live.some((g) => g.console), consoleInstalled = r.consoleInstalls.length > 0;
  // slam needs 0.1.2+: the lockfile's version when there is one, else the lowest version the spec allows
  let slamCapable = null;
  const lockV = r.lockVersions.map((l) => minVersion(l.version)).filter(Boolean);
  const specV = r.installs.map((i) => minVersion(i.spec)).filter(Boolean);
  const vs = lockV.length ? lockV : specV;
  if (installed === "vendored") slamCapable = null;
  else if (vs.length) slamCapable = vs.every((v) => atLeast(v, SLAM_MIN));
  return { installed, wired, mode, decoys, decoysLinked: linked, console: consoleOn, consoleInstalled, slamCapable, live, decoy, mountedLive, mountedDecoy };
}

/** does the result meet `require`? Each level includes the ones before it. An unreadable mode never meets "block". */
export function evaluate(s, level) {
  const reasons = [];
  if (level === "none") return { ok: true, reasons };
  if (s.installed === "no") reasons.push(`${PKG} is not a dependency of any package.json here, not in a deno.json, and no copied-in guard.js was found`);
  if (level === "wired" || level === "block") {
    if (s.wired === "no") reasons.push("no guard is created (no createLiveGuard or createDecoyGuard call was found)");
    else if (s.wired === "unclear") reasons.push("a guard is created, but no mount was found (guard.express(), guard.worker(handler) or guard.decide()); if you mount it through a helper this check cannot follow, use require: installed");
  }
  if (level === "block") {
    if (s.mode === "none") reasons.push("no live guard (createLiveGuard) was found, so nothing is in block mode");
    else if (s.mode === "observe") reasons.push("the live guard is in observe mode (it records matches and blocks nothing)");
    else if (s.mode === "mixed") reasons.push("one live guard is in observe mode and another in block mode");
    else if (s.mode === "unknown") reasons.push("the mode could not be read statically (it is set at run time); require: block needs mode: \"block\" written as a literal in the options");
  }
  return { ok: reasons.length === 0, reasons };
}
