// XDefend check: the non-JavaScript languages. One entry per language, kept apart so a language is added (or fixed)
// without touching the JavaScript reader in scan.js. Same promises as scan.js: files are only READ, every step is linear
// (indexOf, one pass, or a regular expression with no overlapping repeats, bounded windows), and what cannot be read comes
// out as "could not read", never as "yes".
//
// Read for wiring, one file at a time (a guard made in one file and mounted in another is "unclear", never "yes"):
//   Python       pyproject.toml, requirements*.txt, Pipfile, setup.cfg name `xdefend`; source: create_guard(...) then
//                .asgi( / .wsgi(, or "xdefend.django.XDefendMiddleware" in MIDDLEWARE
//   Go           go.mod requires github.com/xtarwall/xdefend/go; source: xdefend.New(...) then .Middleware / .Check
//   Java/Kotlin  pom.xml or build.gradle(.kts) has com.xtarwall:xdefend; source: XDefendFilter( with XDefend.create(...)
// Manifest only (the port is not merged yet, so the wiring is "not checked yet", never "yes" and never "no"):
//   PHP xtarwall/xdefend (composer.json) - Ruby gem xdefend (Gemfile, *.gemspec) - .NET Xtarwall.XDefend (*.csproj,
//   *.fsproj, *.vbproj) - Rust crate xdefend (Cargo.toml)
import { stripComments, blankStrings, lineIndex, closing, splitTop } from "./scan.js";

/** the display name of each language key */
export const LANG_NAMES = { js: "JavaScript and TypeScript", python: "Python", go: "Go", jvm: "Java and Kotlin", php: "PHP", ruby: "Ruby", dotnet: ".NET", rust: "Rust" };
/** languages whose wiring is read; the others are manifest-only for now */
export const WIRING_READ = new Set(["python", "go", "jvm"]);

const GO_PKG = "github.com/xtarwall/xdefend/go";
const MANIFEST_RE = /^(?:pyproject\.toml|requirements[\w.-]*\.txt|Pipfile|setup\.cfg|go\.mod|pom\.xml|build\.gradle(?:\.kts)?|composer\.json|Gemfile|[\w.-]+\.gemspec|[\w.-]+\.(?:csproj|fsproj|vbproj)|Cargo\.toml)$/;
const SOURCE_RE = /\.(?:py|go|java|kt)$/;
const TEST_RE = /(?:_test\.go|(?:^|\/)test_[^/]*\.py|_test\.py|(?:^|\/)conftest\.py|(?:Test|Tests|IT)\.(?:java|kt))$/;

/** what a file name is for the other languages: "manifest", "source", or null */
export function kindOf(name) {
  if (MANIFEST_RE.test(name)) return "manifest";
  if (SOURCE_RE.test(name) && !TEST_RE.test(name)) return "source";
  return null;
}

// ---- manifests (installed) ---------------------------------------------------------------------------------------

const hash = (t) => t.replace(/(^|[ \t])#[^\n]*/g, (m, p) => p + " ".repeat(m.length - p.length));
const lineOfIdx = (text, i) => lineIndex(text)(i);
const inst = (lang, file, text, idx, spec, field = "dependencies") => ({ file, dir: file.includes("/") ? file.slice(0, file.lastIndexOf("/")) : ".", field, spec: String(spec).slice(0, 200), via: lang, lang, line: lineOfIdx(text, idx) });

/** the installs one manifest shows (array, maybe empty) */
export function readManifest(name, text, file) {
  const out = [];
  if (name === "pyproject.toml" || /^requirements/.test(name) || name === "Pipfile" || name === "setup.cfg") {
    const t = hash(text);
    const req = /^requirements/.test(name), cfg = name === "setup.cfg";
    let off = 0;
    for (const ln of t.split("\n")) {
      const at = off; off += ln.length + 1;
      if (/^\s*(?:name|packages|include|module|scripts?|entry_points|py_modules)\s*=/.test(ln)) continue;   // the package's own metadata
      const q = /["']xdefend(?:\[[^\]]*\])?\s*([<>=!~;@][^"']{0,80})?["']/.exec(ln);
      const r = req && /^\s*xdefend(?:\[[^\]]*\])?\s*(?:([<>=!~;@].{0,80})|$)/.exec(ln);
      const c = cfg && /(?:^\s+|=\s*)xdefend(?:\[[^\]]*\])?\s*(?:([<>=!~;].{0,80})|$)/.exec(ln);
      const k = !req && !cfg && /^\s*xdefend\s*=\s*(.{1,80})/.exec(ln) && (name === "Pipfile" || inPoetryDeps(t, at));
      const hit = q || r || c || (k ? /^\s*xdefend\s*=\s*(.{1,80})/.exec(ln) : null);
      if (!hit) continue;
      out.push(inst("python", file, text, at, (hit[1] ?? "xdefend").trim().replace(/^["']|["']$/g, "") || "xdefend"));
      if (out.length >= 10) break;
    }
  } else if (name === "go.mod") {
    const t = stripComments(text);
    const re = /^[ \t]*(?:require[ \t]+)?github\.com\/xtarwall\/xdefend\/go[ \t]+(v[^\s]+)/gm;
    for (let m; (m = re.exec(t)); ) out.push(inst("go", file, text, m.index, m[1]));
  } else if (name === "pom.xml") {
    const t = text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, " "));
    const re = /<dependency>\s*(?:<groupId>\s*com\.xtarwall\s*<\/groupId>\s*<artifactId>\s*xdefend\s*<\/artifactId>|<artifactId>\s*xdefend\s*<\/artifactId>\s*<groupId>\s*com\.xtarwall\s*<\/groupId>)([\s\S]{0,300}?)<\/dependency>/g;
    for (let m; (m = re.exec(t)); ) {
      const v = /<version>\s*([^<\s]+)\s*<\/version>/.exec(m[1]), scope = /<scope>\s*([^<\s]+)\s*<\/scope>/.exec(m[1]);
      out.push(inst("jvm", file, text, m.index, v ? v[1] : "(version managed elsewhere)", scope?.[1] === "test" ? "test scope" : "dependencies"));
    }
  } else if (name === "build.gradle" || name === "build.gradle.kts") {
    const t = stripComments(text);
    const re = /["']com\.xtarwall:xdefend(?::([^"'\s]{1,60}))?["']|group\s*[:=]\s*["']com\.xtarwall["']\s*,\s*name\s*[:=]\s*["']xdefend["']/g;
    for (let m; (m = re.exec(t)); ) {
      const ls = t.lastIndexOf("\n", m.index) + 1, conf = /(\w+)\s*\(?\s*$/.exec(t.slice(ls, m.index));
      out.push(inst("jvm", file, text, m.index, m[1] ?? "(map notation)", conf && /^test/i.test(conf[1]) ? "test scope" : "dependencies"));
    }
  } else if (name === "composer.json") {
    let j; try { j = JSON.parse(text); } catch { return out; }
    for (const field of ["require", "require-dev"]) {
      const spec = j && typeof j === "object" ? j[field]?.["xtarwall/xdefend"] : undefined;
      if (typeof spec === "string") out.push(inst("php", file, text, Math.max(0, text.indexOf('"xtarwall/xdefend"')), spec, field === "require-dev" ? "require-dev" : "require"));
    }
  } else if (name === "Gemfile" || name.endsWith(".gemspec")) {
    const t = hash(text);
    const re = name === "Gemfile" ? /^[ \t]*gem[ \t(]+["']xdefend["'](?:[ \t]*,[ \t]*["']([^"'\n]{1,60})["'])?/gm : /^[ \t]*[\w.]+\.add_(?:runtime_|development_)?dependency[ \t(]+["']xdefend["'](?:[ \t]*,[ \t]*["']([^"'\n]{1,60})["'])?/gm;
    for (let m; (m = re.exec(t)); ) out.push(inst("ruby", file, text, m.index, m[1] ?? "xdefend", /development/.test(m[0]) ? "development" : "dependencies"));
  } else if (/\.(?:csproj|fsproj|vbproj)$/.test(name)) {
    const t = text.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, " "));
    const re = /<PackageReference\b[^>]*\bInclude\s*=\s*["']Xtarwall\.XDefend["'][^>]*?(?:\bVersion\s*=\s*["']([^"']{1,60})["'])?[^>]*>/gi;
    for (let m; (m = re.exec(t)); ) out.push(inst("dotnet", file, text, m.index, m[1] ?? /Version\s*=\s*["']([^"']{1,60})["']/i.exec(m[0])?.[1] ?? "Xtarwall.XDefend"));
  } else if (name === "Cargo.toml") {
    const t = hash(text);
    let section = "";
    let off = 0;
    for (const ln of t.split("\n")) {
      const h = /^\s*\[([^\]]+)\]\s*$/.exec(ln);
      if (h) {
        section = h[1].trim();
        const d = /^(?:target\.[^\]]+\.)?(dependencies|dev-dependencies|build-dependencies)\.xdefend$/.exec(section);
        if (d) out.push(inst("rust", file, text, off, "xdefend", d[1] === "dev-dependencies" ? "dev-dependencies" : d[1]));
      } else if (/^(?:target\.[^\]]+\.)?(dependencies|dev-dependencies|build-dependencies)$/.test(section)) {
        const m = /^\s*xdefend\s*=\s*(?:"([^"]{1,60})"|\{([^}\n]{0,200})\})/.exec(ln);
        if (m) out.push(inst("rust", file, text, off, m[1] ?? /version\s*=\s*"([^"]+)"/.exec(m[2])?.[1] ?? "xdefend", /^(?:target\.[^\]]+\.)?dev-dependencies$/.test(section) ? "dev-dependencies" : "dependencies"));
      }
      off += ln.length + 1;
    }
  }
  return out;
}

/** is the line at `ls` inside a [tool.poetry...dependencies] table? (`xdefend = "^0.1"` is then a dependency) */
function inPoetryDeps(t, ls) {
  const head = t.slice(0, ls);
  let last = "";
  for (const m of head.matchAll(/^\s*\[([^\]\n]+)\]\s*$/gm)) last = m[1].trim();
  return /^tool\.poetry\.(?:group\.[\w-]+\.)?(?:dev-)?dependencies$/.test(last);
}

// ---- source (wired) ----------------------------------------------------------------------------------------------

/** a Python source: comments blanked (strings kept, for the Django middleware string) and strings blanked too */
function pyClean(src) {
  const keep = [], blank = [];
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src[i];
    if (c === "#") { while (i < n && src[i] !== "\n") { keep.push(" "); blank.push(" "); i++; } continue; }
    if (c === '"' || c === "'") {
      const triple = src.startsWith(c.repeat(3), i);
      const q = triple ? c.repeat(3) : c;
      keep.push(q); blank.push(q); i += q.length;
      while (i < n && !src.startsWith(q, i)) {
        if (src[i] === "\\" && i + 1 < n) { keep.push(src[i], src[i + 1]); blank.push(" ", src[i + 1] === "\n" ? "\n" : " "); i += 2; continue; }
        if (!triple && src[i] === "\n") break;
        keep.push(src[i]); blank.push(src[i] === "\n" ? "\n" : " "); i++;
      }
      if (src.startsWith(q, i)) { keep.push(q); blank.push(q); i += q.length; }
      continue;
    }
    keep.push(c); blank.push(c); i++;
  }
  return { keep: keep.join(""), code: blank.join("") };
}

const KW = (text, name) => { const re = new RegExp(`^${name}\\s*=\\s*([\\s\\S]*)$`); for (const p of splitTop(text)) { const m = re.exec(p); if (m) return m[1].trim(); } return undefined; };
const isTrue = (v) => v === "True", isFalse = (v) => v === "False";

/** Python create_guard(...) arguments -> { mode, modeHow } */
function pyMode(args) {
  const parts = splitTop(args);
  if (parts.some((p) => p.startsWith("*"))) return { mode: null, modeHow: "could not read: options are spread from another object" };
  const ab = KW(args, "allow_block");
  if (ab !== undefined) { if (isFalse(ab)) return { mode: "observe", modeHow: "allow_block=False (never blocks)" }; if (!isTrue(ab)) return { mode: null, modeHow: `could not read: allow_block is set from ${ab.slice(0, 40)}` }; }
  const first = parts.find((p) => !/^[A-Za-z_]\w*\s*=(?!=)/.test(p));
  const mv = KW(args, "mode") ?? first;
  if (mv === undefined) return { mode: "observe", modeHow: "the default: no mode option" };
  const lit = /^(["'])(observe|block)\1$/.exec(mv);
  return lit ? { mode: lit[2], modeHow: `mode="${lit[2]}"` } : { mode: null, modeHow: `could not read: mode is set from ${mv.slice(0, 40)}` };
}

function readPython(text, file) {
  if (!text.includes("xdefend")) return [];
  const { keep, code } = pyClean(text), lineOf = lineIndex(text);
  const makers = new Set(), mods = new Set();
  for (const m of code.matchAll(/^[ \t]*from[ \t]+xdefend(?:\.\w+)*[ \t]+import[ \t]+(\([^)]*\)|[^\n]*)/gm))
    for (const part of m[1].replace(/[()\\]/g, " ").split(",")) { const mm = /^\s*create_guard(?:\s+as\s+(\w+))?\s*$/.exec(part); if (mm) makers.add(mm[1] ?? "create_guard"); }
  for (const m of code.matchAll(/^[ \t]*import[ \t]+xdefend(?:[ \t]+as[ \t]+(\w+))?[ \t]*$/gm)) mods.add(m[1] ?? "xdefend");
  const guards = [];
  const MK = /(?<![\w.])(?:(\w+)\s*\.\s*)?create_guard\s*\(/g;
  for (let m; (m = MK.exec(code)); ) {
    if (m[1] ? !mods.has(m[1]) : !makers.has("create_guard") && ![...makers].some((x) => x === "create_guard")) continue;
    const open = m.index + m[0].length - 1, close = closing(code, open);
    if (close < 0) continue;
    const before = code.slice(Math.max(0, code.lastIndexOf("\n", m.index) + 1), m.index);
    const a = /([A-Za-z_][\w.]*)\s*(?::[^=\n]+)?=\s*$/.exec(before);
    const g = { kind: "live", lang: "python", what: "create_guard", file, line: lineOf(m.index), name: a ? a[1] : null, member: false, mounts: [], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: /\bdecoys\s*=/.test(keep.slice(open, close)), decoysRef: null, slam: false, ...pyMode(keep.slice(open + 1, close)), end: close };
    guards.push(g);
  }
  // makers imported under another name
  for (const alias of makers) {
    if (alias === "create_guard") continue;
    const re = new RegExp(`(?<![\\w.])${alias.replace(/\W/g, "")}\\s*\\(`, "g");
    for (let m; (m = re.exec(code)); ) {
      const open = m.index + m[0].length - 1, close = closing(code, open);
      if (close < 0) continue;
      const before = code.slice(Math.max(0, code.lastIndexOf("\n", m.index) + 1), m.index);
      const a = /([A-Za-z_][\w.]*)\s*(?::[^=\n]+)?=\s*$/.exec(before);
      guards.push({ kind: "live", lang: "python", what: "create_guard", file, line: lineOf(m.index), name: a ? a[1] : null, member: false, mounts: [], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: false, decoysRef: null, slam: false, ...pyMode(keep.slice(open + 1, close)), end: close });
    }
  }
  for (const g of guards) {
    const mount = (at, meth) => g.mounts.push({ file, line: lineOf(at), how: meth === "asgi" ? "ASGI (guard.asgi)" : "WSGI (guard.wsgi)" });
    const chain = /^\s*\.\s*(asgi|wsgi)\s*\(/.exec(code.slice(g.end + 1, g.end + 80));
    if (chain) mount(g.end + 1, chain[1]);
    if (g.name) {
      const re = new RegExp(`(?<![\\w.])${g.name.replace(/\./g, "\\s*\\.\\s*")}\\s*\\.\\s*(asgi|wsgi)\\s*\\(`, "g");
      for (let m; (m = re.exec(code)) && g.mounts.length < 20; ) mount(m.index, m[1]);
    }
    delete g.end;
  }
  // Django: MIDDLEWARE = [ ..."xdefend.django.XDefendMiddleware"... ]
  const MW = /\bMIDDLEWARE\s*\+?=\s*[[(]/g;
  for (let m; (m = MW.exec(code)); ) {
    const open = m.index + m[0].length - 1, close = closing(code, open);
    if (close < 0) continue;
    const body = keep.slice(open, close);
    const at = /["']xdefend\.django\.XDefendMiddleware["']/.exec(body);
    if (!at) continue;
    const s = /^\s*XDEFEND\s*=\s*\{/m.exec(code);
    let mode = null, modeHow = "could not read: no XDEFEND settings dict in this file (it may be set elsewhere)";
    if (s) {
      const o = s.index + s[0].length - 1, c2 = closing(code, o);
      const d = c2 > 0 ? keep.slice(o + 1, c2) : "";
      if (/\*\*/.test(d)) modeHow = "could not read: XDEFEND is spread from another object";
      else if (/["']allow_block["']\s*:\s*False/.test(d)) { mode = "observe"; modeHow = 'XDEFEND allow_block: False (never blocks)'; }
      else {
        const mv = /["']mode["']\s*:\s*([^,}\n]+)/.exec(d);
        if (!mv) { mode = "observe"; modeHow = "the default: no mode in settings.XDEFEND"; }
        else { const lit = /^["'](observe|block)["']$/.exec(mv[1].trim()); if (lit) { mode = lit[1]; modeHow = `XDEFEND mode: "${lit[1]}"`; } else modeHow = `could not read: mode is set from ${mv[1].trim().slice(0, 40)}`; }
      }
    }
    guards.push({ kind: "live", lang: "python", what: "XDefendMiddleware", file, line: lineOf(open + at.index), name: null, member: false, mounts: [{ file, line: lineOf(open + at.index), how: "Django (MIDDLEWARE)" }], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: !!s && /["']decoys["']\s*:/.test(keep.slice(s.index, s.index + 4000)), decoysRef: null, slam: false, mode, modeHow });
  }
  return guards;
}

function goMode(src, openBrace, closeBrace, alias) {
  const o = src.slice(openBrace + 1, closeBrace);
  const parts = splitTop(o);
  if (parts.some((p) => p.startsWith("..."))) return { mode: null, modeHow: "could not read: options are spread" };
  const get = (k) => { for (const p of parts) { const m = new RegExp(`^${k}\\s*:([\\s\\S]*)$`).exec(p); if (m) return m[1].trim(); } return undefined; };
  const ab = get("AllowBlock");
  if (ab !== undefined) { if (new RegExp(`^${alias}\\.Bool\\(\\s*false\\s*\\)$`).test(ab)) return { mode: "observe", modeHow: "AllowBlock: Bool(false) (never blocks)" }; if (!new RegExp(`^${alias}\\.Bool\\(\\s*true\\s*\\)$`).test(ab)) return { mode: null, modeHow: `could not read: AllowBlock is set from ${ab.slice(0, 40)}` }; }
  const mv = get("Mode");
  if (mv === undefined) return { mode: "observe", modeHow: "the default: no Mode option" };
  const lit = new RegExp(`^${alias}\\.(Block|Observe)$`).exec(mv);
  return lit ? { mode: lit[1].toLowerCase(), modeHow: `Mode: ${alias}.${lit[1]}` } : { mode: null, modeHow: `could not read: Mode is set from ${mv.slice(0, 40)}` };
}

function readGo(text, file) {
  if (!text.includes(GO_PKG)) return [];
  const src = stripComments(text), code = blankStrings(src), lineOf = lineIndex(src);
  const aliases = new Set();
  for (const m of src.matchAll(/(?:^|\n)[ \t]*(?:import[ \t]+)?(?:([A-Za-z_]\w*|\.)[ \t]+)?"github\.com\/xtarwall\/xdefend\/go"/g)) { if (m[1] === "_" || m[1] === ".") continue; aliases.add(m[1] ?? "xdefend"); }
  const guards = [];
  for (const alias of aliases) {
    const re = new RegExp(`(?<![\\w.])${alias}\\s*\\.\\s*New\\s*\\(`, "g");
    for (let m; (m = re.exec(code)); ) {
      const open = m.index + m[0].length - 1, close = closing(code, open);
      if (close < 0) continue;
      const before = code.slice(code.lastIndexOf("\n", m.index) + 1, m.index);
      const a = /([A-Za-z_][\w.]*)\s*(?::=|=)\s*$/.exec(before);
      const inner = code.slice(open + 1, close);
      let r;
      if (!inner.trim()) r = { mode: null, modeHow: "could not read: New() needs an Options value" };
      else {
        const lit = new RegExp(`^\\s*${alias}\\s*\\.\\s*Options\\s*\\{`).exec(inner);
        if (lit) { const ob = open + 1 + lit[0].length - 1, cb = closing(code, ob); r = cb > 0 && cb < close ? goMode(src, ob, cb, alias) : { mode: null, modeHow: "could not read: options literal" }; }
        else r = { mode: null, modeHow: "could not read: options come from a variable or a call" };
      }
      guards.push({ kind: "live", lang: "go", what: `${alias}.New`, file, line: lineOf(m.index), name: a ? a[1] : null, member: false, mounts: [], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: /\bDecoys\s*:/.test(inner), decoysRef: null, slam: false, ...r, end: close });
    }
  }
  for (const g of guards) {
    const how = (meth) => (meth === "Middleware" ? "net/http (g.Middleware)" : "Go handler check (g.Check)");
    const chain = /^\s*\.\s*(Middleware|Check)\b/.exec(code.slice(g.end + 1, g.end + 40));
    if (chain) g.mounts.push({ file, line: lineOf(g.end + 1), how: how(chain[1]) });
    if (g.name) {
      const re = new RegExp(`(?<![\\w.])${g.name.replace(/\./g, "\\s*\\.\\s*")}\\s*\\.\\s*(Middleware|Check)\\b`, "g");
      for (let m; (m = re.exec(code)) && g.mounts.length < 20; ) g.mounts.push({ file, line: lineOf(m.index), how: how(m[1]) });
    }
    delete g.end;
  }
  return guards;
}

/** Java/Kotlin: `XDefend.create(<options>)` arguments -> { mode, modeHow } */
function jvmMode(code, src, argsOpen, argsClose) {
  const inner = code.slice(argsOpen + 1, argsClose);
  const cm = /(?<![\w.])XDefend\s*\.\s*create\s*\(/.exec(inner);
  if (!cm) return { mode: null, modeHow: "could not read: the guard comes from a variable or a call" };
  const o = argsOpen + 1 + cm.index + cm[0].length - 1, c = closing(code, o);
  if (c < 0) return { mode: null, modeHow: "could not read: XDefend.create(" };
  const arg = code.slice(o + 1, c).trim();
  if (!arg) return { mode: "observe", modeHow: "the default: XDefend.create() with no options" };
  const om = /^(?:new\s+)?Options\s*\(\s*\)/.exec(arg);
  if (!om) return { mode: null, modeHow: "could not read: options come from a variable or a call" };
  const base = o + 1 + (code.slice(o + 1).length - code.slice(o + 1).trimStart().length);
  let p = base + om[0].length;
  let mode = "observe", how = "the default: no .mode(...)", seen = false;
  for (;;) {
    const m = /^\s*\.\s*(\w+)\s*\(/.exec(code.slice(p, c));
    if (!m) break;
    const op = p + m[0].length - 1, cl = closing(code, op);
    if (cl < 0 || cl > c) break;
    const a = src.slice(op + 1, cl).trim();
    if (m[1] === "allowBlock") { if (a === "false") return { mode: "observe", modeHow: ".allowBlock(false) (never blocks)" }; if (a !== "true") return { mode: null, modeHow: `could not read: allowBlock is set from ${a.slice(0, 40)}` }; }
    if (m[1] === "mode") {
      const lit = /(?:^|\.)Mode\.(BLOCK|OBSERVE)$/.exec(a);
      if (!lit) return { mode: null, modeHow: `could not read: mode is set from ${a.slice(0, 40)}` };
      mode = lit[1].toLowerCase(); how = `.mode(Mode.${lit[1]})`; seen = true;
    }
    p = cl + 1;
  }
  if (!seen && /\.\s*mode\s*\(/.test(code.slice(p, c))) return { mode: null, modeHow: "could not read: the options chain is not plain" };
  return { mode, modeHow: how };
}

function readJvm(text, file) {
  if (!text.includes("XDefendFilter") || !text.includes("com.xtarwall.xdefend")) return [];
  const src = stripComments(text), code = blankStrings(src), lineOf = lineIndex(src);
  const guards = [];
  const re = /(?<![\w.])(new\s+)?XDefendFilter\s*\(/g;
  for (let m; (m = re.exec(code)); ) {
    const before = code.slice(Math.max(0, m.index - 40), m.index).trimEnd();
    const word = /(\w+)$/.exec(before)?.[1];
    if (!m[1] && (word === "class" || word === "public" || word === "protected" || word === "private" || word === "fun" || word === "void" || /\w$/.test(before) && word !== "return")) continue;  // a definition, not a use
    const open = m.index + m[0].length - 1, close = closing(code, open);
    if (close < 0) continue;
    guards.push({ kind: "live", lang: "jvm", what: "XDefendFilter", file, line: lineOf(m.index), name: null, member: false, mounts: [{ file, line: lineOf(m.index), how: "Servlet filter (XDefendFilter)" }], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: /\.\s*decoys\s*\(/.test(code.slice(open, close)), decoysRef: null, slam: false, ...jvmMode(code, src, open, close) });
  }
  return guards;
}

/** the wired guards one source file shows (array, maybe empty) */
export function readSourceLang(name, text, file) {
  const gs = name.endsWith(".py") ? readPython(text, file) : name.endsWith(".go") ? readGo(text, file) : readJvm(text, file);
  for (const g of gs) {      // decoys: yes when a decoys option is passed, no when the options were read and hold none
    g.decoys = g.decoysLinked ? "yes" : g.mode ? "no" : "unknown";
    g.decoyKinds = g.decoysLinked ? ["decoys option"] : [];
    g.decoysHow = g.decoys === "unknown" ? g.modeHow : "";
  }
  return gs.slice(0, 200);
}
