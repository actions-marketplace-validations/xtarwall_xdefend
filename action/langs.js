// XDefend check: the non-JavaScript languages. One entry per language, kept apart so a language is added (or fixed)
// without touching the JavaScript reader in scan.js. Same promises as scan.js: files are only READ, every step is linear
// (indexOf, one pass, or a regular expression with no overlapping repeats run on a bounded window), every loop over
// guard calls stops at the per-file cap and at the scan's deadline (the scan is then partial, which never passes), and
// what cannot be read comes out as "could not read" or "unclear", never as "yes".
//
// Read for wiring, one file at a time (a guard made in one file and mounted in another is "unclear", never "yes"):
//   Python       pyproject.toml, requirements*.txt, Pipfile, setup.cfg name `xdefend` (dev, test, optional and extra
//                lists count as dev); source: create_guard(...) then .asgi( / .wsgi( on the same name in the same or an
//                inner scope (a name assigned twice is "unclear"), or "xdefend.django.XDefendMiddleware" in the one
//                top-level `MIDDLEWARE = [...]` of the file (`+=`, `.append`, `if ...:` are "unclear")
//   Go           go.mod requires github.com/xtarwall/xdefend/go; source: xdefend.New(...) then .Middleware / .Check on
//                the same name in the same function (or a package-level guard)
//   Java/Kotlin  pom.xml (not dependencyManagement, not plugins) or build.gradle(.kts) has com.xtarwall:xdefend; source:
//                an XDefendFilter that is REGISTERED in the same file (FilterRegistrationBean, addFilter*, setFilter, a
//                Spring @Bean that returns it, @WebFilter on a subclass) or a web.xml <filter> with a <filter-mapping>;
//                a filter that is only constructed is "unclear"
// Manifest only (the port is not merged yet, so the wiring is "not checked yet", never "yes" and never "no"):
//   PHP xtarwall/xdefend (composer.json) - Ruby gem xdefend (Gemfile, *.gemspec) - .NET Xtarwall.XDefend (*.csproj,
//   *.fsproj, *.vbproj; a Condition makes it "conditional") - Rust crate xdefend (Cargo.toml)
import { stripComments, blankStrings, lineIndex, closing, splitTop } from "./scan.js";

/** the display name of each language key */
export const LANG_NAMES = { js: "JavaScript and TypeScript", python: "Python", go: "Go", jvm: "Java and Kotlin", php: "PHP", ruby: "Ruby", dotnet: ".NET", rust: "Rust" };
/** languages whose wiring is read; the others are manifest-only for now */
export const WIRING_READ = new Set(["python", "go", "jvm"]);

const GO_PKG = "github.com/xtarwall/xdefend/go";
const MANIFEST_RE = /^(?:pyproject\.toml|requirements[\w.-]*\.txt|Pipfile|setup\.cfg|go\.mod|pom\.xml|build\.gradle(?:\.kts)?|composer\.json|Gemfile|[\w.-]+\.gemspec|[\w.-]+\.(?:csproj|fsproj|vbproj)|Cargo\.toml)$/;
const SOURCE_RE = /(?:\.(?:py|go|java|kt)|^web\.xml)$/;
const TEST_RE = /(?:_test\.go|(?:^|\/)test_[^/]*\.py|_test\.py|(?:^|\/)tests?\.py|(?:^|\/)conftest\.py|(?:Test|Tests|IT)\.(?:java|kt))$/;
/** requirements files for development, tests, linting or docs: what they name is not a production install */
const DEV_REQ_RE = /(?:^|[-_.])(?:dev|devel|develop|test|tests|testing|ci|lint|docs?|tox|typing)(?:[-_.]|$)/i;
const MAX_INSTALLS = 10;     // installs kept per manifest (more are repeats of the same line)
const MAX_LINE = 4000;       // a manifest line longer than this is not a dependency line
const MAX_NAMES = 10;        // import aliases read per file; more make the scan partial

/** what a file name is for the other languages: "manifest", "source", or null */
export function kindOf(name) {
  if (MANIFEST_RE.test(name)) return "manifest";
  if (SOURCE_RE.test(name) && !TEST_RE.test(name)) return "source";
  return null;
}

const DEFAULT_CTX = { deadline: Infinity, max: 200, sites: 1000, timeMsg: "the time budget ran out", partial: () => {} };
const ctxOf = (c) => ({ ...DEFAULT_CTX, ...(c || {}) });

/** a per-file counter of guard-call candidates (closed or not): false once the cap or the deadline is hit, said once */
function budget(ctx, file) {
  let n = 0, done = false;
  return () => {
    if (done) return false;
    if (++n > ctx.max) { done = true; ctx.partial(`${file} has more than ${ctx.max} guard calls (or calls that do not close); the rest were not read`); return false; }
    if ((n & 15) === 0 && Date.now() > ctx.deadline) { done = true; ctx.partial(ctx.timeMsg); return false; }
    return true;
  };
}

/** XML with every <!-- comment --> blanked (same length, newlines kept), in one pass; an unclosed one blanks the rest */
function blankXml(t) {
  let out = "", i = 0;
  for (;;) {
    const s = t.indexOf("<!--", i);
    if (s < 0) return out + t.slice(i);
    const e = t.indexOf("-->", s + 4), end = e < 0 ? t.length : e + 3;
    out += t.slice(i, s) + t.slice(s, end).replace(/[^\n]/g, " ");
    i = end;
  }
}

/** [start, end] spans of open...close (indexOf, one pass) and a test "is this offset inside one of them" */
function spans(t, open, close) {
  const out = [];
  for (let i = t.indexOf(open); i >= 0; ) {
    const e = t.indexOf(close, i + open.length);
    if (e < 0) { out.push([i, Infinity]); break; }
    out.push([i, e]);
    i = t.indexOf(open, e + close.length);
  }
  return out;
}
function inSpans(list) {
  const s = list.sort((a, b) => a[0] - b[0]), maxEnd = [];
  for (let k = 0, m = -1; k < s.length; k++) { m = Math.max(m, s[k][1]); maxEnd.push(m); }
  return (at) => { let lo = 0, hi = s.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (s[mid][0] <= at) lo = mid + 1; else hi = mid; } return lo > 0 && maxEnd[lo - 1] > at; };
}

// ---- manifests (installed) ---------------------------------------------------------------------------------------

const hash = (t) => t.replace(/(^|[ \t])#[^\n]*/g, (m, p) => p + " ".repeat(m.length - p.length));
const dirOf = (file) => (file.includes("/") ? file.slice(0, file.lastIndexOf("/")) : ".");

/** the installs one manifest shows (array, maybe empty); ctx: { deadline, max, partial, timeMsg } from scan() */
export function readManifest(name, text, file, ctx) {
  ctx = ctxOf(ctx);
  const out = [], lineOf = lineIndex(text);
  const add = (lang, idx, spec, field = "dependencies") => { out.push({ file, dir: dirOf(file), field, spec: String(spec).slice(0, 200), via: lang, lang, line: lineOf(idx) }); return out.length >= MAX_INSTALLS; };
  const lines = (t, fn) => {
    let off = 0, k = 0;
    for (const ln of t.split("\n")) {
      const at = off; off += ln.length + 1;
      if ((++k & 4095) === 0 && Date.now() > ctx.deadline) { ctx.partial(ctx.timeMsg); return; }
      if (ln.length > MAX_LINE) continue;
      if (fn(ln, at)) return;
    }
  };
  if (name === "pyproject.toml" || /^requirements/.test(name) || name === "Pipfile" || name === "setup.cfg") readPyManifest(name, hash(text), add, lines);
  else if (name === "go.mod") {
    const t = stripComments(text);
    const re = /^[ \t]*(?:require[ \t]+)?github\.com\/xtarwall\/xdefend\/go[ \t]+(v[^\s]{1,60})/gm;
    for (let m; (m = re.exec(t)); ) if (add("go", m.index, m[1])) break;
  } else if (name === "pom.xml") {
    // a <dependency> block anywhere outside <dependencyManagement> (versions only) and <plugins> (build tools); the
    // three child tags in any order
    const t = blankXml(text);
    const skip = inSpans([...spans(t, "<dependencyManagement>", "</dependencyManagement>"), ...spans(t, "<plugins>", "</plugins>")]);
    for (let i = t.indexOf("<dependency>"); i >= 0; ) {
      const e = t.indexOf("</dependency>", i);
      if (e < 0) break;
      const body = t.slice(i, Math.min(e, i + 3000));
      if (!skip(i) && /<groupId>\s*com\.xtarwall\s*<\/groupId>/.test(body) && /<artifactId>\s*xdefend\s*<\/artifactId>/.test(body)) {
        const v = /<version>\s*([^<\s]{1,60})\s*<\/version>/.exec(body), scope = /<scope>\s*([^<\s]{1,30})\s*<\/scope>/.exec(body);
        if (add("jvm", i, v ? v[1] : "(version managed elsewhere)", scope?.[1] === "test" ? "test scope" : "dependencies")) break;
      }
      i = t.indexOf("<dependency>", e);
    }
  } else if (name === "build.gradle" || name === "build.gradle.kts") {
    const t = stripComments(text);
    const re = /["']com\.xtarwall:xdefend(?::([^"'\s]{1,60}))?["']|group\s*[:=]\s*["']com\.xtarwall["']\s*,\s*name\s*[:=]\s*["']xdefend["']/g;
    for (let m; (m = re.exec(t)); ) {
      // the configuration name just before it (testImplementation, androidTestImplementation, debugImplementation, ...): a bounded back-scan
      const stop = Math.max(t.lastIndexOf("\n", m.index) + 1, m.index - 80);
      let j = m.index - 1;
      while (j >= stop && (t[j] === " " || t[j] === "\t" || t[j] === "(")) j--;
      let k = j;
      while (k >= stop && /\w/.test(t[k])) k--;
      const conf = t.slice(k + 1, j + 1);
      if (add("jvm", m.index, m[1] ?? "(map notation)", /test|debug/i.test(conf) ? "test scope" : "dependencies")) break;
    }
  } else if (name === "composer.json") {
    let j; try { j = JSON.parse(text); } catch { return out; }
    for (const field of ["require", "require-dev"]) {
      const spec = j && typeof j === "object" ? j[field]?.["xtarwall/xdefend"] : undefined;
      if (typeof spec === "string") add("php", Math.max(0, text.indexOf('"xtarwall/xdefend"')), spec, field === "require-dev" ? "require-dev" : "require");
    }
  } else if (name === "Gemfile" || name.endsWith(".gemspec")) {
    const t = hash(text);
    const re = name === "Gemfile" ? /^[ \t]*gem[ \t(]+["']xdefend["'](?:[ \t]*,[ \t]*["']([^"'\n]{1,60})["'])?/gm : /^[ \t]*[\w.]+\.add_(?:runtime_|development_)?dependency[ \t(]+["']xdefend["'](?:[ \t]*,[ \t]*["']([^"'\n]{1,60})["'])?/gm;
    for (let m; (m = re.exec(t)); ) if (add("ruby", m.index, m[1] ?? "xdefend", /development/.test(m[0]) ? "development" : "dependencies")) break;
  } else if (/\.(?:csproj|fsproj|vbproj)$/.test(name)) {
    // one pass over the short tags: an <ItemGroup Condition=...> or a Condition on the reference makes it conditional
    const t = blankXml(text);
    const re = /<(\/?)ItemGroup\b([^<>]{0,300})>|<PackageReference\b([^<>]{0,300})>/gi;
    let cond = false;
    for (let m; (m = re.exec(t)); ) {
      if (m[2] !== undefined) { if (m[1]) cond = false; else if (!/\/\s*$/.test(m[2])) cond = /\bCondition\s*=/i.test(m[2]); continue; }
      const attrs = m[3];
      if (!/\bInclude\s*=\s*["']Xtarwall\.XDefend["']/i.test(attrs)) continue;
      const v = /\bVersion\s*=\s*["']([^"']{1,60})["']/i.exec(attrs) ?? /^\s*<Version>\s*([^<\s]{1,60})\s*<\/Version>/i.exec(t.slice(re.lastIndex, re.lastIndex + 300));
      if (add("dotnet", m.index, v ? v[1] : "Xtarwall.XDefend", cond || /\bCondition\s*=/i.test(attrs) ? "conditional" : "dependencies")) break;
    }
  } else if (name === "Cargo.toml") {
    let section = "";
    lines(hash(text), (ln, at) => {
      const h = /^\s*\[([^\]]{1,200})\]\s*$/.exec(ln);
      if (h) {
        section = h[1].trim();
        const d = /^(?:target\.[^\]]+\.)?(dependencies|dev-dependencies|build-dependencies)\.xdefend$/.exec(section);
        return d ? add("rust", at, "xdefend", d[1] === "dev-dependencies" ? "dev-dependencies" : d[1]) : false;
      }
      if (!/^(?:target\.[^\]]+\.)?(dependencies|dev-dependencies|build-dependencies)$/.test(section)) return false;
      const m = /^\s*xdefend\s*=\s*(?:"([^"]{1,60})"|\{([^}\n]{0,200})\})/.exec(ln);
      return m ? add("rust", at, m[1] ?? /version\s*=\s*"([^"]{1,60})"/.exec(m[2])?.[1] ?? "xdefend", /^(?:target\.[^\]]+\.)?dev-dependencies$/.test(section) ? "dev-dependencies" : "dependencies") : false;
    });
  }
  return out;
}

/** Python manifests, one pass with the current [section] and key: only real dependency lists count */
function readPyManifest(name, t, add, lines) {
  const kind = name === "pyproject.toml" ? "pyproject" : name === "Pipfile" ? "pipfile" : name === "setup.cfg" ? "cfg" : "req";
  const devReq = kind === "req" && DEV_REQ_RE.test(name.replace(/^requirements/, "").replace(/\.txt$/, ""));
  const QUOTED = /["']xdefend(?:\[[^\]\n]{0,100}\])?\s*([<>=!~;@][^"'\n]{0,80})?["']/;
  const KEY = /^\s*["']?xdefend["']?\s*=\s*(.{1,80})/;
  const spec = (s) => (s ?? "xdefend").trim().replace(/^["']|["']$/g, "") || "xdefend";
  let section = "", key = "";
  lines(t, (ln, at) => {
    if (kind === "req") {
      const r = /^\s*xdefend(?:\[[^\]\n]{0,100}\])?\s*(?:([<>=!~;@].{0,80})|$)/.exec(ln);
      return r ? add("python", at, spec(r[1]), devReq ? "dev-dependencies" : "dependencies") : false;
    }
    const h = /^[ \t]*\[\[?([^\]\n]{1,200})\]\]?[ \t]*$/.exec(ln);
    if (h) { section = h[1].replace(/["' \t]/g, ""); key = ""; return false; }
    if (kind === "pipfile") {
      const k = (section === "packages" || section === "dev-packages") && KEY.exec(ln);
      return k ? add("python", at, spec(k[1]), section === "dev-packages" ? "dev-packages" : "dependencies") : false;
    }
    if (kind === "cfg") {
      const kv = /^([A-Za-z_][\w.-]{0,100})[ \t]*[=:]/.exec(ln);
      if (kv) key = kv[1];
      const listed = (section === "options" && key === "install_requires") || section === "options.extras_require" || (section === "options" && key === "tests_require");
      if (!listed) return false;
      const c = /(?:^\s+|[=:]\s*)xdefend(?:\[[^\]\n]{0,100}\])?\s*(?:([<>=!~;].{0,80})|$)/.exec(ln);
      return c ? add("python", at, spec(c[1]), section === "options.extras_require" ? "optional-dependencies" : key === "tests_require" ? "dev-dependencies" : "dependencies") : false;
    }
    // pyproject.toml
    const kv = /^[ \t]*(["']?)([\w.-]{1,100})\1[ \t]*=/.exec(ln);
    if (kv) key = kv[2];
    const g = /^tool\.poetry\.group\.([\w-]{1,100})\.dependencies$/.exec(section);
    if (section === "tool.poetry.dependencies" || section === "tool.poetry.dev-dependencies" || g) {
      const k = KEY.exec(ln);
      if (!k) return false;
      const field = section === "tool.poetry.dev-dependencies" || (g && DEV_REQ_RE.test(g[1])) ? "dev-dependencies" : /\boptional\s*=\s*true\b/.test(k[1]) ? "optional-dependencies" : "dependencies";
      return add("python", at, spec(k[1].replace(/^\{.*?version\s*=\s*["']([^"']{1,60})["'].*$/, "$1")), field);
    }
    let field = null;
    if (section === "project" && key === "dependencies") field = "dependencies";
    else if (section === "project.optional-dependencies") field = "optional-dependencies";
    else if (section === "dependency-groups" || /(?:^|\.)dev-dependencies$/.test(section) || (/^tool\.(?:uv|pdm|rye|hatch)\b/.test(section) && /dev-dependencies/.test(key))) field = "dev-dependencies";
    if (!field) return false;
    const q = QUOTED.exec(ln);
    return q ? add("python", at, spec(q[1]), field) : false;
  });
}

// ---- shared source helpers ---------------------------------------------------------------------------------------

const isIdc = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const isSp = (c) => c === 32 || c === 9 || c === 10 || c === 13;
/** the dotted name before the "." at `dot` (a.b.c), whitespace dropped; null when it is not a plain name (a call, an
 *  index, a literal) or longer than 200 characters */
function receiver(code, dot) {
  const stop = Math.max(0, dot - 200), parts = [];
  let j = dot - 1;
  for (;;) {
    while (j >= stop && isSp(code.charCodeAt(j))) j--;
    let k = j;
    while (k >= stop && isIdc(code.charCodeAt(k))) k--;
    if (k === j || (k < stop && stop > 0)) return null;
    const id = code.slice(k + 1, j + 1);
    if (id.charCodeAt(0) <= 57) return null;
    parts.unshift(id);
    let q = k;
    while (q >= stop && isSp(code.charCodeAt(q))) q--;
    if (q >= stop && code[q] === ".") { j = q - 1; continue; }
    if (q < stop && stop > 0) return null;
    return parts.join(".");
  }
}

/** every `<name>.<method>` call in one pass: name -> [{ at, how }]; more than ctx.sites makes the scan partial */
function mountIndex(code, re, ctx, file) {
  const map = new Map();
  let n = 0;
  for (let m; (m = re.exec(code)); ) {
    if (++n > ctx.sites) { ctx.partial(`${file} has more than ${ctx.sites} mount calls; the rest were not read`); break; }
    const name = receiver(code, m.index);
    if (!name) continue;
    if (!map.has(name)) map.set(name, []);
    map.get(name).push({ at: m.index, how: m[1] });
  }
  return map;
}

/** how many times each of `names` is assigned in the file (x = , x: T = , x := ), in one pass */
function assignCounts(code, names) {
  const cnt = new Map();
  if (!names.size) return cnt;
  for (const m of code.matchAll(/(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)[ \t]*(?::[^=:\n]{0,60})?=(?!=)/g)) if (names.has(m[1])) cnt.set(m[1], (cnt.get(m[1]) ?? 0) + 1);
  return cnt;
}
const bump = (cnt, names, n) => { if (names.has(n)) cnt.set(n, (cnt.get(n) ?? 0) + 1); };

/** the text just before `at` on its own line, at most 160 characters (a bounded window for the name = ... regexes) */
function lineBefore(code, at) {
  const w = code.slice(Math.max(0, at - 160), at);
  return w.slice(w.lastIndexOf("\n") + 1);
}
const esc = (s) => s.replace(/\W/g, "");
const guardRec = (lang, what, file, line, extra) => ({ kind: "live", lang, what, file, line, name: null, member: false, mounts: [], moreMounts: 0, customs: 0, decoys: "unknown", decoyKinds: [], console: false, decoysLinked: false, decoysRef: null, slam: false, ...extra });
const MOUNTS_PER_GUARD = 20;
function pushMount(g, m) { if (g.mounts.length < MOUNTS_PER_GUARD) g.mounts.push(m); else g.moreMounts++; }

// ---- Python ------------------------------------------------------------------------------------------------------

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

/** Python scopes from indentation, one pass: line -> scope id (0 = module; each def/class opens one), and
 *  within(inner, outer) = inner is outer or nested in it. Lines inside open brackets continue the line before. */
function pyScopes(code) {
  const lineScope = [], parent = [-1], stack = [{ indent: -1, id: 0 }];
  let depth = 0;
  for (let i = 0, n = code.length; i <= n; ) {
    let e = code.indexOf("\n", i);
    if (e < 0) e = n;
    let k = i;
    while (k < e && (code.charCodeAt(k) === 32 || code.charCodeAt(k) === 9)) k++;
    if (depth === 0 && k < e && code.charCodeAt(k) !== 13) {
      const ind = k - i;
      while (stack.length > 1 && stack[stack.length - 1].indent >= ind) stack.pop();
      if (/^(?:async[ \t]+)?(?:def|class)\b/.test(code.slice(k, k + 16))) { const id = parent.length; parent.push(stack[stack.length - 1].id); stack.push({ indent: ind, id }); }
    }
    lineScope.push(stack[stack.length - 1].id);
    for (let p = k; p < e; p++) { const c = code.charCodeAt(p); if (c === 40 || c === 91 || c === 123) depth++; else if ((c === 41 || c === 93 || c === 125) && depth > 0) depth--; }
    i = e + 1;
  }
  const within = (inner, outer) => { for (let s = inner, k = 0; s >= 0 && k < 200; s = parent[s], k++) if (s === outer) return true; return false; };
  return { at: (line) => lineScope[line - 1] ?? 0, within };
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

/** settings.XDEFEND: only a single top-level `XDEFEND = {...}` with literal top-level keys is read */
function djangoMode(code, keep, next) {
  const none = { mode: null, modeHow: "could not read: no XDEFEND settings dict in this file (it may be set elsewhere)", decoys: false };
  let defs = 0;
  for (const m of code.matchAll(/(?<![\w.])XDEFEND\b[ \t]*(?:\+?=(?!=)|\[|\.[ \t]*(?:update|setdefault|pop)\b|\|=)/g)) { if (++defs > 1) break; void m; }
  if (!defs) return none;
  const top = /^XDEFEND[ \t]*=[ \t]*\{/m.exec(code);
  if (defs > 1 || !top) return { ...none, modeHow: "could not read: XDEFEND is not one plain top-level dict in this file (it is set more than once, changed later, or built another way)" };
  if (!next()) return { ...none, modeHow: "could not read: the scan stopped first" };
  const o = top.index + top[0].length - 1, c = closing(code, o);
  if (c < 0) return { ...none, modeHow: "could not read: the XDEFEND dict does not close" };
  let ab, mv, decoys = false;
  for (const p of splitTop(keep.slice(o + 1, c))) {
    const kv = /^(["'])(\w{1,60})\1\s*:\s*([\s\S]*)$/.exec(p);
    if (!kv) return { ...none, modeHow: "could not read: XDEFEND has an entry that is not a plain string key (a spread or a computed key)" };
    if (kv[2] === "allow_block") ab = kv[3].trim();
    else if (kv[2] === "mode") mv = kv[3].trim();
    else if (kv[2] === "decoys") decoys = true;
  }
  if (ab !== undefined) { if (isFalse(ab)) return { mode: "observe", modeHow: "XDEFEND allow_block: False (never blocks)", decoys }; if (!isTrue(ab)) return { mode: null, modeHow: `could not read: XDEFEND allow_block is set from ${ab.slice(0, 40)}`, decoys }; }
  if (mv === undefined) return { mode: "observe", modeHow: "the default: no mode in settings.XDEFEND", decoys };
  const lit = /^(["'])(observe|block)\1$/.exec(mv);
  return lit ? { mode: lit[2], modeHow: `XDEFEND mode: "${lit[2]}"`, decoys } : { mode: null, modeHow: `could not read: XDEFEND mode is set from ${mv.slice(0, 40)}`, decoys };
}

/** the end of the Python statement that starts at i: the first newline outside brackets (bounded) */
function stmtEnd(code, i) {
  let depth = 0;
  const lim = Math.min(code.length, i + 50_000);
  for (; i < lim; i++) {
    const c = code.charCodeAt(i);
    if (c === 40 || c === 91 || c === 123) depth++;
    else if ((c === 41 || c === 93 || c === 125) && depth > 0) depth--;
    else if (c === 10 && depth === 0) return i;
  }
  return lim;
}

function readPython(text, file, ctx) {
  if (!text.includes("xdefend")) return [];
  const next = budget(ctx, file);
  const { keep, code } = pyClean(text), lineOf = lineIndex(text);
  const makers = new Set(), mods = new Set();
  // from xdefend import create_guard [as x] | (a, create_guard as x) | *   (the list read in a bounded window)
  for (const m of code.matchAll(/^[ \t]*from[ \t]+(xdefend(?:\.\w+)*)[ \t]+import\b/gm)) {
    let s = m.index + m[0].length;
    while (code[s] === " " || code[s] === "\t") s++;
    let list;
    if (code[s] === "(") { const w = code.slice(s + 1, s + 2001), e = w.indexOf(")"); list = e >= 0 ? w.slice(0, e) : ""; }
    else { const w = code.slice(s, s + 2000), e = w.indexOf("\n"); list = e >= 0 ? w.slice(0, e) : w; }
    if (/^\s*\*/.test(list)) { if (m[1] === "xdefend") makers.add("create_guard"); continue; }
    for (const part of list.replace(/\\/g, " ").split(",")) { const mm = /^\s*create_guard(?:\s+as\s+(\w+))?\s*$/.exec(part); if (mm) makers.add(mm[1] ?? "create_guard"); }
  }
  for (const m of code.matchAll(/^[ \t]*import[ \t]+xdefend(?:[ \t]+as[ \t]+(\w+))?[ \t]*$/gm)) mods.add(m[1] ?? "xdefend");
  if (makers.size > MAX_NAMES || mods.size > MAX_NAMES) ctx.partial(`${file} imports xdefend under more than ${MAX_NAMES} names; the rest were not read`);
  const alt = (set) => [...set].slice(0, MAX_NAMES).map(esc).filter(Boolean).join("|");
  const guards = [];
  const head = [];
  if (mods.size) head.push(`(?:${alt(mods)})\\s*\\.\\s*create_guard`);
  if (makers.size) head.push(`(?:${alt(makers)})`);
  if (head.length) {
    const MK = new RegExp(`(?<![\\w.])(?:${head.join("|")})\\s*\\(`, "g");
    for (let m; (m = MK.exec(code)); ) {
      if (!next()) break;
      const open = m.index + m[0].length - 1, close = closing(code, open);
      if (close < 0) continue;
      const a = /([A-Za-z_][\w.]*)[ \t]*(?::[^=:\n]{1,60})?=[ \t]*$/.exec(lineBefore(code, m.index));
      guards.push(guardRec("python", "create_guard", file, lineOf(m.index), { name: a ? a[1] : null, decoysLinked: /\bdecoys\s*=/.test(keep.slice(open, close)), ...pyMode(keep.slice(open + 1, close)), at: m.index, end: close }));
    }
  }
  // mounts: one pass over every .asgi( / .wsgi(, then each guard looks up its own name, in its own scope
  if (guards.length) {
    const scopes = pyScopes(code);
    const index = mountIndex(code, /\.\s*(asgi|wsgi)\s*\(/g, ctx, file);
    const names = new Set(guards.map((g) => g.name).filter(Boolean));
    const cnt = assignCounts(code, names);
    for (const m of code.matchAll(/\b(?:for|as|global|nonlocal)[ \t]+([A-Za-z_]\w*)/g)) bump(cnt, names, m[1]);
    for (const m of code.matchAll(/^[ \t]*(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(([^)]{0,500})\)/gm)) for (const p of m[1].split(",")) { const pm = /^\s*\*{0,2}([A-Za-z_]\w*)/.exec(p); if (pm) bump(cnt, names, pm[1]); }
    const how = (meth) => (meth === "asgi" ? "ASGI (guard.asgi)" : "WSGI (guard.wsgi)");
    for (const g of guards) {
      const chain = /^\s*\.\s*(asgi|wsgi)\s*\(/.exec(code.slice(g.end + 1, g.end + 80));
      if (chain) pushMount(g, { file, line: lineOf(g.end + 1), how: how(chain[1]) });
      if (g.name && index.has(g.name)) {
        if ((cnt.get(g.name) ?? 0) > 1) g.mountNote = `the name ${g.name} is assigned more than once in this file (or is a parameter or loop variable), so a mount on it is not tied to this guard`;
        else {
          const gs = scopes.at(lineOf(g.at));
          let other = 0;
          for (const s of index.get(g.name)) { const ln = lineOf(s.at); if (scopes.within(scopes.at(ln), gs)) pushMount(g, { file, line: ln, how: how(s.how) }); else other++; }
          if (!g.mounts.length && other) g.mountNote = `${g.name}.asgi / .wsgi is only called in another function or class, where ${g.name} is not this guard`;
        }
      }
      delete g.at; delete g.end;
    }
  }
  // Django: the middleware string in the file's one top-level `MIDDLEWARE = [...]` is a mount; anywhere else in a
  // MIDDLEWARE statement (+=, .append, .insert, indented under if/def, more than one MIDDLEWARE statement) it is unclear
  if (keep.includes("xdefend.django.XDefendMiddleware")) {
    const stmts = [];
    for (const m of code.matchAll(/^([ \t]*)MIDDLEWARE\b[ \t]*(\+=|=(?!=)|\.[ \t]*(?:append|insert|extend|remove|pop|clear)\b)/gm)) {
      if (!next()) break;
      stmts.push({ at: m.index, indent: m[1], op: m[2], end: stmtEnd(code, m.index) });
    }
    let dj;
    for (const st of stmts) {
      const body = keep.slice(st.at, st.end);
      const hit = /["']xdefend\.django\.XDefendMiddleware["']/.exec(body);
      if (!hit) continue;
      dj ??= djangoMode(code, keep, next);
      const at = st.at + hit.index;
      const sure = stmts.length === 1 && !st.indent && st.op === "=" && !/\bif\b/.test(code.slice(st.at, st.end));
      const g = guardRec("python", "XDefendMiddleware", file, lineOf(at), { decoysLinked: dj.decoys, mode: dj.mode, modeHow: dj.modeHow });
      if (sure) g.mounts.push({ file, line: lineOf(at), how: "Django (MIDDLEWARE)" });
      else g.mountNote = "MIDDLEWARE is changed with +=, append or insert, set under a condition or inside a function, or set more than once in this file, so this check cannot say the middleware is in the final list";
      guards.push(g);
    }
  }
  return guards;
}

// ---- Go ----------------------------------------------------------------------------------------------------------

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

/** Go: the top-level { } blocks (function bodies, type and var blocks), one pass; offset -> block index or -1 */
function goBlocks(code) {
  const starts = [], ends = [];
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code.charCodeAt(i);
    if (c === 123) { if (depth++ === 0) starts.push(i); }
    else if (c === 125 && depth > 0) { if (--depth === 0) ends.push(i); }
  }
  if (ends.length < starts.length) ends.push(Infinity);
  return (at) => { let lo = 0, hi = starts.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (starts[mid] <= at) lo = mid + 1; else hi = mid; } return lo > 0 && ends[lo - 1] >= at ? lo - 1 : -1; };
}

function readGo(text, file, ctx) {
  if (!text.includes(GO_PKG)) return [];
  const next = budget(ctx, file);
  const src = stripComments(text), code = blankStrings(src), lineOf = lineIndex(src);
  const aliases = new Set();
  for (const m of src.matchAll(/(?:^|\n)[ \t]*(?:import[ \t]+)?(?:([A-Za-z_]\w*|\.)[ \t]+)?"github\.com\/xtarwall\/xdefend\/go"/g)) { if (m[1] === "_" || m[1] === ".") continue; aliases.add(m[1] ?? "xdefend"); }
  if (aliases.size > MAX_NAMES) ctx.partial(`${file} imports xdefend under more than ${MAX_NAMES} names; the rest were not read`);
  const guards = [];
  const list = [...aliases].slice(0, MAX_NAMES).map(esc).filter(Boolean);
  if (list.length) {
    const re = new RegExp(`(?<![\\w.])(${list.join("|")})\\s*\\.\\s*New\\s*\\(`, "g");
    for (let m; (m = re.exec(code)); ) {
      if (!next()) break;
      const alias = m[1];
      const open = m.index + m[0].length - 1, close = closing(code, open);
      if (close < 0) continue;
      const a = /([A-Za-z_][\w.]*)[ \t]*:?=[ \t]*$/.exec(lineBefore(code, m.index));
      const inner = code.slice(open + 1, close);
      let r;
      if (!inner.trim()) r = { mode: null, modeHow: "could not read: New() needs an Options value" };
      else {
        const lit = new RegExp(`^\\s*${alias}\\s*\\.\\s*Options\\s*\\{`).exec(inner);
        if (lit) { const ob = open + 1 + lit[0].length - 1, cb = closing(code, ob); r = cb > 0 && cb < close ? goMode(src, ob, cb, alias) : { mode: null, modeHow: "could not read: options literal" }; }
        else r = { mode: null, modeHow: "could not read: options come from a variable or a call" };
      }
      guards.push(guardRec("go", `${alias}.New`, file, lineOf(m.index), { name: a ? a[1] : null, decoysLinked: /\bDecoys\s*:/.test(inner), ...r, at: m.index, end: close }));
    }
  }
  if (guards.length) {
    const block = goBlocks(code);
    const index = mountIndex(code, /\.\s*(Middleware|Check)\b/g, ctx, file);
    const cnt = assignCounts(code, new Set(guards.map((g) => g.name).filter(Boolean)));
    const how = (meth) => (meth === "Middleware" ? "net/http (g.Middleware)" : "Go handler check (g.Check)");
    for (const g of guards) {
      const chain = /^\s*\.\s*(Middleware|Check)\b/.exec(code.slice(g.end + 1, g.end + 40));
      if (chain) pushMount(g, { file, line: lineOf(g.end + 1), how: how(chain[1]) });
      if (g.name && index.has(g.name)) {
        if ((cnt.get(g.name) ?? 0) > 1) g.mountNote = `the name ${g.name} is assigned more than once in this file, so a mount on it is not tied to this guard`;
        else {
          const gb = block(g.at);
          let other = 0;
          for (const s of index.get(g.name)) { if (gb === -1 || block(s.at) === gb) pushMount(g, { file, line: lineOf(s.at), how: how(s.how) }); else other++; }
          if (!g.mounts.length && other) g.mountNote = `${g.name}.Middleware / .Check is only called in another function, where ${g.name} is not this guard`;
        }
      }
      delete g.at; delete g.end;
    }
  }
  return guards;
}

// ---- Java and Kotlin ---------------------------------------------------------------------------------------------

/** Java/Kotlin: `XDefend.create(<options>)` arguments -> { mode, modeHow } */
function jvmMode(code, src, argsOpen, argsClose) {
  const inner = code.slice(argsOpen + 1, argsClose);
  if (!inner.trim()) return { mode: "observe", modeHow: "the default: XDefendFilter() with no guard" };
  const cm = /(?<![\w.])XDefend\s*\.\s*create\s*\(/.exec(inner);
  if (!cm) return { mode: null, modeHow: "could not read: the guard comes from a variable or a call" };
  const o = argsOpen + 1 + cm.index + cm[0].length - 1, c = closing(code, o);
  if (c < 0) return { mode: null, modeHow: "could not read: XDefend.create(" };
  const arg = code.slice(o + 1, c).trim();
  if (!arg) return { mode: "observe", modeHow: "the default: XDefend.create() with no options" };
  const om = /^(?:new\s+)?Options\s*\(\s*\)/.exec(arg);
  if (!om) return { mode: null, modeHow: "could not read: options come from a variable or a call" };
  const base = o + 1 + (code.slice(o + 1, c).length - code.slice(o + 1, c).trimStart().length);
  let p = base + om[0].length;
  let mode = "observe", how = "the default: no .mode(...)", seen = false;
  for (let k = 0; k < 50; k++) {
    const m = /^\s*\.\s*(\w+)\s*\(/.exec(code.slice(p, Math.min(c, p + 200)));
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

const REG_HOW = { FilterRegistrationBean: "Servlet filter (FilterRegistrationBean)", addFilter: "Servlet filter (addFilter)", setFilter: "Servlet filter (FilterRegistrationBean.setFilter)" };

function readJvm(text, file, ctx) {
  if (!text.includes("XDefendFilter") || !text.includes("com.xtarwall.xdefend")) return [];
  const next = budget(ctx, file);
  const src = stripComments(text), code = blankStrings(src), lineOf = lineIndex(src);
  // registration calls, one pass: FilterRegistrationBean(...), .addFilter*(...), .setFilter(...); their argument spans
  const regs = [];
  for (const m of code.matchAll(/(?<![\w.])(?:new\s+)?(FilterRegistrationBean)\b(?:\s*<[^<>(){};]{0,200}>)?\s*\(|\.\s*(addFilter|setFilter)(?:Before|After|At)?\s*\(/g)) {
    if (!next()) break;
    const open = m.index + m[0].length - 1, close = closing(code, open);
    if (close < 0) continue;
    regs.push({ open, close, how: REG_HOW[m[1] ?? m[2]], args: new Set(splitTop(code.slice(open + 1, close)).map((s) => s.replace(/\s+/g, "").replace(/^this\./, ""))) });
    if (regs.length >= 200) break;
  }
  const guards = [];
  const cands = [];
  for (const m of code.matchAll(/(?<![\w.])(new\s+)?XDefendFilter\s*\(/g)) cands.push(m);
  for (const m of code.matchAll(/\bextends\s+XDefendFilter\b(?!\s*\()/g)) cands.push({ index: m.index, ext: true, 0: m[0] });
  cands.sort((a, b) => a.index - b.index);
  const names = new Set();
  for (const m of cands) {
    if (!next()) break;
    const before = code.slice(Math.max(0, m.index - 40), m.index).trimEnd();
    let open, close, mode;
    if (m.ext) {
      // Java: class F extends XDefendFilter { F() { super(XDefend.create(...)); } }  (no super call: the default)
      const sm = /\bsuper\s*\(/.exec(code.slice(m.index, m.index + 3000));
      if (sm) { open = m.index + sm.index + sm[0].length - 1; close = closing(code, open); mode = close > 0 ? jvmMode(code, src, open, close) : { mode: null, modeHow: "could not read: super(" }; }
      else { open = close = m.index; mode = { mode: "observe", modeHow: "the default: XDefendFilter() with no guard" }; }
    } else {
      const word = /(\w+)$/.exec(before)?.[1];
      if (!m[1] && (word === "class" || word === "public" || word === "protected" || word === "private" || word === "fun" || word === "void" || /\w$/.test(before) && word !== "return")) continue;  // a definition, not a use
      open = m.index + m[0].length - 1; close = closing(code, open);
      if (close < 0) continue;
      mode = jvmMode(code, src, open, close);
    }
    const lb = lineBefore(code, m.index);
    const v = m.ext ? null : /([A-Za-z_]\w*)[ \t]*(?::[^=:\n]{1,80})?=[ \t]*$/.exec(lb)?.[1] ?? null;
    if (v) names.add(v);
    guards.push(guardRec("jvm", "XDefendFilter", file, lineOf(m.index), { name: v, decoysLinked: /\.\s*decoys\s*\(/.test(code.slice(open, close)), ...mode, at: m.index, end: close, ext: !!m.ext, before: lb }));
  }
  const cnt = assignCounts(code, names);
  for (const g of guards) {
    const at = g.at, mount = (how) => pushMount(g, { file, line: lineOf(at), how });
    const w = code.slice(Math.max(0, at - 600), at);
    // 1. built inside a registration call's arguments
    const inside = regs.find((r) => r.open < at && g.end <= r.close);
    if (inside) mount(inside.how);
    // 2. bound to a name (assigned once) that a registration call in this file takes
    else if (g.name && (cnt.get(g.name) ?? 0) <= 1 && regs.some((r) => r.args.has(g.name))) mount(regs.find((r) => r.args.has(g.name)).how);
    // 3. a subclass (or Kotlin `class F : XDefendFilter(...)`) annotated @WebFilter
    else if ((g.ext || /\bclass\s+\w+[^{};]{0,300}:\s*$/.test(w)) && /@WebFilter\b[^{};]{0,300}\bclass\s+\w+[^{};]{0,300}$/.test(w)) mount("Servlet filter (@WebFilter)");
    // 4. returned from a Spring @Bean method (Spring Boot registers every Filter bean)
    else if (!g.ext) {
      const b = w.lastIndexOf("@Bean");
      if (b >= 0 && !w.slice(b).includes("}")) {
        const tail = w.slice(b);
        const direct = /\breturn\s*$/.test(g.before) || /\bfun\s+\w+\s*\([^(){}]{0,200}\)\s*(?::\s*[\w.<>?, ]{1,100})?=\s*$/.test(tail);
        let viaName = false;
        if (!direct && g.name && (cnt.get(g.name) ?? 0) <= 1) {
          const ob = b + tail.indexOf("{");
          const mo = tail.includes("{") ? Math.max(0, at - 600) + ob : -1;
          const mc = mo >= 0 ? closing(code, mo) : -1;
          viaName = mc > g.end && new RegExp(`\\breturn\\s+${esc(g.name)}\\s*[;}\\n]`).test(code.slice(g.end, mc + 1));
        }
        if (direct || viaName) mount("Servlet filter (Spring @Bean)");
      }
    }
    if (!g.mounts.length) g.mountNote = "the XDefendFilter is constructed, but this file does not register it (FilterRegistrationBean, addFilter, a Spring @Bean that returns it, @WebFilter, or web.xml), so it may never run";
    delete g.at; delete g.end; delete g.ext; delete g.before;
  }
  return guards;
}

/** web.xml: a <filter> whose class is XDefendFilter and whose name has a <filter-mapping> (the no-argument filter:
 *  observe mode, since XDefendFilter reads no init-params) */
function readWebXml(text, file, ctx) {
  if (!text.includes("XDefendFilter")) return [];
  const next = budget(ctx, file);
  const t = blankXml(text), lineOf = lineIndex(text);
  const NAME = /<filter-name>\s*([^<\s][^<]{0,199})<\/filter-name>/;
  const mapped = new Set();
  for (let i = t.indexOf("<filter-mapping>"), k = 0; i >= 0 && k < 1000; k++) {
    const e = t.indexOf("</filter-mapping>", i);
    if (e < 0) break;
    const n = NAME.exec(t.slice(i, Math.min(e, i + 3000)));
    if (n) mapped.add(n[1].trim());
    i = t.indexOf("<filter-mapping>", e);
  }
  const guards = [];
  for (let i = t.indexOf("<filter>"); i >= 0; ) {
    if (!next()) break;
    const e = t.indexOf("</filter>", i);
    if (e < 0) break;
    const body = t.slice(i, Math.min(e, i + 3000));
    if (/<filter-class>\s*com\.xtarwall\.xdefend\.servlet\.XDefendFilter\s*<\/filter-class>/.test(body)) {
      const n = NAME.exec(body)?.[1].trim();
      const g = guardRec("jvm", "XDefendFilter (web.xml)", file, lineOf(i), { mode: "observe", modeHow: "the default: XDefendFilter() from web.xml (it reads no init-params)" });
      if (n && mapped.has(n)) g.mounts.push({ file, line: lineOf(i), how: "Servlet filter (web.xml filter-mapping)" });
      else g.mountNote = "the filter is declared in web.xml, but no <filter-mapping> names it, so it never runs";
      guards.push(g);
    }
    i = t.indexOf("<filter>", e);
  }
  return guards;
}

/** the wired guards one source file shows (array, maybe empty); ctx: { deadline, max, sites, partial, timeMsg } */
export function readSourceLang(name, text, file, ctx) {
  ctx = ctxOf(ctx);
  const gs = name === "web.xml" ? readWebXml(text, file, ctx) : name.endsWith(".py") ? readPython(text, file, ctx) : name.endsWith(".go") ? readGo(text, file, ctx) : readJvm(text, file, ctx);
  for (const g of gs) {      // decoys: yes when a decoys option is passed, no when the options were read and hold none
    g.decoys = g.decoysLinked ? "yes" : g.mode ? "no" : "unknown";
    g.decoyKinds = g.decoysLinked ? ["decoys option"] : [];
    g.decoysHow = g.decoys === "unknown" ? g.modeHow : "";
  }
  if (gs.length > ctx.max) ctx.partial(`${file} makes more than ${ctx.max} guards; the rest were not read`);
  return gs.slice(0, ctx.max);
}
