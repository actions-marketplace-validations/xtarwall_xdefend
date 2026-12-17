// Writes rules/rules.json (and the copies bundled in the Python, Go, JVM and Ruby packages) FROM rules.js and guard.js, so JavaScript stays
// the one source of truth. Run: node scripts/export-rules.mjs  (check only, no write: --check; exits 1 on drift).
// The format is documented in rules/README.md; test/rules-json.test.js fails when the committed file drifts.
import { readFileSync, writeFileSync } from "node:fs";
import { RULES, PATTERNS, CONSTANTS } from "../rules.js";
import { GUARD, HINT } from "../guard.js";

const root = new URL("../", import.meta.url);
const pkg = JSON.parse(readFileSync(new URL("package.json", root), "utf8"));

// ---- the portable regex dialect --------------------------------------------------------------------------------
// JS regex syntax read the way JavaScript reads it (no `u` flag), rewritten so Python `re` and Go `regexp` read it
// the same: \s, \w, \d and `.` become explicit classes (JS \s is Unicode whitespace, `.` excludes \r \u2028 \u2029),
// and with the `i` flag every ASCII letter becomes [xX] (JS folds ASCII only; Go's (?i) also folds ſ and the Kelvin
// sign). \uXXXX becomes the character itself. What stays: \b and \B (ASCII in all three), \xHH, backreferences and
// lookarounds (flagged re2: false), `$` (end of input ONLY: Python must write \Z, see rules/README.md).
export const JS_WS = [9, 10, 11, 12, 13, 32, 0xa0, 0x1680, [0x2000, 0x200a], 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff];
const W = [[48, 57], [65, 90], [95, 95], [97, 122]], D = [[48, 57]];
const DOT_NOT = [10, 13, 0x2028, 0x2029];
const ranges = (list) => list.map((x) => (Array.isArray(x) ? x : [x, x]));
function chr(cp, inClass) {
  if (cp < 32 || cp === 127) return "\\x" + cp.toString(16).padStart(2, "0");
  if (cp > 127) return String.fromCodePoint(cp);
  const c = String.fromCharCode(cp);
  return (inClass ? /[\]\\^\-\[]/ : /[\\^$.|?*+()[\]{}\/]/).test(c) ? "\\" + c : c;
}
function foldRanges(rs) {
  const out = [...rs];
  for (const [lo, hi] of rs) {
    for (const [a, b, d] of [[97, 122, -32], [65, 90, 32]]) {
      const l = Math.max(lo, a), h = Math.min(hi, b);
      if (l <= h) out.push([l + d, h + d]);
    }
  }
  return out;
}
function renderClass(rs, negated) {
  const sorted = rs.map((r) => [...r]).sort((x, y) => x[0] - y[0]);
  const merged = [];
  for (const r of sorted) { const last = merged[merged.length - 1]; if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]); else merged.push(r); }
  return "[" + (negated ? "^" : "") + merged.map(([a, b]) => (a === b ? chr(a, true) : b === a + 1 ? chr(a, true) + chr(b, true) : chr(a, true) + "-" + chr(b, true))).join("") + "]";
}
/** @returns {{ source: string, re2: boolean, why: string[] }} */
export function portable(src, flags) {
  const fold = flags.includes("i");
  const why = new Set();
  let out = "";
  for (let i = 0; i < src.length;) {
    const c = src[i];
    if (c === "\\") {
      const n = src[i + 1];
      if (n === "s" || n === "S") { out += renderClass(ranges(JS_WS), n === "S"); i += 2; continue; }
      if (n === "w" || n === "W") { out += renderClass(W, n === "W"); i += 2; continue; }
      if (n === "d" || n === "D") { out += renderClass(D, n === "D"); i += 2; continue; }
      if (n === "u") { out += chr(parseInt(src.slice(i + 2, i + 6), 16), false); i += 6; continue; }
      if (n === "x") { out += src.slice(i, i + 4); i += 4; continue; }
      if (n === "/") { out += "/"; i += 2; continue; }
      if (/[1-9]/.test(n)) { why.add("backreference"); out += "\\" + n; i += 2; continue; }
      out += "\\" + n; i += 2; continue;
    }
    if (c === "[") {
      // a class: read its items as code point ranges
      let j = i + 1, neg = false;
      if (src[j] === "^") { neg = true; j++; }
      if (src.slice(j, j + 5) === "\\s\\S]") { out += neg ? "[^\\d\\D]" : "[\\d\\D]"; i = j + 5; continue; }  // any character
      const rs = [];
      const item = () => {
        if (src[j] === "\\") {
          const n = src[j + 1];
          if (n === "s") { j += 2; return ranges(JS_WS); }
          if (n === "w") { j += 2; return W; }
          if (n === "d") { j += 2; return D; }
          if (n === "u") { const v = parseInt(src.slice(j + 2, j + 6), 16); j += 6; return v; }
          if (n === "x") { const v = parseInt(src.slice(j + 2, j + 4), 16); j += 4; return v; }
          const map = { t: 9, n: 10, r: 13, f: 12, v: 11 };
          j += 2; return map[n] ?? n.charCodeAt(0);
        }
        return src.charCodeAt(j++);
      };
      while (src[j] !== "]") {
        const a = item();
        if (Array.isArray(a)) { rs.push(...a); continue; }
        if (src[j] === "-" && src[j + 1] !== "]") { j++; const b = item(); rs.push([a, b]); } else rs.push([a, a]);
      }
      out += renderClass(fold ? foldRanges(rs) : rs, neg);
      i = j + 1; continue;
    }
    if (c === "(" && src[i + 1] === "?" && src[i + 2] !== ":") { why.add("lookaround"); out += src.slice(i, src[i + 2] === "<" ? i + 4 : i + 3); i += src[i + 2] === "<" ? 4 : 3; continue; }
    if (c === "{") {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(src.slice(i));
      if (m) { if (Number(m[1]) > 1000 || Number(m[2] || 0) > 1000) why.add("repeat count over 1000"); out += m[0]; i += m[0].length; continue; }
    }
    if (c === ".") { out += renderClass(ranges(DOT_NOT), true); i++; continue; }
    if (fold && /[a-z]/i.test(c)) { out += "[" + c.toLowerCase() + c.toUpperCase() + "]"; i++; continue; }
    out += c; i++;
  }
  return { source: out, re2: why.size === 0, why: [...why] };
}

// RE2 (Go regexp) equivalents for the patterns that are not RE2, with what the caller must check around them.
// test/rules-json.test.js proves each one gives the JS answer on the fixtures and a fuzz corpus.
const RE2_EQUIVALENT = {
  sqliTautology: {
    source: "'[\\s]*(?:or|and)[\\s]+([\"']?)(\\w{1,12})([\"']?)[\\s]*=[\\s]*([\"']?)(\\w{1,13})",
    check: "find EVERY match start (resume one character after each start, matches may overlap): a hit when group 1 == group 3 (the same quote or both empty), group 5 equals group 2 ignoring ASCII case (group 5 reads up to 13 word characters, so a longer word never equals a 12-character group 2), and group 2 is the whole word run (the character after it is not a word character). Written here in JS syntax with i; use the portable rewrite of this source (see `re2Portable`).",
  },
  metadataLiteral: {
    source: "169\\.254\\.169\\.254|(?:^|[^0-9])(?:169\\.254\\.170\\.23?|100\\.100\\.100\\.200)(?:[^0-9]|$)|\\[?fd00:ec2::254\\]?|\\b0x(?:a9fea9fe|a9feaa02|a9feaa17|646464c8)\\b|\\b0251\\.0376\\.0251\\.0376\\b",
    check: "none: the lookbehind and lookahead become a consumed non-digit or an edge; the answer of a test (is there a match) is the same.",
  },
  urlStart: {
    source: "[a-z][a-z0-9+.-]{0,15}:[\\/\\\\]{2}|(?:^|[\\s=&\"'(,])[\\/\\\\]{2}|\\b(?:https?|wss?|ftp):[\\/\\\\]?",
    check: "none under leftmost-first alternation (Go's regexp and Python's re): wherever the last branch would be followed by a slash, the first branch matches at the same start and wins. Iterate matches as JS exec with lastIndex does (each search starts where the last match ended).",
  },
  jwtSegment: {
    source: null,
    check: "no regex: from the position right after the bearer prefix, count characters in [A-Za-z0-9_+/=-], stopping at the first other character or after jwtHeaderMax + 1 characters.",
  },
};

const patterns = {};
for (const [name, re] of Object.entries(PATTERNS)) {
  const p = portable(re.source, re.flags);
  const e = { js: re.source, flags: re.flags, portable: p.source, re2: p.re2 };
  if (!p.re2) {
    e.notRe2Because = p.why;
    const eq = RE2_EQUIVALENT[name];
    if (!eq) throw new Error(`pattern ${name} is not RE2 (${p.why.join(", ")}) and has no RE2 equivalent here`);
    e.re2Equivalent = eq.source;
    e.re2Portable = eq.source === null ? null : portable(eq.source, re.flags).source;
    e.re2Check = eq.check;
  }
  patterns[name] = e;
}

// which named procedure of rules.js decides each rule (ports implement these; the conformance file is the contract)
const PROCEDURE = {
  "probe.secret-file": "secretPath(path): segments of path and of lenientDecode(path), split at / and \\; a segment starting '.' not in dotSegmentOk (case-insensitive), or keyFile",
  "sqli.tautology": "sqliTautology on path + ' ' + query",
  "sqli.union-select": "sqliUnionSelect on path + ' ' + query",
  "sqli.stacked-query": "sqliStackedQuery on path + ' ' + query",
  "sqli.time-delay": "sqliTimeDelay on path + ' ' + query",
  "traversal.parent-dir": "traversal on travelView(v) for v = path and each param value (the key when it has no value)",
  "ssrf.metadata-host": "bareHit(path + ' ' + query + ' ' + body) || ssrfHit(context)",
  "xss.script-tag": "xssScriptOrJsUrl on query || xssUnit(each part) || xssUnit(each param key, and value when not null)",
  "authz.jwt-alg-none": "the authorization header: bearerPrefix, jwtSegment, length cap, forgiving base64 (atob) to a latin-1 string, jwtAlgNone or JSON alg == none",
  "encoding.overlong": "context.malformed (overlong on the raw path or raw query)",
  "money.negative-amount": "moneyNegativeBody on body || moneyNegativeQuery on query",
  "probe.scanner-ua": "scannerUa on the user-agent header",
};

const out = {
  $schema: "https://github.com/xtarwall/xdefend/blob/main/rules/README.md",
  format: "xdefend-rules",
  formatVersion: 1,
  xdefendVersion: pkg.version,
  generatedBy: "scripts/export-rules.mjs from rules.js and guard.js (do not edit by hand)",
  regexDialect: {
    portable: "JS syntax without flags-dependent classes: \\s \\w \\d and . are explicit classes, ASCII letters of i patterns are [xX] pairs, \\uXXXX is the literal character. $ means end of input only (Python: write \\Z). \\b is the ASCII word boundary. Compile Python with re.ASCII (plus re.IGNORECASE when flags has i, so backreferences fold ASCII case); Go with no flags.",
    jsWhitespace: JS_WS.map((x) => (Array.isArray(x) ? x.map((v) => "U+" + v.toString(16).toUpperCase().padStart(4, "0")).join("..") : "U+" + x.toString(16).toUpperCase().padStart(4, "0"))),
    dotExcludes: DOT_NOT.map((v) => "U+" + v.toString(16).toUpperCase().padStart(4, "0")),
    flags: "i = ASCII-only case folding (JS without u); g = iterate matches, each search starting where the last ended; y = match only at the given position",
  },
  rules: RULES.map((r, order) => ({ order, id: r.id, family: r.family, title: r.title, consoleToggle: CONSTANTS.consoleToggles.includes(r.id), procedure: PROCEDURE[r.id] })),
  patterns,
  constants: { ...CONSTANTS, consoleToggles: [...CONSTANTS.consoleToggles] },
  guard: GUARD,
  hint: HINT,
  decoys: { credentialHeaders: ["authorization", "x-api-key"], blockSecondsMax: 86_400, blockTableMax: 10_000, canaryHash: "sha256 hex of the planted value (UTF-8)" },
};
for (const id of RULES.map((r) => r.id)) if (!PROCEDURE[id]) throw new Error(`no procedure text for ${id}`);

export const RULES_JSON = JSON.stringify(out, null, 2) + "\n";
const targets = ["rules/rules.json", "python/xdefend/rules.json", "go/rules.json", "jvm/src/main/resources/com/xtarwall/xdefend/rules.json", "php/resources/rules.json", "ruby/lib/xdefend/rules.json", "rust/rules.json", "dotnet/src/Xtarwall.XDefend/rules.json"];
if (import.meta.url === `file://${process.argv[1]}`) {
  const check = process.argv.includes("--check");
  let drift = false;
  for (const t of targets) {
    const u = new URL(t, root);
    let cur = null; try { cur = readFileSync(u, "utf8"); } catch { /* missing */ }
    if (cur === RULES_JSON) continue;
    drift = true;
    if (!check) { writeFileSync(u, RULES_JSON); console.log(`wrote ${t}`); }
  }
  if (check && drift) { console.error("rules.json drifted from rules.js: run node scripts/export-rules.mjs"); process.exit(1); }
  if (!drift) console.log("rules.json up to date");
}
