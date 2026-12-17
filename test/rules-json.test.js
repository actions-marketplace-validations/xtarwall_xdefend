// rules/rules.json is generated from rules.js and guard.js (scripts/export-rules.mjs): it must match what the JS says,
// byte for byte (both copies: rules/ and the one bundled in the Python package), and every portable regex form it
// ships must give the same answers as the JS regex it was written from, on the fixtures and a fuzz corpus that
// carries the characters where regex dialects differ (Unicode whitespace, line separators, the long s, the Kelvin sign,
// astral characters, a trailing newline).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { RULES_JSON } from "../scripts/export-rules.mjs";
import { PATTERNS, RULE_IDS, requestContext } from "../rules.js";
import * as RULES_MOD from "../rules.js";
import { FIXTURES, ORDINARY } from "./defend-fixtures.js";

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

test("rules/rules.json and its copies in python/xdefend/, go/, jvm/, php/ and ruby/ are exactly what scripts/export-rules.mjs writes", () => {
  assert.equal(read("rules/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("python/xdefend/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("go/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("jvm/src/main/resources/com/xtarwall/xdefend/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("ruby/lib/xdefend/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("php/resources/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  assert.equal(read("dotnet/src/Xtarwall.XDefend/rules.json"), RULES_JSON, "run: node scripts/export-rules.mjs");
  const j = JSON.parse(RULES_JSON);
  assert.deepEqual(j.rules.map((r) => r.id), RULE_IDS, "rule order is the JS order (the first match wins)");
  assert.equal(j.formatVersion, 1);
});

const SPECIAL = [" ", " ", " ", "\u000b", "\r", "\n", "\t", "ſ", "K", "﻿", "　", "\u{1F600}", "\uD800", "K", "k", "S", "s", "'", "\"", "=", "/", "\\", ":", "<", ">", "&", "%"];
function corpus() {
  const out = new Set();
  const reqs = [...Object.values(FIXTURES).flatMap((f) => [...f.fire, ...f.safe]), ...ORDINARY];
  for (const r of reqs) {
    const c = requestContext({ method: r.method ?? "GET", url: r.url, headers: r.headers ?? {}, body: r.body }, { inspectBody: true });
    for (const s of [c.path, c.query, `${c.path} ${c.query}`, c.header("authorization"), c.header("user-agent"), c.body.slice(0, 2000), ...c.params.flat().filter(Boolean)]) if (s) out.add(s.slice(0, 3000));
  }
  // every corpus string with special characters swapped in for letters, spaces and punctuation, deterministically
  let seed = 7;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
  const base = [...out];
  for (const s of base.slice(0, 400)) {
    for (let k = 0; k < 4; k++) {
      let t = "";
      for (const ch of s) t += rnd(9) === 0 ? SPECIAL[rnd(SPECIAL.length)] : ch;
      out.add(t);
    }
    out.add(s.toUpperCase()); out.add(s + "\n"); out.add(s.replace(/s/g, "ſ").replace(/k/g, "K")); out.add(s.replace(/ /g, " "));
  }
  for (const extra of ["id_rsa\n", "a.p12\n", "a b.p12", "../..\n", "' or 1=1", "' OR 'a'='A", "' or abcdefghijkl=abcdefghijkl", "' or ab=abc", "'or 1=1", "ſleep(1)", "http:/x", "http:\\\\a", "xhttp://a", "http:///a",
    "ftp:a", "WSS://a", "169.254.170.23", "169.254.170.230", "x169.254.170.2", "100.100.100.2001", "[fd00:ec2::254]", "0xa9fea9fe", "Key.pem", "onſubmit=", "onclick =", "javascript:"]) out.add(extra);
  return [...out];
}
const CORPUS = corpus();
const withoutI = (f) => f.replace("i", "");
function allMatches(re, s) {
  const out = [];
  if (re.sticky) { for (let i = 0; i <= s.length; i++) { re.lastIndex = i; const m = re.exec(s); out.push(m ? m[0] : null); } return out; }
  if (re.global) { re.lastIndex = 0; let m; while ((m = re.exec(s))) { out.push([m.index, m[0]]); if (m[0] === "") re.lastIndex++; } return out; }
  return re.test(s);
}

test("each portable form matches exactly what the JS regex matches (no i flag needed, except for backreferences)", () => {
  const j = JSON.parse(RULES_JSON);
  assert.ok(CORPUS.length > 1500, `corpus ${CORPUS.length}`);
  for (const [name, p] of Object.entries(j.patterns)) {
    const orig = PATTERNS[name];
    assert.equal(p.js, orig.source); assert.equal(p.flags, orig.flags);
    const flags = /\\[1-9]/.test(p.portable) ? p.flags : withoutI(p.flags);
    const port = new RegExp(p.portable, flags);
    assert.doesNotMatch(p.portable.replace("[\\d\\D]", ""), /\\[swdSWDu]/, `${name}: the portable form still uses \\s \\w \\d or \\u`);
    for (const s of CORPUS) assert.deepEqual(allMatches(port, s), allMatches(new RegExp(orig.source, orig.flags), s), `${name} differs on ${JSON.stringify(s.slice(0, 80))}`);
  }
});

test("the RE2 equivalents (for the 4 patterns RE2 cannot read) give the JS answer", () => {
  const j = JSON.parse(RULES_JSON);
  assert.deepEqual(Object.entries(j.patterns).filter(([, p]) => !p.re2).map(([n]) => n).sort(), ["jwtSegment", "metadataLiteral", "sqliTautology", "urlStart"]);
  // sqliTautology: every quote is a candidate start, anchored; groups compared as the check says
  const t = new RegExp(j.patterns.sqliTautology.re2Portable, "y");
  assert.doesNotMatch(j.patterns.sqliTautology.re2Portable, /\(\?[=!<]|\\[1-9]/);
  const taut = (s) => {
    for (let i = s.indexOf("'"); i >= 0; i = s.indexOf("'", i + 1)) {
      t.lastIndex = i; const m = t.exec(s);
      if (m && m[1] === m[3] && m[5].toLowerCase() === m[2].toLowerCase() && !/[0-9A-Za-z_]/.test(s[i + m[0].length] ?? "") && !/[0-9A-Za-z_]/.test(s[t.lastIndex - m[0].length + m[0].indexOf(m[2]) + m[2].length] ?? "")) return true;
    }
    return false;
  };
  // the char right after group 2 is group 3 or whitespace or '=' by construction; the check that matters is group 5's end
  const lit = new RegExp(j.patterns.metadataLiteral.re2Portable, "");
  const us = new RegExp(j.patterns.urlStart.re2Portable, "g");
  for (const s of CORPUS) {
    assert.equal(taut(s), PATTERNS.sqliTautology.test(s), `sqliTautology on ${JSON.stringify(s.slice(0, 80))}`);
    assert.equal(lit.test(s), PATTERNS.metadataLiteral.test(s), `metadataLiteral on ${JSON.stringify(s.slice(0, 80))}`);
    assert.deepEqual(allMatches(us, s), allMatches(new RegExp(PATTERNS.urlStart.source, PATTERNS.urlStart.flags), s), `urlStart on ${JSON.stringify(s.slice(0, 80))}`);
  }
  for (const p of [j.patterns.metadataLiteral.re2Portable, j.patterns.urlStart.re2Portable]) assert.doesNotMatch(p, /\(\?[=!<]|\\[1-9]/);
});

test("constants.hostIgnored covers every code point this Node's URL parser drops from a host (a port strips the same set)", () => {
  const { CONSTANTS, requestContext: rc, matchRules: mr } = RULES_MOD;
  const inSet = (cp) => CONSTANTS.hostIgnored.some(([a, b]) => cp >= a && cp <= b);
  const missing = [];
  for (let cp = 0x80; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    let h = null; try { h = new URL("http://a" + String.fromCodePoint(cp) + "b/").hostname; } catch { /* rejected */ }
    if (h === "ab" && !inSet(cp)) missing.push(cp.toString(16));
  }
  assert.deepEqual(missing, [], "add these to HOST_IGNORED in rules.js");
  // and every one of them, inside a metadata host, is read as that host on this Node (blocked)
  for (const [a, b] of CONSTANTS.hostIgnored) for (let cp = a; cp <= b; cp++) {
    const c = String.fromCodePoint(cp);
    for (const u of [`http://169.254.1.1${c}/`, `http://instance-data${c}/`, `http://169.${c}254.169.254/`]) {
      const ctx = rc({ method: "GET", url: "/f?u=" + encodeURIComponent(u), headers: {} }, { inspectBody: true });
      assert.equal(mr(ctx)?.id, "ssrf.metadata-host", `U+${cp.toString(16)} in ${JSON.stringify(u)}`);
    }
  }
});
