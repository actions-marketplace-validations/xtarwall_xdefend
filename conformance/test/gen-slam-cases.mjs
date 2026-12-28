// Writes conformance/slam-cases.json: the SLAM answers every XDefend port with a console reporter must give, recorded
// from the JavaScript guard itself (guard.js is the oracle; under a test/ folder so xdefend-check's wiring scan of this repo does not count it as the library mounting a guard): slamPath on tricky inputs, and full decisions of a
// trap.slam guard after a verified answer (handed straight to the guard through a fake reporter's attach sink: the
// signature checks are the console plug-in's job and are tested there).
//
//   node conformance/test/gen-slam-cases.mjs           # rewrite the file
//   node conformance/test/gen-slam-cases.mjs --check   # exit 1 when the guard's answers and the file differ
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { createLiveGuard, slamPath } from "../../guard.js";

const ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
const ID2 = "7a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d";
const PATHS = ["/admin", "/Admin/", "/a/../admin", "/a/..;/admin", "/admin;jsessionid=1", "//admin", "/admin//x",
  "\\admin", "/%2e%2e/admin", "/adm%69n", "/admin%2Fx", "/", "//", "/.", "/..", "/./", "", "admin", "/a*", "/a?x=1",
  "/a#f", "/a b", "/a\tb", "/" + "x".repeat(255), "/" + "x".repeat(256), "/caf%C3%A9", "/%zz", "/a/./b/../c", "/A/B",
  // where JS toLowerCase differs from a plain per-code-point lowercase (Go's strings.ToLower): U+0130 becomes "i" +
  // U+0307, and Final_Sigma (Σ after a cased letter and before none, case-ignorable characters skipped) becomes ς;
  // the Kelvin sign U+212A already agrees. Only Unicode's stable special casing is listed: code points newer than a
  // runtime's Unicode tables differ between Node versions themselves, so they cannot be pinned here.
  "/adm%C4%B0n", "/%C4%B0", "/ADM%C4%B0N", "/x%CE%A3", "/%CE%A3", "/X%CE%A3", "/x%CE%A3y", "/x%CE%A3%CE%A3",
  "/x%CE%A3.", "/x%CE%A3.y", "/x%CE%A3'", "/x.%CE%A3", "/x%CC%81%CE%A3", "/1%CE%A3", "/x%CE%A3/y", "/x%CE%A31",
  "/%CE%91%CE%A3%CE%91%CE%A3", "/%E2%84%AAey",
  // XD031: whitespace exactly as JS \s reads it (U+FEFF and \v are whitespace; U+0085 and U+001C..U+001F are not), and
  // the length cap in UTF-16 units (an astral character counts 2): 127 astral + "/" + "x" = 256 units, + "xx" = 257
  "/a\uFEFFb", "/a\u000Bb", "/a\u00A0b", "/a\u3000b", "/a\u0085b", "/a\u001Cb", "/a\u001Fb",
  "/" + "\u{1F600}".repeat(127) + "x", "/" + "\u{1F600}".repeat(127) + "xx", "/a/..;/../b", "/a/;/../b",
  // W11C 17: an encoded ';' (once and twice) is not a ;params cut
  "/admin%3B%2Fx", "/admin%253B%2Fx"];

const slamPathCases = [];
for (const p of PATHS) for (const cs of [false, true]) slamPathCases.push({ input: p, caseSensitive: cs, expect: slamPath(p, cs) });

// [id, slams, request {method, url}, options]
const M = [{ ruleId: "money.negative-amount", method: "POST" }], UL = { failClosedUnknownLength: true };
const D = [
  ["exact-get", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }],
  ["head-is-get", [{ path: "/admin", method: "GET" }], { method: "HEAD", url: "/admin" }],
  ["head-slam-is-get", [{ path: "/admin", method: "HEAD" }], { method: "GET", url: "/admin" }],
  ["other-method", [{ path: "/admin", method: "GET" }], { method: "POST", url: "/admin" }],
  ["post-slam", [{ path: "/api/x", method: "POST" }], { method: "POST", url: "/api/x?y=1" }],
  ["below-path", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin/users" }],
  ["above-path", [{ path: "/admin/users", method: "GET" }], { method: "GET", url: "/admin" }],
  ["case-insensitive", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/ADMIN" }],
  ["case-sensitive", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/ADMIN" }, { caseSensitivePaths: true }],
  ["trailing-slash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin/" }],
  ["double-slash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "//admin" }],
  ["dot-segments", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/x/../admin" }],
  ["param-dots", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/x/..;/admin" }],
  ["params", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin;a=b" }],
  // XD035: ';params' cut from the RAW path before decoding (a servlet container routes '/admin;%2Fx' to /admin)
  ["raw-params-encoded-slash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin;%2Fx" }],
  ["raw-params-literal-dots", [{ path: "/api/admin", method: "GET" }], { method: "GET", url: "/api/x/..%3B/../../admin;%2Fx" }],
  ["raw-params-literal-encoded-dots", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/a%3Bb%2F..%2Fadmin;%2Fx" }],
  // W11C 17: an ENCODED ';' (once, then twice) is a path character, not a ;params cut: every port reads it as the oracle does
  ["raw-params-encoded-semicolon", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin%3B%2Fx" }],
  ["raw-params-double-encoded-semicolon", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin%253B%2Fx" }],
  ["backslash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/x\\..\\admin" }],
  ["encoded", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/%61dmin" }],
  ["encoded-dots", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/x/%2e%2e/admin" }],
  ["query-ignored", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin?x=1" }],
  ["no-method-refused", [{ path: "/admin" }], { method: "GET", url: "/admin" }],
  ["lower-method-refused", [{ path: "/admin", method: "get" }], { method: "GET", url: "/admin" }],
  ["root-refused", [{ path: "/", method: "GET" }], { method: "GET", url: "/" }],
  ["wildcard-refused", [{ path: "/adm*", method: "GET" }], { method: "GET", url: "/admin" }],
  ["bad-id-refused", [{ id: "not-a-uuid", path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }],
  ["zero-seconds-refused", [{ seconds: 0, path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }],
  ["unknown-rule-refused", [{ ruleId: "no.such-rule", path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }],
  ["rule-slam-observe", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/.env" }],
  ["rule-slam-other-path", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/ok" }],
  ["no-slam-observe", [], { method: "GET", url: "/.env" }],
  ["second-entry", [{ path: "/a1", method: "GET" }, { id: ID2, path: "/a2", method: "DELETE" }], { method: "DELETE", url: "/a2" }],
  ["slam-off", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }, { slam: false }],
  ["dotted-i-request", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/adm%C4%B0n" }],
  ["dotted-i-slam", [{ path: "/adm%C4%B0n", method: "GET" }], { method: "GET", url: "/admin" }],
  ["dotted-i-slam-same", [{ path: "/adm%C4%B0n", method: "GET" }], { method: "GET", url: "/ADM%C4%B0N" }],
  ["dotted-i-slam-combining", [{ path: "/adm%C4%B0n", method: "GET" }], { method: "GET", url: "/admi%CC%87n" }],
  ["final-sigma-slam", [{ path: "/x%CE%A3", method: "GET" }], { method: "GET", url: "/x%CF%82" }],
  ["final-sigma-not-medial", [{ path: "/x%CE%A3", method: "GET" }], { method: "GET", url: "/x%CF%83" }],
  ["medial-sigma-slam", [{ path: "/x%CE%A3y", method: "GET" }], { method: "GET", url: "/X%CF%83Y" }],
  ["medial-sigma-not-final", [{ path: "/x%CE%A3y", method: "GET" }], { method: "GET", url: "/x%CF%82y" }],
  ["sigma-alone", [{ path: "/%CF%83", method: "GET" }], { method: "GET", url: "/%CE%A3" }],
  ["kelvin-sign", [{ path: "/key", method: "GET" }], { method: "GET", url: "/%E2%84%AAEY" }],
  ["allow-block-false", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/admin" }, { allowBlock: false }],
  // XD031: any plausible reading denies: ';params' kept while dots resolve ('/a/..;/../b' is '/a/b' to an app that
  // never treats ';' specially, '/b' to Tomcat)
  ["params-kept-dots", [{ path: "/a/b", method: "GET" }], { method: "GET", url: "/a/..;/../b" }],
  ["params-stripped-dots", [{ path: "/b", method: "GET" }], { method: "GET", url: "/a/..;/../b" }],
  ["empty-param-dots", [{ path: "/a/b", method: "GET" }], { method: "GET", url: "/a/;/../b" }],
  ["empty-param-dots-stripped", [{ path: "/b", method: "GET" }], { method: "GET", url: "/a/;/../b" }],
  ["params-kept-other", [{ path: "/c", method: "GET" }], { method: "GET", url: "/a/..;/../b" }],
  ["params-kept-trailing", [{ path: "/a/b", method: "GET" }], { method: "GET", url: "/a/x;y/../b;z" }],
  // XD031: never matched on a cut path: a raw '#' or a raw path past the path cap is refused while any slam is active
  ["hash-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/x#/../admin" }],
  ["hash-in-query-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/ok?a=#b" }],
  ["hash-rule-slam-only", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/ok#x" }],
  ["hash-no-slam", [], { method: "GET", url: "/ok#x" }],
  ["long-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/" + "x/".repeat(2047) + "../".repeat(2048) + "admin" }],
  ["long-other-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/" + "y".repeat(4096) }],
  ["at-cap-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/" + "y".repeat(4095) }],
  ["long-query-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/ok?" + "q".repeat(9000) }],
  ["long-no-slam", [], { method: "GET", url: "/" + "y".repeat(4096) }],
  ["long-absolute-with-slam", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http://h.example/" + "y".repeat(4096) }],
  ["long-repeated-slash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/".repeat(4097) + "admin" }],
  // XD031: an entry's method holds for its rule too; an entry with a path and a rule denies only when all three match
  ["rule-slam-other-method", [{ ruleId: "probe.secret-file", method: "POST" }], { method: "GET", url: "/.env" }],
  ["rule-slam-head", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "HEAD", url: "/.env" }],
  ["path-rule-all-match", [{ path: "/.env", ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/.env" }],
  ["path-rule-rule-misses", [{ path: "/admin", ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/admin" }],
  ["path-rule-path-misses", [{ path: "/admin", ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/.env" }],
  ["path-rule-method-misses", [{ path: "/.env", ruleId: "probe.secret-file", method: "POST" }], { method: "GET", url: "/.env" }],
  ["path-rule-reading", [{ path: "/a/.env", ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/a/x;/../.env" }],
  // XD031: the deny compares every fold (JS toLowerCase, per-character lower, per-character upper-then-lower)
  ["fold-long-s", [{ path: "/s", method: "GET" }], { method: "GET", url: "/%C5%BF" }],
  ["fold-long-s-slam", [{ path: "/%C5%BF", method: "GET" }], { method: "GET", url: "/S" }],
  ["fold-final-sigma-request", [{ path: "/x%CF%83", method: "GET" }], { method: "GET", url: "/x%CF%82" }],
  ["fold-theta", [{ path: "/%CE%B8", method: "GET" }], { method: "GET", url: "/%CF%91" }],
  ["fold-dotless-i", [{ path: "/admin", method: "GET" }], { method: "GET", url: "/adm%C4%B1n" }],
  ["fold-sharp-s-not-ss", [{ path: "/stra%C3%9Fe", method: "GET" }], { method: "GET", url: "/STRASSE" }],
  ["fold-sharp-s-capital", [{ path: "/stra%C3%9Fe", method: "GET" }], { method: "GET", url: "/STRA%E1%BA%9EE" }],
  ["fold-case-sensitive", [{ path: "/%C5%BF", method: "GET" }], { method: "GET", url: "/s" }, { caseSensitivePaths: true }],
  // XD031 fix round 4 (HIGH): a slammed body-reading rule refuses a body it could not read (unscanned: JS info.unscanned,
  // a Go / Python adapter's uninspectable or unscanned body) in observe mode EVEN WHEN another rule matched observe-only:
  // 403, the matched rule kept
  ["body-unscanned-other-rule", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/.env", unscanned: true }, { strictUploads: true }],
  ["body-unscanned-no-rule", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/upload", unscanned: true }, { strictUploads: true }],
  ["body-unscanned-other-slam", [{ ruleId: "probe.scanner-ua", method: "POST" }], { method: "POST", url: "/.env", unscanned: true }, { strictUploads: true }],
  ["body-unscanned-no-slam", [], { method: "POST", url: "/.env", unscanned: true }, { strictUploads: true }],
  ["body-unscanned-other-method", [{ ruleId: "money.negative-amount", method: "PUT" }], { method: "POST", url: "/.env", unscanned: true }, { strictUploads: true }],
  // XD031 fix round 2: a body cut at maxBody (16384 UTF-16 units) under a slammed body-reading rule is refused in any
  // mode, strictUploads or not (rule body.unscanned, or the other rule that matched)
  ["body-cut-slam", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/pay", body: "a".repeat(16384) + '{"amount":-5}' }],
  ["body-cut-object-slam", [{ ruleId: "ssrf.metadata-host", method: "POST" }], { method: "POST", url: "/pay", body: { note: "a".repeat(16384), amount: -5 } }],
  ["body-cut-other-rule", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/.env", body: "a".repeat(16385) }],
  ["body-at-cap-slam", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/pay", body: "a".repeat(16384) }],
  ["body-cut-no-slam", [], { method: "POST", url: "/pay", body: "a".repeat(16384) + '{"amount":-5}' }],
  ["body-cut-other-slam", [{ ruleId: "probe.secret-file", method: "POST" }], { method: "POST", url: "/pay", body: "a".repeat(16385) }],
  // XD031 fix round 1: a slammed RULE never reads a cut query: a raw query past queryMax (8192) is refused
  ["long-query-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/ok?" + "q".repeat(8193) }],
  ["at-cap-query-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "/ok?" + "q".repeat(8192) }],
  ["long-query-rule-slam-other-method", [{ ruleId: "probe.secret-file", method: "POST" }], { method: "GET", url: "/ok?" + "q".repeat(8193) }],
  ["long-query-absolute-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "http://h.example/ok?" + "q".repeat(8193) }],
  // XD031 fix round 3: an absolute-form target read two ways is refused while a path slam is active
  ["abs-empty-authority", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http:///admin" }],
  ["abs-empty-authority-backslash", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http://\\admin" }],
  ["abs-backslash-authority", [{ path: "/x", method: "GET" }], { method: "GET", url: "http://h.example\\admin/x" }],
  ["abs-agree", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http://h.example/ok" }],
  ["abs-agree-encoded", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http://h.example/a%20b?x=1" }],
  ["abs-dots-match", [{ path: "/admin", method: "GET" }], { method: "GET", url: "http://h.example/x/../admin" }],
  ["abs-empty-authority-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "http:///ok" }],
  ["abs-empty-authority-no-slam", [], { method: "GET", url: "http:///admin" }],
  // XD031C: a slammed RULE refuses a split absolute-form target too (abs-empty-authority-rule-slam above: 403)
  ["abs-backslash-authority-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "http://h.example\\a/ok" }],
  ["abs-agree-rule-slam", [{ ruleId: "probe.secret-file", method: "GET" }], { method: "GET", url: "http://h.example/ok" }],
  // XD031C: a parsed body the guard cannot write as JSON text (a cycle; nesting 20000 deep) counts as unread: a slammed
  // body-reading rule refuses it (request.bodyShape builds the body: JSON cannot hold it)
  ["body-cycle-slam", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/pay", bodyShape: "cycle" }],
  ["body-cycle-ssrf-slam", [{ ruleId: "ssrf.metadata-host", method: "POST" }], { method: "POST", url: "/pay", bodyShape: "cycle" }],
  ["body-cycle-no-slam", [], { method: "POST", url: "/pay", bodyShape: "cycle" }],
  ["body-cycle-other-slam", [{ ruleId: "probe.secret-file", method: "POST" }], { method: "POST", url: "/pay", bodyShape: "cycle" }],
  ["body-deep-slam", [{ ruleId: "money.negative-amount", method: "POST" }], { method: "POST", url: "/pay", bodyShape: "deep" }],
  ["body-deep-ssrf-slam", [{ ruleId: "ssrf.metadata-host", method: "POST" }], { method: "POST", url: "/pay", bodyShape: "deep" }],
  // W11D-2 (0.1.10 item 21): failClosedUnknownLength (default off). request.headers are added to the request's headers.
  // With it on, under a slammed body-reading rule, a body with no Content-Length (a Transfer-Encoding header, or a
  // non-empty body with neither header) is unread: 403 body.unscanned. Off, or a Content-Length, or no body: as before
  ...[
    ["ul-chunked-slam", M, { headers: { "transfer-encoding": "chunked" }, body: '{"amount":5}' }, UL],
    ["ul-chunked-flag-off", M, { headers: { "transfer-encoding": "chunked" }, body: '{"amount":5}' }],
    ["ul-chunked-no-body-slam", M, { headers: { "transfer-encoding": "chunked" } }, UL],
    ["ul-content-length-slam", M, { headers: { "content-length": "12" }, body: '{"amount":5}' }, UL],
    ["ul-no-length-text-slam", M, { body: '{"amount":5}' }, UL],
    ["ul-no-length-object-slam", M, { body: { amount: 5 } }, UL],
    ["ul-no-length-object-ssrf-slam", [{ ruleId: "ssrf.metadata-host", method: "POST" }], { body: { amount: 5 } }, UL],
    ["ul-no-body-slam", M, {}, UL],
    ["ul-empty-object-slam", M, { body: {} }, UL],
    ["ul-empty-text-slam", M, { body: "" }, UL],
    ["ul-chunked-no-slam", [], { headers: { "transfer-encoding": "chunked" }, body: '{"amount":5}' }, UL],
    ["ul-chunked-other-slam", [{ ruleId: "probe.secret-file", method: "POST" }], { headers: { "transfer-encoding": "chunked" }, body: '{"amount":5}' }, UL],
    ["ul-chunked-other-method", [{ ruleId: "money.negative-amount", method: "PUT" }], { headers: { "transfer-encoding": "chunked" }, body: '{"amount":5}' }, UL],
    // W11D-3 (AUTO-SEC-W11D2 1): Transfer-Encoding wins over Content-Length (RFC 9112); a Content-Length counts only as
    // ASCII digits (space / tab around it allowed); anything else is an unknown length, with or without a body
    ["ul-te-and-cl-slam", M, { headers: { "transfer-encoding": "chunked", "content-length": "12" }, body: '{"amount":5}' }, UL],
    ["ul-te-and-cl-flag-off", M, { headers: { "transfer-encoding": "chunked", "content-length": "12" }, body: '{"amount":5}' }],
    ["ul-cl-letters-slam", M, { headers: { "content-length": "abc" }, body: '{"amount":5}' }, UL],
    ["ul-cl-negative-slam", M, { headers: { "content-length": "-12" }, body: '{"amount":5}' }, UL],
    ["ul-cl-plus-slam", M, { headers: { "content-length": "+12" }, body: '{"amount":5}' }, UL],
    ["ul-cl-list-slam", M, { headers: { "content-length": "12, 12" }, body: '{"amount":5}' }, UL],
    ["ul-cl-non-ascii-digits-slam", M, { headers: { "content-length": "\u0661\u0662" }, body: '{"amount":5}' }, UL],
    ["ul-cl-newline-slam", M, { headers: { "content-length": "12\n" }, body: '{"amount":5}' }, UL],
    ["ul-cl-letters-no-body-slam", M, { headers: { "content-length": "abc" } }, UL],
    ["ul-cl-letters-flag-off", M, { headers: { "content-length": "abc" }, body: '{"amount":5}' }],
    ["ul-cl-ows-slam", M, { headers: { "content-length": " 12\t" }, body: '{"amount":5}' }, UL],
    ["ul-cl-zero-slam", M, { headers: { "content-length": "0" }, body: '{"amount":5}' }, UL],
    ["ul-cl-huge-slam", M, { headers: { "content-length": "99999999999999999999999" }, body: '{"amount":5}' }, UL],
  ].map(([id, sl, r, o]) => [id, sl, { method: "POST", url: "/pay", ...r }, o]),
];

/** request.bodyShape: "cycle" = { amount: 5, self: <itself> }; "deep" = { a: { a: ... { amount: -5 } } }, 20000 levels */
export function bodyOfShape(shape) {
  if (shape === "cycle") { const o = { amount: 5 }; o.self = o; return o; }
  let o = { amount: -5 };
  for (let i = 0; i < 20000; i++) o = { a: o };
  return o;
}

async function decide(slams, req, opt = {}) {
  let sink = null;
  const reporter = { attach(s) { sink = s; }, event() {}, tick() {}, pull() {}, drain: async () => {} };
  const trap = opt.slam === false ? {} : { slam: true, ...(opt.caseSensitivePaths ? { caseSensitivePaths: true } : {}) };
  const g = createLiveGuard({ reporter, trap, hints: false, rateLimit: false, allowBlock: opt.allowBlock !== false, strictUploads: opt.strictUploads === true, ...(opt.failClosedUnknownLength ? { failClosedUnknownLength: true } : {}) });
  sink.apply({ slam: slams.map((s) => ({ id: ID, seconds: 3600, ...s })) });
  const info = { method: req.method, url: req.url, headers: { "user-agent": "slam-conformance/1", ...(req.headers || {}) }, ip: "203.0.113.9" };
  if (req.body !== undefined) info.body = req.body;
  if (req.bodyShape) info.body = bodyOfShape(req.bodyShape);
  if (req.unscanned) info.unscanned = true;
  const d = await g.decide(info);
  return { status: d.respond ? d.respond.status : 200, rule: d.rule };
}

export async function generate() {
  const decisions = [];
  for (const [id, slams, request, options = {}] of D) {
    decisions.push({ id, options, slams: slams.map((s) => ({ id: ID, seconds: 3600, ...s })), request, expect: await decide(slams, request, options) });
  }
  return { format: "xdefend-slam-conformance", formatVersion: 1,
    defaults: { mode: "observe", hints: false, rateLimit: false, ip: "203.0.113.9", note: "a fresh guard per decision case with trap.slam on (unless options.slam is false) and a reporter; the case's slams go to the guard as ONE verified console answer { slam: [...] }; expect.status is 200 when the request goes through; options.caseSensitivePaths / options.allowBlock / options.strictUploads / options.failClosedUnknownLength as named (a Transfer-Encoding header = unknown length, even with a Content-Length; a Content-Length counts only as ASCII digits 0-9 with optional space / tab around them, anything else = unknown); request.headers (when present) are added to the request's headers (lower-case names); request.body is the body handed to decide (a string = raw text, an object = a parsed body; maxBody 16384); request.bodyShape = a parsed body JSON cannot hold, built by the runner (cycle = { amount: 5, self: <the same object> }; deep = { a: { a: ... { amount: -5 } } } nested 20000 levels); request.unscanned = a body the adapter could not read (JS info.unscanned, a Go / Python adapter's uninspectable or unscanned body)" },
    slamPath: slamPathCases, decisions };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = new URL("../slam-cases.json", import.meta.url);
  const text = JSON.stringify(await generate(), null, 1) + "\n";
  if (process.argv.includes("--check")) {
    if (readFileSync(file, "utf8") !== text) { console.error("conformance/slam-cases.json is out of date: run node conformance/test/gen-slam-cases.mjs"); process.exit(1); }
  } else { writeFileSync(file, text); console.log("wrote conformance/slam-cases.json"); }
}
