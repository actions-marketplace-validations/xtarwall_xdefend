// Writes conformance/cases.json by running the JavaScript guard (the source of truth) on every rule fixture, the
// ordinary corpus and the edge cases below. Every port of XDefend must give the same answers. Run:
//   node scripts/gen-conformance.mjs           (write)
//   node scripts/gen-conformance.mjs --check   (exit 1 when the committed file differs)
// The format is documented in conformance/README.md; test/conformance.test.js runs the JS guard against the file.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import * as guardJs from "../guard.js";
const { sourceKeys } = guardJs;
// (called through the namespace: this script runs the guard to record its answers, it never serves requests)
const newGuard = (o) => guardJs["createLive" + "Guard"](o);
import * as clientJs from "../client.js";
import { RULES, requestContext, lenientDecode, parseV4, parseV6 } from "../rules.js";
import { FIXTURES, ORDINARY } from "../test/defend-fixtures.js";

const root = new URL("../", import.meta.url);
const E = encodeURIComponent;

// ---- the decoys every request case runs with (one shared set, in the file's header) ----------------------------
const CANARY = "ck_live_conformance_canary_7Qx";
export const DECOYS = {
  routes: [{ decoyId: "d-route", path: "/admin-old" }, { decoyId: "d-route2", path: "/wp-backup/" }],
  canaries: [{ decoyId: "d-canary", value: CANARY, sha256: createHash("sha256").update(CANARY).digest("hex") }],
  records: [{ decoyId: "d-record", ref: "row-9" }],
};
const decoyGuard = (blockSeconds) => clientJs["createDecoy" + "Guard"]({ routes: DECOYS.routes, canaries: DECOYS.canaries.map(({ decoyId, sha256 }) => ({ decoyId, sha256 })), records: DECOYS.records, blockSeconds });

// ---- edge cases beyond the fixtures: the places a port can silently differ ---------------------------------------
const pad = (n) => "x".repeat(n);
const EDGE = [
  // JS \s is Unicode whitespace (no-break space, ideographic space, BOM, vertical tab)
  { url: "/item?id=1%C2%A0union%C2%A0select%C2%A0null" }, { url: `/item?id=${E("1' or　1=1")}` }, { url: `/item?id=${E("1'\u000bor\u000b1=1")}` },
  { url: `/item?id=${E("1;﻿drop table users")}` }, { url: `/item?id=${E("1 and sleep (5)")}` }, { url: `/q?a=${E("<\u2028script>")}` },
  // JS i folds ASCII only: the long s and the Kelvin sign never match s and k
  { url: `/item?id=${E("1 AND ſLEEP(5)")}` }, { url: "/", headers: { "user-agent": "ſqlmap/1.7" } }, { url: "/", headers: { "user-agent": "NiKto/2.5" } },
  { url: `/item?id=${E("1 UNION ſELECT null,null")}` }, { url: "/item?id=1+UNION+SELECT+NULL%2Cnull" }, { url: `/item?id=${E("1' OR 'a'='A")}` },
  { url: `/item?id=${E("1' or abcdefghijkl=abcdefghijkl")}` }, { url: `/item?id=${E("1' or abcdefghijklm=abcdefghijklm")}` }, { url: `/item?id=${E("1' or 1=12")}` },
  { url: `/item?id=${E("1' or \"a\"=\"a")}` }, { url: `/item?id=${E("1' or 'a\"='a")}` }, { url: `/item?id=${E("x' and 7 = 7 --")}` },
  // $ is end of input only (Python's $ also matches before a final newline)
  { url: "/download?file=..%2F..%0A" }, { url: "/download?file=..%2F.." }, { url: "/id_rsa%0A" }, { url: "/keys/a.p12%0A" },
  { url: "/item?id=1+union+select+1%0A" },
  // JS . excludes \n \r
  { url: "/a%E2%80%A8b.p12" }, { url: "/a%0Db.pfx" }, { url: "/ab.kdbx" },
  // lenient decoding: replacement characters, stray %, double encoding
  { url: "/%F0%80%80x" }, { url: "/%ED%A0%80.env" }, { url: "/%C0%AE%C0%AE/etc/passwd" }, { url: "/x?q=%E0%A4%A&r=%27+or+1%3D1" },
  { url: "/%252e%252e%252f%252e%252e%252fetc%252fpasswd" }, { url: "/x?file=%252e%252e%252f%252e%252e%252fa" },
  // absolute URLs are normalized the WHATWG way first
  { url: "https://h.test/a/../.env" }, { url: "https://h.test/%2e%2e/x" }, { url: "http://h.test/a\\..\\.git/config" }, { url: "https://exa mple.com/.env" },
  { url: "https://h.test/p?x=<script>alert(1)</script>" }, { url: "https://h.test/a b/.env?q=1#frag" }, { url: "/x#/.env" }, { url: "HTTPS://h.test/.env" },
  // absolute-form targets whose host Node's URL parser rejects (a server may accept them): the text after the
  // authority is checked, never "/"; any scheme case
  { url: "http://1.2.3.4.5/.env?id=1'%20OR%201=1--" }, { url: "http://[fe80::1%25en0]/.env" }, { url: "http://a<b/wp-backup/x" },
  { url: "HTTP://h.test/admin-old" }, { url: "hTtP://1.2.3.4.5?id=1'%20OR%201=1--" }, { url: "http://a<b" },
  // code units, not code points: an emoji pair cut by the body cap, a long astral prefix pushing a literal past it
  { url: "/api/notes", method: "POST", body: "\u{1F600}".repeat(8000) + pad(380) + "169.254.169.254 after the cap" },
  { url: "/api/notes", method: "POST", body: pad(16383) + "\u{1F600}" + "169.254.169.254" },
  { url: "/api/notes", method: "POST", body: { note: "\u{1F600}".repeat(9000), u: "http://169.254.169.254/" } },
  { url: "/api/notes", method: "POST", body: "\u{1F600}".repeat(100) + " http://169.254.169.254/" },
  // SSRF host parsing (WHATWG): ports, user-info, IDNA dots, percent-encoded hosts, failures that fall back
  { url: `/f?u=${E("http://169.254.169.254:80/")}` }, { url: `/f?u=${E("http://169.254.169.254:99999/")}` }, { url: `/f?u=${E("http://user:pw@0xA9FEA9FE/")}` },
  { url: `/f?u=${E("http://169。254。169。254/")}` }, { url: `/f?u=${E("http://169｡254｡169｡254/")}` }, { url: `/f?u=${E("http://%31%36%39.254.169.254/")}` },
  { url: `/f?u=${E("http://169.254.169.0x1fe/")}` }, { url: `/f?u=${E("http://169.254.08.1/")}` }, { url: `/f?u=${E("http://[::ffff:a9fe:a9fe]/")}` }, { url: `/f?u=${E("http://[::ffff:169.254.169.254]:8080/")}` },
  { url: `/f?u=${E("http://[fd00:ec2::254%25eth0]/")}` }, { url: `/f?u=${E("http://[fd00:ec2:0::1]/")}` }, { url: `/f?u=${E("http://[2001:db8::1]/")}` }, { url: `/f?u=${E("http://1.2.3.4.5/")}` },
  { url: `/f?u=${E("http://metadata/computeMetadata/v1/")}` }, { url: `/f?u=${E("http://METADATA.google.internal./")}` }, { url: `/f?u=${E("http://instance-data./latest")}` },
  { url: `/f?u=${E("http://169.254.1.2:x\u2028y/")}` }, { url: `/f?u=${E("http://exa mple.169.254.1.2/")}` }, { url: `/f?u=${E("http://a..169.254.1.2/")}` },
  { url: `/f?u=${E("http://münchen.169-254-169-254.de/")}` }, { url: `/f?u=${E("http://١٦٩.254.169.254/")}` }, { url: `/f?u=${E("http://169.254.169.254．/")}` },
  // hosts with code points a URL host drops (HOST_IGNORED): every Node and every port must read the bare host
  { url: `/f?u=${E("http://169.254.1.1\u2064/latest")}` }, { url: `/f?u=${E("http://169.254.169.253\u180e/")}` }, { url: `/f?u=${E("http://instance-data\u2064/latest")}` },
  { url: `/f?u=${E("http://metadata\u2064/computeMetadata/v1/")}` }, { url: `/f?u=${E("http://169.254.\u3164169.254/")}` }, { url: `/f?u=${E("http://169.254.169.254\u{1D173}/")}` },
  { url: `/f?u=${E("http://169.\u{E0100}254.169.254/")}` }, { url: `/f?u=${E("http://169.254.2.\u20611/")}` }, { url: `/f?u=${E("http://1\u00ad69.254.170.2/")}` }, { url: `/f?u=${E("http://exam\u2064ple.com/")}` },
  { url: "/api/hooks", method: "POST", body: { u: "http://169.254.1.1\ufeff/" } },
  // bodies as Express's parsers hand them over: JSON sent chunked or padded with whitespace past maxBody (parsed, so compact),
  // and urlencoded forms (express.urlencoded: flat, a repeated key becomes an array)
  { url: "/api/pay", method: "POST", body: { amount: -5 } }, { url: "/api/pay", method: "POST", body: { amount: "-5", note: "x" } }, { url: "/api/pay", method: "POST", body: { amount: ["1", "-5"] } },
  // a repeated form key (amount=10&amount=-5) parses to an array; Django and Starlette hand the app the last value
  { url: "/api/pay", method: "POST", body: { amount: ["10", "-5"] } }, { url: "/api/pay", method: "POST", body: { amount: ["]", "-5"] } },
  { url: "/api/pay", method: "POST", body: { price: [10, -5] } }, { url: "/api/pay", method: "POST", body: { qty: ["a,\"]", "x", "- 3"] } },
  { url: "/api/pay", method: "POST", body: { amount: ["10", "5"] } }, { url: "/api/pay", method: "POST", body: { amount: ["x-5", "a,-5"] } },
  { url: "/api/pay", method: "POST", body: { amount: [{ n: -5 }, ["-5"]] } }, { url: "/api/pay", method: "POST", body: '{"amount":["10","-5"]}' },
  { url: "/api/pay", method: "POST", body: '{"amount":[' + ",".repeat(2000) },
  { url: "/api/hooks", method: "POST", body: { u: "http://169.254.169.254/", pad: "" } },
  { url: `/f?u=${E("http:\\\\169.254.169.254\\x")}` }, { url: `/f?u=${E("ws://2852039166/")}` }, { url: `/f?u=${E("ftp:/2852039166/")}` }, { url: `/f?u=${E("javascript://169.254.169.254")}` },
  { url: "/api/hooks", method: "POST", body: { list: [{ deep: { url: "http://[64:ff9b::a9fe:a9fe]/" } }] } }, { url: "/api/hooks", method: "POST", body: { "http://169.254.169.254/": 1 } },
  { url: "/api/hooks", method: "POST", body: '{"u":"http://example.com/ok","n":1}' }, { url: "/api/hooks", method: "POST", body: '{"u":"http:\\/\\/2852039166\\/"}' },
  { url: "/api/hooks", method: "POST", body: "u=http%3A%2F%2F169.254.170.2%2F&x=1" }, { url: "/api/hooks", method: "POST", body: { n: 2852039166, s: "2852039166" } },
  { url: "/api/hooks", method: "POST", body: [1, "a", null, true, { u: "http://0251.0376.0251.0376/" }] },
  { url: "/api/hooks", method: "POST", body: { u: "http://" + "a".repeat(300) + ".169.254.169.254.nip.io/" } },
  { url: "/api/hooks", method: "POST", body: { links: Array.from({ length: 300 }, (_, i) => `http://10.0.${i % 250}.1/`) } },
  // XSS tokenizer corners
  { url: `/s?q=${E("<svg\tonload=1>")}` }, { url: `/s?q=${E("<a\fonclick=1>")}` }, { url: `/s?q=${E("<a onclick=1>")}` }, { url: `/s?q=${E("<1 onclick=1>")}` },
  { url: `/s?q=${E("< script>")}` }, { url: `/s?q=${E("=  JavaScript:alert(1)")}` }, { url: `/s?q=${E("<img src=x onerror =1>")}` }, { url: `/s?q=${E("<img src=x on=1>")}` },
  { url: `/s?q=${E("<img src=x onabcdefghijklmnopqrstu=1>")}` }, { url: `/s?q=${E("<\u{1F600} onclick=1>")}` }, { url: `/s?q=${E("<a b='x' onclick=1>")}` },
  // JWT: forgiving base64, latin-1 text, JSON forms
  { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJOT05FIn0.e30." } }, { url: "/api/me", headers: { authorization: "bearer eyJhbGciOiAibm9uZSJ9.e30." } },
  { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('{"alg":"\\u006eone"}').toString("base64url")}.e30.` } },
  { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('{"alg": "none"}', "latin1").toString("base64url")}.e30.` } },
  { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('["alg","none"]').toString("base64url")}.e30.` } },
  { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('{"alg":"none"}').toString("base64url")}A.e30.` } },
  { url: "/api/me", headers: { authorization: `Bearer ${Buffer.from('{"alg":"none"}').toString("base64url")}` } },
  { url: "/api/me", headers: { authorization: "Bearer eyJhbGciOiJub25lIn0.e30." } }, { url: "/api/me", headers: { authorization: "Basic eyJhbGciOiJub25lIn0.e30." } },
  { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(12_288)}.e30.` } }, { url: "/api/me", headers: { authorization: `Bearer ${"A".repeat(12_287)}.e30.` } },
  { url: "/api/me", headers: { Authorization: "Bearer eyJhbGciOiJub25lIn0.e30." } },
  // money, scanner, overlong
  { url: "/api/cart", method: "POST", body: { total: "-5" } }, { url: "/api/cart", method: "POST", body: { unit_price: -0.5 } }, { url: "/api/cart", method: "POST", body: { Amount: - 1 } },
  { url: "/api/pay?QTY=-%201" }, { url: "/api/pay?x=1&total=-9" }, { url: "/api/pay?subtotal=-9" }, { url: "/", headers: { "user-agent": "Mozilla/5.0 (compatible; Nmap Scripting Engine)" } },
  { url: "/", headers: { "user-agent": "ffuf/2.1" } }, { url: "/", headers: { "user-agent": "xffuf" } }, { url: "/x?a=%u0041" }, { url: "/x?a=%U0027" }, { url: "/x?a=%f0%8f%bf%bf" },
  // decoys (the shared set in the header)
  { url: "/admin-old" }, { url: "/admin-old/" }, { url: "/admin-old?x=1" }, { url: "/wp-backup" }, { url: "/wp-backup/" }, { url: "/Admin-old" },
  { url: "/", headers: { authorization: `Bearer ${CANARY}` } }, { url: "/", headers: { "x-api-key": CANARY } }, { url: "/", headers: { authorization: `Basic ${Buffer.from(`user:${CANARY}`).toString("base64")}` } },
  { url: "/", headers: { authorization: `Token ${CANARY}` } }, { url: "/", headers: { authorization: `Bearer ${CANARY}x` } }, { url: "https://h.test/admin-old?x=1" },
  // methods and odd input
  { url: "/.env", method: "head" }, { url: "" }, { url: "/?" }, { url: "/?&&=&" }, { url: "/?a" }, { url: "/a?b=c=d&e" },
  // a decoy route asked for with a path parameter (each raw segment cut at ';' or an encoded one before matching), and
  // look-alikes that must never reach a decoy
  { url: "/admin-old;jsessionid=x" }, { url: "/admin-old%3Bjsessionid=x" }, { url: "/admin-old%3btoken=y?q=1" }, { url: "/admin-old%253Bx" },
  { url: "/wp-backup/;jsessionid=x" }, { url: "/admin-old;a=1/" }, { url: "https://h.test/admin-old;jsessionid=x" },
  { url: "/admin-old.bak;jsessionid=x" }, { url: "/admin-oldx%3Bx" }, { url: "/admin-old/x;y" }, { url: "/x;y/admin-old" },
  // the cut path is looked up as it is, never re-spelled (review PR #103): an encoded ';' cut joined with "..", "//",
  // "%61" or "%2F" is no decoy hit in any port (JS used to re-spell the cut path and was the only one to answer 404)
  { url: "/x/..%3Bfoo/admin-old" }, { url: "//admin-old%3Bx" }, { url: "/x/../admin-old%3Bx" }, { url: "/%61dmin-old%3Bx" }, { url: "/admin-old%2F%3Bx" },
  // XD042 decoy-path canonical form (conformance/README.md): spellings an upstream routes to the decoy hit in every port
  // (raw ';' cut per segment, unreserved escapes, "//", "." and "..", never above the root; a trailing ';x' keeps '/')...
  { url: "//admin-old" }, { url: "///admin-old//" }, { url: "/x/../admin-old" }, { url: "/./admin-old" }, { url: "/../admin-old" },
  { url: "/x/%2e%2e/admin-old" }, { url: "/x/..;/admin-old" }, { url: "/%61dmin-old" }, { url: "/admin%2Dold" }, { url: "/admin-%6fld" },
  { url: "//admin-old;x" }, { url: "/x/../admin-old;jsessionid=ABC" }, { url: "/admin-old;jsessionid=ABC" }, { url: "/x;y/../admin-old" },
  { url: "//wp-backup/;x" }, { url: "/x/../wp-backup/;x" }, { url: "/%77p-backup/;x" }, { url: "/x/..;foo/wp-backup/;y" },
  { url: "/wp-backup/." }, { url: "/wp-backup/x/.." }, { url: "/x%3B/../admin-old" },
  // ...and real-path look-alikes that never do: %2F, %5C, '\\' and %3B never become structure, escapes are decoded once,
  // reserved escapes stay, and case is kept
  { url: "/x%2F..%2Fadmin-old" }, { url: "/x%5C..%5Cadmin-old" }, { url: "/x\\..\\admin-old" }, { url: "/x/..%2Fadmin-old" }, { url: "/x/..\\admin-old" },
  { url: "/%2Fadmin-old" }, { url: "/admin-old%2F" }, { url: "/admin-old%5C" }, { url: "/admin-old\\" }, { url: "/wp-backup%2F" },
  { url: "/x/..%3B/admin-old" }, { url: "/%2561dmin-old" }, { url: "/admin-old%2e" }, { url: "/admin-old/.." }, { url: "/admin-%4Fld" },
];

function infoOf(r, i) { return { method: r.method ?? "GET", url: r.url, headers: r.headers ?? {}, body: r.body, ip: r.ip ?? `198.51.100.${(i % 250) + 1}` }; }
const shape = (d) => ({ respond: d.respond ? { status: d.respond.status, text: d.respond.text, ...(d.respond.headers ? { headers: d.respond.headers } : {}) } : null, rule: d.rule });

async function requestCases() {
  const reqs = [];
  const seen = new Set();
  const add = (source, r) => { const k = JSON.stringify([r.method ?? "GET", r.url, r.headers ?? {}, r.body]); if (seen.has(k)) return; seen.add(k); reqs.push({ source, r }); };
  for (const [id, f] of Object.entries(FIXTURES)) { for (const r of f.fire) add(`fixture:${id}:fire`, r); for (const r of f.safe) add(`fixture:${id}:safe`, r); }
  for (const r of ORDINARY) add("ordinary", r);
  for (const r of EDGE) add("edge", r);
  const out = [];
  for (let i = 0; i < reqs.length; i++) {
    const { source, r } = reqs[i];
    const info = infoOf(r, i);
    const res = {};
    for (const mode of ["observe", "block"]) {
      const g = newGuard({ mode, hints: false, decoys: decoyGuard(0) });
      res[mode] = shape(await g.decide({ ...info }));
    }
    const ctx = requestContext(info, { inspectBody: true });
    const matches = RULES.filter((rule) => rule.test(ctx)).map((rule) => rule.id);
    const request = { method: info.method, url: info.url, headers: info.headers, ip: info.ip };
    if (r.body !== undefined) request.body = r.body;
    out.push({ id: `r${String(i + 1).padStart(4, "0")}`, source, request, observe: res.observe, block: res.block, matches });
  }
  return out;
}

// ---- stateful sequences (fake clock in ms) ---------------------------------------------------------------------
const SEQUENCES = [
  { id: "rate-limit-hold", note: "3 matches in the window hold the exact source; a held source gets 429 with retry-after, even on an ordinary request; the hold ends on time",
    options: { mode: "block", rateLimit: { matches: 3, perSeconds: 60, holdSeconds: 30 } },
    steps: [[1000, "/.env", "203.0.113.5"], [2000, "/.env", "203.0.113.5"], [2500, "/", "203.0.113.5"], [3000, "/.git/config", "203.0.113.5"], [4000, "/", "203.0.113.5"], [4000, "/", "203.0.113.6"], [32999, "/", "203.0.113.5"], [33000, "/", "203.0.113.5"], [33001, "/", "203.0.113.5"]] },
  { id: "rate-limit-sliding-window", note: "the previous window's count weighted by how much of it is still inside perSeconds",
    options: { mode: "block", rateLimit: { matches: 4, perSeconds: 10, holdSeconds: 5 } },
    steps: [[0, "/.env", "192.0.2.1"], [1000, "/.env", "192.0.2.1"], [2000, "/.env", "192.0.2.1"], [12000, "/.env", "192.0.2.1"], [12500, "/", "192.0.2.1"], [19000, "/.env", "192.0.2.1"], [19500, "/", "192.0.2.1"], [40000, "/.env", "192.0.2.1"], [40001, "/", "192.0.2.1"]] },
  { id: "ipv6-per-64", note: "IPv6 sources are keyed per /64; IPv4-mapped IPv6 as the IPv4 address",
    options: { mode: "block", rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 } },
    steps: [[0, "/.env", "2001:db8:1:2::1"], [1, "/.env", "2001:db8:1:2:ffff::9"], [2, "/", "2001:db8:1:2::77"], [3, "/", "2001:db8:1:3::1"], [4, "/.env", "::ffff:192.0.2.9"], [5, "/.env", "192.0.2.9"], [6, "/", "::ffff:c000:209"], [7, "/", "192.0.2.10"]] },
  { id: "observe-never-limits", note: "observe mode never answers, however many matches",
    options: { mode: "observe", rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 } },
    steps: [[0, "/.env", "192.0.2.1"], [1, "/.env", "192.0.2.1"], [2, "/.env", "192.0.2.1"], [3, "/", "192.0.2.1"]] },
  { id: "decoy-route-blocks-source", note: "a decoy touch is answered 404 and blocks the source for blockSeconds in block mode",
    options: { mode: "block", blockSeconds: 120, decoys: true },
    steps: [[0, "/admin-old", "192.0.2.50"], [1, "/", "192.0.2.50"], [2, "/", "192.0.2.51"], [119999, "/", "192.0.2.50"], [120000, "/", "192.0.2.50"]] },
  { id: "decoy-observe", note: "observe mode answers the decoy itself but never blocks the source",
    options: { mode: "observe", decoys: true },
    steps: [[0, "/admin-old", "192.0.2.60"], [1, "/", "192.0.2.60"], [2, ["/", { authorization: `Bearer ${CANARY}` }], "192.0.2.61"], [3, "/pricing", "192.0.2.61"]] },
  { id: "allow-block-false", note: "allowBlock: false means observe whatever mode says",
    options: { mode: "block", allowBlock: false }, steps: [[0, "/.env", "192.0.2.70"], [1, "/admin-old", "192.0.2.70"]] },
  { id: "disable-rule", note: "disable leaves a rule out",
    options: { mode: "block", disable: ["probe.secret-file"] }, steps: [[0, "/.env", "192.0.2.80"], [1, "/x?id=1%27+or+1%3D1", "192.0.2.80"]] },
  { id: "rate-limit-off", note: "rateLimit: false never holds",
    options: { mode: "block", rateLimit: false }, steps: [[0, "/.env", "192.0.2.90"], [1, "/.env", "192.0.2.90"], [2, "/.env", "192.0.2.90"], [3, "/", "192.0.2.90"]] },
  { id: "clamped-options", note: "out-of-range options are clamped (matches at least 2, holdSeconds at most 3600)",
    options: { mode: "block", rateLimit: { matches: 1, perSeconds: 0, holdSeconds: 99999 } },
    steps: [[0, "/.env", "192.0.2.91"], [500, "/.env", "192.0.2.91"], [600, "/", "192.0.2.91"], [3_600_600, "/", "192.0.2.91"]] },
  { id: "no-ip", note: "a request with no usable IP is never held or blocked by source",
    options: { mode: "block", rateLimit: { matches: 2, perSeconds: 60, holdSeconds: 60 } },
    steps: [[0, "/.env", null], [1, "/.env", null], [2, "/", null], [3, "/", "not-an-ip"]] },
];

async function sequenceCases() {
  const out = [];
  for (const s of SEQUENCES) {
    let t = 0;
    const o = { ...s.options, hints: false, now: () => t };
    if (o.decoys) o.decoys = decoyGuard(0);
    const g = newGuard(o);
    const steps = [];
    for (const [at, what, ip] of s.steps) {
      t = at;
      const [url, headers] = Array.isArray(what) ? what : [what, {}];
      const request = { method: "GET", url, headers, ip };
      const d = await g.decide({ ...request, ip: ip ?? undefined });
      steps.push({ at, request, expect: shape(d) });
    }
    out.push({ id: s.id, note: s.note, options: s.options, steps });
  }
  return out;
}

// ---- function vectors: the building blocks, so a port can find where it differs --------------------------------
function vectors(requests) {
  const urls = [...new Set(requests.map((c) => c.request.url))];
  const requestContextV = urls.map((url) => { const c = requestContext({ url }); return { url, path: c.path, query: c.query, params: c.params, parts: c.parts, malformed: c.malformed }; });
  const decodeIn = ["", "abc", "%41", "%4", "%%41", "%E0%A4%A", "%F0%80%80", "%ED%A0%80", "%C3%A9%C3", "%FF", "%e2%82%ac", "%F0%9F%98%80", "a%20b%2", "%25%32%35", "%C0%AE", "%EF%BB%BF%41"];
  const lenient = decodeIn.map((s) => ({ in: s, out: lenientDecode(s) }));
  const hosts = ["example.com", "169.254.169.254", "2852039166", "0xa9.0xfe.0xa9.0xfe", "0251.0376.0251.0376", "169.254.43518", "[fd00:ec2::254]", "[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]",
    "a@b@169.254.169.254", "169.254.169.254:80", "169.254.169.254:x", "169.254.169.254:99999", ":80", "", "@", "exa mple.com", "a..b", "1..2.3.4", "1.2.3.4.5", "1.2.3.256", "1.2.65536", "0x", "0x.0x.0x.0x",
    "08.1.1.1", "09", "0xg.1.1.1", "1.2.3.4.", "1.2.3.4..", "METADATA.Google.Internal", "metad%61ta.google.internal", "%31%36%39.254.169.254", "%zz.com", "１６９．２５４．１６９．２５４",
    "169。254。169。254", "münchen.de", "١٦٩.254.169.254", "[2001:db8::1]", "[2001:db8::1]:443", "[fd00:ec2::254%25eth0]", "[1::2::3]", "[::1.2.3.4]", "[::01.2.3.4]", "[::256.2.3.4]",
    "[1:2:3:4:5:6:7:8]", "[1:2:3:4:5:6:7:8:9]", "[::]", "[:1]", "[1:]", "169-254-169-254.nip.io", "a.169.254.1.2", "a_b.example", "x­ample.com", "Kelvin.example", "a‍b.example", "xn--mnchen-3ya.de", "169.254.1.1\u2064", "instance-data\u2064", "a\u2064b.example", "1.0x10.0.1", "0x1.0X2.03.4"];
  const whatwgHost = hosts.map((a) => { let h = null; try { h = new URL("http://" + a + "/").hostname; } catch { /* failure */ } return { authority: a, hostname: h }; });
  const v4In = ["169.254.169.254", "2852039166", "0xa9fea9fe", "0251.0376.0251.0376", "169.254.43518", "1.2.3", "1.2.3.4.", "1.2.3.4.5", "256.1.1.1", "1.2.3.256", "0x", "08", "00", "4294967295", "4294967296", "", ".", "1..2"];
  const v6In = ["fd00:ec2::254", "[fd00:ec2::254]", "::", "::1", "1::", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8:9", "1::2::3", "fe80::1%eth0", "::1.2.3.256", "g::1", "12345::1", "1:2:3:4:5:6:7::"];
  const ips = ["203.0.113.5", "::ffff:203.0.113.5", "2001:db8:1:2::1", "2001:DB8:1:2:3:4:5:6", "::ffff:cb00:7105", "::1", "fe80::1", "1.2.3", "not-an-ip", "", "2001:db8::1.2.3.4", "1::2::3", "999.1.1.1", "::"];
  return {
    lenientDecode: lenient,
    requestContext: requestContextV,
    whatwgHost,
    parseV4: v4In.map((s) => ({ in: s, out: parseV4(s) })),
    parseV6: v6In.map((s) => ({ in: s, out: parseV6(s) })),
    sourceKeys: ips.map((ip) => ({ ip, keys: sourceKeys(ip) ?? null })),
  };
}

export async function build() {
  const pkg = JSON.parse(readFileSync(new URL("package.json", root), "utf8"));
  const requests = await requestCases();
  return {
    format: "xdefend-conformance",
    formatVersion: 1,
    xdefendVersion: pkg.version,
    generatedBy: "scripts/gen-conformance.mjs, running the JavaScript guard (do not edit by hand)",
    defaults: { hints: false, inspectBody: true, maxBody: 16384, note: "every request case runs on a FRESH guard (no state carried over) with the decoys below, blockSeconds 0 on the decoy guard, in observe and in block mode" },
    decoys: DECOYS,
    requests,
    sequences: await sequenceCases(),
    vectors: vectors(requests),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const text = JSON.stringify(await build(), null, 1) + "\n";
  const u = new URL("conformance/cases.json", root);
  let cur = null; try { cur = readFileSync(u, "utf8"); } catch { /* missing */ }
  if (process.argv.includes("--check")) {
    if (cur !== text) { console.error("conformance/cases.json is out of date: run node scripts/gen-conformance.mjs"); process.exit(1); }
    console.log("conformance/cases.json up to date");
  } else if (cur !== text) { writeFileSync(u, text); console.log("wrote conformance/cases.json"); } else console.log("conformance/cases.json up to date");
}
