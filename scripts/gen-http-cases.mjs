// Writes conformance/http-cases.json: whole HTTP requests (method, request target, headers in order with repeats,
// body bytes as base64) and the answer every port's ready-made adapter must give, in observe and in block mode.
// conformance/cases.json holds the guard's decisions; this file holds what an ADAPTER reads from the wire (the
// request target, repeated headers, the body), which is where ports drifted apart.
//   node scripts/gen-http-cases.mjs           (write)
//   node scripts/gen-http-cases.mjs --check   (exit 1 when the committed file differs)
// definedBy:
//   "express" = the answer was recorded by running the JavaScript guard as an Express app runs it (node:http parses the
//               bytes, guard.decide gets req.url and req.headers; no body parser is mounted, so these cases carry no
//               body the rules depend on). test/http-cases.test.js replays them over a socket.
//   "policy"  = a body case: the JS Express adapter never sees the raw body (the app's parser does, and cuts at
//               maxBody), so the answer is the shared body policy (python/xdefend/adapters.py and go/middleware.go,
//               README "Bodies"). Run by the Python (ASGI and WSGI) and Go (Middleware) tests.
// Expectation: block = the status the client gets (200 = the app ran); observe = whether a rule is reported (the
// request always reaches the app in observe mode).
import { readFileSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import http from "node:http";
import net from "node:net";
import { pathToFileURL } from "node:url";
import * as guardJs from "../guard.js";

const newGuard = (o) => guardJs["createLive" + "Guard"](o);
const B = (s) => Buffer.from(s, "latin1");
const U = (s) => Buffer.from(s, "utf8");
const ATTACK = '{"u":"http://169.254.169.254/latest/meta-data/"}';
const SSRF_TEXT = "see http://169.254.169.254/latest/meta-data/"; // body rules: SSRF and negative money
// the gzip of ATTACK, frozen as bytes: zlib's output (the OS byte, and the deflate stream across versions) varies by
// platform, so re-gzipping here would make this file irreproducible in CI. The guard below proves it inflates to ATTACK.
const GZ = Buffer.from("H4sIAAAAAAAAE6tWKlWyUsooKSmw0tc3NLPUMzI10YPS+jmJJanFJfq5qSWJuimJJYn6SrUAMU61qTAAAAA=", "base64");
if (!gunzipSync(GZ).equals(U(ATTACK))) throw new Error("GZ does not inflate to ATTACK");
const MP = "multipart/form-data; boundary=XyZ";
const mp = (parts, tail = "--XyZ--\r\n") => Buffer.concat([...parts.map(([h, v]) => Buffer.concat([B(`--XyZ\r\n${h}\r\n\r\n`), Buffer.isBuffer(v) ? v : U(v), B("\r\n")])), B(tail)]);
const field = (name, v) => [`Content-Disposition: form-data; name="${name}"`, v];
const png = Buffer.concat([B("\x89PNG\r\n\x1a\n"), Buffer.from(Array.from({ length: 256 * 600 }, (_, i) => i % 256))]);
const bin = Buffer.concat([B("\x89PNG\r\n\x1a\n"), Buffer.from([0, 1, 2, 3, 4, 5, 6, 7, 255, 254, 253, 252, 0, 31, 127])]); // small, sniffs as binary
const binPart = (name, fn, ct, v) => [`Content-Disposition: form-data; name="${name}"; filename="${fn}"\r\nContent-Type: ${ct}`, v];
const utf16 = (s) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);

// [id, about, definedBy, method, target, headers [[k, v]...] (Content-Length added), body Buffer, policy expectation]
const C = [
  // ---- the request target and headers (recorded from the JS guard) ----
  ["t-plain", "an ordinary GET", "express", "GET", "/hello?x=1", [], null],
  ["t-sqli-query", "SQL injection in the query", "express", "GET", "/item?id=1%27%20OR%201=1--", [], null],
  ["t-abs-bad-host", "absolute form, a host WHATWG rejects (5 IPv4 parts): the path is still checked, never '/'", "express", "GET", "http://1.2.3.4.5/.env?id=1", [], null],
  ["t-abs-zone", "absolute form, an IPv6 zone in the host", "express", "GET", "http://[fe80::1%25en0]/.env", [], null],
  ["t-abs-upper-scheme", "absolute form with an upper-case scheme", "express", "GET", "HTTP://h.test/.env", [], null],
  ["t-abs-query-only", "absolute form, bad host, query and no path", "express", "GET", "http://1.2.3.4.5?id=1%27%20OR%201=1--", [], null],
  ["t-abs-ok", "absolute form, an ordinary URL", "express", "GET", "http://h.test/hello", [], null],
  ["h-scanner-ua", "a scanner user agent", "express", "GET", "/", [["User-Agent", "sqlmap/1.7"]], null],
  // ---- bodies: the shared policy ----
  ["b-json-benign", "an ordinary JSON body", "policy", "POST", "/api/notes", [["Content-Type", "application/json"]], U('{"note":"hi"}'), { block: 200, observe: false }],
  ["b-form-benign", "an ordinary form", "policy", "POST", "/api/notes", [["Content-Type", "application/x-www-form-urlencoded"]], U("a=1&b=two"), { block: 200, observe: false }],
  ["b-text-plain-json", "JSON attack under text/plain (apps ignore the type)", "policy", "POST", "/fetch", [["Content-Type", "text/plain"]], U(ATTACK), { block: 403, observe: true }],
  ["b-no-type-json", "JSON attack with no Content-Type", "policy", "POST", "/fetch", [], U(ATTACK), { block: 403, observe: true }],
  ["b-unknown-encoding", "a Content-Encoding the guard cannot undo", "policy", "POST", "/fetch", [["Content-Type", "application/json"], ["Content-Encoding", "br"]], U(ATTACK), { block: 415, observe: true }],
  ["b-unknown-encoding-binary", "unknown Content-Encoding under a binary type", "policy", "POST", "/up", [["Content-Type", "image/png"], ["Content-Encoding", "br"]], png.subarray(0, 2000), { block: 415, observe: true }],
  ["b-gzip-json", "gzip JSON attack (inflated, bounded)", "policy", "POST", "/fetch", [["Content-Type", "application/json"], ["Content-Encoding", "gzip"]], GZ, { block: 403, observe: true }],
  ["b-gzip-binary-type", "gzip JSON attack under a binary type", "policy", "POST", "/fetch", [["Content-Type", "application/octet-stream"], ["Content-Encoding", "gzip"]], GZ, { block: 403, observe: true }],
  ["b-too-large", "a text body past max_read (102,400 bytes)", "policy", "POST", "/x", [["Content-Type", "text/plain"]], U("x".repeat(120000)), { block: 413, observe: true }],
  ["b-too-large-json", "a JSON body past max_read", "policy", "POST", "/x", [["Content-Type", "application/json"]], U(`{"a":"${"x".repeat(110000)}"}`), { block: 413, observe: true }],
  ["b-pad-text-70k", "70 KB of text padding then the attack (inside max_read, past maxBody)", "policy", "POST", "/item", [["Content-Type", "text/plain"]], U("a ".repeat(35000) + SSRF_TEXT), { block: 403, observe: true }],
  ["b-pad-json-last", "a 60 KB JSON document with the attack in its last key", "policy", "POST", "/fetch", [["Content-Type", "application/json"]], U(`{"pad":"${"y".repeat(60000)}","u":"http://169.254.169.254/latest/meta-data/"}`), { block: 403, observe: true }],
  ["b-pad-json-ws", "the attack, then whitespace past max_read (declared length past max_read: 413 unread)", "policy", "POST", "/fetch", [["Content-Type", "application/json"]], U(ATTACK + " ".repeat(120000)), { block: 413, observe: true }],
  ["b-charset-view-pad", "a declared single-byte charset view padded long, the attack at the end (views are never joined and cut)", "policy", "POST", "/item", [["Content-Type", "text/plain; charset=windows-1252"]], Buffer.concat([Buffer.alloc(60000, 0xe9), U(" " + SSRF_TEXT)]), { block: 403, observe: true }],
  ["b-many-charsets", "five distinct charset parameters: more than 4 readings, so the body is uninspectable (fail closed, never one reading silently dropped)", "policy", "POST", "/notes", [["Content-Type", "text/plain; charset=iso-8859-1; charset=windows-1252; charset=utf-16; charset=koi8-r; charset=shift_jis"]], U("hello"), { block: 403, observe: true }],
  ["b-utf16-json", "UTF-16 JSON (json.loads reads it by its BOM)", "policy", "POST", "/fetch", [["Content-Type", "application/json"]], utf16(ATTACK), { block: 403, observe: true }],
  ["b-json-decoder-prefix", "a JSON value followed by junk: only the first-value view (Go's json.Decoder) sees the key \"amount\" (the raw text holds \\u0061mount). Python's json.loads, Django, Starlette and Flask refuse trailing bytes, so this matters for Go; Python checks the view too, so every port gives one answer", "policy", "POST", "/pay", [["Content-Type", "application/json"]], U('{"\\u0061mount":-100}junk'), { block: 403, observe: true }],
  ["b-form-repeat-negative", "a repeated key, the last value negative (Django and Starlette read the last)", "policy", "POST", "/api/pay", [["Content-Type", "application/x-www-form-urlencoded"]], U("amount=10&amount=-5"), { block: 403, observe: true }],
  ["b-binary-ws-json", "a binary type, 200 bytes of whitespace, then JSON (no fixed peek window)", "policy", "POST", "/fetch", [["Content-Type", "application/octet-stream"]], U(" ".repeat(200) + ATTACK), { block: 403, observe: true }],
  ["b-binary-utf16-json", "a binary type holding UTF-16 JSON", "policy", "POST", "/fetch", [["Content-Type", "image/png"]], utf16(ATTACK), { block: 403, observe: true }],
  ["b-binary-real", "a real binary upload past max_read", "policy", "POST", "/up", [["Content-Type", "image/png"]], png, { block: 200, observe: false }],
  // ---- multipart: parsed strictly, the whole body ----
  ["m-field-attack", "a multipart text field with the attack", "policy", "POST", "/fetch", [["Content-Type", MP]], mp([field("note", "hi"), field("u", "http://169.254.169.254/latest/meta-data/")]), { block: 403, observe: true }],
  ["m-benign-epilogue", "benign fields and a plain CRLF epilogue", "policy", "POST", "/notes", [["Content-Type", MP]], mp([field("a", "1"), field("b", "two")], "--XyZ--\r\nbye\r\n"), { block: 200, observe: false }],
  ["m-base64-field", "a base64 text field (decoded)", "policy", "POST", "/fetch", [["Content-Type", MP]], mp([[`Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: base64`, Buffer.from("http://169.254.169.254/latest/meta-data/").toString("base64")]]), { block: 403, observe: true }],
  ["m-qp-field", "a quoted-printable text field (decoded)", "policy", "POST", "/fetch", [["Content-Type", MP]], mp([[`Content-Disposition: form-data; name="u"\r\nContent-Transfer-Encoding: quoted-printable`, "http=3A//169.254.169.254/latest/meta-data/"]]), { block: 403, observe: true }],
  ["m-bare-lf", "a delimiter after a bare LF (Werkzeug splits there, others do not)", "policy", "POST", "/notes", [["Content-Type", MP]], B(`--XyZ\r\nContent-Disposition: form-data; name="a"\r\n\r\nhi\n--XyZ\r\nContent-Disposition: form-data; name="u"\r\n\r\nx\r\n--XyZ--\r\n`), { block: 403, observe: true }],
  ["m-bare-cr", "a delimiter after a bare CR", "policy", "POST", "/notes", [["Content-Type", MP]], B(`--XyZ\r\nContent-Disposition: form-data; name="a"\r\n\r\nhi\r--XyZ\r\nContent-Disposition: form-data; name="u"\r\n\r\nx\r\n--XyZ--\r\n`), { block: 403, observe: true }],
  ["m-mid-line", "a delimiter in the middle of a line", "policy", "POST", "/notes", [["Content-Type", MP]], mp([field("note", 'abc--XyZ\r\nContent-Disposition: form-data; name="f"; filename="a"\r\n\r\nhttp://169.254.169.254/')]), { block: 403, observe: true }],
  ["m-backslash-quoted", "a backslash inside a quoted Content-Disposition value (file or field?)", "policy", "POST", "/notes", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="a\\"; filename=\\"x"', "hi"]]), { block: 403, observe: true }],
  ["m-after-close", "a part after the closing delimiter (Django keeps parsing)", "policy", "POST", "/notes", [["Content-Type", MP]], mp([field("a", "1")], `--XyZ--\r\n--XyZ\r\nContent-Disposition: form-data; name="u"\r\n\r\nhttp://169.254.169.254/\r\n--XyZ--\r\n`), { block: 403, observe: true }],
  ["m-junk-after-close", "bytes after the closing delimiter that are not a CRLF epilogue", "policy", "POST", "/notes", [["Content-Type", MP]], mp([field("a", "1")], "--XyZ--junk"), { block: 403, observe: true }],
  ["m-too-many-fields", "more text fields than the frameworks accept (1000)", "policy", "POST", "/notes", [["Content-Type", MP]], mp(Array.from({ length: 1001 }, (_, i) => field("f" + i, "1"))), { block: 403, observe: true }],
  ["m-cut-headers", "a part whose headers never end", "policy", "POST", "/notes", [["Content-Type", MP]], B(`--XyZ\r\nContent-Disposition: form-data; name="a"\r\nX: y`), { block: 403, observe: true }],
  ["m-preamble", "a preamble before the first delimiter", "policy", "POST", "/notes", [["Content-Type", MP]], Buffer.concat([B("hello\r\n"), mp([field("a", "1")])]), { block: 403, observe: true }],
  ["m-file-ws-json", "a file part with a binary type whose content is whitespace then JSON", "policy", "POST", "/fetch", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="f"; filename="a.bin"\r\nContent-Type: application/octet-stream', " ".repeat(300) + ATTACK]]), { block: 403, observe: true }],
  ["m-empty-filename-field", "filename=\"\" under image/png with a non-text first byte: Django reads it as a text field, so it is inspected as one", "policy", "POST", "/notes", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="f"; filename=""\r\nContent-Type: image/png', Buffer.concat([B("\x01"), U(SSRF_TEXT)])]]), { block: 403, observe: true }],
  ["m-dir-filename-field", "filename=\"a/..\" (no file name once sanitised, as Django does): inspected as a text field", "policy", "POST", "/notes", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="f"; filename="a/.."\r\nContent-Type: image/png', Buffer.concat([B("\x01"), U(SSRF_TEXT)])]]), { block: 403, observe: true }],
  ["m-file-binary-big", "a real binary file past max_read and a benign field", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("a", "1"), ['Content-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png', png]]), { block: 200, observe: false }],
  ["m-fields-total", "40 text fields of 3 KB: past max_read in all (one budget for the whole body)", "policy", "POST", "/notes", [["Content-Type", MP]], mp(Array.from({ length: 40 }, (_, i) => field("f" + i, "z".repeat(3000)))), { block: 413, observe: true }],
  ["m-text-file-ctl", "a text/plain file part that opens with a control byte (a text type is never sniffed away)", "policy", "POST", "/fetch", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="f"; filename="a.txt"\r\nContent-Type: text/plain', "\x01 " + SSRF_TEXT]]), { block: 403, observe: true }],
  ["b-chunked-json", "a chunked JSON attack (no Content-Length)", "policy", "POST", "/fetch", [["Content-Type", "application/json"]], U(ATTACK), { block: 403, observe: true }, { chunked: true }],
  ["b-chunked-too-large", "a chunked text body past max_read", "policy", "POST", "/x", [["Content-Type", "text/plain"]], U("x".repeat(120000)), { block: 413, observe: true }, { chunked: true }],
  ["m-field-too-large", "a text field past max_read", "policy", "POST", "/notes", [["Content-Type", MP]], mp([field("a", "x".repeat(110000))]), { block: 413, observe: true }],
  ["m-filename-star-invalid", "filename*=x.txt is not RFC 2231 (readers may disagree file vs field): uninspectable (403 in block mode) though the part looks like a binary file carrying an SSRF value", "policy", "POST", "/notes", [["Content-Type", MP]], mp([['Content-Disposition: form-data; name="f"; filename*=x.txt\r\nContent-Type: image/png', Buffer.concat([B("\x01"), U(SSRF_TEXT)])]]), { block: 403, observe: true }],
  ["m-filename-star-valid-binary", "a clean RFC 2231 filename* (UTF-8'en'a%20b.bin) on a real binary file: a file, never inspected", "policy", "POST", "/notes", [["Content-Type", MP]], mp([[`Content-Disposition: form-data; name="f"; filename*=UTF-8'en'a%20b.bin\r\nContent-Type: application/octet-stream`, B("\x01\x02\x03binary")]]), { block: 200, observe: false }],
  // ---- strict uploads (opt-in, default off): an un-inspectable multipart part fails closed (requires: strictUploads) ----
  ["m-strict-binary", "strict uploads on: an opaque binary file part the guard cannot inspect is refused (403)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("note", "hi"), binPart("f", "a.bin", "application/octet-stream", bin)]), { block: 403, observe: true }, { options: { strictUploads: true }, requires: ["strictUploads"] }],
  ["m-strict-over-budget", "strict uploads on: a real binary file part past the read budget is refused (403)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("a", "1"), binPart("f", "a.png", "image/png", png)]), { block: 403, observe: true }, { options: { strictUploads: true }, requires: ["strictUploads"] }],
  ["m-strict-off", "strict uploads off (the default): the same opaque binary part passes un-scanned, the upload keeps working (200)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("note", "hi"), binPart("f", "a.bin", "application/octet-stream", bin)]), { block: 200, observe: false }, { options: { strictUploads: false } }],
  // F5 masking fail-open: strict uploads must refuse an un-inspected multipart part INDEPENDENTLY of body.too-large. The
  // too-large outcome must not win over (and so mask) the unscanned block — not when both fire, and above all not when
  // body.too-large is disabled, which otherwise releases the whole body un-scanned (requires: disableRules to turn the rule off).
  ["m-strict-disable-tl", "strict uploads on with body.too-large disabled: a multipart body with an over-budget text field AND an opaque binary file part must still be refused (403 body.unscanned) — the too-large-wins ordering must not mask the unscanned block when too-large is off (it otherwise passes the whole body, 200)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("a", "x".repeat(110000)), binPart("f", "a.bin", "application/octet-stream", bin)]), { block: 403, observe: true }, { options: { strictUploads: true, disable: ["body.too-large"] }, requires: ["strictUploads", "disableRules"] }],
  ["m-strict-field-too-large", "strict uploads on: a multipart text field past the read budget is a part the guard could not fully inspect, so it fails closed (403 body.unscanned), not 413 — proving unscanned is reached even when no part is opaque (a pure too-large/unscanned swap would leave this at 413)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("a", "x".repeat(110000))]), { block: 403, observe: true }, { options: { strictUploads: true }, requires: ["strictUploads"] }],
  // F5 inverse fail-open: the unscanned relabel must be ENABLED-AWARE. With body.unscanned disabled, an over-budget
  // text field (no opaque part) must NOT be relabelled to unscanned (which the gate then clears, releasing the body);
  // it must fall back to the still-enabled body.too-large rule (413). A blind relabel leaves this at 200.
  ["m-strict-disable-unscanned", "strict uploads on with body.unscanned disabled: a multipart body with an over-budget text field and NO opaque part must still be refused by the enabled body.too-large rule (413), not released — the unscanned relabel must not fire when body.unscanned is off (a blind relabel passes the whole body, 200)", "policy", "POST", "/up", [["Content-Type", MP]], mp([field("a", "x".repeat(110000))]), { block: 413, observe: true }, { options: { strictUploads: true, disable: ["body.unscanned"] }, requires: ["strictUploads", "disableRules"] }],
];

/** the raw bytes of a case's request (what the JS runner writes to a socket; the Go runner reads it with http.ReadRequest) */
export function rawRequest(c) {
  let body = c.body64 ? Buffer.from(c.body64, "base64") : Buffer.alloc(0);
  if (c.chunked) {
    const parts = [];
    for (let i = 0; i < body.length; i += 50000) { const x = body.subarray(i, i + 50000); parts.push(B(x.length.toString(16) + "\r\n"), x, B("\r\n")); }
    body = Buffer.concat([...parts, B("0\r\n\r\n")]);
  }
  const head = `${c.method} ${c.target} HTTP/1.1\r\n` + c.headers.map(([k, v]) => `${k}: ${v}\r\n`).join("") + "\r\n";
  return Buffer.concat([B(head), body]);
}

/** send raw bytes to a local server and return the status code */
export function sendRaw(port, bytes) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, "127.0.0.1", () => s.end(bytes));
    let got = "";
    s.on("data", (d) => { got += d.toString("latin1"); });
    s.on("end", () => resolve(Number(/^HTTP\/1\.1 (\d{3})/.exec(got)?.[1] || 0)));
    s.on("error", reject);
  });
}

/** a node:http server running the guard as guard.express() does (no body parser), in `mode`; seen = decisions */
export async function expressServer(mode, seen) {
  const g = newGuard({ mode, hints: false, ipOf: () => "203.0.113.9" });
  const mw = g.express();
  const srv = http.createServer((req, res) => {
    g.decide({ method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: "203.0.113.9" }).then((d) => seen.push(d.rule ?? null));
    mw(req, res, () => { res.end("ok"); });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return srv;
}

async function generate() {
  const out = [];
  for (const [id, about, definedBy, method, target, hs, body, expect, opt = {}] of C) {
    const len = body ? [opt.chunked ? ["Transfer-Encoding", "chunked"] : ["Content-Length", String(body.length)]] : [];
    const headers = [["Host", "h.test"], ...hs, ...len, ["Connection", "close"]];
    const c = { id, about, definedBy, method, target, headers, ...(opt.chunked ? { chunked: true } : {}), ...(opt.options ? { options: opt.options } : {}), ...(opt.requires ? { requires: opt.requires } : {}), ...(body ? { body64: body.toString("base64") } : {}) };
    if (definedBy === "express") {
      const res = {};
      for (const mode of ["observe", "block"]) {
        const seen = [];
        const srv = await expressServer(mode, seen);
        const status = await sendRaw(srv.address().port, rawRequest(c));
        srv.close();
        res[mode] = mode === "block" ? status : seen[0] !== null;
        if (mode === "observe" && status !== 200) throw new Error(`${id}: observe mode answered ${status}`);
      }
      c.block = res.block;
      c.observe = res.observe;
    } else {
      c.block = expect.block;
      c.observe = expect.observe;
    }
    out.push(c);
  }
  return { format: "xdefend-http-conformance", formatVersion: 1,
    defaults: { maxRead: 102400, maxBody: 16384, hints: false, decoys: false, note: "a fresh guard per case and mode; block = the status the client gets (200 = the app ran); observe = whether a rule is reported (the app always runs)" },
    capabilities: { note: "a case may carry `options` (passed to the guard the runner builds, e.g. {\"strictUploads\": true} or {\"disable\": [\"body.too-large\"]}) and `requires` (capabilities its runner must advertise). A runner advertises a set of capabilities; a case requiring one it does not advertise is SKIPPED (counted, not failed), so a port can add the behaviour later and the case flips on. The strictUploads cases are run and asserted by all language conformance runners (Python, Go, JVM, PHP, Ruby, .NET and Rust advertise `strictUploads`); the JS core's strict refusal (403) is covered by its unit test (test/defend-core.test.js), not here (the JS http-cases runner replays only the express cases). `disableRules` is advertised by the runners that build a fresh guard per case (Python, Go, JVM, Ruby) and by PHP (its `php -S` router reads XDEFEND_TEST_DISABLE, so the runner starts a strict server variant per disable-set), and so can honour a case's `options.disable`; the remaining server-level runners (.NET, Rust) set strictUploads when their server is built and SKIP a case needing a per-case disable (its unscanned block is still proven by the no-disable strict cases).", known: ["strictUploads", "disableRules"] },
    cases: out };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const file = new URL("../conformance/http-cases.json", import.meta.url);
  const text = JSON.stringify(await generate(), null, 1) + "\n";
  if (process.argv.includes("--check")) {
    if (readFileSync(file, "utf8") !== text) { console.error("conformance/http-cases.json is out of date: run node scripts/gen-http-cases.mjs"); process.exit(1); }
  } else { writeFileSync(file, text); console.log("wrote conformance/http-cases.json"); }
}
