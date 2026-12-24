// Writes conformance/tripwire-cases.json: the RESPONSE TRIPWIRE answers every XDefend port must give, recorded from the
// JavaScript guard itself (guard.js is the oracle). It lives under a test/ folder so xdefend-check's wiring scan of
// this repo does not count its express() mount as the library mounting a guard. Each response case is replayed through guard.express() mounted in a
// REAL node:http server and read back with a raw node:http client (no auto-decompression), exactly as
// test/defend-tripwire.test.js does. node:http is used ONLY here (a dev script, never a shipped file).
//
//   node conformance/test/gen-tripwire-cases.mjs           # rewrite the file
//   node conformance/test/gen-tripwire-cases.mjs --check   # exit 1 when the guard's answers and the file differ
import http from "node:http";
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createLiveGuard } from "../../index.js";

const OUT = fileURLToPath(new URL("../tripwire-cases.json", import.meta.url));
const MARK = "CANARY_7f3a9b2c4d";          // 17 chars
const MARK2 = "HONEY_ROW_51e0aa";          // 16 chars
const UMARK = "MARK-é-0001";           // 11 UTF-16 units, 12 UTF-8 bytes
const EMOJI = "\u{1F600}".repeat(4);        // 8 UTF-16 units (4 code points, 16 bytes): usable in JS
const EURO = "€".repeat(3);            // 3 UTF-16 units (9 bytes): too short in JS
const MANY = Array.from({ length: 257 }, (_, i) => `MARKER-${String(i).padStart(3, "0")}-abcdef`);
// expectStrict (hand-written, NOT recorded from the oracle): what a port that never lets a response pass unscanned
// silently does (scan what is held on a flush; keep counting up to maxScan after going live and record a marker that
// was delivered). The JS guard now gives exactly these answers: this script FAILS when a recorded `expect` differs from
// a case's expectStrict, so the two can never drift apart again.
const REFUSED1 = { status: 403, body: "Forbidden", events: [{ action: "blocked", ref: "1" }], contentType: "text/plain", absentHeaders: [] };
const REQUEST = { method: "GET", url: "/export?token=SECRET", headers: { "user-agent": "tripwire-conformance/1" } };

// a chunk: a UTF-8 string, { pad: N } (N bytes of 'x') or { hex: "..." } (those raw bytes: a body in another charset)
const chunkBytes = (c) => (typeof c === "string" ? Buffer.from(c, "utf8") : c.hex !== undefined ? Buffer.from(c.hex, "hex") : Buffer.alloc(c.pad, "x"));
const bodyOf = (chunks) => Buffer.concat(chunks.map(chunkBytes));
const u16 = (s, be) => { const b = Buffer.from(s, "utf16le"); if (be) b.swap16(); return b.toString("hex"); };
const u32 = (s, be) => Buffer.concat([...s].map((ch) => { const b = Buffer.alloc(4); if (be) b.writeUInt32BE(ch.codePointAt(0)); else b.writeUInt32LE(ch.codePointAt(0)); return b; })).toString("hex");

// ---- options: what createLiveGuard accepts, refuses, and how many distinct markers it keeps -----------------------
const optionCases = [
  { id: "absent", tripwire: null },
  { id: "false", tripwire: false },
  { id: "no-markers-key", tripwire: {} },
  { id: "empty-list", tripwire: { markers: [] } },
  { id: "bare-string", tripwire: { markers: MARK }, requires: ["untypedOptions"] },
  { id: "not-an-object", tripwire: 7, requires: ["untypedOptions"] },
  { id: "only-short", tripwire: { markers: ["short"] } },
  { id: "only-non-string", tripwire: { markers: [7] }, requires: ["untypedOptions"] },
  { id: "short-and-usable", tripwire: { markers: ["short", MARK] } },
  { id: "duplicates", tripwire: { markers: [MARK, MARK, MARK2] } },
  { id: "len-8", tripwire: { markers: ["abcdefgh"] } },
  { id: "len-7", tripwire: { markers: ["abcdefg"] } },
  { id: "len-512", tripwire: { markers: ["m".repeat(512)] } },
  { id: "len-513", tripwire: { markers: ["m".repeat(513)] } },
  { id: "utf16-emoji-8-units", tripwire: { markers: [EMOJI] } },
  { id: "utf16-euro-3-units", tripwire: { markers: [EURO] } },
  { id: "cap-256-distinct", tripwire: { markers: MANY } },
  { id: "onTimeout-open", tripwire: { markers: [MARK], onTimeout: "open" } },
  { id: "onTimeout-closed", tripwire: { markers: [MARK], onTimeout: "closed" } },
  { id: "onTimeout-bad", tripwire: { markers: [MARK], onTimeout: "sometimes" } },
  { id: "onTimeout-bad-no-markers", tripwire: { onTimeout: "never" } },
];
function classify(msg) {
  if (/not a string/.test(msg)) return "not a string";
  if (/no usable marker/.test(msg)) return "no usable marker";
  if (/markers, maxScan/.test(msg)) return "not an object";
  if (/onTimeout/.test(msg)) return "onTimeout";
  return "other: " + msg;
}

// ---- responses: one request through express() on a fresh guard ----------------------------------------------------
const tw = (extra = {}) => ({ markers: [MARK], ...extra });
const responseCases = [
  { id: "block-hit-json", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "application/json", "x-secret": "1" }, chunks: [`{"apiKey":"${MARK}","rows":9999}`] } },
  { id: "block-miss", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: ["hello world"] } },
  { id: "block-miss-status-201", mode: "block", tripwire: tw(), response: { status: 201, headers: { "x-app": "kept" }, chunks: ["created"] } },
  { id: "block-hit-status-500", mode: "block", tripwire: tw(), response: { status: 500, headers: {}, chunks: [`error dump ${MARK}`] } },
  { id: "block-split-chunks", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: [MARK.slice(0, 6), MARK.slice(6)] } },
  { id: "block-many-small-chunks", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: [...MARK.split(""), " tail"] } },
  { id: "block-two-markers", mode: "block", tripwire: { markers: [MARK, MARK2] }, response: { status: 200, headers: {}, chunks: [`${MARK} and ${MARK2}`] } },
  { id: "block-same-marker-twice", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: [`${MARK}${MARK}`] } },
  { id: "block-empty-body", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: [] } },
  { id: "block-marker-in-header-only", mode: "block", tripwire: tw(), response: { status: 200, headers: { "x-key": MARK }, chunks: ["clean body"] } },
  { id: "block-json-escaped-marker", mode: "block", tripwire: { markers: ["CANARY/7f3a9b2c"] }, response: { status: 200, headers: {}, chunks: ['{"k":"CANARY\\/7f3a9b2c"}'] } },
  { id: "observe-hit", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "content-type": "application/json" }, chunks: [`{"apiKey":"${MARK}"}`] } },
  { id: "observe-hit-two", mode: "observe", tripwire: { markers: [MARK, MARK2] }, response: { status: 200, headers: {}, chunks: [MARK2, " ", MARK] } },
  { id: "observe-miss", mode: "observe", tripwire: tw(), response: { status: 200, headers: {}, chunks: ["nothing here"] } },
  { id: "off-block-marker", mode: "block", tripwire: null, response: { status: 200, headers: {}, chunks: [`{"k":"${MARK}"}`] } },
  { id: "off-observe-marker", mode: "observe", tripwire: null, response: { status: 200, headers: {}, chunks: [`{"k":"${MARK}"}`] } },
  // the maxScan bound: a marker ENDING at byte maxScan is seen, one ending a byte later is not
  { id: "maxscan-256-ends-at-cap", mode: "block", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [{ pad: 256 - MARK.length }, MARK] } },
  { id: "maxscan-256-ends-past-cap", mode: "block", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [{ pad: 257 - MARK.length }, MARK] } },
  { id: "maxscan-256-far", mode: "block", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [{ pad: 400 }, MARK] } },
  { id: "maxscan-256-near-long-body", mode: "block", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [MARK, { pad: 400 }] } },
  { id: "maxscan-256-observe-far", mode: "observe", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [{ pad: 400 }, MARK] } },
  { id: "maxscan-256-multibyte-cut-at-cap", mode: "block", tripwire: tw({ maxScan: 256 }), response: { status: 200, headers: {}, chunks: [{ pad: 230 }, MARK, "€".repeat(4)] } },
  { id: "maxscan-256-utf8-marker-ends-at-cap", mode: "block", tripwire: { markers: [UMARK], maxScan: 256 }, response: { status: 200, headers: {}, chunks: [{ pad: 244 }, UMARK] } },
  { id: "maxscan-256-utf8-marker-ends-past-cap", mode: "block", tripwire: { markers: [UMARK], maxScan: 256 }, response: { status: 200, headers: {}, chunks: [{ pad: 245 }, UMARK] } },
  { id: "utf16-emoji-marker-hit", mode: "block", tripwire: { markers: [EMOJI] }, response: { status: 200, headers: {}, chunks: [`x${EMOJI}y`] } },
  { id: "cap-256-marker-257-ignored", mode: "block", tripwire: { markers: MANY }, response: { status: 200, headers: {}, chunks: [`row ${MANY[256]}`] } },
  { id: "cap-256-marker-1-seen", mode: "block", tripwire: { markers: MANY }, response: { status: 200, headers: {}, chunks: [`row ${MANY[0]}`] } },
  { id: "cap-256-observe-all", mode: "observe", tripwire: { markers: MANY }, response: { status: 200, headers: {}, chunks: [MANY.join(" ")] } },
  // content-encoded bodies are passed through unscanned (fail-open) with ONE not_scannable warning per guard
  { id: "block-gzip-encoded", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-encoding": "gzip" }, chunks: [`plaintext ${MARK}`] } },
  { id: "observe-br-encoded", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "content-encoding": "br" }, chunks: [`plaintext ${MARK}`] } },
  { id: "block-identity-encoding-scanned", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-encoding": "identity" }, chunks: [MARK] } },
  // an SSE response streams live in block mode (never buffered, so never scanned); observe mode still records it
  { id: "block-sse-live", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/event-stream" }, chunks: [`data: ${MARK}\n\n`] }, expectStrict: { status: 200, body: "original", events: [{ action: "observed", ref: "1" }], keptHeaders: ["content-type"] } },
  { id: "observe-sse-recorded", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/event-stream" }, chunks: [`data: ${MARK}\n\n`] } },
  // an explicit flush (node flushHeaders / Go Flush / servlet flushBuffer) before any byte switches block mode to live
  { id: "block-flush-then-marker", mode: "block", tripwire: tw(), flushAfter: 0, response: { status: 200, headers: {}, chunks: [MARK] }, requires: ["flush"], expectStrict: REFUSED1 },
  { id: "block-marker-then-flush", mode: "block", tripwire: tw(), flushAfter: 1, response: { status: 200, headers: {}, chunks: [MARK, " more"] }, requires: ["flush"], expectStrict: REFUSED1 },
  { id: "block-clean-flush-then-marker", mode: "block", tripwire: tw(), flushAfter: 0, response: { status: 200, headers: {}, chunks: ["clean head ", MARK] }, requires: ["flush"], expectStrict: { status: 200, body: "original", events: [{ action: "observed", ref: "1" }], keptHeaders: [] } },
  // a body in its declared charset is scanned in that charset as well as UTF-8; an undecodable charset is not_scannable
  // when nothing matched (requires "charset": a port that scans UTF-8 only skips these)
  { id: "block-charset-utf16le-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=utf-16le" }, chunks: [{ hex: u16(`key=${MARK}`) }] }, requires: ["charset"] },
  { id: "block-charset-utf16-bomless-be-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=utf-16" }, chunks: [{ hex: u16(`key=${MARK}`, true) }] }, requires: ["charset"] },
  { id: "block-charset-utf16le-clean", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=UTF-16LE" }, chunks: [{ hex: u16("nothing to see") }] }, requires: ["charset"] },
  { id: "observe-charset-utf16le-hit", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "content-type": "application/json; charset=\"utf-16le\"" }, chunks: [{ hex: u16(`{"k":"${MARK}"}`) }] }, requires: ["charset"] },
  { id: "block-charset-undecodable-clean", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=x-no-such-charset" }, chunks: ["plain bytes"] }, requires: ["charset"] },
  { id: "block-charset-undecodable-utf8-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=x-no-such-charset" }, chunks: [MARK] }, requires: ["charset"] },
  // a 206 / Content-Range partial body: scanned (a marker in it is refused), a clean one is not_scannable (a marker may
  // be split across ranges). requires "partial".
  { id: "block-206-partial-clean", mode: "block", tripwire: tw(), response: { status: 206, headers: { "content-range": "bytes 0-9/100" }, chunks: ["0123456789"] }, requires: ["partial"] },
  { id: "block-206-partial-hit", mode: "block", tripwire: tw(), response: { status: 206, headers: { "content-range": "bytes 0-16/100" }, chunks: [MARK] }, requires: ["partial"] },
  { id: "observe-206-partial-clean", mode: "observe", tripwire: tw(), response: { status: 206, headers: { "content-range": "bytes 0-9/100" }, chunks: ["0123456789"] }, requires: ["partial"] },
  // a leading byte-order mark wins over the declared charset (a browser shows the body in the BOM's encoding): the body
  // is also read in the encoding the BOM names, whatever Content-Type says or when it names no charset. requires "bom".
  { id: "block-bom-utf16le-labelled-utf8-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, chunks: [{ hex: "fffe" + u16(`<p>${MARK}</p>`) }] }, requires: ["bom"] },
  { id: "block-bom-utf16le-no-charset-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/html" }, chunks: [{ hex: "fffe" + u16(`<p>${MARK}</p>`) }] }, requires: ["bom"] },
  { id: "block-bom-utf16be-no-content-type-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: {}, chunks: [{ hex: "feff" + u16(`key=${MARK}`, true) }] }, requires: ["bom"] },
  { id: "block-bom-utf32le-labelled-utf8-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain; charset=utf-8" }, chunks: [{ hex: "fffe0000" + u32(`key=${MARK}`) }] }, requires: ["bom"] },
  { id: "block-bom-utf32be-no-charset-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain" }, chunks: [{ hex: "0000feff" + u32(`key=${MARK}`, true) }] }, requires: ["bom"] },
  { id: "block-bom-utf16le-split-chunks-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, chunks: [{ hex: "fffe" }, { hex: u16(`<p>${MARK}</p>`) }] }, requires: ["bom"] },
  { id: "block-bom-utf16le-clean", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, chunks: [{ hex: "fffe" + u16("nothing to see") }] }, requires: ["bom"] },
  { id: "observe-bom-utf16le-labelled-utf8-hit", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, chunks: [{ hex: "fffe" + u16(`<p>${MARK}</p>`) }] }, requires: ["bom"] },
  // an offloaded response (X-Accel-Redirect / X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File, non-empty): the
  // front server sends a file the guard never sees, so a delivered one gets a not_scannable event (reason "offload");
  // a body the app wrote is still scanned and a marker in it refused. requires "offload".
  { id: "block-offload-accel-empty", mode: "block", tripwire: tw(), response: { status: 200, headers: { "x-accel-redirect": "/protected/report.csv" }, chunks: [] }, requires: ["offload"] },
  { id: "block-offload-sendfile-clean-body", mode: "block", tripwire: tw(), response: { status: 200, headers: { "content-type": "text/plain", "x-sendfile": "/srv/files/report.csv" }, chunks: ["see file"] }, requires: ["offload"] },
  { id: "block-offload-litespeed-hit", mode: "block", tripwire: tw(), response: { status: 200, headers: { "x-litespeed-location": "/files/a" }, chunks: [MARK] }, requires: ["offload"] },
  { id: "observe-offload-lighttpd-empty", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "x-lighttpd-send-file": "/srv/a" }, chunks: [] }, requires: ["offload"] },
  // observe + offload + a marker in the app's own body: the offload event first, then the observed one (express() order)
  { id: "observe-offload-hit", mode: "observe", tripwire: tw(), response: { status: 200, headers: { "x-sendfile": "/srv/files/report.csv" }, chunks: [`see ${MARK}`] }, requires: ["offload"] },
  { id: "block-offload-empty-value-ignored", mode: "block", tripwire: tw(), response: { status: 200, headers: { "x-accel-redirect": "" }, chunks: ["plain body"] }, requires: ["offload"] },
];
// maxScan values: the cap each one clamps to, proven by a marker ending at the cap (hit) and one byte later (miss)
const MAXSCAN_INPUTS = [
  { v: null, cap: 65536 }, { v: 100, cap: 256 }, { v: -5, cap: 256 }, { v: 0, cap: 256 }, { v: 1000, cap: 1000 },
  { v: 300.5, cap: 300 }, { v: 1e9, cap: 262144 }, { v: "300", cap: 300, requires: ["untypedOptions"] }, { v: "abc", cap: 65536, requires: ["untypedOptions"] },
];
for (const { v, cap, requires } of MAXSCAN_INPUTS) {
  const name = v === null ? "null" : String(v);
  for (const [suffix, pad] of [["ends-at-cap", cap - MARK.length], ["ends-past-cap", cap - MARK.length + 1]]) {
    responseCases.push({ id: `maxscan-input-${name}-${suffix}`, mode: "block", tripwire: v === null ? tw() : tw({ maxScan: v }), response: { status: 200, headers: {}, chunks: [{ pad }, MARK] }, effectiveMaxScan: cap, ...(requires ? { requires } : {}) });
  }
}

// ---- the oracle ----------------------------------------------------------------------------------------------------
function serve(guard, c) {
  const mw = guard.express();
  return http.createServer((req, res) => {
    mw(req, res, (err) => {
      if (err) { res.statusCode = 599; res.end("mw-err"); return; }
      res.statusCode = c.response.status;
      for (const [k, v] of Object.entries(c.response.headers)) res.setHeader(k, v);
      c.response.chunks.forEach((ch, i) => { res.write(chunkBytes(ch)); if (c.flushAfter === i) res.flushHeaders(); });
      if (c.flushAfter === -1) res.flushHeaders();
      res.end();
    });
  });
}
async function hit(server) {
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await new Promise((resolve, reject) => {
      const rq = http.request({ host: "127.0.0.1", port: server.address().port, method: REQUEST.method, path: REQUEST.url, headers: { ...REQUEST.headers, connection: "close" } }, (res) => {
        const parts = []; res.on("data", (d) => parts.push(d)); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
      });
      rq.on("error", reject); rq.end();
    });
  } finally { server.closeAllConnections?.(); await new Promise((r) => server.close(r)); }
}
const settle = () => new Promise((r) => setTimeout(r, 5));

async function runOption(c) {
  let guard;
  try { guard = createLiveGuard({ mode: "observe", hints: false, onEvent: (e) => events.push(e), ...(c.tripwire === null ? {} : { responseTripwire: c.tripwire }) }); }
  catch (e) { return { throws: classify(String(e.message)) }; }
  var events = [];
  const strs = Array.isArray(c.tripwire?.markers) ? c.tripwire.markers.filter((x) => typeof x === "string") : [];
  const probe = { id: c.id, response: { status: 200, headers: {}, chunks: [strs.join(" ")] } };
  await hit(serve(guard, probe)); await settle();
  const ev = events.find((e) => e.type === "response_tripwire");
  return { on: !!ev, count: ev ? Number(ev.ref) : 0 };
}
async function runResponse(c) {
  const events = [];
  const guard = createLiveGuard({ mode: c.mode, hints: false, onEvent: (e) => events.push(e), ...(c.tripwire === null ? {} : { responseTripwire: c.tripwire }) });
  const r = await hit(serve(guard, c)); await settle();
  const original = bodyOf(c.response.chunks);
  const tev = events.filter((e) => e.type === "response_tripwire");
  for (const e of tev) {   // every event carries only the minimal fields: no query, no marker, never the body
    if (e.method !== "GET" || e.path !== "/export" || e.ruleId !== null || e.userAgent !== REQUEST.headers["user-agent"]) throw new Error(`${c.id}: unexpected event fields ${JSON.stringify(e)}`);
    if (/SECRET|CANARY|HONEY|MARKER-/.test(JSON.stringify(e))) throw new Error(`${c.id}: event leaks a marker or the query`);
  }
  const text = r.body.toString("utf8");
  const out = { status: r.status, body: r.body.equals(original) ? "original" : text === "Forbidden" ? "Forbidden" : `OTHER:${text.slice(0, 60)}`, events: tev.map((e) => ({ action: e.action, ref: e.ref })) };
  if (r.status === 403) {
    out.contentType = r.headers["content-type"];
    out.absentHeaders = Object.keys(c.response.headers).filter((k) => r.headers[k] === undefined);
  } else {
    out.keptHeaders = Object.keys(c.response.headers).filter((k) => r.headers[k] === c.response.headers[k]);
  }
  return out;
}

const doc = {
  formatVersion: 1,
  generatedBy: "node conformance/test/gen-tripwire-cases.mjs (the JavaScript guard is the oracle; --check compares)",
  format: [
    "The opt-in RESPONSE TRIPWIRE (createLiveGuard option responseTripwire: { markers, maxScan?, onTimeout? }), recorded from guard.express() over a real socket.",
    "limits: the bounds every port enforces. Marker length is counted in UTF-16 code units (JS String.length), not code points or bytes. At most markerMaxCount DISTINCT usable markers are kept, in list order; iteration stops at the cap.",
    "options[]: `tripwire` is the option value (null = the option is absent). expect is { throws: 'not a string' | 'not an object' | 'no usable marker' | 'onTimeout' } (create time) or { on, count }: count = distinct markers found in a body holding every string marker of the list joined by ' ' (observe mode, the event's ref).",
    "responses[]: each runs on a FRESH guard (hints off, no other option) with `request` below. The app sets response.status and response.headers, then writes each chunk in order (a chunk is a UTF-8 string, { pad: N } = N bytes of 'x', or { hex: '...' } = those raw bytes, used for a body in another charset), flushing after chunk index `flushAfter` when present, then ends.",
    "expect: status the client gets; body 'original' (every byte the app wrote, unchanged) or 'Forbidden' (the 403 refusal, content-type text/plain, every header the app staged removed: absentHeaders); keptHeaders = app headers delivered unchanged on a non-403; events = the response_tripwire events in order as { action, ref } (ref = the count of distinct markers as a string, null for not_scannable). Every event also has type 'response_tripwire', ruleId null, method 'GET', path '/export' (no query), userAgent from the request, and never a marker or body byte.",
    "Scanning: the first maxScan bytes of the body as sent are decoded as UTF-8 (invalid or cut sequences become U+FFFD) and, when the response's content-type declares another charset, in that charset too (a BOM-less 'utf-16' both little- and big-endian), and in the encoding a leading byte-order mark names whatever the declared charset (FF FE 00 00 = UTF-32LE and UTF-16LE both); a marker found in any reading counts once. Response headers are never scanned. NEVER SILENT: a response that cannot be scanned is delivered with a not_scannable event EVERY time (a content-encoding other than identity; an undecodable charset, or a 206 / Content-Range partial body, when nothing matched); the operator warning (onError) is once per guard per reason. Block mode: a flush scans what is held first (a hit is refused, a clean head goes live); an SSE (text/event-stream) response streams live; a response that went live before maxScan bytes were scanned keeps being counted up to maxScan and a delivered marker is recorded as 'observed'. Observe mode never buffers and records at a full maxScan window, at the end, or when the response closes.",
    "effectiveMaxScan: the cap a maxScan input clamps to (default 65536, clamped to [256, 262144]; a fractional value scans floor(value) bytes). requires: capabilities a port must advertise to run the case (untypedOptions = option values a typed API cannot express; flush = the framework has an explicit flush; charset = the port scans in the response's declared charset; partial = the port flags a clean 206 / Content-Range body not_scannable; bom = the port also reads the body in the encoding a leading byte-order mark names (UTF-8 / UTF-16LE / UTF-16BE / UTF-32LE / UTF-32BE), whatever the declared charset; offload = a delivered response with a non-empty X-Accel-Redirect / X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File header gets a not_scannable event, its own body still scanned); a case a port cannot run is SKIPPED, never failed.",
    "expectStrict (hand-written, not recorded from the JS guard): the never-silent answer, kept on the cases where older JS releases answered differently. The JS guard now records exactly this answer as `expect` (the generator fails if the two differ), so a port may read either; ports read expectStrict when present.",
  ],
  limits: { markerMinLength: 8, markerMaxLength: 512, markerMaxCount: 256, maxScan: { default: 65536, min: 256, max: 262144 }, refusal: { status: 403, text: "Forbidden", contentType: "text/plain" } },
  request: REQUEST,
  options: [],
  responses: [],
};
for (const c of optionCases) doc.options.push({ ...c, expect: await runOption(c) });
for (const c of responseCases) {
  const expect = await runResponse(c);
  if (c.expectStrict && JSON.stringify(expect) !== JSON.stringify(c.expectStrict)) { console.error(`${c.id}: the guard answers ${JSON.stringify(expect)}, expectStrict says ${JSON.stringify(c.expectStrict)}`); process.exit(1); }
  doc.responses.push({ ...c, expect });
}

const text = JSON.stringify(doc, null, 1) + "\n";
if (process.argv.includes("--check")) {
  let old = ""; try { old = readFileSync(OUT, "utf8"); } catch { /* missing */ }
  if (old !== text) { console.error("tripwire-cases.json differs from the guard's answers: run node conformance/test/gen-tripwire-cases.mjs"); process.exit(1); }
  console.log(`tripwire-cases.json matches the guard (${doc.options.length} option cases, ${doc.responses.length} response cases)`);
} else {
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT} (${doc.options.length} option cases, ${doc.responses.length} response cases)`);
}
