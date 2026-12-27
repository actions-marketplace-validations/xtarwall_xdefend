// XDefend front door: the trap settings (decoy routes, canary keys, honey records, strict uploads, repeat-source limits,
// response tripwire), read from environment variables (or files they name) and checked BEFORE anything is served.
// PURE AND SYNC: no node: import, no file system and no hashing of its own (the caller passes readFile, and builds the
// decoy guard with decoysSync / decoysAsync), so every runtime parses the same way: the proxy and forward-auth (through
// traps.js, which reads files), the Lambda / Cloud Functions / Azure Functions wrappers and the Cloudflare Worker.
//
// Every value is checked the way the library would use it, and more strictly where the library would quietly drop or
// clamp a value: a bad value stops the server with a message naming the variable and the entry number. A message never
// carries a canary key or a tripwire marker (only its position and length).
import { createDecoyGuard, canarySha256 } from "@xtarwall/xdefend";

/** the library's own ranges (guard.js GUARD, and the response tripwire's marker / maxScan bounds); a test checks they match */
export const LIMITS = Object.freeze({
  blockSeconds: Object.freeze({ min: 0, max: 86_400 }),
  repeat: Object.freeze({ matches: Object.freeze({ min: 2, max: 10_000 }), perSeconds: Object.freeze({ min: 1, max: 3600 }), holdSeconds: Object.freeze({ min: 1, max: 3600 }) }),
  marker: Object.freeze({ minLen: 8, maxLen: 512, maxCount: 256 }),
  maxScan: Object.freeze({ default: 65_536, min: 256, max: 262_144 }),
  canary: Object.freeze({ minLen: 8, maxLen: 4096 }),
  listFileBytes: 1_048_576,
});

/** the settings only the reverse proxy can act on: forward-auth never sees a request body or a response */
export const PROXY_ONLY = Object.freeze(["XDEFEND_TRIPWIRE_MARKERS", "XDEFEND_TRIPWIRE_MARKERS_FILE", "XDEFEND_TRIPWIRE_MAX_SCAN", "XDEFEND_TRIPWIRE_ON_TIMEOUT", "XDEFEND_HONEY_RECORDS", "XDEFEND_HONEY_HEADER", "XDEFEND_STRICT_UPLOADS"]);
const TRIPWIRE = PROXY_ONLY.filter((n) => n.startsWith("XDEFEND_TRIPWIRE_"));
/** what each front refuses, and why (a setting a front cannot act on stops it: it must never be a silent no-op) */
const REFUSED = Object.freeze({
  proxy: [],
  auth: [PROXY_ONLY, "work in the reverse proxy only: forward-auth never sees the request body or the response (run the proxy, XDEFEND_FRONT_MODE=proxy, for these)"],
  // the Lambda / Cloud Functions / Azure Functions wrappers hand the request to your code in the same process: they never
  // see the response as it is sent, and they read a body the platform already parsed
  function: [PROXY_ONLY, "are not supported by this wrapper (it never sees your function's response, and the platform parses the body first): run the front-door proxy container for these"],
  // the Worker: the response tripwire is the library's own Worker scan; honey records and strict uploads are not wired
  worker: [PROXY_ONLY.filter((n) => !TRIPWIRE.includes(n)), "are not supported on the Cloudflare Worker adapter: run the front-door proxy container for these"],
});

export const DEFAULT_HONEY_HEADER = "x-xdefend-honey";
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEADER = /^[a-z0-9-]{1,64}$/;
const SHA = /^sha256:([0-9a-f]{64})$/i;
const fail = (m) => { throw new Error(`xdefend: ${m}`); };
const utf8Len = (v) => new TextEncoder().encode(v).length;
/** every trap setting name: any other name under these prefixes is a typo (or a *_FILE that does not exist) and stops
 *  the server, naming it, so a misspelt setting never leaves a protection off. Other XDEFEND_* names belong to the
 *  adapters and the language ports and are not judged here. */
export const TRAP_NAMES = Object.freeze(["XDEFEND_DECOY_ROUTES", "XDEFEND_DECOY_ROUTES_FILE", "XDEFEND_CANARY_KEYS", "XDEFEND_CANARY_KEYS_FILE", "XDEFEND_CANARY_HEADERS",
  "XDEFEND_HONEY_RECORDS", "XDEFEND_HONEY_RECORDS_FILE", "XDEFEND_HONEY_HEADER", "XDEFEND_TRIPWIRE_MARKERS", "XDEFEND_TRIPWIRE_MARKERS_FILE", "XDEFEND_TRIPWIRE_MAX_SCAN",
  "XDEFEND_TRIPWIRE_ON_TIMEOUT", "XDEFEND_STRICT_UPLOADS", "XDEFEND_REPEAT_LIMIT", "XDEFEND_BLOCK_SECONDS"]);
const TRAP_PREFIX = /^XDEFEND_(?:DECOY|CANARY|HONEY|TRIPWIRE|STRICT|REPEAT|BLOCK)_/;
/** header names the honey header can never be: the proxy deletes it from every request and response, so these would
 *  strip credentials, cookies, framing, routing or forwarding from all traffic */
const RESERVED_HEADER = new Set(["authorization", "proxy-authorization", "cookie", "set-cookie", "host", "transfer-encoding", "connection", "keep-alive",
  "upgrade", "te", "trailer", "location", "forwarded", "x-real-ip", "via", "accept-encoding", "range", "if-range", "x-api-key", "etag", "vary", "cache-control"]);
const reservedHeader = (h) => RESERVED_HEADER.has(h) || /^(?:content-|x-forwarded-|proxy-|sec-|access-control-)/.test(h);
const given = (v) => v !== undefined && v !== null && String(v).trim() !== "";
const ON = /^(?:1|true|yes|on)$/i, OFF = /^(?:0|false|no|off)$/i;

/** a whole number in [min, max], or a refusal naming the variable */
function int(name, v, { min, max }) {
  const s = String(v).trim();
  if (!/^\d+$/.test(s) || Number(s) < min || Number(s) > max) fail(`${name} must be a whole number from ${min} to ${max} (got "${s.slice(0, 40)}")`);
  return Number(s);
}
/** an on/off switch; anything else is refused (a typo must not leave a protection off) */
function flag(name, v) {
  if (!given(v)) return false;
  const s = String(v).trim();
  if (ON.test(s)) return true;
  if (OFF.test(s)) return false;
  fail(`${name} must be 1 or 0 (got "${s.slice(0, 40)}")`);
}

/** the entries of a list setting: NAME (comma-separated) or NAME_FILE (one entry per line; blank lines and lines
 *  starting with '#' are skipped). Both set = refused. Surrounding spaces are trimmed. */
function entries(env, name, withFile, readFile) {
  const fileName = `${name}_FILE`;
  const inline = env[name], path = withFile ? env[fileName] : undefined;
  if (given(inline) && given(path)) fail(`set ${name} or ${fileName}, not both`);
  if (given(path)) {
    if (typeof readFile !== "function") fail(`${fileName}: this runtime has no file system: set ${name} instead (from a secret)`);
    let buf;
    try { buf = readFile(String(path).trim()); } catch (e) { fail(`${fileName}: cannot read ${String(path).trim()} (${e && e.code ? e.code : "error"})`); }
    if (buf.length > LIMITS.listFileBytes) fail(`${fileName}: the file is larger than ${LIMITS.listFileBytes} bytes`);
    return { from: fileName, items: new TextDecoder().decode(buf).split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#")) };
  }
  if (given(inline)) return { from: name, items: String(inline).split(",").map((s) => s.trim()).filter(Boolean) };
  return { from: name, items: [] };
}

/** "id=value" -> [id, value]; the id is checked, the value is returned as-is */
function pair(from, i, s, what) {
  const k = s.indexOf("=");
  if (k <= 0) fail(`${from}: entry ${i + 1} must be "id=${what}"`);
  const id = s.slice(0, k).trim(), value = s.slice(k + 1).trim();
  if (!ID.test(id)) fail(`${from}: entry ${i + 1} has an id that is not 1-128 letters, digits, '.', '_', ':' or '-' (starting with a letter or digit)`);
  return [id, value];
}

/** a decoy route path: starts with '/', no query, fragment, space or control character, no '.' / '..' segment, at most 256 */
function routePath(from, i, p) {
  if (!p.startsWith("/") || p.length > 256 || /[\s?#\x00-\x1f\x7f]/.test(p) || p.split("/").some((seg) => seg === "." || seg === "..")) {
    fail(`${from}: entry ${i + 1} is not a path such as /wp-admin-old (it must start with '/', at most 256 characters, no query, spaces or '.' segments)`);
  }
  // XD042B: the decoy guard also matches a route by its canonical form, so a route that is not already canonical would
  // trap another path: "/..;/", "/%2e%2e" and "/;" resolve to "/" (every visitor of the homepage), "/.;/admin" to "/admin"
  // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
  if (p === "/") fail(`${from}: entry ${i + 1} ("/") is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as /admin-old`);
  const c = canonicalRoute(p);
  if (c !== p) fail(`${from}: entry ${i + 1} (${JSON.stringify(p)}) resolves to ${JSON.stringify(c)} once dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved, so requests to ${JSON.stringify(c)} would be trapped: configure the resolved path itself`);
  return p.length > 1 ? p.replace(/\/+$/, "") || "/" : p;   // "/trap/" is stored as "/trap": the request matches with or without the '/'
}
/** client.js canonicalPath (conformance/README.md "Decoy path canonical form"), case kept; copied so this file stays pure.
 *  front/test/proxy.test.js ("XD042B: XDEFEND_DECOY_ROUTES refuses a route that is not already canonical") replays
 *  conformance/decoy-path-cases.json routeChecks through parseTraps, so it cannot drift. */
function canonicalRoute(s) {
  const segs = s.split("/");
  const out = [];
  let trailing = false;
  for (let i = 1; i < segs.length; i++) {
    const seg = segs[i].split(";", 1)[0].replace(/%([0-9A-Fa-f]{2})/g, (m, h) => { const ch = String.fromCharCode(parseInt(h, 16)); return /^[A-Za-z0-9\-._~]$/.test(ch) ? ch : m; });
    if (seg === "" || seg === ".") { trailing = true; continue; }
    if (seg === "..") { out.pop(); trailing = true; continue; }
    out.push(seg);
    trailing = false;
  }
  return "/" + out.join("/") + (trailing && out.length ? "/" : "");
}
/** the spelling two routes are compared by for repeats (the front door matches decoys case-insensitively) */
const routeKey = (p) => p.toLowerCase().replace(/\/{2,}/g, "/");

/**
 * Read and check the trap settings, synchronously. `front` = "proxy" (the reverse proxy), "auth" (forward-auth),
 * "function" (the Lambda / Cloud Functions / Azure Functions wrappers) or "worker" (the Cloudflare Worker): settings a
 * front cannot act on stop it with a message naming them. readFile(path) -> bytes is the caller's (none: a *_FILE
 * setting is refused). Canary keys are NOT hashed here: `decoys` is the decoy guard's spec, built with decoysSync(spec,
 * hashSync) or await decoysAsync(spec); a plain key lives only in that spec until it is built.
 * @param {Record<string, string | undefined>} env
 * @param {{ front?: "proxy"|"auth"|"function"|"worker", readFile?: (path: string) => Uint8Array }} [o]
 * @returns {{ decoys: null | { routes: object[], canaries: ({ decoyId: string, sha256: string } | { decoyId: string, value: string })[], records: object[], credentialHeaders?: string[] },
 *   guardOptions: object, tripwire: null | { markers: string[], maxScan: number, onTimeout: "open"|"closed" }, honey: null | { header: string }, summary: object }}
 */
export function parseTraps(env = {}, { front = "proxy", readFile } = {}) {
  if (!Object.hasOwn(REFUSED, front)) fail(`parseTraps: front must be "proxy", "auth", "function" or "worker"`);
  if (REFUSED[front].length) {
    const set = REFUSED[front][0].filter((n) => given(env[n]));
    if (set.length) fail(`${set.join(", ")} ${REFUSED[front][1]}`);
  }
  const typo = Object.keys(env).filter((n) => TRAP_PREFIX.test(n) && !TRAP_NAMES.includes(n) && given(env[n]));
  if (typo.length) fail(`unknown setting ${typo.join(", ")}: the trap settings are ${TRAP_NAMES.join(", ")}`);
  const guardOptions = {};
  const summary = { decoyRoutes: 0, canaryKeys: 0, honeyRecords: 0, tripwireMarkers: 0, strictUploads: false, repeatLimit: "default", blockSeconds: null };
  // decoy routes: "path" or "id=path"
  const routes = [];
  { const { from, items } = entries(env, "XDEFEND_DECOY_ROUTES", true, readFile);
    const seen = new Set();
    items.forEach((s, i) => {
      const [id, p] = s.startsWith("/") ? [null, s] : pair(from, i, s, "/path");
      const path = routePath(from, i, p);
      if (seen.has(routeKey(path))) fail(`${from}: entry ${i + 1} repeats a path`);
      seen.add(routeKey(path));
      routes.push({ decoyId: id || `route:${path}`, path });
    }); }

  // canary keys: "id=value" (hashed when the decoy guard is built) or "id=sha256:<64 hex>"; never echoed
  const canaries = [];
  { const { from, items } = entries(env, "XDEFEND_CANARY_KEYS", true, readFile);
    for (let i = 0; i < items.length; i++) {
      const [id, v] = pair(from, i, items[i], "key");
      const m = SHA.exec(v);
      if (m) { canaries.push({ decoyId: id, sha256: m[1].toLowerCase() }); continue; }
      // a mistyped hash would otherwise become a plain key whose value is the text "sha256:..." and never fire
      if (/^sha256:/i.test(v)) fail(`${from}: entry ${i + 1} looks like a sha256 hash but is not "sha256:" followed by exactly 64 hex digits`);
      if (v.length < LIMITS.canary.minLen || v.length > LIMITS.canary.maxLen || /[\s\x00-\x1f\x7f]/.test(v)) {
        fail(`${from}: entry ${i + 1} is ${v.length} characters; a canary key must be ${LIMITS.canary.minLen}-${LIMITS.canary.maxLen} characters with no spaces (or "id=sha256:<64 hex>")`);
      }
      canaries.push({ decoyId: id, value: v });
    } }
  let credentialHeaders;
  if (given(env.XDEFEND_CANARY_HEADERS)) {
    credentialHeaders = String(env.XDEFEND_CANARY_HEADERS).split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    const bad = credentialHeaders.findIndex((h) => !HEADER.test(h));
    if (!credentialHeaders.length || bad >= 0) fail("XDEFEND_CANARY_HEADERS must be header names (letters, digits, '-'), comma-separated");
    if (!canaries.length) fail("XDEFEND_CANARY_HEADERS is set but no canary keys are (XDEFEND_CANARY_KEYS or XDEFEND_CANARY_KEYS_FILE)");
  }

  // honey records: "id=ref"; the upstream names the record it served in a response header (proxy only)
  const records = [];
  let honey = null;
  { const { from, items } = entries(env, "XDEFEND_HONEY_RECORDS", true, readFile);
    const seen = new Set();
    items.forEach((s, i) => {
      const [id, ref] = pair(from, i, s, "record-ref");
      if (!ref || ref.length > 256 || /[\x00-\x1f\x7f]/.test(ref)) fail(`${from}: entry ${i + 1} needs a record ref of 1-256 printable characters`);
      if (seen.has(ref)) fail(`${from}: entry ${i + 1} repeats a record ref`);
      seen.add(ref);
      records.push({ decoyId: id, ref });
    }); }
  if (given(env.XDEFEND_HONEY_HEADER)) {
    const h = String(env.XDEFEND_HONEY_HEADER).trim().toLowerCase();
    if (!HEADER.test(h)) fail("XDEFEND_HONEY_HEADER must be one header name (letters, digits, '-')");
    if (reservedHeader(h) || (credentialHeaders || ["authorization", "x-api-key"]).includes(h)) fail(`XDEFEND_HONEY_HEADER cannot be "${h}": the proxy strips it from every request and response (use a name of your own, such as ${DEFAULT_HONEY_HEADER})`);
    if (!records.length) fail("XDEFEND_HONEY_HEADER is set but XDEFEND_HONEY_RECORDS is not");
    honey = { header: h };
  } else if (records.length) honey = { header: DEFAULT_HONEY_HEADER };

  // ignoreCase: the front door matches decoy routes case-insensitively (an upstream may route /WP-ADMIN-OLD to /wp-admin-old)
  const decoys = routes.length || canaries.length || records.length ? { routes, canaries, records, ignoreCase: true, ...(credentialHeaders ? { credentialHeaders } : {}) } : null;
  summary.decoyRoutes = routes.length; summary.canaryKeys = canaries.length; summary.honeyRecords = records.length;

  // how long a source that touched a decoy (route, canary key, honey record) is answered 403 in block mode
  if (given(env.XDEFEND_BLOCK_SECONDS)) guardOptions.blockSeconds = summary.blockSeconds = int("XDEFEND_BLOCK_SECONDS", env.XDEFEND_BLOCK_SECONDS, LIMITS.blockSeconds);

  // repeat-source limits: "off", or "matches/perSeconds/holdSeconds" (block mode: a source with that many rule matches
  // in that window is answered 429 for holdSeconds)
  if (given(env.XDEFEND_REPEAT_LIMIT)) {
    const s = String(env.XDEFEND_REPEAT_LIMIT).trim();
    if (OFF.test(s)) { guardOptions.rateLimit = false; summary.repeatLimit = "off"; }
    else {
      const parts = s.split("/");
      if (parts.length !== 3) fail(`XDEFEND_REPEAT_LIMIT must be "off" or matches/perSeconds/holdSeconds, such as 10/60/60 (got "${s.slice(0, 40)}")`);
      const R = LIMITS.repeat;
      guardOptions.rateLimit = { matches: int("XDEFEND_REPEAT_LIMIT matches", parts[0], R.matches), perSeconds: int("XDEFEND_REPEAT_LIMIT perSeconds", parts[1], R.perSeconds), holdSeconds: int("XDEFEND_REPEAT_LIMIT holdSeconds", parts[2], R.holdSeconds) };
      summary.repeatLimit = `${guardOptions.rateLimit.matches}/${guardOptions.rateLimit.perSeconds}/${guardOptions.rateLimit.holdSeconds}`;
    }
  }

  // strict uploads (proxy): a body the rules could not fully read, whatever its Content-Type (bytes that are not clean
  // text in the declared charset, compressed, or past XDEFEND_MAX_BODY)
  // is refused in block mode (rule body.unscanned). Needs body reading on.
  if (flag("XDEFEND_STRICT_UPLOADS", env.XDEFEND_STRICT_UPLOADS)) {
    if (given(env.XDEFEND_INSPECT_BODY) && OFF.test(String(env.XDEFEND_INSPECT_BODY).trim())) fail("XDEFEND_STRICT_UPLOADS needs body reading: it cannot be used with XDEFEND_INSPECT_BODY=0");
    guardOptions.strictUploads = true; summary.strictUploads = true;
  }

  // response tripwire (proxy): markers that must never leave in a response
  let tripwire = null;
  { const { from, items } = entries(env, "XDEFEND_TRIPWIRE_MARKERS", true, readFile);
    const M = LIMITS.marker;
    if (items.length > M.maxCount) fail(`${from}: at most ${M.maxCount} markers (got ${items.length})`);
    // at least minLen characters (the library's own floor) and at most maxLen UTF-8 BYTES: the scan bound (maxScan) is
    // in bytes, and a marker within both is one the library keeps (it counts characters, never more than the bytes)
    items.forEach((m, i) => { const n = utf8Len(m); if (m.length < M.minLen || n > M.maxLen) fail(`${from}: entry ${i + 1} is ${m.length} characters; each marker must be ${M.minLen}-${M.maxLen} characters and at most ${M.maxLen} bytes in UTF-8 (this one is ${n} bytes)`); });
    const markers = [...new Set(items)];
    let maxScan = LIMITS.maxScan.default;
    if (given(env.XDEFEND_TRIPWIRE_MAX_SCAN)) {
      if (!markers.length) fail("XDEFEND_TRIPWIRE_MAX_SCAN is set but no markers are (XDEFEND_TRIPWIRE_MARKERS or XDEFEND_TRIPWIRE_MARKERS_FILE)");
      maxScan = int("XDEFEND_TRIPWIRE_MAX_SCAN", env.XDEFEND_TRIPWIRE_MAX_SCAN, LIMITS.maxScan);
    }
    // what a block-mode scan does when the response has neither reached maxScan bytes nor ended within the scan bound
    // (1 s from the response headers): "open" (default) delivers the scanned bytes and streams the rest unscanned,
    // "closed" refuses it 403. The bytes held so far are scanned first either way (a marker there is a normal hit).
    let onTimeout = "open";
    if (given(env.XDEFEND_TRIPWIRE_ON_TIMEOUT)) {
      if (!markers.length) fail("XDEFEND_TRIPWIRE_ON_TIMEOUT is set but no markers are (XDEFEND_TRIPWIRE_MARKERS or XDEFEND_TRIPWIRE_MARKERS_FILE)");
      const v = String(env.XDEFEND_TRIPWIRE_ON_TIMEOUT).trim().toLowerCase();
      if (v !== "open" && v !== "closed") fail(`XDEFEND_TRIPWIRE_ON_TIMEOUT must be "open" or "closed" (got "${String(env.XDEFEND_TRIPWIRE_ON_TIMEOUT).trim().slice(0, 16)}")`);
      onTimeout = v;
    }
    const longest = markers.reduce((a, m) => Math.max(a, utf8Len(m)), 0);
    if (longest > maxScan) fail(`${from}: a marker is ${longest} bytes, longer than XDEFEND_TRIPWIRE_MAX_SCAN (${maxScan}): it could never be found`);
    if (markers.length) { tripwire = { markers, maxScan, onTimeout }; summary.tripwireMarkers = markers.length; } }

  return { decoys, guardOptions, tripwire, honey, summary };
}

const canaryList = (spec, hash) => spec.canaries.map((c) => (c.sha256 ? c : { decoyId: c.decoyId, sha256: String(hash(c.value)).toLowerCase() }));
/** the decoy guard from parseTraps' spec, plain canary keys hashed with hashSync(value) -> sha256 hex (UTF-8, as
 *  canarySha256); undefined when there is nothing to guard */
export function decoysSync(spec, hashSync) {
  if (!spec) return undefined;
  if (spec.canaries.some((c) => !c.sha256) && typeof hashSync !== "function") fail("decoysSync: a plain canary key needs a sha256 function");
  return createDecoyGuard({ ...spec, canaries: canaryList(spec, hashSync) });
}
/** the same, hashing with Web Crypto (canarySha256): for runtimes with no synchronous sha256 (the Cloudflare Worker) */
export async function decoysAsync(spec) {
  if (!spec) return undefined;
  const hashes = new Map();
  for (const c of spec.canaries) if (!c.sha256) hashes.set(c.value, await canarySha256(c.value));
  return createDecoyGuard({ ...spec, canaries: canaryList(spec, (v) => hashes.get(v)) });
}
