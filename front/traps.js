// XDefend front door: the trap settings (decoy routes, canary keys, honey records, strict uploads, repeat-source limits,
// response tripwire), read from environment variables (or files they name) and checked BEFORE the server starts.
// Node only (it reads files): the Cloudflare Worker adapter does not import it.
//
// Every value is checked the way the library would use it, and more strictly where the library would quietly drop or
// clamp a value: a bad value stops the server with a message naming the variable and the entry number. A message never
// carries a canary key or a tripwire marker (only its position and length).
import { readFileSync } from "node:fs";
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

export const DEFAULT_HONEY_HEADER = "x-xdefend-honey";
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEADER = /^[a-z0-9-]{1,64}$/;
const SHA = /^sha256:([0-9a-f]{64})$/i;
const fail = (m) => { throw new Error(`xdefend: ${m}`); };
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
function entries(env, name, withFile) {
  const fileName = `${name}_FILE`;
  const inline = env[name], path = withFile ? env[fileName] : undefined;
  if (given(inline) && given(path)) fail(`set ${name} or ${fileName}, not both`);
  if (given(path)) {
    let buf;
    try { buf = readFileSync(String(path).trim()); } catch (e) { fail(`${fileName}: cannot read ${String(path).trim()} (${e && e.code ? e.code : "error"})`); }
    if (buf.length > LIMITS.listFileBytes) fail(`${fileName}: the file is larger than ${LIMITS.listFileBytes} bytes`);
    return { from: fileName, items: buf.toString("utf8").split(/\r?\n/).map((s) => s.trim()).filter((s) => s && !s.startsWith("#")) };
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
  return p;
}

/**
 * Read and check the trap settings. `front` is "proxy" (the reverse proxy) or "auth" (forward-auth): the proxy-only
 * settings stop a forward-auth server from starting, since it never sees a body or a response.
 * Canary keys are hashed here (sha256, as the decoy guard compares them) and the plain values are dropped.
 * @param {Record<string, string | undefined>} env
 * @param {"proxy"|"auth"} [front]
 * @returns {Promise<{ guardOptions: object, tripwire: null | { markers: string[], maxScan: number, onTimeout: "open"|"closed" }, honey: null | { header: string },
 *   summary: { decoyRoutes: number, canaryKeys: number, honeyRecords: number, tripwireMarkers: number, strictUploads: boolean, repeatLimit: string, blockSeconds: number | null } }>}
 */
export async function trapOptions(env = {}, front = "proxy") {
  if (front !== "proxy" && front !== "auth") fail(`trapOptions: front must be "proxy" or "auth"`);
  if (front === "auth") {
    const set = PROXY_ONLY.filter((n) => given(env[n]));
    if (set.length) fail(`${set.join(", ")} work in the reverse proxy only: forward-auth never sees the request body or the response (run the proxy, XDEFEND_FRONT_MODE=proxy, for these)`);
  }
  const guardOptions = {};
  const summary = { decoyRoutes: 0, canaryKeys: 0, honeyRecords: 0, tripwireMarkers: 0, strictUploads: false, repeatLimit: "default", blockSeconds: null };

  // decoy routes: "path" or "id=path"
  const routes = [];
  { const { from, items } = entries(env, "XDEFEND_DECOY_ROUTES", false);
    const seen = new Set();
    items.forEach((s, i) => {
      const [id, p] = s.startsWith("/") ? [null, s] : pair(from, i, s, "/path");
      const path = routePath(from, i, p);
      if (seen.has(path)) fail(`${from}: entry ${i + 1} repeats a path`);
      seen.add(path);
      routes.push({ decoyId: id || `route:${path}`, path });
    }); }

  // canary keys: "id=value" (hashed here) or "id=sha256:<64 hex>"; never echoed
  const canaries = [];
  { const { from, items } = entries(env, "XDEFEND_CANARY_KEYS", true);
    for (let i = 0; i < items.length; i++) {
      const [id, v] = pair(from, i, items[i], "key");
      const m = SHA.exec(v);
      if (m) { canaries.push({ decoyId: id, sha256: m[1].toLowerCase() }); continue; }
      if (v.length < LIMITS.canary.minLen || v.length > LIMITS.canary.maxLen || /[\s\x00-\x1f\x7f]/.test(v)) {
        fail(`${from}: entry ${i + 1} is ${v.length} characters; a canary key must be ${LIMITS.canary.minLen}-${LIMITS.canary.maxLen} characters with no spaces (or "id=sha256:<64 hex>")`);
      }
      canaries.push({ decoyId: id, sha256: await canarySha256(v) });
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
  { const { from, items } = entries(env, "XDEFEND_HONEY_RECORDS", false);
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
    if (!records.length) fail("XDEFEND_HONEY_HEADER is set but XDEFEND_HONEY_RECORDS is not");
    honey = { header: h };
  } else if (records.length) honey = { header: DEFAULT_HONEY_HEADER };

  if (routes.length || canaries.length || records.length) {
    guardOptions.decoys = createDecoyGuard({ routes, canaries, records, ...(credentialHeaders ? { credentialHeaders } : {}) });
  }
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
  { const { from, items } = entries(env, "XDEFEND_TRIPWIRE_MARKERS", true);
    const M = LIMITS.marker;
    if (items.length > M.maxCount) fail(`${from}: at most ${M.maxCount} markers (got ${items.length})`);
    items.forEach((m, i) => { if (m.length < M.minLen || m.length > M.maxLen) fail(`${from}: entry ${i + 1} is ${m.length} characters; each marker must be ${M.minLen}-${M.maxLen} characters`); });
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
    if (markers.length) { tripwire = { markers, maxScan, onTimeout }; summary.tripwireMarkers = markers.length; } }

  return { guardOptions, tripwire, honey, summary };
}
