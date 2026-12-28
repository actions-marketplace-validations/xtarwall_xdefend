// Xtarwall decoy guard: the piece the CUSTOMER adds to THEIR OWN app. Plain JavaScript, no dependencies and
// no network code, so the same file runs in Node 20+ (Express or plain node:http) and in a Cloudflare Worker.
// Copy it into your app as-is. Guide: README.md.
//
// What it does, and nothing more:
//   - a request to one of YOUR decoy routes gets an ordinary 404 and counts as a touch;
//   - a request that presents one of YOUR canary keys (Authorization / x-api-key, or a header you name) gets a 401
//     and counts as a touch;
//   - your code calls recordRead(ref, req) when it reads one of YOUR honey records, and that read counts as a touch;
//   - optional (blockSeconds > 0, off by default): the IP that touched a decoy gets a 403 from THIS guard, in THIS
//     process, for that long (held in memory: not shared between instances, lost on restart). It never contacts the
//     intruder.
//   - a touch is reported only when you plug in a reporter (createDecoyReporter from the separate
//     @xtarwall/xdefend-console package), which signs the report and sends it to your console, with retries. Without
//     one, nothing leaves the process: this file has no network code at all (least privilege).
// Ordinary requests never match: a decoy route is a path your pages never link to, a canary is compared by sha256
// against the exact values you planted, and a honey record is a row your code never returns to a real user.
// A report carries ids, time and the request's IP / ASN / country / user agent / method / path (no query string,
// never a body).

const enc = new TextEncoder();
const hex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
/** sha256 hex of a string (use it once to turn a planted canary value into the hash you configure). */
export async function canarySha256(value) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(String(value)))); }

/** WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was stolen
 *  from. A closed list: anything else is refused when the decoy guard is built. avad.js and guard.js keep the same list
 *  (each file stays copyable on its own; test/canary-location.test.js keeps the copies equal). docs/CANARY-LOCATIONS.md. */
export const CANARY_LOCATIONS = Object.freeze(["env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"]);

const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/**
 * Mint one DISTINCT canary per location (so one hit names one location). Returns `plant` (the values to put in place,
 * shown to you once: keep them out of logs and out of this guard's config) and `canaries` (what you pass to
 * createDecoyGuard: decoyId, sha256, location; never the value).
 * @param {string[]} locations each one of CANARY_LOCATIONS, no repeats
 * @param {{ prefix?: string, idPrefix?: string, length?: number }} [opts] prefix: the start of each value, shaped like your
 *   real keys (default "key_"); idPrefix: the start of each decoyId (default "canary-"); length: random characters (default 32, 16 to 128)
 */
/** real vendor key shapes a canary must never imitate (secret scanners and push protection act on them) */
const VENDOR_KEY_PREFIXES = Object.freeze(["sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_"]);
export async function mintCanaries(locations, opts = {}) {
  if (!Array.isArray(locations) || locations.length === 0) throw new Error("mintCanaries: locations must be a non-empty array");
  const o = opts || {};
  // review PR #105: no default prefix (a documented default is a shape a thief can skip), and never a real vendor's key
  // shape (a canary must not trip a provider's secret scanner or be tried at the vendor instead of at your app)
  if (typeof o.prefix !== "string" || !/^[A-Za-z][A-Za-z0-9_-]{1,15}$/.test(o.prefix)) throw new Error("mintCanaries: opts.prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)");
  const lower = o.prefix.toLowerCase();
  const vendor = VENDOR_KEY_PREFIXES.find((v) => lower.startsWith(v));
  if (vendor) throw new Error(`mintCanaries: prefix ${JSON.stringify(o.prefix)} looks like a real vendor key (${vendor}); use a prefix of your own`);
  const prefix = o.prefix;
  const idPrefix = o.idPrefix === undefined ? "canary-" : String(o.idPrefix);
  const len = o.length === undefined ? 32 : Number(o.length);
  if (!Number.isInteger(len) || len < 16 || len > 128) throw new Error("mintCanaries: length must be an integer from 16 to 128");
  const seen = new Set();
  const plant = [];
  const canaries = [];
  for (const location of locations) {
    if (!CANARY_LOCATIONS.includes(location)) throw new Error(`mintCanaries: location ${JSON.stringify(location)} is not one of ${CANARY_LOCATIONS.join(", ")}`);
    if (seen.has(location)) throw new Error(`mintCanaries: location ${location} is listed twice (one canary per location)`);
    seen.add(location);
    // rejection sampling: 62 does not divide 256, so bytes >= 248 are drawn again (no bias)
    let value = prefix;
    while (value.length < prefix.length + len) {
      for (const b of crypto.getRandomValues(new Uint8Array(len))) { if (b < 248 && value.length < prefix.length + len) value += B62[b % 62]; }
    }
    const decoyId = `${idPrefix}${location}`;
    plant.push({ decoyId, location, value });
    canaries.push({ decoyId, sha256: await canarySha256(value), location });
  }
  return { plant, canaries };
}

function headerOf(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === "function") return headers.get(name) ?? undefined;
  const v = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}
function pathOnly(url) {
  const s = String(url || "/");
  let p;
  if (/^https?:\/\//i.test(s)) p = absolutePath(s); else p = s.split(/[?#]/, 1)[0];
  return p || "/";
}
/** XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
 *  replayed from conformance/decoy-path-cases.json). In this order: split on a literal '/' only; per segment cut at the
 *  first RAW ';' (Tomcat/Spring ";params"; an encoded %3B stays literal text here); percent-decode ONLY an unreserved
 *  character (%61 -> a, %2e -> '.'), one pass (%2561 stays); drop "" and "." segments ("//" collapses), ".." pops one
 *  segment and never climbs above the root. The result ends in '/' when the LAST segment (after the cut and the decode)
 *  is "", "." or ".." (RFC 3986), so "/wp-backup/;x" and "/wp-backup/." keep their slash. ignoreCase folds ASCII A-Z only.
 *  NEVER decoded into structure: %2F, %5C, '\\' and %3B stay literal (decoding them can make a real Express/Go/Rails path a
 *  decoy hit). A path that does not start with '/' is left as it is. */
function canonicalPath(p, ignoreCase) {
  const s = String(p);
  if (!s.startsWith("/")) return ignoreCase ? asciiLower(s) : s;
  const segs = s.split("/");
  const out = [];
  let trailing = false;
  for (let i = 1; i < segs.length; i++) {
    const seg = segs[i].split(";", 1)[0].replace(/%([0-9A-Fa-f]{2})/g, (m, h) => { const c = String.fromCharCode(parseInt(h, 16)); return /^[A-Za-z0-9\-._~]$/.test(c) ? c : m; });
    if (seg === "" || seg === ".") { trailing = true; continue; }
    if (seg === "..") { out.pop(); trailing = true; continue; }
    out.push(seg);
    trailing = false;
  }
  const c = "/" + out.join("/") + (trailing && out.length ? "/" : "");
  return ignoreCase ? asciiLower(c) : c;
}
/** XD042B: refuse a decoy route whose canonical form (canonicalPath, case kept) is not the route itself: the canonical
 *  lookup would make it trap requests to that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and
 *  message in all 8 ports and the front door (conformance/decoy-path-cases.json routeChecks). XD045: "/" is refused too. */
function refuseNonCanonicalRoute(path) {
  const r = String(path);
  // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
  if (r === "/") throw new Error(`decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old"`);
  const c = canonicalPath(r, false);
  if (c !== r) {
    throw new Error(`decoy guard: route ${JSON.stringify(r)} is not a plain path: it resolves to ${JSON.stringify(c)} (dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved before matching), so requests to ${JSON.stringify(c)} would be trapped; configure the resolved path itself`);
  }
}
function asciiLower(s) { return s.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32)); }
/** the credential strings a request presents in the configured headers (Bearer value, Basic user and password); each
 *  [value, basic, header, scheme]: basic = it came in HTTP Basic credentials (a browser caches and resends those on its
 *  own); header = the lowercase header name it came in; scheme = "bearer" | "token" | "basic" | "plain". */
function credentialsOf(headers, names) {
  const out = [];
  for (const n of names) {
    const v = headerOf(headers, n), header = asciiLower(String(n));
    if (typeof v !== "string" || v.length === 0 || v.length > 4096) continue;
    const m = /^(Bearer|Token)\s+(.+)$/i.exec(v);
    if (m) { out.push([m[2].trim(), false, header, asciiLower(m[1])]); continue; }
    const b = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(v);
    if (b) { try { const [u, ...rest] = atob(b[1]).split(":"); out.push([u, true, header, "basic"], [rest.join(":"), true, header, "basic"]); } catch { /* not base64 */ } continue; }
    out.push([v.trim(), false, header, "plain"]);
  }
  return out.filter((x) => x[0].length > 0);
}
/** headers a cross-site page can make a browser send without a preflight the app allows (cookies, the CORS-safelisted
 *  request headers): the engine's BROWSER_SENDABLE_HEADERS, kept inline so this file has no imports. */
const BROWSER_SENDABLE = new Set(["cookie", "accept", "accept-language", "content-language", "content-type"]);
/** how strongly a canary match proves a scripted use (the engine's W11I-3 rank): 0 = a header a browser cannot send on
 *  its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie / CORS-safelisted header.
 *  The lowest rank wins; a tie keeps the first match in credentialHeaders order. */
function presentationRank(scheme, header) { return scheme === "basic" ? 1 : BROWSER_SENDABLE.has(header) ? 2 : 0; }
/** the request info a report carries, with the header + scheme that presented a canary (presentedHeader /
 *  presentedScheme; a route hit carries none): the console reporter sends them so the console can tell a scripted
 *  canary use from one a cross-site page can make a browser send. For wrappers that call inspect() then report(). */
export function presented(info, hit) {
  if (!hit || hit.kind !== "canary" || typeof hit.header !== "string") return info;
  return { ...info, presentedHeader: hit.header, presentedScheme: hit.scheme };
}

/**
 * No reporter = local only (touches are answered and, with blockSeconds, blocked; nothing is sent).
 * reporter = createDecoyReporter(...) from @xtarwall/xdefend-console (or any object with trip(decoyId, req)).
 * @param {{ routes?: {decoyId: string, path: string}[], canaries?: {decoyId: string, sha256: string, location?: string}[],
 *   records?: {decoyId: string, ref: string}[], credentialHeaders?: string[], blockSeconds?: number, ignoreCase?: boolean,
 *   reporter?: { trip: (decoyId: string, req: object) => Promise<number> },
 *   now?: () => number, onError?: (e: unknown) => void }} [opts]
 */
/** the path of an absolute-form target (rules.js absolutePathSearch, kept here so this file stays copyable as-is):
 *  WHATWG's pathname, else the text after the authority (what the app routes by), never "/" by default. */
function absolutePath(s) {
  try { return new URL(s).pathname; } catch { /* below */ }
  const rest = s.replace(/^https?:\/\/+/i, "");
  const i = rest.search(/[/?#\\]/);
  return i < 0 || rest[i] === "?" || rest[i] === "#" ? "/" : rest.slice(i).split(/[?#]/, 1)[0];
}

export function createDecoyGuard(opts = {}) {
  if (!opts || typeof opts !== "object") throw new Error("decoy guard: options must be an object");
  // the report settings live in the plug-in: given here, they are refused rather than silently dropped
  const given = ["reportUrl", "orgId", "tripKey", "fetch"].filter((k) => opts[k] !== undefined && opts[k] !== null);
  if (given.length) throw new Error(`decoy guard: ${given.join(", ")} belong to the console plug-in: pass reporter: createDecoyReporter({ reportUrl, orgId, tripKey }) from @xtarwall/xdefend-console, or leave them out to answer decoys locally`);
  let reporter = null;
  if (opts.reporter !== undefined && opts.reporter !== null) {
    if (!opts.reporter || typeof opts.reporter !== "object" || typeof opts.reporter.trip !== "function") throw new Error("decoy guard: reporter must be createDecoyReporter(...) (an object with trip)");
    reporter = opts.reporter;
  }
  // XD042B: a route must already be in its canonical form (exact equality, case kept), refused HERE at config time: a
  // route such as "/..;/", "/%2e%2e" or "/;" would otherwise canonicalise to "/" and trap every visitor of the homepage.
  for (const r of opts.routes || []) refuseNonCanonicalRoute(r.path);
  const routes = new Map((opts.routes || []).map((r) => [r.path, r.decoyId]));
  // the same routes by their canonical spelling (canonicalPath, XD042), looked up when the exact path misses: "//a",
  // "/%61", "/a;x=1", "/x/../a" reach the decoy "/a". ignoreCase (off by default) also folds ASCII case: "/A" reaches "/a".
  const ignoreCase = opts.ignoreCase === true;
  const canonRoutes = new Map((opts.routes || []).map((r) => [canonicalPath(r.path, ignoreCase), r.decoyId]));
  const routeOf = (m, p) => m.get(p) ?? (p.length > 1 && p.endsWith("/") ? m.get(p.slice(0, -1)) : undefined);
  // sha256 -> { decoyId, location }. A location (optional) must be one of CANARY_LOCATIONS: refused HERE, at config
  // time, never at request time. The same sha256 given two different locations is refused too (a hit would be ambiguous).
  const canaries = new Map();
  for (const c of opts.canaries || []) {
    const key = String(c.sha256).toLowerCase();
    const loc = c.location;
    if (loc !== undefined && loc !== null && !CANARY_LOCATIONS.includes(loc)) {
      throw new Error(`decoy guard: canary ${JSON.stringify(String(c.decoyId))} location ${JSON.stringify(typeof loc === "string" ? loc : String(loc))} is not one of ${CANARY_LOCATIONS.join(", ")} (leave it out for no location)`);
    }
    const location = loc === undefined || loc === null ? undefined : loc;
    const prev = canaries.get(key);
    if (prev && prev.location !== location) throw new Error(`decoy guard: canary sha256 ${key.slice(0, 12)}... is given two different locations (${prev.location ?? "none"}, ${location ?? "none"}): mint one value per location (mintCanaries)`);
    canaries.set(key, { decoyId: c.decoyId, location });
  }
  const records = new Map((opts.records || []).map((r) => [String(r.ref), r.decoyId]));
  const credHeaders = opts.credentialHeaders || ["authorization", "x-api-key"];
  const blockMs = Math.max(0, Math.min(Number(opts.blockSeconds) || 0, 86_400)) * 1000;
  const now = typeof opts.now === "function" ? opts.now : () => Date.now();
  const onError = typeof opts.onError === "function" ? opts.onError : () => {};
  const blocked = new Map(); // ip -> until (ms)

  /** basic: true = the canary came in HTTP Basic credentials (contain then never evicts or isolates for it unless the
   *  request is a same-origin script). location: where the canary was planted, only when configured. header / scheme:
   *  the lowercase header that presented the canary and how ("bearer" | "token" | "basic" | "plain"); pass them on with
   *  presented(info, hit) before report() (express(), worker() and the live guard do).
   *  @returns {Promise<{decoyId: string, kind: "route"|"canary", header?: string, scheme?: string, basic?: true, location?: string} | null>} */
  async function inspect(req) {
    const p = pathOnly(req.path ?? req.url);
    // each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: "/a;x=1" and "/a%3Bx" reach
    // the decoy "/a" (only an exact route after the cut: "/a.bak;x" never does). That cut path is looked up as it is (and
    // ASCII-folded with ignoreCase), never re-spelled: "/x/..%3Bfoo/a" or "//a%3Bx" is not a decoy hit in any port
    // (conformance/cases.json pins them). The raw path's canonical form (canonicalPath, XD042: raw ';' cut, unreserved
    // escapes, "//", "." and "..") is the third lookup, the same in all 8 ports.
    const c = p.split("/").map((seg) => seg.split(/;|%(?:25)*3[bB]/, 1)[0]).join("/");
    const r = routeOf(routes, p) ?? (c !== p ? routeOf(routes, c) : undefined)
      ?? (canonRoutes.size ? routeOf(canonRoutes, canonicalPath(p, ignoreCase)) ?? (ignoreCase && c !== p ? routeOf(canonRoutes, asciiLower(c)) : undefined) : undefined);
    if (r) return { decoyId: r, kind: "route" };
    if (canaries.size) {
      // every presented credential is checked and the strongest match is reported (presentationRank), so a canary also
      // sent in a header a browser cannot send on its own (x-api-key, Bearer) is never reported as its cookie / Basic copy
      let best = null, bestRank = 3;
      for (const [c, basic, header, scheme] of credentialsOf(req.headers, credHeaders)) {
        const m = canaries.get(await canarySha256(c));
        const rank = m ? presentationRank(scheme, header) : 3;
        if (rank < bestRank) {
          // location only when one was configured: an existing config (no location) gets exactly today's hit fields
          best = { decoyId: m.decoyId, kind: "canary", header, scheme };
          if (basic) best.basic = true;
          if (m.location !== undefined) best.location = m.location;
          bestRank = rank;
        }
      }
      if (best) return best;
    }
    return null;
  }
  function isBlocked(ip) {
    if (!ip || !blockMs) return false;
    const until = blocked.get(ip);
    if (until === undefined) return false;
    if (until <= now()) { blocked.delete(ip); return false; }
    return true;
  }
  /** one touch: blocks the source locally (blockSeconds), then hands it to the reporter. Resolves to the console's
   *  HTTP status as the reporter saw it (0 = could not be reached), or 0 when there is no reporter (nothing sent). */
  async function report(decoyId, req) {
    req = req || {};
    if (req.ip && blockMs) {
      // a full table drops the block that ends soonest (never a wipe: many addresses must not clear every block)
      if (blocked.size >= 10_000 && !blocked.has(req.ip)) { let k0, t0 = Infinity; for (const [k, t] of blocked) if (t < t0) { t0 = t; k0 = k; } blocked.delete(k0); }
      blocked.set(req.ip, now() + blockMs);
    }
    if (!reporter) return 0;
    // fail open: a reporter that throws or rejects never reaches the caller (onError is told)
    try { return await reporter.trip(decoyId, req); } catch (e) { onError(e); return 0; }
  }
  /** the decoyId of honey record `ref`, or null (no report, no block: a lookup for createLiveGuard's honeyRead). */
  function recordOf(ref) { return records.get(String(ref)) ?? null; }
  /** call when your code reads a row; reports when `ref` is one of your honey records. */
  async function recordRead(ref, req) {
    const id = records.get(String(ref));
    if (!id) return false;
    await report(id, req || {});
    return true;
  }

  /** Express / Connect / node:http middleware: (req, res, next). Set Express's "trust proxy" for a correct req.ip. */
  function express() {
    return (req, res, next) => {
      const info = { method: req.method, url: req.originalUrl || req.url, headers: req.headers, ip: req.ip || req.socket?.remoteAddress };
      if (isBlocked(info.ip)) { res.statusCode = 403; res.end("Forbidden"); return; }
      inspect(info).then((hit) => {
        if (!hit) { next(); return; }
        report(hit.decoyId, presented(info, hit)).catch(onError);
        res.statusCode = hit.kind === "route" ? 404 : 401;
        res.setHeader?.("content-type", "text/plain");
        res.end(hit.kind === "route" ? "Not Found" : "Unauthorized");
      }, (e) => { onError(e); next(); });
    };
  }
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) }. */
  function worker(handler) {
    return async (request, env, ctx) => {
      const info = { method: request.method, url: request.url, headers: request.headers, ip: request.headers.get("cf-connecting-ip") || undefined, asn: request.cf?.asn, country: request.cf?.country };
      if (isBlocked(info.ip)) return new Response("Forbidden", { status: 403 });
      const hit = await inspect(info);
      if (!hit) return handler(request, env, ctx);
      const p = report(hit.decoyId, presented(info, hit)).catch(onError);
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
      return hit.kind === "route" ? new Response("Not Found", { status: 404 }) : new Response("Unauthorized", { status: 401 });
    };
  }
  return { inspect, report, recordRead, recordOf, isBlocked, express, worker };
}
