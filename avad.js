// @xtarwall/xdefend avad: a PURE mapper from one guard event (the object the guard hands your `onEvent` callback) to
// an AVAD event, the open agent-defence spec's wire format (github.com/xtarwall/agent-defence-spec, DRAFT 0.2,
// wire identifier "avad/0.2", §4.1). No dependencies, NO network code, no I/O, not imported by guard.js. The only
// global it may touch is crypto.randomUUID (Node 19+, Cloudflare Workers) for the event id, and only when you do not
// pass opts.id.
//
// What it guarantees (each one is a MUST of AVAD 0.2 level 1, replayed by every port from conformance/avad-cases.json):
//   - every required field: spec, id (UUID), time (RFC 3339 UTC, always YYYY-MM-DDTHH:MM:SS.mmmZ), signal, class;
//     decoy.kind + decoy.id on decoy signals (plus the optional decoy.placement on a canary configured with a location,
//     JS reference only for now: conformance/canary-location-cases.json); identity.kind + identity.hash + identity.hash_key_id when an identity is
//     known (§4.1);
//   - the identity is carried ONLY as a keyed hash: an identity whose hash is not 64 lower-case hex characters (an
//     HMAC-SHA-256, §4.2) or that has no key id is dropped, so a raw user id or email can never ride along;
//   - no body, query string, cookie, authorisation header or secret: the guard event carries none; the path exported is
//     the event's `reportPath` when present (cut from the RAW target, so ';jsessionid=...', '%3Btoken=...' and
//     ';token=x%2F...' never leave), else `path`; either way it is cut at "?" and "#" again here and each segment is cut
//     at ";" and at "%3B" (§4.1);
//   - every string copied from a request (path, user agent, method, ...) is made inert: C0/C1 control characters, line
//     and paragraph separators and text-direction characters removed, then capped by code points (§4.1);
//   - signals outside the closed §3.1 list use the "x-xtarwall." prefix and the class "context" (§9.4), except
//     x-xtarwall.decoy_touched (a decoy hit whose kind the event does not name), which this document classes
//     near-certain as §9.4 allows: it is still a touch of a decoy your pages never link to.

export const AVAD_SPEC = "avad/0.2";

/** caps, in Unicode code points, for each copied string (§4.1 "its length capped"). */
export const AVAD_CAPS = Object.freeze({ path: 512, user_agent: 256, method: 16, ip: 64, country: 8, label: 128 });

// C0 + DEL + C1 controls, the Arabic letter mark, LRM/RLM, the line and paragraph separators, the bidi embeddings /
// overrides (U+202A-U+202E) and isolates (U+2066-U+2069). Lone surrogates are dropped too (only JS strings hold them).
const NOT_INERT = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]|[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g;

/** make one copied string inert (§4.1): drop control, line-break and text-direction characters, cap by code points.
 *  A non-string becomes "". */
export function avadInert(s, cap) {
  if (typeof s !== "string") return "";
  const cps = Array.from(s.replace(NOT_INERT, ""));
  return cps.length > cap ? cps.slice(0, cap).join("") : cps.join("");
}

const HASH_RE = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** the identity block, or null: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept. */
export function avadIdentityBlock(id) {
  if (!id || typeof id !== "object") return null;
  const hash = typeof id.hash === "string" ? id.hash : "";
  if (!HASH_RE.test(hash)) return null;
  const kind = avadInert(id.kind, AVAD_CAPS.label);
  const keyId = avadInert(id.hash_key_id, AVAD_CAPS.label);
  if (!kind || !keyId) return null;
  return { kind, hash, hash_key_id: keyId };
}

/** where a canary was planted (client.js CANARY_LOCATIONS, a closed list; copied here so this file stays copyable on
 *  its own). Exported as the spec's optional `decoy.placement` (§4.1) on a canary event that names one; any other
 *  value is dropped, so the wire carries only these names, never free text. docs/CANARY-LOCATIONS.md. */
export const AVAD_PLACEMENTS = Object.freeze(["env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"]);

/** the closed §6 response list (AVAD 0.2). */
export const AVAD_RESPONSES = Object.freeze(["session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse"]);

const DECOY_SIGNAL = Object.freeze({ route: "decoy.route_touched", canary: "decoy.canary_used", honey: "decoy.honey_read" });

/** the §3.1 signal, its class and the decoy block for one guard event. */
export function avadSignal(ev) {
  const type = ev && typeof ev.type === "string" ? ev.type : "";
  if (type === "decoy_hit") {
    const kind = ev.decoyKind;
    const id = avadInert(ev.ref == null ? "" : String(ev.ref), AVAD_CAPS.label) || "unknown";
    if (Object.prototype.hasOwnProperty.call(DECOY_SIGNAL, kind)) {
      const decoy = { kind, id };
      // decoy.placement only for a canary whose location is on the closed list; absent otherwise (not null/undefined)
      if (kind === "canary" && AVAD_PLACEMENTS.includes(ev.decoyLocation)) decoy.placement = ev.decoyLocation;
      return { signal: DECOY_SIGNAL[kind], class: "near_certain", decoy };
    }
    return { signal: "x-xtarwall.decoy_touched", class: "near_certain", decoy: { kind: "unknown", id } };
  }
  if (type === "rule_match") return { signal: "rule.signature_match", class: "context", decoy: null };
  if (type === "response_tripwire") {
    // a planted marker seen in an outgoing response (recorded or refused); a response that could not be scanned found
    // nothing and is a configuration warning, never a detection
    if ((ev.action === "observed" || ev.action === "blocked") && ev.reason == null) {
      return { signal: "decoy.marker_in_response", class: "near_certain", decoy: { kind: "marker", id: "response-tripwire" } };
    }
    return { signal: "x-xtarwall.response_unscanned", class: "context", decoy: null };
  }
  if (type === "slam_blocked") return { signal: "x-xtarwall.slam_blocked", class: "context", decoy: null };
  if (type === "identity_denied") return { signal: "x-xtarwall.identity_denied", class: "context", decoy: null };
  // an action the guard started (AVAD 0.2 §6, level 2/3): response.<action>, class response; an action outside the
  // closed §6 list goes out as x-xtarwall.response_<name> (context), never as a spec response it is not
  if (type === "response") {
    if (AVAD_RESPONSES.includes(ev.action)) return { signal: `response.${ev.action}`, class: "response", decoy: null };
    const a = avadInert(String(ev.action ?? ""), AVAD_CAPS.label).replace(/[^a-z0-9_]/g, "") || "unknown";
    return { signal: `x-xtarwall.response_${a}`, class: "context", decoy: null };
  }
  const t = avadInert(type, AVAD_CAPS.label).replace(/[^a-z0-9_]/g, "") || "unknown";
  return { signal: `x-xtarwall.${t}`, class: "context", decoy: null };
}

/** RFC 3339 UTC with milliseconds, the one shape every port writes. */
export function avadTime(msSinceEpoch) {
  const t = Number.isFinite(msSinceEpoch) ? msSinceEpoch : Date.now();
  return new Date(t).toISOString();
}

/** the path with no query string, fragment or path parameter (each segment cut at its first ";" or "%3B", any case),
 *  inert and capped; "/" when nothing is left. */
export function avadPath(p) {
  const s = typeof p === "string" ? p.split(/[?#]/, 1)[0].split("/").map((seg) => seg.split(/;|%3[bB]/, 1)[0]).join("/") : "";
  return avadInert(s, AVAD_CAPS.path) || "/";
}

/**
 * One guard event -> one AVAD 0.2 event (a plain object; JSON.stringify it to ship).
 * @param {object} ev one onEvent event; `decoyKind` ("route" | "canary" | "honey"), `decoyLocation` (a canary's planted
 *   location, one of AVAD_PLACEMENTS -> decoy.placement), `reportPath` (the raw-cut path,
 *   preferred over `path`) and `identity`
 *   ({ kind, hash, hash_key_id }, from the guard's eventIdentity option) are read when present
 * @param {{ id?: string, identity?: { kind: string, hash: string, hash_key_id: string } }} [opts] `id`: the event id
 *   to use (a UUID; anything else is ignored and a random one is made); `identity`: wins over ev.identity
 */
export function toAvad(ev, opts = {}) {
  const e = ev || {};
  const o = opts || {};
  const { signal, class: cls, decoy } = avadSignal(e);
  const id = typeof o.id === "string" && UUID_RE.test(o.id) ? o.id.toLowerCase() : crypto.randomUUID();
  const out = { spec: AVAD_SPEC, id, time: avadTime(e.timestamp), signal, class: cls };
  const identity = avadIdentityBlock(o.identity !== undefined ? o.identity : e.identity);
  if (identity) out.identity = identity;
  if (decoy) out.decoy = decoy;
  if (cls === "response") {
    // action.taken + action.mode (§4.1, required for class response); the guard only acts on its own ("auto");
    // action.expires (optional) when the action has a time limit
    out.action = { taken: e.action, mode: "auto" };
    if (Number.isFinite(e.expires)) out.action.expires = avadTime(e.expires);
  }
  const method = avadInert(e.method, AVAD_CAPS.method).replace(/[a-z]/g, (c) => c.toUpperCase());  // ASCII only: every port agrees
  out.http = { ...(method ? { method } : {}), path: avadPath(typeof e.reportPath === "string" ? e.reportPath : e.path) };
  const source = {};
  const ip = avadInert(e.ip, AVAD_CAPS.ip);
  if (ip) source.ip = ip;
  if (Number.isInteger(e.asn) && e.asn >= 0) source.asn = e.asn;
  const country = avadInert(e.country, AVAD_CAPS.country);
  if (country) source.country = country;
  const ua = avadInert(e.userAgent, AVAD_CAPS.user_agent);
  if (ua) source.user_agent = ua;
  if (Object.keys(source).length) out.source = source;
  return out;
}
