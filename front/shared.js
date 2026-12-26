// Shared helpers for XDefend's front-door adapters (front/). Plain JavaScript, no dependencies.
// These files sit IN FRONT of an app and some of them forward traffic: they are kept out of the library files
// (guard.js, rules.js, client.js, index.js), which stay free of network code.

/** hop-by-hop headers: they describe one connection, so a proxy never passes them on (RFC 9110 7.6.1) */
export const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]);

/** forwarding and routing-override headers a client can write. Every adapter drops all of them, always (whatever
 *  trustProxy says), then sets X-Forwarded-For / X-Real-IP from the client IP it computed itself. X-Original-URL and
 *  X-Rewrite-URL are here because some frameworks route by them: a guard that checked the path would be bypassed. */
export const CLIENT_FORWARDING = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-ssl",
  "x-forwarded-scheme", "x-forwarded-server", "x-forwarded-prefix", "x-forwarded-uri", "x-original-forwarded-for", "x-real-ip", "x-client-ip",
  "x-cluster-client-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "fastly-client-ip", "x-azure-clientip", "x-azure-socketip",
  "x-original-host", "x-host", "x-original-url", "x-rewrite-url", "front-end-https", "x-url-scheme"];
const FORWARDING = new Set(CLIENT_FORWARDING);

/** a copy of a plain header object without hop-by-hop headers and without the headers `Connection` names */
export function stripHopByHop(headers) {
  const out = Object.create(null);
  const named = new Set(String(headers?.connection ?? "").toLowerCase().split(",").map((s) => s.trim()).filter(Boolean));
  for (const [k, v] of Object.entries(headers || {})) {
    const n = k.toLowerCase();
    if (v === undefined || HOP_BY_HOP.has(n) || named.has(n)) continue;
    out[n] = v;
  }
  return out;
}

const TEXT_TYPE = /^(?:application\/(?:json|[\w.+-]+\+json|x-www-form-urlencoded|graphql|xml|[\w.+-]+\+xml)|text\/[\w.+-]+)\s*(?:;|$)/i;
/** whether a body of this type is text the rules were written for (JSON, forms, GraphQL, XML, text). Kept for callers
 *  of 0.1.x; the adapters no longer use it to decide whether a body is read (see bodyText: every body is read). */
export function inspectableBody(contentType, contentEncoding) {
  const enc = String(contentEncoding ?? "").trim().toLowerCase();
  if (enc && enc !== "identity") return false;
  return TEXT_TYPE.test(String(contentType ?? "").trim());
}

/* ---------- request bodies: one rule set for every adapter ----------
 * Every body is read, whatever its method (GET too) and whatever Content-Type it claims (none, multipart, binary):
 * the client must not decide whether its body is inspected. The first maxBody bytes are decoded and handed to the
 * rules. A body the front door cannot read faithfully is a "problem":
 *   400 duplicate-header   two Content-Type or Content-Encoding values (the app may pick the other one)
 *   415 content-encoding   gzip / deflate / br / anything but identity (the rules would read compressed bytes)
 *   415 charset            a charset this runtime cannot decode (utf-7, ebcdic, ...), or two charset parameters
 *   413 body-too-large     more than maxBody bytes (the rules would never see the rest)
 * In block mode a problem is refused with that status (fail closed) unless the operator opted out
 * (uninspectable: "pass", oversizeBody: "pass" | "pass-binary"); in observe mode it is logged and the request goes on.
 * guard.js itself has no rule for an unreadable body, so this is the front door's own, documented, behaviour. */

/** the most body bytes the rules read (rules.js clamps to the same number) */
export const MAX_BODY = 65_536;
/** an operator's maxBody, 1..MAX_BODY; default MAX_BODY */
export const clampBody = (v) => Math.max(1, Math.min(Number(v) || MAX_BODY, MAX_BODY));
/** declared binary uploads: only oversizeBody "pass-binary" looks at this (they are still read like any body) */
const BINARY_TYPE = /^(?:(?:image|audio|video|font|model)\/|multipart\/|application\/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b)/i;
const UTF8 = new Set(["", "utf-8", "utf8", "unicode-1-1-utf-8", "us-ascii", "ascii"]);
const STATUS_TEXT = { 400: "Bad Request", 413: "Content Too Large", 415: "Unsupported Media Type" };
const off = (v) => /^(?:0|false|off|no)$/i.test(String(v ?? "").trim());
const pick = (v, allowed, d) => { const s = String(v ?? "").trim().toLowerCase(); return allowed.includes(s) ? s : d; };

/** body settings from options, else environment variables. An unknown value means the safe default ("refuse").
 *  @returns {{ inspect: boolean, maxBody: number, uninspectable: "refuse"|"pass", oversize: "refuse"|"pass-binary"|"pass" }} */
export function bodyPolicy(o = {}, env = {}) {
  return {
    inspect: o.inspectBody !== undefined ? o.inspectBody !== false : !off(env.XDEFEND_INSPECT_BODY),
    maxBody: clampBody(o.maxBody ?? env.XDEFEND_MAX_BODY),
    uninspectable: pick(o.uninspectable ?? env.XDEFEND_UNINSPECTABLE, ["refuse", "pass"], "refuse"),
    oversize: pick(o.oversizeBody ?? env.XDEFEND_OVERSIZE_BODY, ["refuse", "pass-binary", "pass"], "refuse"),
  };
}

/** one value of a header that steers body reading. An array of 2+ values, or a comma before the first ';' (how
 *  API Gateway HTTP APIs and fetch Headers join duplicates), is a duplicate; the LAST value is the one used then. */
export function steeringValue(v, isType = true) {
  if (Array.isArray(v)) { const xs = v.map((x) => String(x ?? "").trim()).filter(Boolean); if (xs.length > 1) return { dup: true, value: xs[xs.length - 1] }; v = xs[0]; }
  const s = String(v ?? "").trim();
  if (isType && s.split(";")[0].includes(",")) return { dup: true, value: s.split(",").pop().trim() };
  return { dup: false, value: s };
}

/** the charset parameter: "" when absent, null when given twice (ambiguous) */
function charsetOf(ct) {
  const m = [...String(ct).matchAll(/;\s*charset\s*=\s*"?([^";,\s]*)"?/gi)];
  if (m.length > 1) return null;
  return m.length ? m[0][1].toLowerCase() : "";
}

/** what the rules read from a body.
 *  @param {{ contentType?: string|string[], contentEncoding?: string|string[], bytes?: Uint8Array, more?: boolean, decoded?: boolean }} b
 *    bytes = the first bytes read (at least maxBody + 1 when there are that many); more = there were more than maxBody;
 *    decoded = the platform already undid Content-Encoding (Express body parsers)
 *  @returns {{ text?: string, views?: string[], problem: null | { status: number, reason: string }, binary: boolean, contentType: string, cut: boolean }}
 *    views = every reading of the body the rules must see, each run on its own (decideViews); text = views[0];
 *    cut = more than maxBody bytes */
export function bodyText(b, maxBody) {
  const max = clampBody(maxBody);
  const t = steeringValue(b.contentType, true), e = steeringValue(b.contentEncoding, false);
  let problem = null;
  const p = (status, reason) => { problem ??= { status, reason }; };
  const binary = BINARY_TYPE.test(t.value);
  // flags, one per kind of problem, whichever was recorded first (problem keeps only the first: unscannedBody must
  // not be misled by an earlier one, e.g. two Content-Types masking a gzip body)
  // cut: more than max bytes (its own flag: `problem` keeps only the first problem, a duplicate header can mask it)
  const flags = { dupHeader: !!(t.dup || (e.dup && !b.decoded)), encoded: false, badCharset: false, cut: !!(b.more || (b.bytes && b.bytes.length > max)) };
  if (flags.dupHeader) p(400, "duplicate-header");
  const codings = b.decoded ? [] : e.value.toLowerCase().split(",").map((x) => x.trim()).filter((x) => x && x !== "identity");
  if (codings.length) { flags.encoded = true; p(415, "content-encoding"); return { problem, binary, contentType: t.value, ...flags }; }
  const bytes = b.bytes;
  if (!bytes || !bytes.length) return { problem, binary, contentType: t.value, ...flags };
  const head = bytes.length > max ? bytes.subarray(0, max) : bytes;
  // the UTF-8 view, NULs removed: what an app that ignores the charset reads, and (NULs gone) the ASCII inside a
  // UTF-16 / UTF-32 body that a parser sniffing the BOM would read
  const utf8 = new TextDecoder().decode(head).replace(/\0/g, "");
  const views = [utf8];
  const cs = charsetOf(t.value);
  if (cs === null) { flags.badCharset = true; p(415, "charset"); }
  else if (!UTF8.has(cs)) {
    let other;
    try { other = new TextDecoder(cs).decode(head); } catch { flags.badCharset = true; p(415, "charset"); }
    if (other !== undefined && other !== utf8) views.unshift(other);   // both views: the declared one, then UTF-8
  }
  // The views are kept apart and each is checked whole (decideViews), never joined and cut: a long declared view
  // (windows-1252 is one character per byte) would push the UTF-8 view past any cut. Nothing cuts a view later:
  // the bound is in BYTES (head <= max <= MAX_BODY), every decoder gives at most one UTF-16 code unit per byte
  // (single-byte charsets 1:1, UTF-8 at most 2 units per 4 bytes, UTF-16/32 fewer, one U+FFFD per bad byte), and
  // the adapters hand the guard maxBody MAX_BODY, so requestContext's own cut never bites.
  if (b.more || bytes.length > max) p(413, "body-too-large");
  return { text: views[0], views, problem, binary, contentType: t.value, ...flags };
}

/** media types whose declared charset strict uploads honours (anything else is judged as UTF-8, whatever charset the
 *  client names: a charset on multipart, a binary type or an unknown type is the client's word, not the body's) */
const CHARSET_TEXT = /^(?:application\/(?:json|[\w.+-]+\+json|x-www-form-urlencoded|graphql|xml|[\w.+-]+\+xml|javascript|ecmascript)|text\/[\w.+-]+)\s*(?:;|$)/i;
/** what a text body never holds: NUL, C0 controls but tab / LF / FF / CR, DEL, C1 controls, U+FFFE / U+FFFF */
const NOT_TEXT = /[\u0000-\u0008\u000b\u000e-\u001f\u007f-\u009f\ufffe\uffff]/;
/** the first bytes of common binary formats (a file that starts so is not text, whatever it decodes to). "MZ" is left
 *  out: two letters a text body may start with (a PE file holds NULs anyway). */
const SIGNATURES = [[0x25, 0x50, 0x44, 0x46, 0x2d], [0x50, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x05, 0x06], [0x89, 0x50, 0x4e, 0x47], [0x47, 0x49, 0x46, 0x38],
  [0xff, 0xd8, 0xff], [0x1f, 0x8b], [0x37, 0x7a, 0xbc, 0xaf], [0x52, 0x61, 0x72, 0x21], [0x7f, 0x45, 0x4c, 0x46], [0xd0, 0xcf, 0x11, 0xe0], [0x00, 0x61, 0x73, 0x6d], [0x28, 0xb5, 0x2f, 0xfd], [0x42, 0x5a, 0x68]];
const signed = (bytes) => SIGNATURES.some((sig) => bytes.length >= sig.length && sig.every((x, i) => bytes[i] === x));

/** strict uploads (any adapter that reads raw body bytes): whether a body is "unscanned", WHATEVER its Content-Type
 *  says. The client's label never decides it: a zip sent as application/x-zip-compressed, an Office file, a body with no
 *  Content-Type at all are judged by their bytes. Unscanned = longer than maxBody (the rules never saw the rest), still
 *  content-encoded, two Content-Type / Content-Encoding values, a charset this runtime cannot decode (or two), bytes that
 *  start like a known binary format, or bytes that do not decode cleanly as text. "Cleanly" = the decoder throws on
 *  nothing and the text holds no NUL, no control character but tab / LF / FF / CR, no C1 control. The declared charset
 *  is honoured only on a text media type (JSON, forms, GraphQL, XML, JavaScript, text/*): a client must not make binary
 *  "decode" by naming windows-1252 (where every byte decodes) or UTF-16 on a multipart or binary body; there, and with
 *  no charset, the bytes are judged as UTF-8.
 *  @param {{ problem?: null | { reason: string }, contentType?: string, text?: string, encoded?: boolean, badCharset?: boolean, dupHeader?: boolean } | null} r  bodyText's result
 *  @param {Uint8Array | undefined} bytes  the bytes read (may be longer than maxBody)
 *  @param {boolean} more  there were more bytes than were read */
export function unscannedBody(r, bytes, more, maxBody) {
  const max = clampBody(maxBody);
  if (more || (bytes && bytes.length > max)) return true;
  const reason = r?.problem?.reason;
  if (r?.encoded || r?.badCharset || reason === "content-encoding" || reason === "charset") return true;
  if (!bytes || !bytes.length) return false;
  if (r?.dupHeader || reason === "duplicate-header") return true;   // the app may read the body by the other label
  if (r && r.text === undefined) return true;                         // bodyText could not read it
  if (signed(bytes)) return true;
  const type = steeringValue(r?.contentType ?? "", true).value;
  const cs = charsetOf(type);
  if (cs === null) return true;
  const label = !UTF8.has(cs) && CHARSET_TEXT.test(type) ? cs : "utf-8";
  try { return NOT_TEXT.test(new TextDecoder(label, { fatal: true }).decode(bytes)); } catch { return true; }
}

/** guard.decide once per body view (bodyText's `views`), the declared-charset view first: a request is answered as
 *  soon as one view matches (blocked in block mode, the match reported in observe mode), so a block never counts
 *  twice. One view or none (a parsed body, no body) is a single plain guard.decide. */
export async function decideViews(guard, info, views, bodyOpt) {
  if (!Array.isArray(views) || views.length < 2) return guard.decide(info, bodyOpt);
  // strict uploads: info.unscanned is answered only after EVERY view passed the real rules. Left on, the first view's
  // "body.unscanned" would end the loop before a later view's rule hit (hidden in observe mode, never counted by the
  // repeat-source limit in block mode). guard.decide checks it after the rules, so one more decide adds only that.
  const unscanned = info.unscanned === true;
  info.unscanned = false;
  const tasks = [];
  let d = null;
  for (let i = 0; i < views.length; i++) {
    info.body = views[i];
    d = await guard.decide(info, bodyOpt);
    if (d?.tasks?.length) tasks.push(...d.tasks);
    if (d?.respond) break;
    if (d?.rule) {
      // an observe-only match while slammed rules cover the request: the views not read yet are still tried against
      // the slammed rules only (a slammed body-reading rule may match a later view); 403 if one does. The observe
      // match is not decided or reported again.
      if (d.slamRules === true) {
        for (const v of views.slice(i + 1)) {
          info.body = v;
          const s = await guard.decide(info, { ...bodyOpt, slamRulesOnly: true });
          if (s?.tasks?.length) tasks.push(...s.tasks);
          if (s?.respond) { if (unscanned) info.unscanned = true; return { ...s, tasks }; }
        }
        info.body = views[i];
      }
      break;
    }
  }
  if (unscanned) {
    info.unscanned = true;
    if (!d?.respond && !d?.rule) {
      info.body = views[0];
      d = await guard.decide(info, bodyOpt);
      if (d?.tasks?.length) tasks.push(...d.tasks);
    } else if (!d?.respond && d?.forcedBody === true && guard.strictUploads === true) {
      // a slammed body-reading rule (observe mode) refuses an unscanned body even when a view matched another rule
      // observe-only: 403, the matched rule kept (it was reported once, as observed, by the decide above)
      return { respond: { status: 403, text: "Forbidden" }, rule: d.rule, tasks };
    }
  }
  return { ...d, tasks };
}

/** apply the body policy to bodyText's result: the answer to send (block mode, fail closed) or null. A problem is
 *  logged either way (one line, rule "front.body-<reason>"). Sets info.bodyTruncated (see below). */
export function bodyGate(r, policy, blocking, log, info) {
  // every adapter calls this before decideViews: info.bodyTruncated = the rules will not read this body whole (past
  // maxBody, still content-encoded, a charset this runtime cannot decode, two Content-Type values). A slammed
  // body-reading rule refuses such a body (403) in any mode, whatever this policy says (guard.js bodyCut).
  if (info && typeof info === "object") info.bodyTruncated = !!(r && (r.cut === true || r.problem));
  if (!r || !r.problem) return null;
  const { status, reason } = r.problem;
  const refuse = blocking && (status === 413 ? policy.oversize === "refuse" || (policy.oversize === "pass-binary" && !r.binary) : policy.uninspectable === "refuse");
  const d = { rule: `front.body-${reason}`, respond: refuse ? { status, text: STATUS_TEXT[status] || "Bad Request" } : null };
  logDecision(log, d, info);
  return d.respond;
}

/** the first max+1 bytes of a ReadableStream (the rest is never read: the reader is cancelled) */
export async function readPrefix(stream, max) {
  const reader = stream.getReader();
  const parts = [];
  let n = 0;
  try {
    while (n <= max) { const { done, value } = await reader.read(); if (done) break; parts.push(value); n += value.length; }
  } finally { reader.cancel().catch(() => {}); }
  const all = new Uint8Array(n);
  let o = 0;
  for (const x of parts) { all.set(x, o); o += x.length; }
  return { bytes: all, more: n > max };
}

/** whether the guard is in block mode right now (the console can switch it while running) */
export const isBlocking = (guard) => { try { return typeof guard?.mode === "function" && guard.mode() === "block"; } catch { return false; } };

/* ---------- paths ---------- */

/** a request path the front door may append to its upstream base: starts with '/', and no segment is '.' or '..'
 *  however it is written (%2e, %252e, %u002e, %c0%ae, '\\' as a separator, ';params'). false = answer 400. */
export function safePath(url) {
  const s = String(url ?? "");
  if (!s.startsWith("/")) return false;
  let p = s.split(/[?#]/)[0];
  for (let i = 0; i < 4; i++) {
    const d = p.replace(/%u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))).replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (d === p) break;
    p = d;
  }
  p = p.replace(/\xc0\xae|\xe0\x80\xae/g, ".");
  return !p.split(/[/\\]/).some((seg) => /^\.+$/.test(seg.split(";")[0].trim()));
}

/* ---------- forwarding headers ---------- */

/** the trusted end of an X-Forwarded-For chain: the right-most `hops` entries (what your own proxies appended) */
export function trustedChain(value, hops) {
  if (!(hops > 0)) return [];
  const parts = (Array.isArray(value) ? value.join(",") : String(value ?? "")).split(",").map((x) => x.trim()).filter(Boolean);
  return parts.slice(-hops).map(cleanIp).filter(Boolean);
}

/** for adapters that hand the request to your code in the same process (Lambda withXDefend, GCP, Azure): drop every
 *  client forwarding header except the platform's own `keep` names, then set X-Forwarded-For and X-Real-IP to the
 *  client IP the adapter computed. Works on a plain object (any case; `multi` = values are arrays) or a Headers. */
export function rewriteForwarding(headers, ip, keep = [], multi = false) {
  if (!headers || typeof headers !== "object") return;
  const drop = (k) => { const n = k.toLowerCase(); return FORWARDING.has(n) && !keep.includes(n); };
  if (typeof headers.forEach === "function" && typeof headers.delete === "function" && typeof headers.set === "function") {
    const names = [];
    headers.forEach((_v, k) => { if (drop(k)) names.push(k); });
    for (const k of names) headers.delete(k);
    if (ip) { headers.set("x-forwarded-for", ip); headers.set("x-real-ip", ip); }
    return;
  }
  for (const k of Object.keys(headers)) if (drop(k)) delete headers[k];
  if (ip) { headers["x-forwarded-for"] = multi ? [ip] : ip; headers["x-real-ip"] = multi ? [ip] : ip; }
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-fA-F:.]{2,45}$/;
/** an address from a header, or undefined: IPv4 `ip:port` (Azure's front end writes that) and `[v6]:port` lose the
 *  port; anything that is not an address is refused */
export function cleanIp(v) {
  let s = String(v ?? "").trim();
  if (!s) return undefined;
  const br = /^\[([0-9a-fA-F:.]+)\](?::\d+)?$/.exec(s);
  if (br) s = br[1];
  else { const p = /^((?:\d{1,3}\.){3}\d{1,3}):\d+$/.exec(s); if (p) s = p[1]; }
  if (IPV4.test(s)) return s.split(".").every((o) => Number(o) <= 255) ? s : undefined;
  return s.includes(":") && IPV6.test(s) ? s : undefined;
}

/** the entry `hops` places from the RIGHT of an X-Forwarded-For value (the one your outermost proxy appended), or undefined */
export function fromForwardedFor(value, hops) {
  if (!(hops > 0)) return undefined;
  const parts = (Array.isArray(value) ? value.join(",") : String(value ?? "")).split(",").map((x) => x.trim()).filter(Boolean);
  return cleanIp(parts[parts.length - hops]);
}

/** "block" or "observe"; anything else is observe, and `warn` is told */
export function parseMode(v, warn) {
  const s = String(v ?? "").trim().toLowerCase();
  if (s === "block" || s === "observe") return s;
  if (s && typeof warn === "function") warn(`xdefend: unknown mode "${v}", using observe`);
  return "observe";
}

/** XDEFEND_TRUST_PROXY: unset/0/false = trust nothing; a number N = N proxies you run in front (X-Forwarded-For is
 *  read N entries from the right); a header name (e.g. cf-connecting-ip, x-real-ip) = read the client IP from that one
 *  header, which your own edge sets */
export function parseTrust(v) {
  const s = String(v ?? "").trim().toLowerCase();
  if (!s || s === "0" || s === "false" || s === "off" || s === "no") return null;
  if (/^\d+$/.test(s)) return { hops: Math.min(Number(s), 10) };
  if (s === "true" || s === "yes" || s === "on") return { hops: 1 };
  if (/^[a-z0-9-]{1,64}$/.test(s)) return { header: s };
  throw new Error(`xdefend: XDEFEND_TRUST_PROXY must be a hop count (1, 2, ...) or a header name, not "${v}"`);
}

/** a comma-separated list (XDEFEND_DISABLE) */
export function parseList(v) {
  return String(v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** the path without its query, printable ASCII only, at most 512 characters: what a match log line carries */
export function logPath(url) {
  const s = String(url ?? "/");
  let p = s;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) { try { p = new URL(s).pathname; } catch { p = "/"; } }
  return (p.split("?")[0].replace(/[^!-~]/g, "").slice(0, 512)) || "/";
}

/** one log line per rule match: time, rule id, action, method, path without query, client IP. Never headers or bodies. */
export function matchRecord(d, info) {
  return { t: new Date().toISOString(), xdefend: d.respond ? "blocked" : "observed", rule: d.rule, status: d.respond?.status ?? null, method: String(info.method || "GET").slice(0, 16), path: logPath(info.url), ip: info.ip ?? null };
}

/** the default logger: one JSON line through console.log (stdout in a container, CloudWatch on Lambda, Workers logs) */
export const jsonLog = (rec) => { try { console.log(JSON.stringify(rec)); } catch { /* never break a request */ } };

/** call the logger for a decision that matched a rule or answered the request; a throwing logger is ignored */
export function logDecision(log, d, info) {
  if (!log || !d || (!d.rule && !d.respond)) return;
  try { log(matchRecord(d, info)); } catch { /* fail open */ }
}
