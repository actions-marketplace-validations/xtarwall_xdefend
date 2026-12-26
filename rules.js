// Xtarwall live-defense rules: the request-side signatures the guard (guard.js) checks IN THE CUSTOMER'S OWN
// APP. Plain JavaScript, no dependencies; copy it next to guard.js. Guide: README.md.
//
// Zero-false-positive discipline: every rule keys on something an ordinary user of a web app never sends, and every
// rule ships a must-fire AND a must-not-fire fixture (test/defend-rules.test.js), plus a corpus of ordinary
// requests that no rule may match. A rule you do not want: leave it out with `disable: ["<id>"]`.
//
// Each rule reads a request context built once per request (requestContext below):
//   path    the path, percent-decoded once, leniently (every valid %XX run is decoded, a malformed one stays
//           literal, so one bad sequence never hides the rest of the URL from the rules)
//   query   the query string, each &-separated key and value decoded on its own ('+' as space, leniently), rejoined
//   malformed  true when the raw URL carries an encoding no browser or encoder produces (overlong UTF-8, %u00XX)
//   header  (name) => the header's value or ""
//   body    the parsed body as JSON text, at most maxBody characters, or "" (only when body inspection is on)
//   bodyObj the parsed body object itself, when the app parsed one (walked whole by the SSRF rule, never cut)

/** @typedef {{ method: string, path: string, query: string, params: [string, string | null][], malformed: boolean, header: (n: string) => string, body: string, bodyObj?: unknown }} RequestContext */
/** @typedef {{ id: string, family: string, title: string, test: (c: RequestContext) => boolean }} Rule */

/** @type {Rule[]} */
export const RULES = [
  {
    // data-exposure: secret and repository files (an app never serves these; scanners ask for them first). Structural,
    // not a list of names: any dot-file or dot-directory path segment (tool config, credentials and repository
    // metadata all live in them), except /.well-known/ (RFC 8615) and /.netlify/ (Netlify Functions' own route); plus
    // private-key and keystore file names. Read on the path as decoded once and once more (double encoding), with
    // backslash as a separator. See secretPath below.
    id: "probe.secret-file", family: "data-exposure",
    title: "a request for a dot-file or dot-directory (other than /.well-known/), or a private-key or keystore file",
    test: (c) => secretPath(c.path),
  },
  // ---- injection (money and data): checked in the path and query only, never in bodies (a code-sharing or support
  //      app legitimately carries code in bodies; a URL never needs these shapes)
  {
    id: "sqli.tautology", family: "injection",
    title: "a quoted always-true comparison (' OR 1=1) in the URL",
    test: (c) => P.sqliTautology.test(pq(c)),
  },
  {
    id: "sqli.union-select", family: "injection",
    title: "UNION SELECT followed by a column list in the URL",
    test: (c) => P.sqliUnionSelect.test(pq(c)),
  },
  {
    id: "sqli.stacked-query", family: "injection",
    title: "a stacked statement that drops or alters a table in the URL",
    test: (c) => P.sqliStackedQuery.test(pq(c)),
  },
  {
    id: "sqli.time-delay", family: "injection",
    title: "a database delay function in the URL (sleep, pg_sleep, waitfor delay)",
    test: (c) => P.sqliTimeDelay.test(pq(c)),
  },
  {
    id: "traversal.parent-dir", family: "injection",
    title: "path traversal: two or more ../ in a row, or a system file name, in the URL",
    // on a normalized view (decoded once more for double encoding, backslash as slash, repeated slashes and ./
    // segments dropped) of the path and of each query value on its own
    test: (c) => [c.path, ...c.params.map((p) => p[1] ?? p[0])].some((v) => TRAVERSAL.test(travelView(v))),
  },
  {
    id: "ssrf.metadata-host", family: "injection",
    title: "a cloud metadata or link-local address in the URL or body, in any IPv4 or IPv6 spelling (the usual first step of server-side request forgery)",
    // the literal forms, plus every URL-like substring parsed by the WHATWG URL parser (it normalizes decimal,
    // hex and octal IPv4, IPv6 forms, user-info tricks and a trailing dot) and its host compared to the metadata hosts.
    // IP parsing, not a list of spellings: a URL's host is parsed as an address (IPv4 in any inet_aton form, IPv6 with
    // embedded IPv4: mapped, compatible, NAT64) and matched against ranges: link-local 169.254.0.0/16 (where the
    // metadata and container-credential endpoints live), fd00:ec2::/32 and the metadata addresses below. Outside a
    // URL, an IP-shaped token (dotted, 0x-hex, or IPv6) is parsed too and matched against the exact metadata addresses
    // only (a bare decimal number is never read as an address: it is an order id far more often).
    // read per unit (the path, each decoded query key and value, each string of the parsed body), every URL
    // start on its own, the authority to its real end, and %-encoded or non-ASCII hosts parsed too (see ssrfHit)
    test: (c) => bareHit(pq(c) + " " + c.body) || ssrfHit(c),
  },
  {
    id: "xss.script-tag", family: "injection",
    title: "a script tag, an inline event handler or a javascript: URL in the query",
    // the event handler is found by a one-pass tag tokenizer (no backtracking, no length cap), which allows '<'
    // inside a tag and knows quoted values, so <img src="<" onerror=...> and <svg/onload=...> are seen.
    // the tokenizer follows the HTML spec's attribute-name states ('=' where a name starts is part of the name),
    // a quote-agnostic backstop is OR-ed in, and both read each decoded query key and value on its own.
    // and each raw '&' part decoded whole (k=v together), so a payload split at its first '=' is seen; a part
    // never runs into the next one, so a '<' in one parameter never pairs with a handler in another
    test: (c) => P.xssScriptOrJsUrl.test(c.query) || (c.parts ?? []).some(xssUnit) || c.params.some(([k, v]) => xssUnit(k) || (v !== null && xssUnit(v))),
  },
  // ---- authz (money and data)
  {
    id: "authz.jwt-alg-none", family: "authz",
    title: "a bearer token whose header declares alg \"none\" (an unsigned token)",
    test: (c) => {
      // the whole header segment is read (a padding field cannot push "alg" past a prefix); one longer than
      // JWT_HEADER_MAX (no real token header is; Node caps all headers at 16 KB) is itself a match, never a pass.
      // the header is never cut before it is read: the length is measured right after "bearer", before any
      // '.' is looked for, and base64 padding or the standard alphabet (which JWT libraries decode too) is read as well
      const a = c.header("authorization");
      const p = P.bearerPrefix.exec(a);
      if (!p) return false;
      JWT_SEGMENT.lastIndex = p[0].length;
      const seg = JWT_SEGMENT.exec(a)?.[0] ?? "";
      // (measured from right after the word, so padding whitespace counts toward the cap as well)
      if (p[0].length - 6 + seg.length > JWT_HEADER_MAX) return true;
      const m = [seg, seg.replace(/=+/g, "")];
      if (m[1].length < 2 || a.charCodeAt(p[0].length + seg.length) !== 46 /* . */) return false;
      let text;
      try { text = atob(m[1].replace(/-/g, "+").replace(/_/g, "/") + "===".slice((m[1].length + 3) % 4)); } catch { return false; }
      if (P.jwtAlgNone.test(text)) return true;
      try { const h = JSON.parse(text); return !!h && typeof h.alg === "string" && h.alg.toLowerCase() === "none"; } catch { return false; }
    },
  },
  {
    // overlong UTF-8 (%C0%AE is '.') and %u00XX (IIS-style ASCII) are produced by no browser or encoder; they are
    // used to slip ../ or quotes past filters. A plain stray % ("?q=100%", "50%off") is ordinary and never fires.
    id: "encoding.overlong", family: "injection",
    title: "an overlong UTF-8 or %u00XX percent-encoding in the URL (no browser produces one)",
    test: (c) => c.malformed,
  },
  // ---- business logic (money): parsed bodies and the query
  {
    id: "money.negative-amount", family: "business-logic",
    title: "a negative amount, price, quantity or total (disable it if your API takes signed adjustments)",
    test: (c) => P.moneyNegativeBody.test(c.body)
      || P.moneyNegativeQuery.test(c.query),
  },
  // ---- common probes
  {
    id: "probe.scanner-ua", family: "data-exposure",
    title: "the user agent of a well-known automated vulnerability scanner",
    test: (c) => P.scannerUa.test(c.header("user-agent")),
  },
];
const pq = (c) => `${c.path} ${c.query}`;
export const RULE_IDS = RULES.map((r) => r.id);
/** the rules an org may switch off from its console (the signed pull carries the list; the guard honours only these). */
export const CONSOLE_TOGGLES = Object.freeze(["money.negative-amount"]);

const JWT_HEADER_MAX = 12_288;
const URL_PARSE_MAX = 256;
const TRAVERSAL = /\.\.\/\.\.(?:\/|$)|\/etc\/(?:passwd|shadow)\b|\/windows\/win\.ini\b/i;
const OVERLONG = /%c[01]%[89ab][0-9a-f]|%e0%[89][0-9a-f]%[89ab][0-9a-f]|%f0%8[0-9a-f]%[89ab][0-9a-f]|%u00[0-7][0-9a-f]/i;

// ---- the SSRF rule's address ranges, written as addresses and parsed once at load
/** cloud metadata host names a URL can carry (a name, so IP parsing cannot see it): Google Cloud's, its short form,
 *  and the name AWS resolves to its instance metadata service. */
const METADATA_NAMES = new Set(["metadata.google.internal", "metadata", "instance-data"]);
const METADATA_V4_ADDRS = Object.freeze(["169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200"]);
const LINK_LOCAL_V4_NET = "169.254.0.0/16";
const METADATA_V6_ADDR = "fd00:ec2::254";
const METADATA_NAME_TEXT = /\bmetadata\.google\.internal\b/i;
/** the exact metadata addresses as plain substrings (restored from the pre-parser rule): a host that EMBEDS one inside a
 *  DNS name (169.254.169.254.nip.io, x.169.254.169.254.sslip.io) is not an IP-shaped token or a parseable address, so
 *  only a literal match sees it. Exact addresses only (never the 169.254/16 range: "got 169.254.12.7 from DHCP" stays
 *  clean); 169.254.169.254 unbounded as before, the others with no digit run-on (169.254.170.20 is not 169.254.170.2);
 *  plus the old hex and dotted-octal spellings and their siblings. Fixed literals: linear. */
const METADATA_LITERAL = /169\.254\.169\.254|(?<![0-9])(?:169\.254\.170\.23?|100\.100\.100\.200)(?![0-9])|\[?fd00:ec2::254\]?|\b0x(?:a9fea9fe|a9feaa02|a9feaa17|646464c8)\b|\b0251\.0376\.0251\.0376\b/i;
/** exact metadata and credential endpoints: AWS / Google Cloud / Azure / Oracle and others' instance metadata, the
 *  AWS ECS task credentials endpoint, the AWS EKS Pod Identity agent, Alibaba Cloud's metadata service. */
const METADATA_V4 = new Set(METADATA_V4_ADDRS.map((a) => parseV4(a)));
/** in a URL's host the whole link-local range counts (every address in it is the local machine's own link). */
const LINK_LOCAL_V4 = cidrV4(LINK_LOCAL_V4_NET);
/** AWS's IPv6 instance metadata service address, and the range AWS reserves around it (in a URL's host). */
const METADATA_V6 = parseV6(METADATA_V6_ADDR);
const METADATA_V6_NET = "fd00:ec2::/32";
const V6_NET = parseV6(METADATA_V6_NET.split("/")[0]), V6_NET_BITS = Number(METADATA_V6_NET.split("/")[1]);
const JWT_SEGMENT = new RegExp(`[A-Za-z0-9_\\-+/=]{0,${JWT_HEADER_MAX + 1}}`, "y");
// a URL start: scheme:// (any scheme, backslashes too), a protocol-relative // after a delimiter, or a special scheme
// with no slashes at all ("http:2852039166" is http://2852039166/ to the WHATWG parser)
const URL_START = /[a-z][a-z0-9+.-]{0,15}:[\/\\]{2}|(?:^|[\s=&"'(,])[\/\\]{2}|\b(?:https?|wss?|ftp):[\/\\]?(?![\/\\])/gi;
const AUTHORITY_END = /[\/\\?#]/g;
const SLASHLESS_MAX = 256;
/** code points a URL host drops (UTS 46 "ignored": soft hyphen, zero-width space, word joiner and the invisible
 *  operators, variation selectors, Hangul fillers, ...): the set Node 24's URL parser maps to nothing. Node 20 and 22
 *  drop 270 of these 294 and REJECT the other 24, which made "http://169.254.1.1\u180e/" no metadata host there; so
 *  ssrfHit strips them from an authority before it parses, and every Node and every port reads one host. A superset
 *  test runs on each Node (test/rules-json.test.js). Ranges [first, last], inclusive. */
const HOST_IGNORED = Object.freeze([[0xAD, 0xAD], [0x34F, 0x34F], [0x115F, 0x1160], [0x17B4, 0x17B5], [0x180B, 0x180F], [0x200B, 0x200B],
  [0x2060, 0x2064], [0x206A, 0x206F], [0x3164, 0x3164], [0xFE00, 0xFE0F], [0xFEFF, 0xFEFF], [0xFFA0, 0xFFA0], [0x1BCA0, 0x1BCA3],
  [0x1D173, 0x1D17A], [0xE0100, 0xE01EF]].map((r) => Object.freeze(r)));
const HOST_IGNORED_RE = new RegExp("[" + HOST_IGNORED.map(([a, b]) => `\\u{${a.toString(16)}}-\\u{${b.toString(16)}}`).join("") + "]", "gu");
const SLASHLESS_END = /[\/\\?#\s"'<>&,]/g;
/** a host worth parsing (see ssrfHit), any non-ASCII character, a port and what follows it (the parse-failure fallback) */
const HOST_PARSE_HINT = /[0-9[%]|metadata|instance-data/i;
const NON_ASCII = /[^\x00-\x7f]/;
const PORT_TAIL = /:.*$/;
const WS_RUN = /\s+/;

/** the units the SSRF rule reads, each on its own (a URL never runs from one parameter into the next): the
 *  path, each decoded query key and value, and every string (keys too) of the body.
 *  a body the app parsed into an object is walked whole (bodyObj; no maxBody cut, cycles skipped); a JSON text
 *  is parsed and walked; a text that does not parse (a form string, JSON cut at maxBody) has EVERY JSON escape undone in
 *  one pass (\" \\ \/ \b \f \n \r \t \uXXXX; an escaped quote never splits a string), is split at unescaped '"', and each
 *  piece is read as is, %-decoded, and split at '&'. An escape that cannot be undone becomes MARK (see ssrfHit). */
const MARK = "\uFFFF", QUOTE = "\uFFFE";
const JSON_ESC = /\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt])|([\s\S]?))/g;
const ESC_CHAR = { '"': QUOTE, "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
function walkStrings(root, units) {
  const seen = new WeakSet(), stack = [root];  // iterative: a deeply nested body cannot overflow the stack
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === "string") units.push(v);
    else if (v && typeof v === "object" && !seen.has(v)) {
      seen.add(v);
      if (Array.isArray(v)) { for (let i = v.length - 1; i >= 0; i--) stack.push(v[i]); }
      else {
        let ks; try { ks = Object.keys(v); } catch { continue; }
        // (one throwing getter skips only its own value, never the rest of the body)
        for (const k of ks) { units.push(k); let x; try { x = v[k]; } catch { continue; } stack.push(x); }
      }
    }
  }
}
function ssrfUnits(c) {
  const units = [c.path];
  for (const [k, v] of c.params) { units.push(k); if (v !== null) units.push(v); }
  if (c.bodyObj !== undefined && c.bodyObj !== null && typeof c.bodyObj === "object") {
    const n = units.length;
    try { walkStrings(c.bodyObj, units); return units; } catch { units.length = n; }  // a throwing getter: read the text
  }
  if (!c.body) return units;
  let doc, parsed = false;
  try { doc = JSON.parse(c.body); parsed = true; } catch { /* not JSON, or cut at maxBody */ }
  if (parsed) { walkStrings(doc, units); return units; }
  const t = c.body.replace(JSON_ESC, (_, hex, ch) => {
    if (hex) { const x = String.fromCharCode(parseInt(hex, 16)); return x === '"' ? QUOTE : x; }
    return ch ? ESC_CHAR[ch] : MARK;
  });
  for (const raw of t.split('"')) {
    const piece = raw.indexOf(QUOTE) >= 0 ? raw.replace(/\uFFFE/g, '"') : raw;
    units.push(piece);
    if (piece.indexOf("%") >= 0) units.push(lenientDecode(piece));
    if (piece.indexOf("&") >= 0) for (const part of piece.split("&")) { units.push(part); if (part.indexOf("%") >= 0) units.push(lenientDecode(part)); }
  }
  return units;
}
/** fail closed: an escape that could not be undone (MARK) after a URL start in the same space-free run. */
const URL_LIKE = new RegExp(URL_START.source, "i");
function markInUrl(u) {
  for (const run of u.split(WS_RUN)) { const m = run.lastIndexOf(MARK); if (m > 0 && URL_LIKE.test(run.slice(0, m))) return true; }
  return false;
}
/** true when any URL in any unit has a metadata host as the WHATWG URL parser normalizes it. Every URL start is
 *  read on its own (a following scheme is never swallowed), its authority up to the parser's own end ('/', '\', '?',
 *  '#'; no length cap that could cut a long user-info short), and its host is the part after the LAST '@', as the parser
 *  takes it. A host is parsed when it could hide a metadata address: a digit, '[', '%' (percent-decoded by the parser),
 *  any non-ASCII character (fullwidth and other forms NFKC-mapped to ASCII) or "metadata". Past URL_PARSE_MAX such
 *  parses in one request the request counts as a match (fail closed). Linear: authorities never overlap, except the
 *  slash-less form, which is read at most SLASHLESS_MAX characters (one longer counts as a match). */
function ssrfHit(c) {
  let parses = 0;
  for (const raw of ssrfUnits(c)) {
    if (bareHit(raw)) return true;  // IP-shaped tokens and metadata names in every unit (a body past maxBody too)
    if (raw.length < 3 || (raw.indexOf(":") < 0 && raw.indexOf("/") < 0 && raw.indexOf("\\") < 0)) continue;
    const u = /[\t\n\r]/.test(raw) ? raw.replace(/[\t\n\r]/g, "") : raw;  // the parser drops these anywhere in a URL
    if (u.indexOf(MARK) >= 0 && markInUrl(u)) return true;
    URL_START.lastIndex = 0;
    let m;
    while ((m = URL_START.exec(u))) {
      const from = m.index + m[0].length;
      let to;
      if (/[\/\\]$/.test(m[0])) {
        AUTHORITY_END.lastIndex = from;
        to = AUTHORITY_END.exec(u)?.index ?? u.length;
      } else {
        SLASHLESS_END.lastIndex = from;
        to = SLASHLESS_END.exec(u)?.index ?? u.length;
        if (to - from > SLASHLESS_MAX) return true;
      }
      const cut = u.slice(from, to);
      const authority = NON_ASCII.test(cut) ? cut.replace(HOST_IGNORED_RE, "") : cut;  // HOST_IGNORED: one host on every Node
      const host = authority.slice(authority.lastIndexOf("@") + 1);
      if (!HOST_PARSE_HINT.test(host) && !NON_ASCII.test(host)) continue;
      if (++parses > URL_PARSE_MAX) return true;
      let h;
      try { h = new URL("http://" + authority + "/").hostname.toLowerCase(); } catch {
        // a host the parser refuses (a.169.254.1.2: ends in a number but is no IPv4) may still resolve elsewhere
        if (!host.startsWith("[") && embeddedHit(host.replace(PORT_TAIL, "").toLowerCase())) return true;
        continue;
      }
      if (h.endsWith(".")) h = h.slice(0, -1);
      if (hostHit(h) || embeddedHit(h)) return true;
    }
  }
  return false;
}

/** an IPv4 address the way URL parsers and inet_aton read it: 1 to 4 parts, each decimal, 0-octal or 0x-hex, the
 *  last part filling the remaining bytes (169.254.43518, 2852039166), a trailing dot allowed. The 32-bit value, or -1. */
export function parseV4(s) {
  if (s.endsWith(".")) s = s.slice(0, -1);
  const parts = s.split(".");
  if (!parts.length || parts.length > 4) return -1;
  const n = [];
  for (const p of parts) {
    if (/^0x[0-9a-f]{0,8}$/i.test(p)) n.push(p.length > 2 ? parseInt(p.slice(2), 16) : 0);
    else if (/^0[0-7]{1,11}$/.test(p)) n.push(parseInt(p, 8));
    else if (/^(?:0|[1-9][0-9]{0,9})$/.test(p)) n.push(Number(p));
    else return -1;
  }
  const last = n.pop();
  if (n.some((x) => x > 255) || last >= 2 ** (8 * (4 - n.length))) return -1;
  return n.reduce((acc, x, i) => acc + x * 2 ** (8 * (3 - i)), 0) + last;
}
function cidrV4(c) { const [a, bits] = c.split("/"); const size = 2 ** (32 - Number(bits)); const base = parseV4(a); return (v) => v >= base && v < base + size; }
/** an IPv6 address (brackets and a zone id allowed, an embedded dotted IPv4 tail too) as 8 numbers, or null. */
export function parseV6(s) {
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const z = s.indexOf("%");
  if (z >= 0) s = s.slice(0, z);
  if (s.length > 45 || s.indexOf(":") < 0) return null;
  const d = /:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(s);
  if (d) {
    const o = d[1].split(".").map(Number);
    if (o.some((x) => x > 255)) return null;
    s = s.slice(0, d.index + 1) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves.length === 2 ? (halves[1] ? halves[1].split(":") : []) : [];
  if (halves.length === 2 && head.length + rest.length > 7) return null;
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - rest.length).fill("0"), ...rest] : head;
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}
/** the IPv4 address an IPv6 address carries: IPv4-mapped (::ffff:a.b.c.d), IPv4-translated (::ffff:0:a.b.c.d),
 *  IPv4-compatible (::a.b.c.d) or NAT64 (64:ff9b::a.b.c.d); else -1. */
function embeddedV4(g) {
  const zero = (a, b) => g.slice(a, b).every((x) => x === 0);
  const v4 = g[6] * 65536 + g[7];
  if (zero(0, 5) && g[5] === 0xffff) return v4;
  if (zero(0, 4) && g[4] === 0xffff && g[5] === 0) return v4;
  if (zero(0, 6)) return v4;
  if (g[0] === 0x64 && g[1] === 0xff9b && zero(2, 6)) return v4;
  return -1;
}
function inV6Net(g) {
  for (let bit = 0; bit < V6_NET_BITS; bit += 16) {
    const take = Math.min(16, V6_NET_BITS - bit), i = bit / 16, mask = (0xffff << (16 - take)) & 0xffff;
    if ((g[i] & mask) !== (V6_NET[i] & mask)) return false;
  }
  return true;
}
/** a URL's host (as the WHATWG parser normalized it): a metadata name, or an address in a metadata range. */
function hostHit(h) {
  if (METADATA_NAMES.has(h)) return true;
  if (h.startsWith("[")) {
    const g = parseV6(h);
    if (!g) return false;
    if (inV6Net(g)) return true;
    const v4 = embeddedV4(g);
    return v4 >= 0 && (LINK_LOCAL_V4(v4) || METADATA_V4.has(v4));
  }
  const v4 = parseV4(h);
  return v4 >= 0 && (LINK_LOCAL_V4(v4) || METADATA_V4.has(v4));
}
/** a URL host that EMBEDS an address in a DNS name (wildcard-DNS services such as nip.io and sslip.io resolve
 *  169-254-169-254.nip.io or x.169.254.169.254.sslip.io to that address): the host is split at '.' and '-' and every
 *  run of 4 decimal labels (0-255) is read as dotted IPv4 and matched against link-local 169.254.0.0/16 and the
 *  metadata addresses; a dashed label is also read as an sslip-style IPv6 (fd00-ec2--254) and matched against
 *  fd00:ec2::/32 and embedded metadata IPv4. Only in a URL's host, never in a path or a bare value. Linear in the host. */
const DEC_OCTET = /^(?:0|[1-9][0-9]{0,2})$/;
function embeddedHit(h) {
  if (!h || h.startsWith("[")) return false;
  const labels = h.split(/[.-]/);
  let run = 0;
  for (let i = 0; i < labels.length; i++) {
    run = DEC_OCTET.test(labels[i]) && Number(labels[i]) <= 255 ? run + 1 : 0;
    if (run >= 4) {
      const v4 = ((Number(labels[i - 3]) * 256 + Number(labels[i - 2])) * 256 + Number(labels[i - 1])) * 256 + Number(labels[i]);
      if (LINK_LOCAL_V4(v4) || METADATA_V4.has(v4)) return true;
    }
  }
  for (const label of h.split(".")) {
    if (label.length > 45 || label.indexOf("--") < 0 && label.split("-").length < 8) continue;
    const g = /^[0-9a-f-]+$/.test(label) ? parseV6(label.replace(/-/g, ":")) : null;
    if (!g) continue;
    if (inV6Net(g)) return true;
    const v4 = embeddedV4(g);
    if (v4 >= 0 && (LINK_LOCAL_V4(v4) || METADATA_V4.has(v4))) return true;
  }
  return false;
}
/** outside a URL: every IP-shaped token (dotted IPv4, 0x-hex IPv4, IPv6 with an optional port) is parsed and matched
 *  against the exact metadata addresses; a bare decimal number is never read as an address. Linear: one pass of a
 *  bounded token scan, each token parsed once. */
const IP_TOKEN = /[0-9a-fx.:[\]]{3,64}/gi;
function bareHit(u) {
  if (METADATA_NAME_TEXT.test(u) || METADATA_LITERAL.test(u)) return true;
  IP_TOKEN.lastIndex = 0;
  let m;
  while ((m = IP_TOKEN.exec(u))) {
    let t = m[0];
    if (!/[0-9]/.test(t)) continue;
    if (t.startsWith("[")) { const e = t.indexOf("]"); t = e > 0 ? t.slice(1, e) : t.slice(1); }
    const colons = t.split(":").length - 1;
    if (colons >= 2) {
      const g = parseV6(t);
      if (!g) continue;
      if (g.every((x, i) => x === METADATA_V6[i])) return true;
      const v4 = embeddedV4(g);
      if (v4 >= 0 && METADATA_V4.has(v4)) return true;
      continue;
    }
    t = t.replace(/^[:.]+/, "").replace(/:[0-9]{1,5}$/, "");
    if (t.indexOf(":") >= 0 || (t.indexOf(".") < 0 && !/^0x/i.test(t))) continue;
    const v4 = parseV4(t);
    if (v4 >= 0 && METADATA_V4.has(v4)) return true;
  }
  return false;
}

/** the secret-file rule: a dot-file or dot-directory segment (not '.', '..', '.well-known' or '.netlify'), or a
 *  private-key or keystore file name, in the path decoded once (c.path) or once more (double encoding); '\' counts as
 *  a separator, as some servers treat it. */
const DOT_SEGMENT_OK = new Set([".", "..", ".well-known", ".netlify"]);
const KEY_FILE = /^(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?|(?:privkey|private|private[-_]key)\.(?:pem|key)|(?:server|client)\.key|.+\.(?:p12|pfx|jks|keystore|kdbx|ppk|tfstate)(?:\.backup)?)$/i;
function secretPath(p) {
  const twice = lenientDecode(p);
  for (const v of twice === p ? [p] : [p, twice]) {
    for (const seg of v.split(/[\/\\]/)) {
      if (seg.charCodeAt(0) === 46 && !DOT_SEGMENT_OK.has(seg.toLowerCase())) return true;
      if (KEY_FILE.test(seg)) return true;
    }
  }
  return false;
}

// the XSS rule's tag tokenizer, one pass, following the HTML spec's tag states: TEXT until '<' + a
// letter opens a tag; in the tag NAME, '=' and quotes are ordinary characters; BEFORE an attribute name, whitespace is
// skipped and anything else (a '=' too, as the spec says) starts a NAME, where the on<event>= check runs; in a NAME, '='
// opens a value and whitespace, '/' or '>' ends it; AFTER a name, '=' opens a value and anything else starts the next
// name; a value is quoted ('>' inside quotes does not close the tag) or unquoted (a quote inside it is just a
// character); after a quoted value or a '/', anything but '>' starts the next name directly. '<' inside a tag is an
// ordinary character. Each character is consumed once (a reconsume moves to a state that consumes it): linear.
const HANDLER = /on[a-z]{3,20}\s*=/iy;
const handlerAt = (s, i) => { HANDLER.lastIndex = i; return HANDLER.test(s); };
const isAlpha = (ch) => (ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122);
const isSpace = (ch) => ch === 32 || ch === 9 || ch === 10 || ch === 12 || ch === 13;
export function hasEventHandler(s) {
  const TEXT = 0, TAG_NAME = 1, BEFORE_NAME = 2, NAME = 3, AFTER_NAME = 4, BEFORE_VALUE = 5, DQ = 6, SQ = 7, UNQUOTED = 8, AFTER_QUOTED = 9, SELF_CLOSING = 10;
  let st = TEXT;
  for (let i = 0, n = s.length; i < n;) {
    const ch = s.charCodeAt(i);
    switch (st) {
      case TEXT: if (ch === 60 && isAlpha(s.charCodeAt(i + 1))) { st = TAG_NAME; i += 2; continue; } break;
      case TAG_NAME: if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 47) st = SELF_CLOSING; else if (ch === 62) st = TEXT; break;
      case BEFORE_NAME:
        if (isSpace(ch)) break;
        if (ch === 47 || ch === 62) { st = AFTER_NAME; continue; }  // reconsumed
        if (handlerAt(s, i)) return true;
        st = NAME; break;  // a '=' here is the first character of the name
      case NAME:
        if (isSpace(ch) || ch === 47 || ch === 62) { st = AFTER_NAME; continue; }  // reconsumed
        if (ch === 61) st = BEFORE_VALUE;
        break;
      case AFTER_NAME:
        if (isSpace(ch)) break;
        if (ch === 47) st = SELF_CLOSING; else if (ch === 61) st = BEFORE_VALUE; else if (ch === 62) st = TEXT;
        else { if (handlerAt(s, i)) return true; st = NAME; }
        break;
      case BEFORE_VALUE:
        if (isSpace(ch)) break;
        st = ch === 34 ? DQ : ch === 39 ? SQ : ch === 62 ? TEXT : UNQUOTED; break;
      case DQ: if (ch === 34) st = AFTER_QUOTED; break;
      case SQ: if (ch === 39) st = AFTER_QUOTED; break;
      case UNQUOTED: if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 62) st = TEXT; break;
      case AFTER_QUOTED:
        if (isSpace(ch)) st = BEFORE_NAME; else if (ch === 47) st = SELF_CLOSING; else if (ch === 62) st = TEXT;
        else { st = BEFORE_NAME; continue; }  // reconsumed
        break;
      default:  // SELF_CLOSING
        if (ch === 62) st = TEXT; else { st = BEFORE_NAME; continue; }  // reconsumed
    }
    i++;
  }
  return false;
}
/** the quote-agnostic backstop: from each '<' + letter to the next '>', any on<event>= after whitespace, '/' or
 *  a quote counts, whatever the quoting (so handler text inside a quoted value fails closed). The scan resumes after
 *  that '>', so regions never overlap: linear. */
const BACKSTOP = /[\s\/"']on[a-z]{3,20}\s*=/i;
function handlerBackstop(s) {
  for (let i = s.indexOf("<"); i >= 0;) {
    if (!isAlpha(s.charCodeAt(i + 1))) { i = s.indexOf("<", i + 1); continue; }
    const end = s.indexOf(">", i);
    if (BACKSTOP.test(end < 0 ? s.slice(i) : s.slice(i, end))) return true;
    if (end < 0) return false;
    i = s.indexOf("<", end + 1);
  }
  return false;
}
const xssUnit = (s) => s.indexOf("<") >= 0 && (hasEventHandler(s) || handlerBackstop(s));
/** the traversal rule's view: decoded once more (double encoding), backslash as slash, '', '.' segments dropped. */
function travelView(v) {
  const segs = lenientDecode(v).replace(/\\/g, "/").split("/");
  return segs.filter((x, i) => (x !== "" && x !== ".") || i === 0).join("/");
}

// ---- the data every port shares (scripts/export-rules.mjs writes it to rules/rules.json; rules/README.md documents it).
// The patterns above, by name, and the numbers and sets the rule procedures use. Behaviour lives in the code above;
// these objects only name what it already uses, so the JSON can never say something the JS does not do.
const P = {
  sqliTautology: /'\s*(?:or|and)\s+(['"]?)(\w{1,12})\1\s*=\s*(['"]?)\2(?!\w)/i,
  sqliUnionSelect: /\bunion\s+(?:all\s+)?select\s+(?:null\b|\d+\s*(?:,|--|#|$)|@@|\*|[\w.]+\s*,)/i,
  sqliStackedQuery: /;\s*(?:drop|truncate|alter)\s+table\b/i,
  sqliTimeDelay: /\b(?:pg_)?sleep\s*\(\s*\d+(?:\.\d+)?\s*\)|\bwaitfor\s+delay\s+'/i,
  xssScriptOrJsUrl: /<\s*script\b|(?:^|[=&])\s*javascript:/i,
  bearerPrefix: /^bearer\s+/i,
  jwtAlgNone: /"alg"\s*:\s*"none"/i,
  // the value, or any element of a flat array value (a repeated form key: Django's QueryDict and Starlette's FormData
  // hand the app the LAST one, so amount=10&amount=-5 is -5 there). Array elements are whole JSON strings or bare
  // tokens, so a "]" or "," inside a string never ends the scan early, and no element can be read two ways (linear).
  moneyNegativeBody: /"(?:amount|price|unit_?price|unitPrice|quantity|qty|total|subtotal)"\s*:\s*(?:\[\s*(?:(?:"(?:[^"\\]|\\[\s\S])*"|[^"\[\]{},\s]+)\s*,\s*)*)?"?-\s*\d/i,
  moneyNegativeQuery: /(?:^|&)(?:amount|price|quantity|qty|total)=-\s*\d/i,
  scannerUa: /\b(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|gobuster|dirbuster|ffuf)\b|nmap scripting engine/i,
};
export const PATTERNS = Object.freeze({
  ...P, traversal: TRAVERSAL, overlong: OVERLONG, metadataNameText: METADATA_NAME_TEXT, metadataLiteral: METADATA_LITERAL,
  jwtSegment: JWT_SEGMENT, urlStart: URL_START, authorityEnd: AUTHORITY_END, slashlessEnd: SLASHLESS_END,
  hostParseHint: HOST_PARSE_HINT, nonAscii: NON_ASCII, portTail: PORT_TAIL, wsRun: WS_RUN, jsonEscape: JSON_ESC,
  ipToken: IP_TOKEN, keyFile: KEY_FILE, handler: HANDLER, backstop: BACKSTOP, decOctet: DEC_OCTET,
});
export const CONSTANTS = Object.freeze({
  jwtHeaderMax: JWT_HEADER_MAX, urlParseMax: URL_PARSE_MAX, slashlessMax: SLASHLESS_MAX,
  hostIgnored: HOST_IGNORED,
  maxBodyDefault: 16_384, maxBodyCap: 65_536, pathMax: 4096, queryMax: 8192,
  metadataNames: Object.freeze([...METADATA_NAMES]), metadataV4: METADATA_V4_ADDRS, linkLocalV4: LINK_LOCAL_V4_NET,
  metadataV6: METADATA_V6_ADDR, metadataV6Net: METADATA_V6_NET, dotSegmentOk: Object.freeze([...DOT_SEGMENT_OK]),
  consoleToggles: CONSOLE_TOGGLES,
});

const UTF8 = new TextDecoder("utf-8");
/** lenient percent-decoding: every run of valid %XX is decoded (invalid UTF-8 becomes U+FFFD), anything else stays
 *  literal. Never throws, so one malformed sequence never leaves the rest of the text undecoded. */
export function lenientDecode(s) {
  if (s.indexOf("%") < 0) return s;
  return s.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const b = new Uint8Array(run.length / 3);
    for (let i = 0; i < b.length; i++) b[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    return UTF8.decode(b);
  });
}
function headerOf(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") return headers.get(name) ?? "";
  const v = headers[name] ?? headers[name.toLowerCase()];
  return String((Array.isArray(v) ? v[0] : v) ?? "");
}

const ABSOLUTE = /^https?:\/\//i;
/** the path and query an app reads from an absolute-form target ("GET http://host/p?q HTTP/1.1"; any scheme case).
 *  When Node's URL parser rejects the host (five IPv4 parts, an IPv6 zone, "<" in a host) a server may still accept
 *  it, and Express's router (url.parse) and Go's net/http route by the text after the authority: that text is used,
 *  never "/" (which would skip every path rule and decoy route). */
export function absolutePathSearch(raw) {
  try { const u = new URL(raw); return u.pathname + u.search; } catch { /* below */ }
  const rest = String(raw).replace(/^https?:\/\/+/i, "");
  const i = rest.search(/[/?#\\]/);
  if (i < 0) return "/";
  return rest[i] === "?" || rest[i] === "#" ? "/" + rest.slice(i) : rest.slice(i);
}
/** whether a request target is in absolute form (http:// or https://, any case) */
export const isAbsoluteTarget = (raw) => ABSOLUTE.test(String(raw));

/** Build the context the rules read. `info` = { method, url, headers, body? }. Never throws on odd input. */
export function requestContext(info, opts = {}) {
  const maxBody = Math.max(0, Math.min(Number(opts.maxBody) || CONSTANTS.maxBodyDefault, CONSTANTS.maxBodyCap));
  let raw = String(info.url || "/");
  if (ABSOLUTE.test(raw)) raw = absolutePathSearch(raw);
  const hashAt = raw.indexOf("#");
  if (hashAt >= 0) raw = raw.slice(0, hashAt);
  const q = raw.indexOf("?");
  const rawPath = (q >= 0 ? raw.slice(0, q) : raw).slice(0, CONSTANTS.pathMax);
  const rawQuery = (q >= 0 ? raw.slice(q + 1) : "").slice(0, CONSTANTS.queryMax);
  let body = "", bodyObj, truncated = false;
  if (opts.inspectBody && info.body !== undefined && info.body !== null) {
    if (typeof info.body === "string") { body = info.body.slice(0, maxBody); truncated = info.body.length > maxBody; }
    // raw bytes (Buffer / any typed array / DataView / ArrayBuffer) are not read as text: the body counts as unread
    // (truncated), so a slammed body-reading rule refuses it rather than wave it through unread
    else if (ArrayBuffer.isView(info.body) || info.body instanceof ArrayBuffer) truncated = true;
    else if (typeof info.body === "object") {
      bodyObj = info.body;
      // a body JSON.stringify cannot write (a cycle, nesting deeper than the stack, a BigInt, a throwing toJSON) was
      // never read as text: unread (truncated), as a cut body is
      try { const t = JSON.stringify(info.body) ?? ""; body = t.slice(0, maxBody); truncated = t.length > maxBody; } catch { body = ""; truncated = true; }
    }
  }
  const dec = (x) => lenientDecode(x.replace(/\+/g, " "));
  /** @type {[string, string | null][]} */
  const rawParts = rawQuery === "" ? [] : rawQuery.split("&");
  const params = rawParts.map((p) => { const i = p.indexOf("="); return i < 0 ? [dec(p), null] : [dec(p.slice(0, i)), dec(p.slice(i + 1))]; });
  return {
    method: String(info.method || "GET").toUpperCase(),
    path: lenientDecode(rawPath) || "/",
    query: params.map(([k, v]) => (v === null ? k : `${k}=${v}`)).join("&"),
    params,
    /** each raw '&' part decoded whole (key, '=' and value together); only parts that hold a '=' (the rest are their key) */
    parts: rawParts.filter((p) => p.indexOf("=") >= 0).map(dec),
    malformed: OVERLONG.test(rawPath) || OVERLONG.test(rawQuery),
    header: (n) => headerOf(info.headers, n),
    body,
    bodyObj,
    /** the body text was cut at maxBody (a rule reading `body` saw only its first maxBody UTF-16 units), or the body
     *  was not read as text at all (raw bytes, or an object JSON.stringify could not write) */
    truncated,
  };
}

/** the first enabled rule the request matches, or null. */
export function matchRules(ctx, rules = RULES) {
  for (const r of rules) if (r.test(ctx)) return r;
  return null;
}
