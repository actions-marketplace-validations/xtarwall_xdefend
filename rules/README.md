# rules.json: the XDefend rules as data, for ports to other languages

`rules.json` is generated from `rules.js` and `guard.js` by `node scripts/export-rules.mjs`. JavaScript stays the one
source of truth: never edit the JSON by hand. `npm test` fails when the file (or its copy in `python/xdefend/`) differs
from what the script writes, and when any portable regex below stops matching exactly what the JS regex matches.

A port reads this file for every number, set, pattern and answer, implements the named procedures of `rules.js`
(listed per rule), and must pass `conformance/cases.json` (see `conformance/README.md`). The conformance file is the
contract; this file is the shared data.

## Format (formatVersion 1)

| Key | What it holds |
|---|---|
| `format`, `formatVersion` | `"xdefend-rules"`, `1`. A port refuses a formatVersion it does not know. |
| `xdefendVersion` | the JS package version the file was exported from |
| `regexDialect` | how to read the `portable` regex sources (below) |
| `rules[]` | in match order (the first rule that matches decides): `order`, `id`, `family`, `title`, `consoleToggle` (the console may switch it off), `procedure` (which `rules.js` code decides it, in words) |
| `patterns{name}` | `js` and `flags` (the JS regex exactly), `portable` (the same regex rewritten for Python `re` and Go `regexp`), `re2` (true when `portable` is RE2 syntax). When `re2` is false: `notRe2Because`, `re2Equivalent` (JS syntax), `re2Portable` (the same, portable) and `re2Check` (what to check around a match) |
| `constants` | `jwtHeaderMax` 12288, `urlParseMax` 256, `slashlessMax` 256, `maxBodyDefault` 16384, `maxBodyCap` 65536, `pathMax` 4096, `queryMax` 8192 (all in UTF-16 code units, see below), `metadataNames`, `metadataV4`, `linkLocalV4`, `metadataV6`, `metadataV6Net`, `dotSegmentOk`, `consoleToggles`, `hostIgnored` (code point ranges `[first, last]` a URL host drops, see below) |
| `guard` | option defaults and clamp bounds `{ default, min, max }` (`blockSeconds`, `rateLimit.matches / perSeconds / holdSeconds`, `proxyHops`, `maxSources`, `consoleBlockSeconds`: the block length a console answer may carry), `bodyReadCap` 102400 (the bytes a port's own adapter reads and parses as the body, see below), `netCap` 64 and `wideCap` 1024 (counting entries per /24 and /16, IPv6 /48 and /32), and the exact `responses` (403 `Forbidden`, 429 `Too Many Requests` with `retry-after` in whole seconds, decoy route 404 `Not Found`, canary 401 `Unauthorized`, `text/plain`) |
| `hint` | the one-time hint line: `line` with `{what}` (one of `observed` / `blocked`, with `{id}` = the rule id) and `{off}` (how the port turns hints off; JS writes `hints: false`) |
| `decoys` | the decoy guard's defaults: credential headers, the block cap, how canaries are hashed |

## The portable regex dialect

JS regexes (no `u` flag) differ from Python and Go in ways that change answers. `portable` removes every one:

- `\s` is Unicode whitespace in JS (`regexDialect.jsWhitespace`: tab to carriage return, space, U+00A0, U+1680,
  U+2000..U+200A, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF). Portable writes that class out.
- `\w` and `\d` are ASCII in JS; portable writes `[0-9A-Z_a-z]` and `[0-9]`. `\b` stays (ASCII in all three when
  Python compiles with `re.ASCII`).
- `.` excludes `\n`, `\r`, U+2028 and U+2029 in JS; portable writes that negated class. `[\s\S]` becomes `[\d\D]`
  (any character).
- The `i` flag folds ASCII letters only in JS (no `u` flag). Go's `(?i)` also folds the long s (U+017F) into `s` and the
  Kelvin sign (U+212A) into `k`, so portable writes every ASCII letter of an `i` pattern as a pair (`[sS]`) and needs no
  flag. Python: compile with `re.ASCII`, plus `re.IGNORECASE` when `flags` has `i` (harmless with the pairs, and it
  makes the one backreference pattern, `sqliTautology`, fold ASCII case as JS does).
- `\uXXXX` becomes the character itself (Go has no `\u` escape).
- `$` (no `m` flag) is the end of input ONLY. Go's `$` already is; Python's `$` also matches before a final newline,
  so Python must write `\Z` for each `$` outside a class.
- Flags: `g` = iterate matches, each search starting where the last match ended (Python `finditer`, Go
  `FindAllStringIndex`); `y` = match only at a given position (Python `pattern.match(s, pos)`).

### The four patterns RE2 (Go) cannot read

| Pattern | Why | RE2 route |
|---|---|---|
| `sqliTautology` | backreferences `\1` `\2`, lookahead `(?!\w)` | `re2Portable` anchored at EVERY `'` of the text; a hit when group 1 == group 3, group 5 equals group 2 ignoring ASCII case, and the character after group 5 is not a word character |
| `metadataLiteral` | lookbehind `(?<![0-9])`, lookahead `(?![0-9])` | `re2Portable`: a consumed non-digit or an edge instead; the answer of "is there a match" is the same |
| `urlStart` | lookahead `(?![\/\\])` | `re2Portable` (the lookahead dropped): under leftmost-first alternation the first branch wins wherever the lookahead would have failed |
| `jwtSegment` | repeat count 12289 (RE2's limit is 1000) | no regex: count characters of `[A-Za-z0-9_+/=-]` from the position, at most `jwtHeaderMax + 1` |

`test/rules-json.test.js` proves every portable form and every RE2 route gives the JS answer on the rule fixtures and a
fuzz corpus carrying the characters where dialects differ. Python's `re` reads all of `portable` directly (it has
backreferences and lookarounds).

### Added 17 Dec 2026, still formatVersion 1 (additive: a port that ignores them reads the file as before)

- `constants.hostIgnored`: the code points (ranges, inclusive) Node 24's URL parser maps to nothing in a host (UTS 46
  "ignored": soft hyphen, zero-width space, word joiner, invisible operators, variation selectors, Hangul fillers, ...).
  `ssrfHit` strips them from an authority that has a non-ASCII character BEFORE it parses the host, and a port strips
  them there and again after percent-decoding the host. Without this a host such as `169.254.1.1\u2064` passed in a
  port (and in JS on Node 20 and 22, which reject 24 of them) while Node 24 read it as the metadata address. A
  joiner (U+200C, U+200D) is NOT in the set: a host with one fails in JS.
- `guard.consoleBlockSeconds` `{ default 600, min 1, max 86400 }`: what `applyConsole` clamps a console block to (it
  was a literal in guard.js).
- `guard.bodyReadCap` 102400: a port's ready-made adapters read a JSON (`application/json` or `+json`) or urlencoded
  body up to this many bytes, chunked or not, and hand the guard the PARSED body (what `express.json()` /
  `express.urlencoded()` give the JS guard: JSON.stringify of it is compact, so whitespace cannot push a field past
  `maxBody`); a urlencoded form is a flat object, a repeated key an array (Node `querystring`). Past the cap, or when it
  does not parse, the raw text. `conformance/cases.json` carries the parsed forms as request bodies.
- guard.js now reads `guard.responses` and `constants.maxBodyDefault` where it used literals, so the file and the JS
  cannot disagree.

## Other JS behaviour a port must copy

- Lengths and caps count UTF-16 code units (an astral character such as an emoji counts 2), and `slice` can cut a pair.
- `lenientDecode`: every run of valid `%XX` decoded as UTF-8 with the WHATWG decoder (each maximal invalid subpart
  becomes U+FFFD); anything else stays literal.
- The SSRF rule parses a URL's host the WHATWG way (`new URL("http://" + authority + "/").hostname`): percent-decode,
  IDNA/UTS 46 mapping (NFKC, lower case, the ideographic and fullwidth full stops as `.`), forbidden code points fail,
  a host ending in a number is IPv4 (decimal, `0x` hex, leading-zero octal; any bad part fails), `[...]` is IPv6. On a
  failure the rule falls back to `embeddedHit` of the host with its port cut. `conformance/cases.json` has
  `vectors.whatwgHost` for this.
- An `xn--` label is taken as is (Node 24's URL parser; Node 20 and 22 reject an `xn--` label that is not valid punycode, so the vectors carry no such label).
- `JSON.stringify` (no spaces), `JSON.parse`, and `atob` (forgiving base64; the result read as Latin-1 text).
