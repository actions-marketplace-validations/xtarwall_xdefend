<h1 align="center">XDefend: open-source guard that catches attacks inside your own app, with no network code</h1>

<p align="center">
  Observe by default, block when you choose. No dependencies, and on its own nothing leaves your process.
</p>

<p align="center">
  <a href="https://github.com/xtarwall/xdefend/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  <a href="https://www.npmjs.com/package/@xtarwall/xdefend"><img alt="npm" src="https://img.shields.io/npm/v/@xtarwall/xdefend"></a>
  <a href="https://jsr.io/@xtarwall/xdefend"><img alt="JSR" src="https://jsr.io/badges/@xtarwall/xdefend"></a>
  <a href="https://github.com/marketplace/actions/xdefend-check-by-xtarwall"><img alt="GitHub Marketplace: XDefend check by Xtarwall" src="https://img.shields.io/badge/GitHub%20Marketplace-XDefend%20check%20by%20Xtarwall-blue?logo=github"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#express--connect">Quick start</a> ·
  <a href="#what-it-checks">How it works</a> ·
  <a href="#use-it-in-ci-github-action">GitHub Action</a> ·
  <a href="https://xtarwall.com/">xtarwall.com</a>
</p>

**XDefend (`@xtarwall/xdefend`) is a free, open-source guard that checks every request inside your own app. The library you import has no network code, and the package has no dependencies.**
It matches each request against a short list of known attack signatures **inside that same request**. In observe mode,
the default, a match is only recorded and the request goes through untouched (one exception: a request to one of your
decoy routes is still answered `404` by the guard); in block mode the match is answered `403` before your handler runs. It also carries the client side of decoys: decoy routes, canary keys and honey records. On
its own, nothing leaves your process ([What leaves your app](#what-leaves-your-app)).

Ready-made for Express-style middleware (`guard.express()`: Express, Connect, plain `node:http`, and any framework that
accepts `(req, res, next)` middleware) and for fetch handlers (`guard.worker()`: Cloudflare Workers). Any other server
calls `guard.decide()` itself: see [Any other framework](#any-other-framework). Node 20 or later.

Plain JavaScript, no dependencies, and **no network code**: four source files (`guard.js`, `rules.js`, `client.js` and
the pure formatters in `feeds.js`) plus a re-exporting `index.js`, none of which can open a connection. This is the
exact code that runs in your process: read it before you install it.

| At a glance | |
|---|---|
| **What it is** | An in-app request guard. Each request is checked against a short list of known attack signatures inside that same request: observe mode (the default) records a match, block mode answers it `403` before your handler runs. Decoy routes, canary keys and honey records come with it. |
| **Where it runs** | Inside your own server, on any framework and any host: JavaScript and TypeScript (tested on Node 20+ and Cloudflare Workers), and Python, Go, Java / Kotlin, PHP, Ruby, .NET and Rust, each from its own package registry (see [Install](#install)). Or in front of any server in any language, with no change to the app: as a small reverse proxy, or as a check the proxy you already run asks before it forwards (tested with nginx, Traefik, Caddy and Envoy). See [Protect any server](#protect-any-server-front-door-mode). |
| **What leaves your app** | Nothing: the library you import has no network code (the optional `xdefend-front` command is a proxy you run separately). Reporting to a console is a separate, optional plug-in you pass in. Details: [What leaves your app](#what-leaves-your-app). |
| **Licence** | Apache-2.0 |
| **Cost** | Free |
| **Check a signed record** | [`verify/`](verify/README.md): a zero-dependency Node verifier for Xtarwall ledger exports (hash chain, Ed25519 signatures, checkpoints) and evidence trace packs, so the record can be checked without trusting us. Not part of the npm package. |

## Use it in CI (GitHub Action)

**XDefend check by Xtarwall** reads your checked-out repo and says, in the job summary, whether XDefend is installed,
whether a guard is wired into your server, the mode it starts in and whether decoys are set. It is static and offline:
it reads files only, runs nothing from your repo, installs nothing, has no network code and needs no token or secret.

It reads these languages today:

- **JavaScript and TypeScript:** installed, wired, mode, decoys, console (as before).
- **Python, Go, Java and Kotlin:** installed (a manifest names the package: `pyproject.toml`, `requirements*.txt`, `Pipfile`
  or `setup.cfg` for `xdefend`; `go.mod` for `github.com/xtarwall/xdefend/go`; `pom.xml` or `build.gradle(.kts)` for
  `com.xtarwall:xdefend`; dev, test, optional and extra lists, Maven `dependencyManagement` and plugin dependencies do
  not count as a production install), wired (`guard.asgi(...)` / `guard.wsgi(...)` on the same `create_guard(...)`
  name in the same or an inner scope, or `xdefend.django.XDefendMiddleware` in the file's one top-level
  `MIDDLEWARE = [...]`; `g.Middleware` or `g.Check` on an `xdefend.New(...)` guard in the same function, or a
  package-level one; an `XDefendFilter` that the same file registers: `FilterRegistrationBean`, `addFilter`, a Spring
  `@Bean` that returns it, `@WebFilter` on a subclass, or a `web.xml` `<filter>` with a `<filter-mapping>`) and the
  mode, read from a literal option only (Django: the top-level keys of one `XDEFEND = {...}`). Wiring is read one file
  at a time: a guard made in one file and mounted in another, a name assigned twice, a filter that is only
  constructed, or `MIDDLEWARE +=` / `.append` / under `if` is reported as `unclear`, never as `yes`. A `yes` is a
  static match in the source, not proof that the code runs.
- **Every language counts.** In a repo with more than one language, `wired` is `yes` only when every language found
  (a guard, any install line, dev, optional and conditional ones included, or a copied-in `guard.js`) is wired; a wired JavaScript service never stands in for
  an unwired Python service or a manifest-only Rust crate. The summary then adds a per-language table.
- **PHP, Ruby, .NET and Rust:** the install line only (`xtarwall/xdefend` in `composer.json`, gem `xdefend` in a
  `Gemfile` or `.gemspec`, `Xtarwall.XDefend` in a `.csproj`, crate `xdefend` in `Cargo.toml`). The wiring is **not
  checked yet** for these: `wired` is `unclear` (never `yes`, never `no`) and `require: wired` or `block` does not pass.
  Use `require: installed` for them.

For the languages other than JavaScript, decoys are read only as "a decoys option is passed" (or not), and
`vendor/`, `.venv/`, `venv/`, `target/`, `bin/`, `obj/` and `testdata/` are never read (JavaScript there is read as
before).

```yaml
name: XDefend check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  xdefend:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: xtarwall/xdefend@v1
        with:
          require: wired      # none (default: report only) | installed | wired | block
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | the folder to check, inside the workspace (one package of a monorepo, for example) |
| `require` | `none` | when to fail the job: `none` only reports and warns; `installed` needs `@xtarwall/xdefend`; `wired` also needs a guard mounted in your server; `block` also needs every live guard it finds to read as `mode: "block"` |
| `ignore` | (none) | more folders or files to skip, relative to `path`, one per line or comma-separated (for example a generated file over 1 MB) |
| `tips` | `true` | `false` hides the short closing block on what XShield and XDefeat from xtarwall.com add to the result |

| Output | Values |
|---|---|
| `installed` | `yes`, `dev` (devDependencies only), `vendored` (a copied-in `guard.js`), `no` |
| `wired` | `yes`, `unclear` (a guard is created but no mount was found), `no` |
| `mode` | `block`, `observe`, `mixed`, `unknown` (could not be read), `none` (no live guard) |
| `decoys` | `yes`, `unknown`, `no` |
| `result` | `pass` or `fail` against `require` |
| `partial` | `yes` when a limit stopped the scan early (then `result` is `fail` for any `require` but `none`), else `no` |

What it reads, and its limits:

- **Installed:** `@xtarwall/xdefend` in any `package.json` outside `node_modules` (every dependency field, npm aliases
  too), a `deno.json` import, or a copied-in `guard.js`.
- **Wired in:** `createLiveGuard` / `createDecoyGuard` (renamed or namespaced imports too) whose guard is mounted with
  `guard.express()` (in `app.use` or a `node:http` handler) or `guard.worker(handler)` (a Worker's `fetch`), in the file
  that makes the guard or in a file that imports it from there by a relative path. A decoy guard passed to a mounted
  live guard counts as mounted. `guard.decide()` is not counted as a mount: a text reader cannot tell whether it runs
  on every request, so a guard used only through it comes out as `unclear`.
- **Mode:** read only from a literal options object, or from a `const` holding one that is declared once, not exported
  and used nowhere else in the file. No `mode` is observe (the default); `allowBlock: false` is observe in effect. A
  mode or `allowBlock` from an environment variable, a variable, a spread, a computed key or a getter is reported as
  **could not read**, never guessed, and never meets `require: block`. Every live guard found counts, mounted or not
  (one may be mounted in a way this check cannot follow). With a `reporter`, the local mode is only the starting mode:
  a verified console answer can switch it.
- **Not read:** `node_modules`, `.git`, build output, symlinks, and tests, fixtures and examples (folders named `test`,
  `tests`, `__tests__`, `__mocks__`, `fixtures`, `__fixtures__`, `spec`, `e2e`, `examples` or `example` below `path`,
  and `*.test.*` / `*.spec.*` files): a guard there is not your server's.
- **Limits, for speed on any pull request:** source files over 1 MB are not parsed (one that mentions the guard makes
  the mode **could not read**; split it or add it to `ignore`), and the scan stops at 20,000 files, 500,000 folder
  entries, 256 MB read or 60 seconds. A scan stopped by a limit is **partial**: the summary says so and it never meets
  a `require` level. For a very large monorepo, point `path` at the package that runs the server.
- It is a text reader, not a JavaScript engine: it catches mistakes, not code written to fool it (a guard behind dead
  code, for example). What it cannot follow comes out as `unclear` or **could not read**, never as `yes`.
- The action's code is in `action/`. It is not part of the npm or JSR package.

## Design choices

- **Least privilege: no network in the guard.** The guard decides every request locally, so it does not need the
  network, and it has none: there is no network call, no network module and no dynamic import in the library you import (a test
  greps the library files for them, and another runs every fixture with the global network function replaced by one
  that fails if called). Reporting to an XShield console, and the console's signed pull, live in a separate,
  small package, [`@xtarwall/xdefend-console`](https://www.npmjs.com/package/@xtarwall/xdefend-console), which you pass
  in as a plug-in (`createLiveGuard({ reporter })`). A guard without it can never send your data anywhere, and the one
  part that does talk to the network can be audited on its own, or left out.
- **The guard bounds what a plug-in hands it.** The plug-in applies only console answers whose HMAC signature verifies,
  and the guard still accepts from it only `"observe"` or `"block"` as a mode, only the rules a console may switch off,
  at most 1,000 blocks per answer, each at most a day. `allowBlock: false` stays a ceiling.
- **SSRF by IP parsing, not by a list of spellings.** The host of every URL in a request is parsed as an address the
  way URL parsers read it (IPv4 in decimal, octal, hex and short dotted forms, so a metadata address written as a
  single number or with a shortened last part is still caught; IPv6, including IPv4-mapped, IPv4-compatible and NAT64 forms) and matched against ranges: the whole
  IPv4 link-local range (RFC 3927; instance metadata and container-credential endpoints live there),
  `fd00:ec2::/32`, and other clouds' metadata addresses. Host names that no IP parsing can see
  (the cloud providers' own metadata host names) are kept as names. Outside a URL, an IP-shaped token in
  any spelling is matched against the exact metadata addresses only, so a support message that mentions a
  link-local address, or an order number that happens to be a 10-digit integer, does not match.
- **Secret files by structure, not by a list of names.** Tool configuration, credentials and repository metadata live
  in dot-files and dot-directories, so any path segment that starts with a dot is a probe (`.env.local`,
  `.docker/config.json`, `.kube/config`, `.DS_Store`, `.svn/entries`, ...), except `/.well-known/` (RFC 8615) and
  `/.netlify/` (Netlify Functions' own route), plus private-key and keystore names (`id_rsa`, `privkey.pem`,
  `server.key`, `*.p12`, `*.pfx`, `*.jks`, `*.tfstate`, ...). Other `.pem` and `.key` files are not: public
  certificates and Keynote files use those extensions. If your
  app serves a dot-path of its own, leave the rule out with `disable: ["probe.secret-file"]`.

Licence: Apache-2.0. Homepage: <https://xtarwall.com/security/>.

## What it checks

Every request is checked locally against the rules in `rules.js`. No request body ever leaves your app.

| Rule id | Family | What it recognises |
|---|---|---|
| `probe.secret-file` | data-exposure | a request for a dot-file or dot-directory (other than /.well-known/), or a private-key or keystore file |
| `sqli.tautology` | injection | a quoted always-true comparison in the URL (the classic login-bypass shape) |
| `sqli.union-select` | injection | a union query that pulls extra columns, in the URL |
| `sqli.stacked-query` | injection | a stacked statement that drops or alters a table in the URL |
| `sqli.time-delay` | injection | a database delay function in the URL (MySQL, PostgreSQL and SQL Server forms) |
| `traversal.parent-dir` | injection | path traversal: two or more parent-directory steps in a row, or a system file name, in the URL |
| `ssrf.metadata-host` | injection | a cloud metadata or link-local address in the URL or body, in any IPv4 or IPv6 spelling (the usual first step of server-side request forgery) |
| `xss.script-tag` | injection | a script tag, an inline event handler or a script-protocol link in the query |
| `authz.jwt-alg-none` | authz | a bearer token whose header says it is unsigned |
| `encoding.overlong` | injection | an overlong UTF-8 or legacy %u percent-encoding in the URL (no browser produces one) |
| `money.negative-amount` | business-logic | a negative amount, price, quantity or total (disable it if your API takes signed adjustments) |
| `probe.scanner-ua` | data-exposure | the user agent of a well-known automated vulnerability scanner |

Every rule keys on something an ordinary user of a web app never sends, and every rule has must-fire and
must-not-fire fixtures (`test/defend-fixtures.js`) plus a corpus of ordinary requests that no rule may match. A rule
you do not want: leave it out with `disable: ["<id>"]`.

The rules are a best-effort layer. They recognise known shapes of attack, and an attacker who studies them can find a
new spelling (an encoding, a parser difference, a header the rules do not read, a body the Worker does not inspect).
Do not rely on them alone: your own code still needs an allowlist of outbound hosts for anything that fetches a URL,
output encoding for HTML, and a JWT library that refuses `alg: none`.

## Observe and block

- **Observe** (the default): a matching request goes through untouched and is only recorded. The one exception is a
  decoy route: the guard still answers it `404` itself (and records a `decoy_hit`), but never blocks the toucher.
- **Block**: a matching request is answered `403 Forbidden` in that request; your handler never runs.
- **Repeat sources (block mode only).** A source that keeps matching (by default 10 matches within 60 seconds) gets
  `429 Too Many Requests`, with `retry-after`, on every request for `holdSeconds` (default 60). One ordinary rule match
  never locks a source out. `rateLimit: false` turns this off.
- **Blocked sources (block mode only).** A source that touched one of your decoys, or that a console lists in its
  signed pull, gets `403` for `blockSeconds` (default 600).
- `allowBlock: false` means this guard never blocks, whatever any console says.

## It fails open

The guard never breaks your app:

- the decision is local; with the console plug-in, reports and pulls never sit in the request path (fire and forget;
  `waitUntil` in a Worker), and a plug-in that throws or rejects never stops an answer;
- the plug-in gives every console call a timeout (`timeoutMs`, default 3 s), runs at most `maxInFlight` (16) at once,
  and folds repeats of one rule and source into one event with a count;
- any error inside the guard lets the request through and calls your `onError`;
- a console answer is applied only if its HMAC signature verifies (over the exact body, within 5 minutes, for your
  organization id). An answer that does not verify is ignored, so nobody else can switch your guard to block mode or
  get a user blocked through it.

**Latency (measured):** one `decide` call adds a median of 3.1 µs (Rust), 5.0 µs (JavaScript), 7.5 µs (Go), 10.5 µs
(PHP, one long-lived guard), 17.7 µs (Python) or 24.5 µs (Ruby) to a request, with p99 at 119.2 µs, 99.9 µs, 2,600.9 µs,
470.4 µs, 2,165.6 µs and 1,543.4 µs, on one core of an Apple M5. On a slower GitHub-hosted runner, it adds 21.5 µs (.NET)
and 32.7 µs (Java/Kotlin), with p99 at 1,317.8 µs and 3,960.8 µs. These are figures for the full conformance mix of
benign, attack and decoy requests, including 4 to 108 KB tokens and bodies. Under PHP-FPM the guard and its rules are
built for every request: about 170 µs at p50 with opcache. Method, every percentile and the commands to re-run it:
[docs/LATENCY.md](docs/LATENCY.md).

## How a source is keyed

- The source IP is `req.ip` (Express: the socket address unless you set `"trust proxy"`, ideally as a hop count such
  as `app.set("trust proxy", 1)`), else the socket peer; on a Worker, Cloudflare's own `cf-connecting-ip`. Or pass
  `ipOf(req)`.
- `X-Forwarded-For` is read only when you set `proxyHops` (the number of proxies you run in front of the app), and then
  from the **right**: the entry your outermost proxy appended, never the left-most entry a client can write.
- IPv4 is keyed as is; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as its IPv4; any other IPv6 by its **/64** (one host owns a
  whole /64, so rotating the interface id does not escape a hold).

## Bounded tables

Everything is in memory, per process, and bounded:

- **Block table** (decoy touchers, pulled sources): at most `maxSources` (50,000) blocks. When full, the block that
  expires soonest makes room, found through an expiry-ordered heap in O(log n); a block that would outlast none of the
  blocks already held is not added (`onError` is told). A full table never drops existing blocks.
- **Rate-limit table**: one fixed-size table of exact sources (`maxSources`), each entry HELD (until a time) or COUNTING
  (a sliding window). Its invariants, each tested in the guard tests (`@xtarwall/xdefend-console`'s
  `test/defend-guard.test.js`, which run the guard with the plug-in and a fake console):
  1. a hold answers only the exact source that itself reached the limit; nothing is ever held by network;
  2. a hold is never evicted and never ends before its time;
  3. a full table makes room by evicting its least-recently-used COUNTING entry; a network at its cap (64 per IPv4
     /24 or IPv6 /48, 1,024 per /16 or /32) evicts its own least-recently-used entry, so a new source is always
     counted and one network cannot crowd the others out;
  4. only when every entry is HELD, sources not in the table share one overflow token bucket: while it is empty they
     get `429` (slowed, never held); it never touches a source in the table.

## Install

```sh
npm install @xtarwall/xdefend
```

Also on [JSR](https://jsr.io/@xtarwall/xdefend), the same files: `npx jsr add @xtarwall/xdefend`. XDefend is tested on Node 20+ and Cloudflare Workers; other runtimes are untested.

On its own the guard is local-only: no network call of any kind. To connect an XShield console, also install the
plug-in and pass it in:

```sh
npm install @xtarwall/xdefend-console
```

The plug-in takes a console URL, an organization id (UUID) and a trip key (base64url, at least 32 bytes) from the
console; keep the trip key on your server only. Giving those settings to the guard itself is an error that names the
plug-in, so an upgrade never quietly turns reporting off.

The guard for the other languages installs from each language's own registry; each has its own section below:

| Language | Install |
|---|---|
| [Python](#python) | `pip install xdefend` |
| [Go](#go) | `go get github.com/xtarwall/xdefend/go` |
| [Java / Kotlin](#java--kotlin) | Maven Central: `com.xtarwall:xdefend` |
| [PHP](#php) | `composer require xtarwall/xdefend` |
| [.NET](#net-aspnet-core) | `dotnet add package Xtarwall.XDefend` |
| [Ruby](#ruby) | `gem install xdefend` |
| [Rust](#rust) | `cargo add xdefend` |

### Express / Connect

```js
import express from "express";
import { createLiveGuard, createDecoyGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({
  mode: "block",                                    // default "observe": record matches, never answer them
  decoys: createDecoyGuard({ routes: [{ decoyId: "d1", path: "/admin-old" }] }), // optional: a path no page links to
  onEvent: (e) => console.log(e.type, e.action, e.path), // optional: one small event per security decision, local only
});

const app = express();
app.set("trust proxy", 1);                  // so req.ip is the client, not your proxy
app.use(express.json());                    // optional: mount after your body parser to check parsed bodies
app.use(guard.express());
app.get("/", (req, res) => res.send("hello"));
app.listen(3000);
```

Only `@xtarwall/xdefend` is needed for this; nothing leaves the process. `GET /?file=../../../../etc/passwd` is answered
`403`. A decoy route's first touch is answered an ordinary `404` (so it looks like any missing page) and in block mode
the source that touched it gets `403` on its next requests, for `blockSeconds` (default 600).

**Reporting to an XShield console** is a separate, optional install (`npm install @xtarwall/xdefend-console`), passed
as `reporter`:

```js
import { createConsoleReporter } from "@xtarwall/xdefend-console";

const guard = createLiveGuard({
  mode: "observe",                          // until a verified console answer says otherwise
  reporter: createConsoleReporter({
    consoleUrl: process.env.XTARWALL_CONSOLE_URL,
    orgId: process.env.XTARWALL_ORG_ID,
    tripKey: process.env.XTARWALL_TRIP_KEY, // server-side only
  }),
});
```

### node:http

```js
import { createServer } from "node:http";
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({ mode: "block" });
const check = guard.express();              // (req, res, next) works on plain node:http too

createServer((req, res) => check(req, res, () => {
  res.end("hello");                         // your handler; runs only when the guard lets the request through
})).listen(3000);
```

### Cloudflare Worker

```js
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({ mode: "block" });  // local only: nothing leaves the Worker
export default {
  fetch(request, env, ctx) {
    return guard.worker(yourHandler)(request, env, ctx);
  },
};
```

With the console plug-in (installed separately), build the guard on the first request, when `env` is known:
`guard ??= createLiveGuard({ reporter: createConsoleReporter({ consoleUrl: env.XTARWALL_CONSOLE_URL, orgId: env.XTARWALL_ORG_ID, tripKey: env.XTARWALL_TRIP_KEY }) })`.

In a Worker, body inspection is off unless `workerInspectBody: true` (then a JSON body up to `maxBody`, 16 KB, is read).

### Any other framework

Every adapter above is a few lines around one call. In any other server, hand `decide()` what you know about the
request and answer with its response when it gives one:

```js
const d = await guard.decide({ method, url, headers, ip }); // url = path with query; headers = object or Headers
if (d.respond) {
  // answer d.respond.status with d.respond.text (and d.respond.headers) and stop: your handler does not run
} else {
  // carry on to your handler
}
```

Pass the client's real address as `ip` (rate limits and blocks are keyed by it). If you also use the console plug-in,
keep `d.tasks` running after you answer (for example with your platform's `waitUntil`).

### Local only, with no console

Leave out `reporter`:

```js
import { createLiveGuard } from "@xtarwall/xdefend";

const guard = createLiveGuard({ mode: "block" });   // observe is the default
guard.local;                                        // true
```

Rule matching, observe and block, the `403` and `429` answers, the local block and rate-limit tables and decoys you
pass in all work as with a console. Nothing leaves the process: no events, no pull, and the guard never calls
`decoys.report` (a decoy touch is still answered `404`/`401` and the toucher blocked locally in block mode). The mode
is your local `mode` option alone; nothing outside your process can change it.

One thing is printed. The first time a process records a rule match (observe) or blocks a request (block mode), the
guard logs **one** line through `console.info`: what happened, and what XShield from xtarwall.com adds. Once per process
(a Worker: once per isolate), never per request and never with a reporter; the line holds the rule id and the mode
only, never request data. `hints: false` turns it off.

## Open agent-defence spec (AVAD 0.2) level 1

[AVAD](https://github.com/xtarwall/agent-defence-spec) is an open, vendor-neutral draft spec for how an app records and
answers an AI attacker agent. **AVAD 0.2 L1 (Detect): met in the JavaScript, Python, Go, Rust, PHP, Ruby, Java/Kotlin
and .NET packages on this branch, not yet released.** Level 1 asks for:

- at least one canary key and one decoy route (`createDecoyGuard`);
- events in the AVAD format with every required field: `toAvad(event)` maps one `onEvent` event to an `avad/0.2`
  event (`spec`, a UUID `id`, RFC 3339 UTC `time`, a closed-list `signal`, `class`, `decoy.kind` + `decoy.id`, and
  `identity.kind` + `identity.hash` + `identity.hash_key_id` when known). XDefend's own event kinds outside the spec's
  closed list go out as `x-xtarwall.*` with class `context`;
- no secret, body, query string or cookie in an event, and every copied string (path, user agent) made inert:
  control, line-break and text-direction characters removed, length capped. Path parameters never leave either: when
  the raw target carries one (`;jsessionid=…`, `%3Btoken=…`, `;token=x%2F…`) the event gets a `reportPath` cut from the
  raw target, and `toAvad` exports that (each segment is also cut at `;` and `%3B`);
- a keyed identity hash only: pass `eventIdentity` (off by default) to return the request's identity as an
  HMAC-SHA-256 that YOUR code made, plus your name for the key. The hook is synchronous: use `createHmac` from
  `node:crypto` as below (it gives the same hash as the async `avadIdentity(kind, value, secret, keyId)` helper, which
  returns a promise and so cannot be used in this hook; a promise is reported to `onError` and the event goes out with
  no identity). Return `null` when the request has no identity value. The guard does no crypto and never sees the raw
  identity. An identity that is not a 64-hex keyed hash with a key id is dropped. The check reads the shape only: a bare
  `sha256(userId)` would pass it but is not conformant (§4.2 needs a keyed hash). This is not the identity deny-list,
  which stays off;
- `source.ip` is copied from the event when the guard knows it (the spec allows it). Collect the minimum (§10): drop it
  before you ship if your log does not need it (`delete avad.source?.ip`).

```js
import { createLiveGuard, createDecoyGuard, toAvad } from "@xtarwall/xdefend";
import { createHmac } from "node:crypto";
const guard = createLiveGuard({
  decoys: createDecoyGuard({ routes: [{ decoyId: "old-admin", path: "/admin-old" }], canaries: [{ decoyId: "old-api-key", sha256: "<sha256 of your planted key>" }] }),
  eventIdentity: (info) => info.headers["x-session"] ? { kind: "session", hash: createHmac("sha256", process.env.ID_KEY).update(info.headers["x-session"]).digest("hex"), hash_key_id: "k2026-12" } : null,
  onEvent: (ev) => myLog.write(JSON.stringify(toAvad(ev))),
});
```

Python: `to_avad`, `avad_identity`, `event_identity=`. Go: `ToAVAD`, `AvadIdentityOf`, `Options.EventIdentity`. Rust:
`to_avad`, `avad_identity`, `Options::event_identity`. PHP: `Avad::toAvad`, `Identity::avadIdentity`, `'eventIdentity' =>`
(a Generator, Fiber or promise object it returns is never run: no identity, onError told). Ruby: `XDefend.to_avad`,
`XDefend.avad_identity`, `event_identity:` (only a Hash is kept; a Thread, Fiber or Enumerator is never joined or
resumed). Java/Kotlin: `Avad.toAvad(event)`, `Identity.avadIdentity` (an `AvadIdentity` record),
`Options.eventIdentity(info -> ...)` (synchronous by type). .NET: `Avad.ToAvad(ev)` (an ordered `AvadEvent`, `.ToJson()`),
`Identity.AvadIdentity` (an `AvadIdentity` record), `Options.EventIdentity(info => ...)`, and `Event.DecoyKind` /
`ReportPath` / `Identity` (a Task, ValueTask or IAsyncEnumerable it returns is never awaited: no identity, onError told).
All of them replay `conformance/avad-cases.json` (generated from
`avad.js`: `node scripts/gen-avad-cases.mjs`) and the spec's own L1 buyer test (touch the decoy route, present the
canary, see two events with the right fields, a keyed hash and no secret).

**Canary locations (every library port, opt-in; the front door has none yet).** A canary may carry where it was planted, from a closed list (`env_file`,
`client_bundle`, `html_comment`, `api_response`, `db_row`, `log_line`, `config_repo`, `ci_secret`): `canaries: [{ decoyId,
sha256, location }]`. Anything else is refused when the decoy guard is built. A hit then names the place that leaked:
the event's `decoyLocation`, and AVAD's optional `decoy.placement`. `mintCanaries(locations, { prefix })` (a prefix of your own: real vendor key shapes are refused) mints one distinct value
per location; the value is never stored, only its sha256. No location = exactly as before. See
[docs/CANARY-LOCATIONS.md](docs/CANARY-LOCATIONS.md).

**One identity list across guards (JavaScript package and front door, off by default).** `createIdentityList()` builds
one list of opaque identity tokens (the 64-hex HMAC-SHA-256 that `hashIdentity` makes; a raw id or email is refused).
Hand the SAME list to every guard you run as `identityList`, with that guard's `identityOf`: a token on it is refused
in block mode and recorded in observe mode, like `denyList`. With `quarantine: true` (or `{ seconds }`), `quarantineIdentity`
and your own `mode: "block"`, the request that itself touched a decoy route, presented a canary or read a honey record
puts its keyed hash on the list, after the same browser checks the contain hooks use, so a cross-site page cannot get a
real user refused. A console that switches the mode to block never switches quarantine on; configured but off, the guard
tells `onError` once. `quarantineIdentity` is its own hook and quarantine is refused without it: `eventIdentity` (which
may hash a client-sent id for telemetry) is never used to quarantine. It returns the keyed hash of a credential your
server verified and the client has to hold (the session token or API key value itself), never an id it can name (a user
id header, an unverified JWT `sub`): otherwise one anonymous request to a decoy could get any named user refused by
every guard. `identityOf` on the refusing guards must hash the same credential.
The list keeps its own bounds: at most `maxEntries` tokens, every entry expires and none lives past `maxTtlSeconds`
(the quarantine event's `expires` is when the list really lets go). The one way guards share it is your console:
`applySignedOrder(body, header)` takes a full list your console produced, signed with an order key (`t=<s>,v1=<hex>`,
300 s window, your org). Orders are sequenced per org by `issuedAt`: one at or below the last applied is a replay and is
dropped, so an older order never undoes a newer one. Anything that does not verify is dropped and the list keeps its
last state. `snapshot()` / `load()` are a local restart cache for ONE process: `load()` takes only a snapshot with this
list's own `origin` (give `originId`, stable and unique per worker, to restore after a restart; another origin is
refused), merges it so nothing held is erased, and refuses a snapshot whose `generation` is not above one this list
already made or loaded. A broken list fails open (`onError`
is told). `remove(token)` is the one-step release: a tombstone held for `maxTtlSeconds` means no copy made before the
release brings the identity back. Every action
the guard starts (`key_rotate`, `session_kill`,
`component_isolate`, `identity_quarantine`) is also told to you, once its hook succeeded, as an `onEvent` event of type `response`, which
`toAvad` maps to an AVAD `class: "response"` event with `action.taken` and `action.mode`, and the feeds formatters
rate High as an alert (OCSF `is_alert`, ECS `event.kind` alert with `xdefend.response`: the action and, for
`identity_quarantine` only, its expiry and the keyed hash of the token put on the list; the other response events carry
no identity). The front door takes the list
through `createProxy({ guardOptions: { identityList, identityOf } })` in your own process; the ready-made front door
image cannot load a list yet, and the console reporter does not fetch identity orders yet. Shared vectors:
`conformance/avad-l2-l3-cases.json` (`node scripts/gen-avad-l2-l3-cases.mjs`). Python, PHP, Ruby, Go, Rust, Java/Kotlin and .NET have the same list, quarantine and
response events and pass the same shared vectors.

```js
import { createLiveGuard, createIdentityList } from "@xtarwall/xdefend";
const ids = createIdentityList({ maxEntries: 10000, maxTtlSeconds: 86400 });
const app = createLiveGuard({ mode: "block", decoys, identityList: ids, quarantine: { seconds: 3600 }, quarantineIdentity, identityOf });
// the front door in the same process: createProxy({ ..., guardOptions: { identityList: ids, identityOf } })
```

Load the restart cache before you accept orders: a fresh process that has not loaded its own snapshot knows no last
order, so a captured older order (still inside the 300 s window) is accepted once and undoes a newer one until the next
pull. Call `load()` first (it carries `orderAt`), then start applying orders. A newer signed order also overrides an
earlier local release of a token it lists: the console's word wins, so release a console-listed identity in the console.

**AVAD 0.2 L2 and L3: not claimed.** `node scripts/avad-conformance.mjs` checks every L2 and L3 MUST of the spec
against `conformance/avad-l2-l3-checklist.json` (shared vectors, named tests and documentation per port) and grants a
level only when every MUST of it holds. Every port is wired into the runner and checked on every CI run: JavaScript,
Python and Go each meet 13 of 22 (all of the guard-side order checks, bounds, response events and release); PHP, Ruby,
Java/Kotlin and .NET meet 12 (no named test there yet for "act only on the identity shown on the triggering request");
Rust meets 11 (that test and the blocking off switch test are still to name). Still open for L2: the console reporter's
signed and allow-listed reports are not replayed by the runner yet, and nothing refuses an order key equal to the
report key. Still open for L3: cross-guard quarantine end to end (the list is ready, the console does not deliver identity orders yet), a honey-record response-marker check, `serve_decoys`, the evidence chain, packs and an
offline verifier (not in these packages). So no port claims more than L1 today. Paths the guard does not see (background workers, direct database connections) still
honour a stolen token until your app revokes it.

## Feeds: SIEM, SOAR and identity providers

To forward XDefend's live events to a SIEM (Splunk, Microsoft Sentinel, Elastic), a SOAR, or an identity provider,
wire the guard's local **`onEvent`** callback to **your own app's network client**. The guard still has no network code:
it only hands you the event; your app sends it.

`onEvent` is called once for each security-relevant event the guard already produces — a rule match (observe or block),
a decoy / canary hit, a slam block — in local-only mode **and** with a console reporter. It gets the same minimal,
PII-light fields the console reporter gets: `{ type, action, ruleId, ref, method, path, ip, asn, country, userAgent,
timestamp }` — the `path` carries **no query string**, and there is never a request body. It is fire-and-forget (never
in the request path; a Worker's `waitUntil` keeps it alive), and a throw or rejection in it reaches `onError`, never the
request. Default: no `onEvent` ⇒ nothing happens.

The package also ships **pure** formatters (no I/O, no network) that map one event to the shape your tool reads:
`toOcsf` (OCSF 1.10.0 Detection Finding), `toEcs` (Elastic Common Schema) and `toSiemEvent` (a flat Sentinel-style row).
Their field names match what [`@xtarwall/xwatch`](https://github.com/xtarwall/xwatch) already writes, so XDefend live
events and XWatch findings speak the same schema.

```js
import { createLiveGuard, toEcs } from "@xtarwall/xdefend";

// onEvent must return fast: push to a queue and flush in batches (see examples/feeds), never await a send here.
const guard = createLiveGuard({
  mode: "block",
  onEvent: (ev) => queue.push(toEcs(ev)),   // your queue; your app POSTs the batch with your own fetch
});
```

A copy-and-adapt recipe — a bounded, batched queue wired to a SIEM webhook, Splunk HEC, Microsoft Sentinel, a SOAR and
an identity-provider webhook — is in [`examples/feeds/`](examples/feeds/). Because the sending is yours, the guard's
promise holds: no dependencies, no network code.

## Python

The same guard for Python servers, in `python/` (package `xdefend`): pure Python 3.9+, no dependencies, no network
code, the same rules and the same answers. It reads `rules.json` (bundled) and passes the whole shared conformance
suite (`conformance/cases.json`, generated by running this JavaScript guard), so a request gets the same decision in
either language. Console reporting and slam come from the separate `xdefend-console` package (`python/console/`,
the only Python code that talks to the network; see `python/README.md`). Install it from PyPI:

```sh
pip install xdefend
```

Or from a clone of this repository: `pip install ./python`.

Ready-made for ASGI (FastAPI, Starlette, Django's ASGI, any ASGI app), WSGI (Flask, Django's WSGI, any WSGI app) and
Django's middleware setting:

```python
from xdefend import create_guard, create_decoy_guard

guard = create_guard(mode="observe")             # "block" answers a match with 403
app = guard.asgi(app)                             # FastAPI / Starlette / any ASGI app
app.wsgi_app = guard.wsgi(app.wsgi_app)           # Flask / any WSGI app

# Django (settings.py): options go in XDEFEND
MIDDLEWARE = ["xdefend.django.XDefendMiddleware", *MIDDLEWARE]
XDEFEND = {"mode": "block"}

# decoys, as in JavaScript: a 404 decoy route, a 401 canary key; block mode then blocks the source
decoys = create_decoy_guard(routes=[{"decoyId": "d1", "path": "/admin-old"}])
guard = create_guard(mode="block", decoys=decoys)
```

The adapters read the raw path and query as the client sent them, the source IP (the socket peer, or with
`proxy_hops=N` the N-th `X-Forwarded-For` entry from the right) and every non-binary body (JSON, forms, text, multipart text fields; gzip and deflate
inflated) up to `max_read` bytes, which your app still receives unchanged. Block mode answers 413 for a body past
`max_read` and 415 for a `Content-Encoding` it cannot undo: raise `max_read` or opt out before blocking an upload
endpoint (`python/README.md`, "Bodies"). Anything else calls `decide()` itself:

```python
d = guard.decide({"method": "GET", "url": "/.env?x=1", "headers": {"user-agent": "..."}, "ip": "203.0.113.5"})
if d["respond"]:   # {"status": 403, "text": "Forbidden"}, or 429 with a "retry-after" header
    ...            # answer it; d["rule"] names the rule that matched (also set in observe mode)
```

Options mirror the JavaScript ones in snake_case: `mode`, `allow_block`, `disable`, `decoys`, `block_seconds`,
`rate_limit` (`{"matches", "per_seconds", "hold_seconds"}` or `False`), `inspect_body`, `max_body`, `max_read`, `proxy_hops`,
`ip_of`, `max_sources`, `hints` (the same one line on first match; `hints=False` turns it off), `now` (milliseconds) and
`on_error`. Tests: `python -m pytest` in `python/` (the conformance suite, the adapters with in-process apps, and a check
that the package imports no network module).

## Go

The same guard for Go servers, in `go/` (module `github.com/xtarwall/xdefend/go`, package `xdefend`): Go 1.21+,
standard library only, no network code, the same rules and the same answers. It embeds `rules.json` and passes the whole
shared conformance suite, so a request gets the same decision as in JavaScript and Python. Console reporting and slam
are opt-in, from the sub-package `github.com/xtarwall/xdefend/go/console` in the same module (the only Go code that
talks to the network; the guard package itself still has none; decoy touches are not reported from Go yet); see
`go/README.md`.

```sh
go get github.com/xtarwall/xdefend/go
```

Ready-made `func(http.Handler) http.Handler` middleware: net/http, Chi and Gorilla mux take it as is.

```go
import xdefend "github.com/xtarwall/xdefend/go"

g := xdefend.New(xdefend.Options{Mode: xdefend.Block}) // the zero Options is observe mode
http.ListenAndServe(":8080", g.Middleware(mux))         // net/http
r.Use(g.Middleware)                                     // Chi, Gorilla mux

// decoys, as in JavaScript: a 404 decoy route, a 401 canary key; block mode then blocks the source
decoys := xdefend.NewDecoys(xdefend.DecoyOptions{Routes: []xdefend.DecoyRoute{{DecoyID: "d1", Path: "/admin-old"}}})
g = xdefend.New(xdefend.Options{Mode: xdefend.Block, Decoys: decoys})
```

Other frameworks, with no new dependency: `g.Check(w, r)` answers the request and returns false when the guard stops
it, else returns true with the body put back.

```go
e.Use(echo.WrapMiddleware(g.Middleware))                                   // Echo
r.Use(func(c *gin.Context) { if !g.Check(c.Writer, c.Request) { c.Abort() } }) // Gin
app.Use(adaptor.HTTPMiddleware(g.Middleware))                              // Fiber (gofiber/adaptor)
```

The middleware reads the raw request target as the client sent it (`r.RequestURI`, never a decoded path; for an
absolute-form target such as `GET http://host/p?q`, the path and query your handler gets, `r.URL.EscapedPath()` and
`r.URL.RawQuery`, whatever the host), the source IP (the socket peer, or with `ProxyHops: N` the N-th `X-Forwarded-For`
entry from the right; or your own `IPOf`), the headers (a decoy canary is looked for in every value of a repeated
credential header), and the body. A Go handler decodes a body whatever its `Content-Type` says, so every body is read
except a clearly binary one (`image/*` but SVG, `audio/*`, `video/*`, `font/*`, `application/octet-stream`, archives,
PDF, wasm, protobuf, gRPC, msgpack, CBOR; even these are read when they start like JSON or UTF-16 text): JSON, a
urlencoded form and multipart fields are all inspected as your handler could parse them, anything else as text, chunked
or not, up to `MaxRead` bytes (default 102,400, at most 64 MiB); your handler still receives every byte. In block mode a
body it cannot read whole is refused, as Express's body parser refuses it before the JavaScript guard runs: 413 past
`MaxRead`, 415 for an encoding other than gzip / deflate or a UTF-16 / UTF-32 body (Go's `encoding/json` reads UTF-8
only). That includes a legitimate upload over `MaxRead`: raise `MaxRead` if your app takes larger bodies. Observe mode
never refuses; it inspects the first `MaxRead` bytes. `Decide` given an absolute URL directly reads it for the rules as the
JavaScript guard does (a host the WHATWG parser rejects is read as "/"; only a lower-case scheme is absolute), while
decoy routes match the path after the authority in any scheme case, so pass the path and query your server hands your
handler.
Anything else calls `Decide` itself:

```go
d := g.Decide(xdefend.Info{Method: "GET", URL: "/.env?x=1", Headers: hdr, IP: "203.0.113.5"})
if d.Respond != nil { // {403 Forbidden}, or 429 with a retry-after header
	// answer it; d.Rule names the rule that matched (also set in observe mode)
}
```

Options mirror the JavaScript ones: `Mode`, `AllowBlock`, `Disable`, `Decoys`, `BlockSeconds`, `RateLimit`
(`&xdefend.RateLimit{Matches, PerSeconds, HoldSeconds}` or `{Off: true}`), `InspectBody`, `MaxBody`, `MaxRead`,
`ProxyHops`, `IPOf`, `MaxSources`, `Hints` (the same one line on first match; `Hints: xdefend.Bool(false)` turns it
off), `Now` (milliseconds), `OnError`, and the two opt-in features below: `OnEvent` (the local feed sink) and
`IdentityOf` / `DenyList` / `IdentityTimeoutMs` (the identity deny-list). Unset means the JavaScript default
(`xdefend.Bool` and `xdefend.Num` set the optional ones). A guard is safe to share between goroutines. Tests:
`go test -race ./...` in `go/` (the conformance suite, the feed and identity ports, the middleware with `httptest`, and
a check that the package holds no network code).

**Feeds (opt-in): one local `OnEvent`, your own ship.** Set `OnEvent func(xdefend.Event)` and the guard calls it once
for each security-relevant event it already produces — a rule match (observe or block), a decoy hit, a `body.unscanned`
refusal — with the same minimal, PII-light fields as every other port (no body, no query string). It is **local** and
must be **fast** (push to a channel, never a network call here); the guard still has no network code. Default (nil) =
nothing happens, zero overhead. Shape an event for a SIEM with the pure formatters `xdefend.ToOCSF`, `xdefend.ToECS` and
`xdefend.ToSIEMEvent` (OCSF 1.10.0 / ECS / a flat Sentinel row, identical to `feeds.js`), then ship the batch with your
own client, outside the guard. The Go guard emits `slam_blocked` only with a console reporter and `Trap.Slam` on; the
formatters shape every kind the same way, so a shared pipeline reads them alike.

```go
events := make(chan xdefend.Event, 1024)
g := xdefend.New(xdefend.Options{Mode: xdefend.Block, OnEvent: func(ev xdefend.Event) {
    select { case events <- ev: default: } // never block the request path
}})
// elsewhere: for ev := range events { post(xdefend.ToECS(ev, xdefend.FeedOptions{})) } // your queue, your client
```

**Identity deny-list (opt-in, default off): block a request by identity token, in-process.** `IdentityOf func(info)
[]string` returns the request's opaque identity token(s) and `DenyList []string` is the tokens to block. The guard does
**no crypto and never sees a raw identity**: hash each identity ahead of time with `xdefend.HashIdentity(secret, value)`
(HMAC-SHA-256, standard library only, byte-for-byte the JavaScript token) and put the opaque tokens on both sides. The
feature is **off** unless both are given and the list is non-empty. A match answers `403 Forbidden` (rule
`identity.denied`) in block mode and is only recorded (an `identity_denied` `OnEvent`; never the raw token) in observe
mode; a hit is never rate-limit-counted and never locks the source IP out, and an identity deny stays **local** — it
reaches only `OnEvent`, never a feed path. A hostile `IdentityOf` cannot hang the request: it is run on its own
goroutine and raced against `IdentityTimeoutMs` (default 50, min 1, max 5000), and a timeout, a panic or any error in it
**fails open** (the request falls through to the ordinary rules, `OnError` is told). The examined-token scan is bounded
(the JS core's cap, 1024) and tokens are compared whole, so a buried or truncated token cannot slip past. A non-empty
`DenyList` with no valid (non-empty) token **panics at `New`** (fail loud), so a typo'd list never silently leaves the
control off.

```go
deny := make([]string, 0, len(revoked))
for _, id := range revoked { // the identities you want blocked, hashed the same way on both sides
    tok, _ := xdefend.HashIdentity(secret, id)
    deny = append(deny, tok)
}
g := xdefend.New(xdefend.Options{Mode: xdefend.Block, DenyList: deny, IdentityOf: func(info xdefend.Info) []string {
    tok, err := xdefend.HashIdentity(secret, sessionOf(info)) // your own, server-verified identity
    if err != nil { return nil }
    return []string{tok}
}})
```

## Java / Kotlin

The same guard and the same answers for JVM servers, in `jvm/`: Java 17+, one small dependency (RE2/J, so every rule
runs in linear time), no network code. It embeds `rules.json` and passes the whole shared conformance suite
(`conformance/cases.json` and `conformance/http-cases.json`), so a request gets the same decision as in JavaScript,
Python and Go. Local-only: no console reporter and no slam yet.

On Maven Central as `com.xtarwall:xdefend`:

```xml
<dependency>
  <groupId>com.xtarwall</groupId>
  <artifactId>xdefend</artifactId>
  <version>0.1.12</version>
</dependency>
```

```kotlin
implementation("com.xtarwall:xdefend:0.1.12") // Gradle
```

Or build it from `jvm/` with `mvn install`.

A Jakarta Servlet 6 `Filter` puts it in front of an app built on the Servlet API (tested through the Servlet API on
Java 17 and 21). The Servlet API is `provided` scope: your container supplies it (Jetty 12 ee10, Tomcat 10.1+, any
Servlet 6 container). A whole app on embedded Jetty 12, run as written:

```java
import com.xtarwall.xdefend.*;                     // XDefend, Options, Mode, DecoyGuard, Event
import com.xtarwall.xdefend.servlet.XDefendFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.EnumSet;
import java.util.List;
import org.eclipse.jetty.ee10.servlet.FilterHolder;  // org.eclipse.jetty.ee10:jetty-ee10-servlet 12.x
import org.eclipse.jetty.ee10.servlet.ServletContextHandler;
import org.eclipse.jetty.ee10.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;

public class Main {
  public static void main(String[] args) throws Exception {
    XDefend guard = XDefend.create(new Options()
        .mode(Mode.BLOCK)                                               // default OBSERVE: record, never answer
        .decoys(DecoyGuard.builder().route("d1", "/admin-old").build()) // optional: a path no page links to
        .responseTripwire(List.of("AKIA_CANARY_7f3a9b2c4d"))           // optional: refuse a response carrying it
        .onEvent(e -> System.out.println(e.type() + " " + e.action() + " " + e.path()))); // optional, local only

    ServletContextHandler ctx = new ServletContextHandler();
    // first in the chain, and on ERROR / ASYNC dispatches too (error pages pass the filter and the tripwire)
    ctx.addFilter(new FilterHolder(new XDefendFilter(guard)), "/*",
        EnumSet.of(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC));
    ctx.addServlet(new ServletHolder(new HttpServlet() {
      @Override
      protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setContentType("text/plain");
        res.getWriter().print("hello");
      }
    }), "/");

    Server server = new Server(8080);
    server.setHandler(ctx);
    server.start();
    server.join();
  }
}
```

`GET /?file=../../../../etc/passwd` is answered `403`; a page that writes `AKIA_CANARY_7f3a9b2c4d` is refused with
`403`; a decoy route's first touch is an ordinary `404` and the source that touched it gets `403` on its next requests
(block mode). Spring Boot 3, the same filter (run in a real Spring Boot 3.4 app on embedded Tomcat:
`examples/jvm/spring-boot/` in the repo, whose smoke test runs in CI):

```java
@Bean
FilterRegistrationBean<XDefendFilter> xdefend() {
    var f = new XDefendFilter(XDefend.create(new Options().mode(Mode.BLOCK)))
        .defaultCharset("UTF-8")                                                   // as CharacterEncodingFilter sets it
        .multipartConfig(new MultipartConfigElement("", 1L << 20, 10L << 20, 0)); // your spring.servlet.multipart limits
    var r = new FilterRegistrationBean<>(f);
    r.setOrder(Ordered.HIGHEST_PRECEDENCE);
    r.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC); // error pages pass the filter too
    return r;
}
```

The smoke test drives that app over real HTTP in block and observe mode: an attack probe is refused (block) or recorded
(observe), a clean request is `200`, a multipart upload within the limits reaches the controller as a `MultipartFile`
(served from the guard's spooled copy) and an attack in one of its fields is refused, a page that writes the marker is
refused with `403`, so is Spring Boot's `/error` page when it repeats the marker (ERROR dispatch), and a decoy route
blocks its source. Async: a `DeferredResult` is written on an ASYNC dispatch, which passes the filter again, so a marker
in it is refused with `403` too (the REQUEST pass first records a `not_scannable` `async` event when the async cycle
starts). Not covered there: `ResponseBodyEmitter` / `SseEmitter` streams and WebFlux (not a Servlet filter).

Register the filter for `DispatcherType.ERROR` (and `ASYNC`) as well as `REQUEST`, as above (or
`@WebFilter(dispatcherTypes = {REQUEST, ERROR, ASYNC})`): a container error page runs on an ERROR dispatch, and the
response tripwire scans it only when the filter sees that dispatch.

The filter reads the raw request target (and the path the container routes on: `;params` stripped, decoded, dot
segments resolved), every header value, the peer address (or the `proxyHops`-th `X-Forwarded-For` entry from the right;
or your own `ipOf`) and the body under the shared body policy (every view an app may read, each checked whole; 413 past
`maxRead`, 415 for an encoding it cannot undo, strict multipart). Your app reads exactly what the guard inspected:
`getInputStream` and `getReader` give the original bytes; the form parameters of a urlencoded POST are parsed from the
bytes the guard read whole; the parts of a multipart body (and its fields as parameters) are the parts the guard's own
scanner read, served from its spooled copy. A body it could not read whole and inspect gives the query parameters only,
and `getParts` throws `IllegalStateException`, as a container does past its limits. The body charset is fixed when the
request arrives (the Content-Type charset, else `defaultCharset`, else ISO-8859-1 as the Servlet spec says) and the guard
reads the body in it too; `setCharacterEncoding` later accepts only that charset or UTF-8. A filter cannot read your
servlet's multipart config, so pass the same limits to `multipartConfig` (`null` = none: `getParts` throws).

Anything else (Ktor, Vert.x, Micronaut, a gateway) calls `decide` itself. In Ktor 3 (Netty), as run in
`examples/jvm/ktor/` (this block is its `Readme.kt`, compiled and smoke-tested in CI):

```kotlin
import com.xtarwall.xdefend.*
import io.ktor.http.*
import io.ktor.server.application.*   // in Ktor 3 `call` inside an interceptor is an extension imported from here
import io.ktor.server.request.*
import io.ktor.server.response.*

fun Application.xdefend() {   // call it from your module, before routing
    val guard = XDefend.create(Options().mode(Mode.BLOCK))
    intercept(ApplicationCallPipeline.Plugins) {
        val r = call.request
        // the TCP peer (r.local), not r.origin: origin trusts X-Forwarded-For once the ForwardedHeaders plugin is installed
        val info = Info.of(r.httpMethod.value, r.uri).ip(r.local.remoteAddress)
        r.headers.forEach { name, values -> info.headerValues(name, values) }
        guard.decide(info).respond()?.let {
            it.headers().forEach { (name, value) -> call.response.header(name, value) } // Retry-After on a 429
            call.respondText(it.text(), ContentType.parse(Response.contentType()), HttpStatusCode.fromValue(it.status()))
            finish()
        }
    }
}
```

The smoke test proves, on the real Netty server: an attack probe is refused (block) or recorded (observe), a clean request
is `200`, a route that suspends and answers on another thread is guarded the same way (the interceptor decides before
it runs), a decoy route blocks its source, and a handler that reads a JSON body (`.jsonBody(text)`) or the fields of a
multipart upload it parsed with Ktor (`.parsedBody(fields)`) and asks the guard again refuses an attack in them; an
upload within limits is `200`. Not covered in Ktor: the guard does not read the request body itself (no shared body
policy: no `413` / `415`, no strict multipart scan; the app parses the body and hands the guard what it parsed), and the
response tripwire runs only in the Servlet filter.

`decide` with no body checks the target and headers; pass `.jsonBody(text)` or `.body(text)` when you have the body.
Options mirror the JavaScript ones (`mode`, `allowBlock`, `disable`, `decoys` (`DecoyGuard.builder().route(id, path)
.canary(id, sha256).record(id, ref).build()`), `blockSeconds`, `rateLimit`, `inspectBody`, `maxBody`, `maxRead`,
`maxUpload`, `proxyHops`, `ipOf`, `maxSources`, `hints`, `now`, `onError`, `onEvent`, `responseTripwire`). A
guard is safe to share between threads. Tests: `mvn verify` in `jvm/`.

## PHP

The same guard and the same answers for PHP 8.2+, in `php/` (on Packagist as `xtarwall/xdefend`): no dependencies, no
network code. Zero code change for any PHP app, WordPress included, with one php.ini line
(`auto_prepend_file = …/vendor/xtarwall/xdefend/prepend.php`, `XDEFEND_MODE=block` in the environment), or `\XDefend\Globals::guard()` as the first
line of `index.php`, a PSR-15 middleware, a Laravel middleware and a Symfony `kernel.request` subscriber. It inspects
what PHP's own parser hands the app (`$_POST`, `$_FILES`, `php://input`). Tests: `php tests/run.php` in `php/` (the
conformance suite, `conformance/http-cases.json` through `php -S`, the parser tests; `composer update` adds PSR-15,
Symfony and Laravel). See `php/README.md`, which also says what is a sketch.

```sh
composer require xtarwall/xdefend
```

## .NET (ASP.NET Core)

The same guard and the same answers for ASP.NET Core apps, in `dotnet/` (package id `Xtarwall.XDefend` on NuGet; .NET 8, 10 and
11). `AddXDefend` puts the middleware first in the pipeline, before the routing and authentication
ASP.NET adds; the app's form (`Request.Form`, `[FromForm]`, `IFormFile`) is the guard's own parse of the bytes it
inspected, and `Request.Body` is the bytes it read (read asynchronously). Tested with minimal APIs, MVC controllers, an
authentication callback and WebSockets through a real Kestrel. Details: [dotnet/README.md](dotnet/README.md).

```sh
dotnet add package Xtarwall.XDefend
```

```csharp
builder.Services.AddXDefend(o => o.Mode(Mode.Block));
var app = builder.Build();
```

Other languages: `rules/rules.json` holds the rules as data (patterns in a portable form Python, Go and the JVM read the same
way, constants, responses; see `rules/README.md`) and `conformance/cases.json` is the contract every port must pass.

## Ruby

The same guard and the same answers for Ruby apps, in `ruby/`: Ruby 3.1+, standard library only, no network code. It
embeds `rules.json` and passes the whole shared conformance suite (`conformance/cases.json`, and
`conformance/http-cases.json` as raw bytes over a socket to Puma running the middleware). Console reporting and slam
come from the separate gem `xdefend-console` (`ruby/console/`, passed in as `reporter:`; the guard gem stays free of
network code). Install it from RubyGems (details in `ruby/README.md`):

```sh
gem install xdefend   # or in a Gemfile: gem "xdefend"
```

Rack middleware in front of any Rack app (tested with Rack 2.2 and 3.x, and in real Rails and Sinatra apps behind Puma):

```ruby
use XDefend::Rack, mode: :block                                  # config.ru, Sinatra
config.middleware.insert_before 0, XDefend::Rack, mode: :block   # Rails
```

It puts back exactly the bytes it read, so Rails parses what the guard checked, and it also checks what Rack's own
parsers make of the request (`;` in the query, nested keys, multipart fields, Ruby's JSON).

## Rust

`rust/` holds the crate `xdefend` (MSRV 1.80, core dependency `regex` only): the same rules, decisions and body policy,
checked against `conformance/cases.json` and `conformance/http-cases.json` in CI on Rust 1.80 and stable. Tested
adapters: a tower Layer (feature `tower`: axum, hyper, anything on tower / http 1.x) and actix-web 4 middleware
(feature `actix`), each run against a real server on 127.0.0.1. Install it from crates.io with the feature you use:

```sh
cargo add xdefend --features axum   # or: tower, actix
cargo add axum tokio --features tokio/full
cargo add tower-layer               # the quick start below uses tower_layer::Layer
```

```rust
use std::sync::Arc;
use tower_layer::Layer; // brings .layer(app) into scope
use xdefend::{DecoyGuard, DecoyOptions, DecoyRoute, Mode, Options};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // optional: a decoy route, a path no page of yours links to
    let decoys = Arc::new(DecoyGuard::new(DecoyOptions {
        routes: vec![DecoyRoute { decoy_id: "d1".into(), path: "/admin-old".into() }],
        ..Default::default()
    }));
    let options = Options {
        mode: Mode::Block, // default Mode::Observe: record matches, never answer them
        decoys: Some(decoys),
        // optional: one small event per security decision, local only
        on_event: Some(Arc::new(|e: &xdefend::Event| println!("{} {} {}", e.kind, e.action, e.path))),
        ..Default::default()
    };
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "hello" }));
    let guarded = xdefend::tower::XDefendLayer::new(options).layer(app); // wrap the whole Router
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // with the peer address, so rate limiting and decoy blocking work
    axum::serve(
        listener,
        axum::ServiceExt::<axum::extract::Request>::into_make_service_with_connect_info::<std::net::SocketAddr>(guarded),
    )
    .await?;
    Ok(())
}
```

A probe such as `GET /?file=../../../../etc/passwd` is answered `403`; a decoy route's first touch is an ordinary `404`, and in block mode the source that touched it gets `403` on its next requests.
Details, the actix-web wiring and `decide()` for other frameworks: [rust/README.md](rust/README.md).

## Protect any server (front-door mode)

The sections above run the guard **inside** your app. Front-door mode runs the same guard **in front of** it, so it
protects a server in any language or on any stack today (Python, Go, Java, .NET, PHP, Ruby, Rust, or a binary you
cannot change), with no change to the app:

- **In-app gives the deepest view**: the parsed body your framework built and the client address your framework trusts.
- **Front door covers any language or stack today**: a small reverse proxy (container image or `node front/proxy/server.js`),
  `withXDefend` wrappers for AWS Lambda (API Gateway, ALB), Google Cloud Functions and Azure Functions, a Lambda@Edge
  handler for CloudFront, the proxy as a sidecar on Cloud Run or Azure Container Apps, and a Cloudflare Worker that
  guards and forwards to any origin.
- **Traps in the front door too** (from 0.1.6): decoy routes, canary keys, honey records, strict uploads, repeat-source
  limits and the response tripwire, set by environment variables on the reverse proxy (forward-auth takes decoys,
  canary keys and repeat limits); a bad value stops it from starting. Table in
  [front/README.md](front/README.md#trap-settings-decoys-canary-keys-honey-records-strict-uploads-repeat-limits-response-tripwire).
- **Already run a proxy?** Forward-auth mode (`XDEFEND_FRONT_MODE=auth`) answers the check your proxy makes before it
  forwards: allow, or deny before the request reaches your app. Paths, queries, headers and decoys are checked; bodies
  are not (proxies send none: use the reverse proxy or an in-app version for body rules). Tested in CI with nginx
  `auth_request`, Traefik `forwardAuth`, Caddy `forward_auth` and Envoy `ext_authz`; examples in
  [`examples/front/`](examples/front/), setup in [front/README.md](front/README.md#forward-auth-the-proxy-you-already-run-asks).
  Unlike the in-app guard, this mode is only as available as XDefend itself: when it is down or slow, each example
  proxy fails closed (an error for every request); how to fail open instead, and its trade-off, is in
  [front/README.md](front/README.md#when-xdefend-is-down-or-slow).

```sh
# npm (Node 20+): the xdefend-front command, in @xtarwall/xdefend from 0.1.11
XDEFEND_UPSTREAM=http://127.0.0.1:8000 npx -p @xtarwall/xdefend xdefend-front

# container image: ghcr.io/xtarwall/xdefend-front from 0.1.11 (linux/amd64 and linux/arm64)
docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 -e XDEFEND_MODE=observe ghcr.io/xtarwall/xdefend-front:0   # :0 follows every 0.x (a minor may break); :0.1 from the next release

# or build the image from a checkout today
docker build -f front/proxy/Dockerfile -t xdefend-front .
docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 -e XDEFEND_MODE=observe xdefend-front
```

Observe is the default here too: a match is written as one JSON line to your own logs (rule, method, path without
query, client IP; never headers or bodies) and the request goes through. `XDEFEND_MODE=block` answers it `403`, and
refuses a body it cannot fully read (over 64 KB, compressed, an unknown charset: `413` / `415`) unless you opt out, so
set `XDEFEND_OVERSIZE_BODY=pass-binary` first if your app takes uploads ([front/README.md](front/README.md#bodies-what-the-rules-read-and-what-block-mode-refuses)).

The guard still has no network code. **The front-door pieces are proxies and do forward traffic**, to the one upstream
you configure and nothing else; they live in [`front/`](front/), apart from the library files. The npm package carries
the reverse proxy and forward-auth only as the `xdefend-front` command: `import "@xtarwall/xdefend"` never loads them,
so the library you import still has no network code. They complement a cloud WAF (AWS WAF, Google Cloud Armor, Azure WAF, Cloudflare WAF); they do not replace
one. Setup for each platform, the client-IP setting to make before block mode, and what is and is not tested:
[front/README.md](front/README.md). The deploy examples have not been run against real cloud accounts.

## Rising rules

**Rising rules: sent by your console, read only from a verified pull.**

When your org turns on rising rules in the Xtarwall console, each pull answer carries the attack types rising across the shared brain this week. Each rule names the guard rules that see that attack.

- A request one of those guard rules matches is reported twice: once under the guard rule and once under the rising rule id (`g2.v1.<slug>`). Nothing else changes.
- A rule only blocks when your org also allowed rising blocks in the console. Then a matching request gets 403 even in observe mode. With `allowBlock: false` a rising rule never blocks.
- A rising block rule also covers a guard rule your org switched off in the console, in observe and block mode alike (as a slam does). A rising observe rule never turns a switched-off rule back on.
- One matched request gets at most 8 rising tags (the first ones in the list).
- Known limits: only the decision's matched rule is tagged (a rising rule for a rule that also matched later is not), and on the front door's later body views only slammed rules are tried again, not rising block rules.
- Each pull replaces the whole list. A pull without the field, a value that is not a list, an id that does not fit `g2.v1.<slug>` and guard rules this version does not ship all mean no rule.
- `guard.rising()` returns the rules in force. The shared test vectors are in `conformance/rising-cases.json`.

## Slam

**Slam: off unless you set `trap.slam`; only blocks a path Xtarwall proved for your org.**

```js
const guard = createLiveGuard({ reporter, trap: { slam: true } });
```

With `trap.slam: true`, a console answer that verifies (signature, time window, your organisation; checked by
`@xtarwall/xdefend-console`) may carry a slam list: a path, or one of the shipped rules, that Xtarwall proved
vulnerable for your organisation. The guard then answers `403` on that path (or on that rule's matches) **even in
observe mode**, until the slam ends. Without `trap.slam: true` (the default), or with `allowBlock: false`, a slam is
never applied, whatever the console sends; in local-only mode there is no console and so no slam.

- **Only the proven path and method.** A slam names one path and the one method the proof used (`HEAD` counts as
  `GET`). It blocks that exact path with that method, nothing else: never the paths below it, never another method. A
  slam without a method, `"/"`, anything that resolves to `"/"`, wildcards (`*`), query strings and fragments are
  refused, as are unknown rule ids and malformed entries.
- **One canonical form on both sides.** The slam's path and the request's path are compared after one percent-decode,
  `\` read as `/`, repeated slashes collapsed, `;params` stripped and `.` / `..` resolved, in any case unless you set
  `trap.caseSensitivePaths: true`. The deny is deliberately a little wider than that one form, so an app that reads a
  path another plausible way cannot be reached around a slam: the request is also read with `;params` kept while `.` /
  `..` resolve (`/a/..;/../b` reaches a slam on `/a/b` as well as one on `/b`), and with each raw segment's `;params`
  (a raw `;` or an encoded `%3B` / `%253B`) cut before percent-decoding, as a servlet container routes it (`/admin;%2Fx`
  reaches a slam on `/admin`), and "any case" also means each character
  lowercased on its own and each character upper- then lowercased on its own (so `ſ` matches `s`, `ς` matches `σ`).
  While any slam is active, a request whose raw target holds a `#` or whose raw path is longer than 4,096 characters
  is refused (403) rather than matched on a cut path; so is an absolute-form target (`GET http://host/p`) read two ways
  while a path slam is active (an empty authority such as `http:///admin`, a `\` in the authority, or a WHATWG path
  that differs from the raw text after the authority).
- **Path parameters never leave your server.** The path a reporter sends (events, trap events, decoy touches) is built
  from the raw request target with each segment's `;params` (raw `;` or encoded `%3B` / `%253B`) cut before decoding, so a
  `jsessionid` or a token inside a parameter is never sent (`/a;token=x%2FS3CR3T/.env` is reported as `/a/.env`). Your
  local `onEvent` feed keeps the decoded request path as before.
- **A rule slam keeps its method.** A slammed rule is forced only for the method the slam carries; a slam that names a
  path and a rule forces that rule only on that path and method. A slammed rule that reads the body
  (`ssrf.metadata-host`, `money.negative-amount`) also answers a body the guard could not read whole as block mode
  would, in observe mode, even when another rule matched the same request observe-only (403; that rule stays the
  decision's rule, reported as observed). In the Python and Go adapters a multipart upload with a part the guard could
  not inspect (opaque binary, such as an image or any real file) counts as unread whatever `strictUploads` says, so a
  rule-only slam of a body-reading rule refuses every such upload (403) across the app while it lasts: fail closed, by
  design (in JavaScript, `strictUploads` with an adapter-set `info.unscanned` is refused). A body
  cut at `maxBody` under such a slam is refused in any mode (403, rule `body.unscanned`), and while any slammed rule
  covers a request a raw query past 8,192 characters is refused (403) rather than read cut. A body the guard was not
  handed whole is unread too: in Express, a request with a body (Content-Length > 0 or Transfer-Encoding) that no
  parser consumed (`req.body` undefined, or an empty `{}` with no Express 4 `req._body`: Express 4's default for a type its
  parser skips, or a stream something else read first, such as busboy or multer, even when the stream has ended; only a
  declared body of 1-2 bytes, Express 5's literal `{}`, counts as read); in the built-in Worker
  with `workerInspectBody`, a body that is not JSON, past `maxBody`, content-encoded, in a charset other than UTF-8 /
  ASCII (or two charsets), or with two Content-Type values.
- **Body inspection off = the body half of a body rule is not enforced.** With body inspection off (the built-in
  Worker's default, `inspectBody: false`, a front door with `XDEFEND_INSPECT_BODY=0`, forward auth) a slammed
  body-reading rule cannot see request bodies; only its path and query half applies. The guard does not refuse every
  body for the slam's lifetime; it tells `onError` once per slam: `slam_ineffective: body inspection off ...`. Turn body
  inspection on where you want such slams enforced on bodies.
- **At most a day each time it is collected.** Each slam lasts the seconds the console gives it, capped at one day per
  answer; it stays on only while it stays on your console's list and is collected again. At most 100 at once. Every
  answer that carries a slam list replaces the whole list; an empty list (`slam: []`) clears every slam.
- **Reported.** Each slam applied (`rule_slammed`) and each request a slam blocked (`slam_blocked`) is handed to the
  reporter as a minimal trap event (at most one a minute per action, source and slam, with a count).
- It acts only inside your process, on requests to your own app. It never contacts the source or anyone else.

`guard.trap()` returns `{ slam, slams }`: whether slams are switched on, and the slams in force now.

**Mount the guard outermost** (0.1.10 item 21): before any middleware that reads the raw request stream. The JavaScript core takes the body your parser produced (Express: mount it after `express.json()` / `express.urlencoded()` and before busboy, multer or anything else that reads the stream; a body it was not handed whole is unread, see above). An in-app guard sees only the body bytes still unread when it runs. A chunked body (no Content-Length) that earlier code partly read cannot be told from a short body: the guard inspects only the rest and has no way to know bytes are missing, so a slammed body-reading rule cannot refuse it either. A body with a Content-Length that gives the guard no bytes at all is unread (refused under a slammed body-reading rule).

**`failClosedUnknownLength: true`** (opt-in, default off; 0.1.10 item 21): with it on, while a slammed body-reading rule is active, a request body with no Content-Length (a `Transfer-Encoding` header, or a non-empty body with neither header, as HTTP/2 can send) is treated as not read whole and refused (403, rule `body.unscanned`), so a chunked body that earlier code may have partly read never passes as inspected. Use it when the guard cannot be mounted outermost; clients that send such bodies to a slammed route get 403 until the slam ends. Off, nothing changes. The same switch and the same answers in all 8 ports (shared vectors `ul-*` in `conformance/slam-cases.json`). A `Transfer-Encoding` header counts as an unknown length even when a Content-Length is also sent (RFC 9112: Transfer-Encoding wins), and a Content-Length counts only as plain ASCII digits (space or tab around them allowed): a sign, a list, other digits or a line break make it unknown too.

## Contain (opt-in, off by default)

**Contain hooks: opt-in, off by default. The guard only calls your code; it never ends a session, rotates a key or
switches anything off by itself.**

When someone touches one of your decoys, you usually want more than a 404: end that session, rotate the real key next
to the canary they used, fence off the part of the app they were probing. Contain lets the guard call your own code
for that, on a high-confidence signal only.

```js
import { createLiveGuard, createDecoyGuard, canarySha256 } from "@xtarwall/xdefend";

const decoys = createDecoyGuard({
  routes: [{ decoyId: "d-backup", path: "/admin/backup.zip" }],
  canaries: [{ decoyId: "d-billing-key", sha256: await canarySha256(process.env.CANARY_BILLING_KEY) }],
  records: [{ decoyId: "d-cust", ref: "cust_9999" }],
});

const guard = createLiveGuard({
  mode: "block",      // switch 1: your own block mode (a console answer never arms contain)
  contain: true,      // switch 2: contain on
  decoys,
  trap: {             // switch 3: the hooks you supply; leave one out and it is never called
    identify: (req) => ({ userId: req.user?.id, sessionId: req.sessionID }),  // server-verified only (see below)
    onEvict: async ({ sessionId }) => { if (sessionId) await sessionStore.destroy(sessionId); },
    onRotate: async (keyRef) => { await secrets.rotate(keyRef); },          // "billing-live", never the canary value
    onIsolate: async (component) => { await flags.disable(component); },    // "customers-api"
    keys: { "d-billing-key": "billing-live" }, // canary decoyId -> your own key reference
    components: { "d-cust": "customers-api" },  // decoyId -> your component
    tarpit: { delayMs: 3000, maxConcurrent: 16 },
  },
  onError: (e) => log.warn(e),
});

app.use(session(...), passport.session());   // mount the guard AFTER the middleware that sets req.user / req.sessionID
app.use(guard.express());

// a honey record is a row no real user ever reads: tell the guard when your code reads one
app.get("/api/customers/:id", (req, res) => {
  guard.honeyRead(req.params.id, req);   // null when it is not a honey record; use it INSTEAD of decoys.recordRead
  // ...
});
```

- **Three switches, all needed.** A hook is called only with `contain: true` (the literal `true`), your own
  `mode: "block"` (not one a console answer switched on) with `allowBlock` not `false`, and that hook supplied under
  `trap`. Configuring hooks without the other two switches calls nothing (`onError` is told once, at start).
- **High-confidence signals only.** The request that itself hit a decoy route, presented a canary key, or read a
  honey record (`guard.honeyRead`). Never an ordinary rule match, and never a later request from the now-blocked
  source: behind a shared IP or NAT that may be another user.
- **A decoy route or a honey record cannot be used to log your users out or switch anything off.** Another site can
  make a real user's browser request any URL (a link, an `<img>`, a prefetch, a form), and a `SameSite=Lax` cookie
  rides along on a top-level link. So a route hit or a honey read calls `onEvict` and `onIsolate` only for a
  same-origin script request (`Sec-Fetch-Site: same-origin`, mode `cors` / `same-origin`, dest `empty`; a browser
  without `Sec-Fetch-*` must send an `Origin` whose host is the `Host` header) that carries an identity from your
  `identify(req)`. Any other route hit or honey read (a cross-site link, `curl`, an old browser) is still blocked by
  source and reported, but ends no session and isolates nothing.
- **A canary always rotates; it evicts or isolates only when no browser could have sent it for a victim.** That is a
  same-origin script request, or a request with no browser marks at all (no `Sec-Fetch-*`, no `Origin` (also `null`
  or empty), no `Upgrade-Insecure-Requests`, no `Referer` from another origin) that also carries no ambient browser
  credentials (no `Cookie` header, and the canary not in HTTP Basic credentials, which a browser caches and resends
  on its own). A cross-site page that makes a victim's browser send the canary rotates your key but never ends the
  victim's session. A server-side client (curl, a script with the leaked key) still evicts and isolates.
- **`identify(req)` must return a server-verified identity only:** a session your app already checked, or a JWT whose
  signature your app verified, never a raw header, a cookie value you did not check, or an unverified token. Return
  the session id so evict ends that one session. With that rule, a non-browser client that forges `Sec-Fetch-*` can
  only spend an identity it really holds: it ends its own session or fences a component under its own name, never
  someone else's. `identify` must be synchronous: a promise counts as no identity, and `onError` is told once.
- **`trap.isolateOnRoute` (opt-in per route decoy; not in the example above on purpose).** A route is a URL anyone can
  request, so a listed route decoy isolates only on a same-origin script request with a verified identity (needs
  `identify`; without it no route isolates and `onError` is told at start). Warning: once listed, any signed-in user
  who calls that route from your own pages switches the component off until you switch it back on. List a route only
  if that trade is worth it to you.
- **What each hook gets.** `onEvict(identity, ctx)`: `identity` is `{ userId, sessionId }` from your `identify(req)`,
  read on the hit request (no identity, no evict). `onRotate(keyRef, ctx)`: the key reference you mapped in `keys`
  for the canary that was presented. `onIsolate(component, ctx)`: the component you mapped in `components` for the
  decoy that was touched. `ctx` is `{ reason, decoyId, source, method, path, at }` (`reason` is `decoy_route`,
  `canary_key` or `honey_record`; `path` has no query string, at most 512 characters; `source` 64, `method` 16,
  `decoyId` 256). Every argument is frozen and nothing from headers or bodies is passed, never the canary value. The
  identity is passed **whole**, never cut short (a cut id would end the wrong session or none): one whose `userId` or
  `sessionId` is over 4,096 UTF-8 bytes is refused (no identity: nothing evicted or isolated) and `onError` is told;
  an id that is not a string or number (a UUID object: use `String()`) is not used, and `onError` is told once.
- **Your hook can fail; the request does not.** Hooks are never awaited on the request path; a throw or a rejection
  goes to `onError` and the request is answered as it would have been. Each hook call runs on its own, so a stalled
  hook never holds back a later one; at most 256 calls of each hook are pending at once, timed-out ones included
  (stalled evicts never block a rotate; past that a call is not started, counted failed, `onError` told, and its dedupe
  entry freed so a later hit retries). A hook promise not settled after `trap.hookTimeoutMs` (default 30,000, 10 to
  300,000) is counted failed, but it keeps running and keeps its slot until it settles or for 600 s at most: a promise
  cannot be cancelled, so a hook that always hangs holds at most 256 slots, and 600 s after a call started its slot is
  freed (`onError` told; the call itself may still be running), so stalled hooks never stop new containments for good.
  The real bound on pending calls: at most 1,024 of each hook (4 x 256, stalled ones whose slot was freed included);
  past that the hook is not started (`onError` told) while the block itself still applies. Slot age runs on a
  monotonic clock (a wall-clock step never frees slots early).
  Give your hook its own timeout too. A call still running (evict, rotate or isolate) holds its key for at most 600 s, so a hook running past
  `dedupeSeconds` is not started again for the same identity, component or key reference meanwhile. After 600 s the next hit starts it
  again (`onError` told, `contain().hooks.rearmed` counted; same counter in every port) while the earlier call may still
  be running, and the earlier call's late end never frees the new call's hold. In a Worker the hook promises are handed to
  `waitUntil` before any tarpit delay, so a client that hangs up cannot cancel an evict or a rotate.
- **Saturation (every port the same):** hooks must use I/O timeouts; past 4 x the slot max still-running calls (4 x 256 per hook kind), that hook kind is not started until calls return (each refusal goes to `onError`); the block / tarpit / mark still applies. `contain().hooks` shows it: `alive` (per kind: evict, rotate, isolate; stalled calls included) and `saturated` (true while a kind is at that ceiling).
- **Rate-limited.** Each (hook, key) fires at most once per `trap.dedupeSeconds` (default 300; evict is keyed by the
  identity: a SHA-256 of the length-prefixed whole values, the same key the other ports use; stamped when the hook
  starts; isolate by the component), and each hook at most `trap.maxPerMinute` times a minute (default 30; one
  hook's flood never uses up another's room). `onRotate` fires at most once per key reference per process: a leaked
  canary that keeps being presented does not rotate your real key over and over (restart the process, or rotate
  again yourself, to re-arm it).
- **Bounded tarpit.** With `trap.tarpit`, the answer to a decoy route and to an already-blocked source goes out after
  one wait of `delayMs` (default 5,000, at most 30,000), with at most `maxConcurrent` waiting at once (default 32, at
  most 1,024) and at most ONE waiting request per source (keyed as the guard keys a source: an IPv6 address by its
  /64, IPv4-mapped IPv6 as the IPv4 address). With every slot taken the answer goes out at once (fail open), and a client that hangs up frees its
  slot. A canary's 401, an ordinary rule match and the rate limit's 429 are never delayed. With `decide()` on another
  framework, a decision with `tarpit: true` means: hand `decision.tasks` to your runtime's `waitUntil` (if it has one)
  first, then `await guard.tarpit(signal, info.ip)` before answering (`express()` and `worker()` pass the source for
  you).
- **The reader's source IP in `honeyRead`.** Pass one you trust as `honeyRead(ref, req, { ip })`; else your `ipOf`;
  a Fetch `Request`'s `cf-connecting-ip` is read only on a guard whose `worker()` you called (off Cloudflare anyone
  can send that header); else the Node rules (`req.ip`, `proxyHops`, the socket peer).
- No network code and no dependency are added: the guard calls the functions you hand it, inside your process.

`guard.contain()` returns `{ on, tarpit, hooks }`: whether contain is on, the tarpit's counters and the hooks'
counters (called, deduped, dropped, failed).

Where contain is available (tracked in issue #24). Every runtime marked yes follows the same rules: the three
switches, the same signals and browser gate, whole identities with the same SHA-256 evict key, dedupe and per-hook
minute caps, a running limit per hook, and one tarpit wait per source; the notes say where a runtime has to differ.

| Runtime | Contain hooks | Tarpit | Notes |
|---|---|---|---|
| JavaScript / TypeScript | yes | yes | the reference (`guard.js`); a hook promise not settled after `trap.hookTimeoutMs` (default 30 s) is counted failed and sends no `response` event, even if it completes later (the hook's own logs show the late action) |
| Python | yes | yes | `contain=True`, `trap={...}` (snake or camel case); a sync hook has no time limit and sends its `response` event when it returns; see [python/README.md](python/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| Go | yes | yes | `Contain: true`, `Trap: &xdefend.Trap{...}`; see [go/README.md](go/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| Java / Kotlin | yes | yes | `contain(true)`, `trap(new Trap()...)`; the Servlet filter (Spring Boot too) waits sync (`tarpitSyncMax`: 1 at once by default, at most 8), Ktor / coroutines use `tarpitAsync`; see [jvm/README.md](jvm/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| .NET | yes | yes | `Contain(true)`, `Trap(new Trap()...)`; async tarpit in the ASP.NET Core middleware (`RequestAborted` ends it); sync `Action` hooks on their own threads (at most 32 at once, 8 kept for rotate); see [dotnet/README.md](dotnet/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| Rust | yes | yes (`tower` / `actix`) | `contain: true`, `trap: Some(Trap {..})`; see [rust/README.md](rust/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| Ruby (Rack, Rails, Sinatra) | yes | yes | `contain: true`, `trap: {...}`; hooks on their own threads (no time limit: a Ruby thread cannot be stopped safely); the tarpit sleeps a server thread, 1 at once unless `max_concurrent` is set, none when `rack.multithread` is false; see [ruby/README.md](ruby/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| PHP (plain, PSR-15, Laravel, Symfony) | yes | yes | `'contain' => true`, `'trap' => [...]`; no threads, so hooks run after the response (shutdown + `fastcgi_finish_request`, Laravel `terminate`, Symfony `kernel.terminate`, or `$guard->runContain()`), rotate then isolate then evict, a stalled hook holds the next ones and the worker; dedupe, caps and the tarpit's count go through the APCu shared store (no APCu: no tarpit wait unless `maxConcurrent`; none under `php -S`); see [php/README.md](php/README.md#contain-hooks-and-tarpit-opt-in-default-off) |
| Front door (proxy, forward-auth) | not yet | not yet | |

## Options

| Option | Default | Meaning |
|---|---|---|
| `reporter` | none | `createConsoleReporter(...)` from `@xtarwall/xdefend-console`: report to that console and take its signed answers; none = local-only |
| `mode` | `"observe"` | local-only: the mode; with a console: the mode before a verified console answer |
| `allowBlock` | `true` | `false` = never block, whatever the console says |
| `disable` | `[]` | rule ids to leave out (for example `["money.negative-amount"]` if your API takes signed adjustments) |
| `rateLimit` | `{ matches: 10, perSeconds: 60, holdSeconds: 60 }` | `false` turns the 429 hold off |
| `blockSeconds` | `600` | how long a decoy toucher or a pulled source is blocked |
| `inspectBody` / `workerInspectBody` | `true` / `false` | check the parsed body (Node) / a JSON body up to 16 KB (Worker) |
| `maxBody` | `16384` | body characters read |
| `ipOf` | `req.ip`, else the socket peer | Node: how to read the client IP |
| `proxyHops` | `0` | Node without `ipOf`: proxies in front of the app; `X-Forwarded-For` is read that many entries from the right |
| `maxSources` | `50000` | the size of each in-memory source table |
| `strictUploads` | `false` | fail closed on a multipart part the guard could not fully inspect (see **Binary upload residual** below); default off = such a part passes un-scanned |
| `identityOf` | none | return the request's opaque identity token(s) to match against `denyList` (see **Identity deny-list** below); absent = off |
| `denyList` | none | an iterable of opaque identity tokens to block; empty = off; a non-empty list with no valid string token throws at create time |
| `identityTimeoutMs` | `50` | ms a promise returned by `identityOf` may take before it is bounded and treated as no identity (fail open); clamped to `[1, 5000]`; a synchronous `identityOf` is never timed |
| `responseTripwire` | none | `{ markers, maxScan?, onTimeout? }`: refuse/record an OUTGOING response carrying a planted marker (see **Response tripwire** below); absent or no usable marker = off |
| `decoys` | none | a decoy guard (below) whose touchers are blocked too |
| `trap` | none | `{ slam: true }` applies verified slams (see Slam); `caseSensitivePaths: true` if your routes are case-sensitive; the contain hooks and `tarpit` (see Contain) |
| `contain` | `false` | `true` lets the guard call your contain hooks and tarpit, in your own block mode only (see Contain); opt-in, off by default |
| `hints` | `true` | local-only mode: one `console.info` line per process on the first match or block (rule id and mode only, never request data); `false` = never |
| `onError` | none | told about anything that went wrong; the request is served regardless |

The console's own settings (`consoleUrl`, `orgId`, `tripKey`, `pullSeconds`, `timeoutMs`, `maxInFlight`,
`coalesceMs`, `fetch`) are options of `createConsoleReporter`.

## Binary upload residual (strict uploads)

A multipart body can carry a part the guard cannot fully inspect: opaque binary bytes it does not decode (a real file
upload — an image, a PDF, a zip), or bytes past the read budget (`maxRead` / `maxBody`). Those bytes are a scanning
blind spot: the rules never see them.

**By default the guard keeps uploads working.** Such an un-inspectable part does **not**, on its own, cause a block — the
part passes un-scanned, the rest of the body (text fields, text-looking files) is still checked, and your handler reads
the body unchanged. This is the deliberate default: an ordinary app that accepts file uploads sees no change.

**`strictUploads: true` fails closed instead.** When it is on and the guard is in block mode, a request whose multipart
body holds a part the guard could not fully inspect is refused with `403 Forbidden` in every adapter — the JavaScript
core and the ready-made Python and Go middleware — the same answer the guard gives for an un-inspectable body
(`body.uninspectable`). In observe mode nothing is ever blocked: the event is recorded (rule `body.unscanned`) and the
request goes through. The switch is pure local decision logic — no new dependency, no network code.

Notes and limits:

- Default is **off**: an app that sets nothing sees zero behaviour change.
- It covers **multipart** parts. A non-multipart declared-binary body (for example a raw `image/png` POST) also passes
  un-scanned, and `strictUploads` does **not** refuse it; only text-looking content under a binary type is ever inspected.
- A binary `Content-Type` is a hint only — a part that *looks* like JSON or text is inspected like any other, and only a
  part that sniffs as real binary is the residual.
- It does nothing when `inspectBody` is off.
- The JavaScript core takes an already-parsed body from your app's parser, so it never parses raw multipart itself; it
  honours an `info.unscanned` marker set by a raw-multipart adapter (the Python and Go ports). A plain Express app never
  sets that marker — mount the guard where it can see the raw body (the Python/Go middleware) to get strict uploads end
  to end.

Disable the resulting event with `disable: ["body.unscanned"]`.

## Identity deny-list (opt-in, default off)

Block an inbound request whose identity — a leaked session, a banned user id, a revoked API key — is one you already
know is bad, in-process, before your handler runs. This is request blocking by identity token; it is not session-ending
or key rotation (containment is a separate concern the guard does not do).

The guard does no crypto and never sees a raw identity. You supply **already-opaque tokens on both sides**: the tokens
in `denyList`, and the token(s) `identityOf(info)` returns for a request, in the **same** opaque form. The feature is
**off** unless both are given and `denyList` is non-empty.

```js
import { createLiveGuard, hashIdentity } from "@xtarwall/xdefend";

const SECRET = process.env.XDEFEND_IDENTITY_SECRET;   // your secret, not the guard's

// build the deny-list once, from the identities you want blocked (hash each the same way)
const denyList = new Set(await Promise.all(
  ["sess_leaked_abc", "user_42", "key_revoked_9"].map((v) => hashIdentity(SECRET, v)),
));

const guard = createLiveGuard({
  mode: "block",
  denyList,
  // return the request's identity token(s) in the SAME opaque form; absent (null) ⇒ skip. `info` is what decide() sees:
  // `info.headers` is a plain object in Node, a `Headers` in a Worker. Hash the same value the same way you built the list.
  identityOf: async (info) => {
    const sid = readSessionId(info);          // your own extraction
    return sid ? await hashIdentity(SECRET, sid) : null;
  },
});
```

`identityOf` may return a string, an array of strings, or an object of string values (`{ session, user, key }`); any
one on the list is a hit. In **block** mode a hit is answered `403 Forbidden`; in **observe** mode it is only recorded
(the local `onEvent` event `identity_denied`) and the request goes through. A hit is never rate-limit-counted and never
locks the source IP out. An identity deny stays **local**: it emits only to the `onEvent` sink and, unlike a rule match
or a decoy touch, is **never** sent to the console / `reporter` (so nothing about an identity leaves the process, pending
the privacy review).

`hashIdentity(secret, value)` is `HMAC-SHA-256(secret, value)` as a hex string, using the Web Crypto global (Node 20+
and Workers, async). Hashing matters because a short or guessable value (an email, a sequential id) in a plain list
could be recovered by hashing candidate values until one matches; an HMAC under a secret only you hold cannot be
reproduced without the secret. Normalise a value the same way on both sides first (for example lower-case an email) so
the two tokens line up. In a Node-only app, `node:crypto`'s `createHmac("sha256", secret).update(value).digest("hex")`
produces the identical token synchronously.

Notes and limits:

- Default is **off**: an app that sets neither option sees zero behaviour change, and `identityOf` is never called.
- The guard adds **no crypto and no network code** for this. `hashIdentity` lives in `identity.js`, is **not** imported
  by the guard, and ships a raw identity nowhere. The deny-list is your own local config; the guard neither fetches it
  nor reports identities anywhere, and a token (raw or hashed) never appears in any event or report.
- A throw or rejection in `identityOf` fails **open**: it is reported to `onError` and the request falls through to the
  ordinary rule checks, never blocked by the error.
- `denyList` is read once, at `createLiveGuard` time; changing it means building a new guard. A **non-empty** `denyList`
  that yields no valid string token (all numbers, Buffers, `Map` entries or empty strings) **throws** at `createLiveGuard`
  time rather than silently leaving the feature off; an absent or empty list is the legitimate default-off state.
- `identityOf` runs **in the request path** (it is awaited before the ordinary rule checks), so keep it **fast and ideally
  synchronous**: extract the one authoritative credential by name and hash that — do **not** bulk-hash every cookie or
  header on attacker-controlled input. A promise it returns is **bounded** by `identityTimeoutMs` (default 50 ms): a hung
  or never-settling promise does not stall the request — it is treated as no identity (fail open, `onError` told).
- Return the **authoritative** token first. The deny-set membership scan is **bounded** (it examines at most ~1024
  values of what `identityOf` returns, short-circuiting on the first hit), so a real deny-listed token is caught
  regardless of its position up to that bound — but a token buried far past it in a very long, attacker-padded list is
  not guaranteed to be examined. Returning the specific credential, not a bulk dump, keeps the check exact.

## Response tripwire (opt-in, default off)

Plant a honey-marker — a canary API key, a secret-file sentinel, a fake customer record — where only an intruder or a
broken query would surface it, and the tripwire **refuses the response in flight** when it sees that marker leaving your
app, so a data dump never reaches the client. It is in all eight runtimes, with one option and one set of limits, and
every port runs the same shared vectors (`conformance/tripwire-cases.json`, recorded from the JavaScript guard; a
case marked `requires` runs only in the ports that advertise that capability).

### The same in every runtime

- **Off by default.** No markers (or none usable) = the response is not wrapped. Each marker is 8–512 characters
  (counted as JavaScript counts them, in UTF-16 units), at most 256 distinct; a non-empty list with no usable marker
  fails when the guard is created (throws / raises / panics), so a typo never leaves the tripwire silently off.
- **Bounded.** Only the first `maxScan` bytes are scanned (default 65536, clamped to `[256, 262144]`), and nothing is
  ever buffered past that. A marker beyond `maxScan`, in a response header, or inside a JSON-escaped body is not seen.
- **Block mode** answers a response that carries a marker with `403 Forbidden` (text/plain, every header the app staged
  removed). **Observe mode** delivers the body unchanged and records a `response_tripwire` event.
- **The event** carries only method, path (no query), IP / ASN / country, user agent, a timestamp and the **count** of
  distinct markers found as `ref`: never a body byte and never a marker.
- **Fail open.** An error inside the tripwire delivers the original response untouched (`onError` told).
- **Block mode controls what the app is asked for:** the app sees the request without `Range` / `If-Range` /
  `Accept-Charset` and with `Accept-Encoding: identity`, so the body it writes is whole and plain. Observe mode never
  changes the request.
- **Never silent.** A response that cannot be scanned is delivered with a `not_scannable` event **every time**; the
  `onError` warning is once per guard (per reason in the ports that name one). The event's `reason` says why:
  `encoding` (a compressed body), `charset` (a charset the runtime cannot decode; only the UTF-8 reading was checked),
  `partial` (a 206 / `Content-Range` body), `offload` (an `X-Accel-Redirect` / `X-Sendfile` / `X-LiteSpeed-Location` /
  `X-Lighttpd-Send-File` header: the front server sends a file the guard never sees; every runtime), `upgrade` (a 101
  or hijacked connection; Go, JVM, .NET, Ruby (a Rack hijack), Rust), `unscanned` (Go `Check`, which cannot see the
  response (`CheckWrap` can); Python: a body sent before the head; Rust: the plain tower layer), `async` (JVM: an async dispatch, non-blocking
  output or an async context the guard did not hand out;
  Python: a block-mode Django async streaming response under WSGI), `file` (Python: an ASGI pathsend), `stream` (PHP: a non-readable
  or throwing PSR-15 body or an unreadable file response; Ruby: a Rack 3 streaming body), `buffer` (PHP: the app removed the guard's
  output buffer, or output buffering could not start), and `scan_timeout` (JavaScript Worker). The feeds formatters
  (`describeFeedEvent` and every port's copy) give each its own sentence, word for word the same in every runtime
  (checked against `python/tests/fixtures/tripwire_feed_golden.json`). With an offload header in observe mode, a marker
  in the body the app wrote gives the `not_scannable` event first, then `observed` (as `express()`; a shared vector).
- **A byte-order mark wins.** A body that starts with a BOM is also read in the encoding the mark names, whatever the
  declared charset: UTF-16 LE / BE and UTF-32 LE / BE in every runtime (`FF FE 00 00` is read both as UTF-32LE and as
  UTF-16LE in JavaScript, Python, the JVM, .NET and PHP). A block-mode `text/event-stream` goes
  live at once and is still counted up to `maxScan` (a delivered marker = `observed`; in PHP's PSR-15 adapter a
  non-seekable one is counted as the emitter reads it). In JavaScript, Python, Go, the
  JVM, Ruby and Rust, observe mode records at a full `maxScan` window, else at the end of the body or when the response
  closes, so a client that disconnects early cannot skip the event.
- **Mount compression OUTSIDE the guard** (wrapping it, so it compresses after the scan). A body with a
  `Content-Encoding` other than identity cannot be scanned: it is delivered with a `not_scannable` event every time
  (reason `encoding` where the event carries a reason).
- `onTimeout` (`"open"` / `"closed"`) is accepted everywhere but only the Cloudflare Worker scan has a time bound; the
  other adapters never wait on a timer, so it has no effect there.

### Per runtime: how to turn it on, what is scanned, what is left

Each port's own README has the full detail; the residuals below are copied from them.

- **JavaScript** — `createLiveGuard({ responseTripwire: { markers } })`, then `guard.express()` (Express / Connect /
  node:http) or `guard.worker()` (Cloudflare Worker). Scans the body as UTF-8, in the declared charset (whatever the
  runtime's `TextDecoder` decodes) and in the encoding a leading byte-order mark names, whatever the declared charset.
  A clean, non-empty body in an undecodable charset gets `reason: "charset"`, a clean 206 / `Content-Range` body
  `reason: "partial"`, a delivered response with an `X-Accel-Redirect` / `X-Sendfile` / `X-LiteSpeed-Location` /
  `X-Lighttpd-Send-File` header `reason: "offload"` (its own body still scanned). Left: in `express()`, `req.rawHeaders` / `req.headersDistinct` keep the
  client's `Range` / `Accept-Encoding`; a Worker scan is bounded to 1 s (`scan_timeout`). Fail open or fail closed
  is your explicit choice there: `onTimeout: "open"` (the default: a slow scan never takes the site down) delivers a
  timed-out response unscanned, `"closed"` refuses it with `403` like a hit, and every timeout emits a
  `response_tripwire` event with reason `scan_timeout` in both (`test/defend-tripwire.test.js`). Details below.
- **Python** — `create_guard(response_tripwire={"markers": [...]})`, then `guard.asgi(app)` or `guard.wsgi(app)`; in
  Django `settings.XDEFEND = {"response_tripwire": {"markers": [...]}}` with `XDefendMiddleware`. Scans what ASGI
  `send` carries, the WSGI body iterable (and the legacy `write()`), Django's `content` or first `streaming_content`
  chunks, as UTF-8 and in the declared charset. ASGI apps get a scope without `pathsend` / `zerocopysend`, so file bytes
  arrive as body. Not_scannable events carry `reason`: `encoding`, `charset` (also when the declared codec raises on
  the body: its UTF-8 reading still counts), `partial` (a clean, non-empty 206 / `Content-Range` body; `charset` wins),
  `offload`, and the Python-only `file` (an app that sends a pathsend anyway), `async` and
  `unscanned` (a body sent before the head). Compression: Django lists `GZipMiddleware` ABOVE `XDefendMiddleware` (with
  the tripwire on, the middleware refuses to start otherwise). Under ASGI the middleware runs async, so a Django async
  streaming response is held in block mode (up to `maxScan`) and counted in observe mode. Known limit (kept on purpose,
  W13C): under WSGI a block-mode async streaming response is delivered with `not_scannable` (`async`), every time, because
  the synchronous middleware cannot await the stream, and pulling its first chunks through a second event loop would
  split one async generator across loops (a database cursor or lock bound to the first loop breaks); run Django under
  ASGI, where it is held and refused. `on_timeout` has no effect. Fail-open choice (Rules 2): a response the Python
  guard cannot scan is delivered, never refused on that ground alone, and always emits a `not_scannable` event.
- **Go** — `xdefend.New(xdefend.Options{ResponseTripwire: &xdefend.ResponseTripwire{Markers: []string{...}}})`, then
  `g.Middleware`. Scans as UTF-8, in the Content-Type charset (ISO-8859-1 / US-ASCII, windows-1252, UTF-16, UTF-32) and
  as UTF-16 after a byte-order mark; any other named charset is read as UTF-8 only. `Flush()` in block mode scans what is
  held first (a hit is refused, only a clean head goes live). `Event.Reason` is `"encoding"`, `"charset"`,
  `"partial"`, `"offload"`, `"upgrade"` or `"unscanned"` on a not_scannable tripwire event; `OnError` is warned once per
  guard per reason. The content encoding is
  read from the app's headers before the head leaves the guard, so compression mounted outside does not switch the scan
  off. A multipart form the handler parses on the block-mode request is removed when it returns. Any other framework:
  `pass, w2, r2, done := g.CheckWrap(w, r)`, then `defer done()` (always, even with the tripwire off: it also closes
  the spooled copy of a large multipart body) and run the handler on `w2` / `r2` (the same scan as `Middleware`); write
  the whole response, error pages included, before `done` runs (echo: `if err := next(c); err != nil { c.Error(err) };
  return nil`). Call `done` only after the handler has finished writing: `done` sends any status the handler left deferred, and in block mode `w2` is then finished, so a later `WriteHeader` / `Write` / `Flush` (also after a panicking handler's `done`) is never delivered (`Write` returns `xdefend.ErrWriteAfterDone`; one response_tripwire event with action `late_write_refused` per response, one `OnError` warning per guard); mount a recovery middleware inside the guard. In block mode a panicking handler's staged headers (Content-Encoding, Set-Cookie, offload headers ...) are dropped (observe mode keeps them, as without the tripwire). In block mode a panicking handler with nothing yet on the wire gets a bodyless 500 committed on `w` (never an implicit empty 200; a client disconnect, `http.ErrAbortHandler`, gets none); echo: keep `c.Response().Writer = w2` on a panic unwind too (never hand the plain `w` back): an outer `Recover`'s page is then refused (one `late_write_refused` event) and the client keeps that bodyless 500, while a page written on the plain writer is never scanned and would deliver a panic message that carries a decoy value with no event (the doc comment on `CheckWrap` has the lines). `done` must be the deferred function itself (`defer done()`, never `defer func() { done() }()`: wrapped, its `recover()` sees no panic and the half-written page goes out under a 200). With `Middleware`, a recovery middleware mounted outside the guard answers a panic on the plain writer, unscanned: mount it inside the guard, or never echo the panic value. Observe mode still scans, records and forwards a late write. Known limit, by design: plain `Check` returns its
  decision before the handler runs and never holds the `ResponseWriter`, so it cannot see the response; with the option
  set every request it lets through gets a not_scannable event with reason `"unscanned"` (and one `OnError` warning),
  never a silent pass (`go/tripwire_rf2_test.go` `TestTripwireCheckIsNeverSilent`); scan with `CheckWrap` or
  `Middleware`. `OnTimeout` has no effect: the Go scan is bounded by `MaxScan` bytes, never by a timer.
- **Java / Kotlin (Jakarta Servlet)** — `XDefend.create(new Options().mode(Mode.BLOCK).responseTripwire(List.of(...)))`
  in an `XDefendFilter`. Scans the servlet output stream and writer (the writer encodes straight into the byte path, so a
  flush, a reset or the end sees exactly what was printed), as UTF-8 and in the response's charset; a flush
  (`flushBuffer`, the stream's or writer's) scans what is held first; `sendError(sc, msg)` scans `msg` (refused in block
  mode, recorded in observe mode; after the commit the container never sends it, so it is not counted). One decision
  event per response. Not_scannable events carry `Event.reason()`: `encoding`, `charset`, `partial`, `offload` (also
  on a block-mode `sendError` / `sendRedirect` and an async response, whether the header is set before or after
  `doFilter` returns), `upgrade` and `async`. Register the filter for `DispatcherType.ERROR` as well as REQUEST (and
  ASYNC) so a custom error page is scanned. Left: when it is not registered for ERROR, `onError` is warned once, the
  first time a request that ended in `sendError` or an exception is followed on its thread by the next REQUEST with no
  ERROR dispatch in between; that check is a heuristic and can misfire (no warning when that thread never serves
  another request, or once any ERROR dispatch was seen; a container that runs error pages on another thread can warn
  although the filter is registered). After `startAsync()` the guard's `AsyncContext` keeps the response held:
  `complete()` decides what is held first (a hit is refused), as do a full window and a flush; a timeout or an I/O
  error decides what is held; in block mode, once anything went live that decision is final, so a timeout page the
  app writes after the guard's listener ran is refused (one `late_write_refused` event; write it before, or in a
  listener added before `doFilter` returns), and observe mode counts and records it when the cycle completes;
  an async `dispatch()`, non-blocking output (`setWriteListener`) and an async context the guard did not hand out go
  live with `not_scannable` reason `async` (what is held is decided first, and a delivered marker is recorded when the
  cycle completes; `TripwireAsyncXd022Test`). Known limit, and why: a `dispatch()` hands the response to another
  dispatch the container runs outside this filter call (registered for `ASYNC`, the filter sees that dispatch as its own
  request); non-blocking output is written only when the container's `isReady()` says so, and holding it would break
  that contract and stall the app's write loop; an async context the app started on its own wrappers
  (`startAsync(req, res)`) writes past the guard's wrapper. Each is delivered with the event every time (fail open,
  never silent, Rules 2). No reactive (WebFlux) adapter exists.
- **PHP** — `XDefend::create(['responseTripwire' => ['markers' => [...]]])`; plain PHP via `Globals::guard([...])` first
  in `index.php`, or the PSR-15 / Laravel / Symfony adapters. Scans an output buffer (plain PHP), the handler's response
  body (PSR-15) or the Response before it is sent (Laravel, Symfony), as UTF-8 and in the declared charset. Compression:
  mount `ob_gzhandler` / compression OUTSIDE the guard. `prepend.php` turns it on from the environment
  (`XDEFEND_TRIPWIRE_MARKERS` or `_FILE`, `XDEFEND_TRIPWIRE_MAX_SCAN`, `XDEFEND_TRIPWIRE_ON_TIMEOUT`, the front door's
  rules). Known limits (kept on purpose, W13C, each with why): `getallheaders()` still shows the client's `Range` /
  `Accept-Encoding` (PHP builds it from the request as received and gives no way to rewrite it; the guard hides them
  from `$_SERVER` and asks for `identity`); a plain `flush()` without `ob_flush()` does not release held bytes in block
  mode (the bytes stay in the guard's buffer, so this fails safe: later, never unscanned); an app that removes the guard's buffer
  (`while (ob_get_level()) ob_end_clean(); readfile($f);`) sends what follows unscanned, with a `not_scannable` event
  (PHP has no hook once an output buffer is gone; use PSR-15 / Laravel / Symfony for download routes); a non-readable
  PSR-15 body, or one whose read throws, is `not_scannable` (`stream`) (the guard cannot read it without consuming it) (a marker in the head read before the throw is refused in block mode; a non-seekable one is scanned with no StreamFactory, a non-seekable event stream counted as
  it is read; what an app writes through `php://output` or its own `ob_start` callback passes the guard's buffer); mount error middleware INSIDE the guard so error pages are scanned. A Symfony / Laravel
  `StreamedResponse` is scanned: its callback runs inside the guard's buffer (block mode holds the first `maxScan` bytes
  and refuses before anything is sent), judged by the headers and status it has when the callback runs. After a
  refusal, output the app writes later is discarded (the body is exactly `Forbidden`). A charset, `Content-Encoding` or
  offload header staged after the first write still counts at the decision. Fail-open choice (Rules 2): a response the
  PHP guard cannot scan is delivered, never refused on that ground alone, and always emits a `not_scannable` event. A clean 206 / `Content-Range` body is
  `not_scannable` (`partial`), as is an offloaded one (`offload`); block mode hides `Range` / `If-Range` /
  `Accept-Charset`, removes charset parameters from `Accept` and asks for `identity`.
- **Ruby** — `use XDefend::Rack, response_tripwire: { markers: [...] }` (Rack, Rails, Sinatra). Holds the body's parts
  up to `max_scan` bytes (a `to_path` file body has its file's head read), as UTF-8 and in the declared charset.
  Compression: mount `Rack::Deflater` OUTSIDE the guard; block mode restores the request env after the app runs, so the
  outer `Rack::Deflater` still sees the client's `Accept-Encoding` and compresses. A Rack 3 streaming body
  (`call(stream)`) is `not_scannable` (`stream`), a hijacked response `not_scannable` (`upgrade`); a sendfile-offloaded
  response (`X-Sendfile` / `X-Accel-Redirect` / `X-Lighttpd-Send-File`) gets `not_scannable` (`offload`) while the
  body the guard holds is still scanned (a marker in it is refused); a `Rack::Sendfile` inside the guard is switched off
  while the app runs, so its file is scanned. A clean 206 / `Content-Range` body is `not_scannable` (`partial`). Left:
  Rack has no flush, so nothing goes out early in block mode except an event stream; an exception the app raises is not
  a response (mount error pages, e.g. `ActionDispatch::ShowExceptions`, INSIDE the guard).
- **Rust** — `Options { response_tripwire: Some(xdefend::ResponseTripwire { markers, ..Default::default() }), .. }`,
  then `xdefend::tower::XDefendLayer::new(o).tripwire()` (or `XDefendTripLayer::new(o)`) on axum, hyper or anything on
  tower. Its service's response body must be a `xdefend::tower::ResponseBody`: axum's `Body` (feature `axum`) or
  http-body-util's `BoxBody` / `UnsyncBoxBody`. The plain `XDefendLayer::new` keeps taking any `From<String>` body
  (`String`, `Full<Bytes>`) and never scans: with the option set, every response gets a `not_scannable` event and
  `on_error` one warning naming `.tripwire()`. Scans as UTF-8 and in a windows-1252 / ISO-8859-1 or UTF-16 charset named
  in Content-Type (a UTF-16 label other than `utf-16le` is read both ways); any other long-lived stream than
  `text/event-stream` is held until `max_scan` bytes or its end. A charset the crate cannot decode (for example
  Shift_JIS) is still searched as UTF-8 and a clean, non-empty body is then `not_scannable`; so are a clean 206 /
  `Content-Range` body (`partial`), a 101 upgrade (`upgrade`) and an offloaded response (`offload`, the body it holds
  still scanned). `Event::reason` names why. Block mode hides `Range` / `If-Range` / `Accept-Charset`, removes charset
  parameters from `Accept` and asks for `identity`. The actix-web middleware (`xdefend::actix::XDefend`) runs the same
  scan on any `MessageBody`, streaming bodies included (held up to `max_scan`, never more), and on the page actix
  renders for an inner service's `Err` (`e.error_response()`, called once: a marker is refused 403, a clean
  error is answered with exactly the rendering that was scanned; `rust/tests/actix_tripwire.rs`). Known limit:
  `on_timeout` has no effect, as the tower and actix scans are bounded by `max_scan` bytes, never by a timer.
- **.NET (ASP.NET Core)** — `builder.Services.AddXDefend(o => o.Mode(Mode.Block).ResponseTripwire(new[] { ... }))`.
  Scans `Response.Body`, `Response.BodyWriter`, `SendFileAsync` and `CompleteAsync` (and error pages written by an
  exception handler inside the guard), as UTF-8 and in a charset .NET decodes (UTF-16, UTF-32, ISO-8859-1); an explicit
  `Response.Body.FlushAsync()` scans what is held first. Compression: put `UseResponseCompression` OUTSIDE (before)
  the guard. Left: windows-1252 and other code pages need `CodePagesEncodingProvider` registered (else
  `not_scannable`); a body that went live while the app ran (over `maxScan`, after a flush, an event stream) goes out
  uncompressed; a 101 upgrade is `not_scannable`; `onTimeout` has no effect.
- **Front door** (`front/`) — the reverse proxy takes `XDEFEND_TRIPWIRE_MARKERS` (or `_FILE`),
  `XDEFEND_TRIPWIRE_MAX_SCAN` and `XDEFEND_TRIPWIRE_ON_TIMEOUT`, and the Cloudflare Worker reads the same (the library's
  Worker scan); the proxy asks upstream for `identity` and the whole response and bounds a block-mode scan to 1 s. Left:
  forward-auth never sees the response, and the Lambda, Cloud Functions, Azure Functions and Lambda@Edge wrappers refuse
  the tripwire settings by name (stop at start): turn it on in the app's own runtime guard above there. Table in
  [front/README.md](front/README.md#trap-settings-decoys-canary-keys-honey-records-strict-uploads-repeat-limits-response-tripwire).

### JavaScript (`express()` / `worker()`)

```js
const guard = createLiveGuard({
  mode: "block",
  responseTripwire: {
    markers: ["AKIA_CANARY_7f3a9b2c4d", "BEGIN-XTARWALL-HONEY-ROW"],   // the exact strings you planted
    maxScan: 64 * 1024,                                                  // how far into the body to look (default 64 KB)
  },
});
app.use(guard.express());   // Node: mount AFTER any compression() so the tripwire scans plaintext, not gzip (a compressed body is otherwise passed through unscanned with a warning)
```

- **Off by default.** Absent `responseTripwire`, `false`, or no usable marker = the response path is **not wrapped** and
  nothing is added. `markers` is a snapshot iterable of opaque strings (**not** a bare string), each **8–512 characters**
  — a shorter marker is a footgun (in block mode a 1-character marker would 403 almost every response), so a non-empty
  `markers` with no usable entry **throws** at `createLiveGuard` time. Changing the markers means building a new guard.
- **Block mode** refuses a response carrying a marker with `403 Forbidden` (the original body is discarded, every staged
  header stripped). **Observe mode** sends the body unchanged and only records a `response_tripwire` event.
- **Bounded, never buffered unbounded.** Only the first `maxScan` bytes (default 65536, clamped `[256, 262144]`) are
  scanned; a long or streaming response is never held past `maxScan`. A marker **beyond** `maxScan`, in a response
  **header**, or inside a **JSON-escaped** body is **not** seen. On a Worker the scan is additionally bounded in **time**
  (1 s): any response that has not produced its first `maxScan` bytes within that window is delivered unscanned.
- **Fail-open everywhere.** Any error in the wrapper delivers the original response untouched (`onError` told); a response
  whose headers were already sent before the guard could hold them (for example by a layer outside it) cannot be blocked
  and is delivered (a marker in it is recorded as `observed`). A
  refused (403) response also swallows any further `write()` / `end()` your handler makes, so a handler that keeps
  writing after the block never crashes the process with a write-after-end.
- **Never silent.** No response leaves unscanned without an event:
  - **`flushHeaders()`** in block mode scans what is held first: a marker written before the flush is refused (403);
    only a clean head goes live.
  - A block-mode response that goes **live early** — Server-Sent Events (`text/event-stream`, so streaming never stalls)
    or after a clean flush — keeps being **counted up to `maxScan`**, and a marker it delivered is recorded as an
    `observed` event.
  - **Observe mode** records as soon as `maxScan` bytes were seen, else at the end, else when the response closes (a
    client that disconnects early, or a handler that never ends, cannot skip the event).
  - A response that cannot be scanned gets a `not_scannable` event **every time** (with a `reason`; the `onError` warning
    is once per guard per reason).
  - **`writeHead()`**: while block mode holds the response the head has not left yet, so a second `writeHead()` replaces
    the first (the last one wins) and `res.headersSent` stays `false`; once the head has left (a flush, a full window,
    an event stream, the end, a refusal) a second `writeHead()` throws `ERR_HTTP_HEADERS_SENT`, as in plain Node.
- **The body is read in its charset.** The scan decodes the first `maxScan` bytes as UTF-8 **and** in the charset the
  response's `Content-Type` declares (tested on Node: UTF-16, Latin-1, Shift_JIS; a BOM-less `utf-16` is read both
  little- and big-endian), so a marker counts in either reading. Which charsets decode depends on the runtime's
  `TextDecoder`: a declared charset it cannot decode is read as UTF-8 only, and a clean body gets a `not_scannable`
  event with `reason: "charset"`. A body that **starts with a byte-order mark** is also read in the encoding the mark
  names (UTF-16LE / UTF-16BE / UTF-32LE / UTF-32BE; `FF FE 00 00` both UTF-32LE and UTF-16LE), whatever the declared
  charset or with none, because a browser lets the mark win over `Content-Type`.
- **Offloaded files are flagged.** A response carrying a non-empty `X-Accel-Redirect`, `X-Sendfile`,
  `X-LiteSpeed-Location` or `X-Lighttpd-Send-File` header hands a file to the front server (nginx, Apache, LiteSpeed,
  lighttpd) that the guard never sees: it is delivered with a `not_scannable` event, `reason: "offload"` (the header
  value is never in the event). Any body the app wrote is still scanned, and a marker in it is refused (block) or
  recorded (observe).
- **Block mode controls what the app is asked for.** With the tripwire on in block mode the app sees the request
  **without `Range` / `If-Range`** (a partial response could split a marker across requests), **without
  `Accept-Charset`** and charset parameters in `Accept`, and with **`Accept-Encoding: identity`** (a body the app
  compresses itself could not be scanned). In `express()` the shared `req.headers` is changed in place and **restored
  before anything leaves the guard** (the head, a write, a flush, the end), so a `compression()` mounted outside the guard
  still sees the client's real `Accept-Encoding`. `Accept` is parsed into media ranges and parameters (quoted-string
  aware) and every parameter named `charset` dropped; if the word `charset` still appears anywhere the app gets
  `Accept: */*`. Only `req.headers` is changed: **`req.rawHeaders` and `req.headersDistinct` keep the client's values**
  (Node builds `headersDistinct` from the raw headers), so an app that reads those instead still sees `Range` /
  `Accept-Charset` / its real `Accept-Encoding` (the resulting 206, odd charset or compressed body then gets its
  `not_scannable` event). In `worker()` the handler gets a new
  `Request` with those headers. Observe mode never changes the request. A **206 / `Content-Range`** response is still
  scanned (a marker in it is refused or recorded); a clean one gets a `not_scannable` event with `reason: "partial"`.
- **Compressed responses are passed through unscanned, with an event.** The tripwire scans plaintext, so a
  **content-encoded** body (`gzip` / `br` / `deflate`) would hide a marker in its compressed bytes. Rather than block every
  compressed response (which would break normal apps), such a body is **delivered unchanged** with a `response_tripwire`
  event, action `not_scannable` and `reason: "encoding"`, on your local `onEvent` sink for **every** such response (never
  to the console reporter), and a one-time `onError` warning. **Mount the guard _after_ your `compression()` middleware**
  (as above) so it sees the plaintext body; if it sees a `Content-Encoding` header it emits this event so you can fix the
  order. In that setup `express()` takes the **app's** `Content-Encoding` once, just before the head or the first byte
  leaves the guard, and uses only that: the `Content-Encoding: gzip` the outer `compression()` sets afterwards (for
  bytes the guard already saw as plaintext) never switches the scan off.
- **Cloudflare Worker:** `worker()` scans the handler's `Response` through a **clone** (the original is never read, so
  fail-open returns it intact); a block-mode hit cancels the body and answers 403, observe mode returns the response at
  once and scans in `waitUntil`. An SSE response is never held in either mode: it is returned at once, its clone scanned
  in `waitUntil` and a delivered marker recorded as `observed` (an SSE that stays open past the 1 s bound without reaching
  `maxScan` bytes gets the `scan_timeout` `not_scannable` event described next). The block-mode scan is **time-bounded** (a short internal timer, **1 s**): a Worker
  response that does not produce its first `maxScan` bytes within that window — a long-poll or endless NDJSON stream — is
  not held: the bytes **already buffered** are scanned first, and a marker found there is a normal hit (403 in block
  mode, `observed` in observe mode, the usual hit event — never a timeout). Only when those buffered bytes are clean is
  the response delivered with just that part checked (**fail-open is the default**: a slow scan must never take your
  site down). A timeout means only the first `bytesScanned` bytes were checked, never that the body had no marker. That is
  never silent: **every** timeout emits a `response_tripwire` event on your local `onEvent` sink with
  `reason: "scan_timeout"`, `bytesScanned` (bytes read before the bound), `limit` (your `maxScan`) and `timeoutMs`, and
  `onError` is warned once per guard. To refuse instead, set **`onTimeout: "closed"`** (`responseTripwire: { markers,
  onTimeout: "closed" }`): a timed-out response is answered with the same 403 as a hit and the event's action is
  `blocked` (still `ref: null`, still `reason: "scan_timeout"`, still onEvent-only — the console reporter never shows a
  timeout as a leak). `onTimeout` accepts only `"open"` (default) or `"closed"`; any other value throws at
  `createLiveGuard` time. Observe mode never blocks (a timeout is only recorded), and `express()` has no time bound (its
  block-mode buffering is synchronous: it passes through at `maxScan` bytes or on end), so `onTimeout` applies to the
  Worker block-mode scan only. The body is **always scanned as read**, whatever
  its first bytes or its `Content-Encoding` header: nothing in the body can switch the scan off (on the runtime, reading a
  response body is expected to decode it, so an ordinary content-encoded upstream response reads as plaintext and is
  scanned). A body that is still compressed when read simply does not match — fail-open, an inherent limit.
- **The event** (`response_tripwire`, action `observed` / `blocked`) carries only the minimal PII-light fields — method,
  path (no query), IP / ASN / country, user agent, a timestamp, and the **count** of distinct markers found as `ref` —
  **never the response body and never a marker value** — and goes to both the local `onEvent` sink and the console
  `reporter`.
- Markers are **not** auto-derived from `client.js` canaries: a decoy guard stores only the sha256 **hash** of a canary,
  never the raw value a response body would contain, so you supply the raw marker strings here.

## What leaves your app

Without the plug-in, nothing: the library you import has no network code (the separate `xdefend-front` command only forwards to the upstream you set). With it, only to the `consoleUrl` you configure (https only;
plain http just for localhost, 127.0.0.1 or [::1]),
signed with a key derived from your trip key (`HMAC-SHA256(trip key, "dh-defend-v1")`): per match, at most one event
per rule and source every few seconds, with the rule id, `observed` or `blocked`, a count, the method, the path
**without the query string**, the source IP (and ASN and country on a Worker), the user agent and the time. With
`trap.slam` on, also one trap event per slam applied and per (source, slam) a slam blocked each minute: the kind, the
slam id, a count and the same request fields. No body,
no query string, no cookies, no other headers. Neither package ever contacts the source of a request or anyone else.

## Decoys (client side)

`createDecoyGuard` (from `client.js`) recognises three kinds of trap you plant in your own app:

| Kind | What you plant | What counts as a touch | Answer |
|---|---|---|---|
| Canary key | a credential-shaped value, placed where an intruder would look (an old config file, a fake environment variable) | a request presenting it in `Authorization` or `x-api-key` (or a header you name), compared by sha256 | `401` |
| Decoy route | a path no page of yours links to | any request to that exact path, also with a path parameter on any segment (see below) | an ordinary `404` |
| Honey record | a fake row your code never returns to a real user | your code reads it and calls `guard.recordRead(ref, req)` | (your code decides) |

```js
import { createDecoyGuard, createLiveGuard } from "@xtarwall/xdefend";

const decoys = createDecoyGuard({
  routes:   [{ decoyId: "<decoy id>", path: "/admin-old" }],
  canaries: [{ decoyId: "<decoy id>", sha256: "<sha256 hex of the canary value>" }],
  records:  [{ decoyId: "<decoy id>", ref: "<the fake row's id>" }],
  // optional: report touches to your console
  // reporter: createDecoyReporter({ reportUrl, orgId, tripKey }),   // from @xtarwall/xdefend-console
});
app.use(decoys.express());                         // on its own, or:
const guard = createLiveGuard({ decoys });         // touchers are then blocked in block mode
```

**A decoy route also matches with a path parameter.** Every port cuts each raw path segment at `;` or an encoded one
(`%3B` in any case, nested `%253B`, `%25253B`) before the exact lookup, so `/admin-old;jsessionid=x` and
`/admin-old%3Bx` reach the decoy `/admin-old`. So a real file or resource whose name contains `;` (or `%3B`) right after
a decoy path now counts as a decoy hit: with a decoy `/admin/backup.zip`, a request for a real `/admin/backup.zip;v2`
(or `/admin/backup.zip%3Bv2`) is answered `404` and its source blocked in block mode. Never use a decoy path that is the
part before `;` of a real path.

**A decoy route matches in the same spellings in every port** (XD042; the spec is "Decoy path canonical form" in
`conformance/README.md`, and all 8 ports replay `conformance/decoy-path-cases.json`, 7,918 generated spellings). After the
exact path and the cut path miss, the raw path is put in one canonical form and looked up again. These now reach the decoy
`/admin-old` (or `/wp-backup/`) in JS, Python, Go, Rust, PHP, Ruby, JVM, .NET and the front door:

- repeated slashes: `//admin-old`, `///admin-old//`;
- `.` and `..` segments, never above the root: `/x/../admin-old`, `/./admin-old`, `/../admin-old`, `/x/..;/admin-old`;
- encoded unreserved characters (letters, digits, `-`, `.`, `_`, `~`), decoded once: `/%61dmin-old`, `/admin%2Dold`,
  `/x/%2e%2e/admin-old`;
- a raw `;` parameter on any segment, combined with the above: `//admin-old;x`, `/x;y/../admin-old`,
  `/admin-old;jsessionid=ABC`, and on a decoy that ends in `/`: `//wp-backup/;x`, `/x/../wp-backup/;x`, `/wp-backup/.`.

These never do, in any port: `%2F`, `%5C` and `\` are never read as `/` (`/admin%2Fbackup.zip` is not the decoy
`/admin/backup.zip`: on Express, Go 1.22+ ServeMux or Rails it names a different resource, so decoding it could make a real
path a decoy hit), `%3B` is never a separator inside the canonical form (`//admin-old%3Bx` is no hit; `/admin-old%3Bx` still
is, through the cut), an escape is decoded once (`/%2561dmin-old` is no hit) and case is kept (`/ADMIN-OLD` is no hit;
`ignoreCase: true`, a JavaScript and front door option, folds ASCII A-Z only). At the front door two things differ: any `.` or `..` segment (however encoded) is answered `400` before the decoy lookup (never forwarded, but not counted as a decoy touch), and case is folded (`ignoreCase` is on there, so `/ADMIN-OLD` is a hit). Before this release the JavaScript guard and
the front door also read `%2F`, `%5C` and `\` as `/` (`/admin-old%2F` hit); they no longer do. If an upstream decodes `%3B`
before a `;`-aware server (nginx `proxy_pass http://app/;` in front of Tomcat), put the guard after nginx.

**A decoy route must be a plain path: anything else is refused at start-up** (XD042B, every port and the front door).
Because a request is also matched by its canonical form, a route that is not already in that form would trap a different
path: `/..;/`, `/%2e%2e` and `/;` all resolve to `/` (every visitor of your homepage would get a `404` and, in block mode,
be blocked), `/.;/admin` resolves to `/admin`. So building a decoy guard (or reading `XDEFEND_DECOY_ROUTES` at the front
door) fails with an error naming the route when its canonical form is not the route itself: a `.` or `..` segment, a raw
`;` parameter, a repeated `/` (`//admin`, `/admin//`) or an encoded unreserved character (`/%61dmin`). Configure the
resolved path instead. One trailing `/` is fine (`/wp-backup/`), and so are `%2F`, `%5C`, `\`, `%3B` and dots inside a
segment (`/.env`, `/a..b`): they stay as written. The list both ways is `routeChecks` in `conformance/decoy-path-cases.json`.

**A decoy must never shadow a real file or route on your app or upstream.** A decoy is answered `404` and its source
blocked, so a decoy path that a real page, file or API route also answers turns your own users into "intruders". This
matters more than it looks: the front door forwards `%2F`, `%5C` and `\` spellings unchanged (they are never read as `/`
in the decoy lookup), so a request for `/admin%2Fbackup.zip` is not the decoy `/admin/backup.zip` there, but an upstream
that decodes those escapes before routing (nginx `$uri`, IIS, Symfony) would serve its own `/admin/backup.zip` for it. Pick
decoy paths that nothing on the upstream serves, in any spelling.

**Decoy values are minted per customer by their own console and never ship in this package.** The package only
holds the code that recognises them: a canary is configured by its sha256 (`canarySha256(value)`), so the value itself
need not sit in your config either. Without a `reporter`, a touch is answered and (with `blockSeconds`) blocked
locally, and `report` / `recordRead` send nothing (`report` resolves to `0`). With `createDecoyReporter`, a touch
report is signed and retried with backoff on `429`/`5xx` (at most 4 retries within about 20 seconds, at most 100
waiting), then dropped with `onError`.

## Local vs XShield console

| Works locally, with no account (the library alone: no network code at all) | Needs a paid XShield console (and `@xtarwall/xdefend-console`) |
|---|---|
| Rule matching on every request (observe or block) | Decoy-touch reporting: recording and alerting on a canary, route or honey-record touch |
| `403` on a matching request in block mode | The signed pull: mode, switched-off rules and a shared blocklist across all your guards |
| `429` holds from the local rate limit | Incidents: events grouped by source |
| Recognising decoys in-process (`404`/`401`, optional local block) | The signed ledger of incidents and changes |
| `onError` hooks, bounded tables, fail-open behaviour | Email alerts to your owners and admins |
| Rule switches through the `disable` option | Rule switches from the console (signed) |

## When you need more

XDefend is free and open source (Apache-2.0). XShield is the paid, hosted product built on it, adding XGuard's proof,
decoy alerts at any hour, a console and signed evidence packs. From xtarwall.com:

- **XShield: live protection and evidence for your app.** Known attacks on your live app are blocked and repeat
  sources slowed. It is opt-in and starts in observe mode. Alerts go out at any hour, and after an incident you get a
  signed evidence pack and draft reports. The signed ledger behind them verifies without us.
  [xtarwall.com/products/xshield](https://xtarwall.com/products/xshield/)
- **XDefeat: the trap layer, inside your own app.** XDefeat is XShield, plus the trap layer. Whoever gets past the wall
  is slowed by tarpits, cut off by your own app's hooks and put on the record. Every trap action is off until you switch
  it on. Its Slam the hole blocks the exact path and method Xtarwall proved for your workspace, while you ship the fix;
  it needs `@xtarwall/xdefend` 0.1.2 or later and `trap: { slam: true }` (see [Slam](#slam)).
  [xtarwall.com/products/xdefeat](https://xtarwall.com/products/xdefeat/)

Both are hosted, paid products in early access: [xtarwall.com/pricing](https://xtarwall.com/pricing/).

## Tests

```sh
npm test
```

Runs the rule fixtures (every rule fires on its fixtures and on nothing in the ordinary corpus, and no rule
backtracks badly on 50 KB inputs), the no-network checks (the library files, everything `require('@xtarwall/xdefend')` loads, carry no network code; the
front door in `front/` is a separate server and is not loaded by the import; every fixture,
decoy, rate limit and pull runs with the global network function set to fail if called) and the export checks. The
guard tests with a console (signed and unsigned answers, the rate-limit invariants under floods, the console being down
or hanging) ship with `@xtarwall/xdefend-console`.

`npm test` also runs the local hint tests (once per process, `hints: false`, no request data) and the GitHub Action's
tests (`test/action-check.test.js`: the scanner on the fixtures in `test/fixtures` and on edge cases, the `require`
levels, and the entry run end to end with repo-controlled file names). `.github/workflows/xdefend-check-self-test.yml`
runs the action itself on the fixtures.

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through a GitHub security advisory.
