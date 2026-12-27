# Canary locations: a canary hit says where the value was stolen from

Status: in all eight library ports (JavaScript, Python, Go, Rust, PHP, Ruby, Java/Kotlin, .NET), unreleased (see
[Ports](#ports)). The front door (proxy and Worker adapters) has no canary locations yet: it builds its canaries from
`XDEFEND_CANARY_KEYS` with no location, so its hits carry none. Off by default: a config with no location behaves exactly as before.

## Why

Today a canary key is one value whose sha256 the guard knows. When someone presents it, you learn *that* a planted
value was used, and from where the request came. You do not learn *where the value was taken from*, unless you kept
your own map of decoy ids to places.

With a location, each canary carries the place it was planted, from a short fixed list. Plant a different value in
each place, and a hit names the place that leaked: the `.env` file on a build box, the JavaScript bundle, a log
stream, a CI secret.

## The location list (closed)

| Location | Where the value is planted | Example placement (fake values only) |
|---|---|---|
| `env_file` | an environment file on a server, build box or container image | `BILLING_SERVICE_KEY=acme_svc_...` in a `.env` that is never loaded |
| `client_bundle` | the JavaScript or mobile bundle shipped to browsers and phones | `const LEGACY_API_KEY = "acme_svc_..."` in a module nothing calls |
| `html_comment` | a comment in a served page | `<!-- staging api key: acme_svc_... -->` |
| `api_response` | a field in an API answer real clients ignore | `"debug": { "internal_token": "acme_svc_..." }` on one endpoint |
| `db_row` | a row in your database (a fake user, a fake integration) | `integrations.api_key = 'acme_svc_...'` on a row no real user owns |
| `log_line` | a line in your logs or log shipper | one startup line `using service key acme_svc_...` |
| `config_repo` | a file in a source or config repository | `config/legacy.yml` with `token: acme_svc_...` |
| `ci_secret` | a secret in your CI/CD system | a CI variable `DEPLOY_TOKEN_OLD` set to `acme_svc_...` |

The list is exact (lower case, as written). Anything else is refused when the decoy guard is built: a typo stops the
app at start-up with an error naming the allowed values; it never surfaces later, at request time. `null` or a missing
`location` means "no location", as today. An empty string is not "no location": it is refused.

A new location goes into the list in `client.js`, `guard.js` and `avad.js` together (each file stays copyable on its
own); `test/canary-location.test.js` fails when the three copies, `index.d.ts` and the vectors disagree.

## What is stored and what is exported

- **Configured:** `{ decoyId, sha256, location }` per canary. The planted value is never in the config: only its sha256,
  as before.
- **Not derived from the request:** the location is your config. A request can only *match* a configured sha256; it can
  never choose or change the location reported.
- **The hit** (`decoys.inspect`): `{ decoyId, kind: "canary", location }`, `location` present only when configured.
- **The event** (`onEvent`): a `decoy_hit` with `decoyKind: "canary"` and `decoyLocation`, present only when configured
  and on the list. A custom `decoys` object that returns any other value gets no `decoyLocation`: no free text gets into
  the event this way. A decoy route or a honey record never carries one.
- **AVAD** (`toAvad`): `decoy.kind = "canary"`, `decoy.id`, and `decoy.placement = <location>`. AVAD 0.2 §4.1 already
  lists `decoy.placement` as an optional field, so no `x-` extension key is needed. Consumers ignore optional fields
  they do not know (§9.3), so level 1 conformance is unchanged. `toAvad` writes `placement` only for a canary event whose
  location is on the list. Otherwise the key is absent, never `null`.
- **Not changed:** the answer (a canary is still `401`, in observe and in block mode); the contain hooks (a canary still
  rotates its mapped key reference); the console report (`decoys.report` / `reporter.trip` carry the decoy id, as
  before; the console can map the id back to its location); the OCSF / ECS / SIEM formatters.

## Minting one value per location

One value in two places would make a hit ambiguous, so the decoy guard refuses the same sha256 given two different
locations. `mintCanaries` makes the distinct values for you:

```js
import { createLiveGuard, createDecoyGuard, mintCanaries } from "@xtarwall/xdefend";

// once, in a setup script, never on the request path
const { plant, canaries } = await mintCanaries(["env_file", "client_bundle", "log_line"], { prefix: "acme_svc_", idPrefix: "acme-" });
// plant: [{ decoyId: "acme-env_file", location: "env_file", value: "acme_svc_<32 random>" }, ...]
//   -> put each value in its place (see the table), then throw this list away: it is shown once
// canaries: [{ decoyId: "acme-env_file", sha256: "<64 hex>", location: "env_file" }, ...]
//   -> store this (it holds no value) and give it to the decoy guard

const guard = createLiveGuard({
  mode: "block",
  decoys: createDecoyGuard({ canaries }),
  onEvent: (ev) => { if (ev.decoyLocation) alert(`canary from ${ev.decoyLocation} used`); },
});
```

- `prefix` (default `key_`) shapes the value like your real keys. Use a shape a thief would try, but never a real
  vendor key: a canary must not work anywhere.
- `length`: the number of random characters after the prefix (default 32, from 16 to 128). They are base62, drawn with
  `crypto.getRandomValues` (Node 20+, Workers) with no modulo bias.
- `idPrefix` (default `canary-`) + the location gives each decoyId.
- A location listed twice, or one not on the list, is refused.

Already planted canaries keep working: add a `location` to their config entry, or leave it out.

## How a team plants them (checklist)

1. Pick the places you actually have, from the table. Not every app has every place.
2. Mint once (`mintCanaries`) on a trusted machine. Put each value in its place, and store only `canaries` (the sha256
   list) in your app config.
3. Keep planted values where a reader *would* find them, but where nothing of yours ever *uses* them: no real code path
   may send a canary (it would answer `401` and, in block mode, block that source).
4. Do not plant the same value twice. To re-plant one place, mint a new value for it and replace its config entry.
5. Check one hit per place, by hand, before relying on it. Present each value once from a test machine and see that the
   event names the right location.

## Conformance

`conformance/canary-location-cases.json` is written by `node scripts/gen-canary-location-cases.mjs` (check only:
`--check`) from `client.js`, `guard.js` and `avad.js`. It covers:

- **config:** each case is built or refused at config time (unknown, wrong-case, empty and non-string locations, one
  value with two locations);
- **hits:** a hit per location through the real guard in block mode, with its `inspect` result, answer, event and AVAD
  event. It also covers `x-api-key` and HTTP Basic carriers, no location (output identical to before), a mixed config,
  a decoy route (never located) and a near miss (no hit);
- **mapper:** `toAvad` alone (placement on a listed canary location; dropped for an unknown, hostile or non-string
  location, and for a route or honey event).

The file carries `requires: ["canaryLocation"]`, which each port's replay checks against the capabilities it advertises; every port advertises it and replays the one shared file (the JS replay, the source of truth, does not read it; `ports` is a label no harness reads). `test/canary-location.test.js` replays it, and `npm test`
runs the `--check`.

## Ports

Every port takes the optional location (refused at config time against the same list), copies it to the event and to
`decoy.placement`, mints with the same rules (CSPRNG, rejection sampling, prefix required, the same vendor-shape
refusals; the value is never stored), and replays `conformance/canary-location-cases.json`:

| Port | Event field | Mint helper | Replay |
|---|---|---|---|
| JavaScript | `decoyLocation` | `mintCanaries(locations, { prefix })` | `test/canary-location.test.js` |
| Python | `decoyLocation` (event dict) | `mint_canaries(locations, prefix=...)` | `python/tests/test_canary_location.py` |
| Go | `DecoyLocation` | `MintCanaries` | `go/canary_location_test.go` |
| Rust | `decoy_location` | `mint_canaries(&[..], &MintOptions)` (feature `mint`) | `rust/tests/canary_location.rs` |
| PHP | `decoyLocation` | `DecoyGuard::mintCanaries` | `php/tests/CanaryLocationTest.php` |
| Ruby | `decoyLocation` | `XDefend.mint_canaries` | `ruby/test/test_canary_location.rb` |
| Java/Kotlin | `decoyLocation` | `DecoyGuard.mintCanaries` | `jvm/src/test/java/com/xtarwall/xdefend/CanaryLocationTest.java` |
| .NET | `DecoyLocation` | `DecoyGuard.MintCanaries` | `dotnet/tests/Xtarwall.XDefend.Tests/CanaryLocationTests.cs` |

Typed ports (Go, Rust, Java, .NET) cannot even build a config holding a non-string location; the replay counts "does not
decode or construct" as refused. `cases.json` and `avad-cases.json` are unchanged (a location never changes a decision).

API note for the next release: Go's `Canary` and Rust's `Canary`, `DecoyHit` and `Event` gained a field, so an unkeyed
Go literal (`Canary{"id", h}`) or an exhaustive Rust struct literal no longer compiles (use keyed fields /
`..Default::default()`).

## Choosing a prefix

`prefix` is required and has no default: a default shape would be public, so a careful thief could skip every value that
has it. Pick a prefix your own services would plausibly use (`acme_svc_`, `intk_`, `billing_`). Real vendor key shapes
(`sk_live_`, `AKIA`, `ghp_`, `xoxb-`, `sk-ant-` and similar) are refused: a canary must never trip a provider's secret
scanner or push protection, and a thief would try a vendor-shaped key at the vendor, not at your app.
