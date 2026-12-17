# Fixtures for the XDefend check Action

Small apps the Action reads in `.github/workflows/xdefend-check-self-test.yml` and `test/action-check.test.js`. They are
never installed or run (their dependencies are not in this repo), and they are not part of the npm or JSR package.

| Fixture | What it is | installed | wired | mode | decoys |
|---|---|---|---|---|---|
| `wired-block` | Express, `app.use(guard.express())`, `mode: "block"`, decoy routes and canaries | yes | yes | block | yes |
| `wired-observe` | Cloudflare Worker, `guard.worker(handler)`, no mode (observe), devDependencies only | dev | yes | observe | no |
| `wired-dynamic` | node:http, an aliased import, mode from an environment variable, a console reporter | yes | yes | unknown | no |
| `not-wired` | installed, but no guard is created | yes | no | none | no |
| `not-installed` | a plain Express app | no | no | none | no |

Other languages (read by `action/langs.js`; same four states, and `python`, `go`, `java` (Maven) and `gradle` (Kotlin)
prefixes): `<lang>-wired-block` = installed yes, wired yes, mode block; `<lang>-wired-observe` = yes, yes, observe;
`<lang>-not-wired` = yes, no, none; `<lang>-not-installed` = no, no, none. Decoys are "no" for all of them. The Java fixtures register the filter with a `FilterRegistrationBean`, the Kotlin ones with a Spring `@Bean` (a filter
that is only constructed is "unclear").

| Fixture | What it is | installed | wired | mode | decoys |
|---|---|---|---|---|---|
| `php-manifest-only` | `xtarwall/xdefend` in composer.json | yes | unclear (wiring not checked yet) | none | unknown |
| `ruby-manifest-only` | gem `xdefend` in a Gemfile | yes | unclear | none | unknown |
| `dotnet-manifest-only` | `Xtarwall.XDefend` in a .csproj | yes | unclear | none | unknown |
| `rust-manifest-only` | crate `xdefend` in Cargo.toml | yes | unclear | none | unknown |
