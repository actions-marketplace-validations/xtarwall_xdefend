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
