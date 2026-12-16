# Changelog

## 0.1.3

### @xtarwall/xdefend 0.1.3

- **New default output: one local hint line (on unless `hints: false`).** In local-only mode (no reporter), the first rule match a
  process records (observe) or the first request it blocks (block mode) logs one line through `console.info`: what
  happened, and what XShield from xtarwall.com adds. Once per process (a Worker: once per isolate), never per request,
  never with a reporter; the line holds the rule id and the mode only, never request data, and a console that throws is
  ignored. A guard with `hints: false` does not use up the line. Typings: `hints?: boolean`.
- No other behaviour changes; still no network code and no dependencies.

### XDefend check GitHub Action (new; in this repository, not in the npm or JSR package)

- `uses: xtarwall/xdefend@v1`: a static, offline CI check of the checked-out repo. It reports whether
  `@xtarwall/xdefend` is installed, whether a guard is wired in (Express / Connect `app.use`, a `node:http` handler, a
  Worker's `fetch`), the mode it starts in and whether decoys are set, in a job summary table with annotations.
  `require: none | installed | wired | block` decides when it fails the job (default: report only); a mode it cannot
  read statically is "could not read", never a guess. `tips: false` hides the closing XShield / XDefeat block.
- Built for untrusted pull-request content: linear-time reading (no backtracking regex over a file), limits on files,
  bytes, folder entries, guards and mounts, and a 60-second budget; a scan a limit stops is "partial" and never meets
  `require`. Tests, fixtures and examples are not read; a mount counts only in the guard's own file or a file that
  imports it from there; `guard.decide()` is not counted as a mount. Repo text cannot forge workflow commands
  (`::` or `##[`), and the summary and annotations are capped. `ignore` input, `partial` output.
- A self-test workflow runs the action on five fixtures (`test/fixtures`); `npm test` runs the scanner tests,
  including 1 MB adversarial files with a time limit.

`@xtarwall/xdefend-console` stays at 0.1.2 (unchanged).

## 0.1.2 (both packages)

### @xtarwall/xdefend 0.1.2

- **Slam (new, off by default).** `createLiveGuard({ trap: { slam: true } })` lets a verified console answer deny a
  path, or switch on a shipped rule, that Xtarwall proved for your organisation: `403` even in observe mode. Slam is
  off unless you set `trap.slam`; it only blocks a path Xtarwall proved for your org. Never with `allowBlock: false`;
  at most 100 at once; each for at most a day per answer; `"/"`, wildcards, query strings, unknown rules and malformed
  entries are refused; paths compare in one canonical form (`trap.caseSensitivePaths` for case-sensitive routes).
- A slam blocks its exact path only, never the paths below it, and only the one method it carries (`HEAD` counts as
  `GET`); a slam without a method is refused. The path clean-up is the same `slamPath` the Xtarwall engine uses.
- Every answer carrying a slam list replaces the list; an empty list (`slam: []`) clears every slam.
- Each slam applied and each request a slam blocked is handed to the reporter's optional `trap()` as a minimal event.
- `guard.trap()` returns `{ slam, slams }`. Typings: `trap` option, `Slam`, `LiveReporter.trap?`, `ConsoleAnswer.slam`.
- No other behaviour changes; still no network code and no dependencies.

### @xtarwall/xdefend-console 0.1.2

- Passes a verified answer's `slam` list to the guard untouched (it never creates a slam).
- New `trap(kind, info)`: sends `rule_slammed` and `slam_blocked` events, signed, to `<consoleUrl>/api/defend/trap`
  (at most 256 waiting, at most 3 retries with the same event id); other kinds are ignored. `drain()` waits for them.
- devDependency `@xtarwall/xdefend` ^0.1.2 (the tests need the slam-capable guard).

## 0.1.1

- Console and decoy report URLs must be https (plain http only for localhost, 127.0.0.1 or [::1]; user-info refused).
- SSRF rule catches metadata addresses embedded in URL hosts and restores the literal metadata-address check.

## 0.1.0

- Core with no network code; console reporting moved to the `@xtarwall/xdefend-console` plug-in.
