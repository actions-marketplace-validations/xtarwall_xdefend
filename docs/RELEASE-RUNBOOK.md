# Release runbook

How an XDefend release goes out, and in which order. One rule decides the order everywhere: **in every ecosystem, publish
the core package first and its console plug-in second.** A console names a minimum core version, so a console published
first cannot be installed (its dependency does not resolve yet).

Every version bump lands on `main` through a pull request before anything is tagged or published.

## 1. Before tagging

1. The pull request that bumps the versions is merged and CI on `main` is green.
2. `CHANGELOG.md`: rename `## Unreleased` to `## X.Y.Z (date)` and start a new empty `## Unreleased` above it.
3. The core version is the same in `package.json`, `jsr.json`, `python/pyproject.toml`, `ruby/lib/xdefend/version.rb`,
   `jvm/pom.xml`, `dotnet/src/Xtarwall.XDefend/Xtarwall.XDefend.csproj` and the PHP package. The Rust crates have their
   own version line (section 3).
4. Every console's minimum core version (table below) is met by the core version being released.

Pushing a `vX.Y.Z` tag starts two workflows: `php-split` (copies `php/` into `xtarwall/xdefend-php`, which Packagist reads)
and `release-front-image` (builds and pushes the front-door image). Tag only after step 1 is done.

## 2. Publish order

Publish each line in order: the core, wait until the registry serves it, then the console.

| Ecosystem | 1. Core | 2. Console | The console's minimum core (where it is set) |
|---|---|---|---|
| npm / JSR | `@xtarwall/xdefend` | `@xtarwall/xdefend-console` | peer `^0.1.2` (`console/package.json`) |
| PyPI | `xdefend` | `xdefend-console` | `xdefend>=0.1.10` (`python/console/pyproject.toml`) |
| RubyGems | `xdefend` | `xdefend-console` | `>= 0.1.13` (`CORE_REQUIREMENT`, `ruby/console/lib/xdefend/console/version.rb`) |
| Packagist | `xtarwall/xdefend` (via the `vX.Y.Z` tag and `php-split`) | `xtarwall/xdefend-console` | `>=0.1.13 <0.2` (`php/console/composer.json`) |
| Maven Central | `com.xtarwall:xdefend` | `com.xtarwall:xdefend-console` | `xdefend.version` 0.1.13 (`jvm/console/pom.xml`; CI fails when it is older than `jvm/pom.xml`) |
| NuGet | `Xtarwall.XDefend` | `Xtarwall.XDefend.Console` | `XDefendCoreMinVersion` 0.1.13; the console's ProjectReference packs the core's current `Version` as the dependency |
| crates.io | `xdefend` | `xdefend-console` | `xdefend = { version = "0.7.0" }` (`rust/console/Cargo.toml`): see section 3 |
| Go | `github.com/xtarwall/xdefend/go` | none: `go/console` is a package inside the same module | no ordering step |

The front-door image (`ghcr.io/xtarwall/xdefend-front`) is built from the tag by `release-front-image`; it has no console
step.

### Console plug-ins keep their own version line

Each console has its own version, which is not bumped along with the core. A console's first release is `0.1.0`:

- **Maven `com.xtarwall:xdefend-console`: its first release is `0.1.0`** (`jvm/console/pom.xml` `<version>`; 0.1.10 list
  item 19). It was briefly `0.1.9` (the core's number at the time). It must not be published under the core's number.
- PyPI, RubyGems, NuGet, crates.io and Packagist consoles also start at `0.1.0`. The npm console is already past it
  (`0.1.3`).
- A console that is already on its registry and changed since gets its own bump: in 0.1.13 (set for 0.1.12, which did not publish them) the npm console goes to
  `0.1.4` and the Maven console to `0.1.1` (registries refuse a second upload of a version). A console not yet on its
  registry keeps `0.1.0` for its first upload.

## 3. Rust crates (crates.io)

The Rust crates are versioned on their own: core `xdefend` 0.6.0 shipped with the 0.1.11 release, and 0.7.0 ships with
0.1.13 (it was set for 0.1.12 but not published then; steps 1 and 2 below were done in the 0.1.12 version bump).

**Publish order for the next Rust release (0.1.10 list items 10 and 53):**

1. Bump the core crate `rust/Cargo.toml` to **0.7.0**. That is the next minor. `## Unreleased` already holds Rust API
   breaks that a patch release cannot carry: the new pub fields on `HookStats` (`rearmed`, `alive`, `saturated`), the new
   `Trap::hook_timeout_ms` field, and `Event` becoming `#[non_exhaustive]`. Item 53 names 0.6.1 for `Sink::is_live`
   alone; 0.6.1 would be right only for a release without those breaks.
2. Once PR #115 (console reporters) is merged, the core also has `Sink::is_live`, and `xdefend-console` calls it.
   crates.io's `xdefend` 0.6.0 does not have it. So, **before** publishing the console crate, raise its dependency in
   `rust/console/Cargo.toml` from `version = "0.6.0"` to `version = "0.7.0"`. `"0.6.0"` means `^0.6.0`, which never
   accepts 0.7.0, and the console does not build against 0.6.0 (no `Sink::is_live`).
3. `cargo publish` the core `xdefend` 0.7.0 from `rust/`. Wait until crates.io serves it.
4. Then `cargo publish` `xdefend-console` from `rust/console/`.
5. Note it in the CHANGELOG release section: "Rust: core `xdefend` 0.7.0 (adds `Sink::is_live`; API breaks listed
   above); `xdefend-console` needs `xdefend` 0.7.0."

## 4. After publishing

- Check each registry page shows the new version, and that installing each console in an empty project pulls in the new
  core.
- Once the image tag `:<major>.<minor>` (for example `:0.1`) exists, the READMEs say to pin it instead of `:0`.
