# Latency: what the in-app guard adds to a request

These are measured numbers. Each row is the cost the guard **adds** to one request: one `decide` call, the same call the
framework middleware makes, minus a guard-off baseline. All eight runtimes are measured:

- **JavaScript, Python, Go, Rust, PHP and Ruby** on one machine, an Apple M5 (the first table);
- **Java/Kotlin (JVM) and .NET** on a GitHub-hosted runner, because the M5 has no JVM or .NET toolchain (the second
  table). The runner is a slower machine: on it, the same JavaScript and Python benches run about 3 times slower than on
  the M5. So **do not compare a runner row with an M5 row**; the third table puts all eight on the runner, side by side.

## The figures on one machine (27 Dec 2026, Apple M5, one core)

These are microseconds (µs), and every value is rounded **up**. The p50, p95, p99 and max columns are each the guard's
percentile minus the baseline's percentile.

| Runtime | Traffic | Calls | p50 | p95 | p99 | max | req/s on one core (all) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Go** (1.27) | all (corpus mix) | 20450 | 7.5 | 50.3 | 2600.9 | 5158.5 | 14609 |
|  | benign | 8000 | 8.6 | 46.5 | 2665.3 | 5158.6 |  |
|  | attack | 11950 | 7.0 | 81.2 | 1538.4 | 3884.0 |  |
|  | decoy hit | 500 | 1.8 | 3.5 | 4.4 | 39.8 |  |
| **JavaScript** (Node 24) | all (corpus mix) | 20450 | 5.0 | 20.6 | 99.9 | 1244.3 | 98575 |
|  | benign | 8000 | 4.5 | 18.4 | 112.3 | 736.2 |  |
|  | attack | 11950 | 5.4 | 22.4 | 87.3 | 1244.3 |  |
|  | decoy hit | 500 | 2.5 | 25.1 | 44.9 | 99.8 |  |
| **PHP** (8.5, opcache off, one long-lived guard) | all (corpus mix) | 20450 | 10.5 | 26.9 | 470.4 | 1784.8 | 34786 |
|  | benign | 8000 | 10.0 | 31.1 | 583.5 | 892.7 |  |
|  | attack | 11950 | 11.0 | 27.2 | 424.7 | 1785.0 |  |
|  | decoy hit | 500 | 4.5 | 7.7 | 8.1 | 9.0 |  |
| **Python** (CPython 3.14) | all (corpus mix) | 20450 | 17.7 | 70.8 | 2165.6 | 7447.0 | 11942 |
|  | benign | 8000 | 16.9 | 72.2 | 2559.4 | 7456.0 |  |
|  | attack | 11950 | 18.9 | 71.9 | 1072.8 | 4413.2 |  |
|  | decoy hit | 500 | 6.0 | 15.1 | 17.7 | 28.5 |  |
| **Ruby** (4.0, YJIT off) | all (corpus mix) | 20450 | 24.5 | 108.5 | 1543.4 | 6393.9 | 11924 |
|  | benign | 8000 | 23.8 | 109.9 | 1705.5 | 4541.3 |  |
|  | attack | 11950 | 25.8 | 113.8 | 923.0 | 6393.9 |  |
|  | decoy hit | 500 | 7.8 | 19.6 | 37.2 | 52.3 |  |
| **Rust** (release build) | all (corpus mix) | 20450 | 3.1 | 23.0 | 119.2 | 295.8 | 136907 |
|  | benign | 8000 | 2.7 | 7.1 | 150.2 | 234.3 |  |
|  | attack | 11950 | 3.5 | 32.2 | 90.9 | 295.8 |  |
|  | decoy hit | 500 | 1.5 | 4.0 | 4.5 | 8.3 |  |

## Java/Kotlin and .NET (27 Dec 2026, GitHub-hosted runner, one core)

These two rows come from the **Latency bench** workflow's artifact (run 52068264464), not from the M5. The runner was an
Intel Xeon Platinum 8573C with 4 cores, Ubuntu, load average about 1.8 to 2.0. They are GitHub-runner figures.

| Runtime | Traffic | Calls | p50 | p95 | p99 | max | req/s on one core (all) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **.NET** (10.0, Release, workstation GC) | all (corpus mix) | 20450 | 21.5 | 100.4 | 1317.8 | 34268.5 | 15115 |
|  | benign | 8000 | 20.2 | 89.6 | 1532.9 | 34268.5 |  |
|  | attack | 11950 | 22.7 | 136.4 | 1184.4 | 8298.8 |  |
|  | decoy hit | 500 | 9.5 | 48.9 | 60.4 | 101.5 |  |
| **Java/Kotlin** (JVM, Temurin 21) | all (corpus mix) | 20450 | 32.7 | 163.7 | 3960.8 | 16928.9 | 5757 |
|  | benign | 8000 | 35.8 | 128.1 | 7123.2 | 16928.9 |  |
|  | attack | 11950 | 30.4 | 613.3 | 3621.3 | 7922.9 |  |
|  | decoy hit | 500 | 15.4 | 58.2 | 100.3 | 117.9 |  |

The .NET max (34.3 ms) and the JVM max (16.9 ms) are single calls. A garbage-collection pause or a JIT compile that lands
inside one timed call counts in full; nothing is filtered out.

### All eight on the same runner (the same workflow run)

Use this table to compare runtimes with each other. Every runtime ran in the same job on the same runner. Only the
all-mix row is shown; the full rows are in `bench/latency/runner/` (`node bench/latency/table.mjs bench/latency/runner`).

| Runtime (runner versions) | p50 | p95 | p99 | max | req/s on one core |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust (1.100, release) | 5.7 | 36.0 | 301.8 | 529.6 | 69157 |
| JavaScript (Node 24) | 14.6 | 77.7 | 266.8 | 4240.5 | 31934 |
| Go (1.27) | 17.4 | 114.1 | 5817.3 | 8548.3 | 6787 |
| .NET (10.0) | 21.5 | 100.4 | 1317.8 | 34268.5 | 15115 |
| Java/Kotlin (Temurin 21) | 32.7 | 163.7 | 3960.8 | 16928.9 | 5757 |
| Python (CPython 3.14) | 51.9 | 161.2 | 3218.7 | 13382.5 | 5779 |
| Ruby (3.3, YJIT off) | 68.4 | 395.5 | 3081.8 | 25272.9 | 5006 |
| PHP (8.5.4, opcache off) | 100.1 | 225.1 | 6986.8 | 19470.5 | 2958 |

PHP is about 10 times slower on the runner than on the M5, while the others are about 3 times slower. We have not found
out why. Both figures are kept as measured.

## PHP under PHP-FPM, mod_php or CGI: add the per-request build

The PHP row above is **one long-lived guard**. That is how a PHP worker server runs: RoadRunner, FrankenPHP worker mode,
Swoole or ReactPHP. PHP-FPM, mod_php and CGI do not keep it. They build the guard again for every request, and they load
the rules again too, because static state does not survive a request, with or without opcache. For those servers, add
these M5 figures to the decide figure. They are in `results-php.json` under `perRequestGuard`:

| Per-request cost (M5, PHP 8.5) | p50 | p99 | Runs |
| --- | ---: | ---: | ---: |
| Build the decoy guard and the guard (rules already loaded) | 2.9 | 3.7 | 409 |
| Load the rules: read `rules.json`, parse it, compile its patterns | 157.8 | 191.7 | 200 |
| A fresh `php` process: autoloader, rules, both guards and one benign decide, with opcache **off** | 3875.9 | 4344.3 | 30 |

So a PHP-FPM request with opcache on pays about **170 µs at p50** (about 158 rules + 3 build + 10.5 decide), not 10.5 µs.
Without opcache, it is closer to the fresh-process figure of about 4 ms. On the runner, the build was 31.3 µs at p50 and
the fresh process 10.6 ms. The rules-load step was added after that run, so the runner has no figure for it.

The full rows for every runtime are in the result files, together with the machine, the runtime versions, the load
average before and after the run, and the corpus hash. They are `bench/latency/results-javascript.json`,
`results-python.json`, `results-go.json`, `results-rust.json`, `results-php.json`, `results-ruby.json` (all M5),
`results-jvm.json` and `results-dotnet.json` (runner). `bench/latency/runner/` holds all eight from the runner. To print the table from them, run
`node bench/latency/table.mjs`.

### How to read it

- **p50 is the typical request:** 3 to 25 µs on the M5, depending on the runtime (Rust 3.1, Ruby 24.5). On the slower
  runner it is 21.5 µs for .NET and 32.7 µs for the JVM.
- **p99 and max come from a few heavy requests that the corpus includes on purpose.** About 12 of the 409 requests carry
  a 4 to 8 KB bearer token or a body of 6 to 108 KB (cases r0185, r0195, r0153, r0157, r0293 to r0295, r0356 and
  r0096 to r0099). These requests take 0.6 to 6.7 ms each in Python and the same order in Go. Without them, the tail
  sits near the p95 column. Your own p99 depends on how many requests like these your app receives.
- **The corpus is 58% attacks, and real traffic is not.** The benign row is closer to what an ordinary app sees, but it
  is not quoted on its own. The headline figure is always the all-mix row.
- **Requests per second on one core** is `1e6 / mean guard µs`, rounded down. It counts the guard alone on one thread,
  with no framework and no network.

## The method

These rules apply to every runtime. Each harness file states them again in its header.

- **Call.** The bench times `decide` itself:
  - JavaScript: `await guard.decide(info)`;
  - Python: `guard.decide(info)`;
  - Go: `g.Decide(info)`;
  - Rust: `guard.decide(&info)`;
  - PHP: `$guard->decide($info)`;
  - Ruby: `guard.decide(info)`;
  - Java/Kotlin: `XDefend.decide(info)`;
  - .NET: `XDefend.Decide(info)`.

  This is the call the Express, Worker, WSGI/ASGI, net/http, tower, actix, PSR-15/Symfony/Laravel, Rack, servlet and
  ASP.NET Core adapters make for each request. On the JVM and .NET a fresh `Info` object is built for every call on both
  sides, before the timer starts, so the guard never sees a request object it has already looked at.
- **Corpus.** Every request case in `conformance/cases.json` (409 cases, sha256 recorded with each result):
  - 160 benign requests;
  - 239 requests that match a rule;
  - 10 decoy hits.

  The cases are replayed in file order. This file is the contract every port already passes. Bodies are passed as each
  port's conformance test passes them: already-parsed JSON or text.
- **Guard.** One long-lived guard, as an app has:
  - mode `block`;
  - `contain: true`;
  - hints off;
  - **no console reporter** (console off);
  - every other option at its default (rate limit on, block 600 s, body inspection on, 16 KB body cap);
  - the decoys from the conformance file.
- **Clock.** The guard's clock is injected and moves forward 60 s per call. The corpus reuses about 250 source IPs, so
  a source comes back only after about 4 hours of guard time. That is past the default block (600 s) and the rate-limit
  window (10 matches in 60 s). Without this, the second pass would time the cheap "source already held" 403/429
  short-cut instead of the real checks.
- **Validation.** Before and after the timed passes, every decision must equal the case's `block` answer in the
  conformance file. Otherwise the bench exits 1 and writes nothing.
- **Timing.** The bench runs 10 warm-up passes, then 50 timed passes. Each pass times every request with the guard, then
  every request with a no-op of the same shape: the same copy of the request object, the same await in JavaScript, the
  same timer. That second set is the guard-off baseline.
- **Timers:**
  - `process.hrtime.bigint()` in JavaScript;
  - `time.perf_counter_ns()` in Python;
  - the monotonic `time.Now()` in Go;
  - `std::time::Instant` in Rust;
  - `hrtime(true)` in PHP;
  - `Process.clock_gettime` in Ruby (`CLOCK_MONOTONIC_RAW` on macOS, where `CLOCK_MONOTONIC` has only whole
    microseconds; `CLOCK_MONOTONIC` elsewhere);
  - `System.nanoTime()` on the JVM;
  - `Stopwatch.GetTimestamp()` in .NET.

  Go runs with `GOMAXPROCS(1)`.
- **Statistics.** Percentiles are nearest-rank. Every figure is rounded **up** to 0.1 µs. "Added" is guard minus
  baseline at each percentile. That is a per-percentile difference, not the distribution of the difference.

### What it does not include

- **Network time and the framework's own work** (routing, header parsing, reading the body). Only the guard's decision is
  measured.
- **The console reporter.** It is off here. With it on, reports go out asynchronously, outside the request path, and that
  async send is not measured.
- **Opt-in features left at their defaults (off):**
  - the response tripwire, which scans the response body;
  - the identity deny-list, which can await your `identityOf`;
  - slam;
  - contain hooks and the tarpit. Contain is on, but no hooks or tarpit are configured, so it adds nothing here. The
    tarpit's wait, when you turn it on, is a deliberate delay for attackers only.
- **A fully warmed JIT.** The JVM and .NET get the same 10 warm-up passes (4,090 calls) as every other runtime. Their JIT
  may still be compiling during the first timed passes, which makes their figures higher, not lower. Ruby ran with YJIT
  off and PHP with opcache off (their defaults for the command line).
- **Memory-pressure effects of a large source table.** The corpus uses about 250 sources. The tables are bounded at
  50,000 sources: see "Bounded tables" in the README.

### Load on the machine

The Mac was busy with other work. The load average was about 2.2 to 3.6 on 10 cores during these runs (PHP 2.2 to 2.3,
Ruby 3.0), and is recorded
in each result file. The card's rule was to wait and retry once if it was above 8. It never was.

## Re-run it

Each harness is one command from the repo root. Each writes `bench/latency/results-<runtime>.json` and prints a summary.
None of them is part of a published package.

```sh
node bench/latency/js.mjs                                  # JavaScript (Node 20+)
python3 bench/latency/py_bench.py                          # Python 3.9+ (no install: imports python/xdefend)
(cd bench/latency/go && go run .)                          # Go 1.21+
(cd bench/latency/rust && cargo run --release)             # Rust 1.80+
php bench/latency/php_bench.php                            # PHP 8.2+ (no Composer: php/src/autoload.php)
ruby bench/latency/rb_bench.rb                             # Ruby 3.1+ (no gem install: ruby/lib)
dotnet run -c Release --project bench/latency/dotnet       # .NET 10 SDK (the guard project also needs the .NET 11 SDK)
# JVM (Java 17+): compile jvm/, then the one bench file against its classes and re2j:
(cd jvm && mvn -q -DskipTests compile && mvn -q dependency:build-classpath -Dmdep.includeScope=runtime -Dmdep.outputFile=/tmp/xd-cp.txt)
javac -d /tmp/xd-bench -cp "jvm/target/classes:$(cat /tmp/xd-cp.txt)" bench/latency/jvm/com/xtarwall/xdefend/LatencyBench.java
java -cp "/tmp/xd-bench:jvm/target/classes:$(cat /tmp/xd-cp.txt)" com.xtarwall.xdefend.LatencyBench
node bench/latency/table.mjs                               # print the table
```

`--passes N` and `--warmup N` (Go: `-passes`, `-warmup`) change the run length. `--out FILE` writes somewhere else.

The **Latency bench** GitHub workflow (`.github/workflows/latency-bench.yml`) runs all eight on every push to main and
on pull requests, and uploads the JSON files as an artifact. It never fails on the numbers, because shared runners are
noisy: treat its figures as a trend, not as the published table.
