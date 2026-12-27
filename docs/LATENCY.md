# Latency: what the in-app guard adds to a request

These are measured numbers. Each row is the cost the guard **adds** to one request: one `decide` call, the same call the
framework middleware makes, minus a guard-off baseline. Four runtimes were measured on one machine: JavaScript, Python,
Go and Rust. Java/Kotlin, .NET, PHP and Ruby are **not measured yet**, so this page gives no figure for them.

## The figures (27 Dec 2026, Apple M5, one core)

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
| **Python** (CPython 3.14) | all (corpus mix) | 20450 | 17.7 | 70.8 | 2165.6 | 7447.0 | 11942 |
|  | benign | 8000 | 16.9 | 72.2 | 2559.4 | 7456.0 |  |
|  | attack | 11950 | 18.9 | 71.9 | 1072.8 | 4413.2 |  |
|  | decoy hit | 500 | 6.0 | 15.1 | 17.7 | 28.5 |  |
| **Rust** (release build) | all (corpus mix) | 20450 | 3.1 | 23.0 | 119.2 | 295.8 | 136907 |
|  | benign | 8000 | 2.7 | 7.1 | 150.2 | 234.3 |  |
|  | attack | 11950 | 3.5 | 32.2 | 90.9 | 295.8 |  |
|  | decoy hit | 500 | 1.5 | 4.0 | 4.5 | 8.3 |  |

The full rows for every runtime are in the result files, together with the machine, the runtime versions, the load
average before and after the run, and the corpus hash. They are `bench/latency/results-javascript.json`,
`results-python.json`, `results-go.json` and `results-rust.json`. To print the table from them, run
`node bench/latency/table.mjs`.

### How to read it

- **p50 is the typical request:** 3 to 18 µs depending on the runtime.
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
  - Rust: `guard.decide(&info)`.

  This is the call the Express, Worker, WSGI/ASGI, net/http, tower and actix adapters make for each request.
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
  - `std::time::Instant` in Rust.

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
- **Memory-pressure effects of a large source table.** The corpus uses about 250 sources. The tables are bounded at
  50,000 sources: see "Bounded tables" in the README.

### Load on the machine

The Mac was busy with other work. The load average was about 2.3 to 3.6 on 10 cores during these runs, and is recorded
in each result file. The card's rule was to wait and retry once if it was above 8. It never was.

## Re-run it

Each harness is one command from the repo root. Each writes `bench/latency/results-<runtime>.json` and prints a summary.
None of them is part of a published package.

```sh
node bench/latency/js.mjs                                  # JavaScript (Node 20+)
python3 bench/latency/py_bench.py                          # Python 3.9+ (no install: imports python/xdefend)
(cd bench/latency/go && go run .)                          # Go 1.21+
(cd bench/latency/rust && cargo run --release)             # Rust 1.80+
node bench/latency/table.mjs                               # print the table
```

`--passes N` and `--warmup N` (Go: `-passes`, `-warmup`) change the run length. `--out FILE` writes somewhere else.

The **Latency bench** GitHub workflow (`.github/workflows/latency-bench.yml`) runs all four on every push to main and
on pull requests, and uploads the JSON files as an artifact. It never fails on the numbers, because shared runners are
noisy: treat its figures as a trend, not as the published table.
