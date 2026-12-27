# frozen_string_literal: true

# Latency micro-bench for the Ruby guard: the per-request cost of guard.decide(info), the one call the Rack middleware
# (and so Rails and Sinatra) makes per request. Not part of the gem (it lives outside ruby/). From the repo root:
#
#   ruby bench/latency/rb_bench.rb [--passes 50] [--warmup 10] [--out bench/latency/results-ruby.json]
#
# Method: the same as bench/latency/js.mjs (read its header) and docs/LATENCY.md: the conformance corpus in file order,
# ONE long-lived guard (block, contain on, hints off, no reporter, other options default), the conformance decoys
# (block_seconds 0), an injected clock (+60,000 ms per call), validation before and after timing, warm-up, then N passes
# timing each request with the guard and then with a no-op of the same shape (the "guard off" baseline: the same
# info.dup, the same timer). Each request is the case's parsed JSON hash, as ruby/test/test_conformance.rb passes it.
# Microseconds, rounded UP.
$LOAD_PATH.unshift(File.expand_path("../../ruby/lib", __dir__))
require "json"
require "digest"
require "etc"
require "rbconfig"
require "time"
require "xdefend"

opts = { passes: 50, warmup: 10, out: File.expand_path("results-ruby.json", __dir__) }
ARGV.each_slice(2) { |k, v| opts[k.sub(/\A--/, "").to_sym] = v }
PASSES = Integer(opts[:passes])
WARMUP = Integer(opts[:warmup])
ROOT = File.expand_path("../..", __dir__)
# CLOCK_MONOTONIC is whole microseconds on macOS; CLOCK_MONOTONIC_RAW there (mach_absolute_time) is nanoseconds
CLK_NAME = RUBY_PLATFORM.include?("darwin") && Process.const_defined?(:CLOCK_MONOTONIC_RAW) ? "CLOCK_MONOTONIC_RAW" : "CLOCK_MONOTONIC"
CLK = Process.const_get(CLK_NAME)

raw = File.binread(File.join(ROOT, "conformance", "cases.json"))
cases = JSON.parse(raw.dup.force_encoding("UTF-8"), max_nesting: false)
d = cases["decoys"]
decoys = XDefend.decoys(routes: d["routes"], canaries: d["canaries"].map { |c| { "decoyId" => c["decoyId"], "sha256" => c["sha256"] } },
                        records: d["records"], block_seconds: 0)
clock = [1_700_000_000_000.0]
guard = XDefend.create(mode: "block", contain: true, hints: false, decoys: decoys, now: -> { clock[0] += 60_000.0 })

reqs = cases["requests"].map do |c|
  w = c["block"]
  cls = w["rule"] ? "attack" : (w["respond"] ? "decoy" : "benign")
  [c["request"], w, cls, c["id"]]
end
n = reqs.length

same = lambda do |dec, w|
  return false unless dec["rule"] == w["rule"]
  dr = dec["respond"]
  wr = w["respond"]
  return dr.nil? && wr.nil? if dr.nil? || wr.nil?
  dr["status"] == wr["status"] && dr["text"] == wr["text"]
end

validate = lambda do |wh|
  bad = []
  reqs.each do |info, w, _cls, id|
    dec = guard.decide(info.dup)
    bad << "#{id}: got #{dec.inspect} want #{w.inspect}" unless same.call(dec, w)
  end
  return if bad.empty?

  warn "validation failed #{wh} timing (#{bad.length}):\n#{bad.first(20).join("\n")}"
  exit 1
end

PASS = { "respond" => nil, "rule" => nil }.freeze
off = ->(_info) { PASS }

loadavg = lambda do
  if File.readable?("/proc/loadavg")
    File.read("/proc/loadavg").split[0, 3].map { |x| x.to_f.round(2) }
  else
    `sysctl -n vm.loadavg`.scan(/[\d.]+/).first(3).map { |x| x.to_f.round(2) }
  end
rescue StandardError
  nil
end

load0 = loadavg.call
validate.call("before")
g_arr = Array.new(n * PASSES, 0.0)
b_arr = Array.new(n * PASSES, 0.0)
(WARMUP + PASSES).times do |p|
  k0 = (p - WARMUP) * n
  timed = p >= WARMUP
  n.times do |i|
    info = reqs[i][0]
    t0 = Process.clock_gettime(CLK, :nanosecond)
    guard.decide(info.dup)
    t1 = Process.clock_gettime(CLK, :nanosecond)
    g_arr[k0 + i] = (t1 - t0) / 1000.0 if timed
  end
  n.times do |i|
    info = reqs[i][0]
    t0 = Process.clock_gettime(CLK, :nanosecond)
    off.call(info.dup)
    t1 = Process.clock_gettime(CLK, :nanosecond)
    b_arr[k0 + i] = (t1 - t0) / 1000.0 if timed
  end
end
validate.call("after")
load1 = loadavg.call

up = ->(x) { (x * 10).ceil / 10.0 }
stats = lambda do |arr|
  s = arr.sort
  pct = ->(q) { s[[0, (q * s.length).ceil - 1].max] }
  { "n" => s.length, "p50" => pct.(0.5), "p95" => pct.(0.95), "p99" => pct.(0.99), "max" => s[-1], "mean" => s.sum / s.length }
end
rounded = ->(st) { st.to_h { |k, v| [k, k == "n" ? v : up.(v)] } }
keys = %w[p50 p95 p99 max mean]

results = {}
%w[all benign attack decoy].each do |cls|
  idx = (0...n).select { |i| cls == "all" || reqs[i][2] == cls }
  gs = []
  bs = []
  PASSES.times { |p| idx.each { |i| gs << g_arr[p * n + i]; bs << b_arr[p * n + i] } }
  g = stats.(gs)
  b = stats.(bs)
  results[cls] = { "guard" => rounded.(g), "baseline" => rounded.(b), "added" => keys.to_h { |k| [k, up.(g[k] - b[k])] } }
end

cpu = if RUBY_PLATFORM.include?("darwin")
        `sysctl -n machdep.cpu.brand_string`.strip
      elsif File.readable?("/proc/cpuinfo")
        File.read("/proc/cpuinfo")[/^model name\s*:\s*(.+)$/, 1].to_s.strip
      end
yjit = defined?(RubyVM::YJIT) && RubyVM::YJIT.enabled? ? "YJIT on" : "YJIT off"
out = {
  "format" => "xdefend-latency", "formatVersion" => 1, "runtime" => "ruby",
  "runtimeVersion" => "#{RUBY_ENGINE} #{RUBY_VERSION} (#{yjit})", "guardVersion" => XDefend::VERSION,
  "call" => "guard.decide(info)",
  "where" => ENV["GITHUB_ACTIONS"] ? "GitHub-hosted runner (#{ENV['RUNNER_OS']}, #{ENV['RUNNER_ARCH']})" : "local machine",
  "generatedAt" => Time.now.utc.iso8601(3),
  "machine" => { "os" => "#{RbConfig::CONFIG['host_os']} #{Etc.uname[:release]}", "arch" => Etc.uname[:machine], "cpu" => cpu.to_s.empty? ? "unknown" : cpu,
                 "cores" => Etc.nprocessors },
  "loadAverage" => { "before" => load0, "after" => load1 },
  "corpus" => { "file" => "conformance/cases.json", "sha256" => Digest::SHA256.hexdigest(raw), "requests" => n,
                "classes" => %w[benign attack decoy].to_h { |c| [c, reqs.count { |r| r[2] == c }] } },
  "options" => { "mode" => "block", "contain" => true, "hints" => false, "reporter" => "none (console off)", "decoys" => "conformance decoys, block_seconds 0",
                 "clock" => "injected, +60000 ms per decide call", "other" => "defaults" },
  "method" => { "warmupPasses" => WARMUP, "timedPasses" => PASSES, "timedCallsPerSide" => n * PASSES,
                "timer" => "Process.clock_gettime(Process::#{CLK_NAME}, :nanosecond)", "percentile" => "nearest rank",
                "rounding" => "up to 0.1 us", "added" => "guard minus baseline at each percentile" },
  "validation" => { "checked" => n * 2, "mismatches" => 0 },
  "unit" => "microseconds",
  "results" => results,
  "requestsPerSecondOneCore" => (1e6 / stats.(g_arr)["mean"]).floor
}
File.write(opts[:out], JSON.pretty_generate(out, indent: " ") + "\n")
r = results
puts "ruby: all p50 +#{r['all']['added']['p50']} us, p99 +#{r['all']['added']['p99']} us | benign p50 +#{r['benign']['added']['p50']} us, " \
     "p99 +#{r['benign']['added']['p99']} us | #{out['requestsPerSecondOneCore']} req/s one core | load #{load0&.first} -> #{load1&.first} | #{opts[:out]}"
