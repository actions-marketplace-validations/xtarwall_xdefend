# frozen_string_literal: true

# Contain hooks and the bounded tarpit (opt-in, off by default), mirroring python/tests/test_contain.py: off by default;
# all three switches needed; each hook gets the right identity / key reference / component and nothing else; the
# browser gate on routes, honey reads and canaries; whole identities; dedupe and caps; independent hooks with a running
# limit per hook; a start failure cleaned up; the tarpit bounded, one wait per source key, none single-threaded.
require_relative "helper"

require "timeout"
require "stringio"

class TestContain < Minitest::Test
  CANARY = "sk_live_canary_0123456789"
  SAME = { "sec-fetch-site" => "same-origin", "sec-fetch-mode" => "cors", "sec-fetch-dest" => "empty" }.freeze
  WHO = { "x-user" => "u1", "x-session" => "s1" }.merge(SAME).freeze

  def decoys
    XDefend.decoys(routes: [{ "decoyId" => "d-route", "path" => "/admin/backup.zip" }],
                   canaries: [{ "decoyId" => "d-canary", "sha256" => XDefend::DecoyGuard.canary_sha256(CANARY) }],
                   records: [{ "decoyId" => "d-record", "ref" => "cust_9999" }])
  end

  def recorder
    calls = []
    lock = Mutex.new
    trap = {
      identify: ->(r) { { user_id: r["headers"]["x-user"], session_id: r["headers"]["x-session"] } },
      on_evict: ->(who, ctx) { lock.synchronize { calls << ["evict", who, ctx] } },
      on_rotate: ->(ref, ctx) { lock.synchronize { calls << ["rotate", ref, ctx] } },
      on_isolate: ->(comp, ctx) { lock.synchronize { calls << ["isolate", comp, ctx] } },
      keys: { "d-canary" => "stripe-live" },
      components: { "d-route" => "backups", "d-record" => "customers-api" },
      isolate_on_route: ["d-route"]
    }
    [calls, trap]
  end

  def req(ip, url = "/", headers = {})
    { "method" => "GET", "url" => url, "headers" => { "user-agent" => "t" }.merge(headers), "ip" => ip }
  end

  def guard(trap, errors = [], **o)
    XDefend.create(mode: :block, contain: true, decoys: decoys, trap: trap, hints: false, on_error: ->(e) { errors << e }, **o)
  end

  def kinds(calls)
    calls.map(&:first).sort
  end

  def test_off_by_default_and_needs_all_three_switches
    calls, trap = recorder
    errors = []
    [{ mode: :block }, { mode: :observe, contain: true }, { contain: true }, { mode: :block, contain: "yes" },
     { mode: :block, contain: true, allow_block: false }].each do |o|
      g = XDefend.create(decoys: decoys, trap: trap, hints: false, on_error: ->(e) { errors << e }, **o)
      d = g.decide(req("203.0.113.10", "/admin/backup.zip", WHO))
      assert_nil d["tarpit"]
      g.drain_contain
      assert_equal({ "on" => false, "tarpit" => nil, "hooks" => nil }, g.contain)
    end
    assert_empty calls
    assert(errors.any? { |e| e.message.include?("configured but off") })
    assert_raises(ArgumentError) { XDefend.create(trap: { on_evict: "x" }) }
    # trap slam: true is accepted (console slams, reporter.rb); with no reporter it never denies anything
    assert_equal({ "on" => true, "slams" => [] }, XDefend.create(trap: { slam: true }).slam)
  end

  def test_decoy_route_isolate_and_evict_with_a_frozen_minimal_ctx
    calls, trap = recorder
    g = guard(trap)
    d = g.decide(req("203.0.113.20", "/admin/backup.zip?x=1", WHO))
    assert_equal 404, d["respond"]["status"]
    g.drain_contain
    assert_equal %w[evict isolate], kinds(calls)
    ev = calls.find { |c| c[0] == "evict" }
    assert_equal({ "user_id" => "u1", "session_id" => "s1" }, ev[1])
    assert ev[1].frozen? && ev[2].frozen?
    assert_equal %w[at decoy_id method path reason source], ev[2].keys.sort
    assert_equal "/admin/backup.zip", ev[2]["path"]
    assert_equal "decoy_route", ev[2]["reason"]
  end

  def test_canary_rotates_never_the_value_and_honey_read
    calls, trap = recorder
    g = guard(trap)
    d = g.decide(req("203.0.113.21", "/api", { "authorization" => "Bearer #{CANARY}" }.merge(WHO)))
    assert_equal 401, d["respond"]["status"]
    assert_nil d["tarpit"], "a canary's 401 is never tarpitted"
    g.drain_contain
    assert_equal %w[evict rotate], kinds(calls)
    refute_includes calls.inspect, CANARY
    calls.clear
    assert_nil g.honey_read("not-a-record", req("203.0.113.22"))
    env = req("203.0.113.22", "/api/customers/cust_9999", WHO.merge("x-session" => "s2")) # s1 was just evicted (deduped)
    assert_equal({ "decoyId" => "d-record" }, g.honey_read("cust_9999", env, request: env))
    g.drain_contain
    assert_equal %w[evict isolate], kinds(calls)
  end

  def test_cross_site_route_honey_and_anonymous_curl_never_evict_or_isolate
    calls, trap = recorder
    g = guard(trap)
    cross = { "x-user" => "u1", "x-session" => "s1", "sec-fetch-site" => "cross-site", "sec-fetch-mode" => "navigate", "sec-fetch-dest" => "document" }
    g.decide(req("203.0.113.30", "/admin/backup.zip", cross))
    g.decide(req("203.0.113.31", "/admin/backup.zip", { "x-user" => "u1" })) # curl, no marks: still not a script
    g.decide(req("203.0.113.32", "/admin/backup.zip", SAME))                  # same-origin but no identity
    g.honey_read("cust_9999", req("203.0.113.33", "/", cross))
    g.drain_contain
    assert_empty calls
  end

  def test_item3_7_canary_browser_gate
    run = lambda do |headers, ip|
      calls, trap = recorder
      trap[:components]["d-canary"] = "payments"
      g = guard(trap)
      g.decide(req(ip, "/api", headers))
      g.drain_contain
      kinds(calls)
    end
    bearer = { "authorization" => "Bearer #{CANARY}", "x-user" => "u1", "x-session" => "s1" }
    basic = { "authorization" => "Basic #{["user:#{CANARY}"].pack("m0")}", "x-user" => "u1", "x-session" => "s1" }
    assert_equal ["rotate"], run.call(bearer.merge("sec-fetch-site" => "cross-site", "sec-fetch-mode" => "navigate"), "203.0.113.70")
    assert_equal ["rotate"], run.call(bearer.merge("origin" => "https://evil.example", "host" => "shop.example"), "203.0.113.71")
    assert_equal ["rotate"], run.call(bearer.merge("cookie" => "sid=1"), "203.0.113.72")
    assert_equal ["rotate"], run.call(basic, "203.0.113.73")
    assert_equal ["rotate"], run.call(bearer.merge("upgrade-insecure-requests" => "1"), "203.0.113.74")
    assert_equal ["rotate"], run.call(bearer.merge("referer" => "https://evil.example/x", "host" => "shop.example"), "203.0.113.75")
    assert_equal ["rotate"], run.call(bearer.merge("origin" => ""), "203.0.113.76")
    assert_equal %w[evict isolate rotate], run.call(bearer.merge("referer" => "https://shop.example/a", "host" => "shop.example"), "203.0.113.77")
    assert_equal %w[evict isolate rotate], run.call(bearer, "203.0.113.78")
    assert_equal %w[evict isolate rotate], run.call(basic.merge(SAME), "203.0.113.79")
    assert_equal({ "decoyId" => "d-canary", "kind" => "canary", "header" => "authorization", "scheme" => "basic", "basic" => true }, decoys.inspect_request(req("1.2.3.4", "/", basic)))
  end

  def test_item4_identities_whole_never_collide_and_over_long_refused
    calls, trap = recorder
    errors = []
    g = guard(trap, errors)
    a = "#{'s' * 300}-A"
    b = "#{'s' * 300}-B"
    [a, b].each_with_index { |s, i| g.decide(req("203.0.113.#{80 + i}", "/admin/backup.zip", SAME.merge("x-session" => s))) }
    [%w[a|b c], %w[a b|c]].each_with_index { |(s, u), i| g.decide(req("203.0.113.#{82 + i}", "/admin/backup.zip", SAME.merge("x-session" => s, "x-user" => u))) }
    g.decide(req("203.0.113.84", "/admin/backup.zip", SAME.merge("x-session" => "é" * 2049)))
    g.drain_contain
    evs = calls.select { |c| c[0] == "evict" }.map { |c| c[1]["session_id"] }
    assert_equal 4, evs.size
    assert_includes evs, a
    assert_includes evs, b
    assert(errors.any? { |e| e.message.include?("over 4096 bytes") })
    # the same key as the Python / Go / JS ports
    assert_equal "47081fb2cc33ee39d2e078a239ad730c78a0c4af2135ac3d2a27a0a35b05a406", XDefend::Contain.identity_key("s1", "u1")
    assert_equal 64, XDefend::Contain.identity_key(nil, "u").size
  end

  def test_dedupe_per_identity_and_a_per_minute_cap_per_hook
    calls, trap = recorder
    errors = []
    g = guard(trap.merge(max_per_minute: 3), errors)
    3.times { |i| g.decide(req("203.0.113.#{30 + i}", "/admin/backup.zip", SAME.merge("x-session" => "same"))) }
    g.drain_contain
    assert_equal 1, calls.count { |c| c[0] == "evict" }
    6.times { |i| g.decide(req("203.0.113.#{40 + i}", "/admin/backup.zip", SAME.merge("x-session" => "s#{i}"))) }
    g.drain_contain
    assert_equal 3, calls.count { |c| c[0] == "evict" }
    assert(errors.any? { |e| e.message.include?("evict cap") })
  end

  def test_a_canary_rotates_once_per_process_and_hook_errors_never_break_the_request
    errors = []
    n = 0
    g = guard({ on_rotate: ->(_r, _c) { n += 1; raise "boom" if n == 1 }, keys: { "d-canary" => "k" }, dedupe_seconds: 10 }, errors)
    d = g.decide(req("198.51.100.1", "/x", { "authorization" => "Bearer #{CANARY}" }))
    assert_equal 401, d["respond"]["status"]
    g.drain_contain
    assert_equal 1, g.contain["hooks"]["failed"]
    assert(errors.any? { |e| e.message == "boom" })
  end

  def test_item5_9_a_stalled_hook_never_holds_back_a_later_one_and_each_hook_has_its_own_limit
    errors = []
    release = Queue.new
    rotated = Queue.new
    trap = { identify: ->(r) { { session_id: r["headers"]["x-session"] } }, on_evict: ->(_w, _c) { release.pop },
             on_rotate: ->(k, _c) { rotated << k }, keys: { "d-canary" => "stripe-live" }, max_per_minute: 1000 }
    g = guard(trap, errors)
    257.times { |i| g.decide(req("203.0.#{113 + (i >> 8)}.#{i & 255}", "/admin/backup.zip", SAME.merge("x-session" => "s#{i}"))) }
    assert_equal 1, g.contain["hooks"]["failed"], "the 257th evict is not started while 256 still run"
    assert(errors.any? { |e| e.message.include?("256 contain evict hooks still running") })
    g.decide(req("198.51.100.90", "/x", { "authorization" => "Bearer #{CANARY}" }))
    assert_equal "stripe-live", Timeout.timeout(2) { rotated.pop }, "stalled evicts never block a rotate"
    256.times { release << true }
    assert g.drain_contain
  end

  def test_item2_a_thread_that_cannot_start_marks_failed_frees_dedupe_and_retries
    errors = []
    got = []
    trap = { on_rotate: ->(k, _c) { got << k }, keys: { "d-canary" => "k" } }
    g = guard(trap, errors)
    g.contain_hooks.spawn = ->(&_blk) { raise ThreadError, "can't create Thread" }
    g.decide(req("198.51.100.2", "/x", { "authorization" => "Bearer #{CANARY}" }))
    assert_equal 1, g.contain["hooks"]["failed"]
    assert(errors.any? { |e| e.is_a?(ThreadError) })
    g.contain_hooks.spawn = ->(&blk) { Thread.new(&blk) }
    g.decide(req("198.51.100.3", "/x", { "authorization" => "Bearer #{CANARY}" }))
    g.drain_contain
    assert_equal ["k"], got, "the rotating mark and the dedupe entry were freed: a later hit retries"
  end

  # REVIEW-AUTO-XD026 item 2: identify runs app code AFTER the rotate is reserved; a raise that is not a StandardError,
  # or a throw (Sinatra halt), must neither skip the rotate nor leave the key marked rotating forever
  def test_xd026b_identify_that_raises_exception_or_throws_still_rotates_and_frees_rotating
    clock = [0]
    [->(_r) { raise Exception, "not a StandardError" }, ->(_r) { throw :halt }].each do |bad|
      calls, trap = recorder
      trap[:identify] = bad
      trap[:dedupe_seconds] = 10
      errors = []
      g = guard(trap, errors, now: -> { clock[0] })
      h = { "authorization" => "Bearer #{CANARY}" }
      begin
        catch(:halt) { g.decide(req("198.51.100.40", "/x", h)) }
      rescue Exception # rubocop:disable Lint/RescueException
        nil
      end
      g.drain_contain
      assert_equal ["rotate"], kinds(calls), "the rotate ran although identify raised / threw"
      hooks = g.contain_hooks
      assert_empty hooks.instance_variable_get(:@inflight), "no key left marked rotating"
    end
  end

  def test_tarpit_bounded_one_per_source_key_sync_cap_and_single_threaded
    off = XDefend.create(mode: :block, decoys: decoys, trap: { tarpit: { delay_ms: 50 } }, hints: false, on_error: ->(_e) {})
    assert_nil off.decide(req("203.0.113.60", "/admin/backup.zip"))["tarpit"]
    big = XDefend.create(mode: :block, contain: true, trap: { tarpit: { delay_ms: 10**9, max_concurrent: 10**9 } }, hints: false)
    assert_equal 30_000, big.contain["tarpit"]["delay_ms"]
    assert_equal 1024, big.contain["tarpit"]["max_concurrent"]
    dflt = XDefend.create(mode: :block, contain: true, trap: { tarpit: true }, hints: false)
    assert_equal 1, dflt.contain["tarpit"]["max_concurrent"], "a Rack wait holds a thread: 1 unless set"

    g = guard({ tarpit: { delay_ms: 150, max_concurrent: 8 } })
    assert_equal true, g.decide(req("203.0.113.61", "/admin/backup.zip"))["tarpit"]
    assert_equal true, g.decide(req("203.0.113.61", "/"))["tarpit"], "already-blocked source"
    assert_nil g.decide(req("198.51.100.2", "/"))["tarpit"]
    refute g.tarpit(source: "203.0.113.62", multithread: false), "single-threaded server: never waits"
    ths = ["2001:db8:1:2::1", "2001:db8:1:3::1", "198.51.100.7"].map { |s| Thread.new { g.tarpit(source: s) } }
    wait_active = ->(n) { 200.times { break if g.contain["tarpit"]["active"] == n; sleep 0.005 } }
    wait_active.call(3)
    refute g.tarpit(source: "2001:db8:1:2::ffff"), "same /64"
    refute g.tarpit(source: "::ffff:198.51.100.7"), "IPv4-mapped is the IPv4 source"
    assert_equal [true, true, true], ths.map(&:value)
    # many requests from one blocked source never hold more than one thread
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    first = Thread.new { g.tarpit(source: "203.0.113.99") }
    wait_active.call(1)
    assert_equal [false] * 4, Array.new(4) { g.tarpit(source: "203.0.113.99") }
    assert_equal true, first.value
    assert Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0 < 1.0
    assert_equal 0, g.contain["tarpit"]["active"]
  end

  def test_honey_read_with_the_rack_env_as_the_readme_shows
    calls, trap = recorder
    trap[:identify] = ->(env) { { session_id: env["HTTP_X_SESSION"] } }
    g = guard(trap, proxy_hops: 1)
    env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/api/customers/cust_9999", "REQUEST_URI" => "/api/customers/cust_9999",
            "QUERY_STRING" => "", "REMOTE_ADDR" => "10.0.0.1", "HTTP_X_FORWARDED_FOR" => "203.0.113.120",
            "HTTP_X_SESSION" => "s7", "HTTP_SEC_FETCH_SITE" => "same-origin", "HTTP_SEC_FETCH_MODE" => "cors",
            "HTTP_SEC_FETCH_DEST" => "empty", "rack.input" => StringIO.new("") }
    assert_equal({ "decoyId" => "d-record" }, g.honey_read("cust_9999", env))
    g.drain_contain
    assert_equal %w[evict isolate], kinds(calls)
    assert_equal "203.0.113.120", calls.first[2]["source"], "the guard's own source resolver (proxy_hops)"
    assert g.blocked?("203.0.113.120")
  end

  def test_rack_holds_the_decoy_404_and_identify_gets_the_env
    require "rack"
    seen = []
    trap = { identify: ->(env) { seen << env.class; { session_id: env["HTTP_X_SESSION"] } }, on_evict: ->(_w, _c) {},
             tarpit: { delay_ms: 120 } }
    app = XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, guard(trap))
    env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/admin/backup.zip", "REQUEST_URI" => "/admin/backup.zip", "QUERY_STRING" => "",
            "REMOTE_ADDR" => "203.0.113.90", "HTTP_X_SESSION" => "s9", "HTTP_SEC_FETCH_SITE" => "same-origin",
            "HTTP_SEC_FETCH_MODE" => "cors", "HTTP_SEC_FETCH_DEST" => "empty", "rack.input" => StringIO.new(""),
            "rack.multithread" => true }
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    status, = app.call(env)
    assert_equal 404, status
    assert Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0 >= 0.1
    app.guard.drain_contain
    assert_equal [Hash], seen
    t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    status, = app.call(env.merge("rack.multithread" => false, "rack.input" => StringIO.new(""), "REMOTE_ADDR" => "203.0.113.91"))
    assert_equal 404, status
    assert Process.clock_gettime(Process::CLOCK_MONOTONIC) - t1 < 0.1, "single-threaded server: no wait"
  end

  def test_xd026c_m2_a_rotate_thread_that_never_returns_holds_its_key_600_s_at_most
    clock = 0.0
    errors = []
    n = 0
    gates = [Queue.new, Queue.new]
    started = Queue.new
    g = guard({ on_rotate: lambda { |_r, _c|
      i = (n += 1) - 1
      started << i
      raise "late no" if gates[i].pop == :fail
    }, keys: { "d-canary" => "k" }, dedupe_seconds: 10 }, errors, now: -> { clock })
    hit = ->(ip) { g.decide(req(ip, "/x", { "authorization" => "Bearer #{CANARY}" })) }
    hit.call("198.51.100.120")
    Timeout.timeout(5) { started.pop }
    clock = 300_000.0
    hit.call("198.51.100.121")
    assert_equal 1, n, "still held inside the bound"
    clock = 700_000.0
    hit.call("198.51.100.122")
    Timeout.timeout(5) { started.pop }
    assert_equal 2, n, "re-armed after 600 s"
    assert(errors.any? { |e| e.message =~ /has not returned after \d+ s; started again/ })
    gates[0] << :fail # the FIRST call fails late: it must not free the second call's hold
    sleep 0.05
    clock = 720_000.0
    hit.call("198.51.100.123")
    assert_equal 2, n, "the second call (still running) keeps the key"
    gates[1] << :ok
    assert g.drain_contain
    clock = 2_000_000.0
    hit.call("198.51.100.124")
    assert_equal 2, n, "rotated once it returned: never again"
  end

  def test_w11a_item2_5_an_evict_still_running_is_not_started_again_and_a_stale_hold_rearms
    clock = 0.0
    errors = []
    n = 0
    gate = Queue.new
    started = Queue.new
    g = guard({ identify: ->(_r) { { user_id: "u", session_id: "s" } }, on_evict: lambda { |_w, _c|
      n += 1
      started << n
      gate.pop
    }, dedupe_seconds: 10 }, errors, now: -> { clock })
    hit = ->(ip) { g.decide(req(ip, "/admin/backup.zip", SAME)) }
    hit.call("203.0.113.140")
    Timeout.timeout(5) { started.pop }
    clock = 60_000.0 # past dedupe_seconds, the first evict still running
    hit.call("203.0.113.141")
    assert_equal 1, n, "no second evict of the same identity while the first is still running"
    assert_equal 0, g.contain["hooks"]["rearmed"]
    clock = 700_000.0
    hit.call("203.0.113.142")
    Timeout.timeout(5) { started.pop }
    assert_equal 2, n
    assert_equal 1, g.contain["hooks"]["rearmed"]
    assert(errors.any? { |e| e.message =~ /contain evict .*has not returned after 700 s; started again/ })
    2.times { gate << :ok }
    assert g.drain_contain
  end
  # W11A-2 (AUTO-SEC-W11A item 1): hooks that never return must not stop containment for good
  def test_w11a2_stalled_hooks_free_their_running_slots_after_600_s
    clock = 1_000_000.0
    errors = []
    ran = Queue.new
    release = Queue.new
    g = guard({ identify: ->(r) { { session_id: r["headers"]["x-session"] } }, on_evict: lambda { |w, _c|
      ran << w["session_id"]
      release.pop
    }, max_per_minute: 1000 }, errors, now: -> { clock })
    hit = ->(n, s) { g.decide(req("198.18.#{n >> 8}.#{n & 255}", "/admin/backup.zip", SAME.merge("x-session" => s))) }
    256.times { |i| hit.call(i, "s#{i}") }
    hit.call(256, "refused")
    assert(errors.any? { |e| e.message.include?("256 contain evict hooks still running") }, "256 stalled hooks hold every slot")
    clock += 600_001.0
    hit.call(257, "fresh")
    seen = []
    Timeout.timeout(5) { seen << ran.pop until seen.include?("fresh") }
    assert_includes seen, "fresh", "600 s later a new containment runs"
    # W11A-3 (c): told once per start, with the count (was one on_error per slot)
    assert_equal 1, errors.count { |e| e.message.include?("256 contain evict hook call(s) have not returned after 600 s; their running slots are freed") }
    257.times { release << true }
    assert g.drain_contain
    c = g.instance_variable_get(:@contain)
    assert_equal 0, c.instance_variable_get(:@live_n)["evict"], "the late returns freed nothing twice"
    assert_empty c.instance_variable_get(:@slots)
  end

  def stalling_guard(errors, clock_ref, ran, release, on_error: nil)
    g = guard({ identify: ->(r) { { session_id: r["headers"]["x-session"] } }, on_evict: lambda { |w, _c|
      ran << w["session_id"]
      release.pop
    }, max_per_minute: 1000 }, errors, now: -> { clock_ref[0] }, **(on_error ? { on_error: on_error } : {}))
    g.instance_variable_get(:@contain).instance_variable_set(:@live_max, 2)
    g
  end

  # W11A-3 (b) (AUTO-SEC-W11A item 7): a reclaimed slot's thread is still alive; at 4 x the slot max a hook is not
  # started (reported) while the block for a NEW source still applies; late returns never decrement twice
  def test_w11a3_alive_ceiling_refuses_the_hook_not_the_block
    clock = [1_000_000.0]
    errors = []
    ran = Queue.new
    release = Queue.new
    g = stalling_guard(errors, clock, ran, release)
    n = 0
    hit = lambda do |s|
      n += 1
      ip = "198.18.0.#{n}"
      g.decide(req(ip, "/admin/backup.zip", SAME.merge("x-session" => s)))
      ip
    end
    4.times do |r|
      hit.call("a#{r}-0")
      hit.call("a#{r}-1")
      clock[0] += 600_001.0
    end
    Timeout.timeout(5) { 8.times { ran.pop } }
    # W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
    assert_equal({ "evict" => 8, "rotate" => 0, "isolate" => 0 }, g.contain["hooks"]["alive"])
    assert_equal true, g.contain["hooks"]["saturated"]
    ip = hit.call("over")
    sleep 0.1
    assert ran.empty?, "8 threads still alive: the hook is not started"
    assert_equal 1, errors.count { |e| e.message.include?("8 contain evict hook calls still alive (stalled ones included); evict hook not started") }
    assert_equal 403, g.decide(req(ip, "/"))["respond"]["status"], "the block for that NEW source still applies"
    8.times { release << true }
    assert g.drain_contain
    c = g.instance_variable_get(:@contain)
    assert_equal 0, c.instance_variable_get(:@alive_n)["evict"], "late returns decremented once each"
    assert_equal 0, c.instance_variable_get(:@live_n)["evict"]
    assert_equal({ "evict" => 0, "rotate" => 0, "isolate" => 0 }, g.contain["hooks"]["alive"], "the returns cleared alive")
    assert_equal false, g.contain["hooks"]["saturated"]
  end

  # W11A-3 (c) (AUTO-SEC-W11A item 8): an on_error that raises a non-StandardError while freed slots are reported never
  # leaks the reservation (the hook is started first, the report comes after, under ensure)
  def test_w11a3_raising_on_error_on_the_freed_report_never_leaks_a_slot
    clock = [1_000_000.0]
    errors = []
    ran = Queue.new
    release = Queue.new
    boom = lambda do |e|
      errors << e
      raise Exception, "on_error blew up" if e.message.include?("have not returned after 600 s") # rubocop:disable Lint/RaiseException
    end
    g = stalling_guard(errors, clock, ran, release, on_error: boom)
    g.decide(req("198.18.1.1", "/admin/backup.zip", SAME.merge("x-session" => "s1")))
    g.decide(req("198.18.1.2", "/admin/backup.zip", SAME.merge("x-session" => "s2")))
    clock[0] += 600_001.0
    g.decide(req("198.18.1.3", "/admin/backup.zip", SAME.merge("x-session" => "fresh")))
    seen = []
    Timeout.timeout(5) { seen << ran.pop until seen.include?("fresh") }
    3.times { release << true }
    assert g.drain_contain
    c = g.instance_variable_get(:@contain)
    assert_equal 0, c.instance_variable_get(:@live_n)["evict"], "no reservation leaked"
    assert_equal 0, c.instance_variable_get(:@alive_n)["evict"]
    assert_equal 0, c.stats[:failed] || c.stats["failed"], "the started hook is not counted failed"
  end

  # W11A-3 (d): no injected clock: slot age is monotonic, so a wall-clock step never frees running slots
  def test_w11a3_slot_age_is_monotonic
    ran = Queue.new
    release = Queue.new
    g = guard({ identify: ->(r) { { session_id: r["headers"]["x-session"] } }, on_evict: lambda { |w, _c|
      ran << w["session_id"]
      release.pop
    } }, [])
    g.instance_variable_get(:@contain).instance_variable_set(:@live_max, 2)
    g.decide(req("198.18.2.1", "/admin/backup.zip", SAME.merge("x-session" => "s1")))
    g.decide(req("198.18.2.2", "/admin/backup.zip", SAME.merge("x-session" => "s2")))
    Timeout.timeout(5) { 2.times { ran.pop } }
    skew = [700_000.0]
    Process.singleton_class.prepend(Module.new do
      define_method(:clock_gettime) do |id, *rest|
        v = super(id, *rest)
        id == Process::CLOCK_REALTIME && v.is_a?(Float) ? v + skew[0] : v
      end
    end)
    begin
      g.decide(req("198.18.2.3", "/admin/backup.zip", SAME.merge("x-session" => "after-step")))
      sleep 0.1
      assert ran.empty?, "the wall clock jumped 700 s but no slot is 600 s old on the monotonic clock"
    ensure
      skew[0] = 0.0
      3.times { release << true }
    end
    assert g.drain_contain
  end
end
