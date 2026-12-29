# frozen_string_literal: true

# xdefend-console: wire contract, verified answers + per-field watermarks, coalescing + shares, slots (the pull never
# waits behind a stalled event POST), retries keep the event id, trap events, the decoy reporter's caps, the real
# Net::HTTP transport (one deadline incl. a trickled body, no proxy, no redirects) and fork.
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
$LOAD_PATH.unshift(File.expand_path("../../lib", __dir__))
require "minitest/autorun"
require "socket"
require "xdefend/console"

XDefend::Console.delay_scale = 0.001

class TestConsole < Minitest::Test
  ORG = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
  TRIP_RAW = ("k" * 40).b
  TRIP = [TRIP_RAW].pack("m0").tr("+/", "-_").delete("=")
  KEY = OpenSSL::HMAC.digest("SHA256", TRIP_RAW, "dh-defend-v1")
  SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"

  # a transport that records every call and answers with the block's [status, headers, body]
  class Fake
    attr_reader :calls

    def initialize(&answer)
      @calls = []
      @mu = Mutex.new
      @answer = answer || ->(_u, _b) { [200, {}, "".b] }
    end

    def call(url, headers, body, timeout_s)
      @mu.synchronize { @calls << { url: url, headers: headers, body: JSON.parse(body), raw: body, timeout: timeout_s } }
      @answer.call(url, JSON.parse(body))
    end

    def urls
      @mu.synchronize { @calls.map { |c| c[:url].sub(%r{\Ahttps://c\.example}, "") } }
    end

    def bodies(path)
      @mu.synchronize { @calls.select { |c| c[:url].end_with?(path) }.map { |c| c[:body] } }
    end
  end

  def answer(obj, t: Time.now.to_i, key: KEY, org: ORG)
    body = JSON.generate({ "orgId" => org }.merge(obj)).b
    [200, { "x-xtarwall-defend-signature" => "t=#{t},v1=#{OpenSSL::HMAC.hexdigest('SHA256', key, "#{t}.".b + body)}" }, body]
  end

  def reporter(transport, **o)
    XDefend::Console::Reporter.new(console_url: "https://c.example", org_id: ORG, trip_key: TRIP, transport: transport, **o)
  end

  def info(ip = "203.0.113.9", path = "/.env")
    { "ip" => ip, "asn" => nil, "country" => nil, "userAgent" => "ua/1", "method" => "GET", "path" => path }
  end

  # Queue#pop(timeout:) needs Ruby 3.2; CI runs 3.1 too
  def pop_within(q, sec)
    stop = Time.now + sec
    loop do
      return q.pop(true)
    rescue ThreadError
      return nil if Time.now > stop
      sleep 0.005
    end
  end

  def wait_for(sec = 3)
    stop = Time.now + sec
    sleep 0.005 until yield || Time.now > stop
    yield
  end

  def test_options_refused
    assert_raises(ArgumentError) { reporter(nil, bogus: 1) }
    assert_raises(ArgumentError) { XDefend::Console::Reporter.new(console_url: "http://c.example", org_id: ORG, trip_key: TRIP) }
    assert_raises(ArgumentError) { XDefend::Console::Reporter.new(console_url: "https://u:p@c.example", org_id: ORG, trip_key: TRIP) }
    assert_raises(ArgumentError) { XDefend::Console::Reporter.new(console_url: "https://c.example", org_id: "x", trip_key: TRIP) }
    assert_raises(ArgumentError) { XDefend::Console::Reporter.new(console_url: "https://c.example", org_id: ORG, trip_key: "c2hvcnQ") }
    XDefend::Console::Reporter.new(consoleUrl: "http://127.0.0.1:9", orgId: ORG, tripKey: TRIP)
  end

  def test_guard_event_wire_and_signed_answer_applies
    f = Fake.new { |u, _| u.end_with?("/event") ? answer({ "mode" => "block", "block" => ["198.51.100.7"], "blockSeconds" => 60 }) : [200, {}, "".b] }
    rep = reporter(f, pull_seconds: 0, coalesce_ms: 50)
    g = XDefend.create(reporter: rep, hints: false)
    assert_equal "probe.secret-file", g.decide({ "method" => "GET", "url" => "/a;jsessionid=x/.env?q=secret", "ip" => "203.0.113.9",
                                                 "headers" => { "user-agent" => "ua/1", "cookie" => "s=1" } })["rule"]
    assert g.drain(3)
    c = f.calls[0]
    assert_equal "https://c.example/api/defend/event", c[:url]
    t, mac = c[:headers]["x-xtarwall-defend-signature"].match(/\At=(\d+),v1=([0-9a-f]{64})\z/).captures
    assert_equal OpenSSL::HMAC.hexdigest("SHA256", KEY, "#{t}.".b + c[:raw]), mac
    b = c[:body]
    assert_equal %w[v orgId eventId ruleId action count observedAt source], b.keys
    assert_equal [1, ORG, "probe.secret-file", "observed", 1], [b["v"], b["orgId"], b["ruleId"], b["action"], b["count"]]
    assert_match(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\z/, b["observedAt"])
    assert_equal({ "ip" => "203.0.113.9", "userAgent" => "ua/1", "method" => "GET", "path" => "/a/.env" }, b["source"])
    %w[q=secret jsessionid cookie s=1].each { |x| refute_includes c[:raw], x }
    assert_equal "block", g.mode
    assert g.blocked?("198.51.100.7")
  end

  def test_answers_refused_and_per_field_watermarks
    applied = []
    sink = XDefend::Sink.new(->(a) { applied << a }, ->(_e) {})
    now = Time.now.to_i
    queue = [answer({ "mode" => "block" }, t: now, key: "x" * 32), answer({ "mode" => "block" }, t: now - 301),
             answer({ "mode" => "block" }, org: "2b4e28ba-2fa1-41d2-883f-0016d3cca427"),
             answer({ "mode" => "block" }, t: now).tap { |a| a[1]["content-length"] = "1000001" },
             answer({ "mode" => "block", "block" => ["1.2.3.4"] }, t: now), answer({ "mode" => "observe", "slam" => [] }, t: now - 5),
             answer({ "mode" => "observe" }, t: now)]
    f = Fake.new { |_u, _b| queue.shift || [200, {}, "".b] }
    rep = reporter(f, pull_seconds: 30)
    rep.attach(sink)
    7.times do
      rep.pull
      wait_for { rep.drain(0.01) }
    end
    # W13U-x5: a verified PULL answer without rising carries rising: [] (its own watermark, so the older one is stale)
    assert_equal [{ "mode" => "block", "block" => ["1.2.3.4"], "rising" => [] }, { "slam" => [] }, { "mode" => "observe", "rising" => [] }],
                 applied
    # the stale pull answer (mode older) asked for one early re-pull
    assert_raises(RuntimeError) { rep.attach(sink) }
  end

  # W13U-x5: the reporter forwards rising; a verified pull answer without it = [] (no rules), an event answer without it
  # keeps the rules in force
  def test_a_pull_answer_carries_rising_and_a_pull_without_it_clears_the_rules
    rule = { "id" => "g2.v1.cwe-89-sql-injection", "match" => ["sqli.tautology"], "action" => "block" }
    queue = [answer({ "mode" => "observe", "rising" => [rule] }), answer({ "mode" => "observe" })]
    f = Fake.new { |u, _| u.end_with?("/pull") ? (queue.shift || [200, {}, "".b]) : answer({ "mode" => "observe" }) }
    rep = reporter(f, pull_seconds: 30, coalesce_ms: 0)
    g = XDefend.create(reporter: rep, hints: false, rate_limit: false)
    g.pull
    assert wait_for { g.rising.size == 1 }
    req = { "method" => "GET", "url" => "/search?q=%27%20OR%201%3D1--", "ip" => "203.0.113.9", "headers" => { "user-agent" => "t" } }
    assert_equal 403, g.decide(req)["respond"]["status"] # a rising block rule blocks in observe mode
    assert g.drain(3)
    assert_equal 1, g.rising.size # an event answer without rising keeps the rules
    tags = f.bodies("/event").map { |b| b["ruleId"] }
    assert_includes tags, "g2.v1.cwe-89-sql-injection"
    g.pull
    assert wait_for { g.rising.empty? }
    assert_nil g.decide(req.merge("ip" => "203.0.113.10"))["respond"]
  end

  def test_coalescing_retries_keep_event_id_and_one_batch_per_entry
    n = 0
    f = Fake.new { |u, _| u.end_with?("/event") && (n += 1) <= 2 ? [503, {}, nil] : [200, {}, "".b] }
    errors = []
    rep = reporter(f, pull_seconds: 0, coalesce_ms: 100, on_error: ->(e) { errors << e })
    rep.event("probe.secret-file", "observed", info)
    rep.event("probe.secret-file", "observed", info)
    rep.event("probe.secret-file", "observed", info)
    assert rep.drain(5)
    ev = f.bodies("/event")
    assert_equal ev[0]["eventId"], ev[1]["eventId"]
    assert_equal ev[0]["eventId"], ev[2]["eventId"] # a retried batch keeps its id, count and time
    assert_equal [1, 1, 1, 2], ev.map { |b| b["count"] }
    refute_equal ev[0]["eventId"], ev[3]["eventId"]
    assert_empty errors.map(&:message).grep(/dropped/)
  end

  def test_two_tier_shares_drop_told_once
    errors = []
    f = Fake.new
    rep = reporter(f, pull_seconds: 0, coalesce_ms: 60_000, on_error: ->(e) { errors << e })
    313.times { |i| rep.event("r", "observed", info("2001:db8:1:#{i.to_s(16)}::1")) }
    wait_for { errors.any? }
    assert_equal ["console reporter: too many sources waiting from one network; 1 events dropped"], errors.map(&:message)
    errors.clear
    rep2 = reporter(Fake.new, pull_seconds: 0, coalesce_ms: 60_000, on_error: ->(e) { errors << e })
    502.times { |i| rep2.event("r", "observed", info("2001:db8:#{(i % 2) + 1}:#{(i / 2).to_s(16)}::1")) }
    wait_for { errors.any? }
    assert_equal ["console reporter: too many sources waiting from one wide network; 2 events dropped"], errors.map(&:message)
  end

  def test_pull_never_waits_behind_a_stalled_event_post
    [1, 2, 16].each do |mif|
      gate = Queue.new
      pulled = Queue.new
      f = Fake.new do |u, _|
        if u.end_with?("/pull")
          pulled << true
        else
          gate.pop
        end
        [200, {}, "".b]
      end
      rep = reporter(f, pull_seconds: 30, max_in_flight: mif, coalesce_ms: 0)
      40.times { |i| rep.event("r", "observed", info("198.51.100.#{i}")) }
      sleep 0.05 # every event slot (and the pool threads holding them) stalled
      rep.pull
      if mif == 1
        # one slot: the pull goes to the head of the FIFO, ahead of the 39 queued events
        refute pop_within(pulled, 0.3), "mif 1: the one slot is held by the stalled event"
        gate << true
        assert pop_within(pulled, 2), "mif 1: pull after the first event"
        assert_equal ["/api/defend/event", "/api/defend/pull"], f.urls.first(2)
      else
        assert pop_within(pulled, 1), "max_in_flight #{mif}: the pull waited behind a stalled event"
      end
      60.times { gate << true }
      assert rep.drain(5)
    end
  end

  def test_trap_wire_and_same_id_on_retry
    n = 0
    f = Fake.new { |u, _| u.end_with?("/trap") && (n += 1) == 1 ? [500, {}, nil] : [200, {}, "".b] }
    rep = reporter(f, pull_seconds: 0)
    rep.trap("rule_slammed", { "ip" => nil, "path" => "/admin", "ref" => SLAM_ID, "count" => 1 })
    rep.trap("slam_blocked", info.merge("ref" => nil, "count" => 3))
    rep.trap("nope", info)
    assert rep.drain(3)
    tr = f.bodies("/trap")
    assert_equal 3, tr.length
    first = tr.select { |b| b["kind"] == "rule_slammed" }
    assert_equal 2, first.length
    assert_equal first[0]["eventId"], first[1]["eventId"]
    assert_equal({ "path" => "/admin" }, first[0]["source"])
    sb = tr.find { |b| b["kind"] == "slam_blocked" }
    assert_equal %w[v orgId eventId kind ref count observedAt source], sb.keys
    assert_nil sb["ref"]
    assert_equal 3, sb["count"]
  end

  def decoy(transport, **o)
    XDefend::Console::DecoyReporter.new(report_url: "https://c.example/report", org_id: ORG, trip_key: TRIP, transport: transport, **o)
  end

  def test_decoy_touch_wire_coalescing_and_outstanding_shares
    f = Fake.new
    d = decoy(f)
    req = { "ip" => "203.0.113.9", "headers" => { "user-agent" => "ua/1" }, "method" => "GET", "url" => "/admin;jsessionid=x%2Fy/backup.zip?x=1" }
    d.trip("d1", req)
    d.trip("d1", req) # a repeat inside the window
    d.trip("d1", req.merge("ip" => "nope"))
    assert d.drain(3)
    assert_equal 2, f.calls.length
    c = f.calls[0]
    t, mac = c[:headers]["x-xtarwall-signature"].match(/\At=(\d+),v1=([0-9a-f]{64})\z/).captures
    assert_equal OpenSSL::HMAC.hexdigest("SHA256", TRIP_RAW, "#{t}.".b + c[:raw]), mac
    assert_equal %w[v orgId decoyId tripId observedAt source], c[:body].keys
    assert_equal({ "ip" => "203.0.113.9", "userAgent" => "ua/1", "method" => "GET", "path" => "/admin/backup.zip" }, c[:body]["source"])
    # outstanding: 16 per /24, then dropped (told once, with a count)
    gate = Queue.new
    errors = []
    d2 = decoy(Fake.new { |_u, _b| gate.pop && [200, {}, "".b] }, on_error: ->(e) { errors << e })
    20.times { |i| d2.trip("d#{i}", { "ip" => "198.51.100.#{i}" }) }
    wait_for { errors.any? }
    assert_equal ["decoy reporter: too many reports outstanding from one network; 4 dropped"], errors.map(&:message)
    20.times { gate << true }
    assert d2.drain(3)
  end

  # a loopback HTTP server: handler(socket) after the request has been read
  def serve(&handler)
    srv = TCPServer.new("127.0.0.1", 0)
    th = Thread.new do
      loop do
        s = srv.accept
        Thread.new(s) do |c|
          len = 0
          while (line = c.gets) && line != "\r\n"
            len = line.split(":", 2)[1].to_i if line.downcase.start_with?("content-length:")
          end
          c.read(len)
          handler.call(c)
        rescue StandardError
          nil
        ensure
          c.close rescue nil # rubocop:disable Style/RescueModifier
        end
      end
    end
    [srv.addr[1], -> { th.kill && srv.close }]
  end

  def test_http_transport_one_deadline_no_proxy_no_redirect
    port, stop = serve do |c|
      c.write("HTTP/1.1 200 OK\r\ncontent-length: 50\r\n\r\n")
      50.times do
        c.write("x")
        c.flush
        sleep 0.1
      end
    end
    old = ENV.to_h.slice("http_proxy", "HTTP_PROXY")
    ENV["http_proxy"] = ENV["HTTP_PROXY"] = "http://127.0.0.1:9" # a proxy would refuse: never used
    t0 = XDefend::Console.mono
    assert_raises(Net::ReadTimeout) { XDefend::Console::HTTP_TRANSPORT.call("http://127.0.0.1:#{port}/api/defend/pull", {}, "{}", 0.5) }
    assert_operator XDefend::Console.mono - t0, :<, 1.5
    stop.call
    port2, stop2 = serve { |c| c.write("HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:9/\r\ncontent-length: 0\r\n\r\n") }
    st, = XDefend::Console::HTTP_TRANSPORT.call("http://127.0.0.1:#{port2}/x", {}, "{}", 2)
    assert_equal 302, st
    stop2.call
    port3, stop3 = serve { |c| c.write("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok") }
    st, h, b = XDefend::Console::HTTP_TRANSPORT.call("http://127.0.0.1:#{port3}/x", {}, "{}", 2)
    assert_equal [200, "2", "ok"], [st, h["content-length"], b]
    stop3.call
  ensure
    %w[http_proxy HTTP_PROXY].each { |k| old&.key?(k) ? ENV[k] = old[k] : ENV.delete(k) }
  end

  def test_fork_child_starts_empty
    skip "no fork" unless Process.respond_to?(:fork)
    r, w = IO.pipe
    gate = Queue.new
    f = Fake.new { |u, _b| u.end_with?("/event") && Process.pid == $parent_pid ? gate.pop : nil; [200, {}, "".b] }
    $parent_pid = Process.pid
    rep = reporter(f, pull_seconds: 0, coalesce_ms: 0)
    rep.event("r", "observed", info)
    sleep 0.05
    pid = fork do
      r.close
      rep.event("r", "observed", info("198.51.100.1"))
      ok = rep.drain(3)
      w.write(ok && f.bodies("/event").length >= 1 ? "ok" : "bad")
      w.close
      exit!(0)
    end
    w.close
    Process.wait(pid)
    assert_equal "ok", r.read
    gate << true
    assert rep.drain(3)
  end

  CONFORMANCE = File.expand_path("../../../conformance", __dir__)

  # conformance/decoy-uncoalesced-cases.json (W12A item 54; JS: console/test/console-queue.test.js, Python:
  # test_w11b3_decoy_paced_wide_network_quiet_limit): a paced wide network takes at most ~1 quiet-reserve touch a second
  def test_w12a_decoy_paced_wide_network_quiet_limit
    du = JSON.parse(File.read(File.join(CONFORMANCE, "decoy-uncoalesced-cases.json")))
    du["cases"].each do |c|
      t = 1_000_000.0
      f = Fake.new
      d = decoy(f, now: -> { t }, coalesce_ms: du["defaults"]["coalesceMs"])
      # the window table filled first (10 /16s x two /24s x 250); drained every 10 touches (each answered before the
      # next, as the JS replay awaits each; never past the 16-per-/24 outstanding share)
      n = 0
      10.times do |w|
        500.times do |i|
          d.trip("d", { "ip" => "10.#{w}.#{i < 250 ? 0 : 1}.#{i % 250}", "url" => "/x" })
          n += 1
          assert d.drain(3) if (n % 10).zero?
        end
      end
      assert d.drain(3)
      assert_equal 5000, f.calls.length
      k = 0
      flood = lambda do |m|
        m.times do
          d.trip("d", { "ip" => "10.#{k % 10}.#{2 + (k / 10)}.1", "url" => "/x" })
          k += 1
        end
        assert d.drain(3)
      end
      flood.call(c["setupFlood"])
      sent = []
      c["touches"].times do |i|
        t += c["everyMs"]
        flood.call(c["perStepFlood"])
        ip = c["attacker"].sub("{i}", i.to_s).sub("{x}", i.to_s(16))
        before = f.calls.length
        d.trip("d", { "ip" => ip, "url" => "/x" })
        assert d.drain(3)
        sent << i if f.calls.length - before == 1
      end
      assert_equal c["sent"], sent, c["id"]
    end
  end

  # conformance/decoy-presented-cases.json meta[]: the trip body's request object, exactly (console.js requestMeta), or
  # no request key at all; request comes right after source
  def test_w12a_decoy_request_meta_vectors
    dp = JSON.parse(File.read(File.join(CONFORMANCE, "decoy-presented-cases.json")))
    dp["meta"].each do |c|
      f = Fake.new
      d = decoy(f, coalesce_ms: 0)
      req = { "ip" => "203.0.113.9", "headers" => c["headers"], "method" => "GET", "url" => "/x" }
      req["presentedHeader"] = c["presentedHeader"] if c.key?("presentedHeader")
      req["presentedScheme"] = c["presentedScheme"] if c.key?("presentedScheme")
      d.trip("d", req)
      assert d.drain(3)
      body = f.calls[0][:body]
      if c["request"].nil?
        refute body.key?("request"), c["id"]
        assert_equal %w[v orgId decoyId tripId observedAt source], body.keys, c["id"]
      else
        assert_equal c["request"], body["request"], c["id"]
        assert_equal c["request"].keys, body["request"].keys, "#{c['id']}: key order"
        assert_equal %w[v orgId decoyId tripId observedAt source request], body.keys, c["id"]
      end
    end
  end

  # forwarding (W12A presentedScheme): a wrapper outside the live guard (which reports hits itself since W13C)
  # does inspect_request -> DecoyGuard.presented -> DecoyReporter#trip; the reporter then sends the header
  # + scheme that presented the canary. A route hit carries none.
  def test_w12a_canary_hit_forwards_presented_header_and_scheme
    value = "ck_fwd_canary_value_12345"
    g = XDefend.decoys(routes: [{ "decoyId" => "r1", "path" => "/admin-old" }],
                       canaries: [{ "decoyId" => "c1", "sha256" => XDefend::DecoyGuard.canary_sha256(value) }],
                       credential_headers: %w[Cookie X-Api-Key])
    f = Fake.new
    d = decoy(f, coalesce_ms: 0)
    info = { "ip" => "203.0.113.9", "method" => "GET", "url" => "/app",
             "headers" => { "cookie" => value, "x-api-key" => value, "sec-fetch-site" => "cross-site" } }
    hit = g.inspect_request(info)
    assert_equal({ "decoyId" => "c1", "kind" => "canary", "header" => "x-api-key", "scheme" => "plain" }, hit)
    d.trip(hit["decoyId"], XDefend::DecoyGuard.presented(info, hit))
    route = { "ip" => "203.0.113.10", "method" => "GET", "url" => "/admin-old", "headers" => {} }
    rhit = g.inspect_request(route)
    assert_same route, XDefend::DecoyGuard.presented(route, rhit)
    d.trip(rhit["decoyId"], XDefend::DecoyGuard.presented(route, rhit))
    assert d.drain(3)
    by = f.calls.map { |x| x[:body] }.to_h { |b| [b["decoyId"], b] }
    assert_equal({ "fetchSite" => "cross-site", "presentedHeader" => "x-api-key", "presentedScheme" => "plain" }, by["c1"]["request"])
    refute by["r1"].key?("request")
    refute info.key?("presentedHeader"), "presented copies the info, never changes it"
  end

  def test_core_dependency_not_older_than_core
    spec = Gem::Specification.load(File.expand_path("../xdefend-console.gemspec", __dir__))
    dep = spec.dependencies.find { |x| x.name == "xdefend" }
    min = dep.requirement.requirements.map { |op, v| v if op.start_with?(">") || op == "=" || op == "~>" }.compact.max
    assert_operator min, :>=, Gem::Version.new(XDefend::VERSION)
  end
end
