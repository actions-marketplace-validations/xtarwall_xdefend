# frozen_string_literal: true

# The console side of the core gem (reporter.rb): the reporter interface, verified answers applied and bounded again,
# slam (conformance/slam-cases.json replayed whole), trap events coalesced, reported paths without ;params, and the
# core gem holding no network code.
require_relative "helper"
require "rack" if defined?(Gem)
require "stringio"

class FakeReporter
  attr_reader :sink, :events, :traps, :ticks, :pulls

  def initialize
    @events = []
    @traps = []
    @ticks = 0
    @pulls = 0
    @mu = Mutex.new
  end

  def attach(sink)
    raise "attached twice" if @sink
    @sink = sink
  end

  def event(rule_id, action, info)
    @mu.synchronize { @events << [rule_id, action, info] }
  end

  def trap(kind, info)
    @mu.synchronize { @traps << [kind, info] }
  end

  def tick
    @ticks += 1
  end

  def pull
    @pulls += 1
  end

  def drain(_timeout)
    true
  end

  def apply(answer)
    @sink.apply(answer)
  end
end

class TestReporter < Minitest::Test
  SLAMS = load_json(File.join(REPO, "conformance", "slam-cases.json"))
  SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b"
  UA = { "user-agent" => "slam-conformance/1" }.freeze

  def guard(rep = FakeReporter.new, **o)
    trap = { slam: o.delete(:slam) != false, case_sensitive_paths: o.delete(:case_sensitive_paths) == true }
    [XDefend.create(reporter: rep, trap: trap, hints: false, rate_limit: false, **o), rep]
  end

  def req(method, url, extra = {})
    { "method" => method, "url" => url, "headers" => UA, "ip" => "203.0.113.9" }.merge(extra)
  end

  def slam(path: nil, rule: nil, method: "GET", seconds: 3600, id: SLAM_ID)
    s = { "id" => id, "seconds" => seconds, "method" => method }
    s["path"] = path if path
    s["ruleId"] = rule if rule
    s
  end

  def shape(name)
    if name == "cycle"
      o = { "amount" => 5 }
      o["self"] = o
      return o
    end
    o = { "amount" => -5 }
    20_000.times { o = { "a" => o } }
    o
  end

  def test_slam_cases_json_whole
    assert_equal "xdefend-slam-conformance", SLAMS["format"]
    assert_operator SLAMS["slamPath"].length, :>=, 50
    assert_operator SLAMS["decisions"].length, :>=, 30
    bad = []
    SLAMS["slamPath"].each do |c|
      got = XDefend::Slam.slam_path(c["input"], c["caseSensitive"])
      bad << "slam_path(#{c['input'].inspect}, #{c['caseSensitive']}) = #{got.inspect}, want #{c['expect'].inspect}" if got != c["expect"]
    end
    SLAMS["decisions"].each do |c|
      o = c["options"]
      g, rep = guard(slam: o["slam"] != false, case_sensitive_paths: o["caseSensitivePaths"] == true,
                     allow_block: o["allowBlock"] != false, strict_uploads: o["strictUploads"] == true,
                     fail_closed_unknown_length: o["failClosedUnknownLength"] == true)
      rep.apply({ "slam" => c["slams"] })
      r = c["request"]
      info = req(r["method"], r["url"])
      info["headers"] = info["headers"].merge(r["headers"]) if r["headers"]
      info["body"] = r["body"] if r.key?("body")
      info["body"] = shape(r["bodyShape"]) if r["bodyShape"]
      info["unread"] = "unscanned" if r["unscanned"] # the Rack adapter's mark for a part it could not read
      d = g.decide(info)
      status = d["respond"] ? d["respond"]["status"] : 200
      want = c["expect"]
      bad << "#{c['id']}: got #{status} #{d['rule'].inspect}, want #{want['status']} #{want['rule'].inspect}" if status != want["status"] || d["rule"] != want["rule"]
    end
    assert_empty bad, bad.join("\n")
  end

  def test_answer_mode_toggles_blocks
    errors = []
    g, rep = guard(on_error: ->(e) { errors << e })
    refute g.local
    assert_equal "observe", g.mode
    assert_equal "probe.secret-file", g.decide(req("GET", "/.env"))["rule"]
    rep.apply(JSON.parse('{"mode":"block","disable":["money.negative-amount","probe.secret-file",3],"block":["198.51.100.7",5,"nope"],"blockSeconds":60}'))
    assert_equal "block", g.mode
    assert_equal ["money.negative-amount"], g.console_disabled
    assert_equal 403, g.decide(req("GET", "/.env"))["respond"]["status"]
    assert g.blocked?("198.51.100.7")
    refute_equal "money.negative-amount", g.decide(req("GET", "/pay?amount=-5"))["rule"]
    rep.apply({ "mode" => "weird" })
    assert_equal "block", g.mode
    assert_equal [%w[probe.secret-file observed], %w[probe.secret-file blocked]], rep.events.first(2).map { |e| e[0, 2] }
    info = rep.events[0][2]
    assert_equal({ "ip" => "203.0.113.9", "asn" => nil, "country" => nil, "userAgent" => "slam-conformance/1", "method" => "GET", "path" => "/.env" }, info)
    assert_operator rep.ticks, :>=, 3
    g.pull
    assert_equal 1, rep.pulls
    assert g.drain(1)
    # allow_block false: the console mode never turns blocking on
    g2, rep2 = guard(allow_block: false)
    rep2.apply({ "mode" => "block" })
    assert_equal "observe", g2.mode
    assert_empty errors
  end

  def test_reporter_refused_options_and_second_guard
    rep = FakeReporter.new
    XDefend.create(reporter: rep)
    assert_raises(ArgumentError) { XDefend.create(reporter: rep) }
    assert_raises(ArgumentError) { XDefend.create(console_url: "https://x") }
    assert_raises(ArgumentError) { XDefend.create(trip_key: "k") }
    assert XDefend.create.local
  end

  def test_reported_paths_drop_params_and_query
    g, rep = guard
    g.decide(req("GET", "/a;token=x%2FS3CR3T/.env?q=1"))
    g.decide(req("GET", "/b;jsessionid=abc/.env"))
    g.decide(req("GET", "/c%3Bsecret/.env"))
    paths = rep.events.map { |e| e[2]["path"] }
    assert_equal ["/a/.env", "/b/.env", "/c/.env"], paths
    # a target rebuilt from a decoded path (no REQUEST_URI): everything from the first ';' cut
    assert_equal "/a", XDefend::Slam.report_path("/a;x=/S3CR3T/.env", true)
  end

  def test_slam_path_hit_trap_events_coalesced
    g, rep = guard
    rep.apply({ "slam" => [slam(path: "/admin")] })
    assert_equal true, g.slam["on"]
    assert_equal "/admin", g.slam["slams"][0]["path"]
    assert_equal [["rule_slammed", SLAM_ID]], rep.traps.map { |k, i| [k, i["ref"]] }
    3.times { assert_equal 403, g.decide(req("GET", "/ADMIN;x=1"))["respond"]["status"] }
    assert_equal 403, g.decide(req("HEAD", "/admin"))["respond"]["status"]
    assert_nil g.decide(req("POST", "/admin"))["respond"]
    assert_nil g.decide(req("GET", "/admin/x"))["respond"]
    blocked = rep.traps.select { |k, _| k == "slam_blocked" }
    assert_equal 1, blocked.length # one per (kind, source, slam) a minute
    assert_equal "/ADMIN", blocked[0][1]["path"] # the raw target, ;params cut
    assert_equal 1, blocked[0][1]["count"]
    # the same answer again: rule_slammed once per id
    rep.apply({ "slam" => [slam(path: "/admin")] })
    assert_equal 1, rep.traps.count { |k, _| k == "rule_slammed" }
    rep.apply({ "slam" => [] })
    assert_nil g.decide(req("GET", "/admin"))["respond"]
  end

  def test_encoded_semicolon_raw_readings
    %w[/admin%3Bx /admin%3bx /admin%253Bx /admin;%2Fx].each do |u|
      g, rep = guard
      rep.apply({ "slam" => [slam(path: "/admin")] })
      assert_equal 403, g.decide(req("GET", u))["respond"]&.fetch("status"), u
    end
  end

  def test_unreadable_targets_refused_while_slam_active
    g, rep = guard
    rep.apply({ "slam" => [slam(path: "/admin")] })
    assert_equal 403, g.decide(req("GET", "/x#frag"))["respond"]["status"]
    assert_equal 403, g.decide(req("GET", "/" + ("a" * 9000)))["respond"]["status"]
    assert_equal 403, g.decide(req("GET", "http:///admin"))["respond"]["status"]
    g2, rep2 = guard
    rep2.apply({ "slam" => [slam(rule: "sqli.union-select")] })
    assert_equal 403, g2.decide(req("GET", "/q?" + ("a=1&" * 3000)))["respond"]["status"]
  end

  # W11C (REVIEW-XD-PR97 LOW 1): a regex timeout while a slammed rule covers the request fails CLOSED, in any mode and
  # whatever the body.uninspectable toggle says; without a slam the toggle still decides
  def with_rule_timeout
    rules = XDefend::Rules.singleton_class
    rules.send(:alias_method, :__w11c_match_rules, :match_rules)
    rules.send(:define_method, :match_rules) { |*_a, **_k| raise XDefend::Rules::TIMEOUT_ERROR, "stub timeout" }
    yield
  ensure
    rules.send(:alias_method, :match_rules, :__w11c_match_rules)
    rules.send(:remove_method, :__w11c_match_rules)
  end

  def test_regex_timeout_under_a_slammed_rule_fails_closed
    errs = []
    [["observe", false], ["observe", true], ["block", false], ["block", true]].each do |mode, off|
      opts = { mode: mode, on_error: ->(e) { errs << e } }
      opts[:disable] = ["body.uninspectable"] if off
      g, rep = guard(**opts)
      rep.apply({ "slam" => [slam(rule: "xss.script-tag")] })
      d = with_rule_timeout { g.decide(req("GET", "/q?x=1")) }
      assert_equal 403, d["respond"] && d["respond"]["status"], "#{mode} off=#{off}: a timeout under a slammed rule is refused"
      assert_equal "body.uninspectable", d["rule"]
      # the slam's method does not cover POST: the toggle decides as before
      d2 = with_rule_timeout { g.decide(req("POST", "/q?x=1")) }
      assert_nil d2["respond"], "#{mode} off=#{off}: no slam covers it: no forced refusal" if off || mode == "observe"
    end
    refute_empty errs
  end

  # AUTO-SEC-W11C 1: in block mode a timeout refused under a slammed rule counts toward the rate limit, so a source that
  # keeps triggering timeouts reaches 429 as any repeated match does; observe mode never counts (it never escalates)
  def test_regex_timeout_under_a_slammed_rule_counts_toward_the_rate_limit
    rl = { matches: 2, per_seconds: 60, hold_seconds: 60 }
    rep = FakeReporter.new
    g = XDefend.create(reporter: rep, trap: { slam: true }, hints: false, mode: "block", rate_limit: rl, on_error: ->(_e) {})
    rep.apply({ "slam" => [slam(rule: "xss.script-tag")] })
    got = with_rule_timeout { Array.new(3) { g.decide(req("GET", "/q?x=1"))["respond"]["status"] } }
    assert_equal [403, 403, 429], got, "repeated timeouts under a slam escalate to 429"
    rep2 = FakeReporter.new
    g2 = XDefend.create(reporter: rep2, trap: { slam: true }, hints: false, mode: "observe", rate_limit: rl, on_error: ->(_e) {})
    rep2.apply({ "slam" => [slam(rule: "xss.script-tag")] })
    got2 = with_rule_timeout { Array.new(3) { g2.decide(req("GET", "/q?x=1"))["respond"]["status"] } }
    assert_equal [403, 403, 403], got2, "observe mode: refused under the slam, never rate limited"
  end

  # REVIEW-XD-PR113 MEDIUM 1: a timeout OUTSIDE the rules while a slam is active (Rules.request_context in the slam
  # stage, the body checks after it, a decoy under a global Regexp.timeout) fails closed like one inside them: 403 in
  # observe mode and with body.uninspectable off; with rate_limit on, block mode reaches 429. No slam: the toggle and
  # the mode decide as before.
  def with_context_timeout
    rules = XDefend::Rules.singleton_class
    rules.send(:alias_method, :__w11c3_request_context, :request_context)
    rules.send(:define_method, :request_context) { |*_a, **_k| raise XDefend::Rules::TIMEOUT_ERROR, "stub timeout" }
    yield
  ensure
    rules.send(:alias_method, :request_context, :__w11c3_request_context)
    rules.send(:remove_method, :__w11c3_request_context)
  end

  def test_timeout_outside_the_rules_under_a_slam_fails_closed
    [["observe", false], ["observe", true], ["block", true]].each do |mode, off|
      opts = { mode: mode, on_error: ->(_e) {} }
      opts[:disable] = ["body.uninspectable"] if off
      g, rep = guard(**opts)
      rep.apply({ "slam" => [slam(rule: "xss.script-tag")] })
      d = with_context_timeout { g.decide(req("GET", "/q?x=1")) }
      assert_equal 403, d["respond"] && d["respond"]["status"], "#{mode} off=#{off}: a slam-stage timeout is refused"
      assert_equal "body.uninspectable", d["rule"]
      g2, = guard(**opts) # no slam: the toggle and the mode decide, as before
      d2 = with_context_timeout { g2.decide(req("GET", "/q?x=1")) }
      assert_nil d2["respond"], "#{mode} off=#{off}: no slam, no forced refusal" if off || mode == "observe"
    end
  end

  def test_timeout_outside_the_rules_under_a_slam_counts_toward_the_rate_limit
    rl = { matches: 2, per_seconds: 60, hold_seconds: 60 }
    [["block", [403, 403, 429]], ["observe", [403, 403, 403]]].each do |mode, want|
      rep = FakeReporter.new
      g = XDefend.create(reporter: rep, trap: { slam: true }, hints: false, mode: mode, rate_limit: rl,
                         disable: ["body.uninspectable"], on_error: ->(_e) {})
      rep.apply({ "slam" => [slam(rule: "xss.script-tag")] })
      got = with_context_timeout { Array.new(3) { g.decide(req("GET", "/q?x=1"))["respond"]["status"] } }
      assert_equal want, got, "#{mode}: repeated slam-stage timeouts"
    end
  end

  def test_body_check_timeout_under_a_slammed_body_rule_fails_closed
    g, rep = guard(mode: "observe", inspect_body: true, on_error: ->(_e) {}, disable: ["body.uninspectable"])
    rep.apply({ "slam" => [slam(rule: "ssrf.metadata-host", method: "POST")] })
    g.define_singleton_method(:body_cut?) { |_i| raise XDefend::Rules::TIMEOUT_ERROR, "stub timeout" }
    d = g.decide(req("POST", "/q", "body" => "a=1"))
    assert_equal 403, d["respond"] && d["respond"]["status"], "a body-check timeout under a slammed body rule is refused"
    assert_equal "body.uninspectable", d["rule"]
  end

  def test_decoy_timeout_under_a_slam_fails_closed
    dec = Object.new
    dec.define_singleton_method(:inspect_request) { |_i| raise XDefend::Rules::TIMEOUT_ERROR, "stub timeout" }
    g, rep = guard(mode: "observe", decoys: dec, on_error: ->(_e) {}, disable: ["body.uninspectable"])
    assert_nil g.decide(req("GET", "/q?x=1"))["respond"], "no slam: the toggle decides, as before"
    rep.apply({ "slam" => [slam(rule: "xss.script-tag")] })
    d = g.decide(req("GET", "/q?x=1"))
    assert_equal 403, d["respond"] && d["respond"]["status"], "a decoy timeout while a slam is active is refused"
    assert_equal "body.uninspectable", d["rule"]
  end

  def test_query_deeper_than_the_walk_refused_under_a_slammed_rule
    g, rep = guard
    rep.apply({ "slam" => [slam(rule: "sqli.union-select")] })
    assert_equal 403, g.decide(req("GET", "/q?a=1", "xdefend.query_uninspectable" => true))["respond"]["status"]
    assert_nil g.decide(req("POST", "/q?a=1", "xdefend.query_uninspectable" => true))["respond"], "no slammed rule covers POST"
  end

  # W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam
  def test_trap_source_cap_never_drops_rule_slammed
    g, rep = guard(now: -> { 1e12 }, on_error: ->(_e) {})
    one = slam(path: "/admin", seconds: 600)
    rep.apply({ "slam" => [one] })
    (XDefend::TRAP_SOURCES + 10).times do |i|
      g.decide({ "method" => "GET", "url" => "/admin", "headers" => UA, "ip" => "10.#{(i >> 8) & 255}.#{i & 255}.1" })
    end
    blocked = -> { rep.traps.count { |k, _| k == "slam_blocked" } }
    assert_equal XDefend::TRAP_SOURCES - 1, blocked.call, "the table is full: the first rule_slammed holds one slot"
    id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
    rep.apply({ "slam" => [one, slam(path: "/export", seconds: 600, id: id2)] })
    assert_equal [SLAM_ID, id2], rep.traps.select { |k, _| k == "rule_slammed" }.map { |_, i| i["ref"] }, "the new slam's notice is sent"
    assert_equal 403, g.decide(req("GET", "/admin", "ip" => "10.200.0.1"))["respond"]["status"], "blocking is unaffected"
    assert_equal XDefend::TRAP_SOURCES - 1, blocked.call, "a new attacker source is still capped"
  end

  def test_folds_dotted_i_and_final_sigma
    assert_equal "i̇", XDefend::Slam.js_lower("İ")
    assert_equal "/ας", XDefend::Slam.js_lower("/ΑΣ")
    assert_equal "/σα", XDefend::Slam.js_lower("/ΣΑ")
    assert_equal "/i", XDefend::Slam.simple_lower("/İ")
    assert_equal "/i", XDefend::Slam.upper_lower("/ı")
    assert_equal "/ß", XDefend::Slam.upper_lower("/ß")
    assert_equal "/ᾳ", XDefend::Slam.upper_lower("/ᾳ")
  end

  def test_observe_body_refusals_under_slammed_body_rule
    money = slam(rule: "money.negative-amount", method: "POST")
    # too large (413), encoding (415), opaque / consumed / short (403 body.unscanned), a toggle dropping the answer
    [[{ "unread" => "too-large" }, {}, 413, "body.too-large"],
     [{ "unread" => "encoding" }, {}, 415, "body.encoding"],
     [{ "unread" => "too-large" }, { disable: ["body.too-large"] }, 403, "body.unscanned"],
     [{ "body_unread" => true }, {}, 403, "body.unscanned"],
     [{ "body" => XDefend::UNINSPECTABLE }, {}, 403, "body.uninspectable"]].each do |extra, opts, st, rule|
      g, rep = guard(**opts)
      rep.apply({ "slam" => [money] })
      d = g.decide(req("POST", "/pay", extra))
      assert_equal [st, rule], [d["respond"]&.fetch("status"), d["rule"]], extra.inspect
      g2, = guard(**opts)
      d2 = g2.decide(req("POST", "/pay", extra))
      assert_nil d2["respond"], "no slam: unchanged #{extra.inspect}"
    end
    # another rule matched in observe mode: the body refusal still applies, the matched rule kept
    g, rep = guard
    rep.apply({ "slam" => [money] })
    d = g.decide(req("POST", "/.env", "unread" => "too-large"))
    assert_equal [413, "probe.secret-file"], [d["respond"]["status"], d["rule"]]
  end

  def rack_env(body, ct, cl: body.bytesize, input: true)
    env = { "REQUEST_METHOD" => "POST", "REQUEST_URI" => "/pay", "PATH_INFO" => "/pay", "QUERY_STRING" => "",
            "CONTENT_TYPE" => ct, "REMOTE_ADDR" => "203.0.113.9", "rack.multithread" => true }
    env["CONTENT_LENGTH"] = cl.to_s if cl
    env["rack.input"] = StringIO.new(body.b) if input
    env
  end

  def test_rack_marks_opaque_short_consumed_bodies_unread
    skip "rack not installed" unless defined?(::Rack)
    g, rep = guard
    rep.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
    app = XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g)
    bin = "\x00\x01\x02\xFF\xFEbinary".b
    assert_equal 403, app.call(rack_env(bin, "application/octet-stream"))[0], "opaque"
    assert_equal 403, app.call(rack_env("amount=5", "application/x-www-form-urlencoded", cl: 100))[0], "short"
    assert_equal 403, app.call(rack_env("", "application/json", cl: 10))[0], "consumed"
    assert_equal 403, app.call(rack_env("", "application/json", cl: 10, input: false))[0], "no input"
    assert_equal 200, app.call(rack_env('{"amount":5}', "application/json"))[0], "readable"
    assert_equal 403, app.call(rack_env("", "multipart/form-data; boundary=XyZ", cl: 100))[0], "multipart consumed"
    broken = rack_env("x", "application/json", cl: 10)
    broken["rack.input"] = Object.new.tap { |o| def o.read(*) = raise(IOError, "boom") }
    assert_equal 403, app.call(broken)[0], "read error"
    errors = []
    g3, = guard(on_error: ->(e) { errors << e })
    broken2 = rack_env("x", "application/json", cl: 10)
    broken2["rack.input"] = Object.new.tap { |o| def o.read(*) = raise(IOError, "boom") }
    assert_equal 200, XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g3).call(broken2)[0], "read error, no slam"
    assert(errors.any? { |e| e.message == "boom" })
    g2, = guard
    assert_equal 200, XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g2).call(rack_env(bin, "application/octet-stream"))[0]
  end

  # AUTO-SEC-W11D2 3: a body consumed before the guard (HTTP/2, an upstream parser) with no length headers is of unknown
  # length under fail_closed_unknown_length (403 under a slammed body rule); the same request with the option off passes
  def test_rack_consumed_body_without_length_is_unknown_under_the_option
    skip "rack not installed" unless defined?(::Rack)
    ok = ->(_env) { [200, {}, ["ok"]] }
    [true, false].each do |on|
      g, rep = guard(fail_closed_unknown_length: on)
      rep.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
      app = XDefend::Rack.new(ok, g)
      want = on ? 403 : 200
      # consumed = an earlier reader drained the input (pos at its end, as on Puma), W12B item 57
      assert_equal want, app.call(drained(rack_env('{"amount":-5}', "application/json", cl: nil)))[0], "consumed json, option #{on}"
      assert_equal want, app.call(rack_env("", "application/x-www-form-urlencoded", cl: nil, input: false))[0], "no input, option #{on}"
      assert_equal want, app.call(drained(rack_env("--XyZ--\r\n", "multipart/form-data; boundary=XyZ", cl: nil)))[0], "multipart consumed, option #{on}"
      parsed = rack_env("", "", cl: nil)
      parsed.delete("CONTENT_TYPE")
      parsed["rack.request.form_hash"] = { "amount" => "5" }
      assert_equal want, app.call(parsed)[0], "form already parsed, option #{on}"
      # no body evidence (no Content-Type, nothing parsed): a request without a body is never refused
      bare = rack_env("", "", cl: nil)
      bare.delete("CONTENT_TYPE")
      assert_equal 200, app.call(bare)[0], "no evidence, option #{on}"
    end
  end

  def drained(env)
    env["rack.input"].read
    env
  end

  # W12B (0.1.10 item 57): where rack.input reports its position, the position decides, not a client header: a body an
  # earlier reader drained (pos > 0) is refused under the option even with no Content-Type (HTTP/2 needs none), and a
  # genuinely empty one (pos 0) is allowed even with a Content-Type; an input with no position keeps the header rule
  def test_rack_input_position_decides_drained_versus_empty_under_the_option
    skip "rack not installed" unless defined?(::Rack)
    nopos = Class.new do
      def initialize(s) = (@io = StringIO.new(s))
      def read(*a) = @io.read(*a)
      def gets = @io.gets
      def each(&b) = @io.each(&b)
      def rewind = @io.rewind
    end
    [true, false].each do |on|
      g, rep = guard(fail_closed_unknown_length: on)
      rep.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
      app = XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g)
      want = on ? 403 : 200
      bare = drained(rack_env('{"amount":-5}', "", cl: nil))
      bare.delete("CONTENT_TYPE")
      assert_equal want, app.call(bare)[0], "drained, no Content-Type, option #{on}"
      assert_equal 200, app.call(rack_env("", "application/json", cl: nil))[0], "genuinely empty, Content-Type, option #{on}"
      e = rack_env("", "application/json", cl: nil)
      e["rack.input"] = nopos.new("")
      assert_equal want, app.call(e)[0], "no position: the header rule, option #{on}"
    end
  end

  # W12B-2 (review PR #120 LOW, a pin: already true on the PR head): a no-length body an earlier reader PARTLY read (pos > 0,
  # bytes left) gives the guard only its clean tail; with no length it is of unknown length under the option (403 under a
  # slam, Reporter#unknown_length? on views with no length), unchanged with it off
  def test_rack_partly_read_body_without_length_is_unknown_under_the_option
    skip "rack not installed" unless defined?(::Rack)
    [true, false].each do |on|
      g, rep = guard(fail_closed_unknown_length: on)
      rep.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
      app = XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g)
      e = rack_env('{"amount":-5,"note":"x"}', "application/json", cl: nil)
      e["rack.input"].read(14) # an earlier reader took the negative amount; the tail is clean JSON-ish text
      assert_equal(on ? 403 : 200, app.call(e)[0], "partly read, no length, option #{on}")
    end
  end

  # AUTO-SEC-W11D2 4: a client header "Content_Length" (HTTP_CONTENT_LENGTH) never stands in for the real CONTENT_LENGTH
  def test_rack_length_comes_only_from_content_length
    skip "rack not installed" unless defined?(::Rack)
    g, rep = guard(fail_closed_unknown_length: true)
    rep.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
    app = XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g)
    env = rack_env('{"amount":5}', "application/json", cl: nil)
    env["HTTP_CONTENT_LENGTH"] = "12"
    assert_equal 403, app.call(env)[0], "alias length"
    info = XDefend::Rack::Adapter.info(g, rack_env("", "application/json", cl: nil).merge("HTTP_CONTENT_LENGTH" => "0", "HTTP_CONTENT_TYPE" => "text/plain"))
    assert_nil info["headers"]["content-length"]
    assert_equal "application/json", info["headers"]["content-type"]
    g2, rep2 = guard(fail_closed_unknown_length: true)
    rep2.apply({ "slam" => [slam(rule: "money.negative-amount", method: "POST")] })
    assert_equal 200, XDefend::Rack.new(->(_env) { [200, {}, ["ok"]] }, g2).call(rack_env('{"amount":5}', "application/json"))[0], "real length"
  end

  def test_response_tripwire_hit_reaches_the_reporter
    skip "rack not installed" unless defined?(::Rack)
    mark = "XDT-canary-7f3a9c2e5b1d4e6f"
    g, rep = guard(mode: "block", response_tripwire: { "markers" => [mark] })
    app = XDefend::Rack.new(->(_env) { [200, { "content-type" => "text/plain" }, ["leak #{mark}"]] }, g)
    env = { "REQUEST_METHOD" => "GET", "REQUEST_URI" => "/r;jsessionid=x?q=1", "PATH_INFO" => "/r", "QUERY_STRING" => "q=1",
            "REMOTE_ADDR" => "203.0.113.9", "rack.input" => StringIO.new("") }
    res = app.call(env)
    body = +""
    res[2].each { |x| body << x }
    refute_includes body, mark
    ev = rep.events.find { |e| e[0] == "response.tripwire" }
    refute_nil ev, rep.events.inspect
    assert_equal "blocked", ev[1]
    assert_equal "/r", ev[2]["path"]
  end

  def test_core_gem_has_no_network_code
    src = Dir[File.join(REPO, "ruby", "lib", "**", "*.rb")]
    refute_empty src
    src.each do |f|
      text = File.read(f)
      refute_match(/require\s*\(?\s*["'](?:net\/|socket|open-uri|openssl|resolv|uri)/, text, f)
      refute_match(/\b(?:Net::HTTP|TCPSocket|UDPSocket|Socket\.|URI\.open|Kernel\.open)/, text, f)
    end
    out = IO.popen([RbConfig.ruby, "-I", File.join(REPO, "ruby", "lib"), "-e",
                    'require "xdefend"; puts $LOADED_FEATURES.grep(%r{/(net/[a-z]+|socket|open-uri|resolv)\.(rb|so|bundle)\z}).join(",")'], &:read)
    assert_equal "", out.strip
  end
end
