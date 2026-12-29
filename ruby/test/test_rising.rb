# frozen_string_literal: true

# W13U-x5: the rising field of the console's signed pull, against the shared vectors (conformance/rising-cases.json).
# An observe rule tags a match (one more event, ruleId = the rising id); a block rule also blocks, even in observe
# mode, never with allow_block false; anything malformed = no rules.
require_relative "helper"

class RisingFakeReporter
  attr_reader :events

  def initialize
    @events = []
    @mu = Mutex.new
  end

  def attach(sink)
    raise "attached twice" if @sink
    @sink = sink
  end

  def event(rule_id, action, _info)
    @mu.synchronize { @events << "#{rule_id}|#{action}" }
  end

  def tick; end

  def pull; end

  def drain(_timeout)
    true
  end

  def apply(answer)
    @sink.apply(answer)
  end
end

class TestRising < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "rising-cases.json"))

  def test_limits_match_the_vectors
    l = CASES["limits"]
    assert_equal XDefend::RISING_MAX, l["maxRules"]
    assert_equal XDefend::RISING_ID_MAX, l["maxIdLength"]
    assert_equal XDefend::RISING_TAGS_MAX, l["maxTagsPerRequest"]
    assert_equal l["idPattern"], XDefend::RISING_ID_RE.source.sub("\\A", "^").sub("\\z", "$")
    assert_operator CASES["parse"].size, :>=, 10
    assert_operator CASES["decide"].size, :>=, 8
  end

  def test_parse_vectors
    CASES["parse"].each do |pc|
      got = XDefend.parse_rising(pc["input"]).map { |r| { "id" => r.id, "match" => r.match, "action" => r.action } }
      assert_equal pc["expect"], got, pc["name"]
    end
  end

  def test_decide_vectors
    d0 = CASES["defaults"]
    CASES["decide"].each do |d|
      rep = RisingFakeReporter.new
      local = []
      o = d["options"] || {}
      opts = { reporter: rep, hints: false, rate_limit: false, on_event: ->(e) { local << "#{e['type']}|#{e['ruleId']}|#{e['action']}" } }
      opts[:mode] = o["mode"].to_sym if o["mode"]
      opts[:allow_block] = o["allowBlock"] if o.key?("allowBlock")
      g = XDefend.create(**opts)
      ans = { "rising" => d["rising"] }
      ans["disable"] = d["disable"] if d.key?("disable") # the rules the org switched off in its console (W13U-x5F)
      rep.apply(ans)
      req = d["request"]
      dec = g.decide({ "method" => req["method"], "url" => req["url"], "ip" => d0["ip"],
                       "headers" => { "user-agent" => d0["userAgent"] } })
      status = dec["respond"] ? dec["respond"]["status"] : 200
      ex = d["expect"]
      assert_equal [ex["status"], ex["rule"]], [status, dec["rule"]], d["name"]
      want = ex["rule"] ? [ex["rule"], *ex["tags"]].map { |id| "#{id}|#{ex['action']}" } : []
      assert_equal want, rep.events, "#{d['name']}: reporter events"
      assert_equal want.map { |w| "rule_match|#{w}" }, local, "#{d['name']}: on_event"
    end
  end

  def test_replaced_cleared_and_hostile_values
    rep = RisingFakeReporter.new
    errors = []
    g = XDefend.create(reporter: rep, hints: false, on_error: ->(e) { errors << e })
    rule = { "id" => "g2.v1.x", "match" => ["sqli.tautology"], "action" => "block" }
    rep.apply({ "rising" => [rule] })
    assert_equal [{ "id" => "g2.v1.x", "match" => ["sqli.tautology"], "action" => "block" }], g.rising
    # a value that is not a list clears (never the old list); the other fields still apply
    rep.apply({ "mode" => "block", "rising" => "nope" })
    assert_equal [], g.rising
    assert_equal "block", g.mode
    # an answer without the field keeps the list (only a pull answer carries rising: [] from the console plug-in)
    rep.apply({ "rising" => [rule] })
    rep.apply({ "mode" => "observe" })
    assert_equal 1, g.rising.size
    # a raise while reading the list = no rules (never the old list), told to on_error; the fields before still apply
    hostile = [Object.new.tap { |x| x.define_singleton_method(:is_a?) { |_k| raise "boom" } }]
    rep.apply({ "mode" => "block", "rising" => hostile })
    assert_equal [], g.rising
    assert_equal "block", g.mode
    assert(errors.any? { |e| e.message.include?("rising") })
    # more than RISING_MAX entries: only the first RISING_MAX are read
    many = (0...(XDefend::RISING_MAX + 10)).map { |i| { "id" => "g2.v1.r#{i}", "match" => ["sqli.tautology"] } }
    rep.apply({ "rising" => many })
    assert_equal XDefend::RISING_MAX, g.rising.size
    # the copy handed out cannot change the rules in force
    g.rising.first["match"] << "xss.script-tag"
    assert_equal ["sqli.tautology"], g.rising.first["match"]
  end
end
