# frozen_string_literal: true

# XDefend feeds (OCSF / ECS / Sentinel formatters, byte-for-byte against the node golden) and the on_event sink.
require_relative "helper"

class TestFeeds < Minitest::Test
  FIX = File.expand_path("fixtures/feeds_golden.json", __dir__)
  OCSF_SCHEMA = File.join(REPO, "test", "fixtures", "ocsf-1.10.0-detection_finding.json")

  def opts(o)
    { product: o["product"], product_version: o["productVersion"], repo_id: o["repoId"] }
  end

  def guard(**o)
    XDefend.create(hints: false, now: -> { 1_700_000_000_123.0 }, **o)
  end

  def test_formatters_match_node_golden_byte_for_byte
    g = load_json(FIX)
    assert_equal g["columns"], XDefend::SIEM_COLUMNS
    assert_equal 11, g["cases"].size
    %w[empty-ruleid empty-ref empty-ip asn-zero].each { |k| assert g["cases"].key?(k), "golden carries the #{k} edge case" }
    g["cases"].each do |name, c|
      ev = c["ev"]
      assert_equal c["severity"], XDefend.feed_severity(ev), name
      assert_equal c["describe"], XDefend.describe_feed_event(ev), name
      # order-sensitive: JSON.generate keeps Hash insertion order, so keys AND their order must match
      assert_equal JSON.generate(c["ocsf"]), JSON.generate(XDefend.to_ocsf(ev, **opts(c["opts"]))), "to_ocsf: #{name}"
      assert_equal JSON.generate(c["ecs"]), JSON.generate(XDefend.to_ecs(ev, **opts(c["opts"]))), "to_ecs: #{name}"
      assert_equal JSON.generate(c["siem"]), JSON.generate(XDefend.to_siem_event(ev, **opts(c["opts"]))), "to_siem_event: #{name}"
    end
  end

  # the response_tripwire golden (scripts/gen-feeds-golden.mjs writes it from feeds.js): every row but the JS Worker's
  # scan_timeout gets feeds.js's own sentence and severity, every not_scannable reason included
  TRIP_GOLDEN = File.expand_path("../../python/tests/fixtures/tripwire_feed_golden.json", __dir__)

  def test_tripwire_rows_match_the_feeds_js_golden
    seen = {}
    load_json(TRIP_GOLDEN).each_with_index do |r, i|
      ev = r["ev"]
      next if ev["reason"] == "scan_timeout"
      assert_equal r["message"], XDefend.describe_feed_event(ev), "row #{i}"
      assert_equal r["severity"], XDefend.feed_severity(ev), "row #{i}"
      seen[ev["reason"]] = true if ev["action"] == "not_scannable" && ev["reason"]
    end
    %w[charset partial encoding offload upgrade unscanned async file stream buffer].each { |w| assert seen[w], "the golden has a not_scannable #{w} row" }
  end

  def test_symbol_keyed_event_and_float_timestamp_match
    ev = { type: "rule_match", action: "blocked", ruleId: "sql.union", ref: nil, method: "POST", path: "/api/pay",
           ip: "203.0.113.9", asn: 64_500, country: "US", userAgent: "ua/9", timestamp: 1_700_000_000_000.0 }
    c = load_json(FIX)["cases"]["block-full"]
    assert_equal JSON.generate(c["ocsf"]), JSON.generate(XDefend.to_ocsf(ev, product_version: "0.1.4", repo_id: "my-app"))
  end

  def test_ocsf_keys_are_schema_defined_and_ipless_evidence_satisfies_anyof
    skip "OCSF schema not in tree" unless File.exist?(OCSF_SCHEMA)
    schema = load_json(OCSF_SCHEMA)
    top = schema["properties"].keys
    evk = schema["$defs"]["evidences"]["properties"].keys
    anyof = schema["$defs"]["evidences"]["anyOf"]
    [{ "type" => "decoy_hit", "action" => "blocked", "ref" => "d1", "method" => "GET", "path" => "/a", "timestamp" => 2 },
     { "type" => "identity_denied", "action" => "observed", "method" => "GET", "path" => "/b", "timestamp" => 3 }].each do |ev|
      o = XDefend.to_ocsf(ev)
      o.each_key { |k| assert_includes top, k }
      o["evidences"][0].each_key { |k| assert_includes evk, k }
      assert(anyof.any? { |b| b["required"].all? { |k| o["evidences"][0].key?(k) } })
    end
  end

  # ---- on_event wired into the guard ---------------------------------------------------------------------------
  def test_default_off_no_sink_means_nothing_is_built
    d = guard(mode: :block).decide({ "method" => "GET", "url" => "/.env", "headers" => {}, "ip" => "203.0.113.1" })
    assert_equal 403, d["respond"]["status"]
    g = guard(mode: :block)
    assert_nil g.instance_variable_get(:@on_event)
    refute g.instance_variable_get(:@identity_deny)
  end

  def test_rule_match_event_shape_and_order
    got = []
    g = guard(mode: :block, on_event: ->(e) { got << e })
    g.decide({ "method" => "get", "url" => "/.env?x=hunter2", "headers" => { "user-agent" => "ua/1" }, "ip" => "203.0.113.1",
             "asn" => 64_500, "country" => "US" })
    assert_equal 1, got.size
    e = got[0]
    assert_equal %w[type action ruleId ref method path ip asn country userAgent timestamp], e.keys
    assert_equal "rule_match", e["type"]
    assert_equal "blocked", e["action"]
    assert_equal "/.env", e["path"] # never the query
    assert_equal "ua/1", e["userAgent"]
    assert_equal 1_700_000_000_123, e["timestamp"]
    assert_kind_of Integer, e["timestamp"]
    refute_includes JSON.generate(e), "hunter2"
  end

  def test_decoy_emits_exactly_one_event_and_never_a_rule_match
    got = []
    dec = XDefend.decoys(routes: [{ "path" => "/admin-old", "decoyId" => "d1" }])
    g = guard(mode: :block, decoys: dec, strict_uploads: true, on_event: ->(e) { got << e })
    d = g.decide({ "method" => "POST", "url" => "/admin-old", "headers" => {}, "ip" => "203.0.113.5", "unread" => "unscanned" })
    refute_nil d["respond"]
    assert_equal [%w[decoy_hit d1]], got.map { |e| [e["type"], e["ref"]] }
    # the source is now blocked: the early blocked-IP answer emits NOTHING (and never body.unscanned on top)
    got.clear
    d = g.decide({ "method" => "POST", "url" => "/up", "headers" => {}, "ip" => "203.0.113.5", "unread" => "unscanned" })
    assert_equal 403, d["respond"]["status"]
    assert_nil d["rule"]
    assert_empty got
  end

  def test_rate_limited_answer_emits_nothing
    got = []
    g = guard(mode: :block, rate_limit: { matches: 1, per_seconds: 60, hold_seconds: 60 }, on_event: ->(e) { got << e })
    3.times { g.decide({ "method" => "GET", "url" => "/.env", "headers" => {}, "ip" => "203.0.113.7" }) }
    d = g.decide({ "method" => "GET", "url" => "/.env", "headers" => {}, "ip" => "203.0.113.7" })
    assert_equal 429, d["respond"]["status"]
    assert_equal got.size, got.count { |e| e["type"] == "rule_match" }
    assert_operator got.size, :<, 4
  end

  def test_only_body_unscanned_reaches_on_event_among_body_rules
    got = []
    g = guard(mode: :block, strict_uploads: true, on_event: ->(e) { got << e })
    base = { "method" => "POST", "url" => "/up", "headers" => {}, "ip" => "203.0.113.2" }
    assert_equal "body.too-large", g.decide(base.merge("unread" => "too-large"))["rule"]
    assert_equal "body.encoding", g.decide(base.merge("unread" => "encoding"))["rule"]
    assert_equal "body.uninspectable", g.decide(base.merge("body" => XDefend::UNINSPECTABLE))["rule"]
    assert_equal "body.uninspectable", g.uninspectable_answer("203.0.113.2")["rule"]
    assert_empty got
    assert_equal "body.unscanned", g.decide(base.merge("unread" => "unscanned", "ip" => "203.0.113.3"))["rule"]
    assert_equal [%w[rule_match body.unscanned]], got.map { |e| [e["type"], e["ruleId"]] }
  end

  def test_raising_sink_and_raising_on_error_never_change_the_answer
    errs = []
    g = guard(mode: :block, on_event: ->(_e) { raise "sink down" }, on_error: ->(e) { errs << e.message })
    assert_equal 403, g.decide({ "method" => "GET", "url" => "/.env", "headers" => {}, "ip" => "203.0.113.1" })["respond"]["status"]
    assert_equal ["sink down"], errs
    g2 = guard(mode: :observe, on_event: ->(_e) { raise "x" }, on_error: ->(_e) { raise "y" })
    assert_nil g2.decide({ "method" => "GET", "url" => "/ok", "headers" => {}, "ip" => "203.0.113.1" })["respond"]
  end

  def test_event_strings_are_valid_utf8_and_every_formatter_encodes
    bad = ["\xff\xfe".b, (+"\xff\xfe").force_encoding(Encoding::UTF_8), ("a" * 511 + "\xe2\x82\xac").b]
    bad.each do |ua|
      got = []
      g = guard(mode: :observe, on_event: ->(e) { got << e })
      g.decide({ "method" => (+"G\xffT").force_encoding(Encoding::UTF_8), "url" => "/.env", "headers" => { "user-agent" => ua },
               "ip" => "\xff1.2.3.4".b, "country" => "\xfe".b })
      assert_equal 1, got.size
      e = got[0]
      %w[method path ip country userAgent].each do |k|
        assert_equal Encoding::UTF_8, e[k].encoding, k
        assert e[k].valid_encoding?, k
      end
      assert_operator e["userAgent"].length, :<=, 512
      JSON.generate(e)
      [XDefend.to_ocsf(e), XDefend.to_ecs(e), XDefend.to_siem_event(e)].each { |o| assert JSON.generate(o).valid_encoding? }
    end
  end

  def test_ev_text_cuts_at_a_character_boundary
    s = XDefend.ev_text(("a" * 511 + "€€").b, 512)
    assert s.valid_encoding?
    assert_equal 512, s.length
    assert s.end_with?("€")
    assert_equal "ÿ", XDefend.ev_text("\xff".b.force_encoding(Encoding::ISO_8859_1))
  end
end
