# frozen_string_literal: true

# Canary locations (docs/CANARY-LOCATIONS.md) in the Ruby port: config-time validation, the hit / event / AVAD field, the
# mint helper, and the replay of ../conformance/canary-location-cases.json (one shared file, no per-port copy), gated on
# the capability "canaryLocation" this port advertises.
require_relative "helper"

class TestCanaryLocation < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "canary-location-cases.json"))
  CAPS = %w[canaryLocation].freeze
  NOW = 1_766_800_000_000

  def gate
    missing = CASES.fetch("requires", []) - CAPS
    skip("requires capability not advertised: #{missing.join(', ')}") unless missing.empty?
  end

  def cfg(list)
    list.map { |c| c.reject { |k, _| k == "value" } }
  end

  # JS JSON drops undefined fields (asn, country unset); a nil decoyLocation would be a bug, checked separately
  def as_json(ev)
    ev.reject { |k, v| v.nil? && !%w[ruleId ref].include?(k) }
  end

  def guard(decoys, events)
    XDefend.create(mode: "block", hints: false, decoys: decoys, now: -> { NOW }, on_event: ->(e) { events << e })
  end

  def test_one_list_everywhere
    gate
    assert_equal CASES["locations"], XDefend::DecoyGuard::CANARY_LOCATIONS
    assert_equal CASES["locations"], XDefend::Guard::CANARY_LOCATIONS_GUARD
    assert_equal CASES["locations"], XDefend::Avad::AVAD_PLACEMENTS
    js = File.read(File.join(REPO, "client.js"), mode: "r:UTF-8")
    vendor = js[/const VENDOR_KEY_PREFIXES = Object\.freeze\(\[([^\]]+)\]\)/, 1].split(",").map { |v| v.strip.delete('"') }
    assert_equal vendor, XDefend::DecoyGuard::VENDOR_KEY_PREFIXES
    assert_equal js[/const B62 = "([^"]+)"/, 1], XDefend::DecoyGuard::B62
  end

  def test_every_config_vector
    gate
    CASES["config"].each do |c|
      if c["refused"]
        e = assert_raises(ArgumentError, c["id"]) { XDefend.decoys(canaries: cfg(c["canaries"])) }
        assert_match(/decoy guard: canary/, e.message, c["id"])
      else
        XDefend.decoys(canaries: cfg(c["canaries"]))
      end
    end
  end

  def test_config_error_names_allowed_values_refuses_non_strings_and_none_vs_location
    e = assert_raises(ArgumentError) { XDefend.decoys(canaries: [{ "decoyId" => "x", "sha256" => "a" * 64, "location" => "desktop" }]) }
    assert_match(/env_file, client_bundle/, e.message)
    [true, false, 0, 7, 1.5, ["env_file"], "", :env_file, "ENV_FILE"].each do |bad|
      assert_raises(ArgumentError, bad.inspect) { XDefend.decoys(canaries: [{ "decoyId" => "x", "sha256" => "a" * 64, "location" => bad }]) }
    end
    e = assert_raises(ArgumentError) do
      XDefend.decoys(canaries: [{ "decoyId" => "x", "sha256" => "a" * 64 }, { "decoyId" => "y", "sha256" => "A" * 64, "location" => "env_file" }])
    end
    assert_match(/two different locations/, e.message)
    XDefend.decoys(canaries: [{ decoyId: "x", sha256: "a" * 64, location: "db_row" }]) # symbol keys read too
  end

  def test_every_hit_vector_replays_through_the_real_guard
    gate
    CASES["hits"].each do |h|
      decoys = XDefend.decoys(routes: h["routes"] || [], canaries: cfg(h["canaries"]))
      got = decoys.inspect_request(h["request"].dup)
      # the vectors predate the canary hit's header / scheme (pinned by conformance/decoy-presented-cases.json): compared
      # without them
      got = got.reject { |k, _| %w[header scheme].include?(k) } if got
      h["inspect"].nil? ? assert_nil(got, h["id"]) : assert_equal(h["inspect"], got, "#{h['id']}: inspect")
      events = []
      d = guard(decoys, events).decide(h["request"].dup)
      r = d["respond"]
      if h["respond"].nil?
        assert_nil r, "#{h['id']}: respond"
      else
        assert_equal h["respond"], { "status" => r["status"], "text" => r["text"] }, "#{h['id']}: respond"
      end
      ev = events.find { |e| e["type"] == "decoy_hit" }
      if h["event"].nil?
        assert_nil ev, h["id"]
        next
      end
      assert_equal h["event"], as_json(ev), "#{h['id']}: event"
      refute ev.key?("decoyLocation"), h["id"] unless h["event"].key?("decoyLocation")
      assert_equal h["avad"], XDefend.to_avad(ev, { "id" => h["avad"]["id"] }), "#{h['id']}: avad"
    end
  end

  def test_every_mapper_vector
    gate
    CASES["mapper"].each do |name, m|
      assert_equal m["avad"], XDefend.to_avad(m["ev"], m["opts"]), name
      assert_equal JSON.generate(m["avad"]), JSON.generate(XDefend.to_avad(m["ev"], m["opts"])), name
    end
  end

  def test_no_location_has_no_location_keys
    v = "acme_NOLOC_1234567890"
    decoys = XDefend.decoys(canaries: [{ "decoyId" => "d", "sha256" => XDefend::DecoyGuard.canary_sha256(v) }])
    req = { "method" => "GET", "url" => "/", "headers" => { "authorization" => "Bearer #{v}" }, "ip" => "203.0.113.9" }
    assert_equal({ "decoyId" => "d", "kind" => "canary", "header" => "authorization", "scheme" => "bearer" }, decoys.inspect_request(req.dup))
    events = []
    guard(decoys, events).decide(req.dup)
    refute events[0].key?("decoyLocation")
    refute XDefend.to_avad(events[0], { "id" => "00000000-0000-4000-8000-000000000001" })["decoy"].key?("placement")
  end

  class Custom
    def initialize(hit)
      @hit = hit
    end

    def inspect_request(_info)
      @hit.dup
    end

    def blocked?(_ip)
      false
    end

    def is_blocked(_ip)
      false
    end
  end

  def test_custom_decoys_cannot_inject_a_location
    [{ "decoyId" => "d", "kind" => "canary", "location" => "env_file\n<script>" },
     { "decoyId" => "d", "kind" => "canary", "location" => 7 },
     { "decoyId" => "d", "kind" => "route", "location" => "env_file" }].each do |hit|
      events = []
      guard(Custom.new(hit), events).decide({ "method" => "GET", "url" => "/", "headers" => {}, "ip" => "203.0.113.8" })
      ev = events.find { |e| e["type"] == "decoy_hit" }
      refute_nil ev, hit.inspect
      refute ev.key?("decoyLocation"), hit.inspect
    end
  end

  def test_mint_canaries_rules
    out = XDefend.mint_canaries(%w[env_file client_bundle log_line], prefix: "acme_svc_", id_prefix: "acme-")
    assert_equal %w[acme-env_file acme-client_bundle acme-log_line], out["plant"].map { |p| p["decoyId"] }
    out["plant"].zip(out["canaries"]).each do |p, c|
      assert_match(/\Aacme_svc_[0-9A-Za-z]{32}\z/, p["value"])
      assert_equal({ "decoyId" => p["decoyId"], "sha256" => XDefend::DecoyGuard.canary_sha256(p["value"]), "location" => p["location"] }, c)
    end
    assert_equal 3, out["plant"].map { |p| p["value"] }.uniq.size
    assert_equal "canary-db_row", XDefend.mint_canaries(["db_row"], prefix: "intk_")["canaries"][0]["decoyId"]
    assert_equal 5 + 16, XDefend.mint_canaries(["db_row"], prefix: "intk_", length: 16)["plant"][0]["value"].length
    assert_equal 5 + 128, XDefend.mint_canaries(["db_row"], prefix: "intk_", length: 128)["plant"][0]["value"].length
    decoys = XDefend.decoys(canaries: out["canaries"])
    hit = decoys.inspect_request({ "url" => "/", "headers" => { "authorization" => "Bearer #{out['plant'][2]['value']}" } })
    assert_equal({ "decoyId" => "acme-log_line", "kind" => "canary", "header" => "authorization", "scheme" => "bearer", "location" => "log_line" }, hit)
    [
      [[], { prefix: "acme_" }, "non-empty"],
      [["desktop"], { prefix: "acme_" }, "not one of"],
      [%w[env_file env_file], { prefix: "acme_" }, "listed twice"],
      [["env_file"], {}, "prefix is required"],
      [["env_file"], { prefix: "a" }, "prefix is required"],
      [["env_file"], { prefix: "abc\nsk_live_" }, "prefix is required"],
      [["env_file"], { prefix: "abc\n" }, "prefix is required"],
      [["env_file"], { prefix: "1abc" }, "prefix is required"],
      [["env_file"], { prefix: "a" * 17 }, "prefix is required"],
      [["env_file"], { prefix: "SK_LIVE_x" }, "real vendor key"],
      [["env_file"], { prefix: "AKIAxyz" }, "real vendor key"],
      [["env_file"], { prefix: "sk-anything" }, "real vendor key"],
      [["env_file"], { prefix: "acme_", length: 15 }, "length"],
      [["env_file"], { prefix: "acme_", length: 129 }, "length"],
      [["env_file"], { prefix: "acme_", length: 32.0 }, "length"]
    ].each do |locs, kw, msg|
      e = assert_raises(ArgumentError, "#{locs.inspect} #{kw.inspect}") { XDefend.mint_canaries(locs, **kw) }
      assert_includes e.message, msg
    end
  end
  # review PR #106: a canary given as a Struct (or any object with the readers) worked before locations; it must still
  # work, with or without a location member, and anything else is refused at config time with a clear error
  def test_struct_and_reader_canaries_are_accepted_and_other_objects_refused
    value = "acme_svc_struct_canary_value_123456"
    sha = XDefend::DecoyGuard.canary_sha256(value)
    req = { "url" => "/", "headers" => { "authorization" => "Bearer #{value}" } }
    two = Struct.new(:decoyId, :sha256)
    three = Struct.new(:decoyId, :sha256, :location)
    reader = Class.new do
      def initialize(sha) = @sha = sha
      def decoyId = "d-reader"
      def sha256 = @sha
      def location = "log_line"
    end
    assert_equal({ "decoyId" => "d2", "kind" => "canary", "header" => "authorization", "scheme" => "bearer" }, XDefend.decoys(canaries: [two.new("d2", sha)]).inspect_request(req.dup))
    assert_equal({ "decoyId" => "d3", "kind" => "canary", "header" => "authorization", "scheme" => "bearer", "location" => "env_file" },
                 XDefend.decoys(canaries: [three.new("d3", sha, "env_file")]).inspect_request(req.dup))
    assert_equal({ "decoyId" => "d3", "kind" => "canary", "header" => "authorization", "scheme" => "bearer" }, XDefend.decoys(canaries: [three.new("d3", sha, nil)]).inspect_request(req.dup))
    assert_equal({ "decoyId" => "d-reader", "kind" => "canary", "header" => "authorization", "scheme" => "bearer", "location" => "log_line" },
                 XDefend.decoys(canaries: [reader.new(sha)]).inspect_request(req.dup))
    assert_raises(ArgumentError) { XDefend.decoys(canaries: [three.new("d3", sha, "desktop")]) } # the location is still checked
    [42, "a" * 64, nil, Object.new].each do |bad|
      e = assert_raises(ArgumentError, bad.inspect) { XDefend.decoys(canaries: [bad]) }
      assert_match(/Hash.*or an object answering decoyId and sha256/, e.message)
    end
    # review PR #107: a Hash-like wrapper ([] + key?, not a Hash) booted on main and must keep booting
    hashlike = Class.new do
      def initialize(h) = @h = h
      def [](k) = @h[k]
      def key?(k) = @h.key?(k)
    end
    assert_equal({ "decoyId" => "d-hl", "kind" => "canary", "header" => "authorization", "scheme" => "bearer" },
                 XDefend.decoys(canaries: [hashlike.new({ "decoyId" => "d-hl", "sha256" => sha })]).inspect_request(req.dup))
  end

  # conformance/decoy-presented-cases.json guard[] (W12A presentedScheme): a GET /app with the case's headers; the canary
  # hit's decoyId, header (lower-case) and scheme, the strongest match winning (client.js presentationRank), or no hit
  def test_w12a_presented_header_and_scheme_vectors
    dp = JSON.parse(File.read(File.expand_path("../../conformance/decoy-presented-cases.json", __dir__)))
    canaries = dp["defaults"]["canaries"].map { |c| { "decoyId" => c["decoyId"], "sha256" => c["sha256"] } }
    dp["defaults"]["canaries"].each { |c| assert_equal c["sha256"], XDefend::DecoyGuard.canary_sha256(c["value"]) }
    dp["guard"].each do |c|
      opts = { canaries: canaries }
      opts[:credential_headers] = c["credentialHeaders"] if c.key?("credentialHeaders")
      got = XDefend.decoys(**opts).inspect_request({ "method" => "GET", "url" => "/app", "headers" => c["headers"], "ip" => "203.0.113.9" })
      if c["hit"].nil?
        assert_nil got, c["id"]
      else
        assert_equal c["hit"], got.slice("decoyId", "header", "scheme"), c["id"]
        assert_equal "canary", got["kind"], c["id"]
        assert_equal %w[decoyId kind header scheme], got.keys.first(4), "#{c['id']}: key order"
      end
    end
  end

  # conformance/decoy-route-canary-cases.json (W13C row 79, list 58): a decoy route hit that also presents a canary
  # carries it as "canary"; a live guard with a console reporter reports both touches, a canary with presented*
  class RcTrips
    attr_reader :trips
    def initialize = @trips = []
    def trip(id, req) = @trips << [id, req["presentedHeader"], req["presentedScheme"]]
  end

  class RcConsole
    def attach(_s) = nil
    def event(*) = nil
    def tick = nil
    def pull = nil
    def drain(*) = true
  end

  def test_w13c_route_canary_vectors
    rc = JSON.parse(File.read(File.expand_path("../../conformance/decoy-route-canary-cases.json", __dir__)))
    canaries = rc["defaults"]["canaries"].map { |c| { "decoyId" => c["decoyId"], "sha256" => c["sha256"] } }
    rc["cases"].each do |c|
      info = { "method" => "GET", "url" => c["path"], "headers" => c["headers"], "ip" => "203.0.113.9" }
      got = XDefend.decoys(routes: rc["defaults"]["routes"], canaries: canaries).inspect_request(info.dup)
      if c["hit"].nil?
        assert_nil got, c["id"]
      else
        assert_equal c["hit"], c["hit"]["kind"] == "route" ? got : got.slice("decoyId", "kind"), c["id"] # a route hit's fields are unchanged
      end
      also = XDefend.decoys(routes: rc["defaults"]["routes"], canaries: canaries).canary_of(info.dup)
      if c["canary"].nil?
        assert(also.nil? || got.nil? || got["kind"] == "canary", "#{c['id']}: canary")
      else
        assert_equal c["canary"], also.slice("decoyId", "header", "scheme"), c["id"]
      end
      # the live guard: with a console reporter every touch reaches the decoy guard's reporter, in order
      rep = RcTrips.new
      g = XDefend.create(reporter: RcConsole.new, hints: false, rate_limit: false, mode: "block",
                         decoys: XDefend.decoys(routes: rc["defaults"]["routes"], canaries: canaries, reporter: rep))
      d = g.decide(info.dup)
      assert_equal c["trips"], rep.trips, "#{c['id']}: trips"
      assert_equal 404, d["respond"]["status"], "#{c['id']}: a route hit stays the route's 404" if c["hit"] && c["hit"]["kind"] == "route"
      # local-only mode (no console reporter): nothing is reported
      rep2 = RcTrips.new
      XDefend.create(hints: false, rate_limit: false, decoys: XDefend.decoys(routes: rc["defaults"]["routes"], canaries: canaries, reporter: rep2)).decide(info.dup)
      assert_equal [], rep2.trips, "#{c['id']}: local-only"
    end
  end

  def test_w13c_decoy_reporter_option
    # the raw console options still belong to the console plug-in; reporter: needs trip
    assert_raises(ArgumentError) { XDefend.decoys(report_url: "https://x") }
    assert_raises(ArgumentError) { XDefend.decoys(reporter: Object.new) }
    # a reporter that raises reaches on_error, never the caller; the local block still holds
    errs = []
    bad = Class.new { def trip(*) = raise("boom") }.new
    dg = XDefend.decoys(routes: [{ "decoyId" => "d", "path" => "/x" }], block_seconds: 60, reporter: bad, on_error: ->(e) { errs << e.message })
    assert_equal 0, dg.report("d", { "ip" => "203.0.113.7" })
    assert_equal ["boom"], errs
    assert dg.blocked?("203.0.113.7")
  end
  # W13C-F (REVIEW-XD-PR124 MEDIUM 3): a canary check that raises (a Regexp timeout included) never suppresses the route report
  def test_w13cf_raising_canary_of_still_reports_the_route_first
    [XDefend::Rules::TIMEOUT_ERROR, RuntimeError].each do |klass|
      rep = RcTrips.new
      dg = XDefend.decoys(routes: [{ "decoyId" => "rc-route", "path" => "/admin-old" }], reporter: rep)
      dg.define_singleton_method(:canary_of) { |_| raise klass, "canary boom" }
      errs = []
      g = XDefend.create(reporter: RcConsole.new, hints: false, rate_limit: false, mode: "block", decoys: dg, on_error: ->(e) { errs << e.message })
      d = g.decide({ "method" => "GET", "url" => "/admin-old", "headers" => { "authorization" => "Bearer x" }, "ip" => "203.0.113.9" })
      assert_equal 404, d["respond"]["status"], klass.name
      assert_equal [["rc-route", nil, nil]], rep.trips, "#{klass.name}: the route trip still arrives"
      assert_includes errs, "canary boom", klass.name
    end
  end
  # W13C-F (REVIEW-XD-PR124 LOWs): honey_read reports only with a console reporter (as decide); a block_ip raise
  # never skips the report
  def test_w13cf_honey_read_reports_only_with_a_console_reporter
    info = { "method" => "GET", "url" => "/orders/7", "headers" => {}, "ip" => "203.0.113.9" }
    rep = RcTrips.new
    g = XDefend.create(reporter: RcConsole.new, hints: false, rate_limit: false, mode: "block",
                       decoys: XDefend.decoys(records: [{ "ref" => "r1", "decoyId" => "honey-1" }], reporter: rep))
    assert_equal({ "decoyId" => "honey-1" }, g.honey_read("r1", info.dup))
    assert_equal [["honey-1", nil, nil]], rep.trips
    # local-only (no console reporter on the live guard): nothing is reported; the decoy guard's own block still holds
    rep2 = RcTrips.new
    dg2 = XDefend.decoys(records: [{ "ref" => "r1", "decoyId" => "honey-1" }], block_seconds: 60, reporter: rep2)
    g2 = XDefend.create(hints: false, rate_limit: false, decoys: dg2)
    assert_equal({ "decoyId" => "honey-1" }, g2.honey_read("r1", info.dup))
    assert_equal [], rep2.trips, "local-only reports nothing"
    assert dg2.blocked?("203.0.113.9"), "the decoy guard's local block holds"
  end

  def test_w13cf_honey_read_block_ip_raise_still_reports
    rep = RcTrips.new
    errs = []
    g = XDefend.create(reporter: RcConsole.new, hints: false, rate_limit: false, mode: "block", on_error: ->(e) { errs << e.message },
                       decoys: XDefend.decoys(records: [{ "ref" => "r1", "decoyId" => "honey-1" }], reporter: rep))
    g.define_singleton_method(:block_ip) { |*| raise "block boom" }
    assert_equal({ "decoyId" => "honey-1" }, g.honey_read("r1", { "method" => "GET", "url" => "/o", "headers" => {}, "ip" => "203.0.113.9" }))
    assert_equal [["honey-1", nil, nil]], rep.trips
    assert_includes errs, "block boom"
  end
end
