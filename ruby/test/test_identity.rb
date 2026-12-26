# frozen_string_literal: true

# XDefend identity deny-list: hash_identity, identity_of + deny_list, header_values, IDENTITY_SCAN_CAP, redaction.
require "set"
require_relative "server_helper"

class TestIdentity < Minitest::Test
  SECRET = "s3cr3t-key-DO-NOT-LEAK"
  FIX = File.expand_path("fixtures/feeds_golden.json", __dir__)

  def tok(v)
    XDefend.hash_identity(SECRET, v)
  end

  def guard(**o)
    XDefend.create(hints: false, now: -> { 1000 }, **o)
  end

  def req(key = nil, url = "/ok")
    { "method" => "GET", "url" => url, "headers" => key ? { "x-api-key" => key } : {}, "ip" => "203.0.113.9" }
  end

  def by_key
    ->(info) { XDefend.header_values(info, "X-Api-Key").map { |k| tok(k) } }
  end

  def test_hmac_matches_the_node_golden_vector
    h = load_json(FIX)["hmac"]
    assert_equal h["token"], XDefend.hash_identity(h["secret"], h["value"])
    assert_equal h["token"], XDefend::Identity::Hasher.new(h["secret"]).call(h["value"])
    long = "k" * 100 # a key longer than the SHA-256 block is hashed first (RFC 2104)
    assert_match(/\A[0-9a-f]{64}\z/, XDefend.hash_identity(long, "v"))
    refute_equal XDefend.hash_identity(long, "v"), XDefend.hash_identity("k" * 99, "v")
  end

  def test_hash_identity_rejects_bad_input_without_echoing_the_secret
    [[SECRET, ""], [SECRET, nil], ["", "v"], [nil, "v"]].each do |s, v|
      e = assert_raises(ArgumentError) { XDefend.hash_identity(s, v) }
      refute_includes e.message, SECRET
    end
    hasher = XDefend::Identity::Hasher.new(SECRET)
    e = assert_raises(ArgumentError) { hasher.call(nil) }
    refute_includes e.message, SECRET
    [hasher.inspect, hasher.to_s, "#{hasher}", [hasher].inspect].each { |s| refute_includes s, SECRET }
    assert_empty hasher.instance_variables
  end

  def test_default_off_and_half_configured_is_off
    assert_nil guard(mode: :block).decide(req("k"))["respond"]
    assert_nil guard(mode: :block, deny_list: [tok("k")]).decide(req("k"))["respond"]
    assert_nil guard(mode: :block, identity_of: by_key).decide(req("k"))["respond"]
    assert_nil guard(mode: :block, identity_of: by_key, deny_list: []).decide(req("k"))["respond"]
  end

  def test_deny_list_validation
    assert_raises(ArgumentError) { guard(deny_list: "tok") }
    assert_raises(ArgumentError) { guard(deny_list: { "a" => 1 }) }
    assert_raises(ArgumentError) { guard(deny_list: [1, 2]) }
    assert_raises(ArgumentError) { guard(identity_of: "nope", deny_list: ["a"]) }
    assert_raises(ArgumentError) { guard(on_event: 42) }
    guard(identity_of: by_key, deny_list: Set.new(["a"]), identityTimeoutMs: 999_999)
  end

  def test_block_mode_denies_and_emits_one_local_event
    got = []
    g = guard(mode: :block, strict_uploads: true, identity_of: by_key, deny_list: [tok("revoked")], on_event: ->(e) { got << e })
    d = g.decide(req("revoked", "/.env").merge("unread" => "unscanned"))
    assert_equal 403, d["respond"]["status"]
    assert_equal "identity.denied", d["rule"]
    assert_equal ["identity_denied"], got.map { |e| e["type"] } # one request = one event (no rule_match on top)
    refute_includes JSON.generate(got), tok("revoked")
    refute_includes JSON.generate(got), "revoked"
    refute_includes JSON.generate(got), SECRET
    assert_nil g.decide(req("fine"))["respond"]
    assert_equal 0, g.sources["blocked"] # never blocks the source
  end

  def test_observe_mode_records_and_falls_through
    got = []
    g = guard(identity_of: by_key, deny_list: [tok("revoked")], on_event: ->(e) { got << e })
    d = g.decide(req("revoked", "/.env"))
    assert_nil d["respond"]
    assert_equal [%w[identity_denied observed], %w[rule_match observed]], got.map { |e| [e["type"], e["action"]] }
  end

  def test_raising_identity_of_fails_open_and_calls_on_error_then_still_denies
    errs = []
    n = 0
    flaky = lambda do |info|
      n += 1
      raise "identity backend down" if n.odd?
      by_key.call(info)
    end
    g = guard(mode: :block, identity_of: flaky, deny_list: [tok("revoked")], on_error: ->(e) { errs << e.message })
    assert_nil g.decide(req("revoked"))["respond"]
    assert_equal ["identity backend down"], errs
    assert_equal 403, g.decide(req("revoked"))["respond"]["status"] # no slot or state left taken by the raise
  end

  def test_concurrent_requests_are_all_checked_inline_never_skipped
    g = guard(mode: :block, identity_of: by_key, deny_list: [tok("revoked")])
    results = Queue.new
    Array.new(100) { Thread.new { results << g.decide(req("revoked"))["rule"] } }.each(&:join)
    rules = Array.new(100) { results.pop }
    assert_equal ["identity.denied"] * 100, rules
  end

  def test_identity_scan_cap_is_1024_a_silent_short_circuit
    assert_equal 1024, XDefend::IDENTITY_SCAN_CAP
    t = tok("revoked")
    errs = []
    g = guard(mode: :block, identity_of: ->(info) { info["toks"] }, deny_list: [t], on_error: ->(e) { errs << e })
    caught = Array.new(1023, nil) + [t]
    missed = Array.new(1024, "") + [t]
    assert_equal "identity.denied", g.decide(req.merge("toks" => caught))["rule"]
    assert_nil g.decide(req.merge("toks" => missed))["respond"] # past the cap: not examined, NOT fail-closed
    assert_equal "identity.denied", g.decide(req.merge("toks" => { "a" => 1, "s" => t }))["rule"]
    assert_empty errs
  end

  def test_header_values_reads_each_value_of_a_repeated_header
    info = { "headers" => { "X-Api-Key" => %w[good revoked], "cookie" => "a=1" } }
    assert_equal %w[good revoked], XDefend.header_values(info, "x-api-key")
    assert_equal %w[good revoked], XDefend.header_values({ "headers" => { "x-api-key" => "good, revoked" } }, "X-API-KEY").last(2)
    assert_equal [], XDefend.header_values({}, "x")
  end

  def test_duplicated_x_api_key_through_a_real_rack_server_is_denied
    g = guard(mode: :block, identity_of: by_key, deny_list: [tok("revoked")])
    seen = nil
    app = lambda do |env|
      seen = env["HTTP_X_API_KEY"]
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end
    status, = Srv.through(g, "GET", "/ok", [%w[X-Api-Key good], %w[X-Api-Key revoked]], app: app)
    assert_equal 403, status # the denied token was the SECOND value of a repeated header
    status, = Srv.through(g, "GET", "/ok", [%w[X-Api-Key revoked], %w[X-Api-Key good]])
    assert_equal 403, status
    status, = Srv.through(g, "GET", "/ok", [%w[X-Api-Key good], %w[X-Api-Key fine]], app: app)
    assert_equal 200, status
    puts "\n[puma #{Puma::Const::PUMA_VERSION}] a repeated X-Api-Key reaches Rack as #{seen.inspect}"
  end

  def test_guard_inspect_never_shows_secret_tokens_or_callables
    t = tok("revoked")
    g = guard(identity_of: ->(_i) { XDefend.hash_identity(SECRET, "x") }, deny_list: [t], on_event: ->(_e) {})
    [g.inspect, g.to_s, "#{g}", [g].inspect].each do |s|
      refute_includes s, t
      refute_includes s, SECRET
      assert_includes s, "[callable]"
    end
    e = assert_raises(NoMethodError) { g.no_such_method }
    refute_includes e.message, t
  end

  def test_identity_deny_never_reaches_a_network_path
    src = File.read(File.expand_path("../lib/xdefend/guard.rb", __dir__))
    refute_match(/Net::HTTP|TCPSocket|URI\.open|require "net/, src)
    refute_match(/Net::HTTP|TCPSocket|require "net|require "socket/, File.read(File.expand_path("../lib/xdefend/identity.rb", __dir__)))
    refute_match(/Net::HTTP|TCPSocket|require "net|require "socket/, File.read(File.expand_path("../lib/xdefend/feeds.rb", __dir__)))
    assert_raises(ArgumentError) { guard(reporter: Object.new) } # a reporter must have attach / event / tick / pull / drain
  end

  README = File.expand_path("../README.md", __dir__)
  # the README "Identity deny-list" identity_of, VERBATIM (test_readme_identity_of_is_the_tested_one pins it)
  README_IDENTITY_OF = <<~'RUBY'.chomp
    identity_of: ->(info) {
      [*auth_key.call(info), *XDefend.header_values(info, "x-api-key")] # the authenticated value FIRST, then the rest
        .grep(String).map { |k| k.b.strip }.reject(&:empty?).uniq       # bytes: never raises; skip empty (call("") raises)
        .first(XDefend::IDENTITY_SCAN_CAP).map { |k| hasher.call(k) }   # values past the 1,024 cap are not examined
    },
  RUBY

  # builds the README lambda with the given hasher and auth_key in scope
  def readme_identity_of(hasher, auth_key)
    eval("{ #{README_IDENTITY_OF} }", binding, README)[:identity_of] # rubocop:disable Security/Eval
  end

  def readme_auth_key
    ->(info) { (info["headers"] || {})["x-api-key"] }
  end

  def test_readme_identity_of_is_the_tested_one
    assert_includes File.read(README), README_IDENTITY_OF.gsub(/^/, "  ")
    assert_includes File.read(README), 'auth_key = ->(info) { (info["headers"] || {})["x-api-key"] }'
  end

  def test_readme_example_denies_a_revoked_key_next_to_an_empty_duplicate
    hasher = XDefend::Identity::Hasher.new(SECRET)
    assert_raises(ArgumentError) { hasher.call("") } # why the example skips empty values
    g = guard(mode: :block, identity_of: readme_identity_of(hasher, readme_auth_key), deny_list: [tok("revoked")])
    [["revoked", ""], ["", "revoked"], ["revoked", "  "], "revoked", ", revoked", "revoked, ",
     (+"\xff , revoked").force_encoding(Encoding::UTF_8)].each do |v|
      assert_equal "identity.denied", g.decide(req(v))["rule"], v.inspect
    end
    assert_nil g.decide(req(["", "fine"]))["respond"]
    assert_nil g.decide(req(""))["respond"]
  end

  def test_readme_pattern_puts_the_authenticated_piece_first_past_the_cap
    hasher = XDefend::Identity::Hasher.new(SECRET)
    padded = ((0..1100).map(&:to_s) + ["revoked"]).join(", ") # the revoked key is piece 1102, past the 1,024 cap
    plain = guard(mode: :block, identity_of: ->(i) { XDefend.header_values(i, "x-api-key").map { |k| hasher.call(k) } },
                  deny_list: [tok("revoked")])
    assert_nil plain.decide(req(padded))["respond"] # header position alone cannot see it (the cap is intentional)
    last_piece = ->(info) { info["headers"]["x-api-key"].split(",").last } # an app where the last value wins
    g = guard(mode: :block, identity_of: readme_identity_of(hasher, last_piece), deny_list: [tok("revoked")])
    assert_equal "identity.denied", g.decide(req(padded))["rule"]
  end

  def test_header_values_is_capped_so_hashing_each_piece_stays_bounded
    huge = (0...20_000).map { |n| n.to_s(36) }.join(", ")
    vals = XDefend.header_values({ "headers" => { "x-api-key" => huge } }, "x-api-key")
    assert_operator vals.length, :<=, XDefend::IDENTITY_SCAN_CAP
    assert_equal huge, vals.first # the whole value first, then the first pieces
    arr = XDefend.header_values({ "headers" => { "x-api-key" => (0...5000).map(&:to_s) } }, "x-api-key")
    assert_equal XDefend::IDENTITY_SCAN_CAP, arr.length
    hasher = XDefend::Identity::Hasher.new(SECRET)
    calls = 0
    counting = Object.new
    counting.define_singleton_method(:call) { |k| calls += 1; hasher.call(k) }
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    toks = readme_identity_of(counting, readme_auth_key).call(req(huge))
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    assert_operator calls, :<=, XDefend::IDENTITY_SCAN_CAP
    assert_equal calls, toks.length
    assert_operator took, :<, 1.0, "identity_of over a 20,000-piece header took #{took}s"
  end

  def test_hasher_precomputed_pads_match_hash_identity_and_long_keys
    long = "k" * 100
    assert_equal tok("revoked"), XDefend::Identity::Hasher.new(SECRET).call("revoked")
    assert_equal XDefend.hash_identity(long, "j\u00f6rg"), XDefend::Identity::Hasher.new(long).call("j\u00f6rg")
    require "openssl"
    assert_equal OpenSSL::HMAC.hexdigest("SHA256", long, "v"), XDefend::Identity::Hasher.new(long).call("v")
  end

  def test_header_values_never_raises_on_invalid_utf8
    bad = (+"\xff , revoked").force_encoding(Encoding::UTF_8)
    refute bad.valid_encoding?
    vals = XDefend.header_values({ "headers" => { "x-api-key" => bad } }, "x-api-key")
    assert_includes vals, "revoked"
    g = guard(mode: :block, identity_of: by_key, deny_list: [tok("revoked"), tok(bad)])
    assert_equal "identity.denied", g.decide(req(bad))["rule"]
  end

  def test_marshal_refuses_to_dump_a_hasher
    h = XDefend::Identity::Hasher.new(SECRET)
    e = assert_raises(TypeError) { Marshal.dump(h) }
    refute_includes e.message, SECRET
    assert_raises(TypeError) { Marshal.dump([h]) }
    assert_empty h.instance_variables
  end

  def test_mutating_the_callers_deny_list_after_create_has_no_effect
    list = [tok("revoked")]
    g = guard(mode: :block, identity_of: by_key, deny_list: list)
    list.clear << tok("other")
    assert_equal "identity.denied", g.decide(req("revoked"))["rule"]
    assert_nil g.decide(req("other"))["respond"]
  end

  def test_identity_of_raising_regexp_timeout_fails_open
    skip "Regexp::TimeoutError needs Ruby 3.2+" unless defined?(Regexp::TimeoutError)
    errs = []
    g = guard(mode: :block, identity_of: ->(_) { raise Regexp::TimeoutError, "slow" }, deny_list: [tok("revoked")],
              on_error: ->(e) { errs << e.class })
    assert_nil g.decide(req("revoked"))["respond"]
    assert_equal [Regexp::TimeoutError], errs
  end
end
