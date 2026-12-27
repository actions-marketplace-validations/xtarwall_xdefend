# frozen_string_literal: true

# AVAD 0.2 (open agent-defence spec) level 1 in the Ruby port: conformance/avad-cases.json (generated from avad.js)
# replayed whole, and the spec's section 8 L1 buyer test through the real guard: touch the decoy route and present the
# canary, see two events with the right fields, a keyed hash and no secret. Plus the PR #100 review findings, as
# requirements: path parameters never reach the wire, and a raising or async-returning event_identity never breaks or
# blocks the guard.
require_relative "helper"

class TestAvad < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "avad-cases.json"))
  ORDER = %w[spec id time signal class identity decoy http source].freeze
  HEX = "a" * 64

  def test_every_vector_maps_to_the_same_event_key_order_included
    assert_operator CASES["events"].size, :>=, 30
    CASES["events"].each do |name, c|
      got = XDefend.to_avad(c["ev"], c["opts"])
      assert_equal c["avad"], got, name
      assert_equal JSON.generate(c["avad"]), JSON.generate(got), "byte-identical JSON: #{name}"
      assert_equal ORDER & got.keys, got.keys, name
    end
  end

  def test_inert_identity_helper_random_id_and_spec
    CASES["inert"].each { |v| assert_equal v["out"], XDefend.avad_inert(v["input"], v["cap"]), v["input"].inspect }
    i = CASES["identity"]
    assert_equal i["out"], XDefend.avad_identity(i["kind"], i["value"], i["secret"], i["keyId"])
    r = CASES["randomId"]
    a = XDefend.to_avad(r["ev"], r["opts"])
    b = XDefend.to_avad(r["ev"], r["opts"])
    assert_match Regexp.new(r["idPattern"]), a["id"]
    refute_equal a["id"], b["id"]
    assert_equal CASES["spec"], XDefend::AVAD_SPEC
    assert_equal CASES["caps"], XDefend::AVAD_CAPS
    assert_equal "bad?(utf8", XDefend.avad_inert("bad\xC3(utf8".b, 64), "invalid UTF-8 never breaks JSON.generate"
    # symbol keys are read too (a Ruby caller may build the event by hand)
    assert_equal "decoy.route_touched", XDefend.to_avad({ type: "decoy_hit", decoyKind: "route", ref: "d" }, { id: "00000000-0000-4000-8000-000000000009" })["signal"]
  end

  def events_guard(events, errors = nil, **o)
    decoys = XDefend.decoys(routes: [{ "decoyId" => "d-route", "path" => "/admin/backup.zip" }],
                            canaries: [{ "decoyId" => "d-canary", "sha256" => XDefend::DecoyGuard.canary_sha256("sk_live_CANARYSECRET123456") }])
    XDefend.create(decoys: decoys, hints: false, now: -> { 1_766_800_000_000 }, on_event: ->(e) { events << e },
                   on_error: ->(e) { errors << e if errors }, **o)
  end

  def test_l1_buyer_test_two_events_keyed_hash_no_secret
    canary = "sk_live_CANARYSECRET123456"
    secret = "org-hmac-secret"
    session = "sess_ALICE_RAW_TOKEN"
    events = []
    g = events_guard(events, event_identity: ->(info) { XDefend.avad_identity("session", info["headers"]["x-session"], secret, "k2026-12") })
    h = { "user-agent" => "agent/1", "x-session" => session, "cookie" => "sid=COOKIESECRET" }
    d1 = g.decide({ "method" => "GET", "url" => "/admin/backup.zip?token=QSSECRET", "headers" => h, "ip" => "203.0.113.50" })
    d2 = g.decide({ "method" => "POST", "url" => "/api/charge", "headers" => h.merge("authorization" => "Bearer #{canary}"),
                    "ip" => "203.0.113.51", "body" => { "card" => "BODYSECRET" } })
    assert_equal 404, d1["respond"]["status"]
    assert_equal 401, d2["respond"]["status"]
    out = events.map { |e| XDefend.to_avad(e) }
    assert_equal %w[decoy.route_touched decoy.canary_used], out.map { |a| a["signal"] }
    assert_equal({ "kind" => "route", "id" => "d-route" }, out[0]["decoy"])
    assert_equal({ "kind" => "canary", "id" => "d-canary" }, out[1]["decoy"])
    out.each do |a|
      assert_equal "avad/0.2", a["spec"]
      assert_equal "near_certain", a["class"]
      assert_equal "2025-12-27T01:46:40.000Z", a["time"]
      assert_equal({ "kind" => "session", "hash" => XDefend.hash_identity(secret, session), "hash_key_id" => "k2026-12" }, a["identity"])
      wire = JSON.generate(a)
      [canary, secret, session, "QSSECRET", "COOKIESECRET", "BODYSECRET", "token=", "sid="].each { |s| refute_includes wire, s }
    end
  end

  def test_invalid_utf8_url_never_drops_the_decoy_event_and_never_exports_a_token
    # review PR #102 MEDIUM: a UTF-8-tagged url with an invalid byte used to raise in the reportPath check and drop the event
    events = []
    g = events_guard(events)
    bad = "/admin/backup.zip;jsessionid=SECRET9?x=\xFF".dup.force_encoding(Encoding::UTF_8)
    refute bad.valid_encoding?
    d = g.decide({ "method" => "GET", "url" => bad, "headers" => { "user-agent" => "a" }, "ip" => "198.51.100.77" })
    g.decide({ "method" => "GET", "url" => "/admin/backup.zip?x=\xFF".dup.force_encoding(Encoding::UTF_8), "headers" => { "user-agent" => "a" }, "ip" => "198.51.100.78" })
    assert_operator events.size, :>=, 1, "the event is still delivered"
    events.each { |e| refute_match(/SECRET|jsessionid/i, JSON.generate(XDefend.to_avad(e)).b) }
    refute_nil d
  end

  def test_path_parameters_never_reach_the_wire_through_the_real_guard
    events = []
    g = events_guard(events)
    urls = ["/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd",
            "/a%3btoken=SECRET5/../../etc/passwd"]
    urls.each_with_index { |u, i| g.decide({ "method" => "GET", "url" => u, "headers" => { "user-agent" => "a" }, "ip" => "198.51.100.#{i + 1}" }) }
    assert_equal urls.size, events.size
    assert_equal "/x/../etc/passwd;jsessionid=SECRET4", events[0]["path"], "the local on_event path stays the decoded one"
    assert_equal "/x/../etc/passwd", events[0]["reportPath"]
    assert_equal "/a/../../etc/passwd", events[2]["reportPath"], "an encoded slash inside a parameter is cut before decoding"
    events.each do |e|
      wire = JSON.generate(XDefend.to_avad(e))
      refute_match(/SECRET|;|%3b|jsessionid|token/i, wire)
    end
    events.clear
    g.decide({ "method" => "GET", "url" => "/.env", "headers" => {}, "ip" => "198.51.100.99" })
    refute events[0].key?("reportPath"), "no reportPath without a path parameter"
    # an adapter that rebuilt the target from an already-decoded path (no REQUEST_URI): cut from the first ';'
    events.clear
    g.decide({ "method" => "GET", "url" => "/a;token=x/SECRET7/../../etc/passwd", "url_decoded" => true, "headers" => {}, "ip" => "198.51.100.98" })
    assert_equal "/a", events[0]["reportPath"]
    refute_match(/SECRET|;/, JSON.generate(XDefend.to_avad(events[0])))
  end

  def run_hook(hook)
    events = []
    errors = []
    o = hook == :off ? {} : { event_identity: hook }
    g = events_guard(events, errors, **o)
    d = g.decide({ "method" => "GET", "url" => "/admin/backup.zip", "headers" => {}, "ip" => "192.0.2.#{rand(1..250)}" })
    assert_equal 404, d["respond"]["status"], "the decoy answer never changes"
    assert_equal 1, events.size, "the event is still delivered"
    [events[0], errors]
  end

  def test_event_identity_off_by_default_and_bad_answers_dropped_with_one_on_error
    ev, errors = run_hook(:off)
    refute ev.key?("identity")
    assert_empty errors
    ran = false
    hooks = {
      "raises" => ->(_) { raise "boom" },
      "thread" => ->(_) { Thread.new { sleep 5; { "kind" => "u", "hash" => HEX, "hash_key_id" => "k" } } },
      "fiber" => ->(_) { Fiber.new { ran = true } },
      "enumerator" => ->(_) { Enumerator.new { |y| ran = true; y << 1 } },
      "raw id" => ->(_) { { "kind" => "user", "hash" => "alice@example.com", "hash_key_id" => "k" } },
      "upper hex" => ->(_) { { "kind" => "u", "hash" => "A" * 64, "hash_key_id" => "k" } },
      "no key id" => ->(_) { { "kind" => "u", "hash" => HEX } },
      "string" => ->(_) { "alice" }
    }
    hooks.each do |name, hook|
      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      ev, errors = run_hook(hook)
      assert Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0 < 2, "#{name}: never blocks"
      refute ev.key?("identity"), "#{name}: no identity"
      assert_equal 1, errors.size, "#{name}: on_error told once"
    end
    refute ran, "a Fiber or Enumerator the hook returns is never run"
    ev, errors = run_hook(->(_) {})
    refute ev.key?("identity")
    assert_empty errors, "nil is 'no identity', not an error"
    ev, = run_hook(->(_) { { kind: "u", hash: HEX, hash_key_id: "k", raw: "alice" } })
    assert_equal({ "kind" => "u", "hash" => HEX, "hash_key_id" => "k" }, ev["identity"], "symbol keys read, only three kept")
    assert_raises(ArgumentError) { XDefend.create(event_identity: "not callable") }
    assert_includes XDefend.create(event_identity: ->(_) {}).inspect, "event_identity=[callable]"
    assert_equal XDefend.create(eventIdentity: ->(_) {}).inspect, XDefend.create(event_identity: ->(_) {}).inspect
  end

  def test_response_tripwire_events_never_call_event_identity
    calls = 0
    events = []
    g = XDefend.create(hints: false, on_event: ->(e) { events << e }, event_identity: ->(_) { calls += 1; nil })
    g.trip_event("observed", { "method" => "GET", "url" => "/r;jsessionid=SECRET6", "headers" => {}, "ip" => "192.0.2.1" }, "1")
    assert_equal 0, calls
    a = XDefend.to_avad(events[0])
    assert_equal "decoy.marker_in_response", a["signal"]
    assert_equal "/r", a["http"]["path"]
  end
end
