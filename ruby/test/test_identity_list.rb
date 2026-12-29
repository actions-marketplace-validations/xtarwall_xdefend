# frozen_string_literal: true

# Row 55 + AVAD L2/L3 in the Ruby port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
# replayed on XDefend::IdentityList and XDefend.to_avad, the response feed golden (feeds.js), then the guard wiring:
# the shared list refused across guards, quarantine (own hook, own block mode, browser checks, honey read, real expiry),
# response events only after a hook succeeded, the local restart cache, fork safety.
require_relative "helper"
require "openssl"
require "timeout"

class TestIdentityList < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "avad-l2-l3-cases.json"))
  RESP_GOLDEN = File.join(REPO, "python", "tests", "fixtures", "response_feed_golden.json")

  def replay(c)
    clock = [CASES["startMs"]]
    lst = XDefend.create_identity_list(c["options"], now: -> { clock[0] })
    c["steps"].each_with_index do |s, i|
      clock[0] = CASES["startMs"] + s["at"]
      args = s["args"] || []
      got = case s["op"]
            when "add" then lst.add(*args)
            when "has" then lst.has?(*args)
            when "remove" then lst.remove(*args)
            when "size" then lst.size
            when "snapshot" then lst.snapshot
            when "expiresAt" then lst.expires_at(*args)
            when "load"
              begin
                lst.load(*args)
              rescue ArgumentError
                "throws"
              end
            when "loadJson" # raw JSON text: an Integer too large for a double stays an Integer here
              begin
                lst.load(JSON.parse(s["json"], max_nesting: false))
              rescue ArgumentError
                "throws"
              end
            when "order" then lst.apply_signed_order(s["body"], s["header"])
            else flunk("unknown op #{s['op']}")
            end
      if s["expect"].nil?
        assert_nil got, "#{c['id']} step #{i} (#{s['op']})"
      else
        assert_equal s["expect"], got, "#{c['id']} step #{i} (#{s['op']})"
      end
    end
    avad_mark(c["id"])
  end

  # records a shared vector this port replayed with the recorded answer, for scripts/avad-port.mjs (the AVAD L2/L3
  # runner): one id per line in $XDEFEND_AVAD_REPORT; unset (every normal run): nothing is written
  def avad_mark(id)
    path = ENV["XDEFEND_AVAD_REPORT"]
    File.open(path, "a") { |f| f.write("#{id}\n") } if path && !path.empty?
  end

  def test_tokens
    CASES["tokens"].each { |t| assert_equal t["accepted"], XDefend.identity_token?(t["token"]), t["token"].inspect }
  end

  def test_sequences
    assert_operator CASES["sequences"].size, :>=, 17
    CASES["sequences"].each { |c| replay(c) }
  end

  def test_orders
    assert_operator CASES["orders"].size, :>=, 19
    CASES["orders"].each { |c| replay(c) }
  end

  def test_responses_map_to_avad
    CASES["responses"].each do |c|
      assert_equal c["avad"], XDefend.to_avad(c["event"], c["opts"]), c["id"]
      avad_mark(c["id"])
    end
  end

  def test_response_events_match_node_golden_byte_for_byte
    rows = load_json(RESP_GOLDEN)
    assert_operator rows.size, :>=, 8
    rows.each_with_index do |r, i|
      ev = r["ev"]
      assert_equal "high", XDefend.feed_severity(ev), i
      assert_equal r["message"], XDefend.describe_feed_event(ev), i
      assert_equal JSON.generate(r["ocsf"]), JSON.generate(XDefend.to_ocsf(ev)), i
      assert_equal JSON.generate(r["ecs"]), JSON.generate(XDefend.to_ecs(ev)), i
      assert_equal JSON.generate(r["siem"]), JSON.generate(XDefend.to_siem_event(ev)), i
    end
  end

  KEY_O = "test-order-key-not-a-secret-0001"

  def sign(key, ts, body)
    "t=#{ts},v1=#{OpenSSL::HMAC.hexdigest('SHA256', key, "#{ts}.#{body}")}"
  end

  def test_json_traps_match_javascript
    lst = XDefend.create_identity_list(org_id: "org-1", order_key: KEY_O)
    ts = Time.now.to_i
    ["NaN", "Infinity", "-Infinity"].each do |x|
      body = "{\"orgId\":\"org-1\",\"issuedAt\":#{ts},\"identities\":[],\"x\":#{x}}"
      assert_equal({ "ok" => false, "reason" => "bad_body" }, lst.apply_signed_order(body, sign(KEY_O, ts, body)), x)
    end
    body = "[{\"orgId\":\"org-1\"}]"
    assert_equal({ "ok" => false, "reason" => "wrong_org" }, lst.apply_signed_order(body, sign(KEY_O, ts, body)))
    # the JS whitespace set around the header: NBSP and U+FEFF are trimmed, a NUL is not
    body = "{\"orgId\":\"org-1\",\"issuedAt\":#{ts},\"identities\":[]}"
    assert_equal({ "ok" => true, "applied" => 0 }, lst.apply_signed_order(body, " ﻿#{sign(KEY_O, ts, body)}　"))
    assert_equal({ "ok" => false, "reason" => "bad_signature" }, lst.apply_signed_order(body, "#{sign(KEY_O, ts + 1, body)}\0"))
    refute_includes lst.inspect, KEY_O
    refute_includes lst.to_s, KEY_O
    # a local catch never evicts a live console entry (AUTO-SEC-W13M 15)
    clock = [CASES["startMs"]]
    full = XDefend.create_identity_list(max_entries: 1, org_id: "org-1", order_key: KEY_O, now: -> { clock[0] })
    s = CASES["startMs"] / 1000
    ob = "{\"orgId\":\"org-1\",\"issuedAt\":#{s},\"identities\":[{\"token\":\"#{'b' * 64}\",\"ttlSeconds\":60}]}"
    assert_equal({ "ok" => true, "applied" => 1 }, full.apply_signed_order(ob, sign(KEY_O, s, ob)))
    refute full.add("a" * 64, 600)
    assert full.has?("b" * 64)
    assert_raises(ArgumentError) { XDefend.create_identity_list(order_key: "short") }
    assert_raises(ArgumentError) { XDefend.create_identity_list(origin_id: "bad origin") }
  end

  # ---- guard wiring ----
  KEY = "id-key-for-tests"
  SCRIPT = { "sec-fetch-site" => "same-origin", "sec-fetch-mode" => "cors", "sec-fetch-dest" => "empty" }.freeze

  def h(v)
    OpenSSL::HMAC.hexdigest("SHA256", KEY, v)
  end

  def sess
    ->(info) { (s = (info["headers"] || {})["x-session"]) ? { "kind" => "session", "hash" => h(s), "hash_key_id" => "k1" } : nil }
  end

  def identity_of
    ->(info) { (s = (info["headers"] || {})["x-session"]) ? h(s) : nil }
  end

  def route_guard(**o)
    decoys = XDefend.decoys(routes: [{ "decoyId" => "old-admin", "path" => "/admin-old" }], records: [{ "decoyId" => "honey-user", "ref" => "user:9999" }])
    XDefend.create(mode: :block, decoys: decoys, hints: false, **o)
  end

  def hit(s, ip, extra = SCRIPT)
    { "method" => "GET", "url" => "/admin-old", "headers" => extra.merge("x-session" => s), "ip" => ip }
  end

  def test_off_by_default_and_misconfiguration_refused
    lst = XDefend.create_identity_list
    assert_raises(ArgumentError) { XDefend.create(identity_list: Object.new) }
    assert_raises(ArgumentError) { XDefend.create(quarantine: true) }
    e = assert_raises(ArgumentError) { XDefend.create(quarantine: true, identity_list: lst) }
    assert_match(/quarantine_identity/, e.message)
    e = assert_raises(ArgumentError) { XDefend.create(quarantine: true, identity_list: lst, event_identity: sess) }
    assert_match(/quarantine_identity/, e.message, "event_identity never quarantines")
    g = route_guard(identity_list: lst, identity_of: identity_of)
    g.decide(hit("A", "198.51.100.1"))
    assert_equal 0, lst.size, "no quarantine without quarantine: true"
  end

  def test_cross_guard_refusal_restart_cache_and_release
    lst = XDefend.create_identity_list(origin_id: "app")
    events = []
    app = route_guard(identity_list: lst, identity_of: identity_of, quarantine: { seconds: 600 }, quarantine_identity: sess, on_event: ->(e) { events << e })
    d = app.decide(hit("A", "198.51.100.2"))
    assert_operator d["respond"]["status"], :>=, 400
    assert lst.has?(h("A"))
    q = events.select { |e| e["type"] == "response" && e["action"] == "identity_quarantine" }
    assert_equal 1, q.size
    assert_equal h("A"), q[0]["identity"]["hash"]
    assert_equal lst.expires_at(h("A")), q[0]["expires"]
    assert_equal "response", XDefend.to_avad(q[0])["class"]
    other = XDefend.create(mode: :block, identity_list: lst, identity_of: identity_of, hints: false)
    req = ->(s) { { "method" => "GET", "url" => "/account", "headers" => { "x-session" => s }, "ip" => "198.51.100.3" } }
    assert_equal "identity.denied", other.decide(req.call("A"))["rule"]
    refute_equal "identity.denied", (other.decide(req.call("B")) || {})["rule"]
    obs = XDefend.create(mode: :observe, identity_list: lst, identity_of: identity_of, hints: false)
    assert_nil (obs.decide(req.call("A")) || {})["respond"]
    # another process: its own list, fed only by the console's signed orders (a peer snapshot is refused)
    org = "org-cross"
    okey = "order-key-for-cross-guard-test"
    far = XDefend.create_identity_list(origin_id: "far", org_id: org, order_key: okey)
    e = assert_raises(ArgumentError) { far.load(JSON.parse(JSON.generate(lst.snapshot))) }
    assert_match(/own snapshot/, e.message)
    s0 = Time.now.to_i
    list_a = JSON.generate({ "orgId" => org, "issuedAt" => s0 - 1, "identities" => [{ "token" => h("A"), "ttlSeconds" => 600 }] })
    assert_equal({ "ok" => true, "applied" => 1 }, far.apply_signed_order(list_a, sign(okey, s0 - 1, list_a)))
    g2 = XDefend.create(mode: :block, identity_list: far, identity_of: identity_of, hints: false)
    assert_equal "identity.denied", g2.decide(req.call("A"))["rule"]
    empty = JSON.generate({ "orgId" => org, "issuedAt" => s0, "identities" => [] })
    assert_equal({ "ok" => true, "applied" => 0 }, far.apply_signed_order(empty, sign(okey, s0, empty)))
    refute far.has?(h("A"))
    assert_equal({ "ok" => false, "reason" => "replay" }, far.apply_signed_order(list_a, sign(okey, s0 - 1, list_a)))
    refute far.has?(h("A")), "an older order never undoes a newer one"
    # the same worker after a restart restores its own cache (same origin_id), the release included
    lst.add(h("C"))
    lst.remove(h("A"))
    saved = JSON.parse(JSON.generate(lst.snapshot))
    back = XDefend.create_identity_list(origin_id: "app")
    assert_equal 1, back.load(saved)
    assert back.has?(h("C"))
    refute back.has?(h("A"))
    e = assert_raises(ArgumentError) { back.load(saved) }
    assert_match(/not newer/, e.message)
  end

  def test_a_list_that_raises_fails_open
    bad = XDefend.create_identity_list
    def bad.include?(_t) = raise("down")
    errs = []
    g = XDefend.create(mode: :block, identity_list: bad, identity_of: identity_of, hints: false, on_error: ->(e) { errs << e })
    assert_nil (g.decide({ "method" => "GET", "url" => "/x", "headers" => { "x-session" => "A" }, "ip" => "198.51.100.30" }) || {})["respond"]
    assert(errs.any? { |e| e.message == "down" })
  end

  def test_fork_gives_a_new_lock_and_origin
    skip "no fork on this platform" unless Process.respond_to?(:fork)
    lst = XDefend.create_identity_list
    named = XDefend.create_identity_list(origin_id: "worker-1")
    held = Queue.new
    release = Queue.new
    th = Thread.new { lst.send(:sync) { held << true; release.pop } }
    held.pop
    parent = lst.origin
    pid = fork do
      ok = begin
        Timeout.timeout(2) { lst.add("a" * 64) }
      rescue StandardError
        false
      end
      exit!(ok && lst.origin != parent && named.origin == "worker-1" ? 0 : 1)
    end
    release << true
    th.join
    _, st = Process.wait2(pid)
    assert_equal 0, st.exitstatus, "the forked child must get a usable lock and a fresh origin"
  end

  def test_quarantine_needs_local_block_mode
    errs = []
    lst = XDefend.create_identity_list
    g = route_guard(mode: :observe, identity_list: lst, quarantine: true, quarantine_identity: sess, on_error: ->(e) { errs << e })
    assert(errs.any? { |e| e.message.include?("quarantine is configured but off") })
    g.decide(hit("A", "198.51.100.4"))
    assert_equal 0, lst.size
    e2 = []
    route_guard(allow_block: false, identity_list: lst, quarantine: true, quarantine_identity: sess, on_error: ->(e) { e2 << e })
    assert(e2.any? { |e| e.message.include?("quarantine is configured but off") })
  end

  def test_quarantine_uses_its_own_hook_and_browser_checks
    lst = XDefend.create_identity_list
    named = ->(info) { { "kind" => "user", "hash" => h("user:#{info['headers']['x-user']}"), "hash_key_id" => "k1" } }
    verified = ->(info) { { "kind" => "session", "hash" => h("sess:#{info['headers']['x-session']}"), "hash_key_id" => "k1" } }
    g = route_guard(identity_list: lst, event_identity: named, quarantine: true, quarantine_identity: verified)
    g.decide(hit("attacker", "198.51.100.5", SCRIPT.merge("x-user" => "victim")))
    refute lst.has?(h("user:victim"))
    assert lst.has?(h("sess:attacker"))
    # a cross-site navigation (no same-origin script marks) never quarantines
    lst2 = XDefend.create_identity_list
    g2 = route_guard(identity_list: lst2, quarantine: true, quarantine_identity: sess)
    g2.decide(hit("V", "198.51.100.6", { "sec-fetch-site" => "cross-site", "sec-fetch-mode" => "navigate" }))
    assert_equal 0, lst2.size
    # a malformed answer quarantines nothing (on_error told)
    errs = []
    g3 = route_guard(identity_list: lst2, quarantine: true, quarantine_identity: ->(_i) { h("x") }, on_error: ->(e) { errs << e })
    g3.decide(hit("W", "198.51.100.7"))
    assert_equal 0, lst2.size
    assert(errs.any? { |e| e.message.include?("quarantine_identity must return") })
  end

  def test_honey_read_quarantines_in_block_mode_only
    lst = XDefend.create_identity_list
    g = route_guard(identity_list: lst, quarantine: true, quarantine_identity: sess)
    info = { "method" => "GET", "url" => "/api/users/9999", "headers" => SCRIPT.merge("x-session" => "reader"), "ip" => "198.51.100.8" }
    assert_equal "honey-user", g.honey_read("user:9999", info)["decoyId"]
    assert lst.has?(h("reader"))
    lst2 = XDefend.create_identity_list
    o = route_guard(mode: :observe, identity_list: lst2, quarantine: true, quarantine_identity: sess, on_error: ->(_e) {})
    o.honey_read("user:9999", info)
    assert_equal 0, lst2.size
  end

  def test_quarantine_expires_is_capped_by_the_list
    lst = XDefend.create_identity_list(max_ttl_seconds: 600)
    events = []
    g = route_guard(identity_list: lst, quarantine: { "seconds" => 86_400 }, quarantine_identity: sess, on_event: ->(e) { events << e })
    t0 = Time.now.to_f * 1000
    g.decide(hit("A", "198.51.100.9"))
    q = events.find { |e| e["action"] == "identity_quarantine" }
    assert_operator q["expires"], :>=, t0 + 599_000
    assert_operator q["expires"], :<=, (Time.now.to_f * 1000) + 600_000
  end

  def test_response_event_only_after_hook_succeeded
    canary = "ck_test_canary_value_789"
    %w[ok raises].each do |label|
      decoys = XDefend.decoys(canaries: [{ "decoyId" => "key", "sha256" => XDefend::DecoyGuard.canary_sha256(canary) }])
      events = []
      rotate = ->(_ref, _ctx) { raise "rotate down" if label == "raises" }
      g = XDefend.create(mode: :block, contain: true, decoys: decoys, on_event: ->(e) { events << e }, on_error: ->(_e) {}, hints: false,
                         trap: { keys: { "key" => "stripe-live" }, on_rotate: rotate })
      g.decide({ "method" => "GET", "url" => "/v1/x", "headers" => { "authorization" => "Bearer #{canary}" }, "ip" => "198.51.100.20" })
      g.drain_contain
      resp = events.select { |e| e["type"] == "response" }
      if label == "ok"
        assert_equal ["key_rotate"], resp.map { |e| e["action"] }
        assert_equal "response.key_rotate", XDefend.to_avad(resp[0])["signal"]
      else
        assert_equal [], resp
      end
    end
  end

  # AUTO-SEC-W13M 22 (REVIEW-XD-PR130, as guard.js): evict and isolate used no keyed identity, so their response events
  # carry none; identity_quarantine names quarantine_identity's token; event_identity's hash never rides a response
  def test_response_events_carry_only_the_verified_identity_the_action_used
    events = []
    isolated = []
    evicted = []
    named = ->(_info) { { "kind" => "user", "hash" => "e" * 64, "hash_key_id" => "k1" } }
    verified = ->(_info) { { "kind" => "session", "hash" => "f" * 64, "hash_key_id" => "k1" } }
    g = route_guard(contain: true, identity_list: XDefend.create_identity_list, event_identity: named, quarantine: true, quarantine_identity: verified,
                    on_event: ->(e) { events << e }, on_error: ->(_e) {},
                    trap: { components: { "old-admin" => "admin-panel" }, isolate_on_route: ["old-admin"],
                            identify: ->(r) { { user_id: nil, session_id: r["headers"]["x-session"] } },
                            on_isolate: ->(c, _ctx) { isolated << c }, on_evict: ->(who, _ctx) { evicted << (who[:session_id] || who["session_id"]) } })
    g.decide(hit("B", "198.51.100.13"))
    g.drain_contain
    assert_equal ["admin-panel"], isolated
    assert_equal ["B"], evicted
    resp = events.select { |e| e["type"] == "response" }
    assert_equal %w[component_isolate identity_quarantine session_kill], resp.map { |e| e["action"] }.sort
    resp.each do |e|
      if e["action"] == "identity_quarantine"
        assert_equal "f" * 64, e["identity"]["hash"]
      else
        refute e.key?("identity"), "#{e['action']} carries no identity"
      end
    end
    assert_equal "e" * 64, events.find { |e| e["type"] == "decoy_hit" }["identity"]["hash"], "non-response events keep the telemetry identity"
  end

  # a console order making room evicts local-only entries soonest first, never another of its own tokens; applied counts
  # the tokens on the list (AUTO-SEC-W13M 18)
  def test_order_making_room_evicts_local_only_soonest_first
    s = CASES["startMs"] / 1000
    lst = XDefend.create_identity_list(max_entries: 3, org_id: "org-1", order_key: KEY_O, now: -> { s * 1000 })
    { "a" => 3600, "b" => 3000, "c" => 2400 }.each { |k, ttl| assert lst.add(k * 64, ttl) }
    ids = [["e", 60], ["f", 60], ["f", 60]].map { |k, ttl| "{\"token\":\"#{k * 64}\",\"ttlSeconds\":#{ttl}}" }.join(",")
    body = "{\"orgId\":\"org-1\",\"issuedAt\":#{s},\"identities\":[#{ids}]}"
    assert_equal({ "ok" => true, "applied" => 2 }, lst.apply_signed_order(body, sign(KEY_O, s, body)))
    assert lst.has?("e" * 64)
    assert lst.has?("f" * 64)
    assert lst.has?("a" * 64)
    refute lst.has?("b" * 64)
    refute lst.has?("c" * 64)
  end

  # the default clock gives whole ms (as JS and PHP), so snapshot and response expiries are Integers
  def test_default_clock_is_whole_ms
    lst = XDefend.create_identity_list
    assert lst.add("a" * 64, 600)
    assert_kind_of Integer, lst.expires_at("a" * 64)
    assert_kind_of Integer, lst.snapshot["entries"][0]["expires"]
  end
end
