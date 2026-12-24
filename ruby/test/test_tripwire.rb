# frozen_string_literal: true

# The response tripwire on the shared vectors (conformance/tripwire-cases.json): every option case on XDefend.create,
# every response case through XDefend::Rack with a streaming body and with an Array body, and once over a real Puma
# socket. Cases run expectStrict when present (this port never lets a response pass unscanned silently). A case whose
# `requires` names a capability not in CAPS, or whose chunks use an unknown type, is SKIPPED (never failed). Ruby takes
# untyped options, scans in the declared charset and the one a leading BOM names ("bom"), flags a clean 206 ("partial");
# Rack has no flush. Every not_scannable event carries a reason.
require_relative "server_helper"
require "rack/mock"

class TestTripwire < Minitest::Test
  TRIP = load_json(File.join(REPO, "conformance", "tripwire-cases.json"))
  CAPS = %w[untypedOptions charset partial bom offload].freeze
  REASONS = %w[encoding charset partial offload stream upgrade].freeze
  THROWS = { "not a string" => "(not a string)", "not an object" => "must be { markers",
             "no usable marker" => "no usable marker", "onTimeout" => "onTimeout must be" }.freeze
  MARK = "CANARY_7f3a9b2c4d"

  # a body that only streams (no Array, no to_ary): each yields the parts one by one; close is recorded
  class Stream
    attr_reader :closed

    def initialize(parts)
      @parts = parts
    end

    def each(&blk)
      @parts.each(&blk)
    end

    def close
      @closed = true
    end
  end

  # one chunk's bytes: a string, { pad: N } = N bytes of "x", { hex: ".." } = those raw bytes; nil = an unknown type
  def self.chunk(c)
    return c.b if c.is_a?(String)
    return "x" * c["pad"] if c.is_a?(Hash) && c["pad"].is_a?(Integer)
    return [c["hex"]].pack("H*") if c.is_a?(Hash) && c["hex"].is_a?(String)
    nil
  end

  def self.body_of(chunks)
    chunks.map { |c| chunk(c) }
  end

  def runs?(c)
    (c["requires"] || []).all? { |r| CAPS.include?(r) } && (c.dig("response", "chunks") || []).none? { |x| TestTripwire.chunk(x).nil? }
  end

  def guard(mode, tripwire, events)
    o = { hints: false, on_event: ->(e) { events << e } }
    o[:response_tripwire] = tripwire unless tripwire.nil?
    XDefend.create(mode: mode, **o)
  end

  # [status, headers, body, events] for one response case through XDefend::Rack
  def through(c, array_body: false)
    events = []
    r = c["response"]
    parts = TestTripwire.body_of(r["chunks"])
    app = ->(_env) { [r["status"], r["headers"].dup, array_body ? parts : Stream.new(parts)] }
    mw = XDefend::Rack.new(app, guard(c["mode"], c["tripwire"], events))
    env = Rack::MockRequest.env_for("/export?token=SECRET", "HTTP_USER_AGENT" => "tripwire-conformance/1", "REMOTE_ADDR" => "127.0.0.1")
    status, headers, body = mw.call(env)
    out = "".b
    body.each { |p| out << p.to_s.b }
    body.close if body.respond_to?(:close)
    [status, headers, out, events]
  end

  def check(c, status, headers, body, events)
    x = c["expectStrict"] || c["expect"]
    bad = []
    bad << "status #{status}" unless status == x["status"]
    want = x["body"] == "original" ? TestTripwire.body_of(c["response"]["chunks"]).join : x["body"]
    bad << "body #{body[0, 60]}" unless body == want.b
    h = headers.to_h.transform_keys { |k| k.to_s.downcase }
    bad << "content-type #{h['content-type']}" if x["contentType"] && !h["content-type"].to_s.start_with?(x["contentType"])
    (x["absentHeaders"] || []).each { |k| bad << "#{k} present" if h.key?(k) }
    (x["keptHeaders"] || []).each { |k| bad << "#{k} not kept" unless h[k] == c["response"]["headers"][k] }
    got = events.select { |e| e["type"] == "response_tripwire" }
    got.each do |e|
      bad << "event fields #{e}" unless e["ruleId"].nil? && e["method"] == "GET" && e["path"] == "/export" && e["userAgent"] == "tripwire-conformance/1"
      bad << "event carries a marker" if (c.dig("tripwire", "markers") || []).any? { |m| e.to_s.include?(m) }
      bad << "event reason #{e}" unless (e["action"] == "not_scannable") == REASONS.include?(e["reason"])
    end
    got = got.map { |e| { "action" => e["action"], "ref" => e["ref"] } }
    bad << "events #{got} want #{x['events']}" unless got == x["events"]
    bad
  end

  def test_limits_match_the_shared_file
    l = TRIP["limits"]
    assert_equal [l["markerMinLength"], l["markerMaxLength"], l["markerMaxCount"]],
                 [XDefend::Tripwire::MARKER_MIN, XDefend::Tripwire::MARKER_MAX, XDefend::Tripwire::MARKER_COUNT]
    assert_equal l["maxScan"], XDefend::Tripwire::MAX_SCAN
    assert_equal [l["refusal"]["status"], l["refusal"]["text"], l["refusal"]["contentType"]],
                 [XDefend::Tripwire.refusal_status, XDefend::Tripwire.refusal_text, XDefend::Tripwire.content_type]
  end

  def test_every_option_case
    bad = []
    TRIP["options"].each do |c|
      next unless runs?(c)
      x = c["expect"]
      begin
        g = guard("observe", c["tripwire"], [])
      rescue ArgumentError => e
        bad << "#{c['id']}: raised #{e.message}" unless x["throws"] && e.message.include?(THROWS.fetch(x["throws"]))
        next
      end
      if x["throws"]
        bad << "#{c['id']}: did not raise"
        next
      end
      t = g.tripwire
      bad << "#{c['id']}: on" unless !t.nil? == x["on"]
      next unless t
      strings = c["tripwire"]["markers"].select { |m| m.is_a?(String) }
      bad << "#{c['id']}: count" unless t.count(strings.join(" ")) == x["count"] && t.marker_count == x["count"]
    end
    assert_equal [], bad
  end

  def test_every_response_case_through_rack_streaming_and_array_bodies
    bad = []
    ran = 0
    want = TRIP["responses"].count { |c| runs?(c) }
    TRIP["responses"].each do |c|
      next unless runs?(c)
      [false, true].each do |arr|
        check(c, *through(c, array_body: arr)).each { |b| bad << "#{c['id']}#{arr ? ' (array)' : ''}: #{b}" }
      end
      ran += 1
    end
    assert_equal [], bad
    assert_equal want, ran
    assert_operator ran, :>=, 57
    # exact: only the 3 flush cases skip (Rack has no explicit flush); a new shared case that skips is a missing feature
    assert_equal 3, TRIP["responses"].size - want, "response cases skipped by Rack"
  end

  def test_block_mode_hides_range_and_forces_identity_then_restores_the_env
    seen = nil
    keys = %w[HTTP_RANGE HTTP_IF_RANGE HTTP_ACCEPT_ENCODING HTTP_ACCEPT_CHARSET HTTP_ACCEPT]
    app = ->(env) { seen = env.values_at(*keys); env["app.note"] = "kept"; [200, {}, ["ok"]] }
    mw = XDefend::Rack.new(app, guard("block", { "markers" => [MARK] }, []))
    env = Rack::MockRequest.env_for("/x", "HTTP_RANGE" => "bytes=0-3", "HTTP_IF_RANGE" => "x", "HTTP_ACCEPT_ENCODING" => "gzip",
                                          "HTTP_ACCEPT_CHARSET" => "utf-16", "HTTP_ACCEPT" => "text/html;charset=utf-16, application/json;q=0.9")
    mw.call(env)
    assert_equal [nil, nil, "identity", nil, "text/html, application/json;q=0.9"], seen
    # the shared env is put back after the call (an app's own writes stay)
    assert_equal ["bytes=0-3", "x", "gzip", "utf-16", "text/html;charset=utf-16, application/json;q=0.9", "kept"], env.values_at(*keys, "app.note")
    env = Rack::MockRequest.env_for("/x")
    mw.call(env)
    assert_equal [false, false], [env.key?("HTTP_RANGE"), env.key?("HTTP_ACCEPT_CHARSET")]
  end

  def test_block_mode_keeps_an_outer_rack_deflater_compressing
    require "rack/deflater"
    page = "<p>#{'row ' * 600}</p>"
    app = ->(_e) { [200, { "content-type" => "text/html" }, [page]] }
    %w[observe block].each do |mode|
      ev = []
      s, h, b = Rack::Deflater.new(XDefend::Rack.new(app, guard(mode, { "markers" => [MARK] }, ev)))
                              .call(Rack::MockRequest.env_for("/x", "HTTP_ACCEPT_ENCODING" => "gzip"))
      out = +""
      b.each { |p| out << p }
      b.close if b.respond_to?(:close)
      assert_equal [200, "gzip", []], [s, XDefend::Tripwire.header(h, "content-encoding"), ev], mode
      assert_operator out.bytesize, :<, page.bytesize / 4, mode
    end
    # a marked page is still refused in block mode with the Deflater outside
    ev = []
    s, = Rack::Deflater.new(XDefend::Rack.new(->(_e) { [200, {}, ["x #{MARK}"]] }, guard("block", { "markers" => [MARK] }, ev)))
                       .call(Rack::MockRequest.env_for("/x", "HTTP_ACCEPT_ENCODING" => "gzip"))
    assert_equal [403, ["blocked"]], [s, ev.map { |e| e["action"] }]
  end

  def test_accept_charset_strip_matches_guard_js
    [["text/html;charset=utf-16, application/json;q=0.9", "text/html, application/json;q=0.9"],
     ['text/plain; CharSet = "utf-16"; q=0.5', "text/plain;q=0.5"],
     ['text/html;foo="a,charset=x", */*', "*/*"],
     [";charcharset=xset=utf-16", "*/*"],
     ["application/json", "application/json"],
     ["", "*/*"]].each { |i, w| assert_equal w, XDefend::Tripwire.strip_accept_charset(i), i }
  end

  # [status, body, [action:reason]] for one app response through XDefend::Rack
  def one(mode, res, env_extra = {})
    ev = []
    s, h, b = XDefend::Rack.new(res.respond_to?(:call) ? res : ->(_e) { res }, guard(mode, { "markers" => [MARK] }, ev))
                           .call(Rack::MockRequest.env_for("/x", env_extra))
    out = +""
    b.each { |p| out << p.to_s } if b.respond_to?(:each)
    b.close if b.respond_to?(:close)
    [s, out, ev.map { |e| "#{e['action']}:#{e['reason']}" }, h]
  end

  def test_a_byte_order_mark_wins_over_the_declared_charset
    le = "\xFF\xFE".b + "<p>a #{MARK} b</p>".encode("UTF-16LE").b
    assert_equal [403, "Forbidden", ["blocked:"]], one("block", [200, { "content-type" => "text/html; charset=utf-8" }, [le]])[0, 3]
    assert_equal [403, "Forbidden", ["blocked:"]], one("block", [200, {}, [le]])[0, 3]
    be = "\xFE\xFF".b + "{\"k\":\"#{MARK}\"}".encode("UTF-16BE").b
    assert_equal [403, "Forbidden", ["blocked:"]], one("block", [200, { "content-type" => "application/json" }, [be]])[0, 3]
    u32 = "\x00\x00\xFE\xFF".b + "a #{MARK}".encode("UTF-32BE").b
    assert_equal [403, "Forbidden", ["blocked:"]], one("block", [200, { "content-type" => "text/plain; charset=utf-8" }, [u32]])[0, 3]
    u32le = "\xFF\xFE\x00\x00".b + "a #{MARK}".encode("UTF-32LE").b
    assert_equal [403, "Forbidden", ["blocked:"]], one("block", [200, {}, [u32le]])[0, 3]
    assert_equal [200, ["observed:"]], one("observe", [200, { "content-type" => "text/html; charset=utf-8" }, [le]]).values_at(0, 2)
    clean = "\xFF\xFE".b + "nothing".encode("UTF-16LE").b
    assert_equal [200, clean, []], one("block", [200, { "content-type" => "text/html; charset=utf-8" }, [clean]])[0, 3]
    t = guard("block", { "markers" => [MARK] }, []).tripwire
    assert_equal 0, t.count(MARK.encode("UTF-16LE").b), "no BOM, no charset: UTF-8 only"
  end

  def test_offload_headers_are_not_scannable_and_the_held_body_is_still_scanned
    assert_equal [200, "", ["not_scannable:offload"]], one("block", [200, { "x-accel-redirect" => "/protected/a.csv" }, []])[0, 3]
    assert_equal [200, "", ["not_scannable:offload"]], one("block", [200, { "X-LiteSpeed-Location" => "/f" }, [""]])[0, 3]
    s, b, e, h = one("block", [200, { "x-sendfile" => "/srv/secret.txt" }, ["debug #{MARK}"]])
    assert_equal [403, "Forbidden", ["blocked:"], nil], [s, b, e, XDefend::Tripwire.header(h, "x-sendfile")]
    assert_equal [200, ["not_scannable:offload", "observed:"]], one("observe", [200, { "x-lighttpd-send-file" => "/a" }, ["x #{MARK}"]]).values_at(0, 2)
    assert_equal [200, "ok", []], one("block", [200, { "x-sendfile" => "  " }, ["ok"]])[0, 3], "an empty offload header is ignored"
  end

  def test_hijacked_or_upgraded_connections_are_not_scannable
    io = Object.new
    hijack = lambda do |env|
      env["rack.hijack"].call
      [-1, {}, []]
    end
    %w[block observe].each do |mode|
      assert_equal ["not_scannable:upgrade"], one(mode, hijack, "rack.hijack?" => true, "rack.hijack" => -> { io })[2], mode
      assert_equal ["not_scannable:upgrade"], one(mode, [101, { "upgrade" => "websocket" }, []])[2], mode
      assert_equal ["not_scannable:upgrade"], one(mode, [200, { "rack.hijack" => ->(_s) {} }, []])[2], mode
    end
    # the env's hijack proc is put back after the call
    env = Rack::MockRequest.env_for("/x", "rack.hijack?" => true, "rack.hijack" => (orig = -> { io }))
    XDefend::Rack.new(->(_e) { [200, {}, ["ok"]] }, guard("block", { "markers" => [MARK] }, [])).call(env)
    assert_same orig, env["rack.hijack"]
  end

  def test_never_silent_charset_streaming_file_and_refused_body_closed
    ev = []
    g = guard("block", { "markers" => [MARK] }, ev)
    utf16 = "a #{MARK} b".encode("UTF-16LE").b
    call = lambda do |res|
      ev.clear
      s, _h, b = XDefend::Rack.new(->(_e) { res }, g).call(Rack::MockRequest.env_for("/x"))
      out = +""
      b.each { |p| out << p.to_s } if b.respond_to?(:each)
      b.close if b.respond_to?(:close)
      [s, out, ev.map { |e| e["action"] }]
    end
    assert_equal [403, "Forbidden", ["blocked"]], call.call([200, { "content-type" => "text/plain; charset=utf-16le" }, [utf16]])
    # an undecodable charset is still searched as UTF-8: a marker written in UTF-8 is refused; a clean body is flagged
    assert_equal [403, "Forbidden", ["blocked"]], call.call([200, { "content-type" => "text/plain; charset=x-no-such" }, ["#{MARK}"]])
    assert_equal [200, "clean", ["not_scannable"]], call.call([200, { "content-type" => "text/plain; charset=x-no-such" }, ["clean"]])
    assert_equal [403, "Forbidden", ["blocked"]], call.call([200, { "content-type" => "text/plain; charset=utf-16" }, ["k #{MARK}".encode("UTF-16BE").b]])
    streaming = ->(io) { io.write(MARK) }
    ev.clear
    s, = XDefend::Rack.new(->(_e) { [200, {}, streaming] }, g).call(Rack::MockRequest.env_for("/x"))
    assert_equal [200, ["not_scannable"], "stream"], [s, ev.map { |e| e["action"] }, ev[0]["reason"]]
    Tempfile.create("xdtrip") do |f|
      f.write("secret #{MARK}")
      f.flush
      file_body = Struct.new(:to_path) { def each; yield File.binread(to_path); end }.new(f.path)
      assert_equal [403, "Forbidden", ["blocked"]], call.call([200, {}, file_body])
    end
    st = Stream.new(["#{MARK} dump"])
    call.call([200, { "x-secret" => "1" }, st])
    assert st.closed, "a refused body is closed"
  end

  # an app body that raises part-way (block mode): what it gave first is scanned, never released unscanned
  class Raising
    attr_reader :closed

    def initialize(parts)
      @parts = parts
    end

    def each
      @parts.each { |p| yield p }
      raise IOError, "db cursor died"
    end

    def close
      @closed = true
    end
  end

  def test_block_mode_body_error_scans_what_was_held_then_raises
    ev = []
    g = guard("block", { "markers" => [MARK] }, ev)
    body = Raising.new(["{\"k\":\"#{MARK}\"", ",\"more\":1"])
    s, _h, b = XDefend::Rack.new(->(_e) { [200, { "x-secret" => "1" }, body] }, g).call(Rack::MockRequest.env_for("/x"))
    out = +""
    b.each { |p| out << p }
    assert_equal [403, "Forbidden", ["blocked"]], [s, out, ev.map { |e| e["action"] }]
    assert body.closed, "a refused body is closed"
    ev.clear
    s, _h, b = XDefend::Rack.new(->(_e) { [200, {}, Raising.new(["clean ", "rows"])] }, g).call(Rack::MockRequest.env_for("/x"))
    got = []
    err = assert_raises(IOError) { b.each { |p| got << p } }
    assert_equal ["db cursor died", 200, ["clean ", "rows"], []], [err.message, s, got, ev]
  end

  def test_sendfile_offload_is_never_silent
    require "rack/sendfile"
    ev = []
    Tempfile.create("xdsend") do |f|
      f.write("secret #{MARK}")
      f.flush
      file_body = Struct.new(:to_path) { def each; yield File.binread(to_path); end }.new(f.path)
      app = ->(_e) { [200, {}, file_body] }
      env = -> { Rack::MockRequest.env_for("/x", "sendfile.type" => "X-Sendfile") } # Rack 2.2 matches it case-sensitively
      hdr = ->(h) { XDefend::Tripwire.header(h, "x-sendfile") }
      # block mode, an env-driven Rack::Sendfile inside the guard: offload is off for the inner app, the file is scanned
      e = env.call
      s, = XDefend::Rack.new(Rack::Sendfile.new(app), guard("block", { "markers" => [MARK] }, ev)).call(e)
      assert_equal [403, ["blocked"], "X-Sendfile"], [s, ev.map { |x| x["action"] }, e["sendfile.type"]]
      # a constructor-set variation cannot be turned off: delivered offloaded, with a not_scannable event
      ev.clear
      s, h, = XDefend::Rack.new(Rack::Sendfile.new(app, "X-Sendfile"), guard("block", { "markers" => [MARK] }, ev)).call(env.call)
      assert_equal [200, f.path, ["not_scannable"]], [s, hdr.call(h), ev.map { |x| x["action"] }]
      # observe mode: same
      ev.clear
      s, = XDefend::Rack.new(Rack::Sendfile.new(app), guard("observe", { "markers" => [MARK] }, ev)).call(env.call)
      assert_equal [200, ["not_scannable"]], [s, ev.map { |x| x["action"] }]
      # a Rack::Sendfile OUTSIDE the guard still offloads the (already scanned, clean) file in block mode
      ev.clear
      File.write(f.path, "clean file")
      s, h, = Rack::Sendfile.new(XDefend::Rack.new(app, guard("block", { "markers" => [MARK] }, ev))).call(env.call)
      assert_equal [200, f.path, []], [s, hdr.call(h), ev]
    end
  end

  def test_observe_records_when_the_client_goes_away
    ev = []
    g = guard("observe", { "markers" => [MARK] }, ev)
    _s, _h, b = XDefend::Rack.new(->(_e) { [200, {}, Stream.new(["row #{MARK}", "more"])] }, g).call(Rack::MockRequest.env_for("/x"))
    assert_equal [], ev
    b.close # the server closes the body without iterating it all (a disconnect)
    assert_equal [], ev.map { |e| e["action"] } # nothing was delivered, so nothing is recorded
    _s, _h, b = XDefend::Rack.new(->(_e) { [200, {}, Stream.new(["row #{MARK}", "more"])] }, g).call(Rack::MockRequest.env_for("/x"))
    begin
      b.each { |_p| raise IOError, "client gone" }
    rescue IOError
      nil
    end
    assert_equal ["observed"], ev.map { |e| e["action"] }
  end

  def test_over_a_real_puma_socket
    ev = []
    g = guard("block", { "markers" => [MARK] }, ev)
    status, = Srv.through(g, "GET", "/export", [], app: ->(_e) { [200, { "x-secret" => "1" }, Stream.new(["{\"k\":\"#{MARK}\"}"])] })
    assert_equal 403, status
    assert_equal ["blocked"], ev.map { |e| e["action"] }
  end

  def test_feeds_severity_and_description
    ev = { "type" => "response_tripwire", "method" => "GET", "path" => "/export", "ruleId" => nil }
    assert_equal "high", XDefend::Feeds.feed_severity(ev.merge("action" => "blocked", "ref" => "2"))
    assert_equal "medium", XDefend::Feeds.feed_severity(ev.merge("action" => "observed", "ref" => "1"))
    assert_equal "info", XDefend::Feeds.feed_severity(ev.merge("action" => "not_scannable", "ref" => nil))
    assert_equal "Refused an outgoing response carrying 2 planted marker(s) (GET /export).",
                 XDefend::Feeds.describe_feed_event(ev.merge("action" => "blocked", "ref" => "2"))
    assert_equal "Recorded an outgoing response carrying 1 planted marker(s) (GET /export).",
                 XDefend::Feeds.describe_feed_event(ev.merge("action" => "observed", "ref" => "1"))
    assert_equal "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned — check the guard's mounting (GET /export).",
                 XDefend::Feeds.describe_feed_event(ev.merge("action" => "not_scannable", "ref" => nil))
    assert_equal "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (GET /export).",
                 XDefend::Feeds.describe_feed_event(ev.merge("action" => "not_scannable", "ref" => nil, "reason" => "charset"))
    assert_equal "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (GET /export).",
                 XDefend::Feeds.describe_feed_event(ev.merge("action" => "not_scannable", "ref" => nil, "reason" => "partial"))
  end
end
