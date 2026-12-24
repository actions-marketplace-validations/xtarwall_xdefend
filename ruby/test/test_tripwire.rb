# frozen_string_literal: true

# The response tripwire on the shared vectors (conformance/tripwire-cases.json): every option case on XDefend.create,
# every response case through XDefend::Rack with a streaming body and with an Array body, and once over a real Puma
# socket. Cases run expectStrict when present (this port never lets a response pass unscanned silently). Ruby takes
# untyped options; Rack has no flush, so the flush cases are skipped.
require_relative "server_helper"
require "rack/mock"

class TestTripwire < Minitest::Test
  TRIP = load_json(File.join(REPO, "conformance", "tripwire-cases.json"))
  CAPS = %w[untypedOptions].freeze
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

  def self.body_of(chunks)
    chunks.map { |c| c.is_a?(Hash) ? "x" * c["pad"] : c.b }
  end

  def runs?(c)
    (c["requires"] || []).all? { |r| CAPS.include?(r) }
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
    TRIP["responses"].each do |c|
      next unless runs?(c)
      [false, true].each do |arr|
        check(c, *through(c, array_body: arr)).each { |b| bad << "#{c['id']}#{arr ? ' (array)' : ''}: #{b}" }
      end
      ran += 1
    end
    assert_equal [], bad
    assert_operator ran, :>=, 51
  end

  def test_block_mode_hides_range_and_forces_identity
    seen = nil
    app = ->(env) { seen = env.values_at("HTTP_RANGE", "HTTP_IF_RANGE", "HTTP_ACCEPT_ENCODING", "HTTP_ACCEPT_CHARSET"); [200, {}, ["ok"]] }
    mw = XDefend::Rack.new(app, guard("block", { "markers" => [MARK] }, []))
    mw.call(Rack::MockRequest.env_for("/x", "HTTP_RANGE" => "bytes=0-3", "HTTP_IF_RANGE" => "x", "HTTP_ACCEPT_ENCODING" => "gzip", "HTTP_ACCEPT_CHARSET" => "utf-16"))
    assert_equal [nil, nil, "identity", nil], seen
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
    assert_equal [200, ["not_scannable"]], call.call([200, { "content-type" => "text/plain; charset=x-no-such" }, ["#{MARK}"]]).values_at(0, 2)
    streaming = ->(io) { io.write(MARK) }
    ev.clear
    s, = XDefend::Rack.new(->(_e) { [200, {}, streaming] }, g).call(Rack::MockRequest.env_for("/x"))
    assert_equal [200, ["not_scannable"]], [s, ev.map { |e| e["action"] }]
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
  end
end
