# frozen_string_literal: true

# REVIEW-RUBY fix round (17 Dec 2026). Each differential test asks the INSTALLED Rack what it hands the app (no guard),
# then runs the same request through XDefend::Rack: whenever Rack alone gives the app amount=-5 the guard must answer
# 403, and the app behind the guard must never read amount=-5. CI runs this on Rack 2.2.10, 2.2.x, 3.1.8 and 3.2.x.
# Direct calls (no Puma), so the bytes the guard read from rack.input can be counted.
require_relative "helper"
require "rack"
require "stringio"
require "zlib"
require "xdefend/rack"

class TestFixRound < Minitest::Test
  F = "application/x-www-form-urlencoded"
  GZ = { "HTTP_CONTENT_ENCODING" => "gzip" }.freeze

  # n bytes ("a=" then x), served in pieces; counts what was read; seekable like Puma's input
  class CountingIO
    attr_reader :served

    def initialize(head, total)
      @head = head.b
      @total = total
      @served = 0
    end

    def byte_at_range(from, len)
      out = +"".b
      if from < @head.bytesize
        out << @head.byteslice(from, len)
      end
      fill = len - out.bytesize
      out << ("x" * fill).b if fill > 0
      out
    end

    def read(len = nil, buf = nil)
      left = @total - @served
      if left <= 0
        buf&.replace("")
        return len.nil? ? +"".b : nil
      end
      n = len.nil? ? left : [len, left].min
      data = byte_at_range(@served, n)
      @served += n
      buf ? buf.replace(data) : data
    end

    def gets
      read(4096)
    end

    def pos
      @served
    end

    def seek(p)
      @served = p
    end

    def rewind
      @served = 0
    end

    def whole
      byte_at_range(0, @total)
    end
  end

  def guard(mode = :block, **o)
    XDefend.create(mode: mode, hints: false, **o)
  end

  def env_for(uri, body = nil, ct = nil, method = "GET", extra = {})
    qs = uri.include?("?") ? uri.split("?", 2)[1] : ""
    e = { "REQUEST_METHOD" => method, "REQUEST_URI" => uri, "PATH_INFO" => uri.split("?")[0], "QUERY_STRING" => qs,
          "SERVER_NAME" => "h.test", "SERVER_PORT" => "80", "REMOTE_ADDR" => "1.2.3.4", "rack.url_scheme" => "http",
          "SCRIPT_NAME" => "", "rack.input" => StringIO.new((body || "").b) }.merge(extra)
    e["CONTENT_TYPE"] = ct if ct
    e["CONTENT_LENGTH"] = body.bytesize.to_s if body
    e
  end

  def app_params(env)
    ::Rack::Request.new(env).params
  rescue StandardError => e
    "refused: #{e.class}"
  end

  def amount?(v, key = nil)
    case v
    when Hash then v.any? { |k, x| amount?(x, k.to_s) }
    when Array then v.any? { |x| amount?(x, key) }
    else key == "amount" && v.to_s == "-5"
    end
  end

  # [status, what the app read behind the guard, what the app reads with no guard]
  def through(uri, body = nil, ct = nil, method = "GET", extra = {})
    base = app_params(env_for(uri, body, ct, method, extra))
    seen = nil
    app = lambda do |env|
      seen = app_params(env)
      [200, {}, ["ok"]]
    end
    status = XDefend::Rack.new(app, guard).call(env_for(uri, body, ct, method, extra))[0]
    [status, seen, base]
  end

  def assert_no_bypass(label, uri, body = nil, ct = nil, method = "GET", extra = {})
    status, seen, base = through(uri, body, ct, method, extra)
    puts "\n[rack #{::Rack.release}] #{label}: Rack alone #{amount?(base) ? 'reads amount=-5' : base.inspect[0, 50]} -> guard #{status}"
    refute amount?(seen), "#{label}: the app read amount=-5 behind the guard (#{status})"
    assert_equal 403, status, "#{label}: Rack hands the app amount=-5, the guard must block" if amount?(base)
    status
  end

  def gz(data, comment: nil, name: nil)
    io = StringIO.new(+"".b)
    w = Zlib::GzipWriter.new(io)
    # Fixed MTIME: the 4 header bytes otherwise follow the clock, and when one is "%" (0x25) Rack 3 refuses the raw
    # bytes as a bad escape (18 Dec 2026 09:42-03:54 UTC), so the "Rack reads amount=-5" premise silently fails.
    w.mtime = Time.at(1_797_576_180) # bytes f4 d5 24 6b: no "%" or "&"
    w.comment = comment if comment
    w.orig_name = name if name
    w.write(data)
    w.close
    io.string
  end

  # ---- #1 HIGH: Content-Encoding, the raw bytes Rack's form parser reads -------------------------------------------
  def test_gzip_header_fields_are_inspected_as_rack_reads_the_raw_bytes
    assert_no_bypass("gzip FCOMMENT, form", "/p", gz("a=1", comment: "&amount=-5&"), F, "POST", GZ)
    assert_no_bypass("gzip FNAME, form", "/p", gz("a=1", name: "&amount=-5&"), F, "POST", GZ)
    assert_no_bypass("gzip FCOMMENT, no type", "/p", gz("a=1", comment: "&amount=-5&"), nil, "POST", GZ)
    st = assert_no_bypass("gzip FCOMMENT, form", "/p", gz("a=1", comment: "&amount=-5&"), F, "POST", GZ)
    assert_equal 403, st if ::Rack.release.to_s >= "3" # Rack 3 parses the raw gzip bytes: proven exploit there
    assert_equal 403, through("/p", gz("amount=-5"), F, "POST", GZ)[0], "the inflated text is still inspected"
  end

  def test_benign_gzip_form_passes_and_the_app_reads_the_raw_bytes
    body = gz("name=hello&qty=2")
    got = nil
    app = lambda do |env|
      got = env["rack.input"].read
      [200, {}, ["ok"]]
    end
    status = XDefend::Rack.new(app, guard).call(env_for("/p", body, F, "POST", GZ))[0]
    assert_equal 200, status
    assert_equal body, got
  end

  # ---- #2 HIGH: the multipart boundary the installed Rack takes ----------------------------------------------------
  def mp(b, name = "amount", value = "-5")
    "--#{b}\r\nContent-Disposition: form-data; name=\"#{name}\"\r\n\r\n#{value}\r\n--#{b}--\r\n".b
  end

  def test_multipart_boundary_is_the_one_rack_takes
    long = "#{'A' * 200}Z"
    assert_equal 403, assert_no_bypass("quoted 201-char boundary", "/p", mp(long), "multipart/form-data; boundary=\"#{long}\"", "POST")
    assert_equal 403, assert_no_bypass("unquoted 250-char boundary", "/p", mp("B" * 250), "multipart/form-data; boundary=#{'B' * 250}", "POST")
    assert_no_bypass("xboundary=", "/p", mp("XyZ"), "multipart/form-data; xboundary=XyZ", "POST")
    assert_no_bypass(", boundary=", "/p", mp("XyZ"), "multipart/form-data, boundary=XyZ", "POST")
    assert_equal 403, assert_no_bypass("; boundary=", "/p", mp("XyZ"), "multipart/form-data; boundary=XyZ", "POST")
    rb = XDefend::Rack::Adapter.rack_boundary("multipart/form-data; xboundary=XyZ")
    puts "\n[rack #{::Rack.release}] parse_boundary('; xboundary=XyZ') = #{rb.inspect}"
    if rb.is_a?(String)
      assert_equal 403, through("/p", mp("XyZ"), "multipart/form-data; xboundary=XyZ", "POST")[0]
    end
  end

  def test_benign_multipart_still_passes
    %w[XyZ "XyZ"].each do |b|
      st, seen, = through("/p", mp("XyZ", "note", "hello"), "multipart/form-data; boundary=#{b}", "POST")
      assert_equal 200, st, b
      assert_equal({ "note" => "hello" }, seen)
    end
    st, = through("/p", mp("XyZ", "note", "hello"), "multipart/form-data; boundary=XyZ; charset=utf-8", "POST")
    assert_equal 200, st
  end

  # ---- #3 MEDIUM: Rack's reading of every query; depth never dropped ----------------------------------------------
  def test_percent_encoded_brackets_in_the_query
    %w[/p?amount%5B%5D=-5 /p?amount%5b%5d=-5 /p?x%5Bamount%5D=-5 /p?x%5bamount%5d=-5].each do |u|
      assert_equal 403, assert_no_bypass(u, u)
    end
    assert_equal 200, through("/p?q=%5Bhello%5D&r%5B%5D=1")[0]
  end

  def test_deep_params_are_never_dropped
    [62, 63, 64, 65, 99].each do |n|
      assert_no_bypass("query #{n}x[b]", "/p?a#{'[b]' * n}[amount]=-5")
      assert_no_bypass("form #{n}x[b]", "/p", "a#{'[b]' * n}[amount]=-5", F, "POST")
    end
  end

  def test_past_the_depth_limit_is_uninspectable
    orig = XDefend::Rack::Adapter.method(:depth_limit)
    XDefend::Rack::Adapter.define_singleton_method(:depth_limit) { 2 }
    app = ->(_env) { [200, {}, ["ok"]] }
    assert_equal 403, XDefend::Rack.new(app, guard).call(env_for("/p?a[b][c][d][e]=1"))[0]
    assert_equal 403, XDefend::Rack.new(app, guard).call(env_for("/p", "a[b][c][d][e]=1", F, "POST"))[0]
    assert_equal 200, XDefend::Rack.new(app, guard).call(env_for("/p?a[b]=1"))[0]
  ensure
    XDefend::Rack::Adapter.define_singleton_method(:depth_limit, orig)
  end

  # ---- #3 MEDIUM: reading stops at the cap ------------------------------------------------------------------------
  def chunked_env(io, ct)
    e = env_for("/p", nil, ct, "POST")
    e["rack.input"] = io
    e
  end

  def test_block_mode_stops_reading_past_max_read
    g = guard
    io = CountingIO.new("a=", 8 << 20)
    ran = false
    status = XDefend::Rack.new(->(_e) { ran = true; [200, {}, []] }, g).call(chunked_env(io, "text/plain"))[0]
    assert_equal 413, status
    refute ran
    assert_operator io.served, :<=, g.max_read + 1, "read #{io.served} bytes of an 8 MiB body"
  end

  def test_observe_mode_hands_the_unread_rest_to_the_app
    g = guard(:observe)
    io = CountingIO.new("a=", 3 << 20)
    before = nil
    got = nil
    again = nil
    app = lambda do |env|
      before = io.served
      got = env["rack.input"].read
      env["rack.input"].rewind
      again = env["rack.input"].read
      [200, {}, []]
    end
    assert_equal 200, XDefend::Rack.new(app, g).call(chunked_env(io, "text/plain"))[0]
    assert_operator before, :<=, g.max_read + 1
    assert_equal io.whole, got
    assert_equal io.whole, again, "a rewind replays the body once, never the spooled prefix twice"
  end

  def big_multipart(size)
    head = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n"
    [head, size]
  end

  def test_multipart_stops_reading_past_max_upload
    limit = 300_000
    head, = big_multipart(0)
    io = CountingIO.new(head, 4 << 20)
    g = guard(:block, max_upload: limit)
    status = XDefend::Rack.new(->(_e) { [200, {}, []] }, g).call(chunked_env(io, "multipart/form-data; boundary=XyZ"))[0]
    assert_equal 413, status
    assert_operator io.served, :<=, limit + XDefend::Rack::Adapter::CHUNK + 1
    io2 = CountingIO.new(head, 1 << 20)
    got = nil
    app = lambda do |env|
      got = env["rack.input"].read
      [200, {}, []]
    end
    XDefend::Rack.new(app, guard(:observe, max_upload: limit)).call(chunked_env(io2, "multipart/form-data; boundary=XyZ"))
    assert_equal io2.whole, got
  end

  # ---- LOW: the spool file is removed; a global regex timeout is never a pass --------------------------------------
  def test_spool_file_is_removed_on_an_answer_and_after_a_pass
    big = ("\x89PNG\r\n\x1A\n".b * (1 << 17)).b # binary file bytes: never inspected, so only the spool size matters
    attack = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n#{big}\r\n".b + mp("XyZ")
    env = env_for("/p", attack, "multipart/form-data; boundary=XyZ", "POST")
    assert_equal 403, XDefend::Rack.new(->(_e) { [200, {}, []] }, guard).call(env)[0]
    files = env[XDefend::Rack::SPOOLS]
    refute_nil files
    refute_empty files
    assert files.all? { |f| f.path.nil? }, "the spool file is unlinked when the guard answers"
    benign = "--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n#{big}\r\n--XyZ--\r\n".b
    env = env_for("/p", benign, "multipart/form-data; boundary=XyZ", "POST")
    res = XDefend::Rack.new(->(_e) { [200, {}, ["ok"]] }, guard).call(env)
    assert_equal 200, res[0]
    files = env[XDefend::Rack::SPOOLS]
    refute_empty files
    res[2].close if res[2].respond_to?(:close)
    assert files.all? { |f| f.path.nil? }, "the spool file is unlinked once the response body is closed"
  end

  def test_a_regex_timeout_in_the_adapter_is_uninspectable
    orig = XDefend::Rack::Adapter.method(:alt_urls)
    XDefend::Rack::Adapter.define_singleton_method(:alt_urls) { |*_a| raise XDefend::Rules::TIMEOUT_ERROR, "regexp match timeout" }
    ran = false
    status = XDefend::Rack.new(->(_e) { ran = true; [200, {}, []] }, guard).call(env_for("/p?q=1"))[0]
    assert_equal 403, status
    refute ran
  ensure
    XDefend::Rack::Adapter.define_singleton_method(:alt_urls, orig)
  end

  def test_a_regex_timeout_in_the_decoys_is_uninspectable
    g = guard
    fake = Object.new
    fake.define_singleton_method(:inspect_request) { |_i| raise XDefend::Rules::TIMEOUT_ERROR, "regexp match timeout" }
    g.instance_variable_set(:@decoys, fake)
    d = g.decide({ "method" => "GET", "url" => "/p", "headers" => {}, "ip" => "1.2.3.4" })
    assert_equal "body.uninspectable", d["rule"]
    assert_equal 403, d["respond"]["status"]
    o = guard(:observe)
    o.instance_variable_set(:@decoys, fake)
    d = o.decide({ "method" => "GET", "url" => "/p", "headers" => {}, "ip" => "1.2.3.4" })
    assert_equal "body.uninspectable", d["rule"]
    assert_nil d["respond"]
  end
end
