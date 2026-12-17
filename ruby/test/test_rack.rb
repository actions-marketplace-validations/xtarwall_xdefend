# frozen_string_literal: true

# XDefend::Rack through Puma: what Rack's own parsers make of a request is inspected, the bytes go back unchanged.
require_relative "server_helper"

class TestRack < Minitest::Test
  def block
    XDefend.create(mode: :block, hints: false)
  end

  def test_rack_query_separators_logged
    qp = Rack::Utils.default_query_parser
    puts "\n[rack #{Rack.release}, puma #{Puma::Const::PUMA_VERSION}] ';' splits a query: #{qp.parse_nested_query('a=1;amount=-5').inspect}; " \
         "spaces after '&': #{qp.parse_nested_query('x=1&%20amount=-1').inspect}"
    assert true
  end

  def test_semicolon_query_is_read_both_ways
    status, = Srv.through(block, "GET", "/p?a=1;amount=-5", [])
    assert_equal 403, status
    status, = Srv.through(block, "GET", "/p?a=1;b=2", [])
    assert_equal 200, status
  end

  def test_nested_params_are_flattened
    status, = Srv.through(block, "GET", "/p?order[amount][]=-5", [])
    assert_equal 403, status
    status, = Srv.through(block, "GET", "/p?amount[]=-5", [])
    assert_equal 403, status
    status, = Srv.through(block, "GET", "/p?order[amount]=5&tags[]=a", [])
    assert_equal 200, status
  end

  def test_form_body_nested_and_semicolon
    hs = [%w[Content-Type application/x-www-form-urlencoded]]
    status, = Srv.through(block, "POST", "/f", hs, "order[amount]=-5".b)
    assert_equal 403, status
    status, = Srv.through(block, "POST", "/f", hs, "a=1;amount=-5".b)
    assert_equal 403, status
    status, got, = Srv.through(block, "POST", "/f", hs, "order[amount]=5&n=x".b)
    assert_equal 200, status
    assert_equal "order[amount]=5&n=x", got
  end

  def test_json_body
    hs = [%w[Content-Type application/json]]
    status, = Srv.through(block, "POST", "/j", hs, '{"amount": -5}'.b)
    assert_equal 403, status
    status, got, = Srv.through(block, "POST", "/j", hs, '{"amount": 5}'.b)
    assert_equal 200, status
    assert_equal '{"amount": 5}', got
  end

  def test_json_the_ruby_parser_reads_comments
    text = '{"amount" /* note */ : -5}'
    accepted = begin
      JSON.parse(text)["amount"] == -5
    rescue JSON::ParserError
      false
    end
    status, = Srv.through(block, "POST", "/j", [%w[Content-Type application/json]], text.b)
    probe = begin
      XDefend::Rules.ruby_json('{"a":1}').inspect
    rescue StandardError => e
      "#{e.class}: #{e.message}"
    end
    puts "\n[json #{JSON::VERSION}] JSON.parse accepts a comment: #{accepted}; options #{XDefend::Rules::JSON_OPTS.inspect}; " \
         "refused: #{XDefend::Rules::JSON_OPTS_NOTE.inspect}; probe #{probe}"
    assert_equal 403, status if accepted
  end

  def mp(parts)
    body = +"".b
    parts.each { |h, v| body << "--XyZ\r\n".b << h.b << "\r\n\r\n".b << v.b << "\r\n".b }
    body << "--XyZ--\r\n".b
  end

  MP = [["Content-Type", "multipart/form-data; boundary=XyZ"]].freeze

  def test_multipart_filename_star
    bin = "\x89PNG\r\n\x1a\n\x00\x00".b + ("\x00\xff".b * 50)
    ok = mp([["Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''a%20b.bin\r\nContent-Type: image/png", bin]])
    status, got, = Srv.through(block, "POST", "/m", MP, ok)
    assert_equal 200, status
    assert_equal ok, got
    bad = mp([["Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''a%FF.bin\r\nContent-Type: image/png", bin]])
    status, = Srv.through(block, "POST", "/m", MP, bad)
    assert_equal 403, status, "a filename* whose bytes are not UTF-8 is uninspectable"
    attack = mp([["Content-Disposition: form-data; name=\"amount\"", "-5"], ["Content-Disposition: form-data; name=\"x\"", "1"]])
    status, = Srv.through(block, "POST", "/m", MP, attack)
    assert_equal 403, status
  end

  def test_replay_big_multipart_and_rack_reads_the_same_params
    big = "A" * (1_200_000)
    body = mp([["Content-Disposition: form-data; name=\"note\"", "hello"],
               ["Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: application/octet-stream", "\x00\x01" + big]])
    params = nil
    app = lambda do |env|
      params = Rack::Request.new(env).POST
      [200, {}, ["ok"]]
    end
    status, = Srv.through(XDefend.create(mode: :block, hints: false, max_upload: 4_000_000), "POST", "/m", MP, body, app: app)
    assert_equal 200, status
    assert_equal "hello", params["note"]
    assert_equal 1_200_002, params["f"][:tempfile].size
  end

  def test_observe_vs_block_and_body_past_max_read
    status, got, seen = Srv.through(XDefend.create(mode: :observe, hints: false), "GET", "/item?id=1%27%20OR%201=1--", [])
    assert_equal 200, status
    assert_equal "sqli.tautology", seen[0]["rule"]
    assert_equal "", got
    status, = Srv.through(block, "GET", "/item?id=1%27%20OR%201=1--", [])
    assert_equal 403, status
    big = ("x" * 150_000).b
    status, got, seen = Srv.through(XDefend.create(mode: :observe, hints: false), "POST", "/t", [%w[Content-Type text/plain]], big, chunked: true)
    assert_equal 200, status
    assert_equal big, got, "observe mode: the app reads every byte past max_read"
    assert_equal "body.too-large", seen[0]["rule"]
  end

  def test_fail_open_on_internal_error
    errors = []
    broken = XDefend::Rules::Rule.new("test.broken", "test", "raises", ->(_c) { raise "boom" })
    g = XDefend.create(mode: :block, hints: false, rules: [broken], on_error: ->(e) { errors << e })
    status, got, = Srv.through(g, "POST", "/x?id=1", [%w[Content-Type application/json]], '{"a":1}'.b)
    assert_equal 200, status
    assert_equal '{"a":1}', got
    assert_equal "boom", errors.first.message
  end

  def test_regex_timeout_is_never_a_silent_pass
    slow = XDefend::Rules::Rule.new("test.slow", "test", "times out", ->(_c) { raise XDefend::Rules::TIMEOUT_ERROR, "slow" })
    g = XDefend.create(mode: :block, hints: false, rules: [slow])
    status, = Srv.through(g, "GET", "/x", [])
    assert_equal 403, status
    if XDefend::Rules::TIMEOUTS
      assert_operator XDefend::Rules::P["sqliUnionSelect"].timeout.to_f, :>, 0
    end
  end

  def test_no_network_code
    root = File.expand_path("../lib", __dir__)
    files = Dir[File.join(root, "**", "*.rb")]
    assert_operator files.length, :>=, 6
    forbidden = /\b(?:Net::|TCPSocket|UDPSocket|UNIXSocket|Socket\.|Addrinfo|open-uri|OpenURI|URI\.open|Resolv|IO\.popen|Kernel\.system|Process\.spawn)|require\s+["'](?:net\/|socket|open-uri|resolv|openssl)|\b(?:system|exec|spawn)\(/
    files.each do |f|
      code = File.read(f).lines.reject { |l| l.lstrip.start_with?("#") }.join
      refute_match forbidden, code, "#{f} must hold no network code"
    end
  end
end
