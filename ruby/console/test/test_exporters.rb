# frozen_string_literal: true

# The OTLP/HTTP logs and syslog RFC 5424 exporters (the Ruby port of console/exporters.js): local fake endpoints only.
require "minitest/autorun"
require "socket"
require "openssl"
require "json"
require "xdefend/console/exporters"

class TestExporters < Minitest::Test
  X = XDefend::Console::Exporters
  EV = { "type" => "response", "action" => "identity_quarantine", "method" => "GET", "path" => "/admin", "ip" => "203.0.113.9",
         "userAgent" => "SECRET-UA", "timestamp" => 1_767_000_000_000, "expires" => 1_767_000_600_000,
         "identity" => { "kind" => "session", "hash" => "a" * 64 } }.freeze

  # a one-shot HTTP server on loopback: answers every request with `status` (+ headers), records what it got
  def fake_http(status: 200, headers: {})
    srv = TCPServer.new("127.0.0.1", 0)
    got = Queue.new
    th = Thread.new do
      loop do
        c = srv.accept
        head = +""
        head << c.gets until head.end_with?("\r\n\r\n")
        len = head[/content-length: (\d+)/i, 1].to_i
        got << { head: head, body: c.read(len) }
        extra = headers.map { |k, v| "#{k}: #{v}\r\n" }.join
        c.write("HTTP/1.1 #{status} X\r\n#{extra}content-length: 0\r\nconnection: close\r\n\r\n")
        c.close
      rescue IOError, Errno::EBADF
        break
      end
    end
    [srv, got, th]
  end

  def test_syslog_format_is_the_javascript_one
    m = X.format_syslog({ ts: 1_767_000_000_000, sev: "high", msg: "line\nbreak", fields: { "type" => "response", "path" => '/a"b]c\\', "identity.hash" => "a" * 64 } },
                        hostname: "web-1", proc_id: "42")
    assert_equal %(<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type="response" path="/a\\"b\\]c\\\\" identity.hash="#{'a' * 64}"] \ufefflinebreak), m
    assert_equal "<109>1 1970-01-01T00:00:00.000Z - xdefend - event - \ufeffabc", X.format_syslog({ ts: 0, sev: "nope", msg: "a\u202eb\u0085c", fields: {} })
    assert_includes X.format_syslog({ ts: 0, sev: "low", msg: "", fields: { 'a=b c]"' => "x", "n" => 1.5, "z" => 0.0, "skip" => [1] } }), %([xdefend@32473 a_b_c__="x" n="1.5" z="0"])
    assert_equal ("a" * 2047) + "\ufffd", X.inert(("a" * 2047) + "\u{1F600}", 2048)
  end

  def test_otlp_posts_otlp_json_with_allow_listed_fields
    srv, got, th = fake_http
    x = X.otlp(endpoint: "http://127.0.0.1:#{srv.addr[1]}/v1/logs", headers: { "Authorization" => "Bearer TOKEN-1" }, service_name: "shop")
    assert x.push(EV)
    x.flush
    x.close
    r = got.pop
    assert_match(%r{\APOST /v1/logs HTTP/1\.1}, r[:head])
    assert_match(/^authorization: Bearer TOKEN-1\r$/i, r[:head])
    assert_match(%r{^content-type: application/json\r$}i, r[:head])
    body = JSON.parse(r[:body])
    rl = body["resourceLogs"][0]
    assert_equal [{ "key" => "service.name", "value" => { "stringValue" => "shop" } }], rl["resource"]["attributes"]
    rec = rl["scopeLogs"][0]["logRecords"][0]
    assert_equal ["1767000000000000000", 17, "ERROR"], [rec["timeUnixNano"], rec["severityNumber"], rec["severityText"]]
    assert_equal %w[xdefend.type xdefend.action xdefend.method xdefend.path xdefend.ip xdefend.timestamp xdefend.expires xdefend.identity.hash], rec["attributes"].map { |a| a["key"] }
    refute_includes r[:body], "SECRET"
    assert_equal({ queued: 0, sent: 1, dropped: 0, failed: 0 }, x.stats)
  ensure
    srv&.close
    th&.kill
  end

  def test_otlp_https_only_no_credentials_no_crlf_headers
    ["http://collector.example/v1/logs", "http://localhost.evil.com/v1/logs", "https://u:p@collector.example/v1/logs", "not a url", "ftp://127.0.0.1/x"].each do |bad|
      e = assert_raises(ArgumentError, bad) { X.otlp(endpoint: bad) }
      assert_match(/otlp exporter/, e.message)
    end
    assert_raises(ArgumentError) { X.otlp(endpoint: "https://c.example/v1/logs", headers: { "x-k" => "a\r\nInjected: 1" }) }
    %w[https://c.example/v1/logs http://LOCALHOST:4318/v1/logs].each { |ok| X.otlp(endpoint: ok).close }
  end

  def test_otlp_redirect_never_followed_errors_name_the_host_only
    other, ogot, oth = fake_http
    srv, got, th = fake_http(status: 307, headers: { "location" => "http://127.0.0.1:#{other.addr[1]}/steal" })
    errs = []
    x = X.otlp(endpoint: "http://127.0.0.1:#{srv.addr[1]}/v1/logs?token=QSECRET", headers: { "authorization" => "Bearer HSECRET" }, on_error: ->(e) { errs << e.message })
    x.push(EV)
    x.close
    got.pop
    assert ogot.empty?, "the redirect was followed"
    assert_match(/HTTP 307 from 127\.0\.0\.1:/, errs.join)
    refute_match(/SECRET|v1\/logs/, errs.join)
    assert_equal 1, x.stats[:failed]
  ensure
    [srv, other].each { |s| s&.close }
    [th, oth].each { |t| t&.kill }
  end

  def test_bounded_queue_drops_and_push_never_waits
    srv = TCPServer.new("127.0.0.1", 0) # accepts, never answers
    errs = []
    x = X.otlp(endpoint: "http://127.0.0.1:#{srv.addr[1]}/", max_queue: 2, batch_size: 1, timeout_ms: 300, on_error: ->(e) { errs << e.message })
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    ok = 50.times.count { x.push(EV) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0, :<, 0.5
    assert_operator ok, :<=, 3
    assert_equal 1, errs.count { |m| m.include?("queue full (2)") }
    assert_operator x.stats[:dropped], :>=, 47
    x.close
  ensure
    srv&.close
  end

  def test_syslog_plain_tcp_loopback_only_and_frames_arrive
    %w[siem.example 10.0.0.1 localhost.evil.com].each { |h| assert_raises(ArgumentError) { X.syslog(host: h, tls: false) } }
    ["", "a b", "evil/host"].each { |h| assert_raises(ArgumentError) { X.syslog(host: h) } }
    assert_raises(ArgumentError) { X.syslog(host: "siem.example", verify: false) }
    srv = TCPServer.new("127.0.0.1", 0)
    frames = Queue.new
    th = Thread.new { c = srv.accept; 2.times { n = c.gets(" ").to_i; frames << c.read(n).force_encoding("UTF-8") }; c.close }
    x = X.syslog(host: "127.0.0.1", port: srv.addr[1], tls: false, hostname: "web-1")
    x.push(EV.merge("path" => "/admin;jsessionid=SECRET/.env", "reportPath" => "/admin/.env"))
    x.push(EV)
    x.close
    th.join(5)
    f0, f1 = frames.pop, frames.pop
    assert f0.start_with?("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ")
    assert_includes f0, ' path="/admin/.env" '
    refute_includes f0, "SECRET"
    assert f1.end_with?("\ufeffresponse identity_quarantine GET /admin")
    assert_equal 2, x.stats[:sent]
  ensure
    srv&.close
  end

  def test_syslog_tls_refuses_an_unknown_certificate_and_accepts_its_ca
    key = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new(cert, cert)
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1"))
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    ca = File.join(Dir.tmpdir, "xdefend-syslog-ca-#{Process.pid}.pem")
    File.write(ca, cert.to_pem)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert, ctx.key = cert, key
    tcp = TCPServer.new("127.0.0.1", 0)
    ssl = OpenSSL::SSL::SSLServer.new(tcp, ctx)
    frames = Queue.new
    th = Thread.new do
      loop do
        c = ssl.accept
        n = c.gets(" ").to_i
        frames << c.read(n)
        c.close
      rescue OpenSSL::SSL::SSLError, IOError, Errno::ECONNRESET
        retry unless tcp.closed?
        break
      end
    end
    errs = []
    x = X.syslog(host: "127.0.0.1", port: tcp.addr[1], on_error: ->(e) { errs << e.message })
    x.push(EV)
    x.close
    assert_equal 1, x.stats[:failed]
    assert_match(/connect to 127\.0\.0\.1:\d+ failed/, errs.join)
    y = X.syslog(host: "127.0.0.1", port: tcp.addr[1], ca_file: ca, hostname: "web-1")
    y.push(EV)
    y.close
    assert_equal 1, y.stats[:sent]
    assert frames.pop.start_with?("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend ")
  ensure
    tcp&.close
    th&.kill
    File.delete(ca) if ca && File.exist?(ca)
  end

  # --- W13U-x2F (REVIEW-XD-PR132 / AUTO-SEC-W13UX2 1-4) ---

  def mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  # Queue#pop(timeout:) is Ruby 3.2+; CI also runs 3.1
  def pop_within(q, sec)
    dl = mono + sec
    loop do
      return q.pop(true)
    rescue ThreadError
      return nil if mono > dl

      sleep 0.01
    end
  end

  def self_signed
    key = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = rand(1 << 64)
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=xdefend-private-ca-#{rand(1 << 32)}")
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new(cert, cert)
    cert.add_extension(ef.create_extension("subjectAltName", "IP:127.0.0.1"))
    cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
    cert.sign(key, OpenSSL::Digest.new("SHA256"))
    path = File.join(Dir.tmpdir, "xdefend-ca-#{Process.pid}-#{rand(1 << 32)}.pem")
    File.write(path, cert.to_pem)
    [cert, key, path]
  end

  # a TLS syslog collector on loopback: every frame lands in `frames` as [connection number, frame]
  def tls_collector(cert, key)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert, ctx.key = cert, key
    tcp = TCPServer.new("127.0.0.1", 0)
    ssl = OpenSSL::SSL::SSLServer.new(tcp, ctx)
    frames = Queue.new
    n = 0
    th = Thread.new do
      loop do
        c = ssl.accept
        k = (n += 1)
        Thread.new do
          loop do
            len = c.gets(" ")
            break unless len

            frames << [k, c.read(len.to_i)]
          end
        rescue StandardError
          nil
        end
      rescue OpenSSL::SSL::SSLError, IOError, Errno::ECONNRESET
        retry unless tcp.closed?
        break
      end
    end
    [tcp, th, frames]
  end

  # 1 (HIGH): a private CA must never join the process-wide default trust store (the reviewer's probe)
  def test_private_ca_never_joins_the_default_trust_store
    cert, key, ca = self_signed
    default = OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE
    refute default.verify(cert), "precondition: the default store does not trust the private CA"
    tcp, th, frames = tls_collector(cert, key)
    y = X.syslog(host: "127.0.0.1", port: tcp.addr[1], ca_file: ca, hostname: "web-1")
    y.push(EV)
    y.close
    assert_equal 1, y.stats[:sent]
    assert pop_within(frames, 5)
    refute default.verify(cert), "the private CA leaked into OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE"
    c = OpenSSL::SSL::SSLContext.new
    c.set_params(verify_mode: OpenSSL::SSL::VERIFY_PEER)
    s = OpenSSL::SSL::SSLSocket.new(TCPSocket.new("127.0.0.1", tcp.addr[1]), c)
    assert_raises(OpenSSL::SSL::SSLError) { s.connect }
  ensure
    s&.close rescue nil # rubocop:disable Style/RescueModifier
    tcp&.close
    th&.kill
    File.delete(ca) if ca && File.exist?(ca)
  end

  # 2 (MEDIUM): a collector that stops reading cannot hang the sender, flush or close
  def test_syslog_write_to_a_collector_that_stops_reading_has_a_deadline
    srv = TCPServer.new("127.0.0.1", 0)
    srv.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 4096)
    srv.listen(1)
    conns = []
    # accepts ONE connection and never reads it; later connects sit in a full backlog (Linux gives each fresh connection
    # megabytes of buffer, so a reconnect per failed batch would otherwise soak up the queue)
    th = Thread.new { conns << srv.accept }
    errs = []
    x = X.syslog(host: "127.0.0.1", port: srv.addr[1], tls: false, timeout_ms: 300, max_queue: 8000, batch_size: 50,
                 describe: ->(_) { "x" * 2048 }, on_error: ->(e) { errs << e.message })
    8000.times { x.push(EV) } # 160 batches x 300 ms: far more than one flush/close limit
    took = []
    done = Thread.new do
      t0 = mono
      x.flush
      took << (mono - t0)
      t0 = mono
      x.close
      took << (mono - t0)
    end
    assert done.join(8), "flush/close hung on a collector that stopped reading"
    limit = (0.3 * 2) + 0.5 # 2 x timeout_ms + 0.5 s
    assert_operator took[0], :<, limit + 0.3, "flush is bounded"
    assert_operator took[1], :<, limit + 0.5, "close is bounded by ONE limit (flush + join share it)"
    assert_operator x.stats[:failed], :>=, 1
    assert_operator x.stats[:dropped], :>=, 1, "close stopped the sender and counted what was left"
    assert_match(/timed out after 300 ms \(127\.0\.0\.1:\d+\)/, errs.join)
  ensure
    done&.kill
    th&.kill
    srv&.close
    conns&.each { |c| c.close rescue nil } # rubocop:disable Style/RescueModifier
  end

  # 2 (MEDIUM): a TLS handshake that drips bytes gets one total deadline, not a fresh timeout per byte
  def test_tls_handshake_that_drips_bytes_has_one_total_deadline
    srv = TCPServer.new("127.0.0.1", 0)
    th = Thread.new do
      c = srv.accept
      c.write([0x16, 0x03, 0x03, 0x40, 0x00].pack("C*")) # a TLS handshake record of 16384 bytes, sent one byte at a time
      60.times { sleep 0.1; c.write([0].pack("C")) }
    rescue StandardError
      nil
    end
    errs = []
    x = X.syslog(host: "127.0.0.1", port: srv.addr[1], timeout_ms: 300, on_error: ->(e) { errs << e.message })
    x.push(EV)
    t0 = mono
    x.flush
    assert_operator mono - t0, :<, 1.5
    assert_equal 1, x.stats[:failed]
    assert_match(/timed out after 300 ms/, errs.join)
    x.close
  ensure
    th&.kill
    srv&.close
  end

  # 3 (MEDIUM): a forked worker gets its own sender thread, its own pid as PROCID, and never touches the parent's TLS session
  def test_fork_child_gets_its_own_sender_and_never_touches_the_parents_session
    skip "no fork on this platform" unless Process.respond_to?(:fork)
    cert, key, ca = self_signed
    tcp, th, frames = tls_collector(cert, key)
    errs = []
    x = X.syslog(host: "127.0.0.1", port: tcp.addr[1], ca_file: ca, hostname: "web-1", on_error: ->(e) { errs << e.message })
    x.push(EV.merge("action" => "parent-one"))
    x.push(EV.merge("action" => "parent-one"))
    x.flush
    c1, f1 = pop_within(frames, 5)
    assert_includes f1, " xdefend #{Process.pid} "
    assert_equal c1, pop_within(frames, 5)&.first
    assert_equal 2, x.stats[:sent]
    pid = fork do
      ok = x.push(EV.merge("action" => "child-one"))
      x.flush
      x.close
      exit!(ok && x.stats[:sent] == 1 && x.stats[:failed].zero? ? 0 : 3) # the child's own count, not the parent's 2
    end
    _, st = Process.wait2(pid)
    assert_equal 0, st.exitstatus, "the child's event was never sent (dead sender thread after fork)"
    c2, f2 = pop_within(frames, 5)
    refute_equal c1, c2, "the child must open its own connection"
    assert_includes f2, " xdefend #{pid} "
    assert_includes f2, "child-one"
    x.push(EV.merge("action" => "parent-two"))
    x.flush
    c3, f3 = pop_within(frames, 5)
    assert_equal c1, c3, "the parent's session must still be live after the child closed"
    assert_includes f3, "parent-two"
    assert_equal 0, x.stats[:failed], errs.join
    x.close
  ensure
    tcp&.close
    th&.kill
    File.delete(ca) if ca && File.exist?(ca)
  end

  # 4 + 1: OTLP over https verifies the certificate, trusts a private CA only through its own store, sends Host
  def test_otlp_https_private_ca_and_default_store_untouched
    cert, key, ca = self_signed
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert, ctx.key = cert, key
    tcp = TCPServer.new("127.0.0.1", 0)
    ssl = OpenSSL::SSL::SSLServer.new(tcp, ctx)
    got = Queue.new
    th = Thread.new do
      loop do
        c = ssl.accept
        head = +""
        head << c.gets until head.end_with?("\r\n\r\n")
        c.read(head[/content-length: (\d+)/i, 1].to_i)
        got << head
        c.write("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
        c.close
      rescue OpenSSL::SSL::SSLError, IOError, Errno::ECONNRESET, Errno::EPIPE
        retry unless tcp.closed?
        break
      end
    end
    url = "https://127.0.0.1:#{tcp.addr[1]}/v1/logs"
    errs = []
    x = X.otlp(endpoint: url, timeout_ms: 2000, on_error: ->(e) { errs << e.message })
    x.push(EV)
    x.close
    assert_equal 1, x.stats[:failed]
    assert_match(/request to 127\.0\.0\.1:\d+ failed/, errs.join)
    y = X.otlp(endpoint: url, ca_file: ca, timeout_ms: 2000)
    y.push(EV)
    y.close
    assert_equal 1, y.stats[:sent]
    head = pop_within(got, 5)
    assert_match(%r{\APOST /v1/logs HTTP/1\.1\r\n}, head)
    assert_match(/^host: 127\.0\.0\.1:#{tcp.addr[1]}\r$/, head)
    assert_match(/^accept-encoding: identity\r$/, head)
    refute OpenSSL::SSL::SSLContext::DEFAULT_CERT_STORE.verify(cert), "the private CA leaked into the default store"
    assert_raises(ArgumentError) { X.otlp(endpoint: url, headers: { "Content-Length" => "1" }) }
  ensure
    tcp&.close
    th&.kill
    File.delete(ca) if ca && File.exist?(ca)
  end

  # a loopback HTTP server that answers with `status_line` and then drips bytes; returns [server, thread]
  def dripping_http(first, drip, every: 0.05, total: 5)
    srv = TCPServer.new("127.0.0.1", 0)
    th = Thread.new do
      c = srv.accept
      head = +""
      head << c.gets until head.end_with?("\r\n\r\n")
      c.read(head[/content-length: (\d+)/i, 1].to_i)
      first.each_char { |ch| c.write(ch); sleep every } if drip == :first
      c.write(first) unless drip == :first
      (total / every).to_i.times { sleep every; c.write("x" * 1000) }
    rescue StandardError
      nil
    end
    [srv, th]
  end

  # 4 (MEDIUM): OTLP takes the status and never reads the body (an endless body cannot hold the sender)
  def test_otlp_takes_the_status_and_never_reads_the_body
    srv, th = dripping_http("HTTP/1.1 200 OK\r\ncontent-length: 100000000\r\n\r\n", :body)
    x = X.otlp(endpoint: "http://127.0.0.1:#{srv.addr[1]}/v1/logs", timeout_ms: 300)
    x.push(EV)
    t0 = mono
    x.flush
    assert_operator mono - t0, :<, 1.0
    assert_equal({ queued: 0, sent: 1, dropped: 0, failed: 0 }, x.stats)
    x.close
  ensure
    th&.kill
    srv&.close
  end

  # 4 (MEDIUM): one total request deadline, not a fresh read timeout per dripped byte
  def test_otlp_status_line_that_drips_has_one_total_deadline
    srv, th = dripping_http("HTTP/1.1 200 OK\r\n", :first, every: 0.1)
    errs = []
    x = X.otlp(endpoint: "http://127.0.0.1:#{srv.addr[1]}/v1/logs", timeout_ms: 300, on_error: ->(e) { errs << e.message })
    x.push(EV)
    t0 = mono
    x.flush
    assert_operator mono - t0, :<, 1.0
    assert_equal 1, x.stats[:failed]
    assert_match(/timed out after 300 ms \(127\.0\.0\.1:\d+\)/, errs.join)
    x.close
  ensure
    th&.kill
    srv&.close
  end
end
