# frozen_string_literal: true

# Opt-in network exporters for the guard's events, the Ruby port of @xtarwall/xdefend-console/exporters (row 67). OFF by
# default: nothing is sent unless you build an exporter and call push(ev) from your guard's on_event. Standard library only.
#
#   XDefend::Console::Exporters.otlp(endpoint: "https://collector:4318/v1/logs")  OpenTelemetry logs, OTLP/HTTP JSON,
#       POST to the exact endpoint. Redirects are refused, no proxy (HTTP(S)_PROXY ignored), certificate always verified
#       (ca_file for a private CA).
#   XDefend::Console::Exporters.syslog(host: "siem.example")  syslog RFC 5424 over TLS (RFC 5425 octet counting, port
#       6514), certificate always verified. The same bytes as the JavaScript exporter for the shared test records (strings, field names and severities); number formatting and a false or missing type can still differ.
#
# Every exporter: a bounded queue (max_queue, default 1000): push never blocks and never raises; a full queue DROPS the new
# event (counted, on_error told at most once a second). One sender thread, one send at a time; a failed batch is dropped
# (counted, never retried). Plain http / TCP only to localhost, 127.0.0.1 or ::1. Errors name the host only.
# Each send (connect + TLS handshake + write + the OTLP status line) has ONE total deadline (timeout_ms, default 5000);
# (the name lookup included); flush and close each return within 2 x timeout_ms + 0.5 s (close then stops the sender and
# counts what is still queued as dropped). A private CA (ca_file) is the ONLY trust for that exporter and
# never touches the process-wide default store. Fork safe (Puma / Unicorn preload): a forked worker gets its own queue and
# sender thread, opens its own connection (the parent's TLS session is left alone) and sends its own pid as PROCID.
# Default record fields: type, action, ruleId, method, path, ip, timestamp, expires, identity.hash (the path cut from the
# raw target, reportPath, when the event has one).
require "io/wait"
require "ipaddr"
require "json"
require "openssl"
require "socket"
require "uri"

module XDefend
  module Console
    module Exporters
      SEV = { "critical" => [21, "FATAL", 2], "high" => [17, "ERROR", 3], "medium" => [13, "WARN", 4], "low" => [9, "INFO", 5], "info" => [9, "INFO", 6] }.freeze
      LOOPBACK = %w[localhost 127.0.0.1 ::1 [::1]].freeze
      ALLOWED = %w[type action ruleId method path ip timestamp expires].freeze
      INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/.freeze
      MAX_ISO_MS = 253_402_300_799_999
      RESERVED = %w[content-length transfer-encoding connection accept-encoding te upgrade expect].freeze
      FORK_MU = Mutex.new

      # raised inside a send step when its one total deadline has passed
      class TimedOut < StandardError; end

      module_function

      def mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      def remaining!(dl)
        r = dl - mono
        raise TimedOut if r <= 0

        r
      end

      def wait_io(io, ev, dl)
        t = remaining!(dl)
        raise TimedOut unless ev == :read ? io.to_io.wait_readable(t) : io.to_io.wait_writable(t)
      end

      def ip_literal?(h)
        IPAddr.new(h)
        true
      rescue ArgumentError
        false
      end

      # TLS context: certificate always verified, TLS 1.2+. With ca_file the private CA is the only trust, in a store of its
      # own (never ctx.ca_file after set_params: that loads the CA into the SHARED OpenSSL DEFAULT_CERT_STORE).
      def tls_context(ca_file)
        ctx = OpenSSL::SSL::SSLContext.new
        params = { verify_mode: OpenSSL::SSL::VERIFY_PEER, min_version: OpenSSL::SSL::TLS1_2_VERSION }
        if ca_file
          store = OpenSSL::X509::Store.new
          store.add_file(ca_file.to_s)
          params[:cert_store] = store
        end
        ctx.set_params(params)
        ctx
      end

      # the name lookup runs in its own thread so the deadline holds on every platform (Ruby's resolv_timeout works only
      # where getaddrinfo_a exists); an abandoned lookup finishes on its own
      def resolve(host, port, dl)
        return [Addrinfo.tcp(host, port)] if ip_literal?(host)

        t = Thread.new { Addrinfo.getaddrinfo(host, port, nil, :STREAM) }
        t.report_on_exception = false
        raise TimedOut unless t.join(remaining!(dl))

        t.value
      end

      # lookup + connect, each address tried in turn, all inside the one deadline dl
      def connect_tcp(host, port, dl)
        last = nil
        resolve(host, port, dl).each do |ai|
          return ai.connect(timeout: remaining!(dl))
        rescue Errno::ETIMEDOUT
          raise TimedOut
        rescue SystemCallError => e
          last = e
        rescue StandardError => e
          raise TimedOut if defined?(IO::TimeoutError) && e.is_a?(IO::TimeoutError)

          raise
        end
        raise last || SocketError.new("no address")
      end

      # TCP connect, then TLS (unless tls is false), all against the one deadline dl
      def open_conn(host, port, tls:, ca_file:, servername:, dl:)
        tcp = connect_tcp(host, port, dl)
        return tcp unless tls

        begin
          name = servername || host
          s = OpenSSL::SSL::SSLSocket.new(tcp, tls_context(ca_file))
          s.sync_close = true
          s.hostname = name unless ip_literal?(name)
          begin
            s.connect_nonblock
          rescue IO::WaitReadable
            wait_io(tcp, :read, dl)
            retry
          rescue IO::WaitWritable
            wait_io(tcp, :write, dl)
            retry
          end
          s.post_connection_check(name)
          s
        rescue Exception # rubocop:disable Lint/RescueException
          tcp.close rescue nil # rubocop:disable Style/RescueModifier
          raise
        end
      end

      # write every byte before dl (a peer that stops reading cannot block the sender)
      def write_all(io, data, dl)
        data = data.b
        until data.empty?
          n = io.write_nonblock(data, exception: false)
          case n
          when :wait_writable then wait_io(io, :write, dl)
          when :wait_readable then wait_io(io, :read, dl)
          else data = data.byteslice(n..)
          end
        end
      end

      # the HTTP status code from the status line only: headers and body are never read
      def read_status(io, dl)
        buf = +"".b
        until (i = buf.index("\n"))
          raise "status line too long" if buf.bytesize > 8192

          r = io.read_nonblock(4096, exception: false)
          case r
          when :wait_readable then wait_io(io, :read, dl)
          when :wait_writable then wait_io(io, :write, dl)
          when nil then raise EOFError
          else buf << r
          end
        end
        code = buf.byteslice(0, i)[%r{\AHTTP/1\.[01] (\d{3})(?: |\r?\z)}, 1]
        raise "bad status line" unless code

        code.to_i
      end

      def clamp(v, lo, hi, d)
        return d unless v.is_a?(Numeric) && v.finite?

        [[v.floor, lo].max, hi].min
      end

      # control, C1 and bidi characters dropped; cut to max UTF-16 code units as JavaScript's slice (a cut through a
      # surrogate pair is U+FFFD)
      def inert(s, max)
        out = +""
        n = 0
        s.to_s.dup.force_encoding("UTF-8").scrub("\ufffd").gsub(INVISIBLE, "").each_char do |c|
          w = c.ord > 0xffff ? 2 : 1
          if n + w > max
            out << "\ufffd" if n < max
            break
          end
          n += w
          out << c
        end
        out
      end

      def get(ev, k)
        snake = k.gsub(/([A-Z])/) { "_#{Regexp.last_match(1).downcase}" }
        [k, k.to_sym, snake, snake.to_sym].each { |x| return ev[x] if ev.key?(x) }
        nil
      end

      def default_fields(ev)
        o = {}
        ALLOWED.each do |k|
          v = get(ev, k)
          if v.is_a?(String) then o[k] = inert(v, 512)
          elsif v.is_a?(Numeric) && v.finite? then o[k] = v
          end
        end
        id = get(ev, "identity")
        h = id.is_a?(Hash) ? get(id, "hash") : nil
        o["identity.hash"] = h if h.is_a?(String) && h.match?(/\A[0-9a-f]{64}\z/)
        o
      end

      def default_severity(ev)
        t = get(ev, "type")
        return "high" if %w[response decoy_hit slam_blocked].include?(t)

        get(ev, "action") == "blocked" ? "medium" : "low"
      end

      def default_describe(ev)
        [get(ev, "type") || "event", get(ev, "action"), get(ev, "method"), get(ev, "path")].reject { |x| x.nil? || x == "" }.join(" ")
      end

      def js_number(v)
        return v.to_s if v.is_a?(Integer)
        return "NaN" if v.nan?
        return (v.positive? ? "Infinity" : "-Infinity") if v.infinite?
        return v.to_i.to_s if v == v.floor && v.abs < 1e21

        v.to_s
      end

      def printus(s, max, d)
        t = inert(s, max).gsub(/[^\x21-\x7e]/, "")
        t.empty? ? d : t
      end

      def sd_name(k)
        t = inert(k, 32).each_char.map { |c| c.ord > 0xffff ? "__" : (c.match?(/[^\x21-\x7e]|[= \]"]/) ? "_" : c) }.join
        t.empty? ? "_" : t
      end

      def sd_value(v) = inert(v, 512).gsub(/[\\"\]]/) { |c| "\\#{c}" }

      # one record ({ ts:, sev:, msg:, fields: }) as an RFC 5424 message, no framing: the JavaScript formatSyslog bytes for the shared test records (strings, field names and severities); number formatting and a false or missing type can still differ
      def format_syslog(r, facility: 13, app_name: "xdefend", hostname: "-", proc_id: "-", sd_id: "xdefend@32473")
        pri = facility * 8 + (SEV[r[:sev]] || SEV["low"])[2]
        time = Time.at(Rational(r[:ts].to_i, 1000)).utc.strftime("%Y-%m-%dT%H:%M:%S.%LZ")
        type = r[:fields]["type"]
        msg_id = printus(type.nil? || type == "" ? "event" : (type.is_a?(Numeric) ? js_number(type) : type), 32, "event")
        params = r[:fields].filter_map do |k, v|
          s = case v
              when String then v
              when Numeric then js_number(v)
              when true, false then v.to_s
              end
          s && %(#{sd_name(k)}="#{sd_value(s)}")
        end
        sd = params.empty? ? "-" : "[#{sd_id} #{params.join(' ')}]"
        "<#{pri}>1 #{time} #{printus(hostname, 255, '-')} #{printus(app_name, 48, '-')} #{printus(proc_id, 128, '-')} #{msg_id} #{sd} \ufeff#{inert(r[:msg], 2048)}"
      end

      # the shared bounded queue with one sender thread
      class Queue
        attr_reader :stats

        def initialize(o, name, step: 5.0, on_fork: nil, &send)
          @name, @send, @on_fork = name, send, on_fork
          @limit = (step * 2) + 0.5
          @max = Exporters.clamp(o[:max_queue], 1, 100_000, 1000)
          @batch = Exporters.clamp(o[:batch_size], 1, 1000, 100)
          @every = Exporters.clamp(o[:flush_ms], 10, 60_000, 1000) / 1000.0
          @on_error, @describe, @severity, @fields = o[:on_error], o[:describe], o[:severity], o[:fields]
          @q = []
          @stats = { queued: 0, sent: 0, dropped: 0, failed: 0 }
          @mu = Mutex.new
          @cv = ConditionVariable.new
          @closed = false
          @drop_told = nil
          @flush_gen = 0
          @done_gen = 0
          @pid = Process.pid
          @thread = Thread.new { run }
        end

        # after fork the sender thread is gone and the lock may be held by a thread that no longer exists: a new queue,
        # lock, condition and thread for this process; the parent's queued events and its connection are not ours
        def fork_check
          return if @pid == Process.pid

          FORK_MU.synchronize do
            return if @pid == Process.pid

            @mu = Mutex.new
            @cv = ConditionVariable.new
            @q = []
            @stats = { queued: 0, sent: 0, dropped: 0, failed: 0 }
            @drop_told = nil
            @flush_gen = @done_gen = 0
            begin
              @on_fork&.call
            rescue StandardError
              nil
            end
            @thread = @closed ? nil : Thread.new { run }
            @pid = Process.pid
          end
        end

        def tell(msg)
          @on_error&.call(RuntimeError.new(msg))
        rescue StandardError
          nil
        end

        def push(ev)
          return false unless ev.is_a?(Hash)

          fork_check
          full = @mu.synchronize do
            next :closed if @closed

            if @q.size >= @max
              @stats[:dropped] += 1
              now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
              told = @drop_told.nil? || now - @drop_told >= 1
              @drop_told = now if told
              next told ? :told : :drop
            end
            nil
          end
          return false if full == :closed || full == :drop
          if full == :told
            tell("#{@name}: queue full (#{@max}); events dropped (#{@stats[:dropped]} so far)")
            return false
          end
          rec = format(ev)
          unless rec
            @mu.synchronize { @stats[:dropped] += 1 }
            tell("#{@name}: formatter raised; event dropped")
            return false
          end
          @mu.synchronize do
            return false if @closed

            if @q.size >= @max
              @stats[:dropped] += 1
              return false
            end
            @q << rec
            @stats[:queued] = @q.size
            @cv.signal if @q.size >= @batch
          end
          true
        rescue StandardError
          false
        end

        def format(ev)
          rp = Exporters.get(ev, "reportPath")
          safe = rp.is_a?(String) ? ev.merge("path" => rp).tap { |h| h.delete(:path) } : ev
          sev = (@severity ? @severity.call(safe) : Exporters.default_severity(safe)).to_s.downcase
          f = (@fields ? @fields.call(safe) : Exporters.default_fields(safe)) || {}
          msg = @describe ? @describe.call(safe) : Exporters.default_describe(safe)
          ts = Exporters.get(ev, "timestamp")
          ts = (Time.now.to_f * 1000).floor unless ts.is_a?(Numeric) && ts.finite? && ts >= 0 && ts <= MAX_ISO_MS
          { ts: ts, sev: SEV.key?(sev) ? sev : "low", msg: Exporters.inert(msg, 2048), fields: f }
        rescue StandardError
          nil
        end

        # waits at most @limit (or until dl); true when everything pushed before the call was handled
        def flush(dl = nil)
          fork_check
          dl ||= Exporters.mono + @limit
          @mu.synchronize do
            @flush_gen += 1
            want = @flush_gen
            @cv.signal
            while @done_gen < want && @thread&.alive?
              left = dl - Exporters.mono
              break if left <= 0

              @cv.wait(@mu, [left, 0.05].min)
            end
            @done_gen >= want
          end
        end

        # bounded by ONE @limit shared by the flush and the wait for the sender; then the sender is stopped and what is
        # still queued is counted as dropped
        def close
          fork_check
          dl = Exporters.mono + @limit
          @mu.synchronize { @closed = true }
          flush(dl)
          t = @thread
          return if t.nil? || t.join([dl - Exporters.mono, 0].max)

          t.kill
          t.join(0.2)
          n = @mu.synchronize do
            k = @q.size
            @q.clear
            @stats[:dropped] += k
            @stats[:queued] = 0
            k
          end
          tell("#{@name}: close timed out; #{n} queued event(s) dropped")
        end

        private

        def run
          loop do
            batch = nil
            gen = nil
            @mu.synchronize do
              @cv.wait(@mu, @every) if @q.size < @batch && @flush_gen == @done_gen && !@closed
              gen = @flush_gen
              batch = @q.shift(@batch)
              @stats[:queued] = @q.size
            end
            until batch.empty?
              begin
                @send.call(batch)
                @mu.synchronize { @stats[:sent] += batch.size }
              rescue StandardError => e
                @mu.synchronize { @stats[:failed] += batch.size }
                tell("#{@name}: send failed, #{batch.size} event(s) dropped (#{Exporters.inert(e.message, 200)})")
              end
              batch = @mu.synchronize { @q.shift(@batch).tap { @stats[:queued] = @q.size } }
            end
            stop = false
            @mu.synchronize do
              @done_gen = gen if gen > @done_gen
              @cv.broadcast
              stop = @closed && @q.empty? && @done_gen == @flush_gen
            end
            return if stop
          end
        end
      end

      # the exporter returned by otlp / syslog
      Exporter = Struct.new(:kind, :queue, :after) do
        def push(ev) = queue.push(ev)
        def flush = queue.flush
        def stats = queue.stats.dup

        def close
          queue.close
          after&.call
        end
      end

      def otlp(endpoint:, headers: {}, service_name: "xdefend", ca_file: nil, timeout_ms: nil, **o)
        name = "otlp exporter"
        u = begin
          URI.parse(endpoint.to_s)
        rescue URI::Error
          nil
        end
        raise ArgumentError, "#{name}: endpoint must be an absolute URL" unless u.is_a?(URI::HTTP) && u.host && !u.host.empty?
        raise ArgumentError, "#{name}: endpoint must not carry a user name or password (use headers)" if u.userinfo

        host = u.host.downcase
        unless u.scheme == "https" || (u.scheme == "http" && LOOPBACK.include?(host))
          raise ArgumentError, "#{name}: endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])"
        end

        hd = { "content-type" => "application/json" }
        (headers || {}).each do |k, v|
          k = k.to_s
          unless k.match?(/\A[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}\z/) && v.is_a?(String) && !v.match?(/[\r\n\0]/)
            raise ArgumentError, "#{name}: header #{k.match?(/\A[\x21-\x7e]{1,128}\z/) ? k : '(bad name)'} is not a valid header"
          end
          raise ArgumentError, "#{name}: header #{k} is set by the exporter" if RESERVED.include?(k.downcase)

          hd[k.downcase] = v
        end
        timeout = clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
        service = inert(service_name || "xdefend", 128)
        service = "xdefend" if service.empty?
        where = "#{u.host}:#{u.port}"
        attr = lambda do |k, v|
          val = case v
                when Integer then { intValue: v.to_s }
                when Float then v.finite? && v == v.floor ? { intValue: js_number(v) } : { doubleValue: v.finite? ? v : nil }
                when true, false then { boolValue: v }
                else { stringValue: inert(v, 1024) }
                end
          { key: k, value: val }
        end
        send = lambda do |batch|
          now = (Time.now.to_f * 1000).floor
          recs = batch.map do |r|
            s = SEV[r[:sev]]
            attrs = r[:fields].filter_map { |k, v| attr.call("xdefend.#{inert(k, 64)}", v) unless v.nil? || v.is_a?(Hash) || v.is_a?(Array) }
            { timeUnixNano: "#{r[:ts].floor}000000", observedTimeUnixNano: "#{now}000000", severityNumber: s[0], severityText: s[1],
              body: { stringValue: r[:msg] }, attributes: attrs }
          end
          body = JSON.generate({ resourceLogs: [{ resource: { attributes: [attr.call("service.name", service)] },
                                                  scopeLogs: [{ scope: { name: "xdefend" }, logRecords: recs }] }] })
          # our own HTTP/1.1 POST over a socket: no proxy (HTTP(S)_PROXY never read), no redirect followed (a 3xx is an
          # error below), no gzip asked for, only the status line read (never the headers or body), one total deadline
          dl = mono + timeout
          io = nil
          begin
            io = open_conn(u.hostname, u.port, tls: u.scheme == "https", ca_file: ca_file, servername: nil, dl: dl)
            head = { "host" => u.port == u.default_port ? u.host : "#{u.host}:#{u.port}" }.merge(hd)
            req = +"POST #{u.request_uri} HTTP/1.1\r\n"
            head.each { |k, v| req << "#{k}: #{v}\r\n" }
            req << "accept-encoding: identity\r\ncontent-length: #{body.bytesize}\r\nconnection: close\r\n\r\n"
            write_all(io, req.b + body.b, dl)
            code = read_status(io, dl)
          rescue TimedOut
            raise "timed out after #{(timeout * 1000).round} ms (#{where})"
          rescue StandardError
            raise "request to #{where} failed"
          ensure
            io&.close rescue nil # rubocop:disable Style/RescueModifier
          end
          raise "HTTP #{code} from #{where}" unless (200..299).cover?(code)
        end
        Exporter.new("otlp", Queue.new(o, name, step: timeout, &send), nil)
      end

      def syslog(host:, port: nil, tls: true, ca_file: nil, servername: nil, facility: 13, app_name: "xdefend", hostname: nil, timeout_ms: nil, **o)
        name = "syslog exporter"
        raise ArgumentError, "#{name}: host must be a host name or address" unless host.is_a?(String) && host.match?(/\A[A-Za-z0-9.:\-\[\]]{1,253}\z/)
        raise ArgumentError, "#{name}: certificate checks cannot be turned off; pass ca_file for a private CA" if o.delete(:verify) == false

        h = host.delete_prefix("[").delete_suffix("]")
        raise ArgumentError, "#{name}: plain TCP (tls: false) only for localhost, 127.0.0.1 or ::1; use TLS" if tls == false && !LOOPBACK.include?(host)

        port = clamp(port, 1, 65_535, tls == false ? 601 : 6514)
        fmt = { facility: clamp(facility, 0, 23, 13), app_name: app_name || "xdefend", hostname: hostname || Socket.gethostname || "-" }
        timeout = clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
        where = "#{host}:#{port}"
        sock = nil
        send = lambda do |batch|
          dl = mono + timeout # one deadline for connect + handshake + write
          begin
            sock ||= open_conn(h, port, tls: tls != false, ca_file: ca_file, servername: servername, dl: dl)
          rescue TimedOut
            raise "timed out after #{(timeout * 1000).round} ms (#{where})"
          rescue StandardError
            raise "connect to #{where} failed"
          end
          f = fmt.merge(proc_id: Process.pid.to_s) # at send time: a forked worker sends its own pid
          data = batch.map { |r| m = format_syslog(r, **f); "#{m.bytesize} #{m}" }.join
          begin
            write_all(sock, data, dl)
          rescue StandardError => e
            sock&.close rescue nil # rubocop:disable Style/RescueModifier
            sock = nil
            raise e.is_a?(TimedOut) ? "timed out after #{(timeout * 1000).round} ms (#{where})" : "write to #{where} failed"
          end
        end
        # on fork the child forgets the inherited socket without closing it: closing would send TLS close_notify on the
        # parent's live session
        Exporter.new("syslog", Queue.new(o, name, step: timeout, on_fork: -> { sock = nil }, &send), -> { sock&.close rescue nil }) # rubocop:disable Style/RescueModifier
      end
    end
  end
end
