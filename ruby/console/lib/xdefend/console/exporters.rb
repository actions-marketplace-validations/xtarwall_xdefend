# frozen_string_literal: true

# Opt-in network exporters for the guard's events, the Ruby port of @xtarwall/xdefend-console/exporters (row 67). OFF by
# default: nothing is sent unless you build an exporter and call push(ev) from your guard's on_event. Standard library only.
#
#   XDefend::Console::Exporters.otlp(endpoint: "https://collector:4318/v1/logs")  OpenTelemetry logs, OTLP/HTTP JSON,
#       POST to the exact endpoint. Redirects are refused, no proxy (HTTP(S)_PROXY ignored), certificate always verified
#       (ca_file for a private CA).
#   XDefend::Console::Exporters.syslog(host: "siem.example")  syslog RFC 5424 over TLS (RFC 5425 octet counting, port
#       6514), certificate always verified. The same bytes as the JavaScript exporter for the same record.
#
# Every exporter: a bounded queue (max_queue, default 1000): push never blocks and never raises; a full queue DROPS the new
# event (counted, on_error told at most once a second). One sender thread, one send at a time; a failed batch is dropped
# (counted, never retried). Plain http / TCP only to localhost, 127.0.0.1 or ::1. Errors name the host only.
# Default record fields: type, action, ruleId, method, path, ip, timestamp, expires, identity.hash (the path cut from the
# raw target, reportPath, when the event has one).
require "json"
require "net/http"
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

      module_function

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

      # one record ({ ts:, sev:, msg:, fields: }) as an RFC 5424 message, no framing: byte for byte the JavaScript formatSyslog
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

        def initialize(o, name, &send)
          @name, @send = name, send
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
          @thread = Thread.new { run }
        end

        def tell(msg)
          @on_error&.call(RuntimeError.new(msg))
        rescue StandardError
          nil
        end

        def push(ev)
          return false unless ev.is_a?(Hash)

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

        def flush
          @mu.synchronize do
            @flush_gen += 1
            want = @flush_gen
            @cv.signal
            @cv.wait(@mu, 0.05) while @done_gen < want && @thread.alive?
          end
        end

        def close
          @mu.synchronize { @closed = true }
          flush
          @thread.join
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
          http = Net::HTTP.new(u.host, u.port, nil) # nil proxy address: HTTP(S)_PROXY never used
          http.use_ssl = u.scheme == "https"
          if http.use_ssl?
            http.verify_mode = OpenSSL::SSL::VERIFY_PEER
            http.min_version = OpenSSL::SSL::TLS1_2_VERSION
            http.ca_file = ca_file if ca_file
          end
          http.open_timeout = http.read_timeout = http.write_timeout = timeout
          begin
            req = Net::HTTP::Post.new(u.request_uri, hd)
            req.body = body
            res = http.request(req) # Net::HTTP never follows a redirect: a 3xx is an error below
            code = res.code.to_i
          rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout
            raise "timed out after #{(timeout * 1000).round} ms (#{where})"
          rescue StandardError
            raise "request to #{where} failed"
          ensure
            http.finish if http.started?
          end
          raise "HTTP #{code} from #{where}" unless (200..299).cover?(code)
        end
        Exporter.new("otlp", Queue.new(o, name, &send), nil)
      end

      def syslog(host:, port: nil, tls: true, ca_file: nil, servername: nil, facility: 13, app_name: "xdefend", hostname: nil, timeout_ms: nil, **o)
        name = "syslog exporter"
        raise ArgumentError, "#{name}: host must be a host name or address" unless host.is_a?(String) && host.match?(/\A[A-Za-z0-9.:\-\[\]]{1,253}\z/)
        raise ArgumentError, "#{name}: certificate checks cannot be turned off; pass ca_file for a private CA" if o.delete(:verify) == false

        h = host.delete_prefix("[").delete_suffix("]")
        raise ArgumentError, "#{name}: plain TCP (tls: false) only for localhost, 127.0.0.1 or ::1; use TLS" if tls == false && !LOOPBACK.include?(host)

        port = clamp(port, 1, 65_535, tls == false ? 601 : 6514)
        fmt = { facility: clamp(facility, 0, 23, 13), app_name: app_name || "xdefend", hostname: hostname || Socket.gethostname || "-", proc_id: Process.pid.to_s }
        timeout = clamp(timeout_ms, 100, 60_000, 5000) / 1000.0
        where = "#{host}:#{port}"
        sock = nil
        open = lambda do
          tcp = Socket.tcp(h, port, connect_timeout: timeout)
          next tcp if tls == false

          ctx = OpenSSL::SSL::SSLContext.new
          ctx.set_params(verify_mode: OpenSSL::SSL::VERIFY_PEER, min_version: OpenSSL::SSL::TLS1_2_VERSION)
          ctx.ca_file = ca_file if ca_file
          s = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
          s.sync_close = true
          s.hostname = servername || h unless (servername || h).match?(/\A[\d.:]+\z/)
          begin
            s.connect_nonblock
          rescue IO::WaitReadable
            raise "timed out after #{(timeout * 1000).round} ms (#{where})" unless tcp.wait_readable(timeout)

            retry
          rescue IO::WaitWritable
            raise "timed out after #{(timeout * 1000).round} ms (#{where})" unless tcp.wait_writable(timeout)

            retry
          end
          s.post_connection_check(servername || h)
          s
        end
        send = lambda do |batch|
          begin
            sock ||= open.call
          rescue RuntimeError => e
            raise e.message.start_with?("timed out") ? e.message : "connect to #{where} failed"
          rescue StandardError, OpenSSL::SSL::SSLError
            raise "connect to #{where} failed"
          end
          data = batch.map { |r| m = format_syslog(r, **fmt); "#{m.bytesize} #{m}" }.join
          begin
            sock.write(data)
          rescue StandardError
            sock&.close rescue nil # rubocop:disable Style/RescueModifier
            sock = nil
            raise "write to #{where} failed"
          end
        end
        Exporter.new("syslog", Queue.new(o, name, &send), -> { sock&.close rescue nil }) # rubocop:disable Style/RescueModifier
      end
    end
  end
end
