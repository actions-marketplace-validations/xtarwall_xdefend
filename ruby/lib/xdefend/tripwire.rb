# frozen_string_literal: true

module XDefend
  # The RESPONSE TRIPWIRE (opt-in, default OFF; option response_tripwire / responseTripwire), ported from guard.js:
  # XDefend::Rack inspects the OUTGOING response for operator-planted honey-markers (a canary API key, a secret-file
  # sentinel). Block mode refuses a response that carries one (403 Forbidden text/plain, the original body closed and
  # every app header dropped) so a data dump never leaves the app; observe mode delivers the body unchanged and records a
  # response_tripwire event. Same limits as the JS guard (conformance/tripwire-cases.json): each marker 8-512
  # characters (UTF-16 code units, as JS counts), at most 256 distinct, the first max_scan bytes (default 65536, clamped
  # to [256, 262144]) searched as UTF-8 AND, when the response names another charset, decoded from it too. Never held
  # past max_scan. FAIL OPEN: an error in the tripwire delivers the original response (on_error told).
  #
  # Never silent: a response that cannot be scanned (a Content-Encoding other than identity, a charset Ruby cannot
  # decode, a Rack 3 streaming body, a hijacked response) gets a not_scannable event EVERY time (only the on_error
  # warning is once per guard); a block-mode text/event-stream is delivered live and still counted up to max_scan (a
  # delivered marker is recorded as "observed"); observe mode records once max_scan bytes are seen, else when the body
  # is closed (the server closes it on a client disconnect too). The event carries method, path without query, ip and
  # user-agent, and the count of markers found as its ref; never a marker or a body byte.
  class Tripwire
    MARKER_MIN = 8
    MARKER_MAX = 512
    MARKER_COUNT = 256
    MAX_SCAN = { "default" => 65_536, "min" => 256, "max" => 262_144 }.freeze
    # request headers a block-mode app never sees (a partial or re-charset response could hide or split a marker)
    STRIP = %w[HTTP_RANGE HTTP_IF_RANGE HTTP_ACCEPT_CHARSET].freeze
    UTF8_LIKE = %w[utf-8 utf8 us-ascii ascii].freeze
    SSE = /\A\s*text\/event-stream\b/i.freeze

    attr_reader :max_scan

    def self.opt(h, *names)
      names.each { |n| return h[n] if h.key?(n) }
      nil
    end

    # guard.js order: on_timeout checked first, then the markers; raises where guard.js throws; nil = off
    def self.create(guard, rt)
      return nil if rt.nil? || rt == false
      return nil if rt.is_a?(Array) # an object without markers (JS typeof [] is "object")
      raise ArgumentError, "live guard: responseTripwire must be { markers, maxScan?, onTimeout? } or false" unless rt.is_a?(Hash)
      t = opt(rt, :on_timeout, :onTimeout, "on_timeout", "onTimeout")
      t = t.to_s if t.is_a?(Symbol)
      unless t.nil? || t == "open" || t == "closed"
        raise ArgumentError, "live guard: responseTripwire.onTimeout must be \"open\" or \"closed\" (got #{t.to_s.to_json[0, 40]})"
      end
      mk = opt(rt, :markers, "markers")
      return nil if mk.nil?
      if mk.is_a?(String) || mk.is_a?(Hash) || !mk.respond_to?(:each)
        raise ArgumentError, "live guard: responseTripwire.markers must be an iterable of opaque string markers (not a string)"
      end
      keep = []
      seen = 0
      mk.each do |x|
        seen += 1
        break if keep.size >= MARKER_COUNT
        next unless x.is_a?(String)
        s = x.dup.force_encoding(Encoding::UTF_8)
        next unless s.valid_encoding?
        n = s.each_char.sum { |c| c.ord >= 0x10000 ? 2 : 1 }
        keep << s.b.freeze if n >= MARKER_MIN && n <= MARKER_MAX && !keep.include?(s.b)
      end
      raise ArgumentError, "live guard: responseTripwire.markers had no usable marker (each must be a string of 8-512 characters)" if seen.positive? && keep.empty?
      return nil if keep.empty?
      cap = XDefend.clamp(opt(rt, :max_scan, :maxScan, "max_scan", "maxScan"), MAX_SCAN)
      new(guard, keep.freeze, cap.floor)
    end

    def initialize(guard, markers, max_scan)
      @guard = guard
      @markers = markers
      @max_scan = max_scan
      @warned = false
      @lock = Mutex.new
    end

    # how many usable markers are in force (never the markers themselves)
    def marker_count
      @markers.size
    end

    # how many distinct markers appear in the first max_scan bytes: searched as UTF-8 bytes (where a U+FFFD-substituting
    # decoder finds a valid marker) and, for a non-UTF-8 charset, in the bytes decoded from that charset as well
    def count(body, charset = nil)
      head = body.b
      head = head.byteslice(0, @max_scan) if head.bytesize > @max_scan
      alt = charset && !UTF8_LIKE.include?(charset) ? Tripwire.decode(head, charset) : nil
      @markers.count { |m| head.include?(m) || (alt && alt.include?(m)) }
    end

    # a response_tripwire event: action "blocked" or "observed", ref = the count as a string
    def event(info, action, n)
      @guard.trip_event(action, info, n.to_s)
    end

    # a body that cannot be scanned: one not_scannable event EVERY time (no ref); on_error warned once per guard
    def not_scannable(info, why)
      first = @lock.synchronize { !@warned && (@warned = true) }
      if first
        @guard.on_error(RuntimeError.new("response tripwire: a response was not scanned (#{why.to_s[0, 60]}); mount compression OUTSIDE " \
                                         "the guard so it scans the plaintext body (more such responses each get a not_scannable event)"))
      end
      @guard.trip_event("not_scannable", info, nil)
    end

    # a Content-Encoding value that makes the body unscannable, nil for none / identity
    def self.encoding(v)
      return nil if v.nil?
      e = v.to_s.strip.downcase
      e.empty? || e == "identity" ? nil : e
    end

    def self.event_stream?(ct)
      !ct.nil? && SSE.match?(ct.to_s)
    end

    # the lower-cased charset parameter of a Content-Type, nil when none is named
    def self.charset(ct)
      m = /;\s*charset\s*=\s*"?([^";\s]+)/i.match(ct.to_s)
      m && m[1].downcase
    end

    def self.decodable?(charset)
      charset.nil? || UTF8_LIKE.include?(charset) || !decode("x".b, charset).nil?
    end

    def self.decode(bytes, charset)
      enc = Encoding.find(charset)
      bytes.dup.force_encoding(enc).encode(Encoding::UTF_8, invalid: :replace, undef: :replace).b
    rescue StandardError
      nil
    end

    # ---- Rack ------------------------------------------------------------------------------------------------------

    def self.header(headers, name)
      return nil unless headers.respond_to?(:each)
      v = nil
      headers.each { |k, x| v = x if k.to_s.downcase == name }
      v = v.join(", ") if v.is_a?(Array)
      v
    end

    # the request a block-mode app sees: no Range / If-Range / Accept-Charset, Accept-Encoding: identity
    def self.strip_env(env)
      STRIP.each { |k| env.delete(k) }
      env["HTTP_ACCEPT_ENCODING"] = "identity"
    end

    # check a Rack response [status, headers, body]: the triple to send. Fails open.
    def rack(info, res, block)
      status, headers, body = res
      begin
        enc = Tripwire.encoding(Tripwire.header(headers, "content-encoding"))
        if enc
          not_scannable(info, "#{enc}-encoded")
          return res
        end
        ct = Tripwire.header(headers, "content-type")
        cs = Tripwire.charset(ct)
        unless Tripwire.decodable?(cs)
          not_scannable(info, "charset #{cs}")
          return res
        end
        if Tripwire.header(headers, "rack.hijack") || (!body.respond_to?(:each) && body.respond_to?(:call))
          not_scannable(info, "a streaming or hijacked body")
          return res
        end
        if block && !Tripwire.event_stream?(ct)
          path = body.respond_to?(:to_path) ? body.to_path : nil
          if path.is_a?(String) && File.file?(path)
            head = File.open(path, "rb") { |f| f.read(@max_scan) || "".b }
            return refuse(info, body, count(head, cs)) || res
          end
          return hold(info, status, headers, body, cs)
        end
        [status, headers, Counted.new(self, info, body, cs)]
      rescue StandardError => e
        @guard.on_error(e)
        res
      end
    end

    private

    # block mode: hold the body's parts until max_scan bytes or its end, then refuse or release them (the rest
    # streams on, unscanned past max_scan)
    def hold(info, status, headers, body, cs)
      parts = body.is_a?(Array) ? body.each : body.enum_for(:each)
      held = []
      buf = "".b
      done = false
      begin
        while buf.bytesize < @max_scan
          begin
            part = parts.next
          rescue StopIteration
            done = true
            break
          end
          held << part
          s = part.to_s.b
          buf << s.byteslice(0, @max_scan - buf.bytesize)
        end
        r = refuse(info, body, count(buf, cs))
        return r if r
      rescue StandardError => e
        @guard.on_error(e) # fail open: what was held is delivered, the rest streams on
      end
      [status, headers, Released.new(held, done ? nil : parts, body)]
    end

    def refuse(info, body, n)
      return nil unless n.positive?
      begin
        body.close if body.respond_to?(:close)
      rescue StandardError => e
        @guard.on_error(e)
      end
      event(info, "blocked", n)
      [Tripwire.refusal_status, { "content-type" => Tripwire.content_type }, [Tripwire.refusal_text]]
    end

    public

    def self.refusal_status
      Rules::SPEC["guard"]["responses"]["blocked"]["status"]
    end

    def self.refusal_text
      Rules::SPEC["guard"]["responses"]["blocked"]["text"]
    end

    def self.content_type
      Rules::SPEC["guard"]["responses"]["contentType"]
    end

    # a released block-mode body: the held parts, then the rest of the original (never scanned past max_scan)
    class Released
      def initialize(held, rest, body)
        @held = held
        @rest = rest
        @body = body
      end

      def each(&blk)
        @held.each(&blk)
        @held = []
        return unless @rest
        loop { yield @rest.next }
      end

      def close
        @body.close if @body.respond_to?(:close)
      end
    end

    # a delivered body (observe mode, a block-mode event stream): its first max_scan bytes are counted and a marker is
    # recorded once, as soon as the window is full, else when the body is closed or its iteration ends or raises
    class Counted
      def initialize(trip, info, body, cs)
        @trip = trip
        @info = info
        @body = body
        @cs = cs
        @buf = "".b
        @reported = false
      end

      def each
        @body.each do |part|
          note(part)
          yield part
        end
      ensure
        report
      end

      def close
        report
        @body.close if @body.respond_to?(:close)
      end

      private

      def note(part)
        return if @reported
        room = @trip.max_scan - @buf.bytesize
        @buf << part.to_s.b.byteslice(0, room) if room.positive?
        report if @buf.bytesize >= @trip.max_scan
      rescue StandardError
        nil
      end

      def report
        return if @reported
        @reported = true
        n = @trip.count(@buf, @cs)
        @trip.event(@info, "observed", n) if n.positive?
      rescue StandardError
        nil
      end
    end
  end
end
