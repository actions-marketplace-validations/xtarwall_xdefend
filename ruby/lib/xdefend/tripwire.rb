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
  # Never silent: a response that cannot be scanned (a Content-Encoding other than identity, a Rack 3 streaming body, a
  # hijacked response, a sendfile-offloaded body, a CLEAN non-empty body in a charset Ruby cannot decode: such a body is
  # still searched as UTF-8, so a marker written in UTF-8 is refused / recorded) gets a not_scannable event EVERY time
  # (only the on_error warning is once per guard). When the app's body raises in block mode, what it gave before is
  # scanned first: a hit is refused, a clean head is delivered and the error raised after it; a block-mode text/event-stream is delivered live and still counted up to max_scan (a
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
    # labels WHATWG reads as UTF-16 without naming the byte order: read both little- and big-endian (guard.js)
    UTF16_EITHER = %w[utf-16 utf16 ucs-2 unicode csunicode iso-10646-ucs-2 unicodefeff].freeze
    UTF32_EITHER = %w[utf-32 utf32 ucs-4].freeze
    # response headers that hand the body to the front server (Rack::Sendfile): the guard never sees those bytes
    SENDFILE = %w[x-sendfile x-accel-redirect x-lighttpd-send-file].freeze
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
      texts = [head]
      (Tripwire.decoders(charset) || []).each do |enc|
        alt = Tripwire.decode(head, enc)
        texts << alt if alt
      end
      @markers.count { |m| texts.any? { |t| t.include?(m) } }
    end

    # after a CLEAN scan: a non-empty body in a charset Ruby cannot decode gets its not_scannable event
    def clean_scan(info, scanned, bad)
      not_scannable(info, "charset #{bad}") if bad && !scanned.empty?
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
      !decoders(charset).nil?
    end

    # the encodings a declared charset is read in besides UTF-8: [] for none / UTF-8, nil when Ruby cannot decode it
    # (an unordered UTF-16 / UTF-32 label is read both little- and big-endian; Ruby's own UTF-16 wants a BOM)
    def self.decoders(charset)
      return [] if charset.nil? || UTF8_LIKE.include?(charset)
      return [Encoding::UTF_16LE, Encoding::UTF_16BE] if UTF16_EITHER.include?(charset)
      return [Encoding::UTF_32LE, Encoding::UTF_32BE] if UTF32_EITHER.include?(charset)
      return [Encoding::UTF_16BE] if charset == "unicodefffe"
      enc = Encoding.find(charset)
      return nil if enc.dummy?
      return [] if enc == Encoding::UTF_8
      decode("xx".b, enc) ? [enc] : nil
    rescue StandardError
      nil
    end

    def self.decode(bytes, enc)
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

    # block mode: call the inner app with an env-driven sendfile offload turned off (sendfile.type "", no
    # X-Sendfile-Type), so a Rack::Sendfile inside the guard leaves the to_path body for the scan; the env is restored
    # after the call, so a Rack::Sendfile OUTSIDE the guard still offloads the (already scanned) file
    def self.without_sendfile(env)
      had_type = env.key?("sendfile.type")
      type = env["sendfile.type"]
      had_hdr = env.key?("HTTP_X_SENDFILE_TYPE")
      hdr = env.delete("HTTP_X_SENDFILE_TYPE")
      env["sendfile.type"] = ""
      begin
        yield
      ensure
        had_type ? env["sendfile.type"] = type : env.delete("sendfile.type")
        env["HTTP_X_SENDFILE_TYPE"] = hdr if had_hdr
      end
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
        bad = nil
        unless Tripwire.decodable?(cs)
          bad = cs # still searched as UTF-8; a clean non-empty body gets a not_scannable event
          cs = nil
        end
        if Tripwire.header(headers, "rack.hijack") || (!body.respond_to?(:each) && body.respond_to?(:call))
          not_scannable(info, "a streaming or hijacked body")
          return res
        end
        if SENDFILE.any? { |h| Tripwire.header(headers, h) }
          # a Rack::Sendfile inside the guard handed the file to the front server: block mode turns an env-driven
          # offload off for the inner app (XDefend::Rack), so this is a constructor-set variation (or observe mode)
          not_scannable(info, "a sendfile-offloaded body")
          return res
        end
        if block && !Tripwire.event_stream?(ct)
          path = body.respond_to?(:to_path) ? body.to_path : nil
          if path.is_a?(String) && File.file?(path)
            head = File.open(path, "rb") { |f| f.read(@max_scan) || "".b }
            n = count(head, cs)
            clean_scan(info, head, bad) if n.zero?
            return refuse(info, body, n) || res
          end
          return hold(info, status, headers, body, cs, bad)
        end
        [status, headers, Counted.new(self, info, body, cs, bad)]
      rescue StandardError => e
        @guard.on_error(e)
        res
      end
    end

    private

    # block mode: hold the body's parts until max_scan bytes or its end, then refuse or release them (the rest
    # streams on, unscanned past max_scan). An error the APP's body raises while held is not a tripwire error: what it
    # gave before is scanned first (a hit is refused and the error dropped with the body; a clean head is delivered and
    # the error raised after it, so the server and the app's error reporting still see it).
    def hold(info, status, headers, body, cs, bad = nil)
      parts = body.is_a?(Array) ? body.each : body.enum_for(:each)
      held = []
      buf = "".b
      done = false
      err = nil
      begin
        while buf.bytesize < @max_scan
          begin
            part = parts.next
          rescue StopIteration
            done = true
            break
          rescue StandardError => e
            err = e # the app's body raised: the enumerator is dead, never call next on it again
            done = true
            break
          end
          held << part
          s = part.to_s.b
          buf << s.byteslice(0, @max_scan - buf.bytesize)
        end
        n = count(buf, cs)
        r = refuse(info, body, n)
        return r if r
        clean_scan(info, buf, bad)
      rescue StandardError => e
        @guard.on_error(e) # fail open: what was held is delivered, the rest streams on
      end
      [status, headers, Released.new(held, done ? nil : parts, body, err)]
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

    # a released block-mode body: the held parts, then the rest of the original (never scanned past max_scan), or the
    # error the app's body raised while it was held (raised once, after the scanned parts are delivered)
    class Released
      def initialize(held, rest, body, err = nil)
        @held = held
        @rest = rest
        @body = body
        @err = err
      end

      def each(&blk)
        @held.each(&blk)
        @held = []
        if @err
          e = @err
          @err = nil
          raise e
        end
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
      def initialize(trip, info, body, cs, bad = nil)
        @trip = trip
        @info = info
        @body = body
        @cs = cs
        @bad = bad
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
        if n.positive?
          @trip.event(@info, "observed", n)
        else
          @trip.clean_scan(@info, @buf, @bad)
        end
      rescue StandardError
        nil
      end
    end
  end
end
