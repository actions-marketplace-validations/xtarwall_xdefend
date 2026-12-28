# frozen_string_literal: true

# XDefend::Rack: the guard as Rack middleware (Rails, Sinatra, Hanami, Roda, any Rack app).
#
#   use XDefend::Rack, mode: :block                           # config.ru, Sinatra
#   config.middleware.insert_before 0, XDefend::Rack, mode: :block   # Rails (config/application.rb)
#
# The guard reads the raw request target (REQUEST_URI: never a path the server already decoded), the headers, the source
# IP and the body. The body is read from rack.input (up to max_read bytes for the rules; a multipart body whole, up to
# max_upload) and rack.input is REPLACED with a rewindable stream over exactly the bytes read, then any the guard left
# (a body past max_read in observe mode), so the app's own parsers read the very bytes the guard checked.
#
# Besides the shared body policy (body.rb), the views include what Rack's own parsers make of the request: the query
# string read by Rack::QueryParser with '&' and with '&;' as separators (Rack 2 splits on ';', Rack 3 does not), nested
# keys flattened (amount[]=-5 is checked as amount=-5); a form body read the same way; a multipart body read by
# Rack::Multipart (its text fields); a JSON body read by Ruby's JSON (which accepts comments JS JSON.parse refuses).
# Any error inside the guard lets the request through (fail open; on_error is told); the bytes are put back first.
# Two exceptions fail closed (body.uninspectable): a regex timeout anywhere in the guard or this adapter (a global
# Regexp.timeout set by the app included), and a Rack params structure deeper than the guard walks.
# A body with Content-Encoding gzip/deflate is checked twice: inflated (an app behind an inflating middleware) and as the
# raw bytes Rack's form parser reads (Rack never inflates a request body). The multipart boundary is the one the
# installed Rack takes (Rack::Multipart::Parser.parse_boundary); a different or missing one is uninspectable.
# Reading stops at max_read + 1 bytes (multipart: max_upload + 1): block mode answers 413 without reading the rest,
# observe mode hands the unread rest to the app through rack.input. The guard's spool file is removed when the guard
# answers, and after the response body is closed when the request passes.

require "stringio"
require "tempfile"
require_relative "../xdefend"

module XDefend
  class Rack
    attr_reader :guard

    # use XDefend::Rack, mode: :block, ...   or   use XDefend::Rack, XDefend.create(...)
    def initialize(app, guard = nil, **options)
      @app = app
      @guard = guard || XDefend.create(**options)
    end

    SPOOLS = "xdefend.spools"

    def call(env)
      d = nil
      info = nil
      begin
        info = Adapter.info(@guard, env)
        d = @guard.decide(info, request: env)
        d = @guard.uninspectable_answer(info["ip"]) if info[Adapter::QUERY_DEEP] && d && d["rule"].nil? && d["respond"].nil?
      rescue Rules::TIMEOUT_ERROR => e # a global Regexp.timeout fired inside the guard: never a silent pass
        @guard.on_error(e)
        d = @guard.uninspectable_answer(info && info["ip"])
      rescue StandardError => e
        @guard.on_error(e)
        d = nil
      end
      unless d && d["respond"]
        files = env[SPOOLS]
        trip = info && @guard.tripwire
        if trip
          # RESPONSE TRIPWIRE (opt-in): the app's response is checked before the server sends it (Tripwire#rack). In
          # block mode the app sees no Range / If-Range / Accept-Charset, no charset in Accept and Accept-Encoding:
          # identity, and an env-driven sendfile offload is off while it runs (the file body reaches the scan); every
          # env key changed is put back after the call (an outer Rack::Deflater still compresses). A full hijack is
          # flagged not_scannable ("upgrade").
          blk = @guard.mode == "block"
          app = @app
          call_app = if blk
                       lambda do |e|
                         res, hj = Tripwire.watch_hijack(e) { Tripwire.with_stripped_env(e) { Tripwire.without_sendfile(e) { app.call(e) } } }
                         trip.rack(info, res, blk, hj)
                       end
                     else
                       lambda do |e|
                         res, hj = Tripwire.watch_hijack(e) { app.call(e) }
                         trip.rack(info, res, blk, hj)
                       end
                     end
        else
          call_app = @app
        end
        return call_app.call(env) if files.nil? || files.empty?
        begin
          res = call_app.call(env)
        rescue Exception # rubocop:disable Lint/RescueException
          Rack.reap(files)
          raise
        end
        return [res[0], res[1], ::Rack::BodyProxy.new(res[2]) { Rack.reap(files) }] if defined?(::Rack::BodyProxy)
        Rack.reap(files)
        return res
      end
      Rack.reap(env[SPOOLS])
      # TARPIT (contain on): one bounded sleep before a decoy route's 404 or an already-blocked source's 403; one per
      # source, none on a single-threaded server, at most 1 at once unless tarpit max_concurrent is set
      @guard.tarpit(source: info && info["ip"], multithread: env["rack.multithread"] != false) if d["tarpit"]
      r = d["respond"]
      headers = { "content-type" => R["contentType"] }
      (r["headers"] || {}).each { |k, v| headers[k.to_s.downcase] = v.to_s }
      [r["status"], headers, [r["text"]]]
    end

    # close and unlink the guard's spool files (an outer middleware or a missing Rack::TempfileReaper never would)
    def self.reap(files)
      Array(files).each do |f|
        begin
          f.close!
        rescue StandardError
          nil
        end
      end
    end

    # the bytes the guard read (memory up to 1 MiB, then a temporary file)
    class Spool
      attr_reader :size

      def initialize
        @io = StringIO.new(+"".b)
        @size = 0
        @file = nil
      end

      def write(b)
        if @file.nil? && @size + b.bytesize > Body::SPOOL_MEM
          @file = Tempfile.new("xdefend")
          @file.binmode
          @file.write(@io.string)
          @io = @file
        end
        @io.write(b)
        @size += b.bytesize
      end

      def file
        @file
      end

      def io
        @io.rewind
        @io
      end
    end

    # rack.input for the app: the spooled bytes, then (only when reading stopped early) the rest of the original stream.
    # Follows Rack's input contract: gets, read(length = nil, outbuf = nil), each, rewind, close.
    class Replay
      def initialize(spool_io, rest = nil)
        @io = spool_io
        @rest = rest
        @rest_at = begin
          rest.respond_to?(:pos) ? rest.pos : nil
        rescue StandardError
          nil
        end
      end

      def gets
        line = @io.gets
        return line if @rest.nil? || (line && line.end_with?("\n"))
        tail = @rest.gets
        return line if tail.nil?
        (line || +"".b) + tail
      end

      def read(length = nil, outbuf = nil)
        data = @io.read(length)
        if @rest
          if length.nil?
            more = @rest.read
            data = (data || +"".b) + more.to_s
          elsif data.nil? || data.bytesize < length
            more = @rest.read(length - (data ? data.bytesize : 0))
            data = data.nil? ? more : data + more.to_s
          end
        end
        data = +"".b if data.nil? && length.nil?
        if outbuf
          outbuf.replace(data || "")
          data = outbuf if data
        end
        data
      end

      def each
        while (line = gets)
          yield line
        end
      end

      # the rest starts where the guard stopped reading: a rewind goes back there, never to the original stream's start
      # (that would hand the app the spooled bytes twice)
      def rewind
        @io.rewind
        if @rest
          begin
            @rest.seek(@rest_at) if @rest_at && @rest.respond_to?(:seek)
          rescue StandardError
            nil
          end
        end
        0
      end

      def size
        @rest.nil? ? @io.size : nil
      end

      def close; end
    end

    module Adapter
      CHUNK = 65_536
      QUERY_DEEP = "xdefend.query_uninspectable"

      # a Rack params structure deeper than the guard walks: never dropped, the request is uninspectable
      class TooDeep < StandardError; end

      # Rack's param_depth_limit for the installed version (2.2: 100, 3.x: 32), plus slack for array levels
      def self.depth_limit
        lim = begin
          ::Rack::Utils.default_query_parser.param_depth_limit.to_i
        rescue StandardError
          100
        end
        [lim + 4, 64].max
      end

      def self.headers(env)
        h = {}
        env.each do |k, v|
          next unless k.is_a?(String) && k.start_with?("HTTP_") && v.is_a?(String)
          # a client header "Content_Length" / "Content_Type" folds to HTTP_CONTENT_LENGTH / HTTP_CONTENT_TYPE (Rack
          # forbids both keys): the length and type come only from env["CONTENT_LENGTH"] / env["CONTENT_TYPE"]
          next if k == "HTTP_CONTENT_LENGTH" || k == "HTTP_CONTENT_TYPE"
          h[k[5..-1].tr("_", "-").downcase] = Rules.latin1(v)
        end
        h["content-type"] = Rules.latin1(env["CONTENT_TYPE"]) if env["CONTENT_TYPE"].is_a?(String) && !env["CONTENT_TYPE"].empty?
        h["content-length"] = env["CONTENT_LENGTH"].to_s if env["CONTENT_LENGTH"] && !env["CONTENT_LENGTH"].to_s.empty?
        h
      end

      def self.esc(s)
        Rules.to_u(s.to_s).b.gsub(/[^A-Za-z0-9\-._~]/n) { |c| format("%%%02X", c.ord) }
      end

      def self.target(env)
        raw = env["REQUEST_URI"]
        return Rules.latin1(raw) if raw.is_a?(String) && !raw.empty?
        p = "#{env['SCRIPT_NAME']}#{env['PATH_INFO']}"
        p = "/" if p.empty?
        path = p.b.gsub(%r{[^A-Za-z0-9\-._~!$&'()*+,;=:@/]}n) { |c| format("%%%02X", c.ord) }
        qs = env["QUERY_STRING"].to_s
        Rules.latin1(qs.empty? ? path : "#{path}?#{qs}")
      end

      # Rack::QueryParser's readings of a query or form text: [nested Hash, ...] with '&' and with '&;' separators;
      # UNINSPECTABLE when a reading is deeper than the guard walks
      def self.rack_parses(text)
        return [] unless defined?(::Rack::Utils) && ::Rack::Utils.respond_to?(:default_query_parser)
        qp = ::Rack::Utils.default_query_parser
        limit = depth_limit
        out = []
        ["&", "&;"].each do |sep|
          h = begin
            qp.parse_nested_query(text, sep)
          rescue Rules::TIMEOUT_ERROR
            raise
          rescue RangeError
            # Rack's depth / size limits (ParamsTooDeepError, QueryLimitError): an app on another parser (Rails 8's
            # ParamBuilder) may read deeper than this Rack does, so a structure the guard cannot read is uninspectable
            return UNINSPECTABLE
          rescue StandardError
            nil # Rack refuses it (a type clash, bad bytes): the app answers 400, it never sees the params
          end
          begin
            h = plain(h, 0, limit)
          rescue TooDeep
            return UNINSPECTABLE
          end
          out << h if h.is_a?(Hash) && !h.empty? && !out.include?(h)
        end
        out
      end

      # a Rack params structure as plain Hash / Array / String (UTF-8); uploaded files dropped; TooDeep past limit
      def self.plain(v, depth = 0, limit = 64)
        raise TooDeep, "params deeper than #{limit}" if depth > limit
        case v
        when Hash
          return nil if v.key?(:tempfile) || v.key?("tempfile")
          v.each_with_object({}) do |(k, x), h|
            y = plain(x, depth + 1, limit)
            h[Rules.to_u(k.to_s)] = y unless y.nil? && !x.nil?
          end
        when Array then v.map { |x| plain(x, depth + 1, limit) }.compact
        when String then Rules.utf8_text(v)
        when nil then nil
        else
          v.respond_to?(:to_hash) ? plain(v.to_hash, depth + 1, limit) : v.to_s
        end
      end

      def self.leaves(v, path, out)
        case v
        when Hash then v.each { |k, x| leaves(x, path + [k], out) }
        when Array then v.each { |x| leaves(x, path, out) }
        else out << [path, v.to_s]
        end
      end

      # the query as Rack reads it, flattened to k=v pairs the rules read (the top key and the innermost key). Every
      # non-empty query is parsed (Rack percent-decodes keys before nesting them: amount%5B%5D=-5 is amount[]=-5).
      # UNINSPECTABLE when Rack's reading is deeper than the guard walks.
      def self.alt_urls(path, qs)
        return [] if qs.empty?
        urls = []
        urls << "#{path}?#{qs.tr(';', '&')}" if qs.include?(";")
        parses = rack_parses(qs)
        return UNINSPECTABLE if parses.equal?(UNINSPECTABLE)
        parses.each do |h|
          pairs = []
          leaves(h, [], pairs)
          q = pairs.flat_map { |keys, v| [keys.first, keys.last].uniq.map { |k| "#{esc(k)}=#{esc(v)}" } }.uniq.join("&")
          u = "#{path}?#{q}"
          urls << u unless urls.include?(u)
        end
        urls
      end

      def self.read_into(input, spool, want)
        data = +"".b
        while want.nil? || data.bytesize < want
          n = want.nil? ? CHUNK : [CHUNK, want - data.bytesize].min
          chunk = input.read(n)
          break if chunk.nil? || chunk.empty?
          chunk = chunk.b
          spool.write(chunk)
          data << chunk unless want.nil?
        end
        data
      end

      # what Ruby's own JSON makes of the text (Rails' params parser, JSON.parse in a Sinatra route)
      def self.ruby_json_view(text)
        return nil unless text.lstrip.start_with?("{", "[")
        doc = Rules.ruby_json(text)
        doc.is_a?(Hash) || doc.is_a?(Array) ? doc : nil
      rescue StandardError
        nil
      end

      # the boundary the installed Rack takes from this Content-Type: a String, nil (Rack reads no multipart body) or
      # :refused (Rack raises: the app answers 400 and never sees the params)
      def self.rack_boundary(content_type)
        return nil unless content_type.is_a?(String)
        if defined?(::Rack::Multipart::Parser) && ::Rack::Multipart::Parser.respond_to?(:parse_boundary)
          begin
            b = ::Rack::Multipart::Parser.parse_boundary(content_type)
          rescue Rules::TIMEOUT_ERROR
            raise
          rescue StandardError, EOFError
            return :refused
          end
        else
          m = content_type.match(%r{\Amultipart/.*boundary="?([^";,]+)"?}ni)
          b = m && m[1]
        end
        b.nil? || b.to_s.empty? ? nil : b.to_s.b
      end

      def self.rack_multipart_view(spool, content_type)
        return nil unless defined?(::Rack::Multipart) && ::Rack::Multipart.respond_to?(:parse_multipart)
        env2 = { "REQUEST_METHOD" => "POST", "CONTENT_TYPE" => content_type, "CONTENT_LENGTH" => spool.size.to_s,
                 "rack.input" => spool.io }
        begin
          params = ::Rack::Multipart.parse_multipart(env2)
        rescue StandardError
          return nil # Rack refuses the body: the app never sees its params
        ensure
          Array(env2["rack.tempfiles"]).each { |f| f.close! rescue nil } # rubocop:disable Style/RescueModifier
          spool.io
        end
        h = begin
          plain(params, 0, depth_limit)
        rescue TooDeep
          return UNINSPECTABLE
        end
        h.is_a?(Hash) && !h.empty? ? h : nil
      end

      def self.source_ip(guard, env, headers)
        if guard.ip_of
          begin
            return guard.ip_of.call(env) || nil
          rescue StandardError => e
            guard.on_error(e)
            return nil
          end
        end
        guard.ip_from(env["REMOTE_ADDR"], headers["x-forwarded-for"])
      end

      def self.info(guard, env)
        headers = headers(env)
        url = target(env)
        q = url.index("?")
        path = q ? url[0, q] : url
        info = { "method" => env["REQUEST_METHOD"] || "GET", "url" => url, "headers" => headers }
        # no REQUEST_URI: the target was rebuilt from the DECODED PATH_INFO, so a reported path cuts everything from the
        # first ';' (an encoded '/' inside a path parameter is already a '/')
        ru = env["REQUEST_URI"]
        info["url_decoded"] = true unless ru.is_a?(String) && !ru.empty?
        info["ip"] = source_ip(guard, env, headers)
        qs = Rules.latin1(env["QUERY_STRING"].to_s)
        qs = q ? url[(q + 1)..-1] : "" if qs.empty?
        alt = alt_urls(path, qs.sub(/#.*/m, ""))
        if alt.equal?(UNINSPECTABLE)
          info[QUERY_DEEP] = true
        elsif !alt.empty?
          info["alt_urls"] = alt
        end
        read_body(guard, env, headers, info)
        info
      end

      def self.read_body(guard, env, headers, info)
        input = env["rack.input"]
        kind, enc, unread = Body.plan(guard, headers)
        return if kind.nil?
        cl = Body.int(env["CONTENT_LENGTH"])
        declared = (cl && cl.positive?) || !headers["transfer-encoding"].to_s.empty?
        # fail_closed_unknown_length (AUTO-SEC-W11D2 3): no Content-Length and no Transfer-Encoding, yet the request says
        # it has a body (a Content-Type, or a form Rack already parsed): a body an earlier reader consumed (HTTP/2, an
        # upstream parser) that gave the guard no bytes is of unknown length (read by the core only with the option on)
        nolen = env["CONTENT_LENGTH"].to_s.strip.empty? && headers["transfer-encoding"].to_s.strip.empty?
        parsed = env.key?("rack.request.form_input") || env.key?("rack.request.form_hash")
        evidence = !env["CONTENT_TYPE"].to_s.strip.empty? || parsed
        # W12B (0.1.10 item 57): the input's position before the guard reads is the server's own record of what was
        # already read from it. Puma (StringIO / Tempfile / NullIO) and WEBrick inputs keep it: a body an earlier reader
        # drained sits at pos > 0, a genuinely empty one at 0 (probed on Puma 8.2: drained chunked and
        # Content-Length bodies pos 5 / 8192, empty pos 0). Where the input reports an Integer position it decides alone,
        # with no client header: a drained body is of unknown length, a genuinely empty one is not, and a form Rack
        # already parsed still counts (server state, not a header). An input with no position (Rack::Lint::InputWrapper,
        # Rack::RewindableInput, Unicorn/Falcon-style streams) keeps the header rule. The signal assumes nothing before
        # the guard REPLACED rack.input with a fresh empty IO after throwing the body away: mount the guard before body
        # parsers. A body an earlier reader PARTLY read (pos > 0, bytes left) with no length is already of unknown length
        # under the option: the tail reaches the guard as views with no length (Reporter#unknown_length?); with a
        # Content-Length the "short" rule catches it.
        pos0 = begin
          p = input.respond_to?(:pos) ? input.pos : nil
          p.is_a?(Integer) && p >= 0 ? p : nil
        rescue StandardError
          nil
        end
        evidence = pos0.positive? || parsed unless pos0.nil?
        if input.nil?
          info["body_unread"] = true if declared # a declared body with no input: never read (a slammed body rule refuses it)
          info["length_unknown"] = true if nolen && evidence
          return
        end
        ct = headers["content-type"]
        views = nil
        if kind == "multipart" && unread.nil?
          scan = Body.start_multipart(ct, guard.max_read, guard.max_upload)
          rb = rack_boundary(env["CONTENT_TYPE"])
          # Rack parses the parts with ITS boundary: the guard must have read the same one (else uninspectable)
          scan = UNINSPECTABLE if rb.is_a?(String) && !scan.equal?(UNINSPECTABLE) && (scan.nil? || scan.boundary.b != rb)
          if scan.equal?(UNINSPECTABLE)
            views = UNINSPECTABLE
          elsif scan && Body.multipart_too_large?(guard, cl)
            # never read or spooled: the app reads the stream. Hard size cap; strict + body.too-large off still fails
            # closed so an un-scanned over-cap body is not released (F5 sibling).
            unread = guard.strict_uploads? && !guard.too_large_on? && guard.unscanned_on? ? "unscanned" : "too-large"
          elsif scan
            views, unread = read_multipart(env, input, scan, ct, guard, info, cl, declared)
            info["body_unread"] = true if scan.unscanned? # an opaque part: unread for a slammed body rule
            # strict uploads, enabled-aware so the downstream gate cannot drop the block (F5). A part the guard could
            # not fully inspect - an opaque binary part (scan.unscanned?) OR a scanned field past the read budget
            # (unread "too-large", within max_upload) - fails closed as body.unscanned (403) when that rule is on; when
            # it is off the too-large signal keeps its own answer, so disabling body.unscanned loses no too-large block.
            # The stop-at-max_upload case (over_limit?) is a hard size cap: too-large (413) unless body.too-large was
            # disabled under strict, when it still fails closed. UNINSPECTABLE keeps its own answer.
            if guard.strict_uploads? && !views.equal?(UNINSPECTABLE)
              if scan.over_limit?
                unread = "unscanned" if !guard.too_large_on? && guard.unscanned_on?
              elsif (scan.unscanned? || unread == "too-large") && guard.unscanned_on?
                unread = "unscanned"
              end
            end
          else
            views, unread = read_plain(guard, env, input, "any", enc, ct, info, cl, declared)
          end
        elsif unread.nil?
          if Body.skip_read?(guard, kind, cl)
            unread = "too-large" # block mode answers 413 without reading
          else
            views, unread = read_plain(guard, env, input, kind, enc, ct, info, cl, declared)
          end
        end
        if views.equal?(UNINSPECTABLE)
          info["body"] = UNINSPECTABLE
        elsif views && !views.empty?
          info["views"] = views
        elsif nolen && evidence
          info["length_unknown"] = true # no bytes reached the guard (see above)
        end
        info["unread"] = unread if unread
      end

      # info / cl / declared: an opaque binary body, a read error, a declared body that gave no bytes (consumed by an
      # earlier reader) or fewer than its Content-Length (short) are marked body_unread (a slammed body rule refuses it)
      def self.read_plain(guard, env, input, kind, enc, ct, info = {}, cl = nil, declared = false)
        spool = Spool.new
        cap = guard.max_read
        rest = input
        data = nil
        begin
          data = begin
            read_into(input, spool, cap + 1)
          rescue Rules::TIMEOUT_ERROR
            raise
          rescue StandardError => e
            # a read error: the body was never read whole (a slammed body rule refuses it); the app gets the rest
            info["body_unread"] = true
            guard.on_error(e)
            return [nil, nil]
          end
          info["body_unread"] = true if (declared && data.empty?) || (cl && data.bytesize < [cl, cap + 1].min)
          # past the cap nothing more is read or spooled: block mode answers 413, observe mode hands the app the rest
          rest = nil if data.bytesize <= cap
        ensure
          env["rack.input"] = Replay.new(spool.io, rest)
          keep_spool(env, spool)
        end
        whole = data.bytesize <= cap
        views, unread = Body.info(kind, enc, data, whole, ct, cap)
        info["body_unread"] = true if kind == "binary" && !data.empty? && Body.sniff(data.byteslice(0, cap)).nil?
        if views.is_a?(Array) && whole && unread.nil?
          extra = []
          text = Rules.utf8_text(enc ? (Body.inflate(data, enc, cap, true)[0] || "") : data)
          j = ruby_json_view(text)
          extra << j if j
          formish = kind == "form" || ct.nil? || ct.strip.empty?
          if formish
            parsed = rack_parses(text)
            return [UNINSPECTABLE, nil] if parsed.equal?(UNINSPECTABLE)
            extra.concat(parsed)
          end
          if enc
            # Rack never inflates a request body: the app's form parser reads the RAW compressed bytes, whose gzip
            # header (FNAME, FCOMMENT, FEXTRA) can carry fields the inflated text does not hold
            if formish
              raw = rack_parses(data.b)
              return [UNINSPECTABLE, nil] if raw.equal?(UNINSPECTABLE)
              extra.concat(raw)
            end
            rj = ruby_json_view(Rules.utf8_text(data))
            extra << rj if rj
          end
          extra.each { |v| Body.add_view(views, v) }
        end
        [views, unread]
      end

      def self.keep_spool(env, spool)
        return unless spool.file
        (env["rack.tempfiles"] ||= []) << spool.file
        (env[SPOOLS] ||= []) << spool.file
      end

      # guard / info / cl / declared: a read error, a declared body that gave no bytes or fewer than its Content-Length
      # are marked body_unread (a slammed body rule refuses it)
      def self.read_multipart(env, input, scan, ct, guard = nil, info = {}, cl = nil, declared = false)
        spool = Spool.new
        rest = input
        begin
          loop do
            chunk = begin
              input.read(CHUNK)
            rescue Rules::TIMEOUT_ERROR
              raise
            rescue StandardError => e
              info["body_unread"] = true
              guard&.on_error(e)
              return [nil, nil]
            end
            break if chunk.nil? || chunk.empty?
            chunk = chunk.b
            spool.write(chunk)
            scan.feed(chunk, false)
            break if scan.over_limit? # past max_upload: nothing more is read or spooled
          end
          rest = nil unless scan.over_limit?
        ensure
          env["rack.input"] = Replay.new(spool.io, rest)
          keep_spool(env, spool)
        end
        return [nil, "too-large"] if scan.over_limit? # block: 413; observe: the rest goes to the app uninspected
        info["body_unread"] = true if (declared && scan.seen.zero?) || (cl && scan.seen < cl)
        scan.feed("".b, true)
        return [nil, nil] if scan.seen.zero?
        views, unread = scan.result
        if views.is_a?(Array)
          r = rack_multipart_view(spool, ct)
          return [UNINSPECTABLE, nil] if r.equal?(UNINSPECTABLE)
          Body.add_view(views, r) if r
        end
        spool.io
        [views, unread]
      end
    end
  end
end
