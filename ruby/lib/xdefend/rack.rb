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

    def call(env)
      d = nil
      begin
        d = @guard.decide(Adapter.info(@guard, env))
      rescue StandardError => e
        @guard.on_error(e)
        d = nil
      end
      return @app.call(env) unless d && d["respond"]
      r = d["respond"]
      headers = { "content-type" => R["contentType"] }
      (r["headers"] || {}).each { |k, v| headers[k.to_s.downcase] = v.to_s }
      [r["status"], headers, [r["text"]]]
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

      def rewind
        @io.rewind
        @rest.rewind if @rest.respond_to?(:rewind)
        0
      end

      def size
        @rest.nil? ? @io.size : nil
      end

      def close; end
    end

    module Adapter
      CHUNK = 65_536

      def self.headers(env)
        h = {}
        env.each do |k, v|
          next unless k.is_a?(String) && k.start_with?("HTTP_") && v.is_a?(String)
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

      # Rack::QueryParser's readings of a query or form text: [nested Hash, ...] with '&' and with '&;' separators
      def self.rack_parses(text)
        return [] unless defined?(::Rack::Utils) && ::Rack::Utils.respond_to?(:default_query_parser)
        qp = ::Rack::Utils.default_query_parser
        out = []
        ["&", "&;"].each do |sep|
          h = begin
            qp.parse_nested_query(text, sep)
          rescue StandardError
            nil # Rack refuses it: the app answers 400, it never sees the params
          end
          h = plain(h)
          out << h if h.is_a?(Hash) && !h.empty? && !out.include?(h)
        end
        out
      end

      # a Rack params structure as plain Hash / Array / String (UTF-8); uploaded files dropped
      def self.plain(v, depth = 0)
        return nil if depth > 64
        case v
        when Hash
          return nil if v.key?(:tempfile) || v.key?("tempfile")
          v.each_with_object({}) do |(k, x), h|
            y = plain(x, depth + 1)
            h[Rules.to_u(k.to_s)] = y unless y.nil? && !x.nil?
          end
        when Array then v.map { |x| plain(x, depth + 1) }.compact
        when String then Rules.utf8_text(v)
        when nil then nil
        else
          v.respond_to?(:to_hash) ? plain(v.to_hash, depth + 1) : v.to_s
        end
      end

      def self.leaves(v, path, out)
        case v
        when Hash then v.each { |k, x| leaves(x, path + [k], out) }
        when Array then v.each { |x| leaves(x, path, out) }
        else out << [path, v.to_s]
        end
      end

      # the query as Rack reads it, flattened to k=v pairs the rules read (the top key and the innermost key)
      def self.alt_urls(path, qs)
        return [] unless qs.include?(";") || qs.include?("[")
        urls = []
        urls << "#{path}?#{qs.tr(';', '&')}" if qs.include?(";")
        rack_parses(qs).each do |h|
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
        h = plain(params)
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
        info["ip"] = source_ip(guard, env, headers)
        qs = Rules.latin1(env["QUERY_STRING"].to_s)
        qs = q ? url[(q + 1)..-1] : "" if qs.empty?
        alt = alt_urls(path, qs.sub(/#.*/m, ""))
        info["alt_urls"] = alt unless alt.empty?
        read_body(guard, env, headers, info)
        info
      end

      def self.read_body(guard, env, headers, info)
        input = env["rack.input"]
        kind, enc, unread = Body.plan(guard, headers)
        return if kind.nil? || input.nil?
        ct = headers["content-type"]
        cl = Body.int(env["CONTENT_LENGTH"])
        views = nil
        if kind == "multipart" && unread.nil?
          scan = Body.start_multipart(ct, guard.max_read, guard.max_upload)
          if scan.equal?(UNINSPECTABLE)
            views = UNINSPECTABLE
          elsif scan && Body.multipart_too_large?(guard, cl)
            unread = "too-large" # never read or spooled: the app reads the stream
          elsif scan
            views, unread = read_multipart(env, input, scan, ct)
          else
            views, unread = read_plain(guard, env, input, "any", enc, ct)
          end
        elsif unread.nil?
          if Body.skip_read?(guard, kind, cl)
            unread = "too-large" # block mode answers 413 without reading
          else
            views, unread = read_plain(guard, env, input, kind, enc, ct)
          end
        end
        if views.equal?(UNINSPECTABLE)
          info["body"] = UNINSPECTABLE
        elsif views && !views.empty?
          info["views"] = views
        end
        info["unread"] = unread if unread
      end

      def self.read_plain(guard, env, input, kind, enc, ct)
        spool = Spool.new
        cap = guard.max_read
        rest = input
        data = nil
        begin
          data = read_into(input, spool, cap + 1)
          read_into(input, spool, nil) if data.bytesize > cap # the app still gets every byte
          rest = nil
        ensure
          env["rack.input"] = Replay.new(spool.io, rest)
          (env["rack.tempfiles"] ||= []) << spool.file if spool.file
        end
        whole = data.bytesize <= cap
        views, unread = Body.info(kind, enc, data, whole, ct, cap)
        if views.is_a?(Array) && whole && unread.nil?
          extra = []
          text = Rules.utf8_text(enc ? (Body.inflate(data, enc, cap, true)[0] || "") : data)
          j = ruby_json_view(text)
          extra << j if j
          extra.concat(rack_parses(text)) if kind == "form" || ct.nil? || ct.strip.empty?
          extra.each { |v| Body.add_view(views, v) }
        end
        [views, unread]
      end

      def self.read_multipart(env, input, scan, ct)
        spool = Spool.new
        rest = input
        begin
          loop do
            chunk = input.read(CHUNK)
            break if chunk.nil? || chunk.empty?
            chunk = chunk.b
            spool.write(chunk)
            scan.feed(chunk, false) unless scan.over_limit?
          end
          rest = nil
        ensure
          env["rack.input"] = Replay.new(spool.io, rest)
          (env["rack.tempfiles"] ||= []) << spool.file if spool.file
        end
        return [nil, "too-large"] if scan.over_limit? # the rest went to the app uninspected
        scan.feed("".b, true)
        return [nil, nil] if scan.seen.zero?
        views, unread = scan.result
        if views.is_a?(Array)
          r = rack_multipart_view(spool, ct)
          Body.add_view(views, r) if r
        end
        spool.io
        [views, unread]
      end
    end
  end
end
