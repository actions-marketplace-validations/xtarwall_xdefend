# frozen_string_literal: true

# The body policy every XDefend port implements (conformance/http-cases.json; the same as python/xdefend/adapters.py).
# Every body is read, chunked or not, up to max_read bytes (default guard.bodyReadCap, 102,400), and the guard runs once
# per VIEW of it, each view whole (never joined to another view and cut):
#   - the raw text: UTF-8, UTF-8 without NULs, the UTF-16/32 text a JSON reader detects (BOM or null pattern), and the
#     text of every declared charset;
#   - each text parsed as JSON (JS JSON.parse, and the first value when bytes follow it) and as a form;
#   - a declared binary type is a hint only: the bytes are sniffed; real binary bytes are never inspected;
#   - multipart/*: parsed strictly and whole (MultipartScan), failing closed on anything frameworks read differently;
#   - gzip / x-gzip / deflate are inflated first (at most max_read bytes); any other Content-Encoding is not read.
# A body not read whole is marked "too-large" (413 in block mode) or "encoding" (415). The Rack adapter (rack.rb) adds
# the views Rack's own parsers produce. No network code.

require "zlib"
require "cgi"
require_relative "rules"
require_relative "guard"

module XDefend
  module Body
    R_ = Rules
    READ_CAP = Rules::SPEC["guard"]["bodyReadCap"]
    JSON_CT = /\Aapplication\/(?:[!#$&^_.+0-9a-z-]*\+)?json\b/.freeze # matched on the ASCII-lowercased type
    FORM_CT = /\Aapplication\/x-www-form-urlencoded\b/.freeze
    MULTIPART_CT = /\Amultipart\//.freeze
    BINARY_CT = /\A(?:(?:image|audio|video|font|model)\/|application\/(?:octet-stream|pdf|zip|gzip|x-tar|x-7z-compressed|wasm)\b)/.freeze
    FORMISH = /\A[^\s&=]+=[^\s&]*(?:&[^\s&=]+=[^\s&]*)*\z/.freeze
    INFLATE = { "gzip" => Zlib::MAX_WBITS + 16, "x-gzip" => Zlib::MAX_WBITS + 16, "deflate" => Zlib::MAX_WBITS }.freeze
    MAX_PARTS = 1000
    SNIFF = 4096
    HEADER_MAX = 16_384
    SPOOL_MEM = 1 << 20
    MAX_CHARSETS = 4
    TOO_MANY = "x-xdefend-too-many-charsets"
    CHARSET = /;\s*charset\s*=\s*"?([^";\s]*)/.freeze
    BOUNDARY = /;\s*boundary\s*=\s*(?:"([^"]{1,200})"|([^";\s]{1,200}))/.freeze
    HIGH_ESCAPE = /%[89a-fA-F][0-9a-fA-F]/.freeze
    CTL = /[\x00-\x08\x0b\x0e-\x1f\x7f]/.freeze
    TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+"
    CD_PARAM = Regexp.new("\\G;[ \\t]*(#{TOKEN})[ \\t]*=[ \\t]*(?:\"([^\"\\\\]*)\"|(#{TOKEN}))[ \\t]*")
    CD_HEAD = /\A[ \t]*form-data[ \t]*/.freeze # on the ASCII-lowercased value
    TEXT_CT = /\A(?:text\/|application\/(?:[!#$&^_.+0-9a-z-]*\+)?(?:json|xml)\b|application\/x-www-form-urlencoded\b)/.freeze
    ASCII_WS = /\A[ \t\n\v\f\r]+|[ \t\n\v\f\r]+\z/.freeze

    def self.lower(s)
      Rules.to_u(s.to_s).downcase(:ascii)
    end

    def self.bstrip(s)
      s.gsub(ASCII_WS, "")
    end

    # nil (inspection off), "binary", "json", "form", "multipart" or "any"
    def self.kind(guard, headers)
      return nil unless guard.inspect_body?
      ct = bstrip(lower(headers["content-type"]))
      return "binary" if BINARY_CT.match?(ct)
      return "json" if JSON_CT.match?(ct)
      return "form" if FORM_CT.match?(ct)
      return "multipart" if MULTIPART_CT.match?(ct)
      "any"
    end

    # [kind, encoding to inflate or nil, unread or nil] before any byte is read
    def self.plan(guard, headers)
      k = kind(guard, headers)
      return [nil, nil, nil] if k.nil?
      enc = headers["content-encoding"]
      enc = enc.is_a?(String) ? bstrip(lower(enc)) : (enc.nil? ? "" : "?")
      return [k, nil, nil] if enc.empty? || enc == "identity"
      return [k, enc, nil] if INFLATE.key?(enc) && k != "multipart"
      [k, nil, "encoding"]
    end

    # block mode answers a body declared past max_read without reading it (413)
    def self.skip_read?(guard, kind, content_length)
      !%w[binary multipart].include?(kind) && !content_length.nil? && content_length > guard.max_read &&
        guard.too_large_on? && guard.mode == "block"
    end

    def self.multipart_too_large?(guard, content_length)
      !content_length.nil? && content_length > guard.max_upload
    end

    def self.int(v)
      return nil if v.nil?
      s = v.to_s.strip
      return nil unless s.match?(/\A[0-9]+\z/)
      s.to_i
    end

    # [bytes, whole] for a gzip / deflate body, at most cap bytes (fed in small pieces, so a bomb stops near cap);
    # [nil, false] when the bytes do not inflate or hold more than one gzip member
    def self.inflate(data, enc, cap, complete)
      z = Zlib::Inflate.new(INFLATE[enc])
      out = +"".b
      pos = 0
      begin
        while pos < data.bytesize && !z.finished?
          out << z.inflate(data.byteslice(pos, 1024))
          pos += 1024
          return [out.byteslice(0, cap), false] if out.bytesize > cap
        end
        return [out.byteslice(0, cap), false] if out.bytesize > cap
        return [nil, false] if complete && (!z.finished? || z.total_in < data.bytesize)
        [out, complete]
      ensure
        z.close
      end
    rescue Zlib::Error
      [nil, false]
    end

    # express.urlencoded() (querystring): a flat Hash, a repeated key becomes an Array, '+' is a space
    def self.parse_form(text)
      out = {}
      text.split("&", -1).each do |piece|
        next if piece.empty?
        i = piece.index("=")
        k, v = i.nil? ? [piece, ""] : [piece[0, i], piece[(i + 1)..-1]]
        add(out, Rules.lenient_decode(k.tr("+", " ")), Rules.lenient_decode(v.tr("+", " ")))
      end
      out
    end

    def self.add(out, k, v)
      if out.key?(k)
        cur = out[k]
        cur.is_a?(Array) ? cur << v : out[k] = [cur, v]
      else
        out[k] = v
      end
    end

    def self.add_view(views, v)
      views << v if !v.nil? && v != "" && !views.include?(v)
    end

    def self.form_views(d)
      out = [d]
      if d.values.any? { |v| v.is_a?(Array) }
        out << d.transform_values { |v| v.is_a?(Array) ? v[0] : v }
        out << d.transform_values { |v| v.is_a?(Array) ? v[-1] : v }
      end
      out
    end

    def self.codec(enc)
      e = Encoding.find(enc.to_s)
      e = Encoding::UTF_8 if e == Encoding::US_ASCII
      e
    rescue ArgumentError, TypeError
      nil
    end

    UTF8_FAMILY = [Encoding::UTF_8].freeze

    # every charset parameter, in order (a repeated one is read every way); more than MAX_CHARSETS: fail closed
    def self.declared_charsets(content_type)
      return [] unless content_type.is_a?(String)
      out = []
      seen = {}
      Rules.to_u(content_type).scan(/;\s*[cC][hH][aA][rR][sS][eE][tT]\s*=\s*"?([^";\s]*)/) do |m|
        e = m[0].strip.downcase
        k = codec(e)&.name || e
        next if seen.key?(k)
        seen[k] = true
        out << e
      end
      out.length <= MAX_CHARSETS ? out : [TOO_MANY]
    end

    # data decoded with enc as the app would: strictly when whole; nil when enc is unknown or the bytes do not decode
    def self.decode_as(enc, data, complete)
      e = enc.is_a?(Encoding) ? enc : codec(enc)
      return nil if e.nil?
      return Rules.utf8_text(data) if UTF8_FAMILY.include?(e)
      d = data.b.force_encoding(e)
      if complete
        d.encode(Encoding::UTF_8)
      else
        d.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "\uFFFD")
      end
    rescue EncodingError, ArgumentError
      nil
    end

    # the encoding a JSON reader detects (Python json.detect_encoding): BOM, then the null pattern
    def self.detect_encoding(b)
      return Encoding::UTF_32 if b.start_with?("\x00\x00\xFE\xFF".b, "\xFF\xFE\x00\x00".b)
      return Encoding::UTF_16 if b.start_with?("\xFE\xFF".b, "\xFF\xFE".b)
      return Encoding::UTF_8 if b.start_with?("\xEF\xBB\xBF".b)
      if b.bytesize >= 4
        return b.getbyte(1).zero? ? Encoding::UTF_32BE : Encoding::UTF_16BE if b.getbyte(0).zero?
        return b.getbyte(2).zero? && b.getbyte(3).zero? ? Encoding::UTF_32LE : Encoding::UTF_16LE if b.getbyte(1).zero?
      elsif b.bytesize == 2
        return Encoding::UTF_16BE if b.getbyte(0).zero?
        return Encoding::UTF_16LE if b.getbyte(1).zero?
      end
      Encoding::UTF_8
    end

    # the text every one of encs reads from data, or UNINSPECTABLE when two read differently or one cannot
    def self.one_text(data, encs, complete)
      return Rules.utf8_text(data) if encs.all? { |e| codec(e) == Encoding::UTF_8 }
      texts = []
      encs.each do |e|
        t = decode_as(e, data, complete)
        return UNINSPECTABLE if t.nil?
        texts << t unless texts.include?(t)
      end
      texts.length == 1 ? texts[0] : UNINSPECTABLE
    end

    # every text an app may read from these bytes, or UNINSPECTABLE
    def self.text_views(kind, data, complete, content_type = nil)
      views = []
      u = Rules.utf8_text(data)
      add_view(views, u)
      add_view(views, u.delete("\x00")) if u.include?("\x00")
      if kind != "form"
        det = detect_encoding(data)
        unless UTF8_FAMILY.include?(det)
          t = decode_as(det, data, complete)
          return UNINSPECTABLE if t.nil?
          add_view(views, t.sub(/\A\uFEFF/, ""))
        end
      end
      declared_charsets(content_type).each do |e|
        next if codec(e) == Encoding::UTF_8
        t = decode_as(e, data, complete)
        return UNINSPECTABLE if t.nil?
        return UNINSPECTABLE if kind == "form" && HIGH_ESCAPE.match?(t)
        add_view(views, t)
      end
      views
    end

    # the first JSON object or array in t when bytes follow it (Go's json.Decoder), else nil
    def self.first_value(t)
      s = t.sub(/\A[ \t\r\n]+/, "")
      return nil unless s.start_with?("{", "[")
      e = Rules.json_value_end(s)
      return nil unless e
      doc = Rules.js_json_parse(s.byteslice(0, e))
      doc.is_a?(Hash) || doc.is_a?(Array) ? doc : nil
    rescue ArgumentError
      nil
    end

    # the views the guard checks for these bytes (each whole, each on its own), or UNINSPECTABLE
    def self.views(kind, data, complete, content_type = nil)
      texts = text_views(kind, data, complete, content_type)
      return texts if texts.equal?(UNINSPECTABLE)
      out = texts.dup
      return out unless complete
      texts.each do |t|
        doc = begin
          Rules.js_json_parse(t)
        rescue ArgumentError
          :none
        end
        if doc.is_a?(Hash) || doc.is_a?(Array)
          add_view(out, doc)
        elsif doc == :none
          add_view(out, first_value(t))
        end
        next unless kind == "form" || FORMISH.match?(t)
        form_views(parse_form(t)).each { |v| add_view(out, v) }
      end
      out
    end

    def self.valid_utf8_prefix?(d)
      s = d.b.force_encoding(Encoding::UTF_8)
      return true if s.valid_encoding?
      (1..3).each do |k|
        break if k > d.bytesize
        head = d.byteslice(0, d.bytesize - k).force_encoding(Encoding::UTF_8)
        tail = d.byteslice(d.bytesize - k, k).b
        return true if head.valid_encoding? && tail.getbyte(0) >= 0xC2 && tail.getbyte(0) <= 0xF4 && tail.bytes.drop(1).all? { |x| x >= 0x80 && x <= 0xBF }
      end
      false
    end

    # "json", "text" or nil (binary) for the first bytes of a declared-binary body or a file part
    def self.sniff(data)
      det = detect_encoding(data)
      unless UTF8_FAMILY.include?(det)
        unit = [Encoding::UTF_32, Encoding::UTF_32BE, Encoding::UTF_32LE].include?(det) ? 4 : 2
        cut = data.byteslice(0, data.bytesize - data.bytesize % unit)
        t = begin
          cut.b.force_encoding(det).encode(Encoding::UTF_8)
        rescue EncodingError, ArgumentError
          nil
        end
        if t
          s = t.sub(/\A[\uFEFF \t\r\n]+/, "")
          return "json" if s.empty? || s.start_with?("{", "[", '"')
          return "text" unless CTL.match?(t)
        end
      end
      d = data.start_with?("\xEF\xBB\xBF".b) ? data.byteslice(3, data.bytesize - 3) : data
      s = d.b.sub(/\A[ \t\r\n]+/n, "")
      return (s.empty? ? "text" : "json") if s.empty? || ["{", "[", '"'].include?(s[0])
      return nil unless valid_utf8_prefix?(d)
      CTL.match?(d.b) ? nil : "text"
    end

    # [views | UNINSPECTABLE | nil, unread | nil] for the first bytes of a non-multipart body (at most cap + 1)
    def self.info(kind, enc, data, complete, content_type, cap)
      if enc
        out, ok = inflate(data, enc, cap, complete)
        return [nil, "encoding"] if out.nil?
        data = out
        complete = ok
      end
      complete &&= data.bytesize <= cap
      data = data.byteslice(0, cap)
      return [nil, complete ? nil : "too-large"] if data.empty?
      if kind == "binary"
        return [nil, nil] if sniff(data).nil? # real binary bytes: never inspected, never size-limited
        kind = "any"
      end
      kind = "any" if kind == "multipart"
      [views(kind, data, complete, content_type), complete ? nil : "too-large"]
    end

    # ---- multipart: one strict streaming parser ---------------------------------------------------------------------
    RFC2231 = /\A(?:[uU][tT][fF]-8|[uU][sS]-[aA][sS][cC][iI][iI])'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*\z/.freeze

    # the filename* shape matches AND its %XX bytes decode strictly in the declared charset (utf-8 or us-ascii)
    def self.rfc2231_clean?(v)
      return false unless RFC2231.match?(v)
      charset, rest = v.split("'", 2)
      value = rest.split("'", 2)[1]
      raw = value.gsub(/%([0-9A-Fa-f]{2})/) { Regexp.last_match(1).to_i(16).chr }.b
      if charset.downcase == "us-ascii"
        raw.bytes.all? { |x| x < 0x80 }
      else
        raw.force_encoding(Encoding::UTF_8).valid_encoding?
      end
    end

    PRINTABLE = /[\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}]/.freeze

    # the file name a framework keeps (html-unescaped, the last path piece, printable characters only)
    def self.file_name?(v)
      if v.include?("''")
        v = Rules.lenient_decode(v.split("''", 2)[1])
      end
      v = CGI.unescapeHTML(v).tr("\\", "/").split("/", -1).last.to_s
      v = v.each_char.select { |ch| ch == " " || (ch.ord > 0x20 && PRINTABLE.match?(ch)) }.join
      v = v.gsub(/\A\s+|\s+\z/, "")
      !["", ".", ".."].include?(v)
    end

    # [name, file?] from a part's Content-Disposition, or nil when it is not plain form-data every reader reads the same
    def self.disposition(v)
      m = CD_HEAD.match(v.downcase(:ascii))
      return nil unless m
      pos = m.end(0)
      params = {}
      while pos < v.length
        p = CD_PARAM.match(v, pos)
        return nil unless p
        k = p[1].downcase(:ascii)
        return nil if params.key?(k)
        params[k] = p[2].nil? ? p[3] : p[2]
        pos = p.end(0)
      end
      return nil unless params.key?("name")
      return nil if params.key?("filename*") && !rfc2231_clean?(params["filename*"])
      names = %w[filename filename*].select { |k| params.key?(k) }.map { |k| params[k] }
      [params["name"], !names.empty? && names.all? { |n| file_name?(n) }]
    end

    # feed(bytes, final) the whole body in order; result -> [views | UNINSPECTABLE, unread | nil]
    class MultipartScan
      attr_reader :seen, :limit

      attr_reader :boundary

      def initialize(boundary, content_type, cap, limit = nil)
        @boundary = boundary.b
        @d = "--".b + boundary.b
        @cap = cap
        @limit = limit
        @declared = Body.declared_charsets(content_type)
        @buf = +"".b
        @state = :start
        @bad = false
        @too_large = false
        # a part the guard could not fully inspect (opaque binary): strict uploads turns this into body.unscanned;
        # by default it is only recorded, never acted on (the upload keeps working)
        @unscanned = false
        @fields = []
        @docs = []
        @used = 0
        @nfields = 0
        @nfiles = 0
        @part = nil
        @seen = 0
      end

      def over_limit?
        !@limit.nil? && @seen > @limit
      end

      def bad?
        @bad
      end

      # a part the guard could not fully inspect (opaque binary); strict uploads turns this into body.unscanned
      def unscanned?
        @unscanned
      end

      def feed(chunk, final = false)
        @seen += chunk.bytesize
        return if @bad
        @buf << chunk.b
        run(final)
        @bad = true if final && !@bad && !%i[epilogue after].include?(@state)
      end

      def result
        return [UNINSPECTABLE, nil] if @bad
        views = []
        unless @fields.empty?
          everything = {}
          @fields.each { |name, ts| ts.each { |t| Body.add(everything, name, t) } }
          Body.add_view(views, everything)
          @fields.map { |_, ts| ts.length }.max.times do |vi|
            first = {}
            last = {}
            @fields.each do |name, ts|
              t = vi < ts.length ? ts[vi] : ts[0]
              first[name] = t unless first.key?(name)
              last[name] = t
            end
            Body.add_view(views, first)
            Body.add_view(views, last)
          end
        end
        Body.add_view(views, @docs) unless @docs.empty?
        [views, @too_large ? "too-large" : nil]
      end

      private

      def run(final)
        d = @d
        n = d.bytesize
        until @bad
          case @state
          when :start
            if @buf.bytesize < n + 2
              @bad = true if final || !d.start_with?(@buf.byteslice(0, n))
              return
            end
            unless @buf.start_with?(d)
              @bad = true # a preamble: some frameworks skip it, others refuse
              return
            end
            after = @buf.byteslice(n, 2)
            @buf = @buf.byteslice(n + 2, @buf.bytesize)
            next_after(after)
          when :headers
            i = @buf.index("\r\n\r\n".b)
            if i.nil?
              @bad = true if @buf.bytesize > HEADER_MAX || final
              return
            end
            unless headers(@buf.byteslice(0, i))
              @bad = true
              return
            end
            @buf = @buf.byteslice(i + 4, @buf.bytesize)
            @state = :body
          when :body
            i = @buf.index(d)
            if i.nil?
              keep = n + 2
              if @buf.bytesize > keep
                content(@buf.byteslice(0, @buf.bytesize - keep))
                @buf = @buf.byteslice(@buf.bytesize - keep, keep)
              end
              return
            end
            if i < 2 || @buf.byteslice(i - 2, 2) != "\r\n".b
              @bad = true # a delimiter after a bare LF / CR or inside a line
              return
            end
            if @buf.bytesize < i + n + 2
              @bad = true if final
              return
            end
            content(@buf.byteslice(0, i - 2))
            end_part
            after = @buf.byteslice(i + n, 2)
            @buf = @buf.byteslice(i + n + 2, @buf.bytesize)
            next_after(after)
          when :epilogue
            if @buf.bytesize < 2
              @bad = true if final && !@buf.empty?
              return
            end
            unless @buf.start_with?("\r\n".b)
              @bad = true # bytes after the closing delimiter that are not a plain epilogue
              return
            end
            @buf = @buf.byteslice(2, @buf.bytesize)
            @state = :after
          else # :after: a plain epilogue holds no delimiter
            @bad = true if @buf.include?(d)
            @buf = @buf.bytesize > n ? @buf.byteslice(@buf.bytesize - n, n) : @buf
            return
          end
        end
      end

      def next_after(after)
        if after == "\r\n".b
          @state = :headers
        elsif after == "--".b
          @state = :epilogue
        else
          @bad = true
        end
      end

      def headers(block)
        flat = block.gsub("\r\n".b, "".b)
        return false if flat.include?("\r") || flat.include?("\n")
        h = {}
        block.split("\r\n".b, -1).each do |line|
          return false if line.empty? || line.start_with?(" ", "\t")
          k, sep, v = line.partition(":")
          k = k.force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8).downcase(:ascii)
          return false if sep.empty? || k != k.strip || k.empty? || h.key?(k)
          h[k] = Rules.utf8_text(Body.bstrip(v))
        end
        cd = Body.disposition(h["content-disposition"] || "")
        cte = Body.bstrip(h["content-transfer-encoding"] || "").downcase(:ascii)
        return false if cd.nil? || !["", "7bit", "8bit", "binary", "base64", "quoted-printable"].include?(cte)
        name, is_file = cd
        is_file ? @nfiles += 1 : @nfields += 1
        return false if @nfields > MAX_PARTS || @nfiles > MAX_PARTS
        @part = { name: name, file: is_file, cte: cte, ct: h["content-type"] || "", raw: +"".b, over: false }
        true
      end

      def content(b)
        p = @part
        return if p.nil? || b.empty?
        room = 2 * @cap + 8 - p[:raw].bytesize
        p[:raw] << b.byteslice(0, room) if room > 0
        p[:over] = true if b.bytesize > room
      end

      def end_part
        p = @part
        @part = nil
        raw = p[:raw]
        variants = [raw]
        if p[:cte] == "base64"
          v = raw.gsub(/[ \t\r\n]/n, "")
          v = v.byteslice(0, v.bytesize / 4 * 4) if p[:over]
          begin
            variants = [v.unpack1("m0"), raw]
          rescue ArgumentError
            @bad = true
            return
          end
        elsif p[:cte] == "quoted-printable"
          variants = [raw.unpack1("M"), raw]
        end
        if p[:file] && !TEXT_CT.match?(Body.bstrip(Body.lower(p[:ct]))) && Body.sniff(variants[0].byteslice(0, SNIFF)).nil?
          @unscanned = true # opaque binary bytes: a scanning blind spot (strict uploads can refuse it)
          return # a real binary upload: never inspected, never size-limited
        end
        @too_large = true if p[:over]
        texts = []
        variants.each do |v|
          room = @cap - @used
          @too_large = true if v.bytesize > room
          break if room <= 0
          whole = !p[:over] && v.bytesize <= room
          v = v.byteslice(0, room)
          @used += v.bytesize
          if p[:file]
            vs = Body.views("any", v, whole, p[:ct])
            if vs.equal?(UNINSPECTABLE)
              @bad = true
              return
            end
            vs.each { |x| x.is_a?(String) ? (texts << x unless texts.include?(x)) : Body.add_view(@docs, x) }
            next
          end
          t = Body.one_text(v, ["utf-8"] + @declared + Body.declared_charsets(p[:ct]), whole)
          if t.equal?(UNINSPECTABLE)
            @bad = true
            return
          end
          texts << t
        end
        @fields << [p[:name], texts] unless texts.empty?
      end
    end

    # a MultipartScan for this Content-Type, nil when it names no boundary (read like any body), UNINSPECTABLE when it
    # names two
    def self.start_multipart(content_type, cap, limit = nil)
      found = Rules.to_u(content_type.to_s).scan(/;\s*[bB][oO][uU][nN][dD][aA][rR][yY]\s*=\s*(?:"([^"]{1,200})"|([^";\s]{1,200}))/)
      return nil if found.empty?
      return UNINSPECTABLE if found.length > 1
      b = found[0][0] || found[0][1]
      MultipartScan.new(b.encode(Encoding::ISO_8859_1, invalid: :replace, undef: :replace).b, content_type, cap, limit)
    end
  end
end
