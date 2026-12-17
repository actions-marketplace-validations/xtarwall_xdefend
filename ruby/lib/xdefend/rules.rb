# frozen_string_literal: true

# XDefend request rules, ported from rules.js.
#
# Every number, set, pattern and answer comes from the bundled rules.json, which is generated from the JavaScript rules
# (scripts/export-rules.mjs); the code here implements the named procedures of rules.js and must give the same answers
# as the JavaScript guard on conformance/cases.json. Pure Ruby, standard library only, no network code.
#
# JavaScript behaviour kept on purpose (rules/README.md): regexes in the portable dialect, compiled with (?a:...) so \b
# is ASCII and with ^ / $ rewritten to \A / \z (Ruby's ^ and $ are line anchors); sqliTautology through its RE2 route
# (a case-insensitive backreference in Onigmo folds U+017F and U+212A, JS does not); lengths in UTF-16 code units;
# lenient percent decoding; the WHATWG URL host parser; JSON.stringify spacing; JSON.parse strictness; forgiving base64.
# Strings are UTF-8; a JS lone surrogate becomes U+FFFD (as the Go port does).

require "json"
require "strscan"

module XDefend
  module Rules
    HERE = File.dirname(File.expand_path(__FILE__))
    SPEC = JSON.parse(File.read(File.join(HERE, "rules.json"), mode: "r:UTF-8"))
    unless SPEC["format"] == "xdefend-rules" && SPEC["formatVersion"] == 1
      raise "xdefend: rules.json has a format this version does not read"
    end

    # A per-match timeout (Ruby 3.2+): a pattern that runs this long on request input raises Regexp::TimeoutError,
    # which the guard answers as body.uninspectable (blocked in block mode), never as a pass.
    REGEX_TIMEOUT = 1.0
    # Regexp::TimeoutError exists from Ruby 3.2; on 3.1 nothing raises it (a stand-in class keeps the rescue valid)
    TIMEOUT_ERROR = defined?(Regexp::TimeoutError) ? Regexp::TimeoutError : Class.new(StandardError)
    TIMEOUTS = Regexp.respond_to?(:timeout) && begin
      Regexp.new("a", timeout: 1.0)
      true
    rescue ArgumentError
      false
    end

    # the portable dialect for Onigmo: ^ and $ outside a class become \A and \z (JS without the m flag)
    def self.rb_source(src)
      out = +""
      i = 0
      in_class = false
      while i < src.length
        c = src[i]
        if c == "\\"
          out << src[i, 2]
          i += 2
          next
        end
        if in_class
          in_class = false if c == "]"
        elsif c == "["
          in_class = true
          if src[i + 1] == "^"
            out << "[^"
            i += 2
            next
          end
        elsif c == "^"
          out << "\\A"
          i += 1
          next
        elsif c == "$"
          out << "\\z"
          i += 1
          next
        end
        out << c
        i += 1
      end
      out
    end

    def self.compile(src, sticky: false)
      s = (sticky ? "\\G" : "") + "(?a:" + rb_source(src) + ")"
      TIMEOUTS ? Regexp.new(s, timeout: REGEX_TIMEOUT) : Regexp.new(s)
    end

    P = {}
    SPEC["patterns"].each do |name, p|
      src = name == "sqliTautology" ? p["re2Portable"] : p["portable"]
      next if name == "jwtSegment" # counted, not matched (rules/README.md: the RE2 route)
      P[name] = compile(src, sticky: p["flags"].include?("y") || name == "sqliTautology")
    end
    P.freeze
    C = SPEC["constants"]

    RULE_IDS = SPEC["rules"].map { |r| r["id"] }.freeze
    CONSOLE_TOGGLES = C["consoleToggles"].freeze

    WS_CLASS = SPEC["patterns"]["wsRun"]["portable"][0..-2] # one JS whitespace character, as a class
    WS_EDGE = Regexp.new("\\A#{WS_CLASS}+|#{WS_CLASS}+\\z")

    # ---- strings ------------------------------------------------------------------------------------------------
    # String.prototype.split: keeps every empty piece ("".split -> [""])
    def self.jsplit(s, sep)
      return [""] if s.empty?
      s.split(sep, -1)
    end

    def self.js_trim(s)
      s.gsub(WS_EDGE, "")
    end

    # the length JavaScript reports: an astral character counts 2
    def self.js_len(s)
      return s.length if s.ascii_only?
      s.encode("UTF-16LE").bytesize / 2
    end

    # s.slice(0, n) in UTF-16 code units; a pair cut in two leaves U+FFFD (JS keeps a lone high surrogate)
    def self.js_slice(s, n)
      return s[0, n] || "" if s.ascii_only?
      u = s.encode("UTF-16LE")
      return s if u.bytesize <= 2 * n
      cut = u.byteslice(0, 2 * n)
      last = cut.bytesize >= 2 ? cut.byteslice(-2, 2).unpack1("v") : nil
      if last && last >= 0xD800 && last <= 0xDBFF
        return cut.byteslice(0, cut.bytesize - 2).encode("UTF-8") + "�"
      end
      cut.encode("UTF-8")
    end

    # bytes -> text as TextDecoder("utf-8") reads them: a leading BOM dropped, each maximal invalid subpart U+FFFD
    def self.utf8_text(b)
      b = b.b
      b = b.byteslice(3, b.bytesize - 3) if b.start_with?("\xEF\xBB\xBF".b)
      b.force_encoding(Encoding::UTF_8).scrub("�")
    end

    # a header value or request target as Node reads it (each byte one character, Latin-1)
    def self.latin1(s)
      return s.to_s unless s.is_a?(String)
      return s if s.encoding == Encoding::UTF_8 && s.valid_encoding? && s.ascii_only?
      s.b.force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8)
    end

    # any String into valid UTF-8 (text that is already valid UTF-8 stays; anything else is read as UTF-8 bytes)
    def self.to_u(s)
      return s if s.encoding == Encoding::UTF_8 && s.valid_encoding?
      if s.encoding == Encoding::UTF_8 || s.encoding == Encoding::BINARY || s.encoding == Encoding::US_ASCII
        return s.dup.force_encoding(Encoding::UTF_8).scrub("�")
      end
      s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: "�")
    end

    PCT_RUN = /(?:%[0-9A-Fa-f]{2})+/.freeze

    def self.lenient_decode(s)
      return s unless s.include?("%")
      s.gsub(PCT_RUN) { |m| utf8_text([m.delete("%")].pack("H*")) }
    end

    # ---- JSON.stringify (no spaces; JS key order and number format) ---------------------------------------------
    ARRAY_INDEX = /\A(?:0|[1-9][0-9]*)\z/.freeze
    JSON_ESC = /["\\\x00-\x1f]/.freeze
    JSON_SHORT = { '"' => '\\"', "\\" => "\\\\", "\b" => "\\b", "\f" => "\\f", "\n" => "\\n", "\r" => "\\r", "\t" => "\\t" }.freeze

    def self.js_string(s)
      '"' + to_u(s).gsub(JSON_ESC) { |m| JSON_SHORT[m] || format("\\u%04x", m.ord) } + '"'
    end

    FLOAT_PARTS = /\A(\d+)(?:\.(\d+))?(?:e([+-]?\d+))?\z/.freeze

    # Number.prototype.toString for a number (NaN and infinities are written null by JSON.stringify)
    def self.js_number(x)
      return "true" if x == true
      return "false" if x == false
      if x.is_a?(Integer)
        return x.to_s if x.abs <= 9_007_199_254_740_992
        x = x.to_f
      end
      x = x.to_f
      return "null" if x.nan? || x.infinite?
      return "0" if x.zero?
      sign = x < 0 ? "-" : ""
      m = FLOAT_PARTS.match(x.abs.to_s)
      return "null" unless m
      digits = m[1] + (m[2] || "")
      exp = (m[3] || "0").to_i - (m[2] || "").length
      stripped = digits.sub(/\A0+/, "")
      digits = stripped
      t = digits.sub(/0+\z/, "")
      exp += digits.length - t.length
      digits = t
      k = digits.length
      n = k + exp
      return sign + digits + "0" * (n - k) if k <= n && n <= 21
      return sign + digits[0, n] + "." + digits[n..-1] if n > 0 && n <= 21
      return sign + "0." + "0" * -n + digits if n > -6 && n <= 0
      e = n - 1
      sign + (k == 1 ? digits : digits[0] + "." + digits[1..-1]) + "e" + (e > 0 ? "+" : "-") + e.abs.to_s
    end

    def self.key_of(k)
      return to_u(k) if k.is_a?(String)
      return k.to_s if k.is_a?(Symbol)
      return "null" if k.nil?
      return js_number(k) if k.is_a?(Numeric) || k == true || k == false
      k.to_s
    end

    # JSON.stringify(v) for Hash, Array, String, numbers, booleans and nil. Raises on a cycle (as JS does).
    # Iterative: a body nested thousands deep is written out.
    def self.js_stringify(v)
      out = +""
      active = {}.compare_by_identity
      todo = [[0, v]] # [0, value]: write it; [1, text]: emit it; [2, obj]: leave that container
      until todo.empty?
        op, x = todo.pop
        if op == 1
          out << x
          next
        end
        if op == 2
          active.delete(x)
          next
        end
        case x
        when nil then out << "null"
        when true then out << "true"
        when false then out << "false"
        when String then out << js_string(x)
        when Symbol then out << js_string(x.to_s)
        when Numeric then out << js_number(x)
        when Hash, Array
          raise ArgumentError, "cycle" if active.key?(x)
          active[x] = true
          seq = []
          if x.is_a?(Hash)
            items = x.map { |k, val| [key_of(k), val] }
            idx = items.select { |k, _| ARRAY_INDEX.match?(k) && k.to_i < 4_294_967_295 }.sort_by { |k, _| k.to_i }
            rest = items.reject { |k, _| ARRAY_INDEX.match?(k) && k.to_i < 4_294_967_295 }
            seq << [1, "{"]
            (idx + rest).each_with_index do |(k, val), i|
              seq << [1, (i.zero? ? "" : ",") + js_string(k) + ":"]
              seq << [0, val]
            end
            seq << [1, "}"]
          else
            seq << [1, "["]
            x.each_with_index do |item, i|
              seq << [1, ","] unless i.zero?
              seq << [0, item]
            end
            seq << [1, "]"]
          end
          seq << [2, x]
          todo.concat(seq.reverse)
        else
          out << "null"
        end
      end
      out
    end

    # ---- JSON.parse, strictly as JavaScript reads it ------------------------------------------------------------
    # Ruby's JSON accepts /* comments */, unknown escapes and more; JS refuses them. The text is checked against the
    # JSON grammar first (iteratively), then parsed. json_value_end(t) is where the first value ends (nil: not JSON).
    JSON_STR = /\G"(?:[^"\\\x00-\x1f]|\\(?:["\\\/bfnrt]|u[0-9A-Fa-f]{4}))*"/n.freeze
    JSON_NUM = /\G-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/n.freeze
    JSON_LIT = /\G(?:true|false|null)/n.freeze

    def self.json_value_end(text)
      s = text.b
      n = s.bytesize
      i = 0
      stack = []
      state = :value
      loop do
        i += 1 while i < n && (c = s.getbyte(i)) && (c == 32 || c == 9 || c == 10 || c == 13)
        if state == :after
          return i if stack.empty?
          return nil if i >= n
          c = s.getbyte(i)
          if c == 44 # ,
            i += 1
            state = stack.last == :o ? :key : :value
          elsif (c == 93 && stack.last == :a) || (c == 125 && stack.last == :o)
            stack.pop
            i += 1
          else
            return nil
          end
          next
        end
        return nil if i >= n
        c = s.getbyte(i)
        if state == :value_or_close && c == 93
          stack.pop
          i += 1
          state = :after
          next
        end
        if state == :key_or_close && c == 125
          stack.pop
          i += 1
          state = :after
          next
        end
        state = :key if state == :key_or_close
        state = :value if state == :value_or_close
        if state == :key
          m = JSON_STR.match(s, i)
          return nil unless m
          i = m.end(0)
          i += 1 while i < n && (c = s.getbyte(i)) && (c == 32 || c == 9 || c == 10 || c == 13)
          return nil unless i < n && s.getbyte(i) == 58 # :
          i += 1
          state = :value
          next
        end
        case c
        when 123 # {
          stack << :o
          i += 1
          state = :key_or_close
        when 91 # [
          stack << :a
          i += 1
          state = :value_or_close
        when 34
          m = JSON_STR.match(s, i)
          return nil unless m
          i = m.end(0)
          state = :after
        else
          m = JSON_LIT.match(s, i) || JSON_NUM.match(s, i)
          return nil unless m && m.end(0) > i
          i = m.end(0)
          state = :after
        end
      end
    end

    LONE_ESCAPE = /\\u[dD][89a-fA-F]/.freeze

    # JSON nested deeper than this is read as text only (Ruby's JSON parser recurses on the C stack; a Puma thread's
    # stack is small). JS reads any depth; the raw-text views still see every byte.
    JSON_DEPTH = 1000

    # the options this json gem takes: duplicate keys must read as in JS (the last one wins; json 2.13+ warns and newer
    # versions may refuse without allow_duplicate_key). Probed once; JSON_OPTS_NOTE says what each refusal was.
    JSON_OPTS_NOTE = []
    JSON_OPTS = begin
      base = { max_nesting: JSON_DEPTH, allow_nan: false }
      [base.merge(allow_duplicate_key: true), base, { max_nesting: JSON_DEPTH }, {}].find do |o|
        JSON.parse('{"a":1,"b":[true],"a":[2]}', **o) == { "a" => [2], "b" => [true] }
      rescue StandardError => e
        JSON_OPTS_NOTE << "#{o.keys.join(',')}: #{e.class}: #{e.message[0, 120]}"
        false
      end || {}
    end.freeze

    def self.ruby_json(text)
      v = JSON.parse(text, **JSON_OPTS) # keywords: json 3 takes no options Hash
      LONE_ESCAPE.match?(text) ? deep_scrub(v) : v
    end

    # JSON.parse: raises ArgumentError where JS throws
    def self.js_json_parse(text)
      text = to_u(text)
      e = json_value_end(text)
      raise ArgumentError, "not JSON" unless e
      i = e
      raise ArgumentError, "not JSON" unless i == text.bytesize
      ruby_json(text)
    rescue JSON::ParserError, JSON::NestingError, EncodingError => err
      raise ArgumentError, "not JSON: #{err.class}"
    end

    # strings that hold an invalid sequence (a lone surrogate escape) become valid UTF-8, iteratively
    def self.deep_scrub(root)
      fix = ->(s) { s.is_a?(String) && !(s.valid_encoding? && s.encoding == Encoding::UTF_8) ? to_u(s) : s }
      return fix.call(root) unless root.is_a?(Hash) || root.is_a?(Array)
      stack = [root]
      until stack.empty?
        v = stack.pop
        if v.is_a?(Array)
          v.each_with_index do |x, i|
            v[i] = fix.call(x)
            stack << x if x.is_a?(Hash) || x.is_a?(Array)
          end
        elsif v.is_a?(Hash)
          pairs = v.map { |k, x| [fix.call(k), fix.call(x)] }
          v.clear
          pairs.each do |k, x|
            v[k] = x
            stack << x if x.is_a?(Hash) || x.is_a?(Array)
          end
        end
      end
      root
    end

    # ---- forgiving base64 (atob): the bytes as a Latin-1 string -------------------------------------------------
    B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".each_char.each_with_index.to_h.freeze

    def self.atob(s)
      s = s.gsub(/[\t\n\f\r ]/, "")
      if (s.length % 4).zero?
        if s.end_with?("==")
          s = s[0..-3]
        elsif s.end_with?("=")
          s = s[0..-2]
        end
      end
      raise ArgumentError, "bad base64" if s.length % 4 == 1
      out = []
      buf = 0
      bits = 0
      s.each_char do |ch|
        v = B64[ch]
        raise ArgumentError, "bad base64" if v.nil?
        buf = ((buf << 6) | v) & 0xFFFFFF
        bits += 6
        next unless bits >= 8
        bits -= 8
        out << ((buf >> bits) & 0xFF)
      end
      out.pack("C*").force_encoding(Encoding::ISO_8859_1).encode(Encoding::UTF_8)
    end

    # ---- IPv4 / IPv6 (rules.js parseV4, parseV6) ----------------------------------------------------------------
    HEX_PART = /\A0[xX][0-9a-fA-F]{0,8}\z/.freeze
    OCT_PART = /\A0[0-7]{1,11}\z/.freeze
    DEC_PART = /\A(?:0|[1-9][0-9]{0,9})\z/.freeze

    def self.parse_v4(s)
      s = s[0..-2] if s.end_with?(".")
      parts = jsplit(s, ".")
      return -1 if parts.empty? || parts.length > 4
      n = []
      parts.each do |p|
        if HEX_PART.match?(p)
          n << (p.length > 2 ? p[2..-1].to_i(16) : 0)
        elsif OCT_PART.match?(p)
          n << p.to_i(8)
        elsif DEC_PART.match?(p)
          n << p.to_i
        else
          return -1
        end
      end
      last = n.pop
      return -1 if n.any? { |x| x > 255 } || last >= 2**(8 * (4 - n.length))
      n.each_with_index.sum { |x, i| x * 2**(8 * (3 - i)) } + last
    end

    V4_TAIL = /:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z/.freeze
    GROUP = /\A[0-9a-fA-F]{1,4}\z/.freeze

    def self.parse_v6(s)
      s = s[1..-2] if s.start_with?("[") && s.end_with?("]") && s.length >= 2
      z = s.index("%")
      s = s[0, z] if z
      return nil if js_len(s) > 45 || !s.include?(":")
      d = V4_TAIL.match(s)
      if d
        o = d[1].split(".").map(&:to_i)
        return nil if o.any? { |x| x > 255 }
        s = s[0, d.begin(0) + 1] + ((o[0] << 8) | o[1]).to_s(16) + ":" + ((o[2] << 8) | o[3]).to_s(16)
      end
      halves = s.split("::", -1)
      halves = [""] if halves.empty?
      return nil if halves.length > 2
      head = halves[0].empty? ? [] : jsplit(halves[0], ":")
      rest = halves.length == 2 && !halves[1].empty? ? jsplit(halves[1], ":") : []
      return nil if halves.length == 2 && head.length + rest.length > 7
      groups = halves.length == 2 ? head + ["0"] * (8 - head.length - rest.length) + rest : head
      return nil if groups.length != 8 || groups.any? { |g| !GROUP.match?(g) }
      groups.map { |g| g.to_i(16) }
    end

    def self.cidr_v4(c)
      a, bits = c.split("/")
      size = 2**(32 - bits.to_i)
      base = parse_v4(a)
      ->(v) { v >= base && v < base + size }
    end

    METADATA_NAMES = C["metadataNames"].to_h { |x| [x, true] }.freeze
    METADATA_V4 = C["metadataV4"].map { |a| [parse_v4(a), true] }.to_h.freeze
    LINK_LOCAL_V4 = cidr_v4(C["linkLocalV4"])
    METADATA_V6 = parse_v6(C["metadataV6"])
    V6_NET = parse_v6(C["metadataV6Net"].split("/")[0])
    V6_NET_BITS = C["metadataV6Net"].split("/")[1].to_i

    def self.embedded_v4(g)
      zero = ->(a, b) { g[a...b].all?(&:zero?) }
      v4 = g[6] * 65_536 + g[7]
      return v4 if zero.call(0, 5) && g[5] == 0xFFFF
      return v4 if zero.call(0, 4) && g[4] == 0xFFFF && g[5].zero?
      return v4 if zero.call(0, 6)
      return v4 if g[0] == 0x64 && g[1] == 0xFF9B && zero.call(2, 6)
      -1
    end

    def self.in_v6_net(g)
      bit = 0
      while bit < V6_NET_BITS
        take = [16, V6_NET_BITS - bit].min
        i = bit / 16
        mask = (0xFFFF << (16 - take)) & 0xFFFF
        return false if (g[i] & mask) != (V6_NET[i] & mask)
        bit += 16
      end
      true
    end

    def self.v4_hit(v4)
      v4 >= 0 && (LINK_LOCAL_V4.call(v4) || METADATA_V4.key?(v4))
    end

    def self.host_hit(h)
      return true if METADATA_NAMES.key?(h)
      if h.start_with?("[")
        g = parse_v6(h)
        return false unless g
        return true if in_v6_net(g)
        return v4_hit(embedded_v4(g))
      end
      v4_hit(parse_v4(h))
    end

    HEXDASH = /\A[0-9a-f-]+\z/.freeze

    def self.embedded_hit(h)
      return false if h.empty? || h.start_with?("[")
      labels = jsplit(h, /[.-]/)
      run = 0
      labels.each_with_index do |lab, i|
        run = P["decOctet"].match?(lab) && lab.to_i <= 255 ? run + 1 : 0
        next unless run >= 4
        v4 = ((labels[i - 3].to_i * 256 + labels[i - 2].to_i) * 256 + labels[i - 1].to_i) * 256 + lab.to_i
        return true if v4_hit(v4)
      end
      jsplit(h, ".").each do |label|
        next if js_len(label) > 45 || (!label.include?("--") && jsplit(label, "-").length < 8)
        g = HEXDASH.match?(label) ? parse_v6(label.tr("-", ":")) : nil
        next unless g
        return true if in_v6_net(g)
        return true if v4_hit(embedded_v4(g))
      end
      false
    end

    LEAD_SEP = /\A[:.]+/.freeze
    PORT_END = /:[0-9]{1,5}\z/.freeze

    def self.bare_hit(u)
      return true if P["metadataNameText"].match?(u) || P["metadataLiteral"].match?(u)
      u.scan(P["ipToken"]) do
        t = Regexp.last_match(0)
        next unless t.match?(/[0-9]/)
        if t.start_with?("[")
          e = t.index("]")
          t = e && e > 0 ? t[1...e] : t[1..-1]
        end
        if t.count(":") >= 2
          g = parse_v6(t)
          next unless g
          return true if g == METADATA_V6
          v4 = embedded_v4(g)
          return true if v4 >= 0 && METADATA_V4.key?(v4)
          next
        end
        t = t.sub(LEAD_SEP, "").sub(PORT_END, "")
        next if t.include?(":") || (!t.include?(".") && t[0, 2].downcase != "0x")
        v4 = parse_v4(t)
        return true if v4 >= 0 && METADATA_V4.key?(v4)
      end
      false
    end

    # ---- the WHATWG URL host parser (new URL(...).hostname, or nil where it throws) ---------------------------------
    FORBIDDEN_DOMAIN = /[\x00-\x20#%\/:<>?@\[\\\]^|\x7f]/.freeze
    UTS46_DOTS = { "。" => ".", "．" => ".", "｡" => "." }.freeze
    IGNORED_CLASS = "[" + C["hostIgnored"].map { |a, b| format("\\u{%x}-\\u{%x}", a, b) }.join + "]"
    IGNORED_RE = Regexp.new(IGNORED_CLASS)
    BAD_CATEGORY = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zs}\p{Zl}\p{Zp}�]/.freeze

    # s without the hostIgnored code points (rules.js HOST_IGNORED_RE)
    def self.strip_host_ignored(s)
      s.ascii_only? ? s : s.gsub(IGNORED_RE, "")
    end

    # RFC 3492 (the Python "punycode" codec)
    def self.punycode(input)
      base = 36
      tmin = 1
      tmax = 26
      skew = 38
      damp = 700
      cps = input.codepoints
      out = cps.select { |r| r < 0x80 }.pack("C*")
      b = out.bytesize
      h = b
      out << "-" if b > 0
      n = 128
      delta = 0
      bias = 72
      digit = ->(d) { (d < 26 ? 97 + d : 48 + d - 26).chr }
      adapt = lambda do |dl, num, first|
        dl = first ? dl / damp : dl / 2
        dl += dl / num
        k = 0
        while dl > ((base - tmin) * tmax) / 2
          dl /= base - tmin
          k += base
        end
        k + (base - tmin + 1) * dl / (dl + skew)
      end
      while h < cps.length
        m = cps.select { |r| r >= n }.min
        delta += (m - n) * (h + 1)
        n = m
        cps.each do |r|
          delta += 1 if r < n
          next unless r == n
          q = delta
          k = base
          loop do
            t = k <= bias ? tmin : (k >= bias + tmax ? tmax : k - bias)
            break if q < t
            out << digit.call(t + (q - t) % (base - t))
            q = (q - t) / (base - t)
            k += base
          end
          out << digit.call(q)
          bias = adapt.call(delta, h + 1, h == b)
          delta = 0
          h += 1
        end
        delta += 1
        n += 1
      end
      out
    end

    def self.domain_to_ascii(domain)
      s = strip_host_ignored(domain)
      s = s.unicode_normalize(:nfkc)
      s = s.downcase.unicode_normalize(:nfkc)
      s = s.gsub(/[。．｡]/, UTS46_DOTS)
      out = []
      jsplit(s, ".").each do |label|
        if label.ascii_only?
          out << label # an xn-- label passes as is (Node's URL parser does not decode it to check)
          next
        end
        return nil if label.each_char.any? { |ch| ch.ord > 0x7F && BAD_CATEGORY.match?(ch) }
        return nil if /\A\p{M}/.match?(label)
        out << "xn--" + punycode(label)
      end
      out.join(".")
    rescue ArgumentError, EncodingError
      nil
    end

    def self.ends_in_number(s)
      parts = jsplit(s, ".")
      if parts[-1] == ""
        return false if parts.length == 1
        parts.pop
      end
      last = parts[-1]
      return true if !last.empty? && last.match?(/\A[0-9]+\z/)
      %w[0x 0X].include?(last[0, 2]) && last[2..-1].match?(/\A[0-9a-fA-F]*\z/)
    end

    def self.whatwg_v4(s)
      parts = jsplit(s, ".")
      parts.pop if parts[-1] == "" && parts.length > 1
      return nil if parts.length > 4
      nums = []
      parts.each do |p|
        return nil if p.empty?
        r = 10
        if p.length >= 2 && %w[0x 0X].include?(p[0, 2])
          p = p[2..-1]
          r = 16
        elsif p.length >= 2 && p[0] == "0"
          p = p[1..-1]
          r = 8
        end
        if p.empty?
          nums << 0
          next
        end
        ok = case r
             when 16 then p.match?(/\A[0-9a-fA-F]+\z/)
             when 8 then p.match?(/\A[0-7]+\z/)
             else p.match?(/\A[0-9]+\z/)
             end
        return nil unless ok
        nums << p.to_i(r)
      end
      return nil if nums[0..-2].any? { |x| x > 255 } || nums[-1] >= 256**(5 - nums.length)
      nums[0..-2].each_with_index.sum { |x, i| x * 256**(3 - i) } + nums[-1]
    end

    HEXD = "0123456789abcdefABCDEF"

    def self.whatwg_v6(s)
      a = [0] * 8
      piece = 0
      compress = nil
      i = 0
      n = s.length
      if i < n && s[i] == ":"
        return nil if s[i + 1] != ":"
        i += 2
        piece += 1
        compress = piece
      end
      while i < n
        return nil if piece == 8
        if s[i] == ":"
          return nil unless compress.nil?
          i += 1
          piece += 1
          compress = piece
          next
        end
        value = 0
        length = 0
        while length < 4 && i < n && HEXD.include?(s[i])
          value = value * 16 + s[i].to_i(16)
          i += 1
          length += 1
        end
        if i < n && s[i] == "."
          return nil if length.zero?
          i -= length
          return nil if piece > 6
          seen = 0
          while i < n
            v4 = nil
            if seen > 0
              return nil unless s[i] == "." && seen < 4
              i += 1
            end
            return nil if i >= n || !("0".."9").cover?(s[i])
            while i < n && ("0".."9").cover?(s[i])
              num = s[i].to_i
              if v4.nil?
                v4 = num
              elsif v4.zero?
                return nil
              else
                v4 = v4 * 10 + num
              end
              return nil if v4 > 255
              i += 1
            end
            a[piece] = a[piece] * 0x100 + v4
            seen += 1
            piece += 1 if seen == 2 || seen == 4
          end
          return nil if seen != 4
          break
        elsif i < n && s[i] == ":"
          i += 1
          return nil if i >= n
        elsif i < n
          return nil
        end
        a[piece] = value
        piece += 1
      end
      if !compress.nil?
        swaps = piece - compress
        piece = 7
        while piece != 0 && swaps > 0
          a[piece], a[compress + swaps - 1] = a[compress + swaps - 1], a[piece]
          piece -= 1
          swaps -= 1
        end
      elsif piece != 8
        return nil
      end
      a
    end

    def self.serialize_v6(a)
      best = nil
      best_len = 1
      cur = nil
      cur_len = 0
      (a + [1]).each_with_index do |x, i|
        if i < 8 && x.zero?
          if cur.nil?
            cur = i
            cur_len = 0
          end
          cur_len += 1
        else
          if !cur.nil? && cur_len > best_len
            best = cur
            best_len = cur_len
          end
          cur = nil
        end
      end
      out = +""
      i = 0
      while i < 8
        if i == best
          out << (i.zero? ? "::" : ":")
          i += best_len
          next
        end
        out << a[i].to_s(16) << (i < 7 ? ":" : "")
        i += 1
      end
      "[" + out + "]"
    end

    def self.percent_decode_utf8(s)
      b = s.b
      out = +"".b
      i = 0
      n = b.bytesize
      while i < n
        c = b.getbyte(i)
        if c == 0x25 && i + 2 < n && b[i + 1, 2].match?(/\A[0-9a-fA-F]{2}\z/n)
          out << b[i + 1, 2].to_i(16).chr
          i += 3
        else
          out << c.chr
          i += 1
        end
      end
      out.force_encoding(Encoding::UTF_8).scrub("�")
    end

    # the host part of an authority (no user-info, no port) as WHATWG serializes it, or nil (failure)
    def self.whatwg_host(host)
      if host.start_with?("[")
        return nil unless host.end_with?("]") && host.length >= 2
        a = whatwg_v6(host[1..-2])
        return a.nil? ? nil : serialize_v6(a)
      end
      return nil if host.empty?
      ascii = domain_to_ascii(percent_decode_utf8(host))
      return nil if ascii.nil? || ascii.empty?
      return nil if FORBIDDEN_DOMAIN.match?(ascii)
      if ends_in_number(ascii)
        v = whatwg_v4(ascii)
        return nil if v.nil?
        return [24, 16, 8, 0].map { |sh| (v >> sh) & 255 }.join(".")
      end
      ascii
    end

    # new URL("http://" + authority + "/").hostname, or nil where it throws
    def self.whatwg_authority_host(authority)
      at = authority.rindex("@")
      if at
        rest = authority[(at + 1)..-1]
        return nil if rest.empty?
      else
        rest = authority
      end
      inside = false
      cut = rest.length
      rest.each_char.with_index do |ch, i|
        if ch == "["
          inside = true
        elsif ch == "]"
          inside = false
        elsif ch == ":" && !inside
          cut = i
          break
        end
      end
      host = rest[0, cut]
      port = cut < rest.length ? rest[(cut + 1)..-1] : ""
      return nil if host.empty?
      return nil if !port.empty? && (!port.match?(/\A[0-9]+\z/) || port.to_i > 65_535)
      whatwg_host(host)
    end

    # ---- absolute URLs in info["url"]: what new URL(raw).pathname + .search give ------------------------------------
    PATH_SET = ' "#<>?`{}'
    QUERY_SET = " \"#<>'"

    def self.pct_encode(s, extra)
      out = +""
      s.each_char do |ch|
        o = ch.ord
        if o < 0x20 || o > 0x7E || extra.include?(ch)
          ch.b.each_byte { |x| out << format("%%%02X", x) }
        else
          out << ch
        end
      end
      out
    end

    SINGLE_DOT = [".", "%2e"].freeze
    DOUBLE_DOT = ["..", ".%2e", "%2e.", "%2e%2e"].freeze
    ABSOLUTE = /\A[hH][tT][tT][pP][sS]?:\/\//.freeze

    def self.absolute_target?(raw)
      raw.is_a?(String) && ABSOLUTE.match?(raw)
    end

    # rules.js absolutePathSearch: pathname + search of an absolute-form target; when the WHATWG parser rejects the
    # host, the text after the authority (what the app routes by), never "/"
    def self.absolute_path_search(raw)
      r = whatwg_path_search(raw)
      return r if r
      rest = raw.sub(/\A[hH][tT][tT][pP][sS]?:\/+/, "")
      i = rest.index(/[\/?#\\]/)
      return "/" unless i
      "?#".include?(rest[i]) ? "/" + rest[i..-1] : rest[i..-1]
    end

    # pathname + search of an http(s) URL; nil where new URL(raw) throws
    def self.whatwg_path_search(raw)
      s = raw.gsub(/\A[\x00-\x20]+|[\x00-\x20]+\z/, "").gsub(/[\t\n\r]/, "")
      m = /\A[hH][tT][tT][pP][sS]?:/.match(s)
      return nil unless m
      s = s[m.end(0)..-1]
      i = 0
      i += 1 while i < s.length && "/\\".include?(s[i])
      s = s[i..-1]
      e = s.index(/[\/\\?#]/) || s.length
      return nil if whatwg_authority_host(s[0, e]).nil?
      s = s[e..-1]
      h = s.index("#")
      s = s[0, h] if h
      q = s.index("?")
      path_str, query = q ? [s[0, q], s[(q + 1)..-1]] : [s, nil]
      path_str = path_str[1..-1] if path_str.start_with?("/", "\\")
      pieces = jsplit(path_str, /[\/\\]/)
      path = []
      pieces.each_with_index do |piece, k|
        last = k == pieces.length - 1
        low = piece.downcase
        if DOUBLE_DOT.include?(low)
          path.pop unless path.empty?
          path << "" if last
        elsif SINGLE_DOT.include?(low)
          path << "" if last
        else
          path << pct_encode(piece, PATH_SET)
        end
      end
      search = query && !query.empty? ? "?" + pct_encode(query, QUERY_SET) : ""
      "/" + path.join("/") + search
    end

    # ---- the SSRF rule (rules.js ssrfUnits, ssrfHit) ----------------------------------------------------------------
    MARK = "￿"
    QUOTE = "￾"
    ESC_CHAR = { '"' => QUOTE, "\\" => "\\", "/" => "/", "b" => "\b", "f" => "\f", "n" => "\n", "r" => "\r", "t" => "\t" }.freeze

    def self.unescape_match(m)
      if m[1]
        cp = m[1].to_i(16)
        return "�" if cp >= 0xD800 && cp <= 0xDFFF
        x = [cp].pack("U")
        return x == '"' ? QUOTE : x
      end
      return ESC_CHAR[m[2]] if m[2]
      MARK
    end

    def self.walk_strings(root, units)
      seen = {}.compare_by_identity
      stack = [root]
      until stack.empty?
        v = stack.pop
        case v
        when String then units << to_u(v)
        when Symbol then units << v.to_s
        when Array
          next if seen.key?(v)
          seen[v] = true
          stack.concat(v.reverse)
        when Hash
          next if seen.key?(v)
          seen[v] = true
          v.each do |k, x|
            units << key_of(k)
            stack << x
          end
        end
      end
    end

    NOT_PARSED = Object.new.freeze

    def self.ssrf_units(c)
      units = [c.path]
      c.params.each do |k, v|
        units << k
        units << v unless v.nil?
      end
      if c.body_obj.is_a?(Hash) || c.body_obj.is_a?(Array)
        walk_strings(c.body_obj, units)
        return units
      end
      return units if c.body.empty?
      doc = begin
        js_json_parse(c.body)
      rescue ArgumentError
        NOT_PARSED
      end
      unless doc.equal?(NOT_PARSED)
        walk_strings(doc, units)
        return units
      end
      t = c.body.gsub(P["jsonEscape"]) { unescape_match(Regexp.last_match) }
      jsplit(t, '"').each do |raw|
        piece = raw.include?(QUOTE) ? raw.tr(QUOTE, '"') : raw
        units << piece
        units << lenient_decode(piece) if piece.include?("%")
        next unless piece.include?("&")
        jsplit(piece, "&").each do |part|
          units << part
          units << lenient_decode(part) if part.include?("%")
        end
      end
      units
    end

    WS_SPLIT = Regexp.new(WS_CLASS + "+")

    def self.mark_in_url(u)
      jsplit(u, WS_SPLIT).each do |run|
        m = run.rindex(MARK)
        return true if m && m > 0 && P["urlStart"].match?(run[0, m])
      end
      false
    end

    def self.ssrf_hit(c)
      parses = 0
      ssrf_units(c).each do |raw|
        return true if bare_hit(raw)
        next if js_len(raw) < 3 || (!raw.include?(":") && !raw.include?("/") && !raw.include?("\\"))
        u = raw.gsub(/[\t\n\r]/, "")
        return true if u.include?(MARK) && mark_in_url(u)
        pos = 0
        while (m = P["urlStart"].match(u, pos))
          frm = m.end(0)
          pos = frm > m.begin(0) ? frm : frm + 1
          if "/\\".include?(m[0][-1])
            e = P["authorityEnd"].match(u, frm)
            to = e ? e.begin(0) : u.length
          else
            e = P["slashlessEnd"].match(u, frm)
            to = e ? e.begin(0) : u.length
            return true if js_len(u[frm...to]) > C["slashlessMax"]
          end
          authority = strip_host_ignored(u[frm...to])
          host = authority[((authority.rindex("@") || -1) + 1)..-1]
          next unless P["hostParseHint"].match?(host) || P["nonAscii"].match?(host)
          parses += 1
          return true if parses > C["urlParseMax"]
          h = whatwg_authority_host(authority)
          if h.nil?
            return true if !host.start_with?("[") && embedded_hit(host.sub(P["portTail"], "").downcase)
            next
          end
          h = h.downcase
          h = h[0..-2] if h.end_with?(".")
          return true if host_hit(h) || embedded_hit(h)
        end
      end
      false
    end

    # ---- the secret-file, traversal and XSS rules -------------------------------------------------------------------
    DOT_SEGMENT_OK = C["dotSegmentOk"].to_h { |x| [x, true] }.freeze
    SEP = /[\/\\]/.freeze

    def self.secret_path(p)
      twice = lenient_decode(p)
      (twice == p ? [p] : [p, twice]).each do |v|
        jsplit(v, SEP).each do |seg|
          return true if seg.start_with?(".") && !DOT_SEGMENT_OK.key?(seg.downcase)
          return true if P["keyFile"].match?(seg)
        end
      end
      false
    end

    def self.travel_view(v)
      segs = jsplit(lenient_decode(v).tr("\\", "/"), "/")
      segs.each_with_index.select { |x, i| (x != "" && x != ".") || i.zero? }.map(&:first).join("/")
    end

    def self.alpha_byte?(b, i)
      c = b.getbyte(i)
      !c.nil? && ((c >= 65 && c <= 90) || (c >= 97 && c <= 122))
    end

    SPACE_B = [32, 9, 10, 12, 13].freeze

    # the one-pass tag tokenizer of rules.js (HTML spec tag states). Walks bytes: every state treats a non-ASCII byte
    # like any other character, and the handler pattern is tried only at an ASCII 'o' (a character boundary).
    def self.event_handler?(s)
      b = s.b
      ss = nil
      st = 0 # 0 TEXT, 1 TAG_NAME, 2 BEFORE_NAME, 3 NAME, 4 AFTER_NAME, 5 BEFORE_VALUE, 6 DQ, 7 SQ, 8 UNQUOTED, 9 AFTER_QUOTED, 10 SELF_CLOSING
      i = 0
      n = b.bytesize
      try_handler = lambda do |at|
        c = b.getbyte(at)
        return false unless c == 111 || c == 79
        ss ||= StringScanner.new(s)
        ss.pos = at
        !ss.match?(P["handler"]).nil?
      end
      while i < n
        ch = b.getbyte(i)
        case st
        when 0
          if ch == 60 && alpha_byte?(b, i + 1)
            st = 1
            i += 2
            next
          end
        when 1
          if SPACE_B.include?(ch) then st = 2
          elsif ch == 47 then st = 10
          elsif ch == 62 then st = 0
          end
        when 2
          if SPACE_B.include?(ch)
            nil
          elsif ch == 47 || ch == 62
            st = 4
            next
          else
            return true if try_handler.call(i)
            st = 3
          end
        when 3
          if SPACE_B.include?(ch) || ch == 47 || ch == 62
            st = 4
            next
          end
          st = 5 if ch == 61
        when 4
          if SPACE_B.include?(ch)
            nil
          elsif ch == 47 then st = 10
          elsif ch == 61 then st = 5
          elsif ch == 62 then st = 0
          else
            return true if try_handler.call(i)
            st = 3
          end
        when 5
          unless SPACE_B.include?(ch)
            st = ch == 34 ? 6 : ch == 39 ? 7 : ch == 62 ? 0 : 8
          end
        when 6
          st = 9 if ch == 34
        when 7
          st = 9 if ch == 39
        when 8
          if SPACE_B.include?(ch) then st = 2
          elsif ch == 62 then st = 0
          end
        when 9
          if SPACE_B.include?(ch) then st = 2
          elsif ch == 47 then st = 10
          elsif ch == 62 then st = 0
          else
            st = 2
            next
          end
        else
          if ch == 62
            st = 0
          else
            st = 2
            next
          end
        end
        i += 1
      end
      false
    end

    def self.handler_backstop(s)
      b = s.b
      i = b.index("<")
      while i
        unless alpha_byte?(b, i + 1)
          i = b.index("<", i + 1)
          next
        end
        e = b.index(">", i)
        piece = s.byteslice(i, (e || b.bytesize) - i)
        return true if P["backstop"].match?(piece)
        return false unless e
        i = b.index("<", e + 1)
      end
      false
    end

    def self.xss_unit(s)
      s.include?("<") && (event_handler?(s) || handler_backstop(s))
    end

    JWT_RUN = /\G[+\-\/0-9=A-Z_a-z]*/.freeze

    def self.jwt_alg_none(c)
      a = c.header("authorization")
      p = P["bearerPrefix"].match(a)
      return false unless p
      start = p.end(0)
      seg = JWT_RUN.match(a, start)[0]
      seg = seg[0, C["jwtHeaderMax"] + 1] if seg.length > C["jwtHeaderMax"] + 1
      return true if p[0].length - 6 + seg.length > C["jwtHeaderMax"]
      m1 = seg.delete("=")
      nxt = start + seg.length
      return false if m1.length < 2 || nxt >= a.length || a[nxt] != "."
      text = begin
        atob(m1.tr("-_", "+/") + "==="[((m1.length + 3) % 4)..-1].to_s)
      rescue ArgumentError
        return false
      end
      return true if P["jwtAlgNone"].match?(text)
      h = begin
        js_json_parse(text)
      rescue ArgumentError
        return false
      end
      h.is_a?(Hash) && h["alg"].is_a?(String) && h["alg"].downcase == "none"
    end

    WORD_CHAR = /[0-9A-Za-z_]/.freeze

    # sqliTautology through its RE2 route: re2Portable anchored at EVERY ' of the text; a hit when group 1 == group 3,
    # group 5 equals group 2 ignoring ASCII case, and the character after group 5 is not a word character.
    def self.sqli_tautology(s)
      i = s.index("'")
      while i
        m = P["sqliTautology"].match(s, i)
        if m && m[1].to_s == m[3].to_s && m[5].casecmp(m[2]).zero? && m[5].ascii_only? && m[2].ascii_only?
          e = m.end(0)
          return true if e >= s.length || !WORD_CHAR.match?(s[e])
        end
        i = s.index("'", i + 1)
      end
      false
    end

    def self.pq(c)
      c.path + " " + c.query
    end

    TESTS = {
      "probe.secret-file" => ->(c) { secret_path(c.path) },
      "sqli.tautology" => ->(c) { sqli_tautology(pq(c)) },
      "sqli.union-select" => ->(c) { P["sqliUnionSelect"].match?(pq(c)) },
      "sqli.stacked-query" => ->(c) { P["sqliStackedQuery"].match?(pq(c)) },
      "sqli.time-delay" => ->(c) { P["sqliTimeDelay"].match?(pq(c)) },
      "traversal.parent-dir" => lambda { |c|
        ([c.path] + c.params.map { |k, v| v.nil? ? k : v }).any? { |v| P["traversal"].match?(travel_view(v)) }
      },
      "ssrf.metadata-host" => ->(c) { bare_hit(pq(c) + " " + c.body) || ssrf_hit(c) },
      "xss.script-tag" => lambda { |c|
        P["xssScriptOrJsUrl"].match?(c.query) || c.parts.any? { |x| xss_unit(x) } ||
          c.params.any? { |k, v| xss_unit(k) || (!v.nil? && xss_unit(v)) }
      },
      "authz.jwt-alg-none" => ->(c) { jwt_alg_none(c) },
      "encoding.overlong" => ->(c) { c.malformed },
      "money.negative-amount" => ->(c) { P["moneyNegativeBody"].match?(c.body) || P["moneyNegativeQuery"].match?(c.query) },
      "probe.scanner-ua" => ->(c) { P["scannerUa"].match?(c.header("user-agent")) }
    }.freeze

    Rule = Struct.new(:id, :family, :title, :test) do
      def match?(ctx)
        test.call(ctx)
      end
    end

    missing = SPEC["rules"].map { |r| r["id"] }.reject { |id| TESTS.key?(id) }
    raise "xdefend: rules.json names rules this version does not implement: #{missing.join(', ')}" unless missing.empty?

    RULES = SPEC["rules"].sort_by { |r| r["order"] }.map { |r| Rule.new(r["id"], r["family"], r["title"], TESTS[r["id"]]).freeze }.freeze

    # ---- the request context ----------------------------------------------------------------------------------------
    def self.opt(h, k)
      return nil unless h.respond_to?(:key?)
      return h[k] if h.key?(k)
      h[k.to_sym]
    end

    # headers[name] or headers[name.downcase]; an Array's first value; "" when missing (rules.js headerOf)
    def self.header_of(headers, name)
      return "" unless headers.respond_to?(:[])
      v = begin
        x = headers[name]
        x.nil? ? headers[name.downcase] : x
      rescue StandardError
        nil
      end
      v = v.first if v.is_a?(Array)
      return "" if v.nil?
      return to_u(v) if v.is_a?(String)
      return js_number(v) if v.is_a?(Numeric)
      v.to_s
    end

    Context = Struct.new(:method, :path, :query, :params, :parts, :malformed, :headers, :body, :body_obj) do
      def header(name)
        Rules.header_of(headers, name)
      end
    end

    def self.num(v)
      return Float::NAN if v.nil?
      return (v ? 1.0 : 0.0) if v == true || v == false
      Float(v)
    rescue ArgumentError, TypeError
      Float::NAN
    end

    # the context the rules read (rules.js requestContext). info: {"method", "url", "headers", "body"?}. whole: the body
    # is one of an adapter's views, already bounded by max_read, read whole (never cut at max_body). Never raises on
    # ordinary input.
    def self.request_context(info, inspect_body: false, max_body: nil, whole: false)
      mb = num(max_body)
      mb = C["maxBodyDefault"] if mb.nan? || mb.zero?
      max_body = [0, [mb, C["maxBodyCap"]].min].max.to_i
      url = opt(info, "url")
      raw = if url.is_a?(String) && !url.empty? then to_u(url)
            elsif url.nil? || url == false || url == "" || url == 0 then "/"
            else url.to_s
            end
      raw = absolute_path_search(raw) if absolute_target?(raw)
      h = raw.index("#")
      raw = raw[0, h] if h
      q = raw.index("?")
      raw_path = js_slice(q ? raw[0, q] : raw, C["pathMax"])
      raw_query = js_slice(q ? raw[(q + 1)..-1] : "", C["queryMax"])
      body = ""
      body_obj = nil
      b = opt(info, "body")
      if inspect_body && !b.nil?
        if b.is_a?(String)
          b = to_u(b)
          body = whole ? b : js_slice(b, max_body)
        elsif b.is_a?(Hash) || b.is_a?(Array)
          body_obj = b
          body = begin
            whole ? js_stringify(b) : js_slice(js_stringify(b), max_body)
          rescue ArgumentError
            ""
          end
        end
      end
      dec = ->(x) { lenient_decode(x.tr("+", " ")) }
      raw_parts = raw_query.empty? ? [] : raw_query.split("&", -1)
      params = raw_parts.map do |pt|
        i = pt.index("=")
        i.nil? ? [dec.call(pt), nil] : [dec.call(pt[0, i]), dec.call(pt[(i + 1)..-1])]
      end
      m = opt(info, "method")
      path = lenient_decode(raw_path)
      Context.new(
        m.is_a?(String) && !m.empty? ? to_u(m).upcase : "GET",
        path.empty? ? "/" : path,
        params.map { |k, v| v.nil? ? k : "#{k}=#{v}" }.join("&"),
        params,
        raw_parts.select { |pt| pt.include?("=") }.map { |pt| dec.call(pt) },
        P["overlong"].match?(raw_path) || P["overlong"].match?(raw_query),
        opt(info, "headers"),
        body,
        body_obj
      )
    end

    # the first rule the request matches, or nil
    def self.match_rules(ctx, rules = nil)
      (rules || RULES).find { |r| r.test.call(ctx) }
    end
  end
end
