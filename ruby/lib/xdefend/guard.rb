# frozen_string_literal: true

# The XDefend in-app guard, ported from guard.js: local-only (no reporter, no console, no network code).
#
# Every request is checked in your own process against the rules (rules.rb). One guard is safe to share between
# threads (Puma): its tables sit behind one lock, held only for the table work, never while a rule runs. In observe
# mode (the default) a match lets the request through and records the rule; in block mode it is answered 403, a source
# that keeps matching gets 429 for a while, and a source that touched one of your decoys gets 403 for block_seconds.
# Any error inside the guard lets the request through (fail open; on_error is told), except a rule that runs past its
# regex timeout on request input: that request is answered as body.uninspectable (403 in block mode), never passed
# silently. Nothing ever leaves the process.

require "monitor"
require_relative "rules"

module XDefend
  # the body marker for bytes the guard cannot read the way the app would (decide answers it as body.uninspectable)
  UNINSPECTABLE = Object.new
  def UNINSPECTABLE.inspect
    "XDefend::UNINSPECTABLE"
  end
  UNINSPECTABLE.freeze

  SyntheticRule = Struct.new(:id, :family, :title)
  UNINSPECTABLE_ID = "body.uninspectable"
  TOO_LARGE_ID = "body.too-large"
  ENCODING_ID = "body.encoding"
  UNSCANNED_ID = "body.unscanned"
  UNINSPECTABLE_RULE = SyntheticRule.new(UNINSPECTABLE_ID, "evasion",
                                         "a body (or a request part) the guard cannot read the way the app would").freeze
  TOO_LARGE_RULE = SyntheticRule.new(TOO_LARGE_ID, "evasion", "a body past max_read: the rules would never see the rest (413 in block mode)").freeze
  ENCODING_RULE = SyntheticRule.new(ENCODING_ID, "evasion", "a Content-Encoding the guard cannot undo (only gzip, x-gzip, deflate): 415 in block mode").freeze
  UNSCANNED_RULE = SyntheticRule.new(UNSCANNED_ID, "evasion",
                                     "a multipart part the guard could not fully inspect (opaque binary): only with strict_uploads on (403 in block mode)").freeze
  UNREAD_RESPONSES = { TOO_LARGE_ID => { "status" => 413, "text" => "Payload Too Large" },
                       ENCODING_ID => { "status" => 415, "text" => "Unsupported Media Type" },
                       UNSCANNED_ID => { "status" => 403, "text" => "Forbidden" } }.freeze
  MAX_READ_LIMIT = 64 * 1024 * 1024
  MAX_UPLOAD = 25 * 1024 * 1024

  G = Rules::SPEC["guard"]
  R = G["responses"]
  HINT = Rules::SPEC["hint"]

  IP_RE = /\A[0-9a-fA-F:.]{2,45}\z/.freeze
  V4_RE = /\A[0-9]{1,3}(?:\.[0-9]{1,3}){3}\z/.freeze
  MAPPED_RE = /\A::ffff:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z/.freeze
  TAIL_RE = /:([0-9]{1,3}(?:\.[0-9]{1,3}){3})\z/.freeze
  HEXG_RE = /\A[0-9a-f]{1,4}\z/.freeze

  def self.v4_keys(s)
    o = s.split(".")
    [s, "#{o[0]}.#{o[1]}.#{o[2]}.0/24", "#{o[0]}.#{o[1]}.0.0/16"]
  end

  # the source key and its two networks: IPv4 /32, /24, /16; IPv6 /64, /48, /32 (IPv4-mapped IPv6 as IPv4)
  def self.source_keys(ip)
    return nil unless ip.is_a?(String) && IP_RE.match?(ip)
    s = ip.downcase
    return (V4_RE.match?(s) ? v4_keys(s) : nil) unless s.include?(":")
    m = MAPPED_RE.match(s)
    return v4_keys(m[1]) if m
    v = s
    t = TAIL_RE.match(v)
    if t
      o = t[1].split(".").map(&:to_i)
      v = v[0, t.begin(0) + 1] + ((o[0] << 8) | o[1]).to_s(16) + ":" + ((o[2] << 8) | o[3]).to_s(16)
    end
    halves = v.split("::", -1)
    halves = [""] if halves.empty?
    return nil if halves.length > 2
    head = halves[0].empty? ? [] : halves[0].split(":", -1)
    rest = halves.length == 2 && !halves[1].empty? ? halves[1].split(":", -1) : []
    groups = halves.length == 2 ? head + ["0"] * [0, 8 - head.length - rest.length].max + rest : head
    return nil if groups.length != 8 || groups.any? { |g| !HEXG_RE.match?(g) }
    if groups[0, 6].each_with_index.all? { |g, i| i < 5 ? g.match?(/\A0+\z/) : g == "ffff" }
      a = groups[6].to_i(16)
      b = groups[7].to_i(16)
      return v4_keys("#{a >> 8}.#{a & 255}.#{b >> 8}.#{b & 255}")
    end
    g = groups.map { |x| x.to_i(16).to_s(16) }
    ["#{g[0, 4].join(':')}::/64", "#{g[0, 3].join(':')}::/48", "#{g[0, 2].join(':')}::/32"]
  end

  def self.source_key(ip)
    k = source_keys(ip)
    k && k[0]
  end

  JS_WS = Rules::WS_EDGE
  RADIX = { "0x" => 16, "0o" => 8, "0b" => 2 }.freeze

  # JavaScript Number(v) for the option values a caller can pass (nil = an absent option = NaN, as undefined)
  def self.js_number_of(v)
    return Float::NAN if v.nil?
    return (v ? 1.0 : 0.0) if v == true || v == false
    if v.is_a?(String)
      t = v.gsub(JS_WS, "")
      return 0.0 if t.empty?
      r = RADIX[t[0, 2].downcase]
      if r
        digits = t[2..-1]
        ok = case r
             when 16 then digits.match?(/\A[0-9a-fA-F]+\z/)
             when 8 then digits.match?(/\A[0-7]+\z/)
             else digits.match?(/\A[01]+\z/)
             end
        return ok ? digits.to_i(r).to_f : Float::NAN
      end
      return Float::INFINITY if ["Infinity", "+Infinity"].include?(t)
      return -Float::INFINITY if t == "-Infinity"
      return Float::NAN unless t.match?(/\A[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?\z/)
      return Float(t)
    end
    return v.to_f if v.is_a?(Numeric)
    Float::NAN
  rescue ArgumentError, TypeError, FloatDomainError
    Float::NAN
  end

  # guard.js clamp(v, default, min, max): Number(v), the default when not finite, else clamped
  def self.clamp(v, spec)
    n = js_number_of(v)
    return spec["default"] unless n.finite?
    [spec["min"], [n, spec["max"]].min].max
  end

  @hinted = false
  class << self
    attr_accessor :hinted
  end

  def self.hint_once(rule_id, action)
    return if @hinted
    @hinted = true
    rid = rule_id.to_s.gsub(/[^\w.:-]/, "")[0, 64]
    what = (action == "blocked" ? HINT["blocked"] : HINT["observed"]).sub("{id}", rid)
    warn HINT["line"].sub("{what}", what).sub("{off}", "hints: false")
  rescue StandardError
    nil # fail open: a broken stderr never touches the request
  end

  # a tiny binary min-heap of [until, key]
  class MinHeap
    def initialize
      @a = []
    end

    def size
      @a.size
    end

    def first
      @a[0]
    end

    def push(x)
      @a << x
      i = @a.size - 1
      while i > 0
        p = (i - 1) / 2
        break if (@a[p] <=> x) <= 0
        @a[i] = @a[p]
        i = p
      end
      @a[i] = x
    end

    def pop
      top = @a[0]
      last = @a.pop
      return top if @a.empty?
      i = 0
      n = @a.size
      loop do
        l = 2 * i + 1
        break if l >= n
        c = l + 1 < n && (@a[l + 1] <=> @a[l]) < 0 ? l + 1 : l
        break if (@a[c] <=> last) >= 0
        @a[i] = @a[c]
        i = c
      end
      @a[i] = last
      top
    end

    def rebuild(items)
      @a = []
      items.each { |x| push(x) }
    end
  end

  OPTION_NAMES = {
    "mode" => :mode, "allow_block" => :allow_block, "allowBlock" => :allow_block, "disable" => :disable, "rules" => :rules,
    "decoys" => :decoys, "block_seconds" => :block_seconds, "blockSeconds" => :block_seconds, "rate_limit" => :rate_limit,
    "rateLimit" => :rate_limit, "inspect_body" => :inspect_body, "inspectBody" => :inspect_body, "max_body" => :max_body,
    "maxBody" => :max_body, "max_read" => :max_read, "maxRead" => :max_read, "max_upload" => :max_upload,
    "maxUpload" => :max_upload, "ip_of" => :ip_of, "ipOf" => :ip_of, "proxy_hops" => :proxy_hops, "proxyHops" => :proxy_hops,
    "max_sources" => :max_sources, "maxSources" => :max_sources, "strict_uploads" => :strict_uploads,
    "strictUploads" => :strict_uploads, "hints" => :hints, "now" => :now, "on_error" => :on_error,
    "onError" => :on_error
  }.freeze
  CONSOLE_OPTIONS = %w[console_url consoleUrl org_id orgId trip_key tripKey fetch reporter trap].freeze

  # XDefend.create(...) returns one. decide(info) -> {"respond" => nil | {"status", "text", "headers"?}, "rule" => id | nil}
  class Guard
    attr_reader :proxy_hops, :max_read, :max_upload, :rules

    def initialize(**given)
      o = {}
      given.each do |k, v|
        k = k.to_s
        raise ArgumentError, "xdefend: #{k}: the Ruby guard is local-only (no console reporter yet); leave it out" if CONSOLE_OPTIONS.include?(k) && !v.nil?
        name = OPTION_NAMES[k]
        raise ArgumentError, "xdefend: unknown option: #{k}" unless name
        o[name] = v
      end
      @local_mode = o[:mode].to_s == "block" ? "block" : "observe"
      @allow_block = o[:allow_block] != false
      @hints = o[:hints] != false
      off = Array(o[:disable]).map(&:to_s)
      @rule_list = (o[:rules] || Rules::RULES).reject { |r| off.include?(r.id) }
      @uninspectable_on = !off.include?(UNINSPECTABLE_ID)
      @too_large_on = !off.include?(TOO_LARGE_ID)
      @encoding_on = !off.include?(ENCODING_ID)
      @unscanned_on = !off.include?(UNSCANNED_ID)
      @strict_uploads = o[:strict_uploads] == true # opt-in, default off
      @decoys = o[:decoys]
      @block_ms = XDefend.clamp(o[:block_seconds], G["blockSeconds"]) * 1000
      rl = o[:rate_limit]
      if rl == false
        @rl = nil
      else
        rl = rl.is_a?(Hash) ? rl.transform_keys(&:to_s) : {}
        lim = G["rateLimit"]
        @rl = {
          matches: XDefend.clamp(rl["matches"], lim["matches"]),
          per_ms: XDefend.clamp(rl.key?("per_seconds") ? rl["per_seconds"] : rl["perSeconds"], lim["perSeconds"]) * 1000,
          hold_ms: XDefend.clamp(rl.key?("hold_seconds") ? rl["hold_seconds"] : rl["holdSeconds"], lim["holdSeconds"]) * 1000
        }
      end
      @inspect_body = o[:inspect_body] != false
      @max_body = o[:max_body]
      mr = XDefend.js_number_of(o[:max_read])
      @max_read = mr.finite? ? [1, [mr, MAX_READ_LIMIT].min].max.to_i : G["bodyReadCap"]
      mu = XDefend.js_number_of(o[:max_upload])
      @max_upload = mu.finite? ? [1, mu].max.to_i : MAX_UPLOAD
      @clock = o[:now].respond_to?(:call) ? o[:now] : -> { Process.clock_gettime(Process::CLOCK_REALTIME, :float_millisecond) }
      @last_now = 0
      @user_on_error = o[:on_error].respond_to?(:call) ? o[:on_error] : nil
      @proxy_hops = XDefend.clamp(o[:proxy_hops], G["proxyHops"]).to_i
      @max_sources = XDefend.clamp(o[:max_sources], G["maxSources"])
      @ip_of = o[:ip_of].respond_to?(:call) ? o[:ip_of] : nil
      @blocked = {}
      @heap = MinHeap.new
      @holds = {}
      @counts = {}
      @nets = {}
      @bucket = { tokens: 0.0, at: 0 }
      @lock = Monitor.new
      @rules = @rule_list.map(&:id)
    end

    attr_reader :ip_of

    def inspect_body?
      @inspect_body
    end

    def too_large_on?
      @too_large_on
    end

    def unscanned_on?
      @unscanned_on
    end

    # strict uploads (opt-in, default off): refuse a multipart part the guard could not fully inspect (opaque binary)
    def strict_uploads?
      @strict_uploads
    end

    def local
      true
    end

    def now
      v = begin
        Float(@clock.call)
      rescue StandardError
        Float::NAN
      end
      @last_now = v if v.finite?
      @last_now
    end

    def on_error(e)
      return unless @user_on_error
      @user_on_error.call(e)
    rescue StandardError
      nil
    end

    def mode
      @allow_block ? @local_mode : "observe"
    end

    def blocked?(ip)
      @lock.synchronize { blocked_locked?(ip) }
    end

    def held?(ip)
      k = XDefend.source_key(ip)
      @lock.synchronize do
        h = k ? @holds[k] : nil
        !h.nil? && h > now
      end
    end

    def sources
      @lock.synchronize do
        { "blocked" => @blocked.size, "held" => @holds.size, "counting" => @counts.size, "networks" => @nets.size,
          "heapNodes" => @heap.size, "overflowTokens" => @bucket[:tokens] }
      end
    end

    # the source IP: ip_of(...) when given, else the proxy_hops-th X-Forwarded-For entry from the RIGHT, else the peer
    def ip_from(peer, xff)
      if @proxy_hops > 0
        parts = xff.to_s.split(",").map(&:strip).reject(&:empty?)
        ip = parts.length >= @proxy_hops ? parts[parts.length - @proxy_hops] : nil
        return ip if ip && IP_RE.match?(ip)
      end
      peer
    end

    # decide one request. info = {"method", "url", "headers", "ip", "body"?} (String or Symbol keys). Never raises.
    # Adapter keys: "views" (body views, each checked whole and on its own), "alt_urls" (other readings of the
    # target the app's parser makes), "unread" ("too-large" / "encoding").
    def decide(info, inspect_body: nil)
      info = info.each_with_object({}) { |(k, v), h| h[k.to_s] = v }
      ip = info["ip"]
      blocking = mode == "block"
      wait = 0
      if blocking
        @lock.synchronize do
          return { "respond" => R["blocked"].dup, "rule" => nil } if blocked_locked?(ip)
          wait = limited_for(ip)
        end
      end
      if wait > 0
        lim = R["limited"]
        return { "respond" => { "status" => lim["status"], "text" => lim["text"],
                                "headers" => { lim["retryAfterHeader"] => (wait / 1000.0).ceil.to_s } }, "rule" => nil }
      end
      unless @decoys.nil?
        hit = begin
          @decoys.inspect_request(info)
        rescue Rules::TIMEOUT_ERROR
          raise # a regex that ran too long (a global Regexp.timeout): answered as body.uninspectable below
        rescue StandardError => e
          on_error(e)
          nil
        end
        if hit
          begin
            @lock.synchronize { block_ip(ip, @block_ms) }
          rescue StandardError => e
            on_error(e) # the decoy answer is decided: a bookkeeping error never undoes it
          end
          return { "respond" => (hit["kind"] == "route" ? R["decoyRoute"] : R["decoyCanary"]).dup, "rule" => nil }
        end
      end
      ib = inspect_body.nil? ? @inspect_body : inspect_body
      r = begin
        match_info(info, ib)
      rescue Rules::TIMEOUT_ERROR => e
        on_error(e)
        @uninspectable_on ? UNINSPECTABLE_RULE : nil # a rule that ran too long on this input: never a silent pass
      end
      if r.nil? && ib
        unread = info["unread"]
        if @uninspectable_on && info["body"].equal?(UNINSPECTABLE)
          r = UNINSPECTABLE_RULE
        elsif unread == "too-large" && @too_large_on
          r = TOO_LARGE_RULE
        elsif unread == "encoding" && @encoding_on
          r = ENCODING_RULE
        elsif unread == "unscanned" && @strict_uploads && @unscanned_on
          r = UNSCANNED_RULE # strict uploads: a part the guard could not fully inspect (403 in block mode)
        end
      end
      return { "respond" => nil, "rule" => nil } if r.nil?
      XDefend.hint_once(r.id, blocking ? "blocked" : "observed") if @hints && !XDefend.hinted
      return { "respond" => nil, "rule" => r.id } unless blocking
      return { "respond" => UNREAD_RESPONSES[r.id].dup, "rule" => r.id } if UNREAD_RESPONSES.key?(r.id)
      begin
        @lock.synchronize { note_match(ip) }
      rescue StandardError => e
        on_error(e) # the 403 is decided: a bookkeeping error never lets the request through
      end
      { "respond" => R["blocked"].dup, "rule" => r.id }
    rescue Rules::TIMEOUT_ERROR => e
      on_error(e)
      uninspectable_answer(ip)
    rescue StandardError => e
      on_error(e)
      { "respond" => nil, "rule" => nil }
    end

    # the answer for a request the guard could not inspect (a regex timeout outside the rules, a structure deeper than
    # the guard walks): body.uninspectable, 403 in block mode, reported in observe mode; nothing when that rule is off
    def uninspectable_answer(ip = nil)
      return { "respond" => nil, "rule" => nil } unless @uninspectable_on
      return { "respond" => nil, "rule" => UNINSPECTABLE_ID } unless mode == "block"
      begin
        @lock.synchronize { note_match(ip) }
      rescue StandardError => e
        on_error(e)
      end
      { "respond" => R["blocked"].dup, "rule" => UNINSPECTABLE_ID }
    rescue StandardError
      { "respond" => { "status" => 403, "text" => "Forbidden" }, "rule" => UNINSPECTABLE_ID }
    end

    private

    def match_info(info, ib)
      views = ib ? info["views"] : nil
      urls = [info["url"]] + Array(info["alt_urls"])
      urls.each_with_index do |url, n|
        one = info.merge("url" => url)
        if n.zero? && views.is_a?(Array) && !views.empty?
          # each view runs through the rules whole and on its own, never joined to another and cut
          views.each do |v|
            r = Rules.match_rules(Rules.request_context(one.merge("body" => v), inspect_body: true, max_body: @max_body, whole: true), @rule_list)
            return r if r
          end
        else
          one = one.merge("body" => nil) if n > 0
          r = Rules.match_rules(Rules.request_context(one, inspect_body: ib, max_body: @max_body), @rule_list)
          return r if r
        end
      end
      nil
    end

    def blocked_locked?(ip)
      k = XDefend.source_key(ip)
      return false unless k
      u = @blocked[k]
      return false if u.nil?
      if u <= now
        @blocked.delete(k)
        return false
      end
      true
    end

    def block_room(k, until_t)
      return true if @blocked.key?(k) || @blocked.size < @max_sources
      t = now
      while @heap.size > 0
        r, key = @heap.first
        if @blocked[key] != r
          @heap.pop
          next
        end
        if r <= t || r < until_t
          @heap.pop
          @blocked.delete(key)
          return true
        end
        return false
      end
      false
    end

    def block_ip(ip, ms)
      k = XDefend.source_key(ip)
      return if !k || ms <= 0
      until_t = now + ms
      return if (@blocked[k] || 0) >= until_t
      unless block_room(k, until_t)
        on_error(RuntimeError.new("live guard: block table full of longer blocks; block not added"))
        return
      end
      @blocked[k] = until_t
      @heap.push([until_t, k])
      @heap.rebuild(@blocked.map { |key, u| [u, key] }) if @heap.size > 4 * @blocked.size + 1024
    end

    def purge_holds(t)
      until @holds.empty?
        k, v = @holds.first
        return if v > t
        @holds.delete(k)
      end
    end

    def uncount(k)
      w = @counts.delete(k)
      return unless w
      w[3].each do |p|
        s = @nets[p]
        next if s.nil?
        s.delete(k)
        @nets.delete(p) if s.empty?
      end
    end

    def refill(t)
      b = @bucket
      rl = @rl
      if b[:at].zero?
        b[:tokens] = rl[:matches]
        b[:at] = t
      end
      if t > b[:at]
        b[:tokens] = [rl[:matches], b[:tokens] + ((t - b[:at]) * rl[:matches]) / rl[:per_ms]].min
        b[:at] = t
      end
      b[:tokens]
    end

    def note_match(ip)
      keys = XDefend.source_keys(ip)
      rl = @rl
      return if !rl || !keys
      t = now
      k = keys[0]
      purge_holds(t)
      h = @holds[k]
      unless h.nil?
        return if h > t
        @holds.delete(k)
      end
      w = @counts[k]
      if w
        @counts.delete(k)
        @counts[k] = w
        w[3].each do |p|
          s = @nets[p]
          s.delete(k)
          s[k] = true
        end
      else
        [1, 2].each do |i|
          s = @nets[keys[i]]
          uncount(s.first[0]) if s && s.size >= (i == 1 ? G["netCap"] : G["wideCap"])
        end
        if @counts.size + @holds.size >= @max_sources
          if @counts.empty?
            refill(t)
            @bucket[:tokens] = [0, @bucket[:tokens] - 1].max
            return
          end
          uncount(@counts.first[0])
        end
        w = [t, 0, 0, [keys[1], keys[2]]]
        @counts[k] = w
        w[3].each { |p| (@nets[p] ||= {})[k] = true }
      end
      d = t - w[0]
      if d >= 2 * rl[:per_ms]
        w[1] = 0
        w[2] = 0
        w[0] = t
      elsif d >= rl[:per_ms]
        w[1] = w[2]
        w[2] = 0
        w[0] += rl[:per_ms]
      end
      w[2] += 1
      inside = [1, [0, 1 - (t - w[0]) / rl[:per_ms].to_f].max].min
      return unless w[1] * inside + w[2] >= rl[:matches]
      uncount(k)
      @holds.delete(k)
      @holds[k] = t + rl[:hold_ms]
    end

    def limited_for(ip)
      rl = @rl
      return 0 unless rl
      k = XDefend.source_key(ip)
      return 0 unless k
      t = now
      h = @holds[k]
      unless h.nil?
        return h - t if h > t
        @holds.delete(k)
      end
      return 0 if @counts.key?(k)
      return 0 if @holds.size < @max_sources
      purge_holds(t)
      return 0 if @holds.size < @max_sources
      tokens = refill(t)
      tokens >= 1 ? 0 : (((1 - tokens) * rl[:per_ms]) / rl[:matches]).ceil
    end
  end
end
