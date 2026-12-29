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
    "strictUploads" => :strict_uploads, "fail_closed_unknown_length" => :fail_closed_unknown_length,
    "failClosedUnknownLength" => :fail_closed_unknown_length, "hints" => :hints, "now" => :now, "on_error" => :on_error,
    "onError" => :on_error, "on_event" => :on_event, "onEvent" => :on_event, "deny_list" => :deny_list,
    "denyList" => :deny_list, "identity_of" => :identity_of, "identityOf" => :identity_of,
    "event_identity" => :event_identity, "eventIdentity" => :event_identity,
    "identity_timeout_ms" => :identity_timeout_ms, "identityTimeoutMs" => :identity_timeout_ms,
    "response_tripwire" => :response_tripwire, "responseTripwire" => :response_tripwire, "contain" => :contain,
    "trap" => :trap, "reporter" => :reporter,
    "identity_list" => :identity_list, "identityList" => :identity_list, "quarantine" => :quarantine,
    "quarantine_identity" => :quarantine_identity, "quarantineIdentity" => :quarantine_identity
  }.freeze
  # deny-set membership is tested during the scan (XDefend.identity_hit), short-circuiting on the first hit, bounded by
  # this many EXAMINED values (guard.js IDENTITY_SCAN_CAP): an intentional DoS bound, a silent short-circuit, never
  # fail-closed, identical in every port.
  IDENTITY_SCAN_CAP = 1024
  # guard.js IDENTITY_TIMEOUT_MS. The Ruby guard calls identity_of INLINE (like JS's synchronous path and the PHP port):
  # no thread, no Timeout (which raises into arbitrary code), so there is no worker slot that could leak and no full
  # pool that could skip the check. The option is accepted and clamped for PARITY only; identity_of must be local and
  # fast (a Set or Hash lookup, a hash_identity call), never a network call.
  IDENTITY_TIMEOUT_MS = { "default" => 50, "min" => 1, "max" => 5000 }.freeze
  EV_MAX = 512
  EV_NONPRINT = /[^!-~]/.freeze

  # true when any opaque token identity_of returned (a String, an Array of Strings, or a Hash's String values) is on the
  # deny-set. Non-Strings and empty Strings are skipped but still count toward IDENTITY_SCAN_CAP. Reads only what
  # identity_of handed back; never records a token.
  def self.identity_hit(v, deny_set)
    return false if v.nil?
    return !v.empty? && deny_set.include?(v) if v.is_a?(String)
    arr = if v.is_a?(Array) then v
          elsif v.is_a?(Hash) then v.values
          else return false
          end
    stop = [arr.length, IDENTITY_SCAN_CAP].min
    i = 0
    while i < stop
      x = arr[i]
      return true if x.is_a?(String) && !x.empty? && deny_set.include?(x)
      i += 1
    end
    false
  end

  # an event string as valid UTF-8, cut at a character boundary: a String is read as UTF-8 (an ISO-8859-1 one is
  # transcoded), every invalid byte becomes "?", then it is cut to max characters. Without it an invalid-UTF-8
  # User-Agent would make JSON.generate of a feed row fail and keep the request out of the SIEM feed.
  def self.ev_text(v, max = nil)
    return v unless v.is_a?(String)
    s = if v.encoding == Encoding::UTF_8 then v.dup
        elsif v.encoding == Encoding::ISO_8859_1 then v.encode(Encoding::UTF_8)
        else v.dup.force_encoding(Encoding::UTF_8)
        end
    s = s.scrub("?")
    s = s[0, max] if max && s.length > max
    s
  end
  CONSOLE_OPTIONS = %w[console_url consoleUrl org_id orgId trip_key tripKey fetch].freeze

  # XDefend.create(...) returns one. decide(info) -> {"respond" => nil | {"status", "text", "headers"?}, "rule" => id | nil}
  class Guard
    attr_reader :proxy_hops, :max_read, :max_upload, :rules

    def initialize(**given)
      o = {}
      given.each do |k, v|
        k = k.to_s
        raise ArgumentError, "xdefend: #{k}: belongs to the console plug-in (gem xdefend-console: reporter: XDefend::Console::Reporter.new(...)); leave it out" if CONSOLE_OPTIONS.include?(k) && !v.nil?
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
      # opt-in, default off (0.1.10 item 21): under a slammed body-reading rule, a body with no Content-Length is unread
      @fail_closed_unknown_length = o[:fail_closed_unknown_length] == true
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
      # on_event (opt-in, default OFF): a local sink called once per security event with only the minimal, PII-light
      # fields (never a body, a query or a header other than the user-agent). No network code. No on_event = nothing
      # is built, zero overhead. Must be local and fast: it runs inline in the request.
      raise ArgumentError, "xdefend: on_event must be callable" if !o[:on_event].nil? && !o[:on_event].respond_to?(:call)
      @on_event = o[:on_event]
      # event_identity (opt-in, default OFF; open agent-defence spec AVAD 0.2 section 4.2, as guard.js eventIdentity): a
      # SYNC callable returning the request's identity as an already-KEYED hash {"kind", "hash", "hash_key_id"} (String or
      # Symbol keys; hash = 64 lower-case hex HMAC-SHA-256 your code made, e.g. with XDefend.avad_identity). The guard
      # does no crypto: it checks the shape and adds it to on_event events (decoy, rule, slam, identity; not response
      # tripwires) as "identity", for XDefend.to_avad. Called only when on_event is set, inside the event thunk. A raise,
      # anything but a Hash (a Thread, Fiber, Enumerator or promise is never joined, resumed or awaited) or a wrong shape
      # = no identity on that event (on_error told once). Unrelated to the identity deny-list, which stays OFF.
      raise ArgumentError, "xdefend: event_identity must be callable" if !o[:event_identity].nil? && !o[:event_identity].respond_to?(:call)
      @event_identity = o[:event_identity]
      # RESPONSE TRIPWIRE (opt-in, default OFF): see Tripwire. Raises on a misconfigured option (as guard.js throws).
      @trip = Tripwire.create(self, o[:response_tripwire])
      # IDENTITY DENY-LIST (opt-in, default OFF): identity_of(info) returns already-opaque token(s) (hash them with
      # XDefend.hash_identity) in the SAME form the deny-list holds. The list is a snapshot taken here. OFF unless BOTH
      # an identity_of callable and a non-empty deny-list are given.
      raise ArgumentError, "xdefend: identity_of must be callable" if !o[:identity_of].nil? && !o[:identity_of].respond_to?(:call)
      @identity_of = o[:identity_of]
      @deny_set = nil
      unless o[:deny_list].nil?
        dl = o[:deny_list]
        raise ArgumentError, "xdefend: deny_list must be a list of opaque string tokens (not a string)" if dl.is_a?(String) || dl.is_a?(Hash) || !dl.respond_to?(:each)
        seen = 0
        set = {}
        dl.each do |x|
          seen += 1
          set[x.dup.freeze] = true if x.is_a?(String) && !x.empty?
        end
        raise ArgumentError, "xdefend: deny_list must hold non-empty strings (received a non-empty list with no valid string tokens)" if seen.positive? && set.empty?
        @deny_set = set.freeze
      end
      # ONE IDENTITY LIST ACROSS GUARDS (opt-in, default OFF; identity_list.rb): the SAME list from
      # XDefend.create_identity_list handed to every guard you run; an identity_of token on it is refused (block mode) or
      # recorded (observe mode), like deny_list. A list that raises fails OPEN (on_error told).
      il = o[:identity_list]
      raise ArgumentError, "live guard: identity_list must be a list from XDefend.create_identity_list" if !il.nil? && !il.respond_to?(:include?)

      @identity_list = il
      # QUARANTINE (opt-in, default OFF; AVAD 0.2 section 6 identity_quarantine, as guard.js): with quarantine: true (or
      # { seconds: n }), an identity_list that can add, quarantine_identity and the app's OWN mode :block (allow_block not
      # false), the keyed hash of the request that ITSELF touched a decoy route, presented a canary or read a honey record
      # goes on the list for `seconds` (default 3600, the list caps it), after the same browser checks evict uses. A console
      # that switches the mode to block never switches quarantine on. quarantine_identity is its OWN hook, never
      # event_identity (which may hash a client-sent, unverified id for telemetry): it returns the keyed hash of a
      # credential your server VERIFIED and the client has to hold (the session token or API key value).
      qv = o[:quarantine]
      @quarantine_s = if qv == true then 3600
                      elsif qv.is_a?(Hash)
                        sv = qv.key?("seconds") ? qv["seconds"] : qv[:seconds]
                        IdentityList.num?(sv) ? sv.floor.clamp(1, 604_800) : 3600
                      else 0
                      end
      raise ArgumentError, "live guard: quarantine needs an identity_list from XDefend.create_identity_list" if @quarantine_s.positive? && !(il.respond_to?(:add) && il.respond_to?(:expires_at))

      qi = o[:quarantine_identity]
      raise ArgumentError, "live guard: quarantine_identity must be callable" if !qi.nil? && !qi.respond_to?(:call)
      raise ArgumentError, "live guard: quarantine needs quarantine_identity (the keyed hash of a server-verified credential; event_identity is never used to quarantine)" if @quarantine_s.positive? && qi.nil?

      @quarantine_identity = qi
      @identity_deny = !@identity_of.nil? && ((!@deny_set.nil? && !@deny_set.empty?) || !il.nil?)
      @identity_timeout_ms = XDefend.clamp(o[:identity_timeout_ms], IDENTITY_TIMEOUT_MS) # parity only (see above)
      # CONTAIN (opt-in, OFF by default; contain.rb): the app's own hooks under `trap`, called only with contain: true
      # AND the app's OWN mode :block (allow_block not false) AND the hook supplied
      tp = o[:trap]
      raise ArgumentError, "xdefend: trap must be a Hash" if !tp.nil? && !tp.is_a?(Hash)
      Contain::HOOKS.each do |h|
        v = Contain.get(tp, h)
        raise ArgumentError, "xdefend: trap.#{h} must be callable" if !v.nil? && !v.respond_to?(:call)
      end
      tcfg = Contain.get(tp, "tarpit")
      wants = !tp.nil? && (Contain::HOOKS.any? { |h| !Contain.get(tp, h).nil? } || (!tcfg.nil? && tcfg != false))
      contain_on = o[:contain] == true && @local_mode == "block" && @allow_block
      # contain slot age (the 600 s reclaim) on a monotonic clock: a wall-clock step never frees running slots early;
      # an injected `now` (tests, a simulated clock) is used for it too
      slot_now = o[:now].respond_to?(:call) ? method(:now) : -> { Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_millisecond) }
      @contain = contain_on && tp ? Contain::Hooks.new(tp, method(:on_error), method(:now), slot_now) : nil
      @tarpit = contain_on && (tcfg == true || tcfg.is_a?(Hash)) ? Contain::Tarpit.new(tcfg, XDefend.method(:source_key)) : nil
      on_error(RuntimeError.new('live guard: contain hooks / tarpit are configured but off (they need contain: true, mode: :block and allow_block not false); nothing will be called')) if wants && !contain_on
      @quarantine_on = @quarantine_s.positive? && @local_mode == "block" && @allow_block
      on_error(RuntimeError.new('live guard: quarantine is configured but off (it needs mode: :block and allow_block not false); nothing will be quarantined')) if @quarantine_s.positive? && !@quarantine_on
      # CONSOLE (opt-in): reporter: from the xdefend-console gem, trap: { slam: true } for slams (reporter.rb)
      setup_console(o[:reporter], tp)
    end

    # never shows the callables (identity_of / on_event / on_error may capture the HMAC secret) or the deny tokens
    def inspect
      cb = ->(x) { x.nil? ? "nil" : "[callable]" }
      "#<XDefend::Guard mode=#{mode} rules=#{@rules.size} decoys=#{!@decoys.nil?} on_event=#{cb.call(@on_event)} " \
        "identity_of=#{cb.call(@identity_of)} event_identity=#{cb.call(@event_identity)} deny_list=#{@deny_set.nil? ? 'nil' : "[#{@deny_set.size} tokens]"} " \
        "on_error=#{cb.call(@user_on_error)} reporter=#{cb.call(@reporter)}>"
    end
    alias to_s inspect

    def pretty_print(q)
      q.text(inspect)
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

    # observe when allow_block is false, else the mode of the last verified console answer (with a reporter), else
    # the mode option
    def mode
      return "observe" unless @allow_block
      @console_state.mode || @local_mode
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
    # request: the framework's own request (the Rack env), handed only to your trap identify.
    def decide(info, inspect_body: nil, request: nil)
      info = info.each_with_object({}) { |(k, v), h| h[k.to_s] = v }
      fire { @reporter.tick } if @reporter # queues a pull when one is due; never waits for it
      ip = info["ip"]
      blocking = mode == "block"
      wait = 0
      if blocking
        @lock.synchronize do
          if blocked_locked?(ip)
            # TARPIT (contain on): an already-blocked source's 403 goes out after one bounded wait; no hook fires here
            return { "respond" => R["blocked"].dup, "rule" => nil, "tarpit" => true } if @tarpit
            return { "respond" => R["blocked"].dup, "rule" => nil }
          end
          wait = limited_for(ip)
        end
      end
      if wait > 0
        lim = R["limited"]
        return { "respond" => { "status" => lim["status"], "text" => lim["text"],
                                "headers" => { lim["retryAfterHeader"] => (wait / 1000.0).ceil.to_s } }, "rule" => nil }
      end
      # SLAMS ACTIVE (REVIEW-XD-PR113 MEDIUM 1, as PHP slamCovered): from here until the slammed rules are known (the
      # decoys, the slam stage), and after that while a slammed rule covers the request (the body checks, the rules), a
      # regex that runs too long ANYWHERE fails CLOSED in the rescue below: 403 body.uninspectable in any mode, whatever
      # the body.uninspectable toggle says, counted toward the rate limit in block mode. A slam only ever denies more.
      slam_closed = slams_active?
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
          # on_event (built lazily, outside the lock): a decoy touch, ref = the decoy id, ruleId nil
          emit { with_location(ev("decoy_hit", "blocked", info, nil, hit["decoyId"], hit["kind"].is_a?(String) ? hit["kind"] : nil), hit) }
          report_decoy(hit, info)
          contain_for(hit["kind"] == "route" ? "decoy_route" : "canary_key", info, hit["decoyId"], hit["kind"], request, hit["basic"] == true) if blocking
          quarantine_for(info, hit["kind"], hit["basic"] == true) if blocking && @quarantine_on
          d = { "respond" => (hit["kind"] == "route" ? R["decoyRoute"] : R["decoyCanary"]).dup, "rule" => nil }
          d["tarpit"] = true if blocking && @tarpit && hit["kind"] == "route" # TARPIT: decoy routes only, never a canary's 401
          return d
        end
      end
      # IDENTITY DENY-LIST (opt-in): a request whose identity token is on the operator's local deny-list is blocked
      # (block mode) or recorded (observe mode), before the body is read. It never records the token, never counts
      # toward the rate limit, never blocks the source, and fails OPEN: a raise in identity_of reaches on_error and the
      # request goes on to the ordinary checks. The deny is delivered ONLY to the local on_event sink, never the
      # reporter (privacy gate G2).
      if @identity_deny
        found = begin
          raw = @identity_of.call(info)
          (!@deny_set.nil? && !@deny_set.empty? && XDefend.identity_hit(raw, @deny_set)) ||
            (!@identity_list.nil? && XDefend.identity_hit(raw, @identity_list))
        rescue StandardError => e
          on_error(e)
          false
        end
        if found
          action = blocking ? "blocked" : "observed"
          emit { ev("identity_denied", action, info, nil, nil) }
          return { "respond" => R["blocked"].dup, "rule" => "identity.denied" } if blocking
          # observe mode: not blocked; on to the ordinary rule checks
        end
      end
      ib = inspect_body.nil? ? @inspect_body : inspect_body
      # SLAM (with a reporter and trap slam: true): a path Xtarwall proved for your org is denied (any mode); a slammed
      # rule blocks even in observe mode; a slammed body-reading rule applies the block-mode body refusals in observe
      # mode too. Checked after the decoys and the identity deny, before the rules.
      rst = @console_state # one console snapshot for the rising rules of this request (W13U-x5)
      sa, rules, forced_rules, slam_body, slam_covers = slam_stage(info, blocking, ib, rst)
      return sa if sa
      slam_closed = slam_covers # the slammed rules are known: fail closed only while one covers this request
      forced_body = !blocking && slam_body
      # fail_closed_unknown_length on (default off): a body with no Content-Length is unread (guard.js bodyCut)
      body_cut = slam_body && ib && (body_cut?(info) || body_unread?(info) ||
                                     (@fail_closed_unknown_length && unknown_length?(info)))
      r = nil
      forced = false
      begin
        unless forced_rules.empty?
          r = match_info(info, ib, forced_rules)
          forced = !r.nil?
        end
        # RISING block rules (W13U-x5): tried first, as a slammed rule is, so an earlier rule's observe-only match never
        # hides them; they block in observe mode too (an org's allow-block choice), never with allow_block false
        if r.nil? && !blocking && (rb = rising_block_ids(rst))
          rr = @rule_list.select { |x| rb[x.id] }
          unless rr.empty?
            r = match_info(info, ib, rr)
            forced = !r.nil?
          end
        end
        r ||= match_info(info, ib, rules)
      rescue Rules::TIMEOUT_ERROR => e
        on_error(e)
        # a slammed rule covers this request: a timeout (in ANY rule) fails CLOSED (REVIEW-XD-PR97 LOW 1)
        return slam_uninspectable(ip, blocking) if slam_covers
        r = @uninspectable_on ? UNINSPECTABLE_RULE : nil # a rule that ran too long on this input: never a silent pass
        forced = forced_body && !r.nil?
      end
      ur = ib ? unread_rule(info) : nil
      if r.nil? && ur
        r = ur
        forced = forced_body # a slammed body-reading rule refuses it in observe mode too
      end
      if r.nil? && body_cut
        # the body a slammed body-reading rule cannot read whole: 403, rule body.unscanned (any mode)
        emit { ev("rule_match", "blocked", info, UNSCANNED_ID, nil) }
        report(UNSCANNED_ID, "blocked", info)
        return { "respond" => R["blocked"].dup, "rule" => UNSCANNED_ID }
      end
      return { "respond" => nil, "rule" => nil } if r.nil?
      # an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces
      body_refused = forced_body && !forced && !r.equal?(ur) && (!ur.nil? || body_cut)
      action = blocking || forced ? "blocked" : "observed"
      XDefend.hint_once(r.id, action) if @hints && @reporter.nil? && !XDefend.hinted
      # on_event (built lazily): a rule match. Among the synthetic body.* rules ONLY body.unscanned reaches on_event
      # (body.too-large / body.encoding / body.uninspectable do not), as in guard.js and every port. The reporter gets
      # the same matches.
      unless [TOO_LARGE_ID, ENCODING_ID, UNINSPECTABLE_ID].include?(r.id)
        rid = r.id
        emit { ev("rule_match", action, info, rid, nil) }
        report(rid, action, info)
        # RISING tags (W13U-x5): one more event per rising rule that lists the matched rule, ruleId = the rising id
        rising_tags(rst, rid).each do |tag|
          emit { ev("rule_match", action, info, tag, nil) }
          report(tag, action, info)
        end
      end
      if forced || body_refused
        refusal = ur && (body_refused || r.equal?(ur)) ? UNREAD_RESPONSES[ur.id] : nil
        return { "respond" => (refusal || R["blocked"]).dup, "rule" => r.id }
      end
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
      # a timeout outside the rules (Rules.request_context in the slam stage, the body checks, a decoy under a global
      # Regexp.timeout) while slams are active: fails CLOSED as one inside the rules does (REVIEW-XD-PR113 MEDIUM 1)
      return slam_uninspectable(ip, blocking) if slam_closed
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

    # true when a slam is live (trap slam on, a reporter that may block, an unexpired slam); never raises
    def slams_active?
      !active_slams(@console_state).empty?
    rescue StandardError
      false
    end

    # a request a slammed rule covers (or one met while slams are active, before the slammed rules are known) that the
    # guard could not inspect: 403 body.uninspectable in ANY mode, whatever the body.uninspectable toggle says (a slam
    # only ever denies more). Like every body.uninspectable answer it is told to on_error, not on_event / the reporter.
    # In block mode it counts toward the rate limit like any refused match, so repeated timeouts reach 429
    # (AUTO-SEC-W11C 1); observe mode never counts.
    def slam_uninspectable(ip, blocking)
      if blocking
        begin
          @lock.synchronize { note_match(ip) }
        rescue StandardError => e
          on_error(e) # the 403 is decided: a bookkeeping error never lets the request through
        end
      end
      { "respond" => R["blocked"].dup, "rule" => UNINSPECTABLE_ID }
    rescue StandardError
      { "respond" => { "status" => 403, "text" => "Forbidden" }, "rule" => UNINSPECTABLE_ID }
    end

    # the response tripwire (XDefend::Rack drives it), nil when off
    def tripwire
      @trip
    end

    # a response_tripwire event to the on_event sink: ref = the marker count ("blocked" / "observed"), nil for not_scannable
    def trip_event(action, info, ref, reason = nil)
      emit do
        e = ev("response_tripwire", action, info, nil, ref)
        # guard.js key order: ... ref, reason, method ...
        e = e.to_a.insert(4, ["reason", reason]).to_h unless reason.nil?
        e
      end
      # as guard.js emitTripTasks: a hit reaches the reporter too (rule response.tripwire, never a marker or body);
      # not_scannable stays local
      report("response.tripwire", action, info) if reason.nil? && %w[blocked observed].include?(action)
    end
    public :tripwire, :trip_event

    # hand one event to the local on_event sink (if set); never raises into decide. The block is a thunk: with no sink
    # it is never called, so nothing is built or read; a raise while building it is caught (on_error told) and never
    # changes decide's answer.
    def emit
      return if @on_event.nil?
      @on_event.call(yield)
    rescue StandardError => e
      on_error(e)
    end

    # (method, path, user-agent) for an event: the path has no query, printable ASCII, <= 512 characters; every string
    # is valid UTF-8 after truncation. A raise while parsing (hostile encoding) falls back, never drops the answer.
    def ev_request(info)
      c = begin
        Rules.request_context(info.merge("body" => nil), inspect_body: false)
      rescue StandardError
        nil
      end
      if c
        p = c.path.is_a?(String) && c.path.start_with?("/") ? c.path : "/"
        p = XDefend.ev_text(p).gsub(EV_NONPRINT, "")[0, EV_MAX]
        p = "/" if p.empty?
        return [XDefend.ev_text(c.method.to_s, EV_MAX), p, XDefend.ev_text(c.header("user-agent").to_s, EV_MAX)]
      end
      m = info["method"]
      [m.is_a?(String) && !m.empty? ? XDefend.ev_text(m, EV_MAX).upcase : "GET", "/",
       XDefend.ev_text(Rules.header_of(info["headers"], "user-agent").to_s, EV_MAX)]
    end

    # the closed canary location list (DecoyGuard::CANARY_LOCATIONS; this file keeps its own copy, so a custom decoys
    # object cannot put free text into an event: decoyLocation is copied only for a canary and only when on this list)
    CANARY_LOCATIONS_GUARD = %w[env_file client_bundle html_comment api_response db_row log_line config_repo ci_secret].freeze

    def with_location(e, hit)
      loc = hit["location"]
      e["decoyLocation"] = loc if hit["kind"] == "canary" && loc.is_a?(String) && CANARY_LOCATIONS_GUARD.include?(loc)
      e
    end

    # one event Hash: exactly the minimal, PII-light fields, the same keys and order as guard.js
    def ev(type, action, info, rule_id, ref, decoy_kind = nil)
      method, path, ua = ev_request(info)
      t = now
      ts = t.is_a?(Float) && t.finite? ? t.to_i : t
      e = { "type" => type, "action" => action, "ruleId" => rule_id, "ref" => ref }
      e["decoyKind"] = decoy_kind unless decoy_kind.nil? # "route" | "canary", decoy hits only (guard.js key order)
      e.merge!("method" => method, "path" => path,
               "ip" => XDefend.ev_text(info["ip"], EV_MAX), "asn" => XDefend.ev_text(info["asn"], EV_MAX),
               "country" => XDefend.ev_text(info["country"], EV_MAX), "userAgent" => ua, "timestamp" => ts)
      # a path parameter in the RAW target (";jsessionid=", "%3Btoken="): add reportPath, cut from the raw target as the
      # reporter gets it, so to_avad never exports the decoded "path" (which keeps it); absent otherwise
      # (review PR #102 MEDIUM: normalised first, so an invalid byte in a UTF-8-tagged url can never raise here and drop
      # the event; any failure sets "/" so the decoded path is never the fallback)
      url = info["url"]
      decoded = info["url_decoded"] == true
      if url.is_a?(String)
        begin
          u = Rules.to_u(url)
          e["reportPath"] = Slam.report_path(u, decoded) if Slam::RAW_PARAM.match?(Slam.raw_path_of(u)) || (decoded && u.include?(";"))
        rescue StandardError
          e["reportPath"] = "/"
        end
      end
      # AUTO-SEC-W13M 22: never on a response event (it carries only the verified identity its action used, set by
      # response_event: identity_quarantine's token; evict, rotate and isolate none), never on response_tripwire
      if !@event_identity.nil? && type != "response_tripwire" && type != "response"
        id = identity_for_event(info)
        e["identity"] = id if id
      end
      e
    end

    # event_identity(info) when it returns a well-formed keyed identity, else nil (on_error told once). Anything but a
    # Hash (a Thread, Fiber, Enumerator, promise) is dropped as it is: never joined, resumed or awaited. (Every Ruby
    # object answers #then, so a "thenable" test would mean nothing here: only the exact Hash shape is accepted.)
    def identity_for_event(info)
      r = begin
        @event_identity.call(info)
      rescue StandardError => e
        on_error(e)
        return nil
      end
      return nil if r.nil?
      g = ->(k) { r.key?(k) ? r[k] : r[k.to_sym] }
      ok = r.is_a?(Hash) && g.call("kind").is_a?(String) && !g.call("kind").empty? && g.call("hash_key_id").is_a?(String) &&
           !g.call("hash_key_id").empty? && g.call("hash").is_a?(String) && Avad::HASH_RE.match?(g.call("hash"))
      unless ok
        on_error(ArgumentError.new(r.is_a?(Hash) ? "xdefend: event_identity must return {kind, hash, hash_key_id} with hash = 64 lower-case hex (a keyed HMAC-SHA-256); no identity on this event"
                                                 : "xdefend: event_identity must return a Hash {kind, hash, hash_key_id} synchronously (a #{r.class} is never joined, resumed or awaited); no identity on this event"))
        return nil
      end
      { "kind" => g.call("kind"), "hash" => g.call("hash"), "hash_key_id" => g.call("hash_key_id") }
    end

    # the adapter's unread answer for this request (body.uninspectable / too-large / encoding / unscanned), or nil
    def unread_rule(info)
      unread = info["unread"]
      if @uninspectable_on && info["body"].equal?(UNINSPECTABLE) then UNINSPECTABLE_RULE
      elsif unread == "too-large" && @too_large_on then TOO_LARGE_RULE
      elsif unread == "encoding" && @encoding_on then ENCODING_RULE
      elsif unread == "unscanned" && @strict_uploads && @unscanned_on then UNSCANNED_RULE # strict uploads (403 in block mode)
      end
    end

    def match_info(info, ib, rules = @rule_list)
      views = ib ? info["views"] : nil
      urls = [info["url"]] + Array(info["alt_urls"])
      urls.each_with_index do |url, n|
        one = info.merge("url" => url)
        if n.zero? && views.is_a?(Array) && !views.empty?
          # each view runs through the rules whole and on its own, never joined to another and cut
          views.each do |v|
            r = Rules.match_rules(Rules.request_context(one.merge("body" => v), inspect_body: true, max_body: @max_body, whole: true), rules)
            return r if r
          end
        else
          one = one.merge("body" => nil) if n > 0
          r = Rules.match_rules(Rules.request_context(one, inspect_body: ib, max_body: @max_body), rules)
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

    # ---- contain (opt-in, OFF by default) ------------------------------------------------------------------------
    # the contain hooks for the request that ITSELF touched a decoy (never a later request from the blocked source)
    def contain_for(reason, info, decoy_id, kind, request, basic = false)
      return if @contain.nil? || mode != "block"
      Contain.contain_for(@contain, now, reason, info, decoy_id, kind, request, basic, told: ->(taken) { -> { response_event(info, taken) } })
    rescue StandardError => e
      on_error(e)
    end

    # every action the guard took is told to the owner as a "response" event on on_event (AVAD 0.2 section 6 "an owner
    # alert"), only once it SUCCEEDED (a hook that raised took no action). A quarantine event names its own token (the one
    # put on the list) and when the list really lets go.
    def response_event(info, taken, expires = nil, identity = nil)
      emit do
        e = ev("response", taken, info, nil, nil)
        e["expires"] = expires unless expires.nil?
        e["identity"] = identity unless identity.nil?
        e
      end
    end

    # QUARANTINE: the keyed hash of THIS request (quarantine_identity) on the shared list, after the same browser checks
    # evict uses. Fails open: a raise or a bad shape = nothing added (on_error told).
    def quarantine_for(info, kind, basic)
      h = info["headers"]
      canary = kind == "canary"
      return unless Contain.same_origin_script?(h) || (canary && !basic && !Contain.present?(h, "cookie") && !Contain.browser_marked?(h))

      r = @quarantine_identity.call(info)
      return if r.nil?

      g = ->(k) { r.key?(k) ? r[k] : r[k.to_sym] }
      ok = r.is_a?(Hash) && g.call("kind").is_a?(String) && !g.call("kind").empty? && g.call("hash_key_id").is_a?(String) &&
           !g.call("hash_key_id").empty? && IdentityList.token?(g.call("hash"))
      unless ok
        on_error(ArgumentError.new("live guard: quarantine_identity must return {kind, hash, hash_key_id} with hash = 64 lower-case hex (a keyed HMAC-SHA-256 of a server-verified credential), synchronously; nothing quarantined"))
        return
      end
      hv = g.call("hash")
      return unless @identity_list.add(hv, @quarantine_s) == true

      expires = begin
        x = @identity_list.expires_at(hv)
        IdentityList.num?(x) ? x : nil
      rescue StandardError => e
        on_error(e)
        nil
      end
      expires = now + (@quarantine_s * 1000) if expires.nil?
      response_event(info, "identity_quarantine", expires, { "kind" => g.call("kind"), "hash" => hv, "hash_key_id" => g.call("hash_key_id") })
    rescue StandardError => e # never changes the answer
      on_error(e)
    end

    # with a console reporter (W13C row 79, as guard.js / python guard.py): each decoy touch goes to the decoy guard's
    # report (its reporter: XDefend::Console::DecoyReporter), a canary hit with the header + scheme that presented it;
    # a decoy route hit that also presented a canary is reported as both (the route, then the canary). Local-only mode:
    # nothing is reported. A reporter error reaches on_error, never the decoy's answer.
    def report_decoy(hit, info)
      return unless @reporter && @decoys.respond_to?(:report)
      # the confirmed touch first: a canary check that raises (a hostile credential header, a Regexp timeout) never
      # suppresses it (python guard.py: the route, then canary_of in its own try)
      report_one(hit, info)
      return unless hit["kind"] == "route" && @decoys.respond_to?(:canary_of)
      also = begin
        @decoys.canary_of(info)
      rescue StandardError => e # Rules::TIMEOUT_ERROR is a StandardError: on_error is told, never silent
        on_error(e)
        nil
      end
      report_one(also, info)
    rescue StandardError => e
      on_error(e)
    end

    def report_one(h, info)
      return unless h.is_a?(Hash) && h["decoyId"]
      r = h["kind"] == "canary" && h["header"].is_a?(String) ? info.merge("presentedHeader" => h["header"], "presentedScheme" => h["scheme"]) : info
      fire { @decoys.report(h["decoyId"], r) }
    end

    public

    # your code read a row: when ref is one of the decoy guard's honey records, the reader's source is blocked (as a
    # decoy hit) and the contain hooks run (when on). info = the Rack env (request.env in Rails / Sinatra: read the
    # same way XDefend::Rack reads it, the source by the guard's own proxy_hops / ip_of, never the body) or an info
    # Hash {"method", "url", "headers", "ip"}; request = handed only to identify (the env by default). nil = not a
    # honey record. Never raises.
    def honey_read(ref, info, request: nil)
      return nil if @decoys.nil? || !@decoys.respond_to?(:record_of)
      id = @decoys.record_of(ref)
      return nil unless id.is_a?(String) && !id.empty?
      if info.is_a?(Hash) && info.key?("REQUEST_METHOD") && !info.key?("headers")
        require_relative "rack"
        env = info
        hs = XDefend::Rack::Adapter.headers(env)
        info = { "method" => env["REQUEST_METHOD"], "url" => XDefend::Rack::Adapter.target(env), "headers" => hs,
                 "ip" => XDefend::Rack::Adapter.source_ip(self, env, hs) }
        request ||= env
      end
      info = (info || {}).each_with_object({}) { |(k, v), h| h[k.to_s] = v }
      begin
        @lock.synchronize { block_ip(info["ip"], @block_ms) }
      rescue StandardError => e
        on_error(e) # the touch is decided: a bookkeeping error never skips the report or the contain hooks
      end
      if @reporter
        fire { @decoys.report(id, info) } # with a console reporter (as decide and python guard.py honey_read)
      elsif @decoys.respond_to?(:report_local, true)
        @decoys.send(:report_local, info) # local-only: the decoy guard's own block only, nothing is reported
      end
      contain_for("honey_record", info, id, "record", request)
      quarantine_for(info, "record", false) if @quarantine_on && mode == "block"
      { "decoyId" => id }
    rescue StandardError => e
      on_error(e)
      nil
    end

    # a decision with "tarpit" => true (decide() callers): call this before answering. source = the client address (one
    # wait per source, an IPv6 address by its /64); multithread = env["rack.multithread"] (false: no wait). Every wait
    # occupies a server thread: at most 1 at once unless you set tarpit max_concurrent yourself. false = no wait.
    def tarpit(source: nil, multithread: true)
      return false if @tarpit.nil?
      @tarpit.hold(source: source, multithread: multithread)
    rescue StandardError => e
      on_error(e)
      false
    end

    # {"on", "tarpit", "hooks"}: whether contain is on, the tarpit's counters and the hooks' counters
    def contain
      { "on" => !@contain.nil?, "tarpit" => @tarpit&.stats, "hooks" => @contain&.stats }
    end

    # wait until every contain hook started so far has returned (tests, a graceful shutdown)
    def drain_contain(timeout = 5.0)
      @contain.nil? ? true : @contain.drain(timeout)
    end

    # test seam: how a hook thread is started
    def contain_hooks
      @contain
    end

    private

    # quiet: a refusal returns false instead of telling on_error (console blocks are told once, after the lock)
    def block_ip(ip, ms, quiet = false)
      k = XDefend.source_key(ip)
      return if !k || ms <= 0
      until_t = now + ms
      return if (@blocked[k] || 0) >= until_t
      unless block_room(k, until_t)
        return false if quiet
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
