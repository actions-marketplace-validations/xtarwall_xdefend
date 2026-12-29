# frozen_string_literal: true

require "json"
require "securerandom"

module XDefend
  # ONE list of opaque identity tokens shared by every guard you run in this process (Ruby port of identity-list.js;
  # AVAD 0.2 section 6 identity_quarantine). Off by default: nothing uses it until you hand the SAME list to each guard as
  # identity_list: (with that guard's identity_of:).
  #
  # A token is the 64 lower-case hex HMAC-SHA-256 that XDefend.hash_identity makes; a raw id, an email or anything else
  # is refused, so the list never holds a raw identity. Bounds: at most max_entries tokens (the soonest expiry makes
  # room), every entry expires, none lives past max_ttl_seconds.
  #
  # Three sources, kept apart so one never wipes another: add (a guard that caught an identity on a near-certain decoy
  # trigger, or your own code), apply_signed_order (your console's full list; an empty list clears the console's entries
  # only) and load (THIS process's own restart cache). The ONLY cross-guard path is your console's signed order,
  # sequenced per org by issuedAt (one at or below the last applied is a replay): an older order never undoes a newer one.
  # snapshot / load are a local restart cache: load takes only this list's own origin (give a stable origin_id, unique
  # per worker, to restore after a restart), merges (an empty or older copy erases nothing) and refuses a generation not
  # above one this list made or loaded. A release keeps a tombstone for max_ttl_seconds.
  #
  # Every answer is the one identity-list.js gives (conformance/avad-l2-l3-cases.json). Times are ms since the epoch and
  # the snapshot is the JavaScript wire format. Thread-safe (one Mutex); fork-safe: a forked child (Puma / Unicorn
  # workers) gets a new Mutex and, unless origin_id was given, a new origin (an explicit origin_id must be unique per
  # worker).
  class IdentityList
    FORMAT = "xdefend-identity-list/1"
    LIMITS = {
      "max_entries" => { "default" => 10_000, "min" => 1, "max" => 100_000 }.freeze,
      "max_ttl_seconds" => { "default" => 86_400, "min" => 60, "max" => 604_800 }.freeze,
      "default_ttl_seconds" => { "default" => 3_600, "min" => 1, "max" => 604_800 }.freeze,
      "order_skew_seconds" => 300,
      "max_order_bytes" => 4 * 1024 * 1024
    }.freeze
    TOKEN_RE = /\A[0-9a-f]{64}\z/.freeze
    ORIGIN_RE = /\A[A-Za-z0-9._:-]{1,64}\z/.freeze
    HEADER_RE = /\At=([0-9]{1,12}),v1=([0-9a-f]{64})\z/.freeze
    # String.prototype.trim's whitespace set (not Ruby's strip set), so every port reads the same header
    JS_WS = "[\t\n\v\f\r    -     　﻿]"
    TRIM_RE = /\A#{JS_WS}+|#{JS_WS}+\z/u.freeze
    SAFE_MAX = 9_007_199_254_740_991

    # a finite number that is not a boolean (JavaScript typeof number + Number.isFinite); an Integer too large for a
    # double (JSON.parse in JS makes it Infinity) is not a number
    def self.num?(v)
      (v.is_a?(Integer) && v.to_f.finite?) || (v.is_a?(Float) && v.finite?)
    end

    # a whole number 0..2**53-1 (Number.isSafeInteger and >= 0); 5.0 counts, as JSON.parse reads it as 5
    def self.count?(v)
      num?(v) && v == v.floor && v >= 0 && v <= SAFE_MAX
    end

    def self.token?(t)
      t.is_a?(String) && t.encoding.ascii_compatible? && TOKEN_RE.match?(t.b)
    end

    def self.origin?(g)
      g.is_a?(String) && g.encoding.ascii_compatible? && ORIGIN_RE.match?(g.b)
    end

    def self.clamp_int(v, d, lo, hi)
      num?(v) ? v.floor.clamp(lo, hi) : d
    end

    def self.opt(o, snake, camel)
      [snake, camel].each do |k|
        [k, k.to_sym].each { |kk| return o[kk] if o.key?(kk) && !o[kk].nil? }
      end
      nil
    end

    # the UTF-16 length JavaScript's String#length gives (the orderKey rule: at least 16)
    def self.js_length(s)
      u = s.dup.force_encoding(Encoding::UTF_8)
      return s.bytesize unless u.valid_encoding?

      u.each_char.sum { |c| c.ord > 0xFFFF ? 2 : 1 }
    end

    def self.same_hex?(a, b)
      return false unless a.bytesize == b.bytesize

      d = 0
      a.bytes.zip(b.bytes) { |x, y| d |= x ^ y }
      d.zero?
    end

    attr_reader :max_entries

    def initialize(opts = {})
      o = opts.is_a?(Hash) ? opts : {}
      l = LIMITS
      c = IdentityList
      @max_entries = c.clamp_int(c.opt(o, "max_entries", "maxEntries"), l["max_entries"]["default"], l["max_entries"]["min"], l["max_entries"]["max"])
      @max_ttl = c.clamp_int(c.opt(o, "max_ttl_seconds", "maxTtlSeconds"), l["max_ttl_seconds"]["default"], l["max_ttl_seconds"]["min"], l["max_ttl_seconds"]["max"])
      @def_ttl = [@max_ttl, c.clamp_int(c.opt(o, "default_ttl_seconds", "defaultTtlSeconds"), l["default_ttl_seconds"]["default"],
                                        l["default_ttl_seconds"]["min"], l["default_ttl_seconds"]["max"])].min
      now = c.opt(o, "now", "now")
      @now = now.respond_to?(:call) ? now : -> { Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond) } # whole ms, as JS and PHP
      key = c.opt(o, "order_key", "orderKey")
      raise ArgumentError, "identity list: order_key must be a string of at least 16 characters" if !key.nil? && (!key.is_a?(String) || c.js_length(key) < 16)

      org = c.opt(o, "org_id", "orgId")
      raise ArgumentError, "identity list: org_id must be a non-empty string" if !org.nil? && (!org.is_a?(String) || org.empty?)

      origin = c.opt(o, "origin_id", "originId")
      raise ArgumentError, "identity list: origin_id must be 1-64 characters of A-Z a-z 0-9 . _ : -" if !origin.nil? && !c.origin?(origin)

      @order_key = key&.dup&.freeze
      @org_id = org&.dup&.freeze
      @origin_given = !origin.nil?
      @origin = origin.nil? ? "o-#{SecureRandom.hex(8)}" : origin.dup.freeze
      @entries = {} # token -> [local, local_at, order] (ms; 0 = none)
      @tombs = {}   # token -> [at, until]: a release made here, held max_ttl_seconds
      @last_order_at = -Float::INFINITY
      @generation = 0
      @pid = Process.pid
      @lock = Mutex.new
    end

    def format
      FORMAT
    end

    # never shows the order key (or the tokens): origin and counts only
    def inspect
      "#<XDefend::IdentityList origin=#{@origin} entries=#{@entries.size} releases=#{@tombs.size} max_entries=#{@max_entries}>"
    end
    alias to_s inspect

    # this list's origin id: its snapshots carry it and load takes only its own
    def origin
      forked
      @origin
    end

    # put one token on the list for ttl_seconds (default default_ttl_seconds, capped at max_ttl_seconds). false =
    # refused. A release (tombstone) of that token stays; the new catch is stamped strictly after it.
    def add(token, ttl_seconds = nil)
      return false unless IdentityList.token?(token)

      sync do
        t = @now.call
        e = entry(token, t, local: true)
        next false if e.nil? # full of live console entries: a local catch never evicts one

        d = @tombs[token]
        e[0] = [e[0], t + (ttl_of(ttl_seconds) * 1000)].max
        e[1] = [e[1], t, d ? d[0] + 1 : 0].max
        true
      end
    end

    # true while the token is on the list (any source) and not expired. Never raises.
    def has?(token)
      return false unless token.is_a?(String)

      sync do
        e = @entries[token]
        next false if e.nil?
        next true if expiry(e) > @now.call

        @entries.delete(token)
        false
      end
    rescue StandardError
      false
    end
    alias has has?
    alias include? has? # XDefend.identity_hit asks include?

    # when the token comes off the list (ms epoch), or nil when it is not on it
    def expires_at(token)
      return nil unless token.is_a?(String)

      sync do
        e = @entries[token]
        next nil if e.nil?

        x = expiry(e)
        x > @now.call ? x : nil
      end
    end

    # take one token off every source (your one-step release, AVAD section 6) and keep a tombstone for
    # max_ttl_seconds: a restart cache made before the release never brings it back. true = it was on the list.
    def remove(token)
      return false unless IdentityList.token?(token)

      sync do
        t = @now.call
        e = @entries.delete(token)
        x = e ? expiry(e) : 0
        tomb(token, t, cap_at(t), t)
        x > t
      end
    end

    def size
      sync do
        purge(@now.call)
        @entries.size
      end
    end
    alias length size

    # a LOCAL restart cache of this list, JSON-safe: {format, origin, generation, entries: [{token, expires, at}],
    # removed: [{token, at, until}], orderAt, orders: [{token, expires}]} (ms epoch; orderAt = issuedAt of the last
    # console order applied, nil when none). Each call is numbered above any generation this list made or loaded.
    def snapshot
      sync do
        t = @now.call
        purge(t)
        out = []
        ords = []
        @entries.each do |k, e|
          out << { "token" => k, "expires" => e[0], "at" => e[1] } if e[0] > t
          ords << { "token" => k, "expires" => e[2] } if e[2] > t
        end
        gone = @tombs.select { |_, x| x[1] > t }.map { |k, x| { "token" => k, "at" => x[0], "until" => x[1] } }
        [out, ords, gone].each { |rows| rows.sort_by! { |r| r["token"] } }
        @generation += 1
        { "format" => FORMAT, "origin" => @origin, "generation" => @generation, "entries" => out, "removed" => gone,
          "orderAt" => @last_order_at == -Float::INFINITY ? nil : @last_order_at, "orders" => ords }
      end
    end

    # restore this list's OWN snapshot (after a restart: build the list with the same origin_id). Another origin, a bad
    # format, a missing generation or one not above every generation this list made or loaded = ArgumentError, nothing
    # changed. It MERGES: nothing held is erased; its releases drop only entries caught at or before them; an entry
    # caught at or before a known release is skipped; the console part is taken only when its orderAt is newer than the
    # last order applied here (and not more than 300 s ahead). The whole snapshot is validated before anything changes.
    # Returns how many entries were taken.
    def load(snap)
      raise ArgumentError, "identity list: load needs a #{FORMAT} snapshot" unless snap.is_a?(Hash) && snap["format"] == FORMAT && snap["entries"].is_a?(Array)
      raise ArgumentError, "identity list: load needs a snapshot with an origin" unless IdentityList.origin?(snap["origin"])
      raise ArgumentError, "identity list: load takes only this list's own snapshot (same origin_id); share across guards with signed console orders" if snap["origin"] != origin
      raise ArgumentError, "identity list: snapshot removed must be a list" if snap.key?("removed") && !snap["removed"].is_a?(Array)
      raise ArgumentError, "identity list: snapshot orders must be a list" if snap.key?("orders") && !snap["orders"].is_a?(Array)

      gen = snap["generation"]
      raise ArgumentError, "identity list: snapshot generation must be a whole number" unless IdentityList.count?(gen)

      order_at = snap["orderAt"]
      raise ArgumentError, "identity list: snapshot orderAt must be a whole number or null" if !order_at.nil? && !IdentityList.count?(order_at)

      removed = snap["removed"] || []
      orders = snap["orders"] || []
      sync do
        raise ArgumentError, "identity list: snapshot is not newer than one this list already made or loaded" if gen <= @generation

        t = @now.call
        skew = LIMITS["order_skew_seconds"] * 1000
        num = IdentityList.method(:num?)
        tok = IdentityList.method(:token?)
        gone = []
        take = []
        ords = []
        removed.first(@max_entries).each do |r|
          next unless r.is_a?(Hash) && tok.call(r["token"]) && num.call(r["at"]) && num.call(r["until"])
          next if r["until"] <= t || r["at"] > t # dated after now: skipped, never clamped (never removes a later catch)

          gone << [r["token"], r["at"], [r["until"], cap_at(t)].min]
        end
        snap["entries"].first(@max_entries).each do |x|
          next unless x.is_a?(Hash) && tok.call(x["token"]) && num.call(x["expires"]) && x["expires"] > t
          next unless num.call(x["at"]) && x["at"] <= t + skew

          take << [x["token"], [x["expires"], cap_at(t)].min, x["at"]]
        end
        newer = !order_at.nil? && order_at > @last_order_at && order_at <= (t / 1000).floor + LIMITS["order_skew_seconds"]
        if newer
          orders.first(@max_entries).each do |x|
            next unless x.is_a?(Hash) && tok.call(x["token"]) && num.call(x["expires"]) && x["expires"] > t

            d = @tombs[x["token"]]
            next if d && order_at.to_i * 1000 <= d[0] # released here after that order was issued (seconds vs ms): stale

            ords << [x["token"], [x["expires"], cap_at(t)].min]
          end
        end
        # validated: now mutate
        @generation = gen.to_i
        gone.each do |token, at, till|
          tomb(token, at, till, t)
          honour(token, at)
        end
        n = 0
        take.each do |token, exp, at|
          d = @tombs[token]
          next if d && at <= d[0] # caught before a release we know of: stale

          e = entry(token, t)
          e[0] = [e[0], exp].max
          e[1] = [e[1], at].max
          n += 1
        end
        if newer
          clear_order
          ords.each do |token, exp|
            e = entry(token, t)
            e[2] = [e[2], exp].max
          end
          @last_order_at = order_at.to_i
        end
        n
      end
    end

    # apply your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the header
    # "t=<unix s>,v1=<hex HMAC-SHA-256(order_key, t + '.' + raw_body)>". Returns {"ok" => true, "applied" => n} or
    # {"ok" => false, "reason" => ...}; never raises; on any failure the list is unchanged. The signed order is your
    # console's word: it is applied even over a local release (tombstone).
    def apply_signed_order(raw_body, header)
      return { "ok" => false, "reason" => "not_configured" } unless @order_key.is_a?(String) && @org_id.is_a?(String)

      mx = LIMITS["max_order_bytes"]
      return { "ok" => false, "reason" => "bad_body" } unless raw_body.is_a?(String) && raw_body.bytesize <= mx

      body = raw_body.dup.force_encoding(Encoding::UTF_8)
      return { "ok" => false, "reason" => "bad_body" } unless body.valid_encoding?

      m = HEADER_RE.match(trim_js(header))
      return { "ok" => false, "reason" => "bad_signature" } unless m

      ts = m[1].to_i
      now_s = (sync { @now.call } / 1000).floor
      return { "ok" => false, "reason" => "stale" } if (now_s - ts).abs > LIMITS["order_skew_seconds"]

      want = Identity.hash_identity(@order_key, "#{m[1]}.#{body}") # HMAC-SHA-256 over the UTF-8 bytes (no openssl in the core gem)
      return { "ok" => false, "reason" => "bad_signature" } unless IdentityList.same_hex?(want, m[2])

      j = begin
        JSON.parse(body, allow_nan: false, max_nesting: false)
      rescue JSON::ParserError, EncodingError, SystemStackError
        return { "ok" => false, "reason" => "bad_body" }
      end
      return { "ok" => false, "reason" => "wrong_org" } unless j.is_a?(Hash) && j["orgId"].is_a?(String) && j["orgId"] == @org_id

      ia = j["issuedAt"]
      return { "ok" => false, "reason" => "bad_body" } unless IdentityList.num?(ia) && ia == ia.floor && ia == ts

      sync do
        next({ "ok" => false, "reason" => "replay" }) if ia <= @last_order_at

        ids = j["identities"]
        next({ "ok" => false, "reason" => "bad_body" }) unless ids.is_a?(Array)

        t = @now.call
        take = ids.first(@max_entries).select { |x| x.is_a?(Hash) && IdentityList.token?(x["token"]) }.map { |x| [x["token"], ttl_of(x["ttlSeconds"])] }
        clear_order
        take.each do |token, ttl|
          e = entry(token, t)
          e[2] = [e[2], t + (ttl * 1000)].max
        end
        @last_order_at = ts
        { "ok" => true, "applied" => take.map(&:first).uniq.count { |k| (@entries[k] || [0, 0, 0])[2] > t } } # AUTO-SEC-W13M 18
      end
    rescue StandardError
      { "ok" => false, "reason" => "error" }
    end

    private

    # a forked child: a new Mutex (the parent's may have been held by another thread at fork time) and, unless
    # origin_id was given, a new origin (each worker its own)
    def forked
      return if @pid == Process.pid

      @lock = Mutex.new # before @pid: no thread in the child can see the new pid with the parent's Mutex
      @origin = "o-#{SecureRandom.hex(8)}" unless @origin_given
      @pid = Process.pid
    end

    def sync(&blk)
      forked
      @lock.owned? ? blk.call : @lock.synchronize(&blk)
    end

    def trim_js(h)
      return "" unless h.is_a?(String)

      u = h.dup.force_encoding(Encoding::UTF_8)
      return "" unless u.valid_encoding?

      u.gsub(TRIM_RE, "")
    end

    def cap_at(t)
      t + (@max_ttl * 1000)
    end

    def expiry(e)
      [e[0], e[2]].max
    end

    def ttl_of(v)
      IdentityList.num?(v) ? IdentityList.clamp_int(v, @def_ttl, 1, @max_ttl) : @def_ttl
    end

    def purge(t)
      @entries.delete_if do |_, e|
        e[0] = e[1] = 0 if e[0] <= t
        e[2] = 0 if e[2] <= t
        expiry(e).zero?
      end
      @tombs.delete_if { |_, x| x[1] <= t }
    end

    # at the cap the soonest local-only entry makes room (AUTO-SEC-W13M 18); for a console order or a load, when every
    # entry is held by the order, the soonest of any; for a local catch (local: true) never an entry the console's
    # order holds (AUTO-SEC-W13M 15): false = no room
    def make_room(t, local = false)
      return true if @entries.size < @max_entries

      purge(t)
      return true if @entries.size < @max_entries

      pool = @entries.reject { |_, e| e[2] > t }
      pool = @entries if pool.empty? && !local
      worst = pool.min_by { |_, e| expiry(e) }
      return false unless worst

      @entries.delete(worst[0])
      true
    end

    def entry(token, t, local: false)
      e = @entries[token]
      return e if e
      return nil unless make_room(t, local)

      @entries[token] = [0, 0, 0]
    end

    def tomb(token, at, till, t)
      old = @tombs[token]
      if old
        old[0] = [old[0], at].max
        old[1] = [old[1], till].max
        return
      end
      if @tombs.size >= @max_entries
        @tombs.delete_if { |_, x| x[1] <= t }
        if @tombs.size >= @max_entries
          worst = @tombs.min_by { |_, x| x[1] }
          @tombs.delete(worst[0]) if worst
        end
      end
      @tombs[token] = [at, till]
    end

    def honour(token, at)
      e = @entries[token]
      return if e.nil?

      e[0] = e[1] = 0 if e[0] != 0 && e[1] <= at
      @entries.delete(token) if expiry(e).zero?
    end

    def clear_order
      @entries.delete_if do |_, e|
        e[2] = 0
        expiry(e).zero?
      end
    end
  end

  # Build one shared list. Options (Symbol or String keys, snake_case or camelCase): max_entries, max_ttl_seconds,
  # default_ttl_seconds, org_id + order_key (only for apply_signed_order: the key that signs your console's orders,
  # never the report key), origin_id (this list's restart-cache id; random by default), now (ms since the epoch, tests).
  def self.create_identity_list(opts = nil, **kw)
    o = opts.is_a?(Hash) ? opts.dup : {}
    o.merge!(kw)
    IdentityList.new(o)
  end

  def self.identity_token?(t)
    IdentityList.token?(t)
  end
end
