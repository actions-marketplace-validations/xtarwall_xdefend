# frozen_string_literal: true

require "digest"

# CONTAIN (opt-in, OFF by default): ported from guard.js / python/xdefend/contain.py (the same rules).
#
# Nothing here runs unless the app sets contain: true AND its OWN mode: :block (allow_block not false) AND supplies the
# hook under `trap`. The guard only CALLS the app's own hooks; it never ends a session, rotates a key or switches
# anything off itself. No network code and no dependency.
#
#   on_evict.call(identity, ctx)    identity = your identify.call(env) -> {user_id:, session_id:} (server-verified only)
#   on_rotate.call(key_ref, ctx)    key_ref = trap[:keys][canary decoy id] (your own reference, never the canary value)
#   on_isolate.call(component, ctx) component = trap[:components][decoy id] (a route decoy also needs isolate_on_route)
#   ctx = {"reason", "decoy_id", "source", "method", "path" (no query), "at"}, frozen; path at most 512 characters,
#   source 64, method 16, decoy_id 256. The identity is passed WHOLE (never cut short); one whose user_id or session_id
#   is over IDENTITY_MAX_BYTES bytes is refused (no identity: nothing evicted or isolated) and reported to on_error.
#
# Hooks never run on the request path and run independently: each hook call gets its own Thread, so a stalled hook
# never holds back a later one. At most LIVE_MAX calls of EACH hook hold a running slot (stalled evicts never block a
# rotate; a call still running after ROTATING_MS frees its slot) and at most ALIVE_FACTOR x LIVE_MAX threads are alive
# at once, stalled ones included (past that a hook is not started; the block itself still applies);
# a thread cannot be stopped safely in Ruby (Timeout raises into arbitrary code), so give your hook its own timeout. A
# raise goes to on_error and never changes the answer; a call that cannot start (its running limit reached, or
# Thread.new raising) is counted failed, frees its dedupe entry (a later hit retries) and goes to on_error.
# The tarpit: one bounded sleep per tarpitted answer (a decoy route's 404, an already-blocked source's 403). Every Rack
# wait occupies a server thread, so at most 1 waits at once unless you set max_concurrent yourself; at most ONE waiting
# request per source (keyed as the guard keys a source: an IPv6 address by its /64, IPv4-mapped IPv6 as IPv4); none on
# a single-threaded server (rack.multithread false); no free slot = no wait (fail open).
module XDefend
  module Contain
    SEEN_MAX = 10_000          # per hook: the dedupe table never grows past this (oldest key leaves first)
    IDENTITY_MAX_BYTES = 4096  # a user_id / session_id longer than this (UTF-8 bytes) is refused, never cut short
    ROTATING_MS = 600_000      # an in-flight rotate holds its key at most this long (as PHP's ROTATING_TTL); then stale
    LIVE_MAX = 256             # per hook: its threads holding a running slot; past this a call is not started (failed)
    ALIVE_FACTOR = 4           # per hook: threads really alive (reclaimed stalled ones included) stay under 4 x LIVE_MAX;
                               # at it a hook is not started (on_error told; the block / tarpit / mark still applies)
    HOOKS = %w[identify on_evict on_rotate on_isolate].freeze
    CAMEL = { "identify" => "identify", "on_evict" => "onEvict", "on_rotate" => "onRotate", "on_isolate" => "onIsolate",
              "keys" => "keys", "components" => "components", "isolate_on_route" => "isolateOnRoute",
              "dedupe_seconds" => "dedupeSeconds", "max_per_minute" => "maxPerMinute", "tarpit" => "tarpit",
              "delay_ms" => "delayMs", "max_concurrent" => "maxConcurrent", "slam" => "slam",
              "case_sensitive_paths" => "caseSensitivePaths" }.freeze
    NONPRINT = /[^!-~]/.freeze

    # an option by its snake_case or camelCase name, as a String or a Symbol key (snake wins); nil when absent
    def self.get(o, snake)
      return nil unless o.is_a?(Hash)
      [snake, CAMEL.fetch(snake, snake)].each do |n|
        v = o[n]
        v = o[n.to_sym] if v.nil?
        return v unless v.nil?
      end
      nil
    end

    # a finite number (true/false are not) clamped to [lo, hi], else the default
    def self.clamp(v, default, lo, hi)
      return default unless v.is_a?(Numeric) && v.real? && (!v.is_a?(Float) || v.finite?)
      [lo, [hi, v].min].max
    end

    # a non-empty String (or a finite number, as text) capped at n characters (nil = whole); anything else is nil
    def self.cap_str(v, n)
      s = if v.is_a?(String) && !v.empty? then v
          elsif v.is_a?(Integer) then v.to_s
          elsif v.is_a?(Float) && v.finite? then (v == v.floor ? v.to_i.to_s : v.to_s)
          end
      return nil if s.nil?
      n.nil? ? s : s[0, n]
    end

    # the path of a request target: no query or fragment, printable ASCII only, at most 512 characters
    def self.path_of(u)
      s = u.nil? ? "/" : u.to_s.dup.force_encoding(Encoding::BINARY)
      if s.match?(%r{\Ahttps?://}i)
        m = s.match(%r{\Ahttps?://[^/?#]*(/[^?#]*)?}i)
        s = (m && m[1]) || "/"
      end
      s = s.split(/[?#]/, 2)[0].to_s
      out = (s.start_with?("/") ? s : "/").gsub(NONPRINT, "")[0, 512]
      out.empty? ? "/" : out.force_encoding(Encoding::UTF_8)
    end

    # a header value (lower-cased, trimmed; "" when absent) from the guard's lower-case header Hash
    def self.hdr(h, n)
      Rules.header_of(h, n).to_s.strip.downcase
    rescue StandardError
      ""
    end

    # a header is there at all (an empty value counts); headers that cannot be read count as a browser
    def self.present?(h, n)
      return false if h.nil?
      !(h[n].nil? && h[n.to_sym].nil?)
    rescue StandardError
      true
    end

    def self.host_of(u)
      m = u.match(%r{\A(https?)://([^/?#@]*@)?([^/?#]*)})
      return nil if m.nil? || m[3].empty?
      oh = m[3]
      oh = oh[0..-5] if m[1] == "https" && oh.end_with?(":443")
      oh = oh[0..-4] if m[1] == "http" && oh.end_with?(":80")
      oh
    end

    # a decoy-ROUTE hit or a honey read may evict or isolate only for your own page's script calling your own origin:
    # Sec-Fetch-Site same-origin with mode cors / same-origin and dest empty; a browser without Sec-Fetch-* must send
    # an Origin whose host is the Host header. A link, an <img>, a prefetch or a form from another site never qualifies.
    def self.same_origin_script?(h)
      site = hdr(h, "sec-fetch-site")
      return site == "same-origin" && %w[cors same-origin].include?(hdr(h, "sec-fetch-mode")) && hdr(h, "sec-fetch-dest") == "empty" unless site.empty?
      origin = hdr(h, "origin")
      host = hdr(h, "host")
      return false if origin.empty? || host.empty? || origin == "null"
      m = origin.match(%r{\A[a-z][a-z0-9+.-]*://([^/?#@]*@)?([^/?#]*)})
      return false if m.nil? || m[2].empty?
      oh = m[2]
      oh = oh[0..-5] if origin.start_with?("https://") && oh.end_with?(":443")
      oh = oh[0..-4] if origin.start_with?("http://") && oh.end_with?(":80")
      oh == host
    end

    # the request looks like a browser's: any Sec-Fetch-* header, an Origin (also "null" or empty),
    # Upgrade-Insecure-Requests, or a Referer that is not this origin (unreadable, or no Host to compare: a mark)
    def self.browser_marked?(h)
      return true if %w[sec-fetch-site sec-fetch-mode sec-fetch-dest sec-fetch-user].any? { |n| !hdr(h, n).empty? }
      return true if present?(h, "origin") || present?(h, "upgrade-insecure-requests")
      if present?(h, "referer")
        host = hdr(h, "host")
        return host.empty? || host_of(hdr(h, "referer")) != host
      end
      false
    end

    # the evict dedupe key: SHA-256 of the length-prefixed WHOLE values (nil is "-"); the same key every port uses
    def self.identity_key(sid, uid)
      parts = [sid, uid].map do |v|
        if v.nil? then "-".b
        else
          b = v.dup.force_encoding(Encoding::BINARY)
          "#{b.bytesize}:".b + b
        end
      end
      Digest::SHA256.hexdigest(parts.join("|".b))
    end

    def self.table(v)
      return {} unless v.is_a?(Hash)
      out = {}
      v.each do |k, x|
        next unless (k.is_a?(String) || k.is_a?(Symbol)) && x.is_a?(String) && !x.empty? && x.length <= 256
        out[k.to_s] = x
        break if out.size >= 1000
      end
      out
    end

    # one bounded wait per tarpitted answer (see the module comment)
    class Tarpit
      attr_reader :delay_ms, :max_concurrent

      def initialize(cfg, key_of = nil)
        c = cfg.is_a?(Hash) ? cfg : {}
        @key_of = key_of.respond_to?(:call) ? key_of : ->(_s) { nil }
        @delay_ms = Contain.clamp(Contain.get(c, "delay_ms"), 5000, 0, 30_000)
        explicit = Contain.clamp(Contain.get(c, "max_concurrent"), nil, 1, 1024)
        # a Rack wait always occupies a server thread: 1 at once unless the app chose a number itself
        @max_concurrent = (explicit.nil? ? 1 : explicit).to_i
        @lock = Mutex.new
        @sources = {}
        @active = @applied = @skipped = @peak = 0
      end

      # the per-source key: the guard's source key (same /64, IPv4-mapped as IPv4), else the raw value; nil = none
      def key(source)
        return nil unless source.is_a?(String) && !source.empty?
        k = begin
          @key_of.call(source)
        rescue StandardError
          nil
        end
        k.is_a?(String) && !k.empty? ? k : source
      end

      # sleep delay_ms (at most), unless single-threaded, no slot is free or this source already waits.
      # true = a slot was used
      def hold(source: nil, multithread: true)
        k = key(source)
        took = @lock.synchronize do
          if !multithread || @delay_ms <= 0 || @active >= @max_concurrent || (!k.nil? && @sources.key?(k))
            @skipped += 1
            false
          else
            @active += 1
            @applied += 1
            @sources[k] = true unless k.nil?
            @peak = @active if @active > @peak
            true
          end
        end
        return false unless took
        begin
          sleep(@delay_ms / 1000.0)
        ensure
          @lock.synchronize do
            @active -= 1
            @sources.delete(k) unless k.nil?
          end
        end
        true
      end

      def stats
        @lock.synchronize do
          { "active" => @active, "applied" => @applied, "skipped" => @skipped, "peak" => @peak,
            "delay_ms" => @delay_ms, "max_concurrent" => @max_concurrent }
        end
      end
    end

    # the app's contain hooks: deduped per (hook, key) for dedupe_seconds, capped per hook per minute (one hook's flood
    # never uses up another's room), each call on its own thread, at most LIVE_MAX of each hook running at once
    class Hooks
      attr_reader :identify, :keys, :components, :route_isolate

      def initialize(trap, on_error, now, slot_now = now)
        @on_error = on_error
        @now = now
        @slot_clock = slot_now # slot age: monotonic unless the app injected its own clock
        @hooks = { "evict" => Contain.get(trap, "on_evict"), "rotate" => Contain.get(trap, "on_rotate"),
                   "isolate" => Contain.get(trap, "on_isolate") }
        @identify = Contain.get(trap, "identify")
        @keys = Contain.table(Contain.get(trap, "keys"))
        @components = Contain.table(Contain.get(trap, "components"))
        r = Contain.get(trap, "isolate_on_route")
        @route_isolate = r.is_a?(Array) ? r.select { |x| x.is_a?(String) || x.is_a?(Symbol) }.first(1000).map(&:to_s) : []
        if !@route_isolate.empty? && @identify.nil?
          on_error.call(RuntimeError.new("live guard: trap.isolate_on_route needs trap.identify (a route isolates only for a verified identity); no route will isolate"))
        end
        @per_minute = Contain.clamp(Contain.get(trap, "max_per_minute"), 30, 1, 1000)
        @dedupe_ms = Contain.clamp(Contain.get(trap, "dedupe_seconds"), 300, 10, 86_400) * 1000
        @per = @hooks.keys.to_h { |k| [k, { seen: {}, win_at: -Float::INFINITY, win_n: 0 }] }
        @rotated = {}
        @inflight = {} # [kind, key] -> this call's own hold (every kind; ROTATING_MS stale bound)
        @type_warned = false
        @lock = Mutex.new
        @live = {} # thread -> kind
        # thread -> [kind, start ms]: its running slot. Whoever deletes it frees the slot (the call's end, or the 600 s
        # reclaim in start), so a late return never frees a slot twice and stalled hooks never hold all LIVE_MAX
        @slots = {}
        @live_n = @hooks.keys.to_h { |k| [k, 0] }
        # this hook's threads really alive: +1 at the reservation, -1 only when the thread ends (or never started);
        # the reclaim never lowers it
        @alive_n = @hooks.keys.to_h { |k| [k, 0] }
        @live_max = LIVE_MAX # an ivar so tests can lower it
        @called = @deduped = @dropped = @failed = @rearmed = 0
        @spawn = ->(&blk) { Thread.new(&blk) } # replaced in tests to prove a start failure is cleaned up
      end

      attr_writer :spawn

      def evict?
        !@hooks["evict"].nil?
      end

      # dedupe + cap for one hook call; true = the call goes ahead (counted as called)
      def take(kind, key)
        return false if @hooks[kind].nil?
        t = @now.call
        k = key.to_s
        full = false
        stale = nil
        @lock.synchronize do
          st = @per[kind]
          last = st[:seen][k]
          # a thread that never returns must not block rotation for good: a hold older than ROTATING_MS is stale
          # (every kind: an evict / isolate still running past dedupe_seconds is not started again; a stale hold is
          # re-armed and counted in "rearmed")
          held = @inflight[[kind, k]]
          if (kind == "rotate" && @rotated.key?(k)) || (held && t - held[:at] < ROTATING_MS)
            @deduped += 1
            return false
          end
          if !last.nil? && t - last < @dedupe_ms
            @deduped += 1
            return false
          end
          st[:win_at], st[:win_n] = t, 0 if t - st[:win_at] >= 60_000
          full = st[:win_n] >= @per_minute
          if full
            @dropped += 1
          else
            st[:win_n] += 1
            st[:seen].delete(k)
            st[:seen].delete(st[:seen].first[0]) if st[:seen].size >= SEEN_MAX
            st[:seen][k] = t
            stale = held
            @rearmed += 1 if stale
            @inflight[[kind, k]] = { at: t } # this call's own hold: only it frees it (done compares identity)
            @called += 1
          end
        end
        if stale
          what = { "rotate" => "key reference", "evict" => "identity" }.fetch(kind, "component")
          @on_error.call(RuntimeError.new("live guard: a contain #{kind} of this #{what} has not returned after #{((t - stale[:at]) / 1000).round} s; started again (the earlier call may still be running)"))
        end
        if full
          @on_error.call(RuntimeError.new("live guard: contain #{kind} cap (#{@per_minute} a minute) reached; hook not called"))
          return false
        end
        true
      end

      # identify.call(request) on the hit request only; a raise = no identity (logged). Values are passed whole; one
      # over IDENTITY_MAX_BYTES bytes = no identity (on_error told), never a cut-short id
      def identity(req)
        r = nil
        unless @identify.nil?
          begin
            r = @identify.call(req)
          rescue StandardError => e
            @on_error.call(e)
            r = nil
          end
        end
        uid = sid = nil
        if r.is_a?(Hash)
          begin
            raw = [Contain.get(r, "user_id") || r["userId"] || r[:userId], Contain.get(r, "session_id") || r["sessionId"] || r[:sessionId]]
            uid, sid = raw.map { |v| Contain.cap_str(v, nil) }
            if raw.zip([uid, sid]).any? { |v, c| !v.nil? && v != "" && c.nil? } && !@type_warned
              @type_warned = true
              @on_error.call(RuntimeError.new("live guard: trap.identify returned a user_id / session_id that is not a string or number; that value is not used"))
            end
          rescue StandardError => e
            @on_error.call(e)
          end
          if [uid, sid].any? { |v| !v.nil? && v.bytesize > IDENTITY_MAX_BYTES }
            @on_error.call(RuntimeError.new("live guard: trap.identify returned a user_id / session_id over #{IDENTITY_MAX_BYTES} bytes; refused (no identity used, nothing evicted or isolated)"))
            uid = sid = nil
          end
        end
        { "user_id" => uid&.dup&.freeze, "session_id" => sid&.dup&.freeze }.freeze
      end

      # run each hook call of one containment on its own thread; calls = [[kind, key, args]]
      def run(calls)
        calls.each do |kind, key, args, after|
          start(kind, key, args, after)
        rescue Exception => e # rubocop:disable Lint/RescueException -- a start failure never escapes the guard
          not_started(kind, key, e.is_a?(StandardError) ? e : RuntimeError.new("live guard: contain #{kind} hook not started: #{e.inspect}"))
        end
      end

      # order: reclaim (count only), slot cap, alive ceiling, reserve + start; then the freed slots are told ONCE (with
      # the count). Everything after the reservation is under ensure with a started flag, so a raise, a throw or
      # Thread#kill can never leak it (AUTO-SEC-W11A item 8)
      def start(kind, key, args, after = nil)
        at = slot_now
        freed = 0
        refuse = nil
        reserved = started = false
        th = nil
        alive_max = ALIVE_FACTOR * @live_max
        @lock.synchronize do
          if @live_n[kind] >= @live_max # at the cap: calls started ROTATING_MS ago or more free their slots
            @slots.delete_if do |_th, (k, t0)|
              next false unless k == kind && at - t0 >= ROTATING_MS

              @live_n[kind] -= 1
              freed += 1
              true
            end
          end
          if @live_n[kind] >= @live_max
            refuse = "live guard: #{@live_max} contain #{kind} hooks still running; #{kind} hook not started"
          elsif @alive_n[kind] >= alive_max
            refuse = "live guard: #{alive_max} contain #{kind} hook calls still alive (stalled ones included); #{kind} hook not started (the containment itself still applies)"
          else
            @live_n[kind] += 1
            @alive_n[kind] += 1
            reserved = true
          end
        end
        begin
          raise RuntimeError, refuse if refuse

          hold = @lock.synchronize { @inflight[[kind, key.to_s]] } # taken just now, on this thread
          gate = Queue.new
          th = @spawn.call do
            gate.pop # registered in @live first
            run_one(kind, key, args, hold, after)
          end
          raise RuntimeError, "live guard: contain #{kind} hook not started" unless th.is_a?(Thread)

          @lock.synchronize do
            @live[th] = kind
            @slots[th] = [kind, at]
          end
          started = true
          gate << true
        ensure
          if reserved && !started
            @lock.synchronize do
              @live.delete(th) if th
              @slots.delete(th) if th
              @live_n[kind] -= 1
              @alive_n[kind] -= 1
            end
          end
          tell_freed(kind, freed)
        end
      end

      def tell_freed(kind, freed)
        return if freed.zero?

        @on_error.call(RuntimeError.new("live guard: #{freed} contain #{kind} hook call(s) have not returned after #{ROTATING_MS / 1000} s; their running slots are freed (the calls may still be running)"))
      rescue Exception # rubocop:disable Lint/RescueException -- a report never undoes a start or leaks a reservation
        nil
      end

      def run_one(kind, key, args, hold = nil, after = nil)
        @lock.synchronize { (s = @per[kind][:seen]).key?(key) && (s[key] = @now.call) } # stamped when it starts
        ok = false
        begin
          @hooks[kind].call(*args)
          ok = true
        rescue Exception => e # rubocop:disable Lint/RescueException -- a hook's raise never escapes the guard
          begin
            @on_error.call(e)
          rescue StandardError
            nil
          end
        end
        done(kind, key, ok, hold)
        succeeded(after) if ok
      ensure
        @lock.synchronize do
          @alive_n[kind] -= 1 if @live.delete(Thread.current)
          @live_n[kind] -= 1 if @slots.delete(Thread.current)
        end
      end

      # the hook returned: tell the owner (a response event); a raise here never escapes
      def succeeded(after)
        after&.call
      rescue StandardError => e
        begin
          @on_error.call(e)
        rescue StandardError
          nil
        end
      end

      # the start time of a slot (ms); a broken clock: held until the call ends, as before
      def slot_now
        Float(@slot_clock.call)
      rescue StandardError
        Float::INFINITY
      end

      def not_started(kind, key, err)
        @lock.synchronize { @per[kind][:seen].delete(key.to_s) }
        done(kind, key.to_s, false)
        @on_error.call(err)
      end

      # hold = the call's own rotate hold (nil = taken but never started: freed as is); a call that outlived
      # ROTATING_MS and was started again never frees the newer call's hold
      def done(kind, key, ok, hold = nil)
        @lock.synchronize do
          fk = [kind, key.to_s]
          @inflight.delete(fk) if hold.nil? || @inflight[fk].equal?(hold)
          @rotated[key] = true if kind == "rotate" && ok
          @failed += 1 unless ok
        end
      end

      # wait (up to timeout seconds) until every hook started so far has returned (tests; never on the request path)
      def drain(timeout = 5.0)
        stop = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        loop do
          ths = @lock.synchronize { @live.keys }
          return true if ths.empty?
          ths.each { |t| t.join([0, stop - Process.clock_gettime(Process::CLOCK_MONOTONIC)].max) }
          return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= stop
        end
      end

      def stats
        # alive: per kind, calls really unfinished (stalled ones included); saturated: some kind is at its alive ceiling,
        # so its new calls are not started until calls return. The same shape in every port (decision 11+12 (a)).
        @lock.synchronize do
          alive = %w[evict rotate isolate].to_h { |k| [k, @alive_n.fetch(k, 0)] }
          { "called" => @called, "deduped" => @deduped, "dropped" => @dropped, "failed" => @failed, "rearmed" => @rearmed,
            "alive" => alive, "saturated" => alive.values.any? { |v| v >= ALIVE_FACTOR * @live_max } }
        end
      end
    end

    # CONTAIN, on a high-confidence signal only: the request that ITSELF hit a decoy route, presented a canary key, or
    # read a honey record. A canary always rotates; it isolates or evicts only for a same-origin script request, or a
    # request with no browser marks that carries no ambient browser credentials (no Cookie, not HTTP Basic). A route hit
    # or a honey read acts only on a same-origin script request carrying a verified identity.
    def self.contain_for(c, now_v, reason, info, decoy_id, kind, req, basic = false, told: nil)
      # told.call(taken) -> the callable run once that hook SUCCEEDED (a response event); nil = nobody told
      after = ->(taken) { told&.call(taken) }
      return unless decoy_id.is_a?(String)
      at = now_v.is_a?(Float) && now_v.finite? && now_v == now_v.floor ? now_v.to_i : now_v
      ctx = { "reason" => reason, "decoy_id" => decoy_id[0, 256], "source" => cap_str(info["ip"], 64),
              "method" => cap_str(info["method"], 16), "path" => path_of(info["url"]), "at" => at }.freeze
      canary = kind == "canary"
      calls = []
      begin
        if canary
          ref = c.keys[decoy_id]
          # started at once, BEFORE identify runs app code: a raise, a throw or a kill there never skips the rotate or
          # leaves its key marked rotating (REVIEW-AUTO-XD026 item 2); inside the begin, so one landing between take
          # and run frees it too (REVIEW-XD-PR84 item 11; a stale hold also expires after ROTATING_MS)
          if ref && c.take("rotate", ref)
            calls << ["rotate", ref, [ref, ctx], after.call("key_rotate")]
            run, calls = calls, []
            c.run(run)
          end
        end
        h = info["headers"]
        if same_origin_script?(h) || (canary && !basic && !present?(h, "cookie") && !browser_marked?(h))
          comp = c.components[decoy_id]
          want_isolate = !comp.nil? && (kind != "route" || c.route_isolate.include?(decoy_id))
          if want_isolate || c.evict?
            if c.identify.nil?
              calls << ["isolate", comp, [comp, ctx], after.call("component_isolate")] if canary && want_isolate && c.take("isolate", comp)
            else
              ident = c.identity(req.nil? ? info : req)
              known = !ident["session_id"].nil? || !ident["user_id"].nil?
              calls << ["isolate", comp, [comp, ctx], after.call("component_isolate")] if want_isolate && (canary || known) && c.take("isolate", comp)
              if c.evict? && known
                k = identity_key(ident["session_id"], ident["user_id"])
                calls << ["evict", k, [ident, ctx], after.call("session_kill")] if c.take("evict", k)
              end
            end
          end
        end
        run, calls = calls, []
        c.run(run)
      ensure
        # taken but never started (a raise or throw between take and run): free its dedupe entry, count it failed
        calls.each do |kind_, key_, _|
          c.not_started(kind_, key_, RuntimeError.new("live guard: contain #{kind_} hook not started (interrupted)"))
        rescue Exception # rubocop:disable Lint/RescueException
          nil
        end
      end
    end
  end
end
