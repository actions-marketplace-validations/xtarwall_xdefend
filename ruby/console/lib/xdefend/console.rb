# frozen_string_literal: true

# Xtarwall console plug-in for the XDefend Ruby guard, ported from console/console.js and the Python / Go / Rust ports:
# the ONLY part of XDefend for Ruby that talks to the network, kept in its own gem (xdefend-console) so the guard itself
# (gem xdefend) has no network code at all. Standard library only (Net::HTTP, OpenSSL HMAC, JSON).
#
#   reporter = XDefend::Console::Reporter.new(console_url: "https://console.example", org_id: "...", trip_key: "...")
#   guard = XDefend.create(mode: :observe, reporter: reporter, trap: { slam: true })
#
# Reporter: each rule match becomes a minimal signed event (rule id, action, count, method, path without query or
# ;params, IP / ASN / country, user agent, time) POSTed to <console>/api/defend/event; every pull_seconds (default 30;
# 0 = never) a signed pull goes to <console>/api/defend/pull; each slam action (rule_slammed / slam_blocked) becomes a
# signed trap event to <console>/api/defend/trap (at most 256 waiting, 3 retries with the same event id). The console's
# answers are applied ONLY when the one signature header verifies over the exact body bytes (constant time), inside
# +-300 s, declared and actual size at most 1 MB, and the answer names our org; then each field (mode, disable, block
# with its blockSeconds, slam) applies only when its signed time is not older than the newest answer that carried it,
# and a stale pull answer asks for one early re-pull (1 s). Repeats of one (rule, action, guard source key) inside
# coalesce_ms ride along as one event with a count; at most 5,000 sources waiting, 312 per IPv4 /24 | IPv6 /48 and 500
# per IPv4 /16 | IPv6 /32 (every non-IP source one bucket). Events and trap events share max_in_flight - 1 slots in one
# FIFO with slot hand-off; the pull never waits behind them (its own thread and slot; with max_in_flight 1 it takes the
# slot or the head of the FIFO). A 429 / 5xx / unreachable console is retried at most 3 times with the SAME event id,
# then dropped (on_error). Drops at a cap reach on_error at most once a second with a count, never on the request
# thread. Nothing here ever runs on the request thread: the guard's calls only queue work.
#
# DecoyReporter: each decoy touch (trip) becomes a signed report to report_url (raw trip key): timeout 5 s, at most 4
# retries within 20 s (Retry-After honoured, 0-250 ms jitter), at most 100 waiting to retry, 256 outstanding (16 per
# /24 | /48, 25 per /16 | /32, the last 16 only for a network with none open); repeats of one (decoy, source key) in
# coalesce_ms are not sent again (5,000 / 312 / 500 windows); a touch sent without a window is rate-bounded (10/s per
# /16 | /32 burst 20, checked first; 2/s per /24 | /48 burst 4; 50/s in all; a 10/s reserve for a network quiet in its
# /24 | /48 AND its /16 | /32, at most 1/s of it per /16 | /32).
#
# The only traffic is to the URL you configure: no environment proxy, no redirect followed, Accept-Encoding identity
# (the HMAC covers the bytes as sent), ONE deadline (timeout_ms) over the whole exchange including the body; only a hung
# DNS lookup is left to the system resolver. A forked child (Puma cluster with preload_app!, Unicorn) starts with fresh
# locks and empty queues; the parent keeps and sends what it had.

require "json"
require "openssl"
require "securerandom"
require "net/http"
require "uri"
require "xdefend"
require_relative "console/version"

module XDefend
  module Console
    DEFEND_KEY_CONTEXT = "dh-defend-v1"
    DEFEND_SIGNATURE_HEADER = "x-xtarwall-defend-signature"
    DECOY_SIGNATURE_HEADER = "x-xtarwall-signature"
    TOLERANCE_S = 300
    MAX_ANSWER = 1_000_000
    UUID = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/.freeze
    SIG = /\At=(\d{1,12}),v1=([0-9a-f]{64})\z/.freeze
    LOOPBACK = %w[localhost 127.0.0.1 ::1 [::1]].freeze
    CAPS = { "ip" => 64, "country" => 8, "userAgent" => 512, "method" => 16, "path" => 512 }.freeze
    MAX_SOURCES = 5000
    NET_SHARE = MAX_SOURCES / 16
    WIDE_SHARE = 500
    MAX_TRAPS = 256
    MAX_DECOY_OUTSTANDING = 256
    DECOY_NET_OPEN = MAX_DECOY_OUTSTANDING / 16
    DECOY_WIDE_OPEN = MAX_DECOY_OUTSTANDING / 10
    DECOY_QUIET_SLOTS = 16
    UNCOALESCED_NET = [2, 4].freeze
    UNCOALESCED_WIDE = [10, 20].freeze # per IPv4 /16 | IPv6 /32, checked first (rotating /24s or /48s share it)
    UNCOALESCED_ALL = [50, 50].freeze
    UNCOALESCED_QUIET = [10, 10].freeze
    UNCOALESCED_NETS = 1024
    # one /16 | /32's share of the quiet reserve: a paced wide network (a touch every ~110 ms from fresh /24s) stays
    # "quiet" but cannot drain the reserve (W11B-3, console.js UNCOALESCED_QUIET_WIDE)
    UNCOALESCED_QUIET_WIDE = [1, 1].freeze
    # a decoy trip's optional request verdict (console.js requestMeta): known values only
    FETCH_SITES = %w[cross-site same-site same-origin none].freeze
    FETCH_MODES = %w[cors navigate no-cors same-origin websocket].freeze
    PRESENTED_SCHEMES = %w[basic bearer token plain].freeze

    class << self
      # retry waits are multiplied by this (tests shrink it; the computed waits, budgets and caps are the JS ones)
      attr_accessor :delay_scale
    end
    self.delay_scale = 1.0

    # every live reporter, so a forked child gets fresh locks and empty queues (the parent's threads do not exist there)
    LIVE = ObjectSpace::WeakMap.new

    module ForkHook
      def _fork
        pid = super
        if pid.zero?
          LIVE.each_key do |r|
            r.send(:reset_after_fork)
          rescue StandardError
            nil
          end
        end
        pid
      end
    end
    Process.singleton_class.prepend(ForkHook) if Process.respond_to?(:_fork)

    module_function

    def mono
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def clamp(v, d, lo, hi)
      return d.to_f unless v.is_a?(Numeric) && v.to_f.finite?
      [lo, [v.to_f, hi].min].max.to_f
    end

    # base64url (padding optional) -> bytes; "" when unreadable
    def b64url(s)
      t = s.to_s.strip.tr("-_", "+/")
      return "".b unless t.match?(%r{\A[A-Za-z0-9+/]*={0,2}\z})
      (t + "=" * (-t.length % 4)).unpack1("m").b
    rescue StandardError
      "".b
    end

    # https only, except plain http to this machine's loopback names; no user-info
    def require_secure_url!(raw, who, field)
      raise ArgumentError, "#{who}: #{field} must be https://<your console>" unless raw.is_a?(String) && raw.match?(%r{\Ahttps?://[^\s/]+(/\S*)?\z})
      u = begin
        URI.parse(raw)
      rescue URI::Error
        raise ArgumentError, "#{who}: #{field} must be https://<your console> (not a valid URL)"
      end
      raise ArgumentError, "#{who}: #{field} must not carry a user name or password (user@host)" if u.userinfo || raw.split("/", 4)[2].to_s.include?("@")
      return if u.scheme == "https"
      return if u.scheme == "http" && LOOPBACK.include?(u.host.to_s.downcase)
      raise ArgumentError, "#{who}: #{field} must be https:// (plain http:// only for localhost, 127.0.0.1 or [::1] in development)"
    end

    # JS Date.prototype.toISOString
    def iso(ms)
      ms = ms.floor
      Time.at(ms.div(1000), ms % 1000, :millisecond).utc.strftime("%Y-%m-%dT%H:%M:%S.%LZ")
    end

    def num?(v)
      (v.is_a?(Integer) || v.is_a?(Float)) && v.to_f.finite?
    end

    # the source object: nil (JS undefined) left out, every string field a non-empty String cut to its cap
    def src(ip:, asn:, country:, user_agent:, method:, path:)
      out = {}
      { "ip" => ip, "asn" => asn, "country" => country, "userAgent" => user_agent, "method" => method, "path" => path }.each do |k, v|
        if k == "asn"
          out[k] = v if num?(v)
        elsif v.is_a?(String) && !v.empty?
          s = XDefend.ev_text(v)
          out[k] = s.length > CAPS[k] ? s[0, CAPS[k]] : s
        end
      end
      out
    end

    # a decoy trip's optional request verdict, built exactly like console.js requestMeta: the request's Sec-Fetch-Site /
    # Sec-Fetch-Mode and, for a canary, the lowercase header that presented it (req["presentedHeader"]) and its scheme
    # (req["presentedScheme"], only with a header; XDefend::DecoyGuard.presented sets them). Known values only, trimmed
    # (JS trim) and ASCII lower-cased; anything else left out (the console refuses an unknown value); nil when empty.
    def request_meta(req)
      return nil unless req.is_a?(Hash)
      h = req["headers"]
      norm = lambda do |v|
        v.is_a?(String) ? XDefend::Rules.js_trim(XDefend::Rules.to_u(v)).downcase(:ascii) : ""
      rescue StandardError
        ""
      end
      hv = ->(n) { h.respond_to?(:[]) ? norm.call(XDefend::Rules.header_of(h, n)) : "" }
      site = hv.call("sec-fetch-site")
      mode = hv.call("sec-fetch-mode")
      ph = norm.call(req["presentedHeader"])
      sc = norm.call(req["presentedScheme"])
      out = {}
      out["fetchSite"] = site if FETCH_SITES.include?(site)
      out["fetchMode"] = mode if FETCH_MODES.include?(mode)
      if ph.match?(/\A[a-z0-9-]{1,64}\z/)
        out["presentedHeader"] = ph
        out["presentedScheme"] = sc if PRESENTED_SCHEMES.include?(sc)
      end
      out.empty? ? nil : out
    end

    def dumps(obj)
      JSON.generate(obj).b
    end

    def sign(key, t, body)
      OpenSSL::HMAC.hexdigest("SHA256", key, "#{t}.".b + body)
    end

    def retryable?(status)
      status == 429 || status.zero? || status >= 500
    end

    # The default transport: Net::HTTP POST with no proxy (env or otherwise), no redirect followed (a 3xx is the status),
    # Accept-Encoding identity, and ONE deadline over connect, send and the whole answer: a watchdog closes the socket at
    # the deadline, so a console that trickles headers or body cannot hold a slot. Returns [status, headers (lower-case
    # names), body bytes or nil (not a 200, or declared / actual over 1 MB)]; raises when there is no answer.
    HTTP_TRANSPORT = lambda do |url, headers, body, timeout_s|
      u = URI.parse(url)
      deadline = Console.mono + timeout_s
      http = Net::HTTP.new(u.hostname, u.port, nil) # nil: never a proxy (no http_proxy / https_proxy from the environment)
      http.use_ssl = u.scheme == "https"
      http.open_timeout = http.read_timeout = http.write_timeout = timeout_s
      http.keep_alive_timeout = 0
      http.max_retries = 0 if http.respond_to?(:max_retries=)
      timed_out = false
      watchdog = Thread.new do
        left = deadline - Console.mono
        sleep(left) if left.positive?
        timed_out = true
        # past the deadline: keep closing until the exchange ends (killed in ensure), so a socket that only appears after
        # a slow connect or TLS handshake is closed too
        loop do
          begin
            sock = http.instance_variable_get(:@socket)
            io = sock.respond_to?(:io) ? sock.io : sock
            io.close if io && !io.closed?
          rescue StandardError
            nil
          end
          sleep 0.01
        end
      end
      begin
        req = Net::HTTP::Post.new(u.request_uri.empty? ? "/" : u.request_uri,
                                  headers.merge("accept-encoding" => "identity", "connection" => "close"))
        req.body = body
        status = nil
        out_h = nil
        out_b = nil
        # leaving the start block by throw closes the connection: a body not wanted (not a 200, or past 1 MB) is never
        # read to its end
        catch(:done) do
          http.start do |h|
            h.request(req) do |res|
              status = res.code.to_i
              out_h = res.each_header.to_h { |k, v| [k.downcase, v] }
              declared = out_h["content-length"].to_s
              throw :done if status != 200 || (declared.match?(/\A\d+\z/) && declared.to_i > MAX_ANSWER)
              buf = +"".b
              res.read_body do |chunk|
                buf << chunk
                throw :done if buf.bytesize > MAX_ANSWER
              end
              out_b = buf
            end
          end
        end
        raise Net::ReadTimeout, "console call deadline passed" if timed_out
        [status, out_h || {}, out_b]
      rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
        raise Net::ReadTimeout, "console call deadline passed" if timed_out
        raise
      ensure
        watchdog.kill
        begin
          http.finish if http.started?
        rescue StandardError
          nil
        end
      end
    end

    # one scheduler thread (due tasks, ordered by time) feeding at most `workers` worker threads; started on first use
    # and afresh in a forked child
    class Sender
      def initialize(workers, on_error)
        @max = workers
        @on_error = on_error
        reset_after_fork
      end

      def reset_after_fork
        @lock = Mutex.new
        @tick = ConditionVariable.new
        @work = ConditionVariable.new
        @heap = []
        @seq = 0
        @ready = []
        @idle = 0
        @workers = 0
        @busy = 0
        @pid = nil
      end

      # run blk after delay_ms; front (a pull with max_in_flight 1): ahead of every task already due
      def submit(delay_ms = 0, front: false, &blk)
        @lock.synchronize do
          start_locked if @pid != Process.pid
          if delay_ms.positive?
            @seq += 1
            item = [Console.mono + delay_ms / 1000.0, @seq, blk]
            i = @heap.bsearch_index { |x| (x[0] <=> item[0]).nonzero? ? x[0] > item[0] : x[1] > item[1] } || @heap.size
            @heap.insert(i, item)
            @tick.signal
          else
            front ? @ready.unshift(blk) : @ready << blk
            spawn_locked
          end
        end
      end

      def idle?
        @lock.synchronize { @pid != Process.pid || (@heap.empty? && @ready.empty? && @busy.zero?) }
      end

      private

      def start_locked
        @heap = []
        @ready = []
        @idle = @workers = @busy = 0
        Thread.new { loop_timers }
        @pid = Process.pid
      end

      def loop_timers
        loop do
          @lock.synchronize do
            now = Console.mono
            @ready << @heap.shift[2] while !@heap.empty? && @heap[0][0] <= now
            spawn_locked unless @ready.empty?
            wait = @heap.empty? ? nil : [@heap[0][0] - Console.mono, 0.001].max
            @tick.wait(@lock, wait)
          end
        end
      end

      # one worker per ready task beyond the idle ones, up to the cap (a starting worker is never counted idle)
      def spawn_locked
        n = [@ready.size - @idle, @max - @workers].min
        n.times do
          @workers += 1
          begin
            Thread.new { work }
          rescue ThreadError => e
            @workers -= 1
            Thread.new { @on_error.call(e) } rescue nil # rubocop:disable Style/RescueModifier
            break
          end
        end
        @work.broadcast
      end

      def work
        loop do
          blk = @lock.synchronize do
            @idle += 1
            @work.wait(@lock) while @ready.empty?
            @idle -= 1
            @busy += 1
            @ready.shift
          end
          begin
            blk.call
          rescue StandardError => e
            @on_error.call(e)
          ensure
            @lock.synchronize { @busy -= 1 }
          end
        end
      end
    end

    OPTION_ALIASES = { "consoleUrl" => :console_url, "orgId" => :org_id, "tripKey" => :trip_key, "pullSeconds" => :pull_seconds,
                       "timeoutMs" => :timeout_ms, "maxInFlight" => :max_in_flight, "coalesceMs" => :coalesce_ms,
                       "onError" => :on_error, "reportUrl" => :report_url, "maxRetries" => :max_retries }.freeze

    def options(given, known, who)
      o = {}
      given.each do |k, v|
        name = OPTION_ALIASES[k.to_s] || k.to_s.to_sym
        raise ArgumentError, "#{who}: unknown option: #{k}" unless known.include?(name)
        o[name] = v
      end
      o
    end

    # XDefend::Console::Reporter.new(console_url:, org_id:, trip_key:, pull_seconds: 30, timeout_ms: 3000,
    # max_in_flight: 16, coalesce_ms: 5000, transport: nil, now: nil (ms), on_error: nil). One reporter per guard.
    # transport.call(url, headers, body, timeout_s) -> [status, headers (lower-case names), body bytes or nil].
    class Reporter
      KNOWN = %i[console_url org_id trip_key pull_seconds timeout_ms max_in_flight coalesce_ms transport now on_error].freeze
      DROP_WHY = ["too many distinct sources waiting", "too many sources waiting from one network",
                  "too many sources waiting from one wide network", "too many trap events waiting"].freeze

      def initialize(**given)
        o = Console.options(given, KNOWN, "console reporter")
        Console.require_secure_url!(o[:console_url], "console reporter", "console_url")
        raise ArgumentError, "console reporter: org_id must be a UUID" unless o[:org_id].is_a?(String) && UUID.match?(o[:org_id])
        trip = o[:trip_key].is_a?(String) ? Console.b64url(o[:trip_key]) : "".b
        raise ArgumentError, "console reporter: trip_key must be at least 32 bytes (base64url, from the console)" if trip.bytesize < 32
        @org = o[:org_id].dup.freeze
        @key = OpenSSL::HMAC.digest("SHA256", trip, DEFEND_KEY_CONTEXT)
        base = o[:console_url].sub(%r{/+\z}, "")
        @event_url = "#{base}/api/defend/event"
        @pull_url = "#{base}/api/defend/pull"
        @trap_url = "#{base}/api/defend/trap"
        @pull_ms = Console.clamp(o[:pull_seconds], 30, 0, 3600) * 1000
        @timeout_s = Console.clamp(o[:timeout_ms], 3000, 100, 30_000) / 1000.0
        @max_in_flight = Console.clamp(o[:max_in_flight], 16, 1, 256).to_i
        @coalesce_ms = Console.clamp(o[:coalesce_ms], 5000, 0, 60_000)
        @transport = o[:transport].respond_to?(:call) ? o[:transport] : HTTP_TRANSPORT
        @clock = o[:now].respond_to?(:call) ? o[:now] : -> { Process.clock_gettime(Process::CLOCK_REALTIME, :float_millisecond) }
        @last_now = 0.0
        @user_on_error = o[:on_error].respond_to?(:call) ? o[:on_error] : nil
        @sink = nil
        @newest = {} # per field: the signed t of the newest answer that carried it (survives fork)
        @repulled = @early_next = false
        @ev_cap = [1, @max_in_flight - 1].max
        # one worker more than the POSTs that can hold a slot, so timers never wait behind posts
        @sender = Sender.new(@max_in_flight + 1, method(:on_error))
        reset_state
        LIVE[self] = true
      end

      def inspect
        "#<XDefend::Console::Reporter #{@event_url.sub(%r{/api/defend/event\z}, '')}>"
      end
      alias to_s inspect

      # called once by the guard it is passed to; the guard hands over the only way to apply a verified answer
      def attach(sink)
        raise "console reporter: already attached to a guard (create one reporter per guard)" unless @sink.nil?
        raise ArgumentError, "console reporter: attach needs the guard's sink" unless sink.respond_to?(:apply)
        @sink = sink
      end

      # report one match: the first of a (rule, action, source) goes at once, repeats inside coalesce_ms ride along later
      # as a count. Queues only.
      def event(rule_id, action, info)
        return nil unless info.is_a?(Hash)
        keys = XDefend.source_keys(info["ip"])
        net, wide = keys ? [keys[1], keys[2]] : ["-", "-"]
        k = "#{rule_id}|#{action}|#{keys ? keys[0] : '-'}"
        e = nil
        first = nil
        @lock.synchronize do
          e = @entries[k]
          if e.nil?
            return drop(DROP_WHY[0]) if @entries.size >= MAX_SOURCES
            return drop(DROP_WHY[1]) if (@nets[net] || 0) >= NET_SHARE
            return drop(DROP_WHY[2]) if (@wides[wide] || 0) >= WIDE_SHARE
            t = now
            e = { k: k, net: net, wide: wide, rule_id: rule_id.to_s, action: action.to_s, info: info.dup, pending: 0, retries: 0,
                  retry: nil, timer: true, waiting: false, sending: 1, not_before: 0.0, sent_at: t }
            @entries[k] = e
            @nets[net] = (@nets[net] || 0) + 1
            @wides[wide] = (@wides[wide] || 0) + 1
            first = { id: SecureRandom.uuid, n: 1, first: t, sent: false }
          else
            e[:pending] += 1
          end
        end
        if first
          @sender.submit do
            send_batch(e, first)
            @lock.synchronize { e[:timer] = false }
            schedule(e) # closes the entry (or flushes what came in meanwhile) after coalesce_ms
          end
        else
          schedule(e)
        end
        nil
      end

      # called by the guard on each request: starts a pull when one is due
      def tick
        maybe_pull
      end

      # pull now, whatever pull_seconds says (a pull already running counts); nothing with pull_seconds 0
      def pull
        return nil if @pull_ms.zero?
        @lock.synchronize { @last_pull = -Float::INFINITY }
        maybe_pull
      end

      # one signed slam event (rule_slammed / slam_blocked); the same event id on every retry. Queues only.
      def trap(kind, info)
        return nil unless %w[rule_slammed slam_blocked].include?(kind) && info.is_a?(Hash)
        @lock.synchronize do
          return drop(DROP_WHY[3]) if @traps >= MAX_TRAPS
          @traps += 1
        end
        ref = info["ref"]
        body = { "v" => 1, "orgId" => @org, "eventId" => SecureRandom.uuid, "kind" => kind,
                 "ref" => ref.is_a?(String) && UUID.match?(ref) ? ref : nil,
                 "count" => Console.clamp(info["count"], 1, 1, 100_000).floor, "observedAt" => Console.iso(now),
                 "source" => Console.src(ip: info["ip"], asn: info["asn"], country: info["country"], user_agent: info["userAgent"],
                                         method: info["method"], path: info["path"]) }
        attempt = nil
        post = lambda do |i| # holding a slot
          status = 0
          begin
            status = post_signed(@trap_url, body)
          ensure
            release
          end
          if !Console.retryable?(status)
            on_error(RuntimeError.new("console reporter: trap event refused (status #{status})")) if status != 200
          elsif i < 3
            @sender.submit(1000 * (2**i) * Console.delay_scale) { attempt.call(i + 1) }
            next
          else
            on_error(RuntimeError.new("console reporter: trap event not accepted; dropped"))
          end
          @lock.synchronize { @traps -= 1 }
        end
        attempt = ->(i) { post.call(i) if acquire(-> { post.call(i) }) }
        @sender.submit { attempt.call(0) }
        nil
      end

      # wait at most timeout seconds for every report still queued or in flight (tests; a graceful shutdown)
      def drain(timeout = 5.0)
        stop = Console.mono + timeout.to_f
        while Console.mono < stop
          busy = @lock.synchronize { !@entries.empty? || @in_flight.positive? || !@waitq.empty? || @pulling || @traps.positive? }
          return true if !busy && @sender.idle?
          sleep 0.005
        end
        false
      end

      private

      def reset_state
        @lock = Mutex.new
        @answer_lock = Mutex.new # only around the watermark checks + apply (never held with @lock)
        @entries = {}
        @nets = {}
        @wides = {}
        @in_flight = 0
        @waitq = []
        @drops = {}
        @drop_timer = false
        @last_pull = -Float::INFINITY
        @pulling = false
        @traps = 0
      end

      # in a forked child: fresh locks, empty queues; the watermarks stay (the guard's state did too)
      def reset_after_fork
        reset_state
        @sender.reset_after_fork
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

      def on_error(err)
        f = @user_on_error || (@sink && @sink.method(:on_error))
        f&.call(err)
      rescue StandardError
        nil
      end

      # verify a console answer; hand the guard each field not older than the newest answer that carried it. Returns
      # {stale: bool}, or nil when refused. pull = the answer to a pull (a verified pull answer without "rising" carries
      # rising: [], no rules; W13U-x5).
      def apply_answer(headers, body, pull = false)
        m = SIG.match((headers || {})[DEFEND_SIGNATURE_HEADER].to_s)
        return nil if m.nil? || body.nil?
        t = m[1].to_i
        return nil if (now / 1000.0 - t).abs > TOLERANCE_S
        declared = (headers || {})["content-length"].to_s
        return nil if declared.match?(/\A\d+\z/) && declared.to_i > MAX_ANSWER
        return nil if body.bytesize > MAX_ANSWER
        return nil unless OpenSSL.fixed_length_secure_compare(Console.sign(@key, t, body.b), m[2])
        j = begin
          JSON.parse(body.dup.force_encoding(Encoding::UTF_8))
        rescue JSON::ParserError, EncodingError
          nil
        end
        return nil unless j.is_a?(Hash) && j["orgId"] == @org
        j["rising"] = [] if pull && !j.key?("rising") # W13U-x5: a verified PULL answer without "rising" = no rising rules
        @answer_lock.synchronize do
          out = {}
          stale = false
          %w[mode disable block slam rising].each do |f|
            next unless j.key?(f)
            if @newest.key?(f) && t < @newest[f]
              stale = true
              next
            end
            @newest[f] = t
            out[f] = j[f]
            out["blockSeconds"] = j["blockSeconds"] if f == "block" && j.key?("blockSeconds")
          end
          @sink.apply(out) if @sink && !out.empty?
          { stale: stale }
        end
      end

      # one signed POST; its status (0 = unreachable / timed out). Never raises.
      def post_signed(url, obj, on_answer = nil)
        body = Console.dumps(obj)
        t = (now / 1000).floor
        status, headers, rbody = @transport.call(url, { "content-type" => "application/json",
                                                        DEFEND_SIGNATURE_HEADER => "t=#{t},v1=#{Console.sign(@key, t, body)}" }, body, @timeout_s)
        status = status.to_i
        if status == 200
          begin
            a = apply_answer(headers, rbody, !on_answer.nil?) # only the pull passes on_answer
            on_answer&.call(a) if a
          rescue StandardError => e
            on_error(e)
          end
        end
        status
      rescue StandardError => e
        on_error(e)
        0
      end

      # take a slot (true), or queue blk to run holding the slot a finishing POST hands over (false)
      def acquire(blk, front: false)
        @lock.synchronize do
          if @in_flight < @ev_cap
            @in_flight += 1
            return true
          end
          front ? @waitq.unshift(blk) : @waitq << blk
          false
        end
      end

      # end one POST: its slot goes straight to the oldest waiting work (FIFO hand-off), or back
      def release
        blk = @lock.synchronize do
          if @waitq.empty?
            @in_flight -= 1
            nil
          else
            @waitq.shift
          end
        end
        @sender.submit(&blk) if blk
      end

      # (@lock held) count one drop; told at most once a second, on its own short thread (never the request thread,
      # never behind slow POSTs)
      def drop(why)
        @drops[why] = (@drops[why] || 0) + 1
        unless @drop_timer
          @drop_timer = true
          begin
            Thread.new do
              sleep 1.0 * Console.delay_scale
              report_drops
            end
          rescue ThreadError
            @drop_timer = false
          end
        end
        nil
      end

      def report_drops
        d = @lock.synchronize do
          x = @drops
          @drops = {}
          @drop_timer = false
          x
        end
        DROP_WHY.each { |why| on_error(RuntimeError.new("console reporter: #{why}; #{d[why]} events dropped")) if d[why] }
      end

      # (@lock held) the next batch of e: a failed one as it was (same id, count, time), else what is pending (new id)
      def take(e, t)
        b = e[:retry]
        if b
          e[:retry] = nil
          e[:sent_at] = t
          return b
        end
        b = { id: SecureRandom.uuid, n: e[:pending], first: t, sent: false }
        e[:pending] = 0
        e[:sent_at] = t
        b
      end

      # post batch b now when a slot is free (the caller claimed e); else it waits in e, e once in the FIFO
      def send_batch(e, b)
        @lock.synchronize do
          if @in_flight >= @ev_cap
            e[:sending] -= 1
            if b[:sent]
              e[:retry] = b
            else
              e[:pending] += b[:n]
            end
            unless e[:waiting]
              e[:waiting] = true
              @waitq << -> { send_held(e) }
            end
            return
          end
          @in_flight += 1
        end
        post_event(e, b)
      end

      # runs holding a slot handed over by release: sends what e collected while it waited, or passes the slot on
      def send_held(e)
        b = @lock.synchronize do
          e[:waiting] = false
          t = now
          if (e[:pending] <= 0 && e[:retry].nil?) || t < e[:not_before]
            nil
          else
            e[:sending] += 1
            take(e, t)
          end
        end
        b ? post_event(e, b) : release
        schedule(e)
      end

      def post_event(e, b)
        status = 0
        begin
          i = e[:info]
          status = post_signed(@event_url, {
                                 "v" => 1, "orgId" => @org, "eventId" => b[:id], "ruleId" => e[:rule_id], "action" => e[:action],
                                 "count" => b[:n], "observedAt" => Console.iso(b[:first]),
                                 "source" => Console.src(ip: i["ip"], asn: i["asn"], country: i["country"], user_agent: i["userAgent"],
                                                         method: i["method"], path: i["path"])
                               })
        ensure
          release
        end
        if Console.retryable?(status)
          retry_it = @lock.synchronize do
            e[:sending] -= 1
            e[:retries] += 1
            if e[:retries] <= 3
              b[:sent] = true
              e[:retry] = b
              e[:not_before] = now + 1000 * (2**e[:retries]) * Console.delay_scale
              true
            else
              e[:retries] = 0
              false
            end
          end
          if retry_it
            schedule(e)
          else
            on_error(RuntimeError.new("console reporter: event not accepted (status #{status}); #{b[:n]} dropped"))
          end
        else
          @lock.synchronize do
            e[:sending] -= 1
            e[:retries] = 0
          end
          on_error(RuntimeError.new("console reporter: event refused (status #{status})")) if status != 200
        end
      end

      # arm e's timer; nothing while e is sending or waiting for a slot (one batch of an entry in flight at a time)
      def schedule(e)
        wait = @lock.synchronize do
          return if e[:timer] || e[:waiting] || e[:sending].positive?
          t = now
          e[:timer] = true
          [e[:sent_at] + @coalesce_ms - t, e[:not_before] - t, 0].max
        end
        @sender.submit(wait) do
          @lock.synchronize { e[:timer] = false }
          flush(e)
        end
      end

      def flush(e)
        b = @lock.synchronize do
          return if e[:sending].positive? || e[:waiting]
          if e[:pending] <= 0 && e[:retry].nil?
            if @entries[e[:k]].equal?(e)
              @entries.delete(e[:k])
              [[@nets, e[:net]], [@wides, e[:wide]]].each do |tab, k|
                left = (tab[k] || 1) - 1
                left.positive? ? tab[k] = left : tab.delete(k)
              end
            end
            return
          end
          t = now
          if t < e[:not_before]
            nil
          else
            e[:sending] += 1
            take(e, t)
          end
        end
        send_batch(e, b) if b
        schedule(e)
      end

      def maybe_pull
        return nil if @pull_ms.zero?
        @lock.synchronize do
          return nil if @pulling || now - @last_pull < @pull_ms
          @last_pull = now
          @pulling = true
          if @early_next
            @early_next = false
          else
            @repulled = false
          end
        end
        reserved = @max_in_flight > 1
        run = lambda do
          begin
            post_signed(@pull_url, { "v" => 1, "orgId" => @org, "kind" => "pull" }, method(:on_pull_answer))
          ensure
            @lock.synchronize { @pulling = false }
            release unless reserved
          end
        end
        if reserved
          # its own thread and its own slot: never behind events or trap events (or a pool thread stalled in one)
          begin
            Thread.new { run.call }
          rescue ThreadError => e
            @lock.synchronize { @pulling = false }
            on_error(e)
          end
        elsif acquire(run, front: true)
          @sender.submit(front: true) { run.call }
        end
        nil
      end

      # a stale pull answer: pull again in 1 s instead of pull_seconds, once per pull cycle (never chained)
      def on_pull_answer(a)
        return unless a[:stale]
        @lock.synchronize do
          next if @repulled
          @repulled = @early_next = true
          @last_pull = [@last_pull, now - @pull_ms + [1000, @pull_ms].min].min
        end
      end
    end

    # XDefend::Console::DecoyReporter.new(report_url:, org_id:, trip_key:, timeout_ms: 5000, transport: nil, now: nil,
    # on_error: nil, max_retries: 4, coalesce_ms: 5000). trip(decoy_id, request) from your decoy route / canary check;
    # request = {"ip", "asn", "country", "headers", "method", "url" (the raw target), "url_decoded", "path",
    # "presentedHeader", "presentedScheme" (a canary hit's, from XDefend::DecoyGuard.presented)}; the body's optional
    # "request" carries Sec-Fetch-Site / Sec-Fetch-Mode and those two (Console.request_meta).
    class DecoyReporter
      KNOWN = %i[report_url org_id trip_key timeout_ms transport now on_error max_retries coalesce_ms].freeze
      RETRY_BUDGET_MS = 20_000
      RETRY_MAX_WAIT_MS = 8000
      MAX_WAITING = 100
      DROP_WHY = ["too many reports outstanding", "too many reports outstanding from one network",
                  "too many reports outstanding from one wide network", "too many reports waiting to retry",
                  "too many uncoalesced reports from one network", "too many uncoalesced reports",
                  "too many uncoalesced reports from one wide network"].freeze

      def initialize(**given)
        o = Console.options(given, KNOWN, "decoy reporter")
        Console.require_secure_url!(o[:report_url], "decoy reporter", "report_url")
        raise ArgumentError, "decoy reporter: org_id must be a UUID" unless o[:org_id].is_a?(String) && UUID.match?(o[:org_id])
        @key = Console.b64url(o[:trip_key])
        raise ArgumentError, "decoy reporter: trip_key is required (base64url, at least 32 bytes)" if @key.bytesize < 32
        @url = o[:report_url]
        @org = o[:org_id].dup.freeze
        @transport = o[:transport].respond_to?(:call) ? o[:transport] : HTTP_TRANSPORT
        @clock = o[:now].respond_to?(:call) ? o[:now] : -> { Process.clock_gettime(Process::CLOCK_REALTIME, :float_millisecond) }
        @user_on_error = o[:on_error].respond_to?(:call) ? o[:on_error] : nil
        @timeout_s = Console.clamp(o[:timeout_ms], 5000, 100, 30_000) / 1000.0
        mr = o[:max_retries]
        @max_retries = mr.is_a?(Integer) ? mr.clamp(0, 4) : 4
        @coalesce_ms = Console.clamp(o[:coalesce_ms], 5000, 0, 60_000)
        @sender = Sender.new(16, method(:on_error))
        reset_state
        LIVE[self] = true
      end

      def inspect
        "#<XDefend::Console::DecoyReporter>"
      end
      alias to_s inspect

      # report one touch (signed), in the background; returns nil at once
      def trip(decoy_id, req = nil)
        req = req.is_a?(Hash) ? req.transform_keys(&:to_s) : {}
        keys = XDefend.source_keys(req["ip"])
        net, wide = keys ? [keys[1], keys[2]] : ["-", "-"]
        did = decoy_id.nil? ? "" : decoy_id.to_s
        k = keys && @coalesce_ms.positive? ? "#{did.length}:#{did}|#{keys[0]}" : nil # a non-IP source is never coalesced
        t = now
        w = nil
        @lock.synchronize do
          sweep(t) unless t < @next_sweep
          if k
            old = @wins[k]
            return nil if old && t < old[0] # a repeat inside the window
            forget(k, old) if old
          end
          return drop(DROP_WHY[0]) if @open >= MAX_DECOY_OUTSTANDING
          return drop(DROP_WHY[0]) if @open >= MAX_DECOY_OUTSTANDING - DECOY_QUIET_SLOTS && (@open_net[net] || 0).positive?
          return drop(DROP_WHY[1]) if (@open_net[net] || 0) >= DECOY_NET_OPEN
          return drop(DROP_WHY[2]) if (@open_wide[wide] || 0) >= DECOY_WIDE_OPEN
          if k
            sweep(t) if win_full?(net, wide)
            if !win_full?(net, wide)
              w = [t + @coalesce_ms, net, wide]
              @wins[k] = w
              inc(@win_net, net)
              inc(@win_wide, wide)
            elsif !uncoalesced_ok(net, wide, t)
              return nil
            end
          end
          @open += 1
          inc(@open_net, net)
          inc(@open_wide, wide)
        end
        sent = [false]
        finish = lambda do
          @lock.synchronize do
            @open -= 1
            dec(@open_net, net)
            dec(@open_wide, wide)
            forget(k, w) if w && !sent[0] # an unanswered report frees its pair
          end
        end
        body = begin
          body_of(decoy_id, req)
        rescue StandardError => e
          finish.call
          @sender.submit { on_error(e) }
          return nil
        end
        step = nil
        step = lambda do |i, spent|
          done = true
          begin
            done = step_once(body, i, spent, step, sent)
          ensure
            finish.call if done
          end
        end
        @sender.submit { step.call(0, 0) }
        nil
      end

      def drain(timeout = 5.0)
        stop = Console.mono + timeout.to_f
        while Console.mono < stop
          return true if @lock.synchronize { @open.zero? } && @sender.idle?
          sleep 0.005
        end
        false
      end

      private

      def reset_state
        @lock = Mutex.new
        @waiting = 0
        @open = 0
        @wins = {}
        @win_net = {}
        @win_wide = {}
        @open_net = {}
        @open_wide = {}
        @next_sweep = -Float::INFINITY
        @drops = {}
        @drop_timer = false
        @all_b = [UNCOALESCED_ALL[1].to_f, -Float::INFINITY]
        @quiet_b = [UNCOALESCED_QUIET[1].to_f, -Float::INFINITY]
        @net_b = {}
        @wide_b = {}
        @quiet_wide_b = {}
      end

      def reset_after_fork
        reset_state
        @sender.reset_after_fork
      end

      def now
        Float(@clock.call)
      rescue StandardError
        0.0
      end

      def on_error(err)
        @user_on_error&.call(err)
      rescue StandardError
        nil
      end

      def inc(m, k)
        m[k] = (m[k] || 0) + 1
      end

      def dec(m, k)
        n = (m[k] || 0) - 1
        n.positive? ? m[k] = n : m.delete(k)
      end

      def win_full?(net, wide)
        @wins.size >= MAX_SOURCES || (@win_net[net] || 0) >= NET_SHARE || (@win_wide[wide] || 0) >= WIDE_SHARE
      end

      def forget(k, w)
        return unless @wins[k].equal?(w)
        @wins.delete(k)
        dec(@win_net, w[1])
        dec(@win_wide, w[2])
      end

      def sweep(t)
        @wins.select { |_, w| !(t < w[0]) }.each { |k, w| forget(k, w) }
        @next_sweep = t + [@coalesce_ms / 2.0, 100].max
      end

      def refill(b, rb, t)
        rate, burst = rb
        if t > b[1]
          b[0] = [burst.to_f, b[0] + ((t - b[1]) / 1000.0 * rate)].min
          b[1] = t
        end
        b[0]
      end

      # the bucket of key in map m (rb: its [rate, burst]); past UNCOALESCED_NETS a full bucket is forgotten, then new keys
      # share one overflow bucket "*"
      def bucket_of(m, rb, key, t)
        b = m[key]
        return b if b
        m.delete_if { |_, x| refill(x, rb, t) >= rb[1] } if m.size >= UNCOALESCED_NETS
        key = "*" if m.size >= UNCOALESCED_NETS # past the cap: new networks share one overflow bucket
        m[key] ||= [rb[1].to_f, t]
      end

      # no window, none open and no recent uncoalesced touch in this network (m: its bucket map)
      def quiet_in?(m, rb, open, wins, key, t)
        known = m[key]
        (open[key] || 0) <= 0 && (wins[key] || 0) <= 0 && (known.nil? || refill(known, rb, t) >= rb[1])
      end

      # a touch without a window: may it go out now? (takes the tokens only when every check passes; console.js
      # uncoalescedOk: the wide /16 | /32 bucket first, then the /24 | /48, then all, else the quiet reserve when the
      # source is quiet in its network AND its wide network, at most UNCOALESCED_QUIET_WIDE of it per wide network)
      def uncoalesced_ok(net, wide, t)
        quiet = quiet_in?(@net_b, UNCOALESCED_NET, @open_net, @win_net, net, t) &&
                quiet_in?(@wide_b, UNCOALESCED_WIDE, @open_wide, @win_wide, wide, t)
        wb = bucket_of(@wide_b, UNCOALESCED_WIDE, wide, t)
        if refill(wb, UNCOALESCED_WIDE, t) < 1
          drop(DROP_WHY[6])
          return false
        end
        nb = bucket_of(@net_b, UNCOALESCED_NET, net, t)
        if refill(nb, UNCOALESCED_NET, t) < 1
          drop(DROP_WHY[4])
          return false
        end
        if refill(@all_b, UNCOALESCED_ALL, t) >= 1
          @all_b[0] -= 1
        elsif quiet && refill(@quiet_b, UNCOALESCED_QUIET, t) >= 1
          qb = bucket_of(@quiet_wide_b, UNCOALESCED_QUIET_WIDE, wide, t)
          if refill(qb, UNCOALESCED_QUIET_WIDE, t) < 1
            drop(DROP_WHY[5])
            return false
          end
          @quiet_b[0] -= 1
          qb[0] -= 1
        else
          drop(DROP_WHY[5])
          return false
        end
        nb[0] -= 1
        wb[0] -= 1
        true
      end

      def drop(why)
        @drops[why] = (@drops[why] || 0) + 1
        unless @drop_timer
          @drop_timer = true
          begin
            Thread.new do
              sleep 1.0 * Console.delay_scale
              report_drops
            end
          rescue ThreadError
            @drop_timer = false
          end
        end
        nil
      end

      def report_drops
        d = @lock.synchronize do
          x = @drops
          @drops = {}
          @drop_timer = false
          x
        end
        DROP_WHY.each { |why| on_error(RuntimeError.new("decoy reporter: #{why}; #{d[why]} dropped")) if d[why] }
      end

      # the touch path from the raw target (the core's report_path: query, fragment and every ;params cut); a caller-given
      # decoded path, or a target rebuilt from one (url_decoded), is cut at its first ';'
      def touch_path(req)
        u = req["url"]
        return XDefend::Slam.report_path(u, req["url_decoded"] == true) if u.is_a?(String) && !u.empty?
        p = req["path"].nil? ? "/" : req["path"].to_s
        XDefend::Slam.report_path(p, true)
      end

      def body_of(decoy_id, req)
        h = req["headers"]
        ua = h.respond_to?(:[]) ? XDefend::Rules.header_of(h, "user-agent") : nil
        body = { "v" => 1, "orgId" => @org, "decoyId" => decoy_id, "tripId" => SecureRandom.uuid, "observedAt" => Console.iso(now),
                 "source" => Console.src(ip: req["ip"], asn: req["asn"], country: req["country"], user_agent: ua,
                                         method: req["method"], path: touch_path(req)) }
        # the request's Fetch-Metadata and, for a canary, the header + scheme that presented it (left out when empty)
        meta = Console.request_meta(req)
        body["request"] = meta unless meta.nil?
        Console.dumps(body)
      end

      # one attempt: signed afresh (a new t), same body and trip id
      def attempt(body)
        t = (now / 1000).floor
        status, headers, = @transport.call(@url, { "content-type" => "application/json",
                                                   DECOY_SIGNATURE_HEADER => "t=#{t},v1=#{Console.sign(@key, t, body)}" }, body, @timeout_s)
        ra = (headers || {})["retry-after"].to_s
        [status.to_i, ra.match?(/\A\d+(\.\d+)?\z/) ? ra.to_f * 1000 : nil]
      rescue StandardError => e
        on_error(e)
        [0, nil]
      end

      # true when this report is finished (sent, refused or dropped), false when a retry is queued
      def step_once(body, i, spent, step, sent)
        status, ra = attempt(body)
        retryable = Console.retryable?(status)
        sent[0] = true unless retryable # an answer (accepted or refused) keeps the (decoy, source) window
        if retryable && i < @max_retries
          backoff = [1000 * (2**i), RETRY_MAX_WAIT_MS].min
          wait = [[ra || 0, backoff].max + rand(0..249), RETRY_MAX_WAIT_MS + 250].min
          if spent + wait <= RETRY_BUDGET_MS
            full = @lock.synchronize do
              if @waiting >= MAX_WAITING
                drop(DROP_WHY[3])
                true
              else
                @waiting += 1
                false
              end
            end
            unless full
              @sender.submit(wait * Console.delay_scale) do
                @lock.synchronize { @waiting -= 1 }
                step.call(i + 1, spent + wait)
              end
              return false
            end
          end
        end
        on_error(RuntimeError.new("decoy reporter: report not accepted (status #{status})")) if retryable
        true
      end
    end
  end
end
