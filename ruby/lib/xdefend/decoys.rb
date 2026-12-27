# frozen_string_literal: true

# The XDefend decoy guard, ported from client.js: decoy routes, canary keys and honey records, local-only.
# A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request presenting one of YOUR canary
# keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls record_read(ref, info) when it
# reads one of YOUR honey records. Pass the decoy guard to XDefend.create(decoys: ...) and the live guard answers decoy
# touches and (in block mode) blocks the source for block_seconds. Nothing is ever sent anywhere.

require "digest"
require "monitor"
require_relative "rules"

module XDefend
  class DecoyGuard
    D = Rules::SPEC["decoys"]
    WS = Rules::WS_CLASS
    BEARER = Regexp.new("\\A((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))#{WS}+([^\\n\\r\\u2028\\u2029]+)\\z")
    BASIC = Regexp.new("\\A[bB][aA][sS][iI][cC]#{WS}+([A-Za-z0-9+/=]+)\\z")
    REPORTER_OPTIONS = %w[report_url reportUrl org_id orgId trip_key tripKey fetch reporter].freeze

    # sha256 hex of a string (use it once to turn a planted canary value into the hash you configure)
    def self.canary_sha256(value)
      Digest::SHA256.hexdigest(value.to_s.dup.force_encoding(Encoding::UTF_8).b)
    end

    def initialize(routes: nil, canaries: nil, records: nil, credential_headers: nil, block_seconds: 0, now: nil, on_error: nil, **o)
      given = o.keys.map(&:to_s) & REPORTER_OPTIONS
      raise ArgumentError, "xdefend: #{given.join(', ')}: the Ruby decoy guard is local-only; leave them out" unless given.empty?
      raise ArgumentError, "xdefend: unknown option(s): #{o.keys.join(', ')}" unless o.empty?
      g = ->(h, k) { h[k] || h[k.to_sym] }
      @routes = (routes || []).map { |r| [g.call(r, "path"), g.call(r, "decoyId")] }.to_h
      @canaries = (canaries || []).map { |c| [g.call(c, "sha256").to_s.downcase, g.call(c, "decoyId")] }.to_h
      @records = (records || []).map { |r| [g.call(r, "ref").to_s, g.call(r, "decoyId")] }.to_h
      @cred_headers = (credential_headers || D["credentialHeaders"]).map(&:to_s)
      bs = XDefend.js_number_of(block_seconds)
      bs = 0 unless bs.finite?
      @block_ms = [0, [bs, D["blockSecondsMax"]].min].max * 1000
      @now = now.respond_to?(:call) ? now : nil
      @on_error = on_error.respond_to?(:call) ? on_error : ->(_e) {}
      @blocked = {}
      @lock = Monitor.new
    end

    def t
      @now ? @now.call : Process.clock_gettime(Process::CLOCK_REALTIME, :float_millisecond)
    end

    def self.path_only(url)
      s = url.is_a?(String) && !url.empty? ? Rules.to_u(url) : "/"
      s = Rules.absolute_path_search(s) if Rules.absolute_target?(s)
      p = s.split(/[?#]/, 2)[0].to_s
      p.empty? ? "/" : p
    end

    # the credentials in each named header: the value the guard was given AND every raw value of a repeated header
    def self.credentials_of(headers, names, raw = nil)
      credentials_with_basic(headers, names, raw).map(&:first)
    end

    # the same, each [value, basic]: basic = it came in HTTP Basic credentials (a browser caches and resends those on
    # its own, like a cookie)
    def self.credentials_with_basic(headers, names, raw = nil)
      values = []
      names.each do |n|
        values << (headers ? Rules.header_of(headers, n) : "")
        r = raw.is_a?(Hash) ? raw[n.downcase] : nil
        values.concat(r) if r.is_a?(Array)
      end
      out = []
      values.each do |v|
        next if !v.is_a?(String) || v.empty? || v.length > 4096
        v = Rules.to_u(v)
        m = BEARER.match(v)
        if m
          out << [Rules.js_trim(m[2]), false]
          next
        end
        b = BASIC.match(v)
        if b
          begin
            parts = Rules.jsplit(Rules.atob(b[1]), ":")
            out << [parts[0], true] << [parts[1..-1].join(":"), true]
          rescue ArgumentError
            nil
          end
          next
        end
        out << [Rules.js_trim(v), false]
      end
      out.reject { |x| x[0].empty? }
    end

    # {"decoyId", "kind" => "route" | "canary", "basic" => true (a canary in HTTP Basic credentials: contain then never
    # evicts or isolates for it unless the request is a same-origin script)} or nil
    def inspect_request(info)
      opt = ->(k) { info[k].nil? ? info[k.to_sym] : info[k] }
      p = DecoyGuard.path_only(opt.call("path").nil? ? opt.call("url") : opt.call("path"))
      r = @routes[p]
      r = @routes[p[0..-2]] if r.nil? && p.length > 1 && p.end_with?("/")
      # each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
      c = Slam.cut_raw_params(p)
      if r.nil? && c != p
        r = @routes[c]
        r = @routes[c[0..-2]] if r.nil? && c.length > 1 && c.end_with?("/")
      end
      return { "decoyId" => r, "kind" => "route" } unless r.nil?
      unless @canaries.empty?
        DecoyGuard.credentials_with_basic(opt.call("headers"), @cred_headers, opt.call("raw_headers")).each do |c, basic|
          d = @canaries[DecoyGuard.canary_sha256(c)]
          return(basic ? { "decoyId" => d, "kind" => "canary", "basic" => true } : { "decoyId" => d, "kind" => "canary" }) if d
        end
      end
      nil
    end

    def blocked?(ip)
      return false if !ip || @block_ms.zero?
      @lock.synchronize do
        u = @blocked[ip]
        return false if u.nil?
        if u <= t
          @blocked.delete(ip)
          return false
        end
        true
      end
    end

    # one touch: blocks the source locally (block_seconds). Returns 0: nothing is sent (local-only).
    def report(_decoy_id, info = nil)
      ip = info && (info["ip"] || info[:ip])
      if ip && @block_ms > 0
        @lock.synchronize do
          if @blocked.size >= D["blockTableMax"] && !@blocked.key?(ip)
            @blocked.delete(@blocked.min_by { |_, v| v }[0]) # a full table drops the block that ends soonest
          end
          @blocked[ip] = t + @block_ms
        end
      end
      0
    end

    # the decoy id of a honey record, or nil (no touch; guard.honey_read uses it)
    def record_of(ref)
      @records[ref.to_s]
    end

    # call when your code reads a row; true (and a touch) when ref is one of your honey records
    def record_read(ref, info = nil)
      d = @records[ref.to_s]
      return false unless d
      report(d, info || {})
      true
    end
  end
end
