# frozen_string_literal: true

# The XDefend decoy guard, ported from client.js: decoy routes, canary keys and honey records, local-only.
# A request to one of YOUR decoy routes is answered 404 and counts as a touch; a request presenting one of YOUR canary
# keys (Authorization / x-api-key, or headers you name) is answered 401; your code calls record_read(ref, info) when it
# reads one of YOUR honey records. Pass the decoy guard to XDefend.create(decoys: ...) and the live guard answers decoy
# touches and (in block mode) blocks the source for block_seconds. Nothing is ever sent anywhere.

require "digest"
require "json"
require "monitor"
require "securerandom"
require_relative "rules"

module XDefend
  class DecoyGuard
    D = Rules::SPEC["decoys"]
    WS = Rules::WS_CLASS
    BEARER = Regexp.new("\\A((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))#{WS}+([^\\n\\r\\u2028\\u2029]+)\\z")
    BASIC = Regexp.new("\\A[bB][aA][sS][iI][cC]#{WS}+([A-Za-z0-9+/=]+)\\z")
    REPORTER_OPTIONS = %w[report_url reportUrl org_id orgId trip_key tripKey fetch].freeze

    # WHERE a canary was planted (operator config, never read from a request), so a hit says where the value was stolen
    # from. A closed list, the same as client.js CANARY_LOCATIONS (docs/CANARY-LOCATIONS.md): anything else is refused
    # when the decoy guard is built. guard.rb and avad.rb keep their own copies (test/test_canary_location.rb checks).
    CANARY_LOCATIONS = %w[env_file client_bundle html_comment api_response db_row log_line config_repo ci_secret].freeze
    # real vendor key shapes a canary must never imitate (client.js VENDOR_KEY_PREFIXES, exactly)
    VENDOR_KEY_PREFIXES = ["sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_", "sg.", "sq0", "dop_v1_", "hf_"].freeze
    B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    PREFIX_RE = /\A[A-Za-z][A-Za-z0-9_-]{1,15}\z/.freeze

    # Mint one DISTINCT canary per location (so one hit names one location). Returns {"plant" => [{decoyId, location,
    # value}], "canaries" => [{decoyId, sha256, location}]}: plant each value and throw that list away (shown once); pass
    # canaries (no values) to XDefend.decoys. prefix is REQUIRED (2-16 characters, a letter first, then letters, digits,
    # _ or -) and never a real vendor key shape; length = random base62 characters (16 to 128).
    # one canary as {"decoyId", "sha256", "location"}: a Hash (string or symbol keys) or any object answering decoyId and
    # sha256 (a Struct, a Data, a model; location read when it answers it). Anything else is refused HERE, at config time
    # (review PR #106: a Struct without a location member used to raise NoMethodError).
    def self.canary_fields(c)
      # a Hash, or any Hash-like object answering [] and key? (main accepted those: keep them booting; review PR #107)
      if c.is_a?(Hash) || (c.respond_to?(:[]) && c.respond_to?(:key?))
        pick = ->(k) { c.key?(k) ? c[k] : c[k.to_sym] }
        return { "decoyId" => pick.call("decoyId"), "sha256" => pick.call("sha256"), "location" => pick.call("location") }
      end
      unless c.respond_to?(:decoyId) && c.respond_to?(:sha256)
        raise ArgumentError, "decoy guard: each canary must be a Hash (or Hash-like: [] and key?) or an object answering decoyId and sha256 (got #{c.class})"
      end
      { "decoyId" => c.decoyId, "sha256" => c.sha256, "location" => c.respond_to?(:location) ? c.location : nil }
    end

    def self.mint_canaries(locations, prefix: nil, id_prefix: "canary-", length: 32)
      raise ArgumentError, "mint_canaries: locations must be a non-empty array" unless locations.is_a?(Array) && !locations.empty?
      unless prefix.is_a?(String) && PREFIX_RE.match?(prefix)
        raise ArgumentError, "mint_canaries: prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)"
      end
      lower = prefix.downcase
      vendor = VENDOR_KEY_PREFIXES.find { |v| lower.start_with?(v) }
      raise ArgumentError, "mint_canaries: prefix #{JSON.generate(prefix)} looks like a real vendor key (#{vendor}); use a prefix of your own" if vendor
      id_prefix = id_prefix.nil? ? "canary-" : id_prefix.to_s
      raise ArgumentError, "mint_canaries: length must be an integer from 16 to 128" unless length.is_a?(Integer) && length >= 16 && length <= 128
      seen = {}
      plant = []
      canaries = []
      locations.each do |location|
        unless location.is_a?(String) && CANARY_LOCATIONS.include?(location)
          raise ArgumentError, "mint_canaries: location #{JSON.generate(location.to_s)} is not one of #{CANARY_LOCATIONS.join(', ')}"
        end
        raise ArgumentError, "mint_canaries: location #{location} is listed twice (one canary per location)" if seen[location]
        seen[location] = true
        # rejection sampling: 62 does not divide 256, so bytes >= 248 are drawn again (no modulo bias)
        out = +""
        while out.length < length
          SecureRandom.random_bytes(length).each_byte { |b| out << B62[b % 62] if b < 248 && out.length < length }
        end
        value = prefix + out
        decoy_id = "#{id_prefix}#{location}"
        plant << { "decoyId" => decoy_id, "location" => location, "value" => value }
        canaries << { "decoyId" => decoy_id, "sha256" => canary_sha256(value), "location" => location }
      end
      { "plant" => plant, "canaries" => canaries }
    end

    # sha256 hex of a string (use it once to turn a planted canary value into the hash you configure)
    def self.canary_sha256(value)
      Digest::SHA256.hexdigest(value.to_s.dup.force_encoding(Encoding::UTF_8).b)
    end

    # reporter: (opt-in, default none = local-only) XDefend::Console::DecoyReporter.new(...) from the xdefend-console gem,
    # or any object answering trip(decoy_id, request): report() hands each touch to it (python decoys.py, W13C row 79)
    def initialize(routes: nil, canaries: nil, records: nil, credential_headers: nil, block_seconds: 0, now: nil, on_error: nil, reporter: nil, **o)
      given = o.keys.map(&:to_s) & REPORTER_OPTIONS
      raise ArgumentError, "xdefend: #{given.join(', ')}: belong to the console plug-in: pass reporter: XDefend::Console::DecoyReporter.new(report_url:, org_id:, trip_key:) (gem xdefend-console), or leave them out to answer decoys locally" unless given.empty?
      raise ArgumentError, "xdefend: unknown option(s): #{o.keys.join(', ')}" unless o.empty?
      raise ArgumentError, "decoy guard: reporter must be XDefend::Console::DecoyReporter.new(...) (an object with trip)" unless reporter.nil? || reporter.respond_to?(:trip)
      @reporter = reporter
      g = ->(h, k) { h[k] || h[k.to_sym] }
      (routes || []).each { |r| DecoyGuard.refuse_non_canonical_route(g.call(r, "path")) }
      @routes = (routes || []).map { |r| [g.call(r, "path"), g.call(r, "decoyId")] }.to_h
      # the same routes by their canonical spelling (XD042, canonical_path)
      @canon = (routes || []).map { |r| [DecoyGuard.canonical_path(g.call(r, "path")), g.call(r, "decoyId")] }.to_h
      # sha256 -> [decoyId, location]. A location (optional) must be on CANARY_LOCATIONS: refused HERE, at config time;
      # the same sha256 given two different locations (nil counts) is refused too (a hit would be ambiguous)
      @canaries = {}
      (canaries || []).each do |c0|
        c = DecoyGuard.canary_fields(c0)
        key = c["sha256"].to_s.downcase
        loc = c["location"]
        unless loc.nil? || (loc.is_a?(String) && CANARY_LOCATIONS.include?(loc))
          raise ArgumentError, "decoy guard: canary #{JSON.generate(c['decoyId'].to_s)} location #{JSON.generate(loc.to_s)} is not one of #{CANARY_LOCATIONS.join(', ')} (leave it out for no location)"
        end
        prev = @canaries[key]
        if prev && prev[1] != loc
          raise ArgumentError, "decoy guard: canary sha256 #{key[0, 12]}... is given two different locations (#{prev[1] || 'none'}, #{loc || 'none'}): mint one value per location (mint_canaries)"
        end
        @canaries[key] = [c["decoyId"], loc]
      end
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

    # XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the canonical lookup
    # would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and message in all 8
    # ports and the front door (conformance/decoy-path-cases.json routeChecks). Compared byte for byte.
    def self.refuse_non_canonical_route(path)
      r = path.to_s
      # XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
      raise ArgumentError, 'decoy guard: route "/" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as "/admin-old"' if r.b == "/".b
      c = canonical_path(r)
      return if c.b == r.b
      q = ->(v) { JSON.generate(v.dup.force_encoding(Encoding::UTF_8).scrub) }
      raise ArgumentError, "decoy guard: route #{q.call(r)} is not a plain path: it resolves to #{q.call(c)} (dot segments, ';' parameters, " \
                           "repeated '/' and %XX of unreserved characters are resolved before matching), so requests to #{q.call(c)} would be " \
                           "trapped; configure the resolved path itself"
    end

    # XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
    # replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
    # (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
    # pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
    # %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
    # Works on the bytes (String#b), so a path that is not valid UTF-8 never raises; the result keeps the input's encoding.
    def self.canonical_path(path)
      p = path.to_s
      return p unless p.start_with?("/")
      out = []
      trailing = false
      p.b.split("/", -1).drop(1).each do |raw|
        i = raw.index(";")
        raw = raw[0, i] if i
        seg = raw.gsub(/%([0-9A-Fa-f]{2})/n) { (ch = Regexp.last_match(1).hex.chr).match?(/\A[A-Za-z0-9\-._~]\z/n) ? ch : Regexp.last_match(0) }
        if seg.empty? || seg == "."
          trailing = true
          next
        end
        if seg == ".."
          out.pop
          trailing = true
          next
        end
        out << seg
        trailing = false
      end
      ("/" + out.join("/") + (trailing && !out.empty? ? "/" : "")).force_encoding(p.encoding)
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
      credentials_presented(headers, names, raw).map { |v, basic| [v, basic] }
    end

    # the same, each [value, basic, header, scheme] (client.js credentialsOf): header = the configured header name it
    # came in, ASCII lower-case (a repeated header's raw values too); scheme = "bearer" | "token" | "basic" | "plain"
    def self.credentials_presented(headers, names, raw = nil)
      values = []
      names.each do |n|
        header = n.to_s.downcase(:ascii)
        values << [headers ? Rules.header_of(headers, n) : "", header]
        r = raw.is_a?(Hash) ? raw[n.downcase] : nil
        r.each { |x| values << [x, header] } if r.is_a?(Array)
      end
      out = []
      values.each do |v, header|
        next if !v.is_a?(String) || v.empty? || v.length > 4096
        v = Rules.to_u(v)
        m = BEARER.match(v)
        if m
          out << [Rules.js_trim(m[2]), false, header, m[1].downcase(:ascii)]
          next
        end
        b = BASIC.match(v)
        if b
          begin
            parts = Rules.jsplit(Rules.atob(b[1]), ":")
            out << [parts[0], true, header, "basic"] << [parts[1..-1].join(":"), true, header, "basic"]
          rescue ArgumentError
            nil
          end
          next
        end
        out << [Rules.js_trim(v), false, header, "plain"]
      end
      out.reject { |x| x[0].empty? }
    end

    # headers a cross-site page can make a browser send without a preflight the app allows (cookies, the CORS-safelisted
    # request headers): client.js BROWSER_SENDABLE
    BROWSER_SENDABLE = %w[cookie accept accept-language content-language content-type].freeze

    # how strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a browser cannot send on
    # its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie / CORS-safelisted
    # header. The lowest rank wins; a tie keeps the first match in credential_headers order.
    def self.presentation_rank(scheme, header)
      return 1 if scheme == "basic"
      BROWSER_SENDABLE.include?(header) ? 2 : 0
    end

    # the request info a report carries, with the header + scheme that presented a canary ("presentedHeader" /
    # "presentedScheme"; a route or honey-record hit carries none): client.js presented(). The Ruby decoy guard is
    # local-only, so a wrapper that sends touches with XDefend::Console::DecoyReporter calls
    # reporter.trip(hit["decoyId"], XDefend::DecoyGuard.presented(info, hit)); the console can then tell a scripted canary
    # use from one a cross-site page can make a browser send. Returns a copy (info itself is never changed).
    def self.presented(info, hit)
      return info unless hit.is_a?(Hash) && hit["kind"] == "canary" && hit["header"].is_a?(String)
      (info || {}).merge("presentedHeader" => hit["header"], "presentedScheme" => hit["scheme"])
    end

    # {"decoyId", "kind" => "route" | "canary", "header", "scheme", "basic" => true (a canary in HTTP Basic credentials:
    # contain then never evicts or isolates for it unless the request is a same-origin script), "location"} or nil. A
    # canary hit's "header" (the configured header that presented it, lower-case) and "scheme" ("bearer" | "token" |
    # "basic" | "plain") are client.js inspect()'s: every presented credential is checked and the strongest match is
    # reported (presentation_rank), so a canary also sent in a header a browser cannot send on its own is never reported
    # as its cookie / Basic copy. Pass them on with DecoyGuard.presented(info, hit).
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
      # the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
      if r.nil?
        k = DecoyGuard.canonical_path(p)
        r = @canon[k]
        r = @canon[k[0..-2]] if r.nil? && k.length > 1 && k.end_with?("/")
      end
      return { "decoyId" => r, "kind" => "route" } unless r.nil?
      canary_hit(opt)
    end

    # the canary hit a request presents (the strongest match, inspect_request's fields), whatever its path, or nil. The
    # live guard asks it for a decoy ROUTE hit (W13C row 79): a route + canary request is reported as both (the route,
    # then the canary with presented), and the answer stays the route's 404.
    def canary_of(info)
      canary_hit(->(k) { info[k].nil? ? info[k.to_sym] : info[k] })
    end

    # the strongest canary match among the presented credentials, or nil (inspect_request)
    private def canary_hit(opt)
      unless @canaries.empty?
        best = nil
        best_rank = 3
        DecoyGuard.credentials_presented(opt.call("headers"), @cred_headers, opt.call("raw_headers")).each do |c, basic, header, scheme|
          m = @canaries[DecoyGuard.canary_sha256(c)]
          next unless m && m[0]
          rank = DecoyGuard.presentation_rank(scheme, header)
          next unless rank < best_rank
          # location only when one was configured: an existing config (no location) gets exactly today's hit fields
          best = { "decoyId" => m[0], "kind" => "canary", "header" => header, "scheme" => scheme }
          best["basic"] = true if basic
          best["location"] = m[1] unless m[1].nil?
          best_rank = rank
        end
        return best if best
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

    # one touch: blocks the source locally (block_seconds), then hands it to the reporter (when one was given), which
    # queues it and returns at once. Returns 0. A reporter that raises reaches on_error, never the caller.
    def report(decoy_id, info = nil)
      report_local(info)
    ensure
      if @reporter
        begin
          @reporter.trip(decoy_id, info || {})
        rescue StandardError => e
          @on_error.call(e)
        end
      end
    end

    private def report_local(info)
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
