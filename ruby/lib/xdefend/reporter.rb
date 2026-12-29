# frozen_string_literal: true

# The console side of the guard, ported from guard.js (applyConsole, slam, trapEvent) and the Go / Rust ports: still NO
# network code here (test_reporter.rb scans lib/ for it). A reporter (XDefend::Console::Reporter from the separate gem
# xdefend-console, the ONLY XDefend for Ruby code that talks to the network) is handed each rule match and, when the
# console answers with a VERIFIED answer (signature, time window, org: the reporter's job), gives the guard that answer
# through the sink it was attached with. The guard bounds every field again here: a mode of "observe" or "block" only,
# only the console toggles switched off, at most 1,000 blocks for 1 s .. a day, and (only with trap slam: true) the slam
# list.
#
# A reporter is any object with:
#   attach(sink)                      called once by XDefend.create; raise to refuse a second guard
#   event(rule_id, action, info)      one rule match; action "observed" / "blocked"; info = report_info Hash (below)
#   tick                              called on every request: start a pull when one is due (never wait for it)
#   pull                              ask the console for its answer now
#   drain(timeout_seconds)            wait for everything queued or in flight; true when nothing is left
#   trap(kind, info)                  optional: "rule_slammed" / "slam_blocked", info = report_info + "ref", "count"
# Every method must return at once: they are called on the request path and may only queue work for the reporter's own
# threads. report_info = {"ip", "asn", "country", "userAgent" (<= 512), "method", "path" (raw target, ;params cut)}:
# never a body, a query string, a cookie, a session or any other header.

module XDefend
  # what a guard hands its reporter, once: apply(answer Hash) is the ONLY way to apply a console answer; on_error(e) is
  # the guard's on_error. Both are safe to call from any thread.
  Sink = Struct.new(:apply_proc, :on_error_proc) do
    def apply(answer)
      apply_proc.call(answer)
    end

    def on_error(err)
      on_error_proc.call(err)
    end

    def inspect
      "#<XDefend::Sink>"
    end
    alias_method :to_s, :inspect
  end

  # one slam in force. path nil = a rule slam only; rule_id nil = a path slam only. until = the guard clock (ms).
  SlamEntry = Struct.new(:id, :path, :method, :rule_id, :until, :folds) do
    def to_h
      { "id" => id, "path" => path, "method" => method, "ruleId" => rule_id, "until" => self.until }
    end
  end

  # rising = the rising rules of the last verified answer carrying "rising" (W13U-x5)
  ConsoleState = Struct.new(:mode, :off, :slams, :rising)
  EMPTY_CONSOLE = ConsoleState.new(nil, {}.freeze, [].freeze, [].freeze).freeze

  # ---- RISING rules (W13U-x5; guard.js parseRising, shared vectors conformance/rising-cases.json) -------------------
  # The console's signed pull carries "rising": [{"id" => "g2.v1.<slug>", "match" => [rule ids], "action" => ...}]. A rule
  # TAGS a match of a listed rule (one more event, ruleId = the rising id, same action); action "block" (exactly) also
  # blocks it in observe mode, never with allow_block false. Not a list (or a pull answer without it) = no rules.
  RisingRule = Struct.new(:id, :match, :action) do
    def to_h
      { "id" => id, "match" => match.dup, "action" => action }
    end
  end
  RISING_MAX = 64 # the most rising rules a guard keeps from one answer
  RISING_TAGS_MAX = 8 # the most rising tags (extra events) one matched request gets: the first ones, in list order
  RISING_ID_MAX = 64 # an id longer than this is ignored (the console's column)
  RISING_ID_RE = /\Ag2\.v1\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?\z/

  # the rising list of a verified console answer bounded again; [] (no rules) for anything that is not a list
  def self.parse_rising(list)
    return [] unless list.is_a?(Array)
    known = Rules::RULE_IDS
    out = []
    seen = {}
    list.first(RISING_MAX).each do |r|
      next unless r.is_a?(Hash)
      id = r["id"]
      next if !id.is_a?(String) || id.length > RISING_ID_MAX || !RISING_ID_RE.match?(id) || seen[id]
      next unless r["match"].is_a?(Array)
      match = []
      r["match"].first(known.size * 2).each { |m| match << m if m.is_a?(String) && known.include?(m) && !match.include?(m) }
      next if match.empty?
      seen[id] = true
      out << RisingRule.new(id.dup.freeze, match.map { |m| m.dup.freeze }.freeze, r["action"] == "block" ? "block" : "observe").freeze
    end
    out.freeze
  end

  # The slam comparison (guard.js canonPath / slamPath / slamReadings / slamFolds / cutRawParams / reportPath).
  module Slam
    C = Rules::C
    WS = Rules::WS_CLASS[1..-1] # the class body of one JS whitespace character
    BAD = Regexp.new("[?#*#{WS}")
    BAD_CANON = Regexp.new("[*#{WS}")
    METHOD = /\A[A-Z]{3,7}\z/.freeze
    UUID = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/.freeze
    RAW_PARAM = /;|%(?:25)*3b/i.freeze
    NONPRINT = /[^!-~]/.freeze
    MAX = 100
    BODY_RULES = %w[ssrf.metadata-host money.negative-amount].freeze
    DEPTH_MAX = 10_000 # JSON.stringify throws on a deeper body in JS: unreadable, never matched on a cut text

    module_function

    def segs(p)
      p.tr("\\", "/").split("/", -1)
    end

    # the ONE canonical form a slam compares, each side already percent-decoded once: '\' read as '/', repeated
    # slashes collapsed, ';params' stripped from every segment, '.' and '..' resolved (clamped at the root), the
    # trailing slash dropped, lower case (as JS toLowerCase) unless case_sensitive
    def canon_path(p, case_sensitive = false)
      out = []
      segs(p).each do |raw|
        i = raw.index(";")
        seg = i ? raw[0, i] : raw
        next if seg.empty? || seg == "."
        if seg == ".."
          out.pop
          next
        end
        out << seg
      end
      c = "/" + out.join("/")
      case_sensitive ? c : js_lower(c)
    end

    # a slam path in its canonical form; nil = refused ("/" or anything that canonicalises to it, empty, a wildcard,
    # a query or fragment, whitespace, over 256 characters)
    def slam_path(p, case_sensitive = false)
      return nil unless p.is_a?(String)
      p = Rules.to_u(p)
      n = Rules.js_len(p)
      return nil if n < 2 || n > 256 || !p.start_with?("/") || BAD.match?(p)
      c = canon_path(Rules.request_context({ "method" => "GET", "url" => p }).path, case_sensitive)
      Rules.js_len(c) >= 2 && c.start_with?("/") && !BAD_CANON.match?(c) ? c : nil
    rescue StandardError
      nil
    end

    # JS String.prototype.toLowerCase: Ruby's downcase is the full mapping (U+0130 -> "i" + U+0307 already), but has no
    # Final_Sigma context, so a capital sigma is placed here as JS places it
    def js_lower(s)
      return s.downcase unless s.include?("Σ")
      cs = s.chars
      cs.each_with_index.map do |c, i|
        c == "Σ" ? (final_sigma?(cs, i) ? "ς" : "σ") : c.downcase
      end.join
    end

    CASED = /[\p{Cased}]/.freeze
    IGNORABLE = /[\p{Case_Ignorable}]/.freeze

    def final_sigma?(cs, i)
      j = i - 1
      j -= 1 while j >= 0 && IGNORABLE.match?(cs[j])
      return false if j.negative? || !CASED.match?(cs[j])
      k = i + 1
      k += 1 while k < cs.length && IGNORABLE.match?(cs[k])
      k >= cs.length || !CASED.match?(cs[k])
    end

    # F2: each code point lowercased on its own (the simple mapping: U+0130 -> "i", a sigma always "σ")
    def simple_lower(s)
      s.gsub("İ", "i").downcase
    end

    # F3: each code point upper- then lowercased on its own, simple mappings only (a multi-code-point uppercase keeps
    # the code point, except the letters whose titlecase is one code point, as Go's unicode.ToUpper)
    def upper_lower(s)
      s.each_char.map do |c|
        u = c.upcase
        if u.length != 1
          t = c.capitalize
          u = t.length == 1 ? t : c
        end
        simple_lower(u)
      end.join
    end

    # the folded forms of a case-preserved canonical path: [F1, F2, F3] (case-insensitive) or [p]
    def folds(p, case_sensitive)
      return [p] if case_sensitive
      if p.ascii_only?
        l = p.downcase
        return [l, l, l]
      end
      [js_lower(p), simple_lower(p), upper_lower(p)]
    end

    # the case-preserved readings of an already percent-decoded request path: R1 = canon_path (';params' stripped
    # BEFORE dots resolve); R2 = dots resolved with ';params' KEPT, then params stripped and empty segments dropped
    def readings(p)
      r1 = canon_path(p, true)
      kept = []
      segs(p).each do |seg|
        next if seg.empty? || seg == "."
        if seg == ".."
          kept.pop
          next
        end
        kept << seg
      end
      r2 = "/" + kept.map { |s| (i = s.index(";")) ? s[0, i] : s }.reject(&:empty?).join("/")
      r1 == r2 ? [r1] : [r1, r2]
    end

    # each RAW path segment cut at its first raw or encoded ';' (before any percent-decoding)
    def cut_raw_params(raw)
      return raw unless RAW_PARAM.match?(raw)
      raw.split("/", -1).map { |s| (m = RAW_PARAM.match(s)) ? s[0, m.begin(0)] : s }.join("/")
    end

    # the raw path of a request target: absolute form resolved, query and fragment cut, never decoded
    def raw_path_of(url)
      raw = url.nil? || url.empty? ? "/" : url
      raw = Rules.absolute_path_search(raw) if Rules.absolute_target?(raw)
      i = raw.index(/[?#]/)
      i ? raw[0, i] : raw
    end

    # the raw ';params' reading (cut at a raw or encoded ';', then decoded once); nil when the raw path has none
    def raw_reading(url)
      raw = raw_path_of(url)
      return nil unless RAW_PARAM.match?(raw)
      Rules.lenient_decode(cut_raw_params(raw))
    end

    # the second raw reading: each raw segment cut ONLY at a literal ';', then decoded once; nil without a literal ';'
    def literal_reading(url)
      raw = raw_path_of(url)
      return nil unless raw.include?(";")
      Rules.lenient_decode(raw.split("/", -1).map { |s| (i = s.index(";")) ? s[0, i] : s }.join("/"))
    end

    # the event path shape: starts with '/', printable ASCII only, at most 512 characters
    def event_path(p)
      p = "/" unless p.is_a?(String) && p.start_with?("/")
      p = Rules.js_slice(p.gsub(NONPRINT, ""), 512)
      p.empty? ? "/" : p
    end

    # the path a reporter gets, built from the RAW target: absolute form resolved, query and fragment cut, capped at the
    # path cap, each raw segment cut at its first raw or encoded ';', decoded, any decoded ';' cut too, then the event
    # path shape. decoded: the adapter rebuilt the target from an already-decoded path (no REQUEST_URI), so everything
    # from the first ';' is cut (an encoded '/' inside a parameter is already a '/').
    def report_path(url, decoded = false)
      url = url.is_a?(String) ? Rules.to_u(url) : "/"
      raw = Rules.js_slice(raw_path_of(url), C["pathMax"])
      if decoded
        i = raw.index(";")
        raw = raw[0, i] if i
      end
      s = Rules.lenient_decode(cut_raw_params(raw)).split("/", -1).map { |x| (i = x.index(";")) ? x[0, i] : x }
      event_path(s.join("/"))
    end

    # every reading of a request under every fold, computed once per request
    def request_forms(paths, url, case_sensitive)
      rd = []
      paths.each { |p| readings(p).each { |r| rd << r unless rd.include?(r) } }
      [raw_reading(url), literal_reading(url)].compact.each do |rr|
        readings(rr).each { |r| rd << r unless rd.include?(r) }
      end
      rd.map { |r| folds(r, case_sensitive) }
    end

    def fold_hit?(forms, s)
      forms.any? { |f| f.each_with_index.any? { |x, i| i < s.folds.length && x == s.folds[i] } }
    end

    def method_hit?(s, m)
      s.method == m || (s.method == "GET" && m == "HEAD")
    end

    # a raw target a slam cannot read whole: a raw '#' anywhere, or a raw path past the path cap (UTF-16 units)
    def unreadable?(url)
      return true if url.include?("#")
      raw = Rules.absolute_target?(url) ? Rules.absolute_path_search(url) : url
      q = raw.index("?")
      raw = raw[0, q] if q
      Rules.js_len(raw) > C["pathMax"]
    end

    # a raw query past the query cap the rules read (refused while a slammed RULE covers the request)
    def query_long?(url)
      raw = url.empty? ? "/" : url
      raw = Rules.absolute_path_search(raw) if Rules.absolute_target?(raw)
      h = raw.index("#")
      raw = raw[0, h] if h
      q = raw.index("?")
      !q.nil? && Rules.js_len(raw[(q + 1)..-1]) > C["queryMax"]
    end

    # an absolute-form target a path slam cannot read one way: an empty authority, a '\' in the authority, or a WHATWG
    # path that differs from the raw text after the authority
    def absolute_split?(url)
      return false unless Rules.absolute_target?(url)
      rest = url[(url.index("://") + 3)..-1]
      ai = rest.index(%r{[/?#]})
      auth = ai ? rest[0, ai] : rest
      return true if auth.empty? || auth.include?("\\")
      after = if ai.nil? then "/"
              elsif rest[ai] == "/" then rest[ai..-1]
              else "/" + rest[ai..-1]
              end
      w = Rules.whatwg_path_search(url)
      return false if w.nil?
      read = lambda do |s|
        q = s.index(/[?#]/)
        s = s[0, q] if q
        canon_path(Rules.lenient_decode(s), true)
      end
      read.call(w) != read.call(after)
    end

    # JS Number(v) for a decoded JSON value; present false = undefined (NaN)
    def js_num(v, present = true)
      return Float::NAN unless present
      case v
      when nil, false then 0.0
      when true then 1.0
      when Integer, Float then v.to_f
      when String then XDefend.js_number_of(v)
      when Array
        return 0.0 if v.empty?
        return Float::NAN if v.length > 1
        e = v[0]
        e.nil? ? 0.0 : (e.is_a?(String) || e.is_a?(Numeric) || e.is_a?(Array) ? js_num(e) : Float::NAN)
      else Float::NAN
      end
    end

    def js_clamp(v, present, spec)
      n = js_num(v, present)
      return spec["default"].to_f unless n.finite?
      [spec["min"], [n, spec["max"]].min].max.to_f
    end

    RULE_IDS = Rules::RULES.map(&:id).freeze
    SECONDS = { "default" => 0, "min" => 0, "max" => 86_400 }.freeze

    # the slam list of a verified answer bounded again: at most 100, uuid ids, a known rule id and/or a refused-if-broad
    # path, the one method proven (HEAD read as GET), 1 s .. a day; an entry with anything wrong is dropped whole
    def parse(list, t, case_sensitive)
      out = []
      list.first(MAX).each do |s|
        next unless s.is_a?(Hash)
        id = s["id"]
        next unless id.is_a?(String) && UUID.match?(id)
        ms = js_clamp(s["seconds"], s.key?("seconds"), SECONDS) * 1000
        next unless ms.positive?
        rv = s["ruleId"]
        pv = s["path"]
        rule_id = rv.is_a?(String) && RULE_IDS.include?(rv) ? rv : nil
        path = pv.nil? ? nil : slam_path(pv, case_sensitive)
        next if (!rv.nil? && rule_id.nil?) || (!pv.nil? && path.nil?) || (rule_id.nil? && path.nil?)
        m = s["method"]
        next unless m.is_a?(String) && METHOD.match?(m)
        m = "GET" if m == "HEAD"
        out << SlamEntry.new(id, path, m, rule_id, t + ms, path ? folds(slam_path(pv, true), case_sensitive).freeze : nil).freeze
      end
      out.freeze
    end

    # nesting deeper than DEPTH_MAX (JS JSON.stringify throws) or a cycle: the body cannot be read whole
    def too_deep?(v)
      todo = [[v, 1]]
      seen = {}.compare_by_identity
      until todo.empty?
        x, d = todo.pop
        next unless x.is_a?(Hash) || x.is_a?(Array)
        return true if d > DEPTH_MAX || seen.key?(x)
        seen[x] = true
        (x.is_a?(Hash) ? x.values : x).each { |y| todo << [y, d + 1] if y.is_a?(Hash) || y.is_a?(Array) }
      end
      false
    end
  end

  TRAP_COALESCE_MS = 60_000
  TRAP_SOURCES = 5000
  CONSOLE_BLOCKS = 1000
  SLAM_SEEN_MAX = 1000
  CONSOLE_TOGGLES = Rules::C["consoleToggles"].freeze

  class Guard
    # Options reporter: / trap: { slam:, case_sensitive_paths: } wired at create
    def setup_console(reporter, trap)
      @console_state = EMPTY_CONSOLE
      @apply_lock = Mutex.new # serialises answers (each one replaces the state built from the last)
      @slam_seen = {}
      @slam_warned = {}
      @trap_seen = {}
      @trap_drops = 0
      @trap_drop_at = 0
      @slam_on = Contain.get(trap, "slam") == true
      @slam_case = Contain.get(trap, "case_sensitive_paths") == true
      @reporter = reporter
      @trapper = reporter.respond_to?(:trap) ? reporter : nil
      return if reporter.nil?
      %i[attach event tick pull drain].each do |m|
        raise ArgumentError, "xdefend: reporter must respond to #{m} (XDefend::Console::Reporter from the xdefend-console gem)" unless reporter.respond_to?(m)
      end
      begin
        reporter.attach(Sink.new(method(:apply_safely), method(:on_error)).freeze)
      rescue StandardError => e
        raise ArgumentError, "live guard: #{e.message}"
      end
    end

    # local-only (no reporter)
    def local
      @reporter.nil?
    end

    # ask the console for its answer now (with a reporter); nothing in local-only mode
    def pull
      fire { @reporter.pull } if @reporter
      nil
    end

    # wait at most timeout seconds for every report the reporter still has queued or in flight; true when nothing is
    # left (local-only: always)
    def drain(timeout = 5.0)
      return true if @reporter.nil?
      ok = false
      fire { ok = @reporter.drain(timeout) == true }
      ok
    end

    # {"on" => trap slam on?, "slams" => the slams in force now}
    def slam
      { "on" => @slam_on, "slams" => active_slams(@console_state).map(&:to_h) }
    end

    # the rising rules in force (W13U-x5), a copy: [{"id", "match", "action"}]
    def rising
      @console_state.rising.map(&:to_h)
    end

    # the rules the org switched off in its console (console toggles only), from the last verified answer
    def console_disabled
      off = @console_state.off
      Rules::RULES.map(&:id).select { |id| off[id] }
    end

    private

    def apply_safely(answer)
      apply_console(answer)
    rescue StandardError => e
      on_error(RuntimeError.new("live guard: applying a console answer: #{e.message}"))
    end

    # an answer the reporter verified; the guard still bounds every field
    def apply_console(j)
      return unless j.is_a?(Hash)
      fresh = []
      refused = 0
      @apply_lock.synchronize do
        old = @console_state
        mode = old.mode
        off = old.off
        slams = old.slams
        rising = old.rising
        m = j["mode"]
        mode = m if %w[observe block].include?(m)
        if j["disable"].is_a?(Array)
          off = j["disable"].each_with_object({}) { |x, h| h[x] = true if x.is_a?(String) && CONSOLE_TOGGLES.include?(x) }.freeze
        end
        if j["block"].is_a?(Array)
          ms = Slam.js_clamp(j["blockSeconds"], j.key?("blockSeconds"), G["consoleBlockSeconds"]) * 1000
          @lock.synchronize do
            j["block"].first(CONSOLE_BLOCKS).each { |ip| refused += 1 if ip.is_a?(String) && block_ip(ip, ms, true) == false }
          end
        end
        # SLAM: only when the app opted in (trap slam: true) and blocking is allowed; the list replaces the old one
        if j["slam"].is_a?(Array) && @slam_on && @allow_block
          lst = Slam.parse(j["slam"], now, @slam_case)
          @lock.synchronize do
            lst.each do |s|
              next if @slam_seen[s.id]
              @slam_seen = {} if @slam_seen.size >= SLAM_SEEN_MAX
              @slam_seen[s.id] = true
              fresh << s
            end
          end
          slams = lst
        end
        # RISING (W13U-x5), last so a bad value never stops the fields above: the list replaces the old one; anything that
        # is not a list, or a raise while reading it, = no rules (never the old list)
        rising = read_rising(j["rising"]) if j.key?("rising")
        @console_state = ConsoleState.new(mode, off, slams, rising).freeze
      end
      on_error(RuntimeError.new("live guard: block table full of longer blocks; #{refused} console blocks not added")) if refused.positive?
      fresh.each { |s| slam_trap("rule_slammed", {}, s.path, s.id) }
    end

    # parse_rising for apply_console: a raise while reading = no rules (never the old list), told to on_error
    def read_rising(v)
      XDefend.parse_rising(v)
    rescue StandardError => e
      on_error(RuntimeError.new("live guard: reading the rising rules: #{e.message}"))
      [].freeze
    end

    # the rising rule ids that tag a match of rule id
    def rising_tags(st, id)
      return [] if st.rising.empty?
      st.rising.select { |x| x.match.include?(id) }.first(RISING_TAGS_MAX).map(&:id)
    end

    # the rule ids a rising "block" rule covers (none while allow_block is false: then rising rules only tag)
    def rising_block_ids(st)
      return nil if !@allow_block || st.rising.empty?
      s = nil
      st.rising.each do |x|
        next unless x.action == "block"
        s ||= {}
        x.match.each { |m| s[m] = true }
      end
      s
    end

    def active_slams(st)
      return [] if !@slam_on || !@allow_block || st.slams.empty?
      t = now
      st.slams.select { |s| s.until > t }
    end

    # one reporter call: a raise never reaches the request (on_error is told)
    def fire
      yield
    rescue StandardError => e
      on_error(RuntimeError.new("live guard: reporter: #{e.message}"))
    end

    def report_info(info)
      c = begin
        Rules.request_context(info.merge("body" => nil), inspect_body: false)
      rescue StandardError
        nil
      end
      m = c ? c.method : "GET"
      ua = c ? c.header("user-agent").to_s : ""
      { "ip" => XDefend.ev_text(info["ip"]), "asn" => info["asn"], "country" => XDefend.ev_text(info["country"]),
        "userAgent" => XDefend.ev_text(Rules.js_slice(Rules.to_u(ua), 512)), "method" => XDefend.ev_text(m),
        "path" => Slam.report_path(info["url"], info["url_decoded"] == true) }
    end

    # one rule match to the reporter (when one is plugged in); its path is report_path of the raw target
    def report(rule_id, action, info)
      rep = @reporter
      return if rep.nil?
      ri = report_info(info).freeze
      fire { rep.event(rule_id, action, ri) }
    end

    # one slam action through the reporter's optional trap: one per (kind, source, slam) a minute, repeats ride along as
    # a count; the reporter is called outside the guard's lock
    def slam_trap(kind, info, path, ref)
      return if @trapper.nil?
      sk = XDefend.source_key(info["ip"]) || "-"
      k = "#{kind}|#{sk}|#{ref || '-'}"
      count = 0
      drop = 0
      @lock.synchronize do
        t = now
        s = @trap_seen[k]
        if s && t - s[0] < TRAP_COALESCE_MS
          s[1] += 1
          next
        end
        # rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
        if s.nil? && kind != "rule_slammed" && @trap_seen.size >= TRAP_SOURCES
          fk, fv = @trap_seen.first
          if t - fv[0] < TRAP_COALESCE_MS
            # counted, and told at most once a second: never one on_error per dropped event on the request path
            @trap_drops += 1
            if t - @trap_drop_at >= 1000 || t < @trap_drop_at
              drop = @trap_drops
              @trap_drops = 0
              @trap_drop_at = t
            end
            next
          end
          @trap_seen.delete(fk)
        end
        count = s ? s[1] + 1 : 1
        @trap_seen.delete(k)
        @trap_seen[k] = [t, 0]
      end
      on_error(RuntimeError.new("live guard: too many trap sources this minute; #{drop} trap events dropped")) if drop.positive?
      return if count.zero?
      ti = (info.empty? ? { "ip" => nil, "asn" => nil, "country" => nil, "userAgent" => nil, "method" => nil } : report_info(info))
      ti = ti.merge("path" => path, "ref" => ref, "count" => count).freeze
      fire { @trapper.trap(kind, ti) }
    end

    # the slam work for one request, after the decoys and the identity deny, before the rules. Returns
    # [answer or nil, rules, forced_rules, slam_body]
    def slam_stage(info, blocking, ib, st = @console_state)
      sl = active_slams(st)
      rules = @rule_list
      # a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are (W13U-x5d)
      rb = rising_block_ids(st) || {}
      rules = rules.reject { |x| st.off[x.id] && !rb[x.id] } if sl.empty? && !st.off.empty?
      return [nil, rules, [], false, false] if sl.empty?
      url = info["url"].is_a?(String) && !info["url"].empty? ? Rules.to_u(info["url"]) : "/"
      ctx = Rules.request_context(info.merge("body" => nil), inspect_body: false)
      m = ctx.method
      forms = nil
      form_of = lambda do
        forms ||= begin
          paths = [ctx.path]
          Array(info["alt_urls"]).each do |u|
            paths << Rules.request_context({ "method" => "GET", "url" => u }).path
          rescue StandardError
            nil
          end
          Slam.request_forms(paths, url, @slam_case)
        end
      end
      cut = Slam.unreadable?(url)
      cut = true if !cut && sl.any?(&:path) && Slam.absolute_split?(url)
      sp = cut ? nil : sl.find { |s| s.path && s.rule_id.nil? && Slam.method_hit?(s, m) && Slam.fold_hit?(form_of.call, s) }
      return [slam_blocked(info, url, sp&.id), nil, nil, false, true] if cut || sp
      sr = {}
      sl.each do |s|
        next if s.rule_id.nil? || !Slam.method_hit?(s, m)
        next if s.path && !Slam.fold_hit?(form_of.call, s)
        sr[s.rule_id] = true
      end
      # a query the adapter could not read whole (Rack params deeper than the guard walks, xdefend.query_uninspectable)
      # is refused like a long one while a slammed rule covers the request: that rule never matches on a reading it
      # could not compute (REVIEW-XD-PR97 LOW 2)
      if !sr.empty? && (Slam.query_long?(url) || Slam.absolute_split?(url) || info["xdefend.query_uninspectable"] == true)
        return [slam_blocked(info, url, nil), nil, nil, false, true]
      end
      slam_body = Slam::BODY_RULES.any? { |id| sr[id] }
      slam_ineffective(info, sl, sr) if slam_body && !ib
      forced = @rule_list.select { |x| sr[x.id] }
      rules = rules.reject { |x| st.off[x.id] && !sr[x.id] && !rb[x.id] } unless st.off.empty?
      # 5th: a slammed rule covers this request (any mode): a regex timeout then refuses it (decide)
      [nil, rules, blocking ? [] : forced, slam_body, !sr.empty?]
    end

    def slam_blocked(info, url, ref)
      emit { ev("slam_blocked", "blocked", info, nil, ref) }
      slam_trap("slam_blocked", info, Slam.report_path(url, info["url_decoded"] == true), ref)
      { "respond" => R["blocked"].dup, "rule" => nil }
    end

    # a slammed body-reading rule covers a request carrying a body while body inspection is off: ONE on_error warning
    # per slam (by id), never a refusal (that would refuse every body for the slam's lifetime)
    def slam_ineffective(info, sl, sr)
      h = info["headers"]
      cl = Body.int(Rules.header_of(h, "content-length"))
      return unless (cl && cl.positive?) || !Rules.header_of(h, "transfer-encoding").to_s.empty?
      names = []
      @lock.synchronize do
        sl.each do |s|
          next if s.rule_id.nil? || !sr[s.rule_id] || @slam_warned[s.id] || !Slam::BODY_RULES.include?(s.rule_id)
          @slam_warned = {} if @slam_warned.size >= SLAM_SEEN_MAX
          @slam_warned[s.id] = true
          names << s.rule_id
        end
      end
      return if names.empty?
      on_error(RuntimeError.new("slam_ineffective: body inspection off: a slam on a body-reading rule (#{names.uniq.join(', ')}) " \
                                "cannot see request bodies; turn inspect_body on"))
    end

    # a body handed to decide that the slammed body rule cannot read whole: cut at max_body, too deep, a cycle
    # fail_closed_unknown_length (0.1.10 item 21; guard.js unknownLength; W11D-3 order): a Transfer-Encoding header =
    # unknown, even with a Content-Length (RFC 9112); else a Content-Length counts only as ASCII digits 0-9 (space / tab
    # around them allowed), anything else = unknown, with or without a body; else a non-empty body (text, a Hash with a
    # key, a non-empty Array, views), or info["length_unknown"] (the Rack adapter: body evidence, no length, no bytes).
    # Never raises.
    def unknown_length?(info)
      # an adapter saw body evidence with no length header and no bytes (a body consumed before the guard)
      return true if info["length_unknown"] == true
      h = info["headers"]
      return true unless Rules.header_of(h, "transfer-encoding").to_s.gsub(/\A[ \t]+|[ \t]+\z/, "").empty?
      cl = Rules.header_of(h, "content-length").to_s.gsub(/\A[ \t]+|[ \t]+\z/, "")
      return !cl.match?(/\A[0-9]+\z/) unless cl.empty?
      v = info["views"]
      return true if v.is_a?(Array) && v.any? { |x| !x.nil? && !(x.respond_to?(:empty?) && x.empty?) }
      b = info["body"]
      return false if b.nil?
      return !b.empty? if b.is_a?(String) || b.is_a?(Hash) || b.is_a?(Array)
      true
    rescue StandardError
      true
    end

    def body_cut?(info)
      return false if info["views"].is_a?(Array) && !info["views"].empty?
      b = info["body"]
      mb = Rules.num(@max_body)
      mb = Rules::C["maxBodyDefault"] if mb.nan? || mb.zero?
      mb = [0, [mb, Rules::C["maxBodyCap"]].min].max.to_i
      if b.is_a?(String)
        Rules.js_len(Rules.to_u(b)) > mb
      elsif b.is_a?(Hash) || b.is_a?(Array)
        return true if Slam.too_deep?(b)
        begin
          Rules.js_len(Rules.js_stringify(b)) > mb
        rescue StandardError
          true
        end
      else
        false
      end
    end

    # the adapter's unread marks an operator toggle dropped, or a body it could not read at all (opaque binary, a read
    # error, a body already consumed or shorter than its Content-Length): still unread for a slammed body rule
    def body_unread?(info)
      return true if info["body_unread"] == true
      return true if info["body"].equal?(UNINSPECTABLE) && !@uninspectable_on
      case info["unread"]
      when "too-large" then !@too_large_on
      when "encoding" then !@encoding_on
      when "unscanned" then !(@strict_uploads && @unscanned_on)
      else false
      end
    end
  end
end
