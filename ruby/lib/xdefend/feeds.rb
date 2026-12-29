# frozen_string_literal: true

# XDefend feeds: PURE formatters, ported from feeds.js, that map one minimal guard event (the Hash the guard hands your
# on_event callback) into the shapes a SIEM / SOAR / identity provider reads: OCSF, ECS (Elastic Common Schema) and a
# flat Sentinel-style row. No dependencies, NO network code, no I/O: these functions only shape a Hash. Shipping the
# result anywhere is your app's own job, done with your app's own client, OUTSIDE the guard. The output keys, their
# order and the envelope are IDENTICAL to feeds.js (checked byte-for-byte against the node reference in
# test/fixtures/feeds_golden.json), so the JS, Python and Ruby events speak one schema.
#
# The event every formatter takes (exactly the PII-light fields the guard hands on_event, never a body or a query):
#   {"type" => "rule_match" | "decoy_hit" | "slam_blocked" | "identity_denied" | "response_tripwire",
#    "action" => "observed" | "blocked" | "not_scannable" (a response_tripwire body that could not be scanned),
#    "ruleId" => String | nil, "ref" => String | nil, "method" => String, "path" => String (no query),
#    "ip" => String | nil, "asn" => Integer | nil, "country" => String | nil, "userAgent" => String | nil,
#    "timestamp" => Integer (ms since the epoch, from the guard's own clock)}
#
# Options (keyword arguments, feeds.js's opts object): product: (a Hash overriding any of name / vendor / url /
# version), product_version: (feeds.js productVersion) and repo_id: (feeds.js repoId).

module XDefend
  module Feeds
    PRODUCT = { "name" => "XDefend", "vendor" => "Xtarwall", "url" => "https://github.com/xtarwall/xdefend" }.freeze
    OCSF_SEV_ID = { "info" => 1, "low" => 2, "medium" => 3, "high" => 4, "critical" => 5 }.freeze
    OCSF_SEV_NAME = { "info" => "Informational", "low" => "Low", "medium" => "Medium", "high" => "High", "critical" => "Critical" }.freeze
    # XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
    SENTINEL_SEV = { "critical" => "High", "high" => "High", "medium" => "Medium", "low" => "Low", "info" => "Informational" }.freeze
    # the columns of a Sentinel-style flat row, XWatch's names where they overlap. Stable order; add, never rename.
    SIEM_COLUMNS = %w[TimeGenerated Tool ToolVersion Type Action RuleId Ref Severity Method Path SourceIp Asn Country
                      UserAgent Message].freeze

    module_function

    # String or Symbol keys both work
    def g(ev, k)
      return nil unless ev.is_a?(Hash)
      ev.key?(k) ? ev[k] : ev[k.to_sym]
    end

    # JavaScript Number.isFinite: a real Integer / Float (never true/false), finite
    def finite(x)
      (x.is_a?(Integer)) || (x.is_a?(Float) && x.finite?)
    end

    # the event timestamp when finite (an integer-valued Float becomes an Integer, as JS cannot tell 2000.0 from 2000),
    # else the current time in ms
    def ms(ev)
      t = g(ev, "timestamp")
      return (Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond)) unless finite(t)
      t.is_a?(Float) && t == t.floor ? t.to_i : t
    end

    # new Date(ms).toISOString(): UTC, milliseconds, a Z; truncates toward zero, then a 0..999 remainder
    def iso(msv)
      secs, rem = msv.to_i.divmod(1000)
      Time.at(secs).utc.strftime("%Y-%m-%dT%H:%M:%S") + format(".%03dZ", rem)
    end

    def product(product, product_version)
      p = product.is_a?(Hash) ? product : {}
      pg = ->(k) { p.key?(k) ? p[k] : p[k.to_sym] }
      { "name" => pg.call("name").nil? ? PRODUCT["name"] : pg.call("name"),
        "vendor" => pg.call("vendor").nil? ? PRODUCT["vendor"] : pg.call("vendor"),
        "url" => pg.call("url").nil? ? PRODUCT["url"] : pg.call("url"),
        "version" => product_version.nil? ? pg.call("version") : product_version }
    end

    def present(v)
      !(v.nil? || v == false || v == "")
    end

    # a decoy touch or a proved-path slam is highest, then a block, then an observe (never above low for an observe)
    def feed_severity(ev)
      return "high" if g(ev, "type") == "response" # an action the guard took
      if g(ev, "type") == "response_tripwire" # a refused leak is high, a delivered one medium, an unscannable body info (feeds.js)
        return { "not_scannable" => "info", "blocked" => "high" }.fetch(g(ev, "action"), "medium")
      end
      return "high" if %w[decoy_hit slam_blocked].include?(g(ev, "type"))
      return "medium" if g(ev, "action") == "blocked"
      "low"
    end

    # a short, body-free sentence describing the event
    RESPONSE_TEXT = { "session_kill" => "ended the session", "key_rotate" => "rotated the exposed key",
                      "component_isolate" => "isolated the component", "identity_quarantine" => "quarantined the identity" }.freeze

    def response_action(ev)
      a = g(ev, "action")
      s = a.is_a?(String) ? a.b.gsub(/[^A-Za-z0-9_.:\-]/n, "")[0, 64].force_encoding(Encoding::UTF_8) : ""
      s.empty? ? "?" : s
    end

    # a time in years 1970-9999 (0 .. 253402300799999 ms, the plain ISO form every port writes the same), else nil
    def response_expires(ev)
      x = g(ev, "expires")
      return nil unless finite(x) && x >= 0 && x <= 253_402_300_799_999

      x.is_a?(Float) && x == x.floor ? x.to_i : x
    end

    def response_identity(ev)
      i = g(ev, "identity")
      return nil unless i.is_a?(Hash)

      gi = ->(k) { i.key?(k) ? i[k] : i[k.to_sym] }
      return nil unless gi.call("hash").is_a?(String) && /\A[0-9a-f]{64}\z/.match?(gi.call("hash"))

      out = {}
      out["kind"] = gi.call("kind") if gi.call("kind").is_a?(String)
      out["hash"] = gi.call("hash")
      out["hash_key_id"] = gi.call("hash_key_id") if gi.call("hash_key_id").is_a?(String)
      out
    end

    def alert?(ev)
      g(ev, "action") == "blocked" || g(ev, "type") == "response"
    end

    def describe_feed_event(ev)
      where = "#{present(g(ev, 'method')) ? g(ev, 'method') : '?'} #{present(g(ev, 'path')) ? g(ev, 'path') : '/'}"
      case g(ev, "type")
      when "response"
        act = response_action(ev)
        x = response_expires(ev)
        text = RESPONSE_TEXT.key?(act) ? ": #{RESPONSE_TEXT[act]}" : ""
        "Took response action #{act}#{text}#{x.nil? ? '' : " until #{iso(x)}"} (#{where})."
      when "decoy_hit"
        "Blocked a request that touched decoy #{g(ev, 'ref').nil? ? '?' : g(ev, 'ref')} (#{where})."
      when "slam_blocked"
        rule = present(g(ev, "ruleId")) ? " (rule #{g(ev, 'ruleId')})" : ""
        "Blocked a request to a path Xtarwall proved for your organisation#{rule} (#{where})."
      when "response_tripwire"
        if g(ev, "action") == "not_scannable" && g(ev, "reason") == "charset"
          "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "partial"
          "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "offload"
          "Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "upgrade"
          "Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "encoding"
          "Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "unscanned"
          "Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "async"
          "Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "file"
          "Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "stream"
          "Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (#{where})."
        elsif g(ev, "action") == "not_scannable" && g(ev, "reason") == "buffer"
          "Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (#{where})."
        elsif g(ev, "action") == "not_scannable"
          "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (#{where})."
        else
          "#{g(ev, 'action') == 'blocked' ? 'Refused an outgoing response carrying' : 'Recorded an outgoing response carrying'} #{g(ev, 'ref').nil? ? '?' : g(ev, 'ref')} planted marker(s) (#{where})."
        end
      else
        blocked = g(ev, "action") == "blocked"
        verb = blocked ? "Blocked a request matching" : "Recorded a match for"
        rid = g(ev, "ruleId")
        "#{verb} rule #{rid.nil? ? '?' : rid} (#{where}, #{blocked ? 'block' : 'observe'} mode)."
      end
    end

    # a stable id for one event (OCSF finding_info.uid): kind, reference, source and time. No crypto.
    def event_uid(ev)
      ref = g(ev, "ruleId")
      ref = g(ev, "ref") if ref.nil?
      ref = "-" if ref.nil?
      ip = g(ev, "ip")
      "#{g(ev, 'type')}:#{ref}:#{ip.nil? ? '-' : ip}:#{ms(ev)}"
    end

    # OCSF Detection Finding (class_uid 2004), schema 1.10.0, matched to the envelope @xtarwall/xwatch writes. `url` is
    # always on the evidence so an ip-less event still satisfies the Evidence Artifact anyOf.
    def to_ocsf(ev, product: nil, product_version: nil, repo_id: nil)
      sev = feed_severity(ev)
      pr = product(product, product_version)
      t = ms(ev)
      uid = event_uid(ev)
      msg = describe_feed_event(ev)
      rule_id = g(ev, "ruleId")
      ref = g(ev, "ref")
      ip = g(ev, "ip")
      asn = g(ev, "asn")
      country = g(ev, "country")
      prod = { "name" => pr["name"], "vendor_name" => pr["vendor"], "url_string" => pr["url"] }
      prod["version"] = pr["version"] if present(pr["version"])
      analytic_ref = rule_id.nil? ? (ref.nil? ? g(ev, "type") : ref) : rule_id
      analytic_uid_ref = rule_id.nil? ? (ref.nil? ? "-" : ref) : rule_id
      types = [g(ev, "type"), rule_id].select { |x| present(x) }
      evidence = { "url" => { "path" => g(ev, "path") } }
      if present(ip) || finite(asn) || present(country)
        src = {}
        src["ip"] = ip if present(ip)
        src["autonomous_system"] = { "number" => asn } if finite(asn)
        src["location"] = { "country" => country } if present(country)
        evidence["src_endpoint"] = src
      end
      http_request = { "http_method" => g(ev, "method"), "url" => { "path" => g(ev, "path") } }
      http_request["user_agent"] = g(ev, "userAgent") if present(g(ev, "userAgent"))
      evidence["http_request"] = http_request
      res_name = present(g(ev, "path")) ? g(ev, "path") : "app"
      unmapped = { "type" => g(ev, "type"), "action" => g(ev, "action") }
      unmapped["ref"] = ref if present(ref)
      unmapped["repo"] = repo_id if present(repo_id)
      if g(ev, "type") == "response"
        unmapped["expires"] = response_expires(ev) unless response_expires(ev).nil?
        unmapped["identity"] = response_identity(ev) unless response_identity(ev).nil?
      end
      {
        "activity_id" => 1, "activity_name" => "Create", "category_uid" => 2, "category_name" => "Findings",
        "class_uid" => 2004, "class_name" => "Detection Finding", "type_uid" => 200_401,
        "type_name" => "Detection Finding: Create", "time" => t, "severity_id" => OCSF_SEV_ID[sev],
        "severity" => OCSF_SEV_NAME[sev], "status_id" => 1, "status" => "New", "is_alert" => alert?(ev),
        "message" => msg,
        "metadata" => { "version" => "1.10.0", "product" => prod, "uid" => uid, "labels" => [g(ev, "type"), g(ev, "action")] },
        "finding_info" => { "uid" => uid, "title" => msg, "desc" => msg, "types" => types,
                            "analytic" => { "name" => analytic_ref, "type_id" => 1, "type" => "Rule",
                                            "uid" => "#{g(ev, 'type')}/#{analytic_uid_ref}" } },
        "evidences" => [evidence],
        "resources" => [{ "name" => res_name, "uid" => "#{repo_id.nil? ? pr['name'] : repo_id}:#{res_name}", "type" => "application" }],
        "unmapped" => unmapped
      }
    end

    # Elastic Common Schema document: an observer=waf alert/event any Elastic / OpenSearch SIEM reads
    def to_ecs(ev, product: nil, product_version: nil, repo_id: nil) # rubocop:disable Lint/UnusedMethodArgument
      sev = feed_severity(ev)
      pr = product(product, product_version)
      is_alert = alert?(ev)
      rule_id = g(ev, "ruleId")
      ref = g(ev, "ref")
      ip = g(ev, "ip")
      asn = g(ev, "asn")
      country = g(ev, "country")
      out = {
        "@timestamp" => iso(ms(ev)),
        "message" => describe_feed_event(ev),
        "event" => { "kind" => is_alert ? "alert" : "event", "category" => ["intrusion_detection"],
                     "type" => [is_alert ? "denied" : "allowed"], "action" => g(ev, "type"),
                     "outcome" => is_alert ? "success" : "unknown", "provider" => "xdefend", "module" => "xdefend",
                     "dataset" => "xdefend.guard", "severity" => OCSF_SEV_ID[sev] }
      }
      if present(rule_id) || present(ref)
        rule = {}
        if present(rule_id)
          rule["id"] = rule_id
          rule["name"] = rule_id
        end
        rule["uuid"] = ref if present(ref)
        rule["ruleset"] = "xdefend"
        out["rule"] = rule
      end
      source = {}
      source["ip"] = ip if present(ip)
      source["as"] = { "number" => asn } if finite(asn)
      source["geo"] = { "country_iso_code" => country } if present(country)
      out["source"] = source
      out["http"] = { "request" => { "method" => g(ev, "method") } }
      out["url"] = { "path" => g(ev, "path") }
      out["user_agent"] = { "original" => g(ev, "userAgent") } if present(g(ev, "userAgent"))
      observer = { "vendor" => pr["vendor"], "product" => pr["name"], "type" => "waf" }
      observer["version"] = pr["version"] if present(pr["version"])
      out["observer"] = observer
      out["tags"] = [g(ev, "type"), g(ev, "action")]
      if g(ev, "type") == "response" # its expiry and the keyed identity hash, in XDefend's own ECS field set
        r = { "action" => response_action(ev) }
        r["expires"] = iso(response_expires(ev)) unless response_expires(ev).nil?
        r["identity"] = response_identity(ev) unless response_identity(ev).nil?
        out["xdefend"] = { "response" => r }
      end
      out
    end

    # a flat, generic SIEM / webhook row (Sentinel Logs Ingestion, Splunk HEC `event`, a SOAR webhook, any pipeline)
    def to_siem_event(ev, product: nil, product_version: nil, repo_id: nil) # rubocop:disable Lint/UnusedMethodArgument
      pr = product(product, product_version)
      d = ->(k) { g(ev, k).nil? ? "" : g(ev, k) }
      asn = g(ev, "asn")
      { "TimeGenerated" => iso(ms(ev)), "Tool" => pr["name"], "ToolVersion" => pr["version"].nil? ? "" : pr["version"],
        "Type" => g(ev, "type"), "Action" => g(ev, "action"), "RuleId" => d.call("ruleId"), "Ref" => d.call("ref"),
        "Severity" => SENTINEL_SEV[feed_severity(ev)], "Method" => d.call("method"), "Path" => d.call("path"),
        "SourceIp" => d.call("ip"), "Asn" => finite(asn) ? asn : "", "Country" => d.call("country"),
        "UserAgent" => d.call("userAgent"), "Message" => describe_feed_event(ev) }
    end
  end

  SIEM_COLUMNS = Feeds::SIEM_COLUMNS


  # XDefend.to_ocsf(ev, ...), XDefend.to_ecs, XDefend.to_siem_event, XDefend.feed_severity, XDefend.describe_feed_event
  %i[to_ocsf to_ecs to_siem_event].each do |m|
    define_singleton_method(m) { |ev, **opts| Feeds.public_send(m, ev, **opts) }
  end
  %i[feed_severity describe_feed_event].each do |m|
    define_singleton_method(m) { |ev| Feeds.public_send(m, ev) }
  end
end
