# frozen_string_literal: true

require "securerandom"

# XDefend avad: a PURE mapper, ported from avad.js, from one guard event (the Hash the guard hands your on_event
# callback) to an AVAD event, the open agent-defence spec's wire format (github.com/xtarwall/agent-defence-spec, DRAFT
# 0.2, wire identifier "avad/0.2", section 4.1). Stdlib only, no network code, no I/O, not used by the guard itself.
#
# Every port gives the answers in conformance/avad-cases.json (generated from avad.js): the required fields (spec, id,
# time as YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind +
# identity.hash + identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind and
# a key id, else dropped), no query string, fragment or path parameter (the event's "reportPath", cut from the RAW
# target, wins over "path"; each segment is cut at ";" and "%3B" again here), every copied string made inert (controls,
# line/paragraph separators and text-direction characters removed, then capped by code points), and signals outside
# the closed list prefixed "x-xtarwall." (class "context"; x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is
# near-certain).
#
#   guard = XDefend.create(on_event: ->(ev) { logger.info(JSON.generate(XDefend.to_avad(ev))) })
module XDefend
  AVAD_SPEC = "avad/0.2"
  # caps, in Unicode code points, for each copied string (section 4.1 "its length capped")
  AVAD_CAPS = { "path" => 512, "user_agent" => 256, "method" => 16, "ip" => 64, "country" => 8, "label" => 128 }.freeze

  module Avad
    # C0 + DEL + C1 controls, the Arabic letter mark, LRM/RLM, the line and paragraph separators, the bidi embeddings /
    # overrides (U+202A-U+202E) and isolates (U+2066-U+2069): the same class as avad.js
    NOT_INERT = /[\u0000-\u001f\u007f-\u009f؜‎‏  ‪-‮⁦-⁩]/.freeze
    HASH_RE = /\A[0-9a-f]{64}\z/.freeze
    UUID_RE = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i.freeze
    # the closed canary location list (DecoyGuard::CANARY_LOCATIONS), exported as the spec's optional decoy.placement
    # the closed section 6 response list (AVAD 0.2): an action outside it goes out as x-xtarwall.response_<name> (context)
    AVAD_RESPONSES = %w[session_kill key_rotate component_isolate identity_quarantine serve_decoys path_slam request_refuse source_refuse].freeze
    AVAD_PLACEMENTS = %w[env_file client_bundle html_comment api_response db_row log_line config_repo ci_secret].freeze
    DECOY_SIGNAL = { "route" => "decoy.route_touched", "canary" => "decoy.canary_used", "honey" => "decoy.honey_read" }.freeze

    module_function

    # make one copied string inert (section 4.1): drop control, line-break and text-direction characters, cap by code
    # points. A non-String becomes "". Bytes that are not valid UTF-8 become "?" first.
    def inert(s, cap)
      return "" unless s.is_a?(String) && cap.is_a?(Integer) && cap.positive?
      s = s.dup.force_encoding(Encoding::UTF_8) unless s.encoding == Encoding::UTF_8
      s = s.scrub("?") unless s.valid_encoding?
      s.gsub(NOT_INERT, "")[0, cap] || ""
    end

    # a Hash value by String or Symbol key
    def get(h, k)
      return nil unless h.is_a?(Hash)
      h.key?(k) ? h[k] : h[k.to_sym]
    end

    def key?(h, k)
      h.is_a?(Hash) && (h.key?(k) || h.key?(k.to_sym))
    end

    # the identity block, or nil: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept
    def identity_block(id)
      return nil unless id.is_a?(Hash)
      hash = get(id, "hash")
      return nil unless hash.is_a?(String) && HASH_RE.match?(hash)
      kind = inert(get(id, "kind"), AVAD_CAPS["label"])
      key_id = inert(get(id, "hash_key_id"), AVAD_CAPS["label"])
      return nil if kind.empty? || key_id.empty?
      { "kind" => kind, "hash" => hash, "hash_key_id" => key_id }
    end

    # JS String(v) for the scalar shapes an event ref can take; nil = ""
    def js_string(v)
      case v
      when nil then ""
      when String then v
      when Float then v.finite? && v == v.floor ? v.to_i.to_s : v.to_s
      when Integer, true, false then v.to_s
      else ""
      end
    end

    # [signal, class, decoy block or nil] for one guard event
    def signal(ev)
      type = get(ev, "type")
      type = "" unless type.is_a?(String)
      case type
      when "decoy_hit"
        kind = get(ev, "decoyKind")
        id = inert(js_string(get(ev, "ref")), AVAD_CAPS["label"])
        id = "unknown" if id.empty?
        if kind.is_a?(String) && DECOY_SIGNAL.key?(kind)
          decoy = { "kind" => kind, "id" => id }
          loc = get(ev, "decoyLocation")
          # decoy.placement only for a canary whose location is on the closed list; absent otherwise (never nil)
          decoy["placement"] = loc if kind == "canary" && loc.is_a?(String) && AVAD_PLACEMENTS.include?(loc)
          return [DECOY_SIGNAL[kind], "near_certain", decoy]
        end
        ["x-xtarwall.decoy_touched", "near_certain", { "kind" => "unknown", "id" => id }]
      when "rule_match" then ["rule.signature_match", "context", nil]
      when "response_tripwire"
        # a planted marker seen in an outgoing response; a response that could not be scanned is a warning, never a detection
        if %w[observed blocked].include?(get(ev, "action")) && get(ev, "reason").nil?
          ["decoy.marker_in_response", "near_certain", { "kind" => "marker", "id" => "response-tripwire" }]
        else
          ["x-xtarwall.response_unscanned", "context", nil]
        end
      when "slam_blocked" then ["x-xtarwall.slam_blocked", "context", nil]
      when "identity_denied" then ["x-xtarwall.identity_denied", "context", nil]
      when "response"
        a = get(ev, "action")
        next_sig = if a.is_a?(String) && AVAD_RESPONSES.include?(a) then ["response.#{a}", "response", nil]
                   else
                     c = inert(a.nil? ? "" : a.to_s, AVAD_CAPS["label"]).gsub(/[^a-z0-9_]/, "")
                     ["x-xtarwall.response_#{c.empty? ? 'unknown' : c}", "context", nil]
                   end
        next_sig
      else
        t = inert(type, AVAD_CAPS["label"]).gsub(/[^a-z0-9_]/, "")
        ["x-xtarwall.#{t.empty? ? 'unknown' : t}", "context", nil]
      end
    end

    # RFC 3339 UTC with milliseconds (the one shape every port writes); a non-number is "now"
    def time(ms)
      t = (ms.is_a?(Integer) || (ms.is_a?(Float) && ms.finite?)) ? ms.to_i : (Process.clock_gettime(Process::CLOCK_REALTIME, :millisecond))
      secs, milli = t.divmod(1000)
      Time.at(secs).utc.strftime("%Y-%m-%dT%H:%M:%S") + format(".%03dZ", milli)
    end

    # the path with no query string, fragment or path parameter (each segment cut at its first ";" or "%3B", any case),
    # inert and capped; "/" when nothing is left (avad.js avadPath)
    def path(p)
      s = ""
      if p.is_a?(String)
        p = p.dup.force_encoding(Encoding::UTF_8).scrub("?") unless p.encoding == Encoding::UTF_8 && p.valid_encoding?
        s = p.split(/[?#]/, 2)[0] || ""
        s = s.split("/", -1).map { |seg| seg.split(/;|%3[bB]/, 2)[0] || "" }.join("/")
      end
      out = inert(s, AVAD_CAPS["path"])
      out.empty? ? "/" : out
    end

    # One guard event -> one AVAD 0.2 event (a JSON-ready Hash, keys in the avad.js order). opts: "id" (a UUID to use,
    # else a random one), "identity" ({kind, hash, hash_key_id}, wins over ev["identity"], even when nil); String or
    # Symbol keys.
    def to_avad(ev, opts = nil)
      e = ev.is_a?(Hash) ? ev : {}
      o = opts.is_a?(Hash) ? opts : {}
      sig, cls, decoy = signal(e)
      oid = get(o, "id")
      id = oid.is_a?(String) && UUID_RE.match?(oid) ? oid.downcase : SecureRandom.uuid
      out = { "spec" => AVAD_SPEC, "id" => id, "time" => time(get(e, "timestamp")), "signal" => sig, "class" => cls }
      ident = identity_block(key?(o, "identity") ? get(o, "identity") : get(e, "identity"))
      out["identity"] = ident if ident
      out["decoy"] = decoy if decoy
      if cls == "response"
        # action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
        # action.expires (optional) when the action has a time limit
        out["action"] = { "taken" => get(e, "action"), "mode" => "auto" }
        x = get(e, "expires")
        out["action"]["expires"] = time(x) if (x.is_a?(Integer) && x.to_f.finite?) || (x.is_a?(Float) && x.finite?)
      end
      method = inert(get(e, "method"), AVAD_CAPS["method"]).tr("a-z", "A-Z") # ASCII only: every port agrees
      http = method.empty? ? {} : { "method" => method }
      rp = get(e, "reportPath")
      http["path"] = path(rp.is_a?(String) ? rp : get(e, "path")) # the raw-cut path wins (no path parameter)
      out["http"] = http
      source = {}
      ip = inert(get(e, "ip"), AVAD_CAPS["ip"])
      source["ip"] = ip unless ip.empty?
      asn = get(e, "asn")
      source["asn"] = asn.to_i if (asn.is_a?(Integer) || (asn.is_a?(Float) && asn.finite? && asn == asn.floor)) && asn >= 0
      country = inert(get(e, "country"), AVAD_CAPS["country"])
      source["country"] = country unless country.empty?
      ua = inert(get(e, "userAgent"), AVAD_CAPS["user_agent"])
      source["user_agent"] = ua unless ua.empty?
      out["source"] = source unless source.empty?
      out
    end
  end

  def self.to_avad(ev, opts = nil)
    Avad.to_avad(ev, opts)
  end

  def self.avad_inert(s, cap)
    Avad.inert(s, cap)
  end
end
