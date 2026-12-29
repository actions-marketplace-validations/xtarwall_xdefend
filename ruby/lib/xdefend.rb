# frozen_string_literal: true

# XDefend for Ruby: the in-app request guard, the same decisions as the JavaScript reference. No network code: console
# reporting is the opt-in gem xdefend-console (reporter: XDefend::Console::Reporter.new(...)).
#
#   guard = XDefend.create(mode: :block)
#   guard.decide({ "method" => "GET", "url" => "/item?id=1' OR 1=1--", "headers" => {}, "ip" => "203.0.113.9" })
#   # => {"respond"=>{"status"=>403, "text"=>"Forbidden"}, "rule"=>"sqli.tautology"}
#
#   use XDefend::Rack, mode: :block      # any Rack app: Rails, Sinatra, Hanami, Roda

require_relative "xdefend/version"
require_relative "xdefend/rules"
require_relative "xdefend/guard"
require_relative "xdefend/decoys"
require_relative "xdefend/body"
require_relative "xdefend/feeds"
require_relative "xdefend/tripwire"
require_relative "xdefend/identity"
require_relative "xdefend/avad"
require_relative "xdefend/contain"
require_relative "xdefend/identity_list"
require_relative "xdefend/reporter"

module XDefend
  autoload :Rack, File.expand_path("xdefend/rack", __dir__)

  RULES = Rules::RULES

  # XDefend.create(mode: :observe | :block, allow_block: true, disable: [], decoys: XDefend.decoys(...),
  # block_seconds: 600, rate_limit: {matches: 10, per_seconds: 60, hold_seconds: 60} | false, inspect_body: true,
  # max_body: 16384, max_read: 102400, max_upload: 26214400, proxy_hops: 0, ip_of: nil, max_sources: 50000,
  # hints: true, now: nil (a callable giving ms), on_error: nil, on_event: nil (a local sink for each event),
  # deny_list: nil (opaque tokens), identity_of: nil (info -> token(s)), identity_timeout_ms: 50 (parity only))
  def self.create(mode: "observe", **options)
    Guard.new(mode: mode, **options)
  end

  def self.decoys(**options)
    DecoyGuard.new(**options)
  end

  # one distinct canary per location: XDefend.mint_canaries(["env_file", "client_bundle"], prefix: "acme_svc_")
  # (DecoyGuard.mint_canaries; prefix required, never a real vendor key shape)
  def self.mint_canaries(locations, **opts)
    DecoyGuard.mint_canaries(locations, **opts)
  end

  CANARY_LOCATIONS = DecoyGuard::CANARY_LOCATIONS

  def self.request_context(info, inspect_body: false, max_body: nil)
    Rules.request_context(info, inspect_body: inspect_body, max_body: max_body)
  end
end
