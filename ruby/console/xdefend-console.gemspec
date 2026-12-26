# frozen_string_literal: true

require_relative "lib/xdefend/console/version"

Gem::Specification.new do |s|
  s.name = "xdefend-console"
  s.version = XDefend::Console::VERSION
  s.summary = "XDefend console plug-in: signed event reporting, verified console answers and slam for the XDefend Ruby guard"
  s.description = "The only XDefend for Ruby code that talks to the network, kept apart from the guard (gem xdefend). Reports " \
                  "each rule match and slam action to your Xtarwall console (HMAC-signed, PII-light, coalesced, bounded) and " \
                  "hands the guard only answers whose signature, time and org verify. Standard library only: Net::HTTP " \
                  "with no proxy and no redirects, one deadline per call."
  s.authors = ["Xtarwall"]
  s.license = "Apache-2.0"
  s.homepage = "https://github.com/xtarwall/xdefend/tree/main/ruby/console"
  s.files = Dir["lib/**/*.rb"] + ["README.md", "LICENSE", "NOTICE"]
  s.require_paths = ["lib"]
  s.required_ruby_version = ">= 3.1"
  s.add_dependency "xdefend", XDefend::Console::CORE_REQUIREMENT
  s.metadata = {
    "source_code_uri" => "https://github.com/xtarwall/xdefend/tree/main/ruby/console",
    "bug_tracker_uri" => "https://github.com/xtarwall/xdefend/issues",
    "rubygems_mfa_required" => "true"
  }
end
