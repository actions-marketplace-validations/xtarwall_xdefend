# frozen_string_literal: true

require_relative "lib/xdefend/version"

Gem::Specification.new do |s|
  s.name = "xdefend"
  s.version = XDefend::VERSION
  s.summary = "XDefend: an in-app request guard for Rack apps (Rails, Sinatra, Hanami), local-only, no network code"
  s.description = "Checks every request in your own process (SQL injection, traversal, SSRF to cloud metadata, XSS, " \
                  "JWT alg none, secret-file probes, negative amounts, scanner agents) with the same decisions as the " \
                  "JavaScript reference. Observe or block. Nothing leaves the process."
  s.authors = ["Xtarwall"]
  s.license = "Apache-2.0"
  s.homepage = "https://github.com/xtarwall/xdefend/tree/main/ruby"
  s.files = Dir["lib/**/*.rb"] + ["lib/xdefend/rules.json", "README.md", "LICENSE", "NOTICE"]
  s.require_paths = ["lib"]
  s.required_ruby_version = ">= 3.1"
  s.metadata = {
    "source_code_uri" => "https://github.com/xtarwall/xdefend/tree/main/ruby",
    "bug_tracker_uri" => "https://github.com/xtarwall/xdefend/issues",
    "rubygems_mfa_required" => "true"
  }
end
