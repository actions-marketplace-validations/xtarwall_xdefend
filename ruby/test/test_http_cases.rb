# frozen_string_literal: true

# conformance/http-cases.json: whole HTTP requests, raw bytes over a socket to Puma running XDefend::Rack, give the
# shared answers (block = the status the client gets; observe = whether a rule is reported, the app always runs). A case
# Rack cannot match is listed in test/http-cases-ruby.json with its Ruby answer and why, and checked against THAT.
require_relative "server_helper"

class TestHttpCases < Minitest::Test
  # capability-gating (conformance/README.md): the capabilities this port's adapter advertises; a case requiring one it
  # does not is skipped (counted, not failed). strictUploads is implemented here.
  # disableRules: this runner builds a fresh guard per case, so a case's options (including disable) reach the guard.
  CAPS = ["strictUploads", "disableRules"].freeze
  CASES = load_json(File.join(REPO, "conformance", "http-cases.json"))["cases"].reject { |c| ((c["requires"] || []) - CAPS).any? }
  LISTED = load_json(File.join(__dir__, "http-cases-ruby.json"))["cases"].map { |e| [e["id"], e] }.to_h

  def test_listed_cases_exist
    LISTED.each_key { |id| assert CASES.any? { |c| c["id"] == id }, "#{id} is not in conformance/http-cases.json" }
  end

  CASES.each do |c|
    define_method("test_#{c['id'].tr('-', '_')}") do
      body = c["body64"].to_s.unpack1("m")
      e = LISTED[c["id"]]
      hs = c["headers"].reject { |k, _| c["chunked"] && k.casecmp("content-length").zero? }
      opts = { mode: nil, hints: false }
      opts[:strict_uploads] = true if (c["options"] || {})["strictUploads"]
      opts[:disable] = (c["options"] || {})["disable"] if (c["options"] || {})["disable"]
      %w[block observe].each do |mode|
        status, got, seen = Srv.through(XDefend.create(**opts.merge(mode: mode)), c["method"], c["target"], hs, body, chunked: c["chunked"])
        if e && e["serverMayReject"] && status == e["serverStatus"]
          # the server refused the request itself: neither the guard nor the app ever saw it (the listed proof)
          assert_empty seen, "#{c['id']}: the server answered #{status} before the middleware"
          assert_nil got, "#{c['id']}: the app never ran"
          puts "\n[#{c['id']}] #{mode}: Puma #{Puma::Const::PUMA_VERSION} answered #{status} before any Rack middleware"
          next
        end
        if mode == "block"
          assert_equal c["block"], status, "#{c['id']} block (#{c['about']})"
        else
          assert_equal 200, status, "#{c['id']} observe runs the app"
          assert_equal c["observe"], !!(seen[0] && seen[0]["rule"]), "#{c['id']} observe (#{c['about']}): #{seen.inspect}"
        end
        assert_equal body.b, got.b, "#{c['id']} #{mode}: the app read the body unchanged" if status == 200
      end
    end
  end
end
