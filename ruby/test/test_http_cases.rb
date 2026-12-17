# frozen_string_literal: true

# conformance/http-cases.json: whole HTTP requests, raw bytes over a socket to Puma running XDefend::Rack, give the
# shared answers (block = the status the client gets; observe = whether a rule is reported, the app always runs). A case
# Rack cannot match is listed in test/http-cases-ruby.json with its Ruby answer and why, and checked against THAT.
require_relative "server_helper"

class TestHttpCases < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "http-cases.json"))["cases"]
  LISTED = load_json(File.join(__dir__, "http-cases-ruby.json"))["cases"].map { |e| [e["id"], e] }.to_h

  def test_listed_cases_exist
    LISTED.each_key { |id| assert CASES.any? { |c| c["id"] == id }, "#{id} is not in conformance/http-cases.json" }
  end

  CASES.each do |c|
    define_method("test_#{c['id'].tr('-', '_')}") do
      body = c["body64"].to_s.unpack1("m")
      want_block = c["block"]
      want_observe = c["observe"]
      if (e = LISTED[c["id"]])
        want_block = e["rubyBlock"]
        want_observe = e["rubyObserve"]
      end
      hs = c["headers"].reject { |k, _| c["chunked"] && k.casecmp("content-length").zero? }
      status, got, = Srv.through(XDefend.create(mode: :block, hints: false), c["method"], c["target"], hs, body, chunked: c["chunked"])
      assert_equal want_block, status, "#{c['id']} block (#{c['about']})"
      assert_equal body.b, got.b, "#{c['id']}: the app read the body unchanged" if status == 200
      status, got, seen = Srv.through(XDefend.create(mode: :observe, hints: false), c["method"], c["target"], hs, body, chunked: c["chunked"])
      ran = LISTED[c["id"]] && LISTED[c["id"]]["rubyObserveStatus"] ? LISTED[c["id"]]["rubyObserveStatus"] : 200
      assert_equal ran, status, "#{c['id']} observe runs the app"
      assert_equal body.b, got.b, "#{c['id']}: observe, the app read the body unchanged" if status == 200
      assert_equal want_observe, !!(seen[0] && seen[0]["rule"]), "#{c['id']} observe (#{c['about']}): #{seen.inspect}"
    end
  end
end
