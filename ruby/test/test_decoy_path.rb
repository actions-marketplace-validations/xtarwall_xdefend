# frozen_string_literal: true

# XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
# from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or nil) as JavaScript.
require_relative "helper"

class TestDecoyPath < Minitest::Test
  CASES = load_json(File.join(REPO, "conformance", "decoy-path-cases.json"))

  def test_every_case_agrees_with_javascript
    g = XDefend::DecoyGuard.new(routes: CASES["routes"])
    bad = []
    CASES["cases"].each do |url, want|
      hit = g.inspect_request({ "method" => "GET", "url" => url, "headers" => {} })
      got = hit && hit["decoyId"]
      bad << [url, want, got] unless got == want
    end
    assert_equal [], bad.first(20)
    assert_operator CASES["cases"].length, :>, 5000
  end

  # XD042B: a route that is not already canonical is refused at config time, exactly as client.js decides
  def test_route_checks_agree_with_javascript
    assert_operator CASES["routeChecks"].length, :>=, 40
    CASES["routeChecks"].each do |path, refused|
      build = -> { XDefend::DecoyGuard.new(routes: [{ "decoyId" => "d-check", "path" => path }]) }
      if refused
        e = assert_raises(ArgumentError, path) { build.call }
        assert e.message.start_with?("decoy guard: route #{JSON.generate(path)} "), path
      else
        build.call
      end
    end
  end

  def test_structure_is_never_decoded
    assert_equal "/wp-backup/", XDefend::DecoyGuard.canonical_path("//wp-backup/;x")
    assert_equal "/a", XDefend::DecoyGuard.canonical_path("/x/%2e%2e/../a")
    assert_equal "/a%2Fb%5Cc\\d%3Be", XDefend::DecoyGuard.canonical_path("/a%2Fb%5Cc\\d%3Be")
    assert_equal "/%2561", XDefend::DecoyGuard.canonical_path("/%2561")
    assert_equal "/a/", XDefend::DecoyGuard.canonical_path("/a/\xff/..".b)
  end
end
