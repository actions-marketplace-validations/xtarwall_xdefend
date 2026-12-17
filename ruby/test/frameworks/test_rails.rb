# frozen_string_literal: true

# Rails: config.middleware.insert_before 0, XDefend::Rack, a real Rails app behind Puma. Rails' own params parsers read
# the same bytes the guard read (rack.input put back), and an attack never reaches the controller.
ENV["RAILS_ENV"] = "test"
require_relative "../server_helper"
require "action_controller/railtie"

class XDefendRailsApp < Rails::Application
  config.eager_load = false
  config.logger = Logger.new(nil)
  config.secret_key_base = "x" * 64
  config.hosts.clear
  # rate_limit off: this file checks what reaches the controller; many blocked requests from one IP would turn into 429
  config.middleware.insert_before 0, XDefend::Rack, mode: :block, hints: false, rate_limit: false
  routes.append { post "/echo" => "echo#create" }
end

class EchoController < ActionController::API
  def create
    render plain: JSON.generate("params" => params.to_unsafe_h.except("controller", "action"), "raw" => request.raw_post)
  end
end

XDefendRailsApp.initialize!

class TestRails < Minitest::Test
  def call(hs, body, path = "/echo")
    out = nil
    Srv.handler = lambda do |env|
      r = Rails.application.call(env)
      out = r
      r
    end
    Srv.request("POST", path, hs, body)
  end

  def test_rails_reads_the_same_bytes
    puts "\n[rails #{Rails.version}, rack #{Rack.release}]"
    body = "note=hello&order[qty]=2".b
    status, resp = call([%w[Content-Type application/x-www-form-urlencoded]], body)
    assert_equal 200, status
    doc = JSON.parse(resp.split("\r\n\r\n", 2)[1].sub(/\A\h+\r\n/, "").sub(/\r\n0\r\n\r\n\z/, ""))
    assert_equal "note=hello&order[qty]=2", doc["raw"]
    assert_equal({ "note" => "hello", "order" => { "qty" => "2" } }, doc["params"])
    status, resp = call([%w[Content-Type application/json]], '{"a":{"b":[1,2]}}'.b)
    assert_equal 200, status
    assert_includes resp, '\"a\":{\"b\":[1,2]}'
  end

  def test_attacks_never_reach_the_controller
    assert_equal 403, call([%w[Content-Type application/json]], '{"order":{"amount":-5}}'.b)[0]
    assert_equal 403, call([%w[Content-Type application/x-www-form-urlencoded]], "order[amount]=-5".b)[0]
    assert_equal 403, call([%w[Content-Type text/plain]], '{"amount":-5}'.b)[0]
  end

  # REVIEW-RUBY #3/#8: Rails (8.x on the latest Ruby lane) reads the query with its own parser; the guard reads every
  # query as Rack does, percent-encoded brackets included
  def test_percent_encoded_query_brackets_never_reach_the_controller
    form = [%w[Content-Type application/x-www-form-urlencoded]]
    %w[/echo?amount%5B%5D=-5 /echo?x%5Bamount%5D=-5 /echo?amount%5b%5d=-5].each do |path|
      assert_equal 403, call(form, "a=1".b, path)[0], path
    end
    assert_equal 200, call(form, "a=1".b, "/echo?q=%5Bhello%5D")[0]
  end

  # Rails 8 builds params with its own depth limit: a key deeper than the installed Rack reads must never reach the
  # controller uninspected (403 from the guard, or Rails refusing it)
  def test_deep_query_keys_never_reach_the_controller
    lim = defined?(ActionDispatch::ParamBuilder) && ActionDispatch::ParamBuilder.respond_to?(:default) ? (ActionDispatch::ParamBuilder.default.param_depth_limit rescue "?") : "n/a"
    puts "\n[rails #{Rails.version}] ParamBuilder depth limit: #{lim}; Rack: #{Rack::Utils.default_query_parser.param_depth_limit}"
    form = [%w[Content-Type application/x-www-form-urlencoded]]
    [33, 40, 62, 99].each do |n|
      status, resp = call(form, "a=1".b, "/echo?a#{'[b]' * n}[amount]=-5")
      refute(status == 200 && resp.to_s.include?("amount"), "#{n} levels reached the controller: #{resp.to_s[-200, 200]}")
      status, resp = call(form, "a#{'[b]' * n}[amount]=-5".b)
      refute(status == 200 && resp.to_s.include?("amount"), "#{n} levels (form) reached the controller")
    end
  end
end
