# frozen_string_literal: true

# Sinatra: use XDefend::Rack in a real Sinatra app behind Puma.
require_relative "../server_helper"
require "sinatra/base"

class XDefendSinatraApp < Sinatra::Base
  set :environment, :test
  set :host_authorization, { permitted_hosts: [] } if respond_to?(:host_authorization)
  use XDefend::Rack, mode: :block, hints: false
  # Rack 3 leaves rack.input read to its end once params are parsed: rewind (the replayed input is rewindable)
  post("/echo") { "#{params["note"]}|#{request.body.tap(&:rewind).read}" }
  get("/item") { "item #{params['id']}" }
end

class TestSinatra < Minitest::Test
  def test_sinatra
    puts "\n[sinatra #{Sinatra::VERSION}, rack #{Rack.release}]"
    Srv.handler = XDefendSinatraApp.new
    status, resp = Srv.request("POST", "/echo", [%w[Content-Type application/x-www-form-urlencoded]], "note=hi&x=1".b)
    assert_equal 200, status
    assert_includes resp, "hi|note=hi&x=1"
    assert_equal 200, Srv.request("GET", "/item?id=7", [])[0]
    assert_equal 403, Srv.request("GET", "/item?id=1%27%20OR%201=1--", [])[0]
    assert_equal 403, Srv.request("POST", "/echo", [%w[Content-Type application/x-www-form-urlencoded]], "amount=-5".b)[0]
  end
end
