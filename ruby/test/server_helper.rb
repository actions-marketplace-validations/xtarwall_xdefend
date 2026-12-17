# frozen_string_literal: true

# A REAL Rack server (Puma, in-process) and raw bytes over a socket: what the app reads is what the wire carried.
require_relative "helper"
require "rack"
require "puma"
require "puma/server"
require "socket"

module Srv
  @handler = ->(_env) { [500, {}, ["no handler"]] }
  class << self
    attr_accessor :handler
  end

  def self.port
    @port ||= begin
      app = ->(env) { Srv.handler.call(env) }
      server = Puma::Server.new(app, nil, { min_threads: 1, max_threads: 1 })
      server.add_tcp_listener("127.0.0.1", 0)
      @server = server
      server.run
      server.connected_ports.first
    end
  end

  # sends the raw request, returns [status, response text]
  def self.send_raw(bytes)
    s = TCPSocket.new("127.0.0.1", port)
    s.write(bytes)
    out = +"".b
    loop do
      ready = IO.select([s], nil, nil, 30)
      break unless ready
      chunk = s.read_nonblock(65_536, exception: false)
      next if chunk == :wait_readable
      break if chunk.nil?
      out << chunk
    end
    s.close
    [out[9, 3].to_i, out]
  end

  def self.request(method, target, headers, body = "".b, chunked: false)
    raw = +"#{method} #{target} HTTP/1.1\r\n".b
    hs = headers.dup
    hs << %w[Host h.test] unless hs.any? { |k, _| k.casecmp("host").zero? }
    hs << %w[Connection close] unless hs.any? { |k, _| k.casecmp("connection").zero? }
    if chunked
      hs << ["Transfer-Encoding", "chunked"] unless hs.any? { |k, _| k.casecmp("transfer-encoding").zero? }
    elsif !body.empty? && hs.none? { |k, _| k.casecmp("content-length").zero? }
      hs << ["Content-Length", body.bytesize.to_s]
    end
    hs.each { |k, v| raw << "#{k}: ".b << (v.encode("ISO-8859-1") rescue v).b << "\r\n".b } # rubocop:disable Style/RescueModifier
    raw << "\r\n".b
    if chunked
      body.b.scan(/.{1,4000}/mn) { |c| raw << "#{c.bytesize.to_s(16)}\r\n".b << c << "\r\n".b }
      raw << "0\r\n\r\n".b
    else
      raw << body.b
    end
    send_raw(raw)
  end

  # run one request through XDefend::Rack(guard) in front of an app that reads the whole body;
  # returns [status, the bytes the app read or nil when it never ran, decisions seen]
  def self.through(guard, method, target, headers, body = "".b, chunked: false, app: nil)
    seen = []
    orig = guard.method(:decide)
    guard.define_singleton_method(:decide) do |info, **kw|
      d = orig.call(info, **kw)
      seen << d
      d
    end
    got = nil
    inner = app || lambda do |env|
      got = env["rack.input"].read
      [200, { "content-type" => "text/plain" }, ["ok"]]
    end
    mw = XDefend::Rack.new(inner, guard)
    Srv.handler = ->(env) { mw.call(env) }
    status, = request(method, target, headers, body, chunked: chunked)
    [status, got, seen]
  end
end
