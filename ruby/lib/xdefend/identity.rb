# frozen_string_literal: true

# XDefend identity: an OPTIONAL helper, ported from identity.js, kept OUT of the guard's hot path (guard.rb never calls
# it). It turns an identity value (a session id, a user id, a revoked API key) into a stable opaque token with
# HMAC-SHA-256, so the guard's deny_list and identity_of both work on opaque tokens and the guard itself never does
# crypto and never sees a raw identity. Standard library only (digest), no network code.
#
# Hash the SAME value the same way on BOTH sides: the value you add to the deny-list and the value your identity_of
# returns must both go through hash_identity with the same secret (normalise first, e.g. down-case an email). The token
# is identical to identity.js's (Web Crypto HMAC-SHA-256 over UTF-8) and to Node's
# createHmac("sha256", secret).update(value).digest("hex"). identity.js's hashIdentity is async; this one is a plain
# method (Ruby's digest is synchronous).
#
# The secret never appears in an error message: every check names the argument, never its value, and the bytes are
# taken with String#b (never a transcoding that could echo bytes back in an Encoding error).

require "digest"

module XDefend
  module Identity
    BLOCK = 64

    module_function

    # HMAC-SHA-256(secret, value) as lower-case hex. Both must be non-empty Strings (hashed as their UTF-8 bytes).
    def hash_identity(secret, value)
      raise ArgumentError, "hash_identity: secret must be a non-empty string" unless secret.is_a?(String) && !secret.empty?
      raise ArgumentError, "hash_identity: value must be a non-empty string" unless value.is_a?(String) && !value.empty?
      hmac_hex(secret.b, value.b)
    end

    def hmac_hex(key, msg)
      key = Digest::SHA256.digest(key) if key.bytesize > BLOCK
      key = key.ljust(BLOCK, "\0".b)
      ipad = key.bytes.map { |b| b ^ 0x36 }.pack("C*")
      opad = key.bytes.map { |b| b ^ 0x5c }.pack("C*")
      Digest::SHA256.hexdigest(opad + Digest::SHA256.digest(ipad + msg))
    end
    private_class_method :hmac_hex

    # A hasher that holds the secret for you, so an identity_of lambda need not capture the raw String:
    #   hasher = XDefend::Identity::Hasher.new(ENV.fetch("XDEFEND_ID_SECRET"))
    #   identity_of: ->(info) { XDefend.header_values(info, "x-api-key").map { |k| hasher.call(k) } }
    # inspect / to_s / pretty_print never show the secret.
    class Hasher
      def initialize(secret)
        raise ArgumentError, "Hasher: secret must be a non-empty string" unless secret.is_a?(String) && !secret.empty?
        @secret = secret.b.freeze
      end

      def call(value)
        Identity.hash_identity(@secret, value)
      end

      def inspect
        "#<XDefend::Identity::Hasher secret=[REDACTED]>"
      end
      alias to_s inspect

      def pretty_print(q)
        q.text(inspect)
      end

      def instance_variables
        []
      end
    end
  end

  def self.hash_identity(secret, value)
    Identity.hash_identity(secret, value)
  end

  # every value of a request header, for an identity_of that must see a repeated header (a duplicated X-Api-Key or
  # Cookie) instead of only one value. info is the Hash identity_of receives; name is case-insensitive.
  # - an Array value (a direct decide caller may pass one) gives each element;
  # - a String value gives the whole value, then each comma-separated piece (trimmed, non-empty). A Rack server (Puma,
  #   for one) folds a repeated header into ONE env value joined with ", " before any middleware runs, so the pieces are
  #   the only way back to the separate values; the whole value is kept too, so a token that itself holds a comma is
  #   still seen. The result is a superset: a denied token cannot hide in either form.
  def self.header_values(info, name)
    return [] unless info.respond_to?(:[])
    h = info["headers"] || info[:headers]
    return [] unless h.respond_to?(:each)
    want = name.to_s.downcase
    out = []
    h.each do |k, v|
      next unless k.to_s.downcase == want
      Array(v).each do |x|
        next unless x.is_a?(String)
        out << x unless x.empty?
        x.split(",").each { |piece| piece = piece.strip; out << piece unless piece.empty? } if x.include?(",")
      end
    end
    out.uniq
  end
end
