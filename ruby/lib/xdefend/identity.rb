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
      ipad, opad = pads(key)
      hmac_with(ipad, opad, msg)
    end

    # the RFC 2104 inner and outer pads for a key (a key over 64 bytes is pre-hashed first)
    def pads(key)
      key = Digest::SHA256.digest(key) if key.bytesize > BLOCK
      key = key.ljust(BLOCK, "\0".b)
      [key.bytes.map { |b| b ^ 0x36 }.pack("C*").freeze, key.bytes.map { |b| b ^ 0x5c }.pack("C*").freeze]
    end

    def hmac_with(ipad, opad, msg)
      Digest::SHA256.hexdigest(opad + Digest::SHA256.digest(ipad + msg))
    end
    private_class_method :hmac_hex, :pads, :hmac_with

    # A hasher that holds the secret for you, so an identity_of lambda need not capture the raw String. Hash the value
    # your app authenticates with FIRST, skip empty values (call("") raises, and a raise skips the deny check), and keep
    # to XDefend::IDENTITY_SCAN_CAP values (the README "Identity deny-list" example does all three):
    #   hasher = XDefend::Identity::Hasher.new(ENV.fetch("XDEFEND_ID_SECRET"))
    #   identity_of: ->(info) { [*my_auth_value(info), *XDefend.header_values(info, "x-api-key")]
    #                             .grep(String).map { |k| k.b.strip }.reject(&:empty?).uniq
    #                             .first(XDefend::IDENTITY_SCAN_CAP).map { |k| hasher.call(k) } }
    # The HMAC pads are computed once here, so each call costs two SHA-256 passes. inspect / to_s / pretty_print never
    # show the secret, and Marshal refuses to dump a Hasher (it would write the pads, which stand in for the secret).
    class Hasher
      def initialize(secret)
        raise ArgumentError, "Hasher: secret must be a non-empty string" unless secret.is_a?(String) && !secret.empty?
        @ipad, @opad = Identity.send(:pads, secret.b)
      end

      def call(value)
        raise ArgumentError, "hash_identity: value must be a non-empty string" unless value.is_a?(String) && !value.empty?
        Identity.send(:hmac_with, @ipad, @opad, value.b)
      end

      def marshal_dump
        raise TypeError, "XDefend::Identity::Hasher cannot be marshalled (it holds the HMAC secret)"
      end

      def _dump(_level)
        raise TypeError, "XDefend::Identity::Hasher cannot be marshalled (it holds the HMAC secret)"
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

  # An AVAD 0.2 identity block (open agent-defence spec section 4.2): {"kind", "hash", "hash_key_id"} where hash is
  # hash_identity(secret, value) and key_id is YOUR name for the secret (rotate the secret, change the key id; never
  # derive it from the secret). Synchronous, so it can be returned straight from the guard's event_identity hook. Same
  # answer as identity.js's avadIdentity.
  def self.avad_identity(kind, value, secret, key_id)
    raise ArgumentError, "avad_identity: kind must be a non-empty string" unless kind.is_a?(String) && !kind.empty?
    raise ArgumentError, "avad_identity: key_id must be a non-empty string" unless key_id.is_a?(String) && !key_id.empty?
    { "kind" => kind, "hash" => Identity.hash_identity(secret, value), "hash_key_id" => key_id }
  end

  # every value of a request header, for an identity_of that must see a repeated header (a duplicated X-Api-Key)
  # instead of only one value. info is the Hash identity_of receives; name is case-insensitive. For a cookie, do not use
  # this (its pieces split on "," only, never on ";"): parse with your app's own parser (Rack::Utils.parse_cookies_header)
  # and hash the cookie value your app authenticates with.
  # - an Array value (a direct decide caller may pass one) gives each element;
  # - a String value gives the whole value, then each comma-separated piece (trimmed, non-empty). A Rack server (Puma,
  #   for one) folds a repeated header into ONE env value joined with ", " before any middleware runs, so the pieces are
  #   the only way back to the separate values; the whole value is kept too, so a token that itself holds a comma is
  #   still seen.
  # At most IDENTITY_SCAN_CAP (1,024) values are returned, the same bound the guard puts on the values it examines, so
  # an identity_of that hashes each one never runs more than 1,024 HMACs however many pieces a request sends. Pieces
  # past the cap are not returned: put the value your app authenticates with FIRST yourself (see the README). A value
  # tagged UTF-8 that holds invalid bytes is split as raw bytes (never raises, so the deny check is never skipped, and
  # the bytes stay exact, so their HMAC still equals the deny-list token).
  def self.header_values(info, name)
    return [] unless info.respond_to?(:[])
    h = info["headers"] || info[:headers]
    return [] unless h.respond_to?(:each)
    want = name.to_s.downcase
    cap = IDENTITY_SCAN_CAP
    out = []
    seen = {}
    add = lambda do |s|
      return if s.empty? || seen.key?(s)
      seen[s] = true
      out << s
    end
    h.each do |k, v|
      next unless k.to_s.downcase == want
      Array(v).each do |x|
        break if out.length >= cap
        next unless x.is_a?(String)
        x = x.b unless x.valid_encoding?
        add.call(x)
        next unless x.include?(",")
        # split at most cap pieces off the front; the remainder (element cap + 1) is never needed
        x.split(",", cap + 1).first(cap).each do |piece|
          break if out.length >= cap
          add.call(piece.strip)
        end
      end
      break if out.length >= cap
    end
    out
  end
end
