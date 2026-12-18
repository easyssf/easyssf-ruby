# frozen_string_literal: true

require "jwt"

module EasySsf
  # A public key of a transmitter: the JWK as it was published and the key to verify signatures
  # with. Immutable. Keys of the types RSA and EC (P-256, P-384, P-521) are supported; Ed25519
  # (+OKP+) is not in this port, the jwt gem needs an extension for it, and EasySsf.parse_jwk_set
  # skips such a key like one of an unknown type.
  class Jwk
    # The key types a Jwk can be built for.
    SUPPORTED_KEY_TYPES = %w[RSA EC].freeze
    # The curves of an EC key a Jwk can be built for (RFC 7518, section 6.2.1.1).
    SUPPORTED_CURVES = %w[P-256 P-384 P-521].freeze
    # The members of a JWK that make up the public key, by key type; the private ones are never
    # given to the jwt gem.
    PUBLIC_MEMBERS = { "RSA" => %w[n e].freeze, "EC" => %w[crv x y].freeze }.freeze
    private_constant :PUBLIC_MEMBERS

    # The members of the JWK as published (a frozen Hash with String keys), without the members of
    # a private key should the transmitter have published them.
    attr_reader :claims
    # The key to verify a signature with: an OpenSSL::PKey::RSA or OpenSSL::PKey::EC, public.
    attr_reader :verify_key

    # Whether a Jwk can be built for a JWK of this type (and curve): an RSA key, or an EC key on
    # one of the SUPPORTED_CURVES. +jwk+ is the JWK, a Hash with String keys.
    def self.supported?(jwk)
      return false unless jwk.is_a?(Hash)

      jwk["kty"] == "RSA" || (jwk["kty"] == "EC" && SUPPORTED_CURVES.include?(jwk["crv"]))
    end

    # +jwk+ is the JWK, a Hash with String keys (Symbol keys are accepted).
    #
    # Raises ArgumentError if it is not a JWK of a supported type (see Jwk.supported?), or the key
    # is malformed.
    def initialize(jwk)
      raise ArgumentError, "a JWK is a JSON object" unless jwk.is_a?(Hash)

      jwk = jwk.transform_keys(&:to_s)
      raise ArgumentError, "unsupported key type: #{jwk["kty"].inspect}" unless self.class.supported?(jwk)

      public_members = PUBLIC_MEMBERS.fetch(jwk["kty"])
      missing = public_members.reject { |name| jwk[name].is_a?(String) && !jwk[name].empty? }
      raise ArgumentError, "the #{jwk["kty"]} key lacks #{missing.join(", ")}" unless missing.empty?

      @verify_key = build_key(jwk.slice("kty", *public_members))
      private_members = %w[d p q dp dq qi oth k]
      @claims = Internal.deep_freeze(Internal.deep_copy(jwk.except(*private_members)))
      freeze
    end

    # The key id (+kid+), +nil+ if the key has none.
    def kid
      Claims.string_member(@claims, "kid")
    end

    # The key type (+kty+): +RSA+ or +EC+.
    def kty
      @claims["kty"]
    end

    # The algorithm the key is meant for (+alg+), +nil+ if the key does not say.
    def alg
      Claims.string_member(@claims, "alg")
    end

    # The use of the key (+use+): +sig+ or +enc+, +nil+ if the key does not say.
    def use
      Claims.string_member(@claims, "use")
    end

    # The curve of an EC key (+crv+), +nil+ for an RSA key.
    def crv
      Claims.string_member(@claims, "crv")
    end

    # The member of the JWK with the given name, +nil+ if absent.
    def [](name)
      @claims[name.to_s]
    end

    # The size of an RSA key in bits, 0 for other key types.
    def rsa_key_bits
      @verify_key.is_a?(OpenSSL::PKey::RSA) ? @verify_key.n.num_bits : 0
    end

    # Whether the other is a Jwk with the same members.
    def ==(other)
      other.is_a?(Jwk) && other.claims == @claims
    end
    alias eql? ==

    def hash
      @claims.hash
    end

    def inspect
      "#<#{self.class.name} kty=#{kty.inspect} kid=#{kid.inspect}>"
    end

    private

    def build_key(members)
      key = JWT::JWK.new(members).verify_key
      # an RSA key without modulus or exponent, a point that is not on the curve
      key.is_a?(OpenSSL::PKey::RSA) ? key.n.num_bits : key.check_key
      key
    rescue JWT::Error, OpenSSL::OpenSSLError, ArgumentError, TypeError, NoMethodError => e
      raise ArgumentError, "the #{members["kty"]} key is malformed: #{e.message}"
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # Freezes a JSON value at any depth and returns it.
    def self.deep_freeze(value)
      case value
      when Hash then value.each { |name, member| [name, member].each { |part| deep_freeze(part) } }
      when Array then value.each { |element| deep_freeze(element) }
      end
      value.freeze
    end
  end
end
