# frozen_string_literal: true

begin
  require "jwt"
rescue LoadError
  raise LoadError, "easyssf/core/signing needs the jwt gem: add gem \"jwt\" to the Gemfile"
end
require "json"
require "openssl"
require_relative "../core"

module EasySsf
  # Signs SETs and other JWTs: the transmitter side of the SET, for the test transmitter, the
  # examples and anyone who sends SETs, over the jwt gem. The receiver does not need it. Not
  # loaded by <tt>require "easyssf/core"</tt>: <tt>require "easyssf/core/signing"</tt>.
  module Signing
    # The +typ+ of a SET (RFC 8417, section 2.3).
    SECEVENT_JWT_TYPE = "secevent+jwt"
    # The +typ+ of a plain JWT (RFC 7519, section 5.1).
    JWT_TYPE = "JWT"

    RSA_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512].freeze
    EC_ALGORITHM_BY_CURVE = { "prime256v1" => "ES256", "secp384r1" => "ES384", "secp521r1" => "ES512" }.freeze
    MIN_RSA_BITS = 2048
    private_constant :RSA_ALGORITHMS, :EC_ALGORITHM_BY_CURVE, :MIN_RSA_BITS

    # A JWK Set of the public keys of the signers, to publish at the +jwks_uri+.
    def self.jwk_set(*signers)
      { "keys" => signers.flatten.map(&:public_jwk) }
    end

    # Signs claims with one private key under one algorithm and key id. Safe for concurrent use.
    class Signer
      # The signature algorithm.
      attr_reader :algorithm
      # The +kid+ the signed tokens carry.
      attr_reader :key_id
      # The private key.
      attr_reader :key

      # +key+ is a private OpenSSL::PKey::RSA or OpenSSL::PKey::EC (P-256, P-384 or P-521).
      # +algorithm+ is a signature algorithm of RFC 7518 that fits the key (+RS256+, +PS256+,
      # +ES256+, ...); +nil+ picks +RS256+ for RSA and the ES algorithm of the curve for EC.
      # +key_id+ is the +kid+ the SETs carry, so that the receiver finds the key in the JWK Set;
      # it must not be empty.
      #
      # Raises ArgumentError for an RSA key below 2048 bits, as RFC 7518, section 3.3 demands (the
      # receivers reject its SETs anyway), an algorithm that does not fit the key, an empty key id
      # or a public key.
      def initialize(key, key_id:, algorithm: nil)
        raise ArgumentError, "signing: the key id must not be empty" if Claims.blank?(key_id)

        fallback, allowed = algorithms_for(key)
        raise ArgumentError, "signing: a private key is needed" unless key.private?

        algorithm = fallback if Claims.blank?(algorithm)
        unless allowed.include?(algorithm)
          raise ArgumentError, "signing: algorithm #{algorithm} does not fit the #{key.class.name}"
        end

        @key = key
        @algorithm = -algorithm
        @key_id = -key_id
        @jwk = JWT::JWK.new(key, kid: @key_id).export.transform_keys(&:to_s)
                       .merge("kid" => @key_id, "alg" => @algorithm, "use" => "sig").freeze
        freeze
      end

      # The public key as a JWK with the +kid+, +alg+ and +use+ the receiver matches on.
      def public_jwk
        @jwk.dup
      end

      # Signs the claims as a SET: a JWS in compact serialization with +typ+ +secevent+jwt+
      # (RFC 8417, section 2.3) and the +kid+.
      def sign(claims)
        sign_typed(SECEVENT_JWT_TYPE, claims)
      end

      # Signs the claims as a JWT with the given +typ+ header, left out if +nil+.
      def sign_typed(typ, claims)
        header = { "alg" => @algorithm, "kid" => @key_id }
        header["typ"] = typ unless Claims.blank?(typ)
        token = JWT::Token.new(payload: claims, header: header)
        token.sign!(algorithm: @algorithm, key: @key)
        token.jwt
      end

      private

      def algorithms_for(key)
        case key
        when OpenSSL::PKey::RSA
          bits = key.n.num_bits
          if bits < MIN_RSA_BITS
            raise ArgumentError,
                  "signing: the RSA key has #{bits} bits, #{MIN_RSA_BITS} are the minimum"
          end

          ["RS256", RSA_ALGORITHMS]
        when OpenSSL::PKey::EC
          curve = key.group.curve_name
          fallback = EC_ALGORITHM_BY_CURVE[curve] or raise ArgumentError, "signing: unsupported curve #{curve}"
          [fallback, [fallback]]
        else
          raise ArgumentError, "signing: unsupported key type #{key.class.name}"
        end
      end
    end
  end
end
