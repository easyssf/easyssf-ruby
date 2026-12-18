# frozen_string_literal: true

begin
  require "jwt"
rescue LoadError
  raise LoadError, "easy_ssf/signing needs the jwt gem: add gem \"jwt\" to the Gemfile"
end

require_relative "../easy_ssf"

module EasySsf
  # Signs SETs and other JWTs: the transmitter side of the SET, for the test transmitter, the
  # examples and anyone who sends SETs, over the jwt gem. The receiver does not need it. Not
  # loaded by <tt>require "easy_ssf"</tt>: <tt>require "easy_ssf/signing"</tt>.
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
  end
end

require_relative "signing/signer"
