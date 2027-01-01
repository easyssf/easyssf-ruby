# frozen_string_literal: true

require "jwt"

module ResourceServer
  # Validates the access tokens of one issuer with its keys, the part Spring Security's resource
  # server support plays in the Java example: the signature against the keys of the issuer, +iss+,
  # +exp+ and +nbf+. The identity provider is the SSF transmitter and signs access tokens and SETs
  # with the same keys, so the EasySsf::JwkSetSource of the receiver's transmitter is reused; it
  # refreshes the keys when a token names one it does not know. The +auth.py+ of the Python
  # example. Safe for concurrent use.
  class AccessTokens
    # The algorithms an access token may be signed with, the list of the Go example without
    # +EdDSA+, which EasySsf::Jwk has no keys for.
    ACCEPTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384].freeze
    # How far the clocks of the issuer and of this application may differ, in seconds.
    LEEWAY = 30
    private_constant :LEEWAY

    # +issuer+ is the issuer every token must be issued by, +keys+ the keys of the issuer: the
    # +keys+ of the receiver's transmitter (an EasySsf::JwkSetSource).
    def initialize(issuer, keys)
      @issuer = issuer
      @keys = keys
    end

    # Checks the token and returns its claims (an AccessToken): signed with a key of the issuer
    # (fetching the keys again once for an unknown +kid+, as identity providers rotate them),
    # issued by the expected issuer, not expired and already valid. The audience is not checked,
    # see below.
    #
    # Raises AuthError if the token is not acceptable, and EasySsf::TransmitterUnavailableError
    # if the keys of the issuer cannot be fetched right now.
    def validate(token)
      encoded = JWT::EncodedToken.new(token)
      header = encoded.header
      algorithm = header["alg"]
      unless ACCEPTED_ALGORITHMS.include?(algorithm)
        raise AuthError, "the token is signed with the algorithm #{algorithm.inspect}, which is not accepted"
      end

      # the jwt gem checks the signature with the one algorithm the header names and the one key
      # selected from the JWK Set, and nothing else: the claims are checked below
      encoded.verify_signature!(algorithm: algorithm, key: key_for(header["kid"]).verify_key)
      claims = encoded.unverified_payload # the signature was just verified, the claims are next
      raise AuthError, "the payload of the token is not a JSON object" unless claims.is_a?(Hash)

      check_claims(claims)
      AccessToken.new(claims)
    rescue JWT::VerificationError
      raise AuthError, "the signature of the token is invalid"
    rescue JWT::DecodeError, JSON::ParserError
      raise AuthError, "the token is not a signed JWT"
    end

    def inspect
      "#<#{self.class.name} issuer=#{@issuer.inspect}>"
    end

    private

    # The key of the issuer with the given +kid+ that is not an encryption key.
    def key_for(kid)
      # an unknown key: the identity provider rotated its keys, fetch them again; the source
      # rate limits that
      key = signing_key(@keys.jwk_set, kid) || signing_key(@keys.jwk_set(refresh: true), kid)
      raise AuthError, "the token is signed with an unknown key" if key.nil?

      key
    end

    def signing_key(jwk_set, kid)
      jwk_set.find { |key| key.kid == kid && key.use != "enc" }
    end

    def check_claims(claims)
      raise AuthError, "the token was not issued by the expected issuer" unless claims["iss"] == @issuer

      # which audience an access token carries depends on the identity provider and its
      # configuration, so this example does not check it; a real resource server does
      now = Time.now.to_i
      expires_at = EasySsf::Claims.as_int(claims["exp"])
      raise AuthError, "the token expired" if expires_at.nil? || now > expires_at + LEEWAY

      not_before = EasySsf::Claims.as_int(claims["nbf"])
      raise AuthError, "the token is not valid yet" if !not_before.nil? && now < not_before - LEEWAY
    end
  end
end
