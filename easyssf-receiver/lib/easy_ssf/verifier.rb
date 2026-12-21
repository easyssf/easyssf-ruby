# frozen_string_literal: true

# Verification of Security Event Tokens: the Verifier protocol, JwtVerifier that checks the
# signature of a SET against the transmitter's JWK Set and applies every claim rule of RFC 8417
# and the SSF profile with the error codes of RFC 8935, and IssuerRoutingVerifier for several
# transmitters. The port of +receiver/set.go+ and of +verifier.py+ of the Python port.
#
# The jwt gem checks the signature only. The compact serialization is taken apart here first, so
# that +typ+, +alg+ and +kid+ failures carry our error codes, then
# <tt>JWT::EncodedToken#verify_signature!</tt> is restricted to the one algorithm the header
# names and given the one key selected from the JWK Set. Every claim rule is applied in
# JwtVerifier: a SET has no +exp+ (RFC 8417, section 2.2), and a JWT library's claim validation
# would reject every SET.
module EasySsf
  # The maximum size of a SET in bytes. An endpoint does not need to read more than one byte
  # beyond it.
  MAX_SET_SIZE = 256 * 1024

  # The +typ+ of a SET (RFC 8417, section 2.3); EasySsf::Signing::SECEVENT_JWT_TYPE where the
  # signing half of the core is loaded.
  SECEVENT_JWT_TYPE = "secevent+jwt"

  # The asymmetric signature algorithms SETs may be signed with: the RSA, RSA-PSS and ECDSA
  # algorithms of RFC 7518, section 3.
  #
  # Unlike the Python port this list has no +EdDSA+ and no +Ed25519+ (RFC 8037, RFC 9864): the
  # jwt gem needs an extension gem for Ed25519 and EasySsf.parse_jwk_set skips +OKP+ keys, so
  # such a SET could never be verified. It is treated as any other algorithm that is not
  # supported: a JwtVerifier refuses to be configured with it (ArgumentError), and a SET that
  # names it is rejected as +invalid_key+, signed with an algorithm that is not accepted.
  SUPPORTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512].freeze

  # The longest +jti+ a SET may have, in characters. RFC 7519 sets no limit, but the +jti+ is what
  # the receiver remembers a SET by, and the SQL stores of the other ports keep it in a column of
  # this length: a SET with a longer one could neither be recorded as processed nor be
  # acknowledged, and would be delivered again for good.
  MAX_JTI_LENGTH = 255

  # The JWS algorithms a SET may be signed with unless others are configured: RSA with PKCS #1
  # v1.5 or PSS padding and ECDSA on the curves P-384 and P-521. Neither SSF 1.0 nor the CAEP
  # Interoperability Profile prescribes an algorithm; the profile required +RS256+ in earlier
  # drafts. +ES256+, the algorithm on a 256-bit elliptic curve, is left out, as
  # draft-jones-jose-update-alg-recommendations deprecates it; it is accepted when asked for, with
  # a warning.
  DEFAULT_ACCEPTED_ALGORITHMS = %w[RS256 RS384 RS512 PS256 PS384 PS512 ES384 ES512].freeze

  # Verifies an encoded Security Event Token (RFC 8417): its signature and claims, in JWS compact
  # serialization. A duck type: anything that responds to +verify+. It is used by several threads
  # at once.
  module Verifier
    # The verified SET, an EventToken.
    #
    # Raises RejectedError if the SET is invalid, with the error code of RFC 8935, and
    # TransmitterUnavailableError if the keys could not be obtained.
    def verify(encoded_set)
      raise NotImplementedError, "#{self.class} does not implement verify(#{encoded_set.class})"
    end
  end

  # The algorithm with the given JWS name if it is one of the SUPPORTED_ALGORITHMS, +nil+
  # otherwise; surrounding whitespace is ignored.
  def self.supported_algorithm(name)
    name = name.to_s.strip
    SUPPORTED_ALGORITHMS.find { |algorithm| algorithm == name }
  end

  # The size of an RSA key in bits, 0 for other key types. +key+ is a Jwk or an OpenSSL::PKey.
  def self.rsa_key_bits(key)
    return key.rsa_key_bits if key.is_a?(Jwk)

    key.is_a?(OpenSSL::PKey::RSA) ? key.n.num_bits : 0
  end
end
