# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A DPoP proof that was verified.
    #
    # +jwk+:: the public key of its header, which signed it.
    # +claims+:: its claims.
    # +key_thumbprint+:: the JWK SHA-256 thumbprint of that key (RFC 7638), what +cnf.jkt+ of a
    #                    token names.
    DpopProof = Data.define(:jwk, :claims, :key_thumbprint)
  end
end
