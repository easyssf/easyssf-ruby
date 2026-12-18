# frozen_string_literal: true

# Where the keys that verify the SETs of a transmitter come from: the JwkSetSource protocol, a
# static JWK Set, and the HTTP source that fetches the transmitter's JWK Set, caches it and
# fetches it again when a SET names a key it does not know, rate limited. The port of
# +receiver/jwks.go+.
#
# A JWK Set is an EasySsf::JwkSet of EasySsf::Jwk, the +KeySet+ and +Key+ of joserfc in the Python
# port: each the JWK as it was published (a Hash with String keys) with the public key built from
# it (an OpenSSL::PKey, by the jwt gem).
module EasySsf
  # Supplies the JWK Set the SETs of a transmitter are verified against. A duck type: anything
  # that responds to +jwk_set+. It is used by several threads at once.
  module JwkSetSource
    # The current JwkSet. +refresh+ asks for a fetch because a SET names a key that is not in the
    # cached set; a source may rate limit that.
    #
    # Raises TransmitterUnavailableError if the keys could not be obtained right now.
    def jwk_set(refresh: false)
      raise NotImplementedError, "#{self.class} does not implement jwk_set(refresh: #{refresh})"
    end
  end
end
