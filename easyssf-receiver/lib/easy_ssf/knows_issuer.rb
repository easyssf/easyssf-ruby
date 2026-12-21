# frozen_string_literal: true

module EasySsf
  # Implemented by a Verifier that can tell whether it verifies the SETs of an issuer, that is
  # whether the issuer is one of the transmitters of the receiver; JwtVerifier and
  # IssuerRoutingVerifier do. An optional capability, checked with +respond_to?+. The issuer of a
  # SET that was rejected is not verified: before it is used for something that is kept, a metric
  # tag for instance, it has to be a known one, or every caller of the push endpoint could add a
  # value of its own. A verifier that wraps one of them should pass the method on, or all rejected
  # SETs count for no transmitter.
  module KnowsIssuer
    # Whether the issuer is one whose SETs this verifier verifies.
    def knows_issuer?(issuer)
      raise NotImplementedError, "#{self.class} does not implement knows_issuer?(#{issuer.class})"
    end
  end
end
