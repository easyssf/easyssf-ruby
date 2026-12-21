# frozen_string_literal: true

module EasySsf
  # The claims of a SET before it is verified, to decide how to verify it. Nothing read this way
  # is trusted. +nil+ if the SET cannot be parsed.
  def self.unverified_payload(encoded_set)
    return nil unless encoded_set.is_a?(String)

    parts = encoded_set.b.strip.split(".", -1)
    return nil if parts.length < 2

    Claims.parse(parts[1].tr("-_", "+/").unpack1("m").force_encoding(Encoding::UTF_8))
  rescue ArgumentError
    nil
  end

  # The +iss+ claim of a SET before it is verified, to decide how to verify it. Nothing read this
  # way is trusted. +nil+ if the SET cannot be parsed or has no issuer.
  def self.unverified_issuer(encoded_set)
    Claims.string_member(unverified_payload(encoded_set), "iss")
  end

  # A Verifier for the SETs of several transmitters: the +iss+ claim of a SET selects the
  # verifier of that transmitter, which then verifies the SET, including its issuer. A SET of an
  # unknown issuer is rejected.
  class IssuerRoutingVerifier
    include Verifier
    include KnowsIssuer

    # +verifiers+ is the Verifier of each transmitter by its issuer (a Hash).
    def initialize(verifiers)
      @verifiers = verifiers.to_h.freeze
      freeze
    end

    # The issuers the verifier knows.
    def issuers
      @verifiers.keys
    end

    # Implements KnowsIssuer: the issuers that have a verifier.
    def knows_issuer?(issuer)
      !issuer.nil? && @verifiers.key?(issuer)
    end

    # Verifies the SET with the verifier of its issuer.
    #
    # Raises RejectedError with +invalid_issuer+ for a SET of an issuer that is not known, and
    # what the verifier of the issuer raises.
    def verify(encoded_set)
      issuer = EasySsf.unverified_issuer(encoded_set)
      verifier = issuer.nil? ? nil : @verifiers[issuer]
      if verifier.nil?
        raise RejectedError.new(ErrorCode::INVALID_ISSUER, "The SET was not issued by a known transmitter")
      end

      verifier.verify(encoded_set)
    end

    def inspect
      "#<#{self.class.name} issuers=#{@verifiers.keys.inspect}>"
    end
  end
end
