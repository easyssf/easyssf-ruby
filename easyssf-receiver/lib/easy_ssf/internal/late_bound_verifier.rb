# frozen_string_literal: true

module EasySsf
  module Internal
    # A Verifier that delegates to the IssuerRoutingVerifier bound once the transmitters are
    # built: the processor needs its verifier before the pollers, which need the processor, are
    # built, and the routing verifier copies its Hash. Bound in the constructor of the Receiver,
    # before anything runs.
    class LateBoundVerifier
      include Verifier

      # The verifier the SETs go to, +nil+ until the receiver is assembled.
      attr_accessor :verifier

      def initialize
        @verifier = nil
      end

      # Verifies the SET with the bound verifier.
      #
      # Raises TransmitterUnavailableError while none is bound.
      def verify(encoded_set)
        verifier = @verifier
        raise TransmitterUnavailableError, "the SSF receiver is not assembled yet" if verifier.nil?

        verifier.verify(encoded_set)
      end

      def inspect
        @verifier.inspect
      end
    end
  end
end
