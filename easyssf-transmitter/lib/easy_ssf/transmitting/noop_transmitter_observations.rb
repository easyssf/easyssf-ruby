# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Observes nothing. Subclass it for the methods a tracer does not need.
    class NoopTransmitterObservations
      include TransmitterObservations
    end
  end
end
