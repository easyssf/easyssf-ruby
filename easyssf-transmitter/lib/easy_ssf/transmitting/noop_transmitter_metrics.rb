# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Metrics that record nothing: every method of TransmitterMetrics does nothing.
    class NoopTransmitterMetrics
      include TransmitterMetrics
    end
  end
end
