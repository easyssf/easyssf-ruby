# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The result of a push.
    #
    # +outcome+:: a PushOutcome.
    # +error+:: what the receiver answered or what went wrong, for whoever operates the
    #           transmitter: a status with an error code that is known, or the class of an
    #           error. Never text of the receiver or of an HTTP client.
    # +retry_after+:: how long the receiver asked to wait, in seconds.
    PushResult = Data.define(:outcome, :error, :retry_after) do
      def initialize(outcome:, error: nil, retry_after: nil)
        super(outcome: PushOutcome.of(outcome), error: error, retry_after: retry_after)
      end
    end
  end
end
