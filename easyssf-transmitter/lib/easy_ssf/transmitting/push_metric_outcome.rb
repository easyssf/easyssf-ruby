# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What became of one push request; the values a TransmitterMetrics is told.
    module PushMetricOutcome
      # The receiver took the SET.
      DELIVERED = "delivered"
      # The receiver refused the SET (RFC 8935, section 2.3); it is not sent again.
      REFUSED = "refused"
      # The receiver asked for patience (+Retry-After+).
      DEFERRED = "deferred"
      # The push failed and is tried again, unless it was the last attempt.
      RETRY = "retry"
      # Nothing was sent: the stream of the SET is gone.
      ORPHANED = "orphaned"
      # Nothing was sent: the transmitter does not push to the endpoint of the stream (any more),
      # as its push endpoint policy says.
      NOT_ALLOWED = "not_allowed"
    end
  end
end
