# frozen_string_literal: true

module EasySsf
  # What happened to a received SET, the tag of the <tt>easyssf.receiver.sets</tt> metric.
  module SetOutcome
    # The SET was verified and handled.
    HANDLED = "handled"
    # The SET was processed before and has been skipped.
    DUPLICATE = "duplicate"
    # The SET is being handled by another instance and has been left for a redelivery.
    IN_PROGRESS = "in-progress"
    # The SET was rejected.
    INVALID = "invalid"
    # The SET could not be verified because the transmitter was unavailable.
    UNAVAILABLE = "unavailable"
    # A handler failed, the SET is expected to be delivered again.
    FAILED = "failed"
    # A push request did not carry the expected authorization.
    UNAUTHENTICATED = "unauthenticated"
  end
end
