# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Why an entry of the outbox was given up.
    class DeadLetterCause < Enum
      # Every attempt to push it failed.
      ATTEMPTS_EXHAUSTED = value("attempts_exhausted")
      # The receiver refused the push (RFC 8935, section 2.3), or the push endpoint is not allowed.
      HANDLER = value("handler")
      # Its stream is gone.
      ORPHANED = value("orphaned")
      # Nobody fetched it for too long.
      PENDING_MAX_AGE = value("pending_max_age")
      # The receiver reported an error when it fetched the SET (+setErrs+, RFC 8936, section 2.2).
      RECEIVER_ERROR = value("receiver_error")
    end
  end
end
