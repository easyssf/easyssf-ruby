# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What became of a push.
    class PushOutcome < Enum
      # The receiver accepted the SET.
      DELIVERED = value("delivered")
      # The receiver refused the SET with 400 (RFC 8935, section 2.3): it would be refused again.
      REFUSED = value("refused")
      # The receiver asked to wait (429 or 503 with +Retry-After+): no attempt is counted.
      RETRY_AFTER = value("retry_after")
      # Anything else: tried again with a backoff.
      FAILED = value("failed")
    end
  end
end
