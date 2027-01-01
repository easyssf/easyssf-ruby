# frozen_string_literal: true

module EasySsf
  module Transmitting
    # Why a stream did not get an event that was published; the values a TransmitterMetrics is
    # told.
    module SuppressReason
      # The stream is disabled (SSF 1.0, section 8.1.2).
      STREAM_DISABLED = "stream_disabled"
      # The stream does not deliver the event type.
      EVENT_NOT_REQUESTED = "event_not_requested"
      # What the receiver registered about the subject rules the event out (SSF 1.0, section
      # 8.1.3), or the subject mapper has no subject for the receiver.
      SUBJECT = "subject"
      # The filter or the event mapper of the application kept the event from the stream.
      FILTER = "filter"
      # The event was published before under the same idempotency key, and the stream has its SET
      # from then.
      DUPLICATE = "duplicate"
      # The SET of the event is larger than the transmitter allows (+max_set_size+); publishing
      # the event failed.
      TOO_LARGE = "too_large"
    end
  end
end
