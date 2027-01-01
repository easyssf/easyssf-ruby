# frozen_string_literal: true

module EasySsf
  module Transmitting
    # What state an entry of the outbox is in.
    class EntryStatus < Enum
      # Waits to be pushed, or to be fetched with the next poll.
      PENDING = value("pending")
      # Its stream is paused; it becomes pending when the stream is enabled again.
      HELD = value("held")
      # The receiver accepted the push or acknowledged the SET in a poll request; kept for a
      # while so that the same SET is not queued twice.
      DELIVERED = value("delivered")
      # Given up; kept for whoever operates the transmitter.
      DEAD_LETTER = value("dead_letter")
    end
  end
end
