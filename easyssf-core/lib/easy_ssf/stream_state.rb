# frozen_string_literal: true

module EasySsf
  # The three values of a stream status in SSF 1.0, section 8.1.2. StreamState.from_value gives
  # the state of a status, +nil+ if it is none of the three.
  class StreamState < Enum
    # The transmitter delivers events over the stream.
    ENABLED = value(StreamStatusValue::ENABLED)
    # The transmitter holds events back and delivers them when the stream is enabled again.
    PAUSED = value(StreamStatusValue::PAUSED)
    # The transmitter delivers no events and does not hold them back.
    DISABLED = value(StreamStatusValue::DISABLED)

    # +enabled+, +paused+ and +disabled+.
    def self.names
      values.map(&:value)
    end
  end
end
