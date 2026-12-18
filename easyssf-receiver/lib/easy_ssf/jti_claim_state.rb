# frozen_string_literal: true

module EasySsf
  # What a store knows about a SET when it is claimed.
  class JtiClaimState < Enum
    # Not seen before, or abandoned by a crashed instance: the caller handles the SET.
    GRANTED = value("granted")
    # Another instance is handling the SET right now: neither handle nor acknowledge it.
    IN_PROGRESS = value("in-progress")
    # The SET was handled before: acknowledge it, do not handle it again.
    PROCESSED = value("processed")
  end
end
