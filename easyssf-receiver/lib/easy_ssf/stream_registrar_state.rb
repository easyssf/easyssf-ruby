# frozen_string_literal: true

module EasySsf
  # Where the registration of a StreamRegistrar stands. +to_s+ is the lowercase name:
  # +not_started+, +registering+, +registered+, +failed+.
  class StreamRegistrarState < Enum
    # StreamRegistrar#start was not called yet.
    NOT_STARTED = value("not_started")
    # The stream is being looked up or registered, with retries while the transmitter cannot be
    # reached.
    REGISTERING = value("registering")
    # The stream is known and matches what the receiver wants.
    REGISTERED = value("registered")
    # The stream cannot be used, see StreamRegistrar#last_error. Not retried.
    FAILED = value("failed")
  end
end
