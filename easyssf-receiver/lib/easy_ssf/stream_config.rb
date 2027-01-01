# frozen_string_literal: true

module EasySsf
  # The receiver does not touch the stream; the transmitter is configured out of band.
  STREAM_MANAGEMENT_NONE = "none"

  # The receiver reuses, updates or creates the stream it wants.
  STREAM_MANAGEMENT_RECEIVER = "receiver"

  # The stream at the transmitter.
  class StreamConfig < Internal::ConfigSection
    # +none+ (the default, STREAM_MANAGEMENT_NONE) or +receiver+ (STREAM_MANAGEMENT_RECEIVER).
    setting :management, :string, STREAM_MANAGEMENT_NONE
    # The stream to look up, if the transmitter assigned one out of band.
    setting :id, :string
    # The event types to request: by alias or URI, and the name of a family for all its event
    # types (+caep+, +risc+, +scim+, or one of +event-families+ that names event types).
    setting :events_requested, :strings
    # The description of the stream.
    setting :description, :string
    # Deletes a stream the receiver created when it shuts down.
    setting :delete_on_shutdown, :boolean, false
  end
end
