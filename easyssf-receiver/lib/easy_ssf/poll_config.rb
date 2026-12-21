# frozen_string_literal: true

module EasySsf
  # Poll delivery (RFC 8936).
  class PollConfig < Internal::ConfigSection
    # The poll endpoint of the stream, if the stream is not looked up or registered by the receiver.
    setting :endpoint_url, :string
    # Whether polling starts with the receiver; +true+ by default.
    setting :auto_startup, :boolean, true
    # The time between two polls, 10 seconds by default.
    setting :interval, :duration, 10
    # How long the first poll waits after the start, in seconds.
    setting :initial_delay, :duration, 0
    # The maximum number of SETs fetched with one request, 100 by default.
    setting :max_events, :integer, 100
    # Asks the transmitter to hold a request until SETs are available (RFC 8936, section 2.5).
    setting :long_polling, :boolean, false
    # How long the transmitter holds a request, 30 seconds by default.
    setting :long_polling_hold, :duration, 30
    # Takes an empty body and a JSON object without +sets+ for a poll response without SETs, for a
    # transmitter that answers that way against RFC 8936, section 2.3; +false+ by default.
    setting :allow_empty_response, :boolean, false
    # How the poller backs off on 429 and +Retry-After+, a RateLimitConfig.
    setting :rate_limit, RateLimitConfig
  end
end
