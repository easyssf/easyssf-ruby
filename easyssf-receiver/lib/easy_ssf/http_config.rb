# frozen_string_literal: true

module EasySsf
  # The calls to the transmitter.
  class HttpConfig < Internal::ConfigSection
    # How long a call to the transmitter waits for its response, 5 seconds by default. A long poll
    # waits for its hold time plus a margin regardless.
    setting :timeout, :duration, 5
    # The +User-Agent+ header to send with calls to the transmitter; the one of Faraday when +nil+.
    setting :user_agent, :string
    # The largest response body accepted from the transmitter in bytes, 4MB by default; a larger
    # response fails the call as if the transmitter were unavailable instead of being buffered.
    # Metadata, JWK Sets, stream configurations and poll responses stay far below it.
    setting :max_response_size, :data_size, 4 << 20
    # How a management, metadata or JWK Set call that fails with a connection error or 408, 429,
    # 500, 502, 503 or 504 is tried again, a RetryConfig. Poll requests are not retried, the
    # poller has its interval.
    setting :retry, RetryConfig
  end
end
