# frozen_string_literal: true

module EasySsf
  # The retries of calls to the transmitter, see +RetryOptions+.
  class RetryConfig < Internal::ConfigSection
    # How many times a failed call is tried again, 2 by default; 0 never.
    setting :max_retries, :integer, 2
    # The delay before the first retry, a quarter of a second by default; it doubles with every retry.
    setting :initial_backoff, :duration, 0.25
    # The longest delay between two tries, also for a +Retry-After+ header, 5 seconds by default.
    setting :max_backoff, :duration, 5
  end
end
