# frozen_string_literal: true

module EasySsf
  # How the poller backs off on 429 and +Retry-After+.
  class RateLimitConfig < Internal::ConfigSection
    # How long to pause after a 429 without a +Retry-After+ header, in seconds; zero polls again
    # at the regular interval.
    setting :fallback_backoff, :duration, 0
    # The longest pause a +Retry-After+ header or the fallback can cause, 5 minutes by default.
    setting :max_backoff, :duration, 300
  end
end
