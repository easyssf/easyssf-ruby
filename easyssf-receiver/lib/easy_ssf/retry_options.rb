# frozen_string_literal: true

require "time"
require "timeout"
require "faraday"

module EasySsf
  # The HTTP statuses a call is tried again on when RetryOptions#retryable_statuses names none:
  # request timeout, too many requests, and the 5xx of a transmitter in trouble.
  DEFAULT_RETRYABLE_STATUSES = [408, 429, 500, 502, 503, 504].freeze

  # How a call to the transmitter that fails for a reason that may pass is tried again: a
  # connection error or timeout, or a response with one of the +retryable_statuses+. The delay
  # starts at +initial_backoff+, doubles up to +max_backoff+, and follows a +Retry-After+ header
  # when the transmitter sends one. Management, metadata and JWK Set calls retry; poll requests do
  # not, the poller has its interval and honours +Retry-After+ itself. Start from
  # EasySsf.default_retry_options; the default values do not retry.
  #
  # The members, all keywords of +new+ (durations are seconds, Integer or Float):
  #
  # +max_retries+:: how many times a failed call is tried again; 0 never.
  # +initial_backoff+:: the delay before the first retry; a quarter of a second if zero.
  # +max_backoff+:: the longest delay between two tries, also for a +Retry-After+ header;
  #                 unbounded if zero.
  # +retryable_statuses+:: the HTTP statuses that are tried again; DEFAULT_RETRYABLE_STATUSES if
  #                        +nil+.
  RetryOptions = Data.define(:max_retries, :initial_backoff, :max_backoff, :retryable_statuses) do
    # The options of a +RetryConfig+ (anything with +max_retries+, +initial_backoff+ and
    # +max_backoff+), the +Options+ of the Go port.
    def self.from_config(config)
      new(max_retries: config.max_retries, initial_backoff: config.initial_backoff, max_backoff: config.max_backoff)
    end

    def initialize(max_retries: 0, initial_backoff: 0, max_backoff: 0, retryable_statuses: nil)
      retryable_statuses = retryable_statuses.to_a.dup.freeze unless retryable_statuses.nil?
      super
    end

    # Whether a response with the status is tried again.
    def retryable?(status)
      (retryable_statuses || DEFAULT_RETRYABLE_STATUSES).include?(status)
    end
  end

  # Helpers of the receiver, not API.
  module Internal
    # The delay before the first retry when RetryOptions#initial_backoff is zero, in seconds.
    FALLBACK_BACKOFF = 0.25

    # What EasySsf.retrying tries again. Python retries +httpx.TransportError+, which is every
    # failure to get a response: connection refused or reset, a failed TLS handshake
    # (+httpx.ConnectError+), and the connect, read, write and pool timeouts; and the builtin
    # +TimeoutError+ of the deadline around the call. In Faraday terms that is
    # Faraday::ConnectionFailed, Faraday::SSLError (a TLS failure is a +ConnectError+ in httpx, so
    # it is retried here as well; the retries are few and bounded) and Faraday::TimeoutError, plus
    # Timeout::Error for a deadline set with the +timeout+ library. A TransmitterUnavailableError
    # says the transmitter could not be called: the token for it could not be obtained, say.
    RETRIED_ERRORS = [
      Faraday::ConnectionFailed, Faraday::SSLError, Faraday::TimeoutError, Timeout::Error, TransmitterUnavailableError
    ].freeze

    # A copy of a Hash of headers with String names and values, frozen.
    def self.header_hash(headers)
      raise ArgumentError, "headers must be a Hash of names and values" unless headers.respond_to?(:to_h)

      headers.to_h { |name, value| [name.to_s.freeze, value.to_s.freeze] }.freeze
    end

    # An HTTP-date (RFC 9110, section 5.6.7) as a Time, +nil+ if the value is none.
    def self.http_date(value)
      Time.httpdate(value)
    rescue ArgumentError
      nil
    end

    # The value of a header whatever the case of its name in +headers+, a Faraday::Utils::Headers
    # (case-insensitive by itself) or a plain Hash; +nil+ if absent.
    def self.header(headers, name)
      return nil unless headers.respond_to?(:[])

      value = headers[name]
      if value.nil? && headers.respond_to?(:each_pair)
        headers.each_pair { |key, candidate| break value = candidate if key.to_s.casecmp?(name) }
      end
      value.is_a?(Array) ? value.first : value
    end
  end

  class << self
    # The defaults: two retries, a quarter of a second doubling up to five seconds, on 408, 429,
    # 500, 502, 503 and 504.
    def default_retry_options
      RetryOptions.new(max_retries: 2, initial_backoff: 0.25, max_backoff: 5)
    end

    # Runs the call, the block or a callable without arguments that returns the response
    # (anything with +status+ and +headers+), and tries it again per the options: on a connection
    # error or timeout (Faraday::ConnectionFailed, Faraday::SSLError, Faraday::TimeoutError,
    # Timeout::Error), when the transmitter could not be called (TransmitterUnavailableError, the
    # token for it could not be obtained, say), or on a response with a retryable status. The last
    # response is returned, the last error raised. Any other error is raised as it is, trying
    # again would not help.
    #
    #   response = EasySsf.retrying(options) { EasySsf.send_request(client, :get, url) }
    #
    # +sleep+ waits between two tries: anything that responds to +call+ and takes the seconds,
    # <tt>Kernel#sleep</tt> by default. A component that can be stopped passes a wait that its
    # +stop+ interrupts, the counterpart of the cancellation of the Python port: when the sleeper
    # returns +false+ the retries end at once, with the last response returned or the last error
    # raised; an error it raises is raised as it is.
    def retrying(options, call = nil, sleep: Kernel.method(:sleep), &block)
      call ||= block
      raise ArgumentError, "retrying needs a block or a callable" unless call.respond_to?(:call)

      delay = options.initial_backoff.positive? ? options.initial_backoff : Internal::FALLBACK_BACKOFF
      attempt = 0
      loop do
        response = nil
        error = nil
        begin
          response = call.call
        rescue *Internal::RETRIED_ERRORS => e
          error = e
        end
        return response if error.nil? && !options.retryable?(response.status)

        if attempt < options.max_retries
          wait = (retry_after(response) unless response.nil?) || delay
          wait = [wait, options.max_backoff].min if options.max_backoff.positive?
          interrupted = sleep.call(wait) == false
        end
        if attempt >= options.max_retries || interrupted
          raise error unless error.nil?

          return response
        end
        delay *= 2
        delay = [delay, options.max_backoff].min if options.max_backoff.positive?
        attempt += 1
      end
    end

    # The +Retry-After+ header of the response as a delay in seconds (RFC 9110, section 10.2.3):
    # a number of seconds, or an HTTP-date measured from +now+ (a Time, the system clock if +nil+)
    # and zero when it has passed. +nil+ if the response has no header, or one that is neither.
    def retry_after(response, now: nil)
      value = Internal.header(response.headers, "Retry-After").to_s.strip
      return nil if value.empty?
      return value.to_i if value.match?(/\A[0-9]+\z/)

      date = Internal.http_date(value)
      date.nil? ? nil : [date - (now || Time.now), 0].max
    end
  end
end
