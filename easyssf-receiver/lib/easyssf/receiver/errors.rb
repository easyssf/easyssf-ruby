# frozen_string_literal: true

require "logger"

module EasySsf
  # The system clock: now in UTC. A clock is anything that responds to +call+ and returns a Time;
  # tests replace it with a +ManualClock+.
  SYSTEM_CLOCK = -> { Time.now.utc }

  class << self
    # The logger the components of the receiver write to unless they are given one: a Logger on
    # +$stderr+ at +WARN+ until replaced.
    def logger
      @logger ||= Logger.new($stderr, level: Logger::WARN, progname: "easyssf")
    end

    # Replaces the default logger, for example with <tt>Rails.logger</tt>.
    attr_writer :logger
  end

  # The error codes of RFC 8935, section 2.4, and +invalid_state+ of SSF 1.0, section 8.1.4.1,
  # reported to the transmitter when a SET is rejected. Decided by the receiver, not by the JWT
  # library.
  #
  # An open set: the specification may add codes, so a RejectedError carries any string and
  # nothing switches over these exhaustively.
  module ErrorCode
    # The SET is malformed or lacks a claim.
    INVALID_REQUEST = "invalid_request"
    # The SET is signed with a key the receiver does not accept.
    INVALID_KEY = "invalid_key"
    # The SET was issued by another transmitter.
    INVALID_ISSUER = "invalid_issuer"
    # The SET is not addressed to this receiver.
    INVALID_AUDIENCE = "invalid_audience"
    # The state of a verification event is not the expected one.
    INVALID_STATE = "invalid_state"
  end

  # The base of every error the receiver raises. Callers rescue classes, never match messages. A
  # RejectedError says the SET is invalid and carries the RFC 8935 error code, a
  # TransmitterUnavailableError is temporary, the others say what kept a verified SET from being
  # handled.
  class Error < StandardError
    # The first error of the given class in the chain of causes of +error+ (the error itself
    # included), +nil+ if there is none.
    def self.find(error, klass)
      seen = {}.compare_by_identity
      current = error
      while current.is_a?(::Exception) && !seen.key?(current)
        return current if current.is_a?(klass)

        seen[current] = true
        current = current.cause
      end
      nil
    end

    # The error of this class in the given error or its chain of causes, +nil+ if there is none:
    # <tt>RejectedError.of(error)</tt> tells whether the SET was rejected.
    def self.of(error)
      Error.find(error, self)
    end

    # The underlying error: the one given to the constructor, or the one that was being handled
    # when this error was raised.
    def cause
      @cause || super
    end
  end

  # A SET is invalid; the transmitter must not deliver it again. Carries the error code reported
  # to the transmitter (RFC 8935, section 2.4).
  class RejectedError < Error
    # The RFC 8935 error code, one of ErrorCode or a newer one.
    attr_reader :code
    # The description for the error document and the log.
    attr_reader :description

    def initialize(code, description)
      @code = code
      @description = description
      super("#{description} (#{code})")
    end
  end

  # The transmitter's metadata or keys cannot be obtained. Unlike an invalid SET this is a
  # temporary condition: the SET should be delivered again later.
  class TransmitterUnavailableError < Error
    # What could not be obtained, without the cause.
    attr_reader :detail

    # +message+ says what could not be obtained, +cause+ is the underlying error if there is one.
    def initialize(message, cause: nil)
      @detail = message
      @cause = cause
      super(cause.nil? ? message : "#{message}: #{cause.message}")
    end
  end

  # Another instance is handling the SET; leave it for a redelivery.
  class InProgressError < Error
    def initialize(message = "the SET is being handled by another instance")
      super
    end
  end

  # One or more handlers failed; the SET must be delivered again.
  class HandlingError < Error
    # The name of the first handler that failed, see EasySsf.handler_name.
    attr_reader :handler
    # How many handlers failed, at least one.
    attr_reader :failed

    # +handler+ is the name of the first handler that failed, +cause+ its error, +failed+ how many
    # handlers failed.
    def initialize(handler, cause, failed = 1)
      @handler = handler
      @cause = cause
      @failed = failed
      super("#{failed} handler(s) failed for the SET, the first (#{handler}) with: #{cause&.message}")
    end
  end

  # The dedup store failed.
  class StoreError < Error
    # +cause+ is the error of the store.
    def initialize(cause)
      @cause = cause
      super("the dedup store failed: #{cause&.message}")
    end
  end

  # A receiver configuration is invalid; lists every failure, each prefixed with the key of the
  # setting, so that a user fixes them all at once.
  class ConfigurationError < Error
    # What is wrong, one entry per failure.
    attr_reader :failures

    def initialize(failures)
      @failures = Array(failures).dup.freeze
      super("the SSF receiver configuration is invalid:\n  #{@failures.join("\n  ")}")
    end
  end
end
