# frozen_string_literal: true

module EasySsf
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
end
