# frozen_string_literal: true

module EasySsf
  # A poll request failed. The message is what failed, followed by the message of the cause if
  # there is one.
  class PollError < Error
    # What failed, without the cause.
    attr_reader :detail

    # +message+ says what failed, +cause+ is the underlying error, +nil+ if the transmitter
    # answered with an error status.
    def initialize(message, cause: nil)
      @detail = message
      @cause = cause
      super(cause.nil? ? message : "#{message}: #{cause.message}")
    end
  end
end
