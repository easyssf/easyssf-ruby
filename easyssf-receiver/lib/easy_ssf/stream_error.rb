# frozen_string_literal: true

module EasySsf
  # A call to the stream management API of the transmitter failed: the transmitter could not be
  # called, or answered with an error status.
  class StreamError < Error
    # The HTTP status the transmitter answered with, 0 if it did not answer.
    attr_reader :status
    # What failed, without the cause.
    attr_reader :detail

    # +status+ is the HTTP status the transmitter answered with, 0 if it did not answer, +cause+
    # the underlying error, +nil+ if there is none, +message+ what failed. The message of the
    # error is +message+, followed by the one of the cause if there is one.
    def initialize(status, cause, message)
      @status = status
      @cause = cause
      @detail = message
      super(cause.nil? ? message : "#{message}: #{cause.message}")
    end
  end

  # The HTTP status a failed call to the stream management API was answered with, 0 if +error+ is
  # not a StreamError (nor caused by one) or the transmitter did not answer.
  def self.stream_status_of(error)
    StreamError.of(error)&.status || 0
  end
end
