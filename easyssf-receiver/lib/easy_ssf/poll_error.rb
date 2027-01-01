# frozen_string_literal: true

module EasySsf
  # A poll request failed. The message is what failed, followed by the cause if there is one:
  # what an exception of easyssf says, and the type of any other (Uris.reason_of). Text of
  # somebody else, an HTTP client for instance, is not quoted: it may name the URL it called.
  class PollError < Error
    # What failed, without the cause.
    attr_reader :detail

    # +message+ says what failed, +cause+ is the underlying error, +nil+ if the transmitter
    # answered with an error status.
    def initialize(message, cause: nil)
      @detail = message
      @cause = cause
      super(cause.nil? ? message : "#{message}: #{Uris.reason_of(cause)}")
    end
  end
end
