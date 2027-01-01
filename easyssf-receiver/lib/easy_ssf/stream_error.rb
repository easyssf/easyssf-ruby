# frozen_string_literal: true

module EasySsf
  # A call to the stream management API of the transmitter failed: the transmitter could not be
  # called, or answered with an error status. The message names the endpoint by what it is for
  # and not by its URL, which the transmitter provides and which may hold a token. The message of
  # a call the transmitter refused ends with the error code of its error document if that is one
  # easyssf knows (EasySsf.known_error_code), and with nothing else of the response: its
  # description is text of the transmitter, which may quote a URL or echo the
  # +authorization_header+ of the push endpoint.
  class StreamError < Error
    # The HTTP status the transmitter answered with, 0 if it did not answer.
    attr_reader :status
    # What failed, without the cause.
    attr_reader :detail

    # +status+ is the HTTP status the transmitter answered with, 0 if it did not answer, +cause+
    # the underlying error, +nil+ if there is none, +message+ what failed. The message of the
    # error is +message+, followed by what the cause says if it is one of easyssf and by its
    # type otherwise (Uris.reason_of): text of somebody else, an HTTP client for instance, is
    # not quoted.
    def initialize(status, cause, message)
      @status = status
      @cause = cause
      @detail = message
      super(cause.nil? ? message : "#{message}: #{Uris.reason_of(cause)}")
    end
  end

  # The HTTP status a failed call to the stream management API was answered with, 0 if +error+ is
  # not a StreamError (nor caused by one) or the transmitter did not answer.
  def self.stream_status_of(error)
    StreamError.of(error)&.status || 0
  end
end
