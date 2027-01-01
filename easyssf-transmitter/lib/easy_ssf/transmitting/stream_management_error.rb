# frozen_string_literal: true

module EasySsf
  module Transmitting
    # A request of the stream management API the transmitter refuses, with the HTTP status that
    # says so (SSF 1.0, section 8.1.1).
    class StreamManagementError < StandardError
      # The HTTP status.
      attr_reader :status
      # A code for the body of the response.
      attr_reader :code
      # What is wrong, for the receiver.
      attr_reader :description
      # How long to wait, in seconds, for a 429.
      attr_reader :retry_after

      # +status+ is the HTTP status, +code+ a code for the body of the response, +description+
      # what is wrong, +retry_after+ how long to wait.
      def initialize(status, code, description, retry_after: nil)
        super(description)
        @status = status
        @code = code
        @description = description
        @retry_after = retry_after
      end
    end
  end
end
