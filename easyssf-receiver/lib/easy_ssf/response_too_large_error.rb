# frozen_string_literal: true

module EasySsf
  # The response body of a call to the transmitter is larger than the maximum
  # (<tt>easyssf.receiver.http.max-response-size</tt>). The body is not kept and the call fails as
  # if no response was received; it is not tried again, the transmitter would send the same.
  class ResponseTooLargeError < Error
    # Where the response came from.
    attr_reader :url
    # The largest body accepted, in bytes.
    attr_reader :max_size

    # +url+ is where the response came from, +max_size+ the largest body accepted, in bytes.
    def initialize(url, max_size)
      @url = url
      @max_size = max_size
      # where it came from is at the error for whoever handles it: a URL of the transmitter may
      # hold a token and is not named
      super("The response of the transmitter is larger than the #{max_size} bytes accepted")
    end
  end
end
