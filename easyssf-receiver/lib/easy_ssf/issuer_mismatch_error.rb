# frozen_string_literal: true

module EasySsf
  # The transmitter returned a stream whose issuer is not the issuer the transmitter metadata was
  # obtained from (SSF 1.0, section 8.1.1). Such a stream must not be used: its SETs would not
  # verify.
  class IssuerMismatchError < Error
    # The issuer of the transmitter.
    attr_reader :expected_issuer
    # The stream the transmitter returned (a StreamConfiguration), for example to delete it if it
    # was created.
    attr_reader :stream

    # +expected_issuer+ is the issuer of the transmitter, +stream+ the stream the transmitter
    # returned. The message says which stream was returned with which issuer instead of which.
    def initialize(expected_issuer, stream)
      @expected_issuer = expected_issuer
      @stream = stream
      super("The transmitter returned stream #{stream.stream_id} with the issuer #{stream.issuer.inspect} " \
            "instead of #{expected_issuer.inspect}")
    end
  end
end
