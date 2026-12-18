# frozen_string_literal: true

module EasySsf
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
end
