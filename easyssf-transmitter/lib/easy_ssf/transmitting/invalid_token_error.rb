# frozen_string_literal: true

module EasySsf
  module Transmitting
    # The request carries credentials that are not valid: answered with 401 and +invalid_token+
    # (RFC 6750, section 3.1). The message is for the log, not for the caller.
    class InvalidTokenError < StandardError; end
  end
end
