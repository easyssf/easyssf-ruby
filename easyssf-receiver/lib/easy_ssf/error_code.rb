# frozen_string_literal: true

module EasySsf
  # The error codes of RFC 8935, section 2.4, and +invalid_state+ of SSF 1.0, section 8.1.4.1,
  # reported to the transmitter when a SET is rejected. Decided by the receiver, not by the JWT
  # library.
  #
  # An open set: the specification may add codes, so a RejectedError carries any string and
  # nothing switches over these exhaustively.
  module ErrorCode
    # The SET is malformed or lacks a claim.
    INVALID_REQUEST = "invalid_request"
    # The SET is signed with a key the receiver does not accept.
    INVALID_KEY = "invalid_key"
    # The SET was issued by another transmitter.
    INVALID_ISSUER = "invalid_issuer"
    # The SET is not addressed to this receiver.
    INVALID_AUDIENCE = "invalid_audience"
    # The state of a verification event is not the expected one.
    INVALID_STATE = "invalid_state"
  end
end
