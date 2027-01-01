# frozen_string_literal: true

module EasySsf
  # The error codes of RFC 8935, section 2.4, which RFC 8936, section 2.6 uses as well, and
  # +invalid_state+ of SSF 1.0, section 8.1.4.1: what a receiver tells the transmitter about a SET
  # it rejects. Decided by the receiver, not by the JWT library.
  #
  # An open set: a specification may add codes, so an error carries any string and nothing
  # switches over these exhaustively.
  module ErrorCode
    # The SET is malformed or lacks a claim.
    INVALID_REQUEST = "invalid_request"
    # The SET is signed with a key the receiver does not accept.
    INVALID_KEY = "invalid_key"
    # The SET was issued by another transmitter.
    INVALID_ISSUER = "invalid_issuer"
    # The SET is not addressed to this receiver.
    INVALID_AUDIENCE = "invalid_audience"
    # The transmitter could not be authenticated.
    AUTHENTICATION_FAILED = "authentication_failed"
    # The transmitter is not authorized to deliver the SET.
    ACCESS_DENIED = "access_denied"
    # The state of a verification event is not the expected one (SSF 1.0, section 8.1.4.1).
    INVALID_STATE = "invalid_state"
  end

  # Helpers of the library, not API.
  module Internal
    KNOWN_ERROR_CODES = [
      # RFC 8935, section 2.4: what a receiver answers a SET with, and reports in setErrs (RFC
      # 8936, section 2.4)
      ErrorCode::INVALID_REQUEST, ErrorCode::INVALID_KEY, ErrorCode::INVALID_ISSUER, ErrorCode::INVALID_AUDIENCE,
      ErrorCode::AUTHENTICATION_FAILED, ErrorCode::ACCESS_DENIED,
      # OAuth 2.0: a protected resource (RFC 6750, section 3.1)
      "invalid_token", "insufficient_scope",
      # OAuth 2.0: a token endpoint (RFC 6749, section 5.2)
      "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope",
      # OAuth 2.0: an authorization server that cannot answer (RFC 6749, section 4.1.2.1)
      "server_error", "temporarily_unavailable",
      # easyssf: what its receiver refuses a verification event with whose state is not the one
      # it asked with (SSF 1.0, section 8.1.4.2 has no code for it)
      ErrorCode::INVALID_STATE,
      # easyssf: what its transmitter answers a stream management request with, for which SSF
      # 1.0 names no codes
      "not_found", "conflict", "too_many_requests"
    ].freeze
  end

  # The error code of an error response of the other side, for a message that is stored or
  # shown: the code if it is one easyssf knows, +nil+ otherwise. What the other side puts where a
  # code belongs is text of the other side, and may be anything it was sent, a credential it
  # echoes for instance. A code that is known is a word of a specification.
  def self.known_error_code(code)
    code.is_a?(String) && Internal::KNOWN_ERROR_CODES.include?(code) ? code : nil
  end
end
