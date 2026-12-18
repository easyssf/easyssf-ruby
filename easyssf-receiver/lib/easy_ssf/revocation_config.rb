# frozen_string_literal: true

module EasySsf
  # The revocation of tokens and sessions by security events.
  class RevocationConfig < Internal::ConfigSection
    # Whether revocations are recorded.
    setting :enabled, :boolean, true
    # The event types (alias or URI) that revoke the session they name, or all tokens of the user
    # issued up to the event if they name none; +CaepSessionRevoked+ when empty.
    setting :session_event_types, :strings
    # The event types (alias or URI) that revoke all tokens of the user they name; none by default.
    setting :user_event_types, :strings
    # How long a revocation is remembered, at least the maximum lifetime of the access tokens and
    # sessions it guards; 24 hours by default.
    setting :ttl, :duration, 86_400
  end
end
