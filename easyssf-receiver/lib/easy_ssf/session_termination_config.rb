# frozen_string_literal: true

module EasySsf
  # The attributes of a +scim+ subject and the claims of the logged-in user they are matched by
  # when none are configured (<tt>session-termination.scim-attribute-claims</tt>), as pairs.
  DEFAULT_SCIM_ATTRIBUTE_CLAIMS = [
    %w[externalId sub].freeze,
    %w[id sub].freeze,
    %w[userName preferred_username].freeze
  ].freeze

  # The termination of server-side sessions by security events, through the +SessionTerminator+
  # given to the receiver. Without one, nothing is terminated.
  class SessionTerminationConfig < Internal::ConfigSection
    # Whether local sessions are terminated when a matching event is received and a session
    # terminator is given.
    setting :enabled, :boolean, true
    # Deprecated, removed in 0.11.0: use +event-actions+. The event types (alias or URI) that
    # terminate the sessions identified by the event's subject (session id and / or user); if
    # set, it replaces the events mapped to +terminate-session+. An event that logs the user out,
    # by +user-event-types+ or by its default, keeps doing that.
    setting :session_event_types, :strings
    # Deprecated, removed in 0.11.0: use +event-actions+. The event types (alias or URI) that
    # terminate all sessions of the user identified by the event's subject; if set, it replaces
    # the events mapped to +logout-user+.
    setting :user_event_types, :strings
    # The attributes of the +scim+ subject of a SCIM Event (RFC 9967) and the claim of the
    # logged-in user each is compared with, e.g. <tt>externalId: sub</tt>;
    # DEFAULT_SCIM_ATTRIBUTE_CLAIMS when empty.
    setting :scim_attribute_claims, :string_map

    # The attribute-claim pairs a +scim+ subject is matched by: the configured ones, sorted by
    # attribute, or DEFAULT_SCIM_ATTRIBUTE_CLAIMS if none are configured.
    def effective_scim_attribute_claims
      return DEFAULT_SCIM_ATTRIBUTE_CLAIMS.dup if scim_attribute_claims.nil? || scim_attribute_claims.empty?

      scim_attribute_claims.map { |attribute, claim| [attribute.to_s, claim] }.sort
    end
  end
end
