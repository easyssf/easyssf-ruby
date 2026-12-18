# frozen_string_literal: true

module EasySsf
  module Risc
    # One of the events of RISC 1.0, section 2, or OTHER for an event type in the RISC namespace
    # this version does not know. New kinds are added as RISC defines events, so do not match over
    # them exhaustively; implement the receiver's RISC handler instead. +to_s+ is the name of the
    # kind: +AccountDisabled+, ..., +Other+.
    class Kind < Enum
      # An event type in the RISC namespace this version does not know.
      OTHER = value("Other")
      # The account has to change its credential, for example after a leak elsewhere (section 2.1).
      ACCOUNT_CREDENTIAL_CHANGE_REQUIRED = value("AccountCredentialChangeRequired")
      # The account was permanently deleted (section 2.2).
      ACCOUNT_PURGED = value("AccountPurged")
      # The account was disabled, see Event#reason (section 2.3).
      ACCOUNT_DISABLED = value("AccountDisabled")
      # The account was enabled again (section 2.4).
      ACCOUNT_ENABLED = value("AccountEnabled")
      # The identifier of the subject, an email address or phone number, changed to
      # Event#new_value (section 2.5).
      IDENTIFIER_CHANGED = value("IdentifierChanged")
      # The identifier was given to someone else (section 2.6).
      IDENTIFIER_RECYCLED = value("IdentifierRecycled")
      # A credential of the subject was found compromised, see Event#credential_type (section 2.7).
      CREDENTIAL_COMPROMISE = value("CredentialCompromise")
      # The account takes part in the RISC exchange (section 2.8.1).
      OPT_IN = value("OptIn")
      # The user asked to leave the RISC exchange (section 2.8.2).
      OPT_OUT_INITIATED = value("OptOutInitiated")
      # The user withdrew the request to leave (section 2.8.3).
      OPT_OUT_CANCELLED = value("OptOutCancelled")
      # The account left the RISC exchange (section 2.8.4).
      OPT_OUT_EFFECTIVE = value("OptOutEffective")
      # The account went through a recovery flow (section 2.9).
      RECOVERY_ACTIVATED = value("RecoveryActivated")
      # The recovery information of the account changed (section 2.10).
      RECOVERY_INFORMATION_CHANGED = value("RecoveryInformationChanged")
      # All sessions of the account were revoked (section 2.11). Deprecated by RISC in favour of
      # CAEP's session-revoked, still sent by some transmitters.
      SESSIONS_REVOKED = value("SessionsRevoked")

      # The event type URI of the kind, +nil+ for OTHER.
      def event_type
        KNOWN.each { |kind, uri| return uri if kind.equal?(self) }
        nil
      end

      # Whether this is one of the opt-in and opt-out events of section 2.8, which report the
      # participation of the account in the exchange rather than a risk.
      def opt_out_state?
        equal?(OPT_IN) || equal?(OPT_OUT_INITIATED) || equal?(OPT_OUT_CANCELLED) || equal?(OPT_OUT_EFFECTIVE)
      end

      # The kind of RISC event of an event type URI or alias: OTHER for an unknown event type in
      # the RISC namespace, +nil+ if the event type is not a RISC event. A Kind is returned as it
      # is. (Unlike Enum.of this reads an event type, not the name of the kind, and does not
      # raise; Kind.from_value reads the name.)
      def self.of(event_type)
        return event_type if event_type.is_a?(self)
        return nil unless EventTypes.risc_event?(event_type)

        uri = EventTypes.resolve(event_type)
        KNOWN.each { |kind, known| return kind if known == uri }
        OTHER
      end
    end
  end
end
