# frozen_string_literal: true

module EasySsf
  # The RISC 1.0 events: the kinds of section 2 and typed access to their few attributes (the
  # +reason+ of an account-disabled, the +new-value+ of an identifier-changed, the
  # +credential_type+ of a credential-compromise). The port of +ssf/risc+ of the Go port and of
  # +org.easyssf.core.risc+.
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

    # The known kinds and their event type URIs as pairs, in the order of the specification.
    KNOWN = [
      [Kind::ACCOUNT_CREDENTIAL_CHANGE_REQUIRED, EventTypes::RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED],
      [Kind::ACCOUNT_PURGED, EventTypes::RISC_ACCOUNT_PURGED],
      [Kind::ACCOUNT_DISABLED, EventTypes::RISC_ACCOUNT_DISABLED],
      [Kind::ACCOUNT_ENABLED, EventTypes::RISC_ACCOUNT_ENABLED],
      [Kind::IDENTIFIER_CHANGED, EventTypes::RISC_IDENTIFIER_CHANGED],
      [Kind::IDENTIFIER_RECYCLED, EventTypes::RISC_IDENTIFIER_RECYCLED],
      [Kind::CREDENTIAL_COMPROMISE, EventTypes::RISC_CREDENTIAL_COMPROMISE],
      [Kind::OPT_IN, EventTypes::RISC_OPT_IN],
      [Kind::OPT_OUT_INITIATED, EventTypes::RISC_OPT_OUT_INITIATED],
      [Kind::OPT_OUT_CANCELLED, EventTypes::RISC_OPT_OUT_CANCELLED],
      [Kind::OPT_OUT_EFFECTIVE, EventTypes::RISC_OPT_OUT_EFFECTIVE],
      [Kind::RECOVERY_ACTIVATED, EventTypes::RISC_RECOVERY_ACTIVATED],
      [Kind::RECOVERY_INFORMATION_CHANGED, EventTypes::RISC_RECOVERY_INFORMATION_CHANGED],
      [Kind::SESSIONS_REVOKED, EventTypes::RISC_SESSIONS_REVOKED]
    ].each(&:freeze).freeze

    # A RISC 1.0 event of a SET, with typed access to the few attributes RISC defines. Most RISC
    # events have no attributes; #payload is the event as received for anything else. An accessor
    # returns +nil+ when the attribute is absent.
    #
    # The subject of the event is the +sub_id+ of the SET, the subject of the event context in a
    # handler.
    class Event
      # The event type URI.
      attr_reader :event_type
      # The kind of event.
      attr_reader :kind
      # The event payload as received.
      attr_reader :payload

      class << self
        # The RISC event with the given type (URI or alias) and payload; +nil+ if the type is not
        # a RISC event. Lenient: no payload is an empty one.
        def of(event_type, payload = nil)
          kind = Kind.of(event_type)
          return nil if kind.nil?

          new(EventTypes.resolve(event_type), kind, payload.nil? ? {} : payload)
        end

        # The RISC events of a SET, in the order of their event type URIs (sorted, as the Go port
        # does, so that the order is the same whatever the transmitter sent). A payload that is
        # not a JSON object is read as an empty one.
        def in_token(token)
          token.events.keys.sort.filter_map do |event_type|
            of(event_type, Claims.object_member(token.events, event_type))
          end
        end
      end

      def initialize(event_type, kind, payload)
        @event_type = event_type
        @kind = kind
        @payload = payload
      end

      # The +reason+ of an Kind::ACCOUNT_DISABLED: +hijacking+ or +bulk-account+.
      def reason
        string("reason")
      end

      # The +new-value+ of an Kind::IDENTIFIER_CHANGED, the new identifier.
      def new_value
        string("new-value")
      end

      # The +credential_type+ of a Kind::CREDENTIAL_COMPROMISE, one of the values of CAEP's
      # credential-change (+password+, +pin+, +x509+, ...).
      def credential_type
        string("credential_type")
      end

      # The +event_timestamp+ of a Kind::CREDENTIAL_COMPROMISE, when the transmitter discovered
      # the compromise (a Time in UTC). RISC defines seconds since the epoch; a value that is
      # clearly milliseconds is accepted too. +nil+ if absent.
      def event_timestamp
        Claims.event_timestamp(@payload["event_timestamp"])
      end

      # The +reason_admin+ of a Kind::CREDENTIAL_COMPROMISE, the reason for administrators. RISC
      # leaves the type open; a localizable object as CAEP defines it is returned as its JSON text.
      def reason_admin
        text("reason_admin")
      end

      # The +reason_user+ of a Kind::CREDENTIAL_COMPROMISE, the reason for the end user.
      def reason_user
        text("reason_user")
      end

      def inspect
        "#<#{self.class.name} #{@kind} #{@event_type.inspect}>"
      end

      private

      def string(name)
        Claims.string_member(@payload, name)
      end

      # A claim as text: a string as it is, anything else as its compact JSON with the member
      # names sorted as Go's +json.Marshal+ does, +nil+ if absent.
      def text(name)
        value = @payload[name]
        return value if value.nil? || value.is_a?(String)

        Internal.json_text(value)
      end
    end
  end
end
