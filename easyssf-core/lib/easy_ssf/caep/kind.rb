# frozen_string_literal: true

module EasySsf
  module Caep
    # One of the events of CAEP 1.0, section 3, or OTHER for an event type in the CAEP namespace
    # this version does not know. New kinds are added as CAEP defines events, so do not match over
    # them exhaustively; implement the receiver's CAEP handler instead. +to_s+ is the name of the
    # kind: +SessionRevoked+, ..., +Other+.
    class Kind < Enum
      # An event type in the CAEP namespace this version does not know, for example one of a later
      # CAEP version. The common claims of CAEP section 2 are still available.
      OTHER = value("Other")
      # The session was revoked (section 3.1).
      SESSION_REVOKED = value("SessionRevoked")
      # Claims of the token the subject identifies changed (section 3.2).
      TOKEN_CLAIMS_CHANGE = value("TokenClaimsChange")
      # A credential was created, revoked, updated or deleted (section 3.3).
      CREDENTIAL_CHANGE = value("CredentialChange")
      # The assurance level of the subject changed (section 3.4).
      ASSURANCE_LEVEL_CHANGE = value("AssuranceLevelChange")
      # The compliance status of the device changed (section 3.5).
      DEVICE_COMPLIANCE_CHANGE = value("DeviceComplianceChange")
      # A session was established (section 3.6).
      SESSION_ESTABLISHED = value("SessionEstablished")
      # A session was presented to the transmitter (section 3.7).
      SESSION_PRESENTED = value("SessionPresented")
      # The risk level of the subject changed (section 3.8).
      RISK_LEVEL_CHANGE = value("RiskLevelChange")

      # The event type URI of the kind, +nil+ for OTHER.
      def event_type
        KNOWN.each { |kind, uri| return uri if kind.equal?(self) }
        nil
      end

      # The kind of CAEP event of an event type URI or alias: OTHER for an unknown event type in
      # the CAEP namespace, +nil+ if the event type is not a CAEP event. A Kind is returned as it
      # is. (Unlike Enum.of this reads an event type, not the name of the kind, and does not
      # raise; Kind.from_value reads the name.)
      def self.of(event_type)
        return event_type if event_type.is_a?(self)
        return nil unless EventTypes.caep_event?(event_type)

        uri = EventTypes.resolve(event_type)
        KNOWN.each { |kind, known| return kind if known == uri }
        OTHER
      end
    end
  end
end
