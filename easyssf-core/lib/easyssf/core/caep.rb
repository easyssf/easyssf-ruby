# frozen_string_literal: true

module EasySsf
  # The CAEP 1.0 events: the kinds of section 3 and typed access to their claims, the common ones
  # of section 2 (+event_timestamp+, +initiating_entity+, +reason_admin+, +reason_user+) and the
  # event-specific ones (+credential_type+, +change_type+, +current_level+, ...). The port of
  # +ssf/caep+ of the Go port and of +org.easyssf.core.caep+.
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

    # The known kinds and their event type URIs as pairs, in the order of the specification.
    KNOWN = [
      [Kind::SESSION_REVOKED, EventTypes::CAEP_SESSION_REVOKED],
      [Kind::TOKEN_CLAIMS_CHANGE, EventTypes::CAEP_TOKEN_CLAIMS_CHANGE],
      [Kind::CREDENTIAL_CHANGE, EventTypes::CAEP_CREDENTIAL_CHANGE],
      [Kind::ASSURANCE_LEVEL_CHANGE, EventTypes::CAEP_ASSURANCE_LEVEL_CHANGE],
      [Kind::DEVICE_COMPLIANCE_CHANGE, EventTypes::CAEP_DEVICE_COMPLIANCE_CHANGE],
      [Kind::SESSION_ESTABLISHED, EventTypes::CAEP_SESSION_ESTABLISHED],
      [Kind::SESSION_PRESENTED, EventTypes::CAEP_SESSION_PRESENTED],
      [Kind::RISK_LEVEL_CHANGE, EventTypes::CAEP_RISK_LEVEL_CHANGE]
    ].each(&:freeze).freeze

    # A CAEP 1.0 event of a SET, with typed access to the claims every CAEP event may carry
    # (section 2) and to the event-specific claims of section 3. An accessor returns +nil+ (or an
    # empty collection) when the claim is absent, whether because the transmitter left it out or
    # because the #kind does not define it. #payload is the event as received, for anything else.
    #
    # The subject of the event is the +sub_id+ of the SET, the subject of the event context in a
    # handler: CAEP does not prescribe a subject format.
    class Event
      # The event type URI.
      attr_reader :event_type
      # The kind of event.
      attr_reader :kind
      # The event payload as received.
      attr_reader :payload

      class << self
        # The CAEP event with the given type (URI or alias) and payload; +nil+ if the type is not
        # a CAEP event. Lenient: no payload is an empty one.
        def of(event_type, payload = nil)
          kind = Kind.of(event_type)
          return nil if kind.nil?

          new(EventTypes.resolve(event_type), kind, payload.nil? ? {} : payload)
        end

        # The CAEP events of a SET, in the order of their event type URIs (sorted, as the Go port
        # does, so that the order is the same whatever the transmitter sent). CAEP allows one
        # event per SET; a SET with several is read like one of each. A payload that is not a JSON
        # object is read as an empty one.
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

      # CAEP section 2: claims every event may carry

      # The +event_timestamp+, the time the event occurred (a Time in UTC). CAEP defines seconds
      # since the epoch; a value that is clearly milliseconds is accepted too. +nil+ if absent.
      def event_timestamp
        Claims.event_timestamp(@payload["event_timestamp"])
      end

      # The +initiating_entity+, who invoked the event: +admin+, +user+, +policy+ or +system+.
      def initiating_entity
        string("initiating_entity")
      end

      # The +reason_admin+, the reason for administrators, by BCP 47 language tag (+en+, +de-CH+,
      # ...); empty if absent. A transmitter that sends a plain string instead of the localizable
      # object of CAEP gets the key <tt>""</tt>.
      def reason_admin
        Caep.localized(@payload["reason_admin"])
      end

      # The +reason_user+, the reason for display to the end user, by BCP 47 language tag; empty
      # if absent, a plain string under the key <tt>""</tt>.
      def reason_user
        Caep.localized(@payload["reason_user"])
      end

      # CAEP section 3: event-specific claims

      # The +claims+ of a Kind::TOKEN_CLAIMS_CHANGE, each with its new value; +nil+ if absent.
      def claims
        Claims.object_member(@payload, "claims")
      end

      # The +credential_type+ of a Kind::CREDENTIAL_CHANGE: +password+, +pin+, +x509+,
      # +fido2-platform+, +fido2-roaming+, +fido-u2f+, +verifiable-credential+, +phone-voice+,
      # +phone-sms+, +app+ or a value agreed with the transmitter.
      def credential_type
        string("credential_type")
      end

      # The +change_type+ of a Kind::CREDENTIAL_CHANGE: +create+, +revoke+, +update+ or +delete+.
      def change_type
        string("change_type")
      end

      # The +friendly_name+ of the credential of a Kind::CREDENTIAL_CHANGE.
      def friendly_name
        string("friendly_name")
      end

      # The +x509_issuer+ of an X.509 credential.
      def x509_issuer
        string("x509_issuer")
      end

      # The +x509_serial+ of an X.509 credential.
      def x509_serial
        string("x509_serial")
      end

      # The +fido2_aaguid+, the FIDO2 Authenticator Attestation GUID of the credential.
      def fido2_aaguid
        string("fido2_aaguid")
      end

      # The +namespace+ of the levels of an Kind::ASSURANCE_LEVEL_CHANGE: +RFC8176+, +RFC6711+,
      # +ISO-IEC-29115+, +NIST-IAL+, +NIST-AAL+, +NIST-FAL+ or a value agreed with the transmitter.
      def namespace
        string("namespace")
      end

      # The +current_level+: the assurance level of an Kind::ASSURANCE_LEVEL_CHANGE in its
      # #namespace, or the risk level of a Kind::RISK_LEVEL_CHANGE (+LOW+, +MEDIUM+, +HIGH+).
      def current_level
        string("current_level")
      end

      # The +previous_level+ of an assurance or risk level change, +nil+ if the transmitter does
      # not know the previous level.
      def previous_level
        string("previous_level")
      end

      # The +change_direction+ of an Kind::ASSURANCE_LEVEL_CHANGE: +increase+ or +decrease+.
      def change_direction
        string("change_direction")
      end

      # The +current_status+ of a Kind::DEVICE_COMPLIANCE_CHANGE: +compliant+ or +not-compliant+.
      def current_status
        string("current_status")
      end

      # The +previous_status+ of a Kind::DEVICE_COMPLIANCE_CHANGE.
      def previous_status
        string("previous_status")
      end

      # The +fp_ua+, the fingerprint of the user agent of a Kind::SESSION_ESTABLISHED or
      # Kind::SESSION_PRESENTED.
      def fp_ua
        string("fp_ua")
      end

      # The +acr+, the authentication context class reference of a Kind::SESSION_ESTABLISHED, as
      # in an ID Token.
      def acr
        string("acr")
      end

      # The +amr+, the authentication methods references of a Kind::SESSION_ESTABLISHED, as in an
      # ID Token; empty if absent.
      def amr
        Claims.strings(@payload["amr"])
      end

      # The +ext_id+, the external session identifier of a Kind::SESSION_ESTABLISHED or
      # Kind::SESSION_PRESENTED that correlates it with a broader session, for example a SAML one.
      def ext_id
        string("ext_id")
      end

      # The +principal+ of a Kind::RISK_LEVEL_CHANGE, the entity whose risk changed: +USER+,
      # +DEVICE+, +SESSION+, +TENANT+, +ORG_UNIT+, +GROUP+ or another entity of SSF.
      def principal
        string("principal")
      end

      # The +risk_reason+ of a Kind::RISK_LEVEL_CHANGE.
      def risk_reason
        string("risk_reason")
      end

      def inspect
        "#<#{self.class.name} #{@kind} #{@event_type.inspect}>"
      end

      private

      def string(name)
        Claims.string_member(@payload, name)
      end
    end

    # Reads a localizable claim as CAEP defines it (section 2): an object of texts by BCP 47
    # language tag. A plain string is kept under the key <tt>""</tt>, other values as their JSON;
    # +nil+ gives an empty Hash.
    def self.localized(value)
      case value
      when nil then {}
      when String then { "" => value }
      when Hash
        value.each_with_object({}) do |(tag, reason), reasons|
          next if reason.nil?

          reasons[tag] = reason.is_a?(String) ? reason : Internal.json_text(reason)
        end
      else { "" => Internal.json_text(value) }
      end
    end

    # Starts an empty payload, see PayloadBuilder.
    def self.new_payload
      PayloadBuilder.new
    end

    # Assembles the payload of a CAEP event for a transmitter or a test: the common claims of
    # CAEP 1.0, section 2, and any event-specific ones.
    #
    #   payload = EasySsf::Caep.new_payload.event_timestamp(Time.now).initiating_entity("admin")
    #     .reason_admin("en", "Policy violation").build
    class PayloadBuilder
      def initialize
        @claims = {}
      end

      # Sets +event_timestamp+, a Time or seconds since the epoch, in seconds since the epoch.
      def event_timestamp(at)
        @claims["event_timestamp"] = at.to_i
        self
      end

      # Sets +initiating_entity+: +admin+, +user+, +policy+ or +system+.
      def initiating_entity(entity)
        @claims["initiating_entity"] = entity
        self
      end

      # Adds a +reason_admin+ in the language, a BCP 47 tag such as +en+.
      def reason_admin(language, reason)
        localized("reason_admin", language, reason)
      end

      # Adds a +reason_user+ in the language.
      def reason_user(language, reason)
        localized("reason_user", language, reason)
      end

      # Sets an event-specific claim such as +credential_type+ or +current_level+; +nil+ removes it.
      def claim(name, value)
        if value.nil?
          @claims.delete(name.to_s)
        else
          @claims[name.to_s] = value
        end
        self
      end

      # The payload as claims, a copy, to pass to SetBuilder#event.
      def build
        Internal.deep_copy(@claims)
      end

      private

      def localized(name, language, text)
        # The reasons are kept as the Hash of a decoded payload, so that Caep.localized reads them
        # back whether the payload was built or received.
        reasons = @claims[name]
        reasons = @claims[name] = {} unless reasons.is_a?(Hash)
        reasons[language.to_s] = text
        self
      end
    end
  end
end
