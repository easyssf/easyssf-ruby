# frozen_string_literal: true

module EasySsf
  module Caep
    # A CAEP 1.0 event of a SET, with typed access to the claims every CAEP event may carry
    # (section 2) and to the event-specific claims of section 3. An accessor returns +nil+ (or an
    # empty collection) when the claim is absent, whether because the transmitter left it out or
    # because the #kind does not define it. #payload is the event as received, for anything else.
    #
    # The subject of the event is the +sub_id+ of the SET, the subject of the event context in a
    # handler: CAEP does not prescribe a subject format.
    class Event
      include EasySsf::Event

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
  end
end
