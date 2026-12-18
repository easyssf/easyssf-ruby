# frozen_string_literal: true

# The typed handler for CAEP 1.0 events: CaepHandler with one method per kind of event,
# EasySsf.caep_handler that adapts it to the Handler protocol, and EasySsf.dispatch_caep_event.
# The port of +receiver/caep.go+ of the Go port.
module EasySsf
  # Reacts to CAEP 1.0 events by kind: EasySsf.caep_handler turns it into a Handler that
  # dispatches every CAEP event of a SET to the method of its kind, and #on_other_caep_event for
  # an event type in the CAEP namespace this version does not know. Subclass it and override the
  # methods the receiver acts on, the others do nothing; SETs without CAEP events are ignored.
  # The +NoopCaepHandler+ of the Go port is this class itself.
  #
  # Each event comes with typed access to its payload (a Caep::Event) and with the EventContext
  # of the SET, whose subject the event is about. The built-in reactions to session-revoked and
  # credential-change, ending sessions and rejecting tokens, are SessionTerminationHandler and
  # TokenRevocationHandler; this handler is for what the application does on top. Like every
  # handler, an implementation has to be idempotent.
  #
  # The methods run on the thread that handles the SET. A class that cannot subclass this one
  # defines the methods it acts on: a method it does not respond to is not called.
  #
  # A subclass that also defines CaepEventHandler#on_caep_event gets every CAEP event through
  # that method instead, and dispatches itself with EasySsf.dispatch_caep_event if it wants to.
  class CaepHandler
    # The session was revoked (+CaepSessionRevoked+).
    def on_session_revoked(event, context); end

    # Claims of the token changed (+CaepTokenClaimsChange+), see Caep::Event#claims.
    def on_token_claims_change(event, context); end

    # A credential was created, revoked, updated or deleted (+CaepCredentialChange+), see
    # Caep::Event#credential_type and Caep::Event#change_type.
    def on_credential_change(event, context); end

    # The assurance level changed (+CaepAssuranceLevelChange+), see Caep::Event#current_level and
    # Caep::Event#change_direction.
    def on_assurance_level_change(event, context); end

    # The compliance status of the device changed (+CaepDeviceComplianceChange+), see
    # Caep::Event#current_status.
    def on_device_compliance_change(event, context); end

    # A session was established (+CaepSessionEstablished+).
    def on_session_established(event, context); end

    # A session was presented (+CaepSessionPresented+).
    def on_session_presented(event, context); end

    # The risk level changed (+CaepRiskLevelChange+), see Caep::Event#current_level and
    # Caep::Event#principal.
    def on_risk_level_change(event, context); end

    # An event in the CAEP namespace this version of easyssf does not know (Caep::Kind::OTHER):
    # the common claims of CAEP section 2 are typed, the rest is in Caep::Event#payload.
    def on_other_caep_event(event, context); end
  end
end
