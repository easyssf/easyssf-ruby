# frozen_string_literal: true

module EasySsf
  # The Handler an EasySsf.caep_handler returns.
  class CaepAdapter
    include Handler

    # The method of a CaepHandler for each kind of event.
    METHODS = {
      Caep::Kind::SESSION_REVOKED => :on_session_revoked,
      Caep::Kind::TOKEN_CLAIMS_CHANGE => :on_token_claims_change,
      Caep::Kind::CREDENTIAL_CHANGE => :on_credential_change,
      Caep::Kind::ASSURANCE_LEVEL_CHANGE => :on_assurance_level_change,
      Caep::Kind::DEVICE_COMPLIANCE_CHANGE => :on_device_compliance_change,
      Caep::Kind::SESSION_ESTABLISHED => :on_session_established,
      Caep::Kind::SESSION_PRESENTED => :on_session_presented,
      Caep::Kind::RISK_LEVEL_CHANGE => :on_risk_level_change
    }.freeze

    def initialize(handler)
      @handler = handler
      freeze
    end

    # The name of the CAEP handler, for the log.
    def name
      "caep_handler(#{@handler.class.name || @handler.class.inspect})"
    end

    # Dispatches every CAEP event of the SET, in the order of their event type URIs.
    def handle(context)
      Caep::Event.in_token(context.event_token).each do |event|
        if @handler.respond_to?(:on_caep_event)
          @handler.on_caep_event(event, context)
        else
          EasySsf.dispatch_caep_event(@handler, event, context)
        end
      end
      nil
    end

    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end

  private_constant :CaepAdapter

  class << self
    # Calls the method of +handler+ for the kind of the event, CaepHandler#on_other_caep_event
    # for a kind without a method; a method the handler does not respond to is not called.
    def dispatch_caep_event(handler, event, context)
      method = CaepAdapter::METHODS.fetch(event.kind, :on_other_caep_event)
      handler.public_send(method, event, context) if handler.respond_to?(method)
      nil
    end

    # Turns a CaepHandler into a Handler that gets every SET and dispatches its CAEP events; the
    # +Caep+ of the Go port. Give the result to the receiver.
    def caep_handler(handler)
      CaepAdapter.new(handler)
    end
  end
end
