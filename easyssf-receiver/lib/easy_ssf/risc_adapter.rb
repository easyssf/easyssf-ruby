# frozen_string_literal: true

module EasySsf
  # The Handler an EasySsf.risc_handler returns.
  class RiscAdapter
    include Handler

    # The method of a RiscHandler for each kind of event.
    METHODS = {
      Risc::Kind::ACCOUNT_CREDENTIAL_CHANGE_REQUIRED => :on_account_credential_change_required,
      Risc::Kind::ACCOUNT_PURGED => :on_account_purged,
      Risc::Kind::ACCOUNT_DISABLED => :on_account_disabled,
      Risc::Kind::ACCOUNT_ENABLED => :on_account_enabled,
      Risc::Kind::IDENTIFIER_CHANGED => :on_identifier_changed,
      Risc::Kind::IDENTIFIER_RECYCLED => :on_identifier_recycled,
      Risc::Kind::CREDENTIAL_COMPROMISE => :on_credential_compromise,
      Risc::Kind::OPT_IN => :on_opt_in,
      Risc::Kind::OPT_OUT_INITIATED => :on_opt_out_initiated,
      Risc::Kind::OPT_OUT_CANCELLED => :on_opt_out_cancelled,
      Risc::Kind::OPT_OUT_EFFECTIVE => :on_opt_out_effective,
      Risc::Kind::RECOVERY_ACTIVATED => :on_recovery_activated,
      Risc::Kind::RECOVERY_INFORMATION_CHANGED => :on_recovery_information_changed,
      Risc::Kind::SESSIONS_REVOKED => :on_sessions_revoked
    }.freeze

    def initialize(handler)
      @handler = handler
      freeze
    end

    # The name of the RISC handler, for the log.
    def name
      "risc_handler(#{@handler.class.name || @handler.class.inspect})"
    end

    # Dispatches every RISC event of the SET, in the order of their event type URIs.
    def handle(context)
      Risc::Event.in_token(context.event_token).each do |event|
        if @handler.respond_to?(:on_risc_event)
          @handler.on_risc_event(event, context)
        else
          EasySsf.dispatch_risc_event(@handler, event, context)
        end
      end
      nil
    end

    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end

  private_constant :RiscAdapter

  class << self
    # Calls the method of +handler+ for the kind of the event, RiscHandler#on_other_risc_event
    # for a kind without a method; a method the handler does not respond to is not called.
    def dispatch_risc_event(handler, event, context)
      method = RiscAdapter::METHODS.fetch(event.kind, :on_other_risc_event)
      handler.public_send(method, event, context) if handler.respond_to?(method)
      nil
    end

    # Turns a RiscHandler into a Handler that gets every SET and dispatches its RISC events; the
    # +Risc+ of the Go port. Give the result to the receiver.
    def risc_handler(handler)
      RiscAdapter.new(handler)
    end
  end
end
