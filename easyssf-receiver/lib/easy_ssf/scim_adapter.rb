# frozen_string_literal: true

module EasySsf
  # The Handler an EasySsf.scim_handler returns.
  class ScimAdapter
    include Handler

    # The method of a ScimHandler for each operation.
    METHODS = {
      Scim::Operation::FEED_ADD => :on_feed_add,
      Scim::Operation::FEED_REMOVE => :on_feed_remove,
      Scim::Operation::CREATE => :on_create,
      Scim::Operation::PATCH => :on_patch,
      Scim::Operation::PUT => :on_put,
      Scim::Operation::DELETE => :on_delete,
      Scim::Operation::ACTIVATE => :on_activate,
      Scim::Operation::DEACTIVATE => :on_deactivate,
      Scim::Operation::ASYNC_RESPONSE => :on_async_response
    }.freeze

    def initialize(handler)
      @handler = handler
      freeze
    end

    # The name of the SCIM handler, for the log.
    def name
      "scim_handler(#{@handler.class.name || @handler.class.inspect})"
    end

    # Dispatches every SCIM Event of the SET, in the order of their event type URIs.
    def handle(context)
      Scim::Event.in_token(context.event_token).each do |event|
        if @handler.respond_to?(:on_scim_event)
          @handler.on_scim_event(event, context)
        else
          EasySsf.dispatch_scim_event(@handler, event, context)
        end
      end
      nil
    end

    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end

  private_constant :ScimAdapter

  class << self
    # Calls the method of +handler+ for the operation of the event; an unknown operation is
    # ignored, and a method the handler does not respond to is not called.
    def dispatch_scim_event(handler, event, context)
      method = ScimAdapter::METHODS[event.operation]
      handler.public_send(method, event, context) if !method.nil? && handler.respond_to?(method)
      nil
    end

    # Turns a ScimHandler into a Handler that gets every SET and dispatches its SCIM Events; the
    # +Scim+ of the Go port. Give the result to the receiver.
    def scim_handler(handler)
      ScimAdapter.new(handler)
    end
  end
end
