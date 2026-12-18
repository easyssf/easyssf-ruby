# frozen_string_literal: true

module EasySsf
  # Calls a handler only for SETs with an event of the given type.
  class ForEventHandler
    include Handler

    def initialize(event_type, handler)
      @event_type = event_type
      @handler = handler
      freeze
    end

    # The alias of the event type and the name of the handler, for the log.
    def name
      "for_event(#{EventTypes.alias_of(@event_type)}, #{EasySsf.handler_name(@handler)})"
    end

    # Hands the context to the handler if the SET has an event of the type.
    def handle(context)
      @handler.handle(context) if context.has_event?(@event_type)
      nil
    end

    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end

  private_constant :ForEventHandler
end
