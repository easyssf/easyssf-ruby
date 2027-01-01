# frozen_string_literal: true

module EasySsf
  # A Handler that applies to every event of a SET the EventAction its type is mapped to; an
  # event of a type without an action is left to the other handlers. The port of
  # +SsfEventActionHandler+ of the Java library.
  class EventActionHandler
    include Handler

    # +actions+ is the EventAction of each event type (alias or URI), a Hash.
    def initialize(actions)
      @actions = actions.to_h { |event_type, action| [EventTypes.resolve(event_type), action] }.freeze
      freeze
    end

    # The action of each event type URI, a copy.
    def actions
      @actions.dup
    end

    # The handler and its actions, for the log.
    def name
      "EventActionHandler(#{@actions.values.map(&:name).uniq.sort.join(", ")})"
    end

    # Applies the actions of the events of the SET, in the order of its events.
    def handle(context)
      context.events.each { |event| @actions[event.event_type]&.apply(event, context) }
      nil
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end
end
