# frozen_string_literal: true

module EasySsf
  # An event of any type, for the types easyssf has no model of: the events of an application or
  # of a profile that is not known here. It has a type and members, and no accessors for them.
  class GenericEvent
    include Event

    # The event type URI.
    attr_reader :event_type
    # The members of the event.
    attr_reader :payload

    class << self
      # The event of the given type, as URI or as an alias that is registered.
      def of(event_type, payload = nil)
        new(EventTypes.resolve(event_type), payload)
      end

      # Builds an event of a type easyssf has no model of, member by member (a
      # GenericEventBuilder); the event type as URI or as an alias that is registered.
      #
      # Raises ArgumentError if the event type is empty.
      def builder(event_type)
        raise ArgumentError, "the event type must not be empty" if Claims.blank?(event_type)

        GenericEventBuilder.new(EventTypes.resolve(event_type))
      end

      # All events of a SET, whatever their type, in the order of its +events+ claim.
      def in_token(token)
        token.events.map { |event_type, payload| new(event_type, payload.is_a?(Hash) ? payload : {}) }
      end
    end

    # +event_type+ is the event type, a URI; +payload+ the members of the event, none if +nil+.
    #
    # Raises ArgumentError if the event type is empty.
    def initialize(event_type, payload = nil)
      raise ArgumentError, "the event type must not be empty" if Claims.blank?(event_type)

      @event_type = event_type
      @payload = payload.nil? ? {} : payload
      freeze
    end

    # Whether the other object is a GenericEvent of the same type with the same members.
    def ==(other)
      other.is_a?(GenericEvent) && other.event_type == @event_type && other.payload == @payload
    end
    alias eql? ==

    # :nodoc:
    def hash
      @event_type.hash
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} #{@event_type.inspect} #{@payload.inspect}>"
    end
  end
end
