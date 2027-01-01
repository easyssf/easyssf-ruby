# frozen_string_literal: true

module EasySsf
  # An event about a stream itself, which a transmitter sends without anything having happened
  # to a subject: the verification event (SSF 1.0, section 8.1.4.1) and the stream updated event
  # (section 8.1.5). Their subject is the stream.
  class StreamEvent
    include Event

    # The two event types about a stream.
    EVENT_TYPES = [EventTypes::SSF_STREAM_VERIFICATION, EventTypes::SSF_STREAM_UPDATED].freeze

    # The event type URI.
    attr_reader :event_type
    # The members of the event.
    attr_reader :payload

    class << self
      # A verification event (SSF 1.0, section 8.1.4.1) with the +state+ of the verification
      # request it answers, +nil+ for an event nobody asked for.
      def verification(state = nil)
        new(EventTypes::SSF_STREAM_VERIFICATION, state.nil? ? {} : { "state" => state })
      end

      # A stream updated event (SSF 1.0, section 8.1.5): the transmitter changed the status of
      # the stream to +enabled+, +paused+ or +disabled+ (a String or a StreamState), for the
      # given reason if any.
      #
      # Raises ArgumentError if the status is empty.
      def updated(status, reason = nil)
        status = status.to_s
        raise ArgumentError, "the status must not be empty" if Claims.blank?(status)

        payload = { "status" => status }
        payload["reason"] = reason unless reason.nil?
        new(EventTypes::SSF_STREAM_UPDATED, payload)
      end

      # The events about the stream in a SET, in the order of its +events+ claim; empty if it
      # carries none.
      def in_token(token)
        token.events.filter_map do |event_type, payload|
          new(event_type, payload.is_a?(Hash) ? payload : {}) if EVENT_TYPES.include?(event_type)
        end
      end
    end

    # +event_type+ is EventTypes::SSF_STREAM_VERIFICATION or EventTypes::SSF_STREAM_UPDATED,
    # +payload+ the members of the event, none if +nil+.
    #
    # Raises ArgumentError if the event type is neither of the two.
    def initialize(event_type, payload = nil)
      unless EVENT_TYPES.include?(event_type)
        raise ArgumentError, "the event type must be the verification or the stream updated event"
      end

      @event_type = event_type
      @payload = payload.nil? ? {} : payload
      freeze
    end

    # Whether this is the verification event.
    def verification?
      @event_type == EventTypes::SSF_STREAM_VERIFICATION
    end

    # Whether this is the stream updated event.
    def updated?
      @event_type == EventTypes::SSF_STREAM_UPDATED
    end

    # The +state+ of a verification event, +nil+ if absent.
    def state
      Claims.string_member(@payload, "state")
    end

    # The +status+ of a stream updated event, +nil+ if absent.
    def status
      Claims.string_member(@payload, "status")
    end

    # The +reason+ of a stream updated event, +nil+ if absent.
    def reason
      Claims.string_member(@payload, "reason")
    end

    # Whether the other object is a StreamEvent of the same type with the same members.
    def ==(other)
      other.is_a?(StreamEvent) && other.event_type == @event_type && other.payload == @payload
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
