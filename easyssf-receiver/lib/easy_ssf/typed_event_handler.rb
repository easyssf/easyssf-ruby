# frozen_string_literal: true

module EasySsf
  # A Handler that calls a function for each event of a SET that is of a type; what
  # EasySsf.for_events returns. The port of +SsfTypedEventHandler+ of the Java library.
  class TypedEventHandler
    include Handler

    # The classes the receiver makes events of (EasySsf.events_of), for whatever is asked for the
    # events of a class and has to tell a class that never comes.
    EVENT_CLASSES = [Caep::Event, Risc::Event, Scim::Event, StreamEvent, GenericEvent].freeze

    # +kind+ is the class of the events, of a family (Caep::Event, Risc::Event, Scim::Event,
    # StreamEvent, GenericEvent) or the Event module for all; +handler+ anything that responds to
    # +call+ and takes each such event and the context of its SET.
    #
    # Raises ArgumentError for a class the receiver makes no events of, a class of the
    # application for instance: its handler would never be called.
    def initialize(kind, handler)
      unless kind.is_a?(Module) && (kind.equal?(Event) || EVENT_CLASSES.any? { |made| made <= kind })
        raise ArgumentError,
              "the receiver makes no events of the type #{kind.inspect}, so a handler for it would never be " \
              "called; the types are Caep::Event, Risc::Event, Scim::Event, StreamEvent and, for an event type " \
              "without a model, GenericEvent"
      end
      raise ArgumentError, "a handler of events responds to call, #{handler.class.name} does not" unless
        handler.respond_to?(:call)

      @kind = kind
      @handler = handler
      freeze
    end

    # The class of the events and the name of the function, for the log.
    def name
      "for_events(#{@kind.name.delete_prefix("EasySsf::")}, #{Internal.callable_name(@handler)})"
    end

    # Calls the function for each event of the type, in the order of the SET.
    def handle(context)
      context.events(@kind).each { |event| @handler.call(event, context) }
      nil
    end

    # :nodoc:
    def inspect
      "#<#{self.class.name} #{name}>"
    end
  end

  # A handler that calls +handler+ (or the block) for each event of a SET that is of the given
  # class, with the event and the context of its SET: <tt>for_events(Caep::Event, on_caep)</tt>
  # for the CAEP events, <tt>for_events(StreamEvent) { |event, context| ... }</tt> for the events
  # about the stream.
  #
  # Raises ArgumentError for a class the receiver makes no events of.
  def self.for_events(kind, handler = nil, &block)
    TypedEventHandler.new(kind, handler || block)
  end
end
