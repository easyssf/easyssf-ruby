# frozen_string_literal: true

# The context a handler receives and the handlers themselves: the Handler protocol, plain
# callables as handlers, and EasySsf.for_event to react to one event type only.
module EasySsf
  # A verified EventToken together with convenient, alias-aware access to its events and subjects.
  # Passed to every Handler. Immutable, so a handler can hand it to another thread.
  class EventContext
    # The verified SET.
    attr_reader :event_token
    # How the SET arrived, a DeliveryMethod.
    attr_reader :delivery_method
    # The subject of the SET, taken from its top-level +sub_id+ claim; empty if the SET has none.
    attr_reader :subject

    # +token+ is the verified SET, +delivery+ how it arrived (a DeliveryMethod, its name or a
    # Symbol).
    def initialize(token, delivery)
      @event_token = token
      @subject = Subject.from_claims(token.subject_id)
      @delivery_method = DeliveryMethod.of(delivery)
      freeze
    end

    # The key for making the side effects of a handler idempotent, the issuer and +jti+ of the
    # SET: a SET is handled at least once, not exactly once (see Handler).
    def idempotency_key
      @event_token.idempotency_key
    end

    # The event type URIs contained in the SET, in the order received.
    def event_types
      @event_token.events.keys
    end

    # Whether the SET contains an event of the given type, named by alias (such as
    # +CaepSessionRevoked+) or URI.
    def has_event?(alias_or_uri)
      @event_token.events.key?(EventTypes.resolve(alias_or_uri))
    end

    # The payload of the event of the given type (alias or URI), +nil+ if the SET has no such
    # event or its payload is not a JSON object.
    def event(alias_or_uri)
      payload = @event_token.events[EventTypes.resolve(alias_or_uri)]
      payload.is_a?(Hash) ? payload : nil
    end

    # The subject of the event of the given type: the top-level +sub_id+ claim of the SET or, for
    # transmitters following earlier SSF drafts, the +subject+ member of the event payload. SETs
    # without the top-level claim reach a handler only in the SubjectCompatibilityMode::LEGACY
    # subject compatibility mode of the verifier.
    def subject_for(alias_or_uri)
      return @subject unless @subject.empty?

      legacy = Claims.object_member(event(alias_or_uri), "subject")
      legacy.nil? ? Subject.empty : Subject.from_claims(legacy)
    end

    # The time the event of the given type occurred (a Time in UTC): its +event_timestamp+ or, if
    # absent, the time the SET was issued.
    def event_timestamp(alias_or_uri)
      payload = event(alias_or_uri)
      timestamp = Claims.event_timestamp(payload["event_timestamp"]) unless payload.nil?
      timestamp.nil? ? @event_token.issued_at : timestamp
    end

    def inspect
      "#<#{self.class.name} token=#{@event_token.inspect} delivery=#{@delivery_method}>"
    end
  end

  # Reacts to verified security events. Every handler given to the processor is invoked for every
  # SET.
  #
  # A SET is handled at least once, not exactly once, so handlers must be idempotent. A SET is
  # delivered again if any handler failed, and all handlers run again, possibly on another
  # instance of the application; with a shared dedup store a SET is claimed while its handlers
  # run and another instance leaves it alone meanwhile, but an instance that dies after a
  # handler's side effects and before the success is recorded hands the SET to the next instance
  # after a lease. Side effects outside the receiver's stores should be keyed by
  # EventContext#idempotency_key.
  #
  # An exception leaves the SET unacknowledged, the transmitter delivers it again. Anything that
  # responds to +call+ (a Proc, a Method, an object) is a handler too: see EasySsf.as_handler.
  #
  # The module documents the duck type; including it is optional and gives the object +call+ and
  # +to_proc+ on top of its #handle.
  module Handler
    # Handles a SET, given its EventContext; raises to have it delivered again.
    def handle(context)
      raise NotImplementedError, "#{self.class.name} does not implement handle(context)"
    end

    # The same as #handle, so that a handler can be used wherever a callable is expected.
    def call(context)
      handle(context)
    end

    # The handler as a Proc, for <tt>&handler</tt>.
    def to_proc
      method(:handle).to_proc
    end
  end

  # A Handler written as a callable: a Proc, a Method or any object that responds to +call+. It
  # runs on the thread that handles the SET.
  class HandlerFunc
    include Handler

    # The name of the callable, for the log.
    attr_reader :name

    # +func+ is the callable, taking the EventContext; +name+ the name for the log, that of the
    # callable by default.
    def initialize(func, name: nil)
      raise ArgumentError, "a handler function responds to call, #{func.class.name} does not" unless
        func.respond_to?(:call)

      @func = func
      @name = Claims.blank?(name) ? Internal.callable_name(func) : name.to_s
      freeze
    end

    # Calls the callable with the context.
    def handle(context)
      @func.call(context)
      nil
    end

    def inspect
      "#<#{self.class.name} #{@name}>"
    end
  end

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

  # Private helpers of the receiver, not API.
  module Internal
    # The name of a callable for the log: owner and name of a Method, the place a Proc was
    # written at, the class of any other object.
    def self.callable_name(func)
      case func
      when Method, UnboundMethod
        "#{func.owner.name || func.owner.inspect}##{func.name}"
      when Proc
        file, line = func.source_location
        file.nil? ? "Proc" : "Proc(#{File.basename(file)}:#{line})"
      else
        func.class.name || func.class.inspect
      end
    end
  end

  class << self
    # The given handler as a Handler, an object with a +handle+ method: such an object as it is,
    # anything else that responds to +call+ (a Proc, a Method, an object) wrapped in a HandlerFunc.
    #
    # Raises ArgumentError for anything else.
    def as_handler(handler)
      return handler if handler.respond_to?(:handle)
      return HandlerFunc.new(handler) if handler.respond_to?(:call)

      raise ArgumentError,
            "a handler is an object with a handle method or something that responds to call, " \
            "not #{handler.class.name}"
    end

    # A handler that calls +handler+ only for SETs with an event of the given type (alias or URI);
    # +handler+ is a Handler or a callable (see as_handler), or the block.
    def for_event(alias_or_uri, handler = nil, &block)
      raise ArgumentError, "for_event takes a handler or a block, not both" if !handler.nil? && !block.nil?

      ForEventHandler.new(EventTypes.resolve(alias_or_uri), as_handler(handler.nil? ? block : handler))
    end

    # The name of a handler for the log: its +name+ if it has one (a HandlerFunc names its
    # callable), the name of its class otherwise.
    def handler_name(handler)
      name = handler.name if handler.respond_to?(:name)
      return name if name.is_a?(String) && !name.empty?

      handler.class.name || handler.class.inspect
    end
  end
end
