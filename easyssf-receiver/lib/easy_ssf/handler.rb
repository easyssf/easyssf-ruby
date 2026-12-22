# frozen_string_literal: true

# The context a handler receives and the handlers themselves: the Handler protocol, plain
# callables as handlers, and EasySsf.for_event to react to one event type only.
module EasySsf
  # Reacts to verified security events. Every handler given to the processor is invoked for every
  # SET.
  #
  # A SET is handled at least once, not exactly once, so handlers must be idempotent. A SET is
  # delivered again if any handler failed, and all handlers run again, possibly on another
  # instance of the application; with a shared dedup store a SET is claimed while its handlers
  # run and another instance leaves it alone meanwhile, but an instance that dies after a
  # handler's side effects and before the success is recorded hands the SET to the next instance
  # after a lease. Side effects outside the receiver's stores should be keyed by
  # EventContext#idempotency_key or, where a receiver has transmitters whose issuers and +jti+
  # could join to the same text, by EventContext#identity, the two as a pair.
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
