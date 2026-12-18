# frozen_string_literal: true

module EasySsf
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
end
