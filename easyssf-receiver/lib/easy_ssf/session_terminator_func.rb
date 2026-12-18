# frozen_string_literal: true

module EasySsf
  # A SessionTerminator written as a callable: a Proc, a Method or any object that responds to
  # +call+, taking the Subject and returning the number of terminated sessions; the
  # +SessionTerminatorFunc+ of the Go port. It runs on the thread that handles the SET.
  class SessionTerminatorFunc
    include SessionTerminator

    # +func+ is the callable.
    def initialize(func)
      raise ArgumentError, "a session terminator function responds to call, #{func.class.name} does not" unless
        func.respond_to?(:call)

      @func = func
      freeze
    end

    # Calls the callable with the subject and returns its result as an Integer.
    def terminate_sessions(subject)
      Integer(@func.call(subject))
    end

    def inspect
      "#<#{self.class.name} #{Internal.callable_name(@func)}>"
    end
  end
end
