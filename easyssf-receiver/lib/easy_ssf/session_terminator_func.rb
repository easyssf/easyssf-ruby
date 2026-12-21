# frozen_string_literal: true

module EasySsf
  # A SessionTerminator written as a callable: a Proc, a Method or any object that responds to
  # +call+, taking the Subject and the issuers the transmitter of the event is responsible for,
  # and returning the number of terminated sessions; the +SessionTerminatorFunc+ of the Go port.
  # It runs on the thread that handles the SET.
  class SessionTerminatorFunc
    include SessionTerminator

    # +func+ is the callable.
    #
    # Raises ArgumentError if it does not take the subject and the issuers, as one written for
    # easyssf 0.8 does, which took the subject only.
    def initialize(func)
      raise ArgumentError, "a session terminator function responds to call, #{func.class.name} does not" unless
        func.respond_to?(:call)

      method = Internal.callable_method(func)
      Internal.check_takes_issuers(method) unless method.nil?
      @func = func
      freeze
    end

    # Calls the callable with the subject and the issuers and returns its result as an Integer.
    def terminate_sessions(subject, issuers)
      Integer(@func.call(subject, issuers))
    end

    def inspect
      "#<#{self.class.name} #{Internal.callable_name(@func)}>"
    end
  end
end
