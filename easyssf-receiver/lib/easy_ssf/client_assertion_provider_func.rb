# frozen_string_literal: true

module EasySsf
  # A ClientAssertionProvider written as a callable: a Proc, a Method or any object that responds
  # to +call+, taking no argument and returning the assertion. It runs on the thread that asks for
  # the access token.
  class ClientAssertionProviderFunc
    include ClientAssertionProvider

    # +func+ is the callable that returns the assertion.
    def initialize(func)
      raise ArgumentError, "a client assertion provider function responds to call, #{func.class.name} does not" unless
        func.respond_to?(:call)

      @func = func
      freeze
    end

    # Calls the callable and returns its result.
    def client_assertion
      @func.call
    end

    def inspect
      "#<#{self.class.name} #{Internal.callable_name(@func)}>"
    end
  end
end
