# frozen_string_literal: true

module EasySsf
  # An Authorizer written as a function: anything that responds to +call+ and takes the
  # Faraday::Request to authorize, or a block.
  #
  #   AuthorizerFunc.new { |request| request.headers["X-Api-Key"] = key }
  class AuthorizerFunc
    include Authorizer

    # +func+ is the callable, taking the Faraday::Request to authorize; a block does as well.
    def initialize(func = nil, &block)
      func ||= block
      raise ArgumentError, "an AuthorizerFunc needs a callable or a block" unless func.respond_to?(:call)

      @func = func
      freeze
    end

    # Calls the function.
    def authorize(request)
      @func.call(request)
      nil
    end
  end
end
