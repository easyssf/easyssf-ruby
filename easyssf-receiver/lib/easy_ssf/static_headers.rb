# frozen_string_literal: true

module EasySsf
  # An Authorizer that sets fixed headers on every request, for example an API key the transmitter
  # wants besides, or instead of, a bearer token.
  class StaticHeaders
    include Authorizer

    # +headers+ are the headers by name.
    def initialize(headers)
      @headers = EasySsf::Internal.header_hash(headers)
      freeze
    end

    # The headers, a copy.
    def headers
      @headers.dup
    end

    # Sets the headers.
    def authorize(request)
      @headers.each { |name, value| request.headers[name] = value }
      nil
    end

    # The names of the headers only: a value may be a secret.
    def inspect
      "StaticHeaders(#{@headers.keys.sort.inspect})"
    end
  end
end
