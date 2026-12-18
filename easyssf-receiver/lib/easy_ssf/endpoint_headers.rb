# frozen_string_literal: true

module EasySsf
  # An Authorizer that sets headers on the requests to particular endpoints only, by Endpoint.
  class EndpointHeaders
    include Authorizer

    # +headers+ are the headers by name, by endpoint:
    # <tt>{ Endpoint::STATUS => { "X-Status" => "yes" } }</tt>.
    def initialize(headers)
      raise ArgumentError, "the headers by endpoint must be a Hash" unless headers.respond_to?(:to_h)

      @headers = headers.to_h { |endpoint, values| [endpoint.to_s.freeze, EasySsf::Internal.header_hash(values)] }
      @headers.freeze
      freeze
    end

    # Sets the headers of the endpoint the request is for.
    def authorize(request)
      @headers.fetch(EasySsf.endpoint_of(request), nil)&.each { |name, value| request.headers[name] = value }
      nil
    end

    # The endpoints only: a value may be a secret.
    def inspect
      "EndpointHeaders(#{@headers.keys.sort.inspect})"
    end
  end
end
